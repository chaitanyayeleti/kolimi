//! M5 integration tests: the desktop sync core against a live server
//! (in-process axum listener on an ephemeral port).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use axum::extract::{Request, State};
use axum::http::Method;
use axum::middleware::Next;
use axum::response::Response;
use kolimi_auth::password::hash_password;
use kolimi_server::{AppState, build_app};
use kolimi_sync::{SyncConfig, sync_once};

const PASS: &str = "sync pass 123";
const ORIGIN: &str = "http://localhost:8080";

struct Server {
    url: String,
    _dir: tempfile::TempDir,
    handle: tokio::task::JoinHandle<()>,
    /// Number of `PUT /api/chunks/*` requests seen (delta-push assertions).
    chunk_puts: Arc<AtomicUsize>,
    /// Number of full `/api/sync/tree` walks.
    tree_gets: Arc<AtomicUsize>,
    /// Number of WebDAV DELETE requests.
    dav_deletes: Arc<AtomicUsize>,
}

/// Counts chunk uploads so a test can prove a delta push skips chunks the
/// server already holds.
async fn count_chunk_puts(
    State(counter): State<Arc<AtomicUsize>>,
    request: Request,
    next: Next,
) -> Response {
    if request.method() == Method::PUT && request.uri().path().starts_with("/api/chunks/") {
        counter.fetch_add(1, Ordering::SeqCst);
    }
    next.run(request).await
}

/// Counts full tree walks so an incremental pull can prove it skipped one.
async fn count_tree_gets(
    State(counter): State<Arc<AtomicUsize>>,
    request: Request,
    next: Next,
) -> Response {
    if request.method() == Method::GET && request.uri().path() == "/api/sync/tree" {
        counter.fetch_add(1, Ordering::SeqCst);
    }
    next.run(request).await
}

/// Counts WebDAV DELETE requests so directory batching can be asserted.
async fn count_dav_deletes(
    State(counter): State<Arc<AtomicUsize>>,
    request: Request,
    next: Next,
) -> Response {
    if request.method() == Method::DELETE && request.uri().path().starts_with("/dav/") {
        counter.fetch_add(1, Ordering::SeqCst);
    }
    next.run(request).await
}

async fn start_server() -> Server {
    let dir = tempfile::tempdir().unwrap();
    let state = AppState::init(dir.path(), false, ORIGIN).await.unwrap();
    state
        .db
        .create_user("alice", &hash_password(PASS).unwrap())
        .await
        .unwrap();
    let chunk_puts = Arc::new(AtomicUsize::new(0));
    let tree_gets = Arc::new(AtomicUsize::new(0));
    let dav_deletes = Arc::new(AtomicUsize::new(0));
    let app = build_app(state)
        .layer(axum::middleware::from_fn_with_state(
            chunk_puts.clone(),
            count_chunk_puts,
        ))
        .layer(axum::middleware::from_fn_with_state(
            tree_gets.clone(),
            count_tree_gets,
        ))
        .layer(axum::middleware::from_fn_with_state(
            dav_deletes.clone(),
            count_dav_deletes,
        ));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    Server {
        url: format!("http://{addr}"),
        _dir: dir,
        handle,
        chunk_puts,
        tree_gets,
        dav_deletes,
    }
}

fn config(server: &str, local: &Path) -> SyncConfig {
    SyncConfig {
        server: server.to_string(),
        username: "alice".to_string(),
        password: PASS.to_string(),
        token: None,
        local_dir: local.to_path_buf(),
        e2ee: None,
    }
}

fn pseudorandom(len: usize, seed: u64) -> Vec<u8> {
    let mut state = seed | 1;
    (0..len)
        .map(|_| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            (state >> 24) as u8
        })
        .collect()
}

fn tree(root: &Path) -> std::collections::BTreeMap<String, Vec<u8>> {
    let mut out = std::collections::BTreeMap::new();
    fn walk(root: &Path, dir: &Path, out: &mut std::collections::BTreeMap<String, Vec<u8>>) {
        for entry in std::fs::read_dir(dir).unwrap() {
            let entry = entry.unwrap();
            let name = entry.file_name().to_string_lossy().to_string();
            if name == ".kolimi" {
                continue;
            }
            let path = entry.path();
            if path.is_dir() {
                walk(root, &path, out);
            } else {
                let rel = path
                    .strip_prefix(root)
                    .unwrap()
                    .to_string_lossy()
                    .to_string();
                out.insert(rel, std::fs::read(&path).unwrap());
            }
        }
    }
    walk(root, root, &mut out);
    out
}

/// Asserts a pass moved nothing in either direction.
fn assert_quiescent(report: &kolimi_sync::SyncReport) {
    assert!(report.is_quiescent(), "{report:?}");
}

#[tokio::test]
async fn bidirectional_sync_roundtrip_with_conflicts() {
    let server = start_server().await;
    let root = tempfile::tempdir().unwrap();
    let seed = root.path().join("seed");
    let mirror = root.path().join("mirror");
    std::fs::create_dir_all(seed.join("sub")).unwrap();
    std::fs::create_dir_all(&mirror).unwrap();
    std::fs::write(seed.join("a.txt"), b"hello sync").unwrap();
    std::fs::write(seed.join("sub/note.md"), b"# notes\n").unwrap();
    std::fs::write(seed.join("sub/deep.bin"), pseudorandom(1_500_000, 42)).unwrap();

    // Push the seed tree.
    let report = sync_once(&config(&server.url, &seed)).await.unwrap();
    assert_eq!(report.pushed, 3, "{report:?}");

    // Pull it into the mirror; trees must match byte-for-byte.
    let report = sync_once(&config(&server.url, &mirror)).await.unwrap();
    assert_eq!(report.pulled, 3, "{report:?}");
    assert_eq!(tree(&seed), tree(&mirror));

    // A second pass is a no-op in both directions.
    let report = sync_once(&config(&server.url, &seed)).await.unwrap();
    assert_quiescent(&report);
    let report = sync_once(&config(&server.url, &mirror)).await.unwrap();
    assert_quiescent(&report);

    // Edit, add, and delete in the seed; the mirror follows.
    std::fs::write(seed.join("a.txt"), b"hello sync, edited").unwrap();
    std::fs::write(seed.join("new.txt"), b"fresh file").unwrap();
    std::fs::remove_file(seed.join("sub/note.md")).unwrap();
    let report = sync_once(&config(&server.url, &seed)).await.unwrap();
    assert_eq!(report.pushed, 2, "{report:?}");
    assert_eq!(report.removed_remote, 1, "{report:?}");
    let report = sync_once(&config(&server.url, &mirror)).await.unwrap();
    assert_eq!(report.pulled, 2, "{report:?}");
    assert_eq!(report.removed_local, 1, "{report:?}");
    assert_eq!(tree(&seed), tree(&mirror));

    // Conflict: both sides edit the same file.
    std::fs::write(seed.join("a.txt"), b"server wins").unwrap();
    sync_once(&config(&server.url, &seed)).await.unwrap();
    std::fs::write(mirror.join("a.txt"), b"local edits").unwrap();
    let report = sync_once(&config(&server.url, &mirror)).await.unwrap();
    assert_eq!(report.conflicts, 1, "{report:?}");
    // The server version is in place; the local edit survives as a copy.
    assert_eq!(std::fs::read(mirror.join("a.txt")).unwrap(), b"server wins");
    let conflict_copy = std::fs::read_dir(&mirror)
        .unwrap()
        .filter_map(Result::ok)
        .find(|entry| {
            entry
                .file_name()
                .to_string_lossy()
                .contains("a.txt.conflict-")
        })
        .expect("conflict copy");
    assert_eq!(std::fs::read(conflict_copy.path()).unwrap(), b"local edits");

    // Local deletion propagates to the server.
    std::fs::remove_file(mirror.join("new.txt")).unwrap();
    let report = sync_once(&config(&server.url, &mirror)).await.unwrap();
    assert_eq!(report.removed_remote, 1, "{report:?}");
    let report = sync_once(&config(&server.url, &seed)).await.unwrap();
    assert_eq!(report.removed_local, 1, "{report:?}");
    assert!(!seed.join("new.txt").exists());

    server.handle.abort();
}

#[tokio::test]
async fn incremental_pull_skips_full_tree_for_file_edits() {
    let server = start_server().await;
    let root = tempfile::tempdir().unwrap();
    let seed = root.path().join("seed");
    let mirror = root.path().join("mirror");
    std::fs::create_dir_all(&seed).unwrap();
    std::fs::create_dir_all(&mirror).unwrap();
    std::fs::write(seed.join("a.txt"), b"version one").unwrap();

    sync_once(&config(&server.url, &seed)).await.unwrap();
    let _ = sync_once(&config(&server.url, &mirror)).await.unwrap();
    assert!(
        server.tree_gets.load(Ordering::SeqCst) > 0,
        "first sync is full"
    );

    server.tree_gets.store(0, Ordering::SeqCst);
    std::fs::write(seed.join("a.txt"), b"version two").unwrap();
    sync_once(&config(&server.url, &seed)).await.unwrap();
    let report = sync_once(&config(&server.url, &mirror)).await.unwrap();
    assert_eq!(report.pulled, 1, "{report:?}");
    assert_eq!(
        server.tree_gets.load(Ordering::SeqCst),
        0,
        "a file edit must use the change feed, not a full tree walk"
    );
    assert_eq!(std::fs::read(mirror.join("a.txt")).unwrap(), b"version two");

    // Directory creation is part of the fast path: a mkdir row arrives
    // before its child file's upsert.
    std::fs::create_dir_all(seed.join("newdir")).unwrap();
    std::fs::write(seed.join("newdir/b.txt"), b"new branch").unwrap();
    sync_once(&config(&server.url, &seed)).await.unwrap();
    server.tree_gets.store(0, Ordering::SeqCst);
    let report = sync_once(&config(&server.url, &mirror)).await.unwrap();
    assert_eq!(report.pulled, 1, "{report:?}");
    assert_eq!(
        server.tree_gets.load(Ordering::SeqCst),
        0,
        "a new directory must use the change feed too"
    );
    assert_eq!(
        std::fs::read(mirror.join("newdir/b.txt")).unwrap(),
        b"new branch"
    );

    // A server-side move is applied as a local rename.
    let client = reqwest::Client::new();
    let moved = client
        .request(
            reqwest::Method::from_bytes(b"MOVE").unwrap(),
            format!("{}/dav/newdir/b.txt", server.url),
        )
        .basic_auth("alice", Some(PASS))
        .header("Destination", format!("{}/dav/newdir/c.txt", server.url))
        .send()
        .await
        .unwrap();
    assert!(moved.status().is_success(), "{:?}", moved.status());
    server.tree_gets.store(0, Ordering::SeqCst);
    let report = sync_once(&config(&server.url, &mirror)).await.unwrap();
    assert_eq!(report.pulled, 0, "{report:?}");
    assert_eq!(
        server.tree_gets.load(Ordering::SeqCst),
        0,
        "a move must use the change feed"
    );
    assert_eq!(
        std::fs::read(mirror.join("newdir/c.txt")).unwrap(),
        b"new branch"
    );
    assert!(!mirror.join("newdir/b.txt").exists());

    // A directory move renames the whole mirrored subtree.
    let moved_dir = client
        .request(
            reqwest::Method::from_bytes(b"MOVE").unwrap(),
            format!("{}/dav/newdir", server.url),
        )
        .basic_auth("alice", Some(PASS))
        .header("Destination", format!("{}/dav/renamed", server.url))
        .send()
        .await
        .unwrap();
    assert!(moved_dir.status().is_success(), "{:?}", moved_dir.status());
    server.tree_gets.store(0, Ordering::SeqCst);
    let report = sync_once(&config(&server.url, &mirror)).await.unwrap();
    assert_eq!(report.pulled, 0, "{report:?}");
    assert_eq!(
        server.tree_gets.load(Ordering::SeqCst),
        0,
        "a directory move must use the change feed"
    );
    assert_eq!(
        std::fs::read(mirror.join("renamed/c.txt")).unwrap(),
        b"new branch"
    );
    assert!(!mirror.join("newdir").exists());

    // A directory delete removes the mirrored subtree.
    let deleted = client
        .delete(format!("{}/dav/renamed", server.url))
        .basic_auth("alice", Some(PASS))
        .send()
        .await
        .unwrap();
    assert_eq!(deleted.status().as_u16(), 204);
    server.tree_gets.store(0, Ordering::SeqCst);
    let report = sync_once(&config(&server.url, &mirror)).await.unwrap();
    assert_eq!(report.removed_local, 1, "{report:?}");
    assert_eq!(
        server.tree_gets.load(Ordering::SeqCst),
        0,
        "a delete must use the change feed"
    );
    assert!(!mirror.join("renamed").exists());

    server.handle.abort();
}

#[tokio::test]
async fn local_rename_uses_server_move() {
    let server = start_server().await;
    let root = tempfile::tempdir().unwrap();
    let seed = root.path().join("seed");
    let mirror = root.path().join("mirror");
    std::fs::create_dir_all(&seed).unwrap();
    std::fs::create_dir_all(&mirror).unwrap();
    std::fs::write(seed.join("old.txt"), b"same content").unwrap();
    sync_once(&config(&server.url, &seed)).await.unwrap();
    sync_once(&config(&server.url, &mirror)).await.unwrap();

    std::fs::rename(seed.join("old.txt"), seed.join("new.txt")).unwrap();
    let report = sync_once(&config(&server.url, &seed)).await.unwrap();
    assert_eq!(report.moved, 1, "{report:?}");
    assert_eq!(report.pushed, 0, "{report:?}");
    assert_eq!(report.removed_remote, 0, "{report:?}");

    server.tree_gets.store(0, Ordering::SeqCst);
    let report = sync_once(&config(&server.url, &mirror)).await.unwrap();
    assert!(report.is_quiescent(), "{report:?}");
    assert_eq!(
        server.tree_gets.load(Ordering::SeqCst),
        0,
        "the mirror applies the move from the change feed"
    );
    assert!(!mirror.join("old.txt").exists());
    assert_eq!(
        std::fs::read(mirror.join("new.txt")).unwrap(),
        b"same content"
    );

    server.handle.abort();
}

#[tokio::test]
async fn local_directory_delete_uses_one_dav_delete() {
    let server = start_server().await;
    let root = tempfile::tempdir().unwrap();
    let seed = root.path().join("seed");
    let mirror = root.path().join("mirror");
    std::fs::create_dir_all(seed.join("sub")).unwrap();
    std::fs::create_dir_all(&mirror).unwrap();
    for index in 0..4 {
        std::fs::write(seed.join(format!("sub/file-{index}.txt")), b"x").unwrap();
    }
    sync_once(&config(&server.url, &seed)).await.unwrap();
    sync_once(&config(&server.url, &mirror)).await.unwrap();

    std::fs::remove_dir_all(seed.join("sub")).unwrap();
    server.dav_deletes.store(0, Ordering::SeqCst);
    let report = sync_once(&config(&server.url, &seed)).await.unwrap();
    assert_eq!(report.removed_remote, 4, "{report:?}");
    assert_eq!(
        server.dav_deletes.load(Ordering::SeqCst),
        1,
        "one DELETE for the whole directory"
    );

    server.handle.abort();
}

#[tokio::test]
async fn incremental_push_skips_unchanged_directories() {
    let server = start_server().await;
    let root = tempfile::tempdir().unwrap();
    let seed = root.path().join("seed");
    std::fs::create_dir_all(seed.join("sub")).unwrap();
    std::fs::write(seed.join("sub/a.txt"), b"one").unwrap();
    std::fs::write(seed.join("sub/b.txt"), b"two").unwrap();
    sync_once(&config(&server.url, &seed)).await.unwrap();

    // Nothing changed: every directory is served from the mtime cache.
    let report = sync_once(&config(&server.url, &seed)).await.unwrap();
    assert_quiescent(&report);
    assert_eq!(report.dirs_walked, 0, "{report:?}");
    assert!(report.dirs_cached >= 2, "{report:?}");

    // A content edit in an unchanged directory is caught by the file stat.
    std::fs::write(seed.join("sub/a.txt"), b"one edited").unwrap();
    let report = sync_once(&config(&server.url, &seed)).await.unwrap();
    assert_eq!(report.pushed, 1, "{report:?}");
    assert_eq!(report.dirs_walked, 0, "{report:?}");

    // Adding a file changes the directory mtime and triggers one scan.
    std::fs::write(seed.join("sub/new.txt"), b"three").unwrap();
    let report = sync_once(&config(&server.url, &seed)).await.unwrap();
    assert_eq!(report.pushed, 1, "{report:?}");
    assert_eq!(report.dirs_walked, 1, "{report:?}");

    server.handle.abort();
}

#[tokio::test]
async fn pulls_delta_chunks_from_the_cache() {
    let server = start_server().await;
    let root = tempfile::tempdir().unwrap();
    let seed = root.path().join("seed");
    let mirror = root.path().join("mirror");
    std::fs::create_dir_all(&seed).unwrap();
    std::fs::create_dir_all(&mirror).unwrap();

    // A 6 MiB file, then a small edit near the front.
    let mut data = pseudorandom(6 * 1024 * 1024, 7);
    std::fs::write(seed.join("big.bin"), &data).unwrap();
    sync_once(&config(&server.url, &seed)).await.unwrap();
    let report = sync_once(&config(&server.url, &mirror)).await.unwrap();
    assert_eq!(report.pulled, 1);

    data[0] ^= 0xff;
    std::fs::write(seed.join("big.bin"), &data).unwrap();
    sync_once(&config(&server.url, &seed)).await.unwrap();
    let report = sync_once(&config(&server.url, &mirror)).await.unwrap();
    assert_eq!(report.pulled, 1);
    assert_eq!(std::fs::read(mirror.join("big.bin")).unwrap(), data);

    // The chunk cache was populated and is reused (it holds many chunks).
    let cache = mirror.join(".kolimi/chunks");
    let mut cached = 0;
    for entry in walkdir(&cache) {
        if entry.is_file() {
            cached += 1;
        }
    }
    assert!(cached > 2, "expected cached chunks, found {cached}");

    server.handle.abort();
}

#[tokio::test]
async fn push_uploads_only_new_chunks() {
    let server = start_server().await;
    let root = tempfile::tempdir().unwrap();
    let local = root.path().join("seed");
    std::fs::create_dir_all(&local).unwrap();

    // A multi-chunk file: the first push uploads every chunk.
    let mut data = pseudorandom(6 * 1024 * 1024, 11);
    std::fs::write(local.join("big.bin"), &data).unwrap();
    sync_once(&config(&server.url, &local)).await.unwrap();
    let first = server.chunk_puts.load(Ordering::SeqCst);
    assert!(first > 2, "expected several chunk uploads, got {first}");

    // A one-byte change at the very front only rewrites the first chunk; the
    // rest are already on the server and must not be re-uploaded.
    data[0] ^= 0xff;
    std::fs::write(local.join("big.bin"), &data).unwrap();
    sync_once(&config(&server.url, &local)).await.unwrap();
    let second = server.chunk_puts.load(Ordering::SeqCst) - first;
    assert!(
        second < first,
        "delta push re-uploaded too many chunks ({second} of {first})"
    );

    server.handle.abort();
}

#[tokio::test]
async fn bearer_token_authenticates_sync() {
    let server = start_server().await;

    // Log in over HTTP to obtain a session token (the mobile flow: password +
    // TOTP once, then sync with the token).
    let response = reqwest::Client::new()
        .post(format!("{}/api/session", server.url))
        .json(&serde_json::json!({ "username": "alice", "password": PASS }))
        .send()
        .await
        .unwrap();
    assert!(response.status().is_success(), "login failed");
    let token = response
        .headers()
        .get_all(reqwest::header::SET_COOKIE)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .find_map(|cookie| {
            cookie
                .strip_prefix("kolimi_session=")
                .map(|rest| rest.split(';').next().unwrap_or_default().to_string())
        })
        .expect("session cookie");

    let root = tempfile::tempdir().unwrap();
    let local = root.path().join("seed");
    std::fs::create_dir_all(&local).unwrap();
    std::fs::write(local.join("a.txt"), b"token sync").unwrap();

    let mut cfg = config(&server.url, &local);
    cfg.password = String::new();
    cfg.token = Some(token);
    let report = sync_once(&cfg).await.unwrap();
    assert_eq!(report.pushed, 1);

    server.handle.abort();
}

#[tokio::test]
async fn incremental_sync_persists_encrypted_dirs_and_propagates_local_delete() {
    let server = start_server().await;
    let root = tempfile::tempdir().unwrap();
    let local = root.path().join("sync");
    std::fs::create_dir_all(local.join("Secret")).unwrap();

    // Configure E2EE keyring on server and mark /Secret encrypted on the
    // server only (no local `encrypted_roots` fallback).
    let (keyring, _) = kolimi_sync::create_keyring_with_params(
        "e2ee passphrase 123",
        &kolimi_crypto::Argon2Params {
            m_cost: 1024,
            t_cost: 1,
            p_cost: 1,
        },
    )
    .unwrap();
    let mut cfg = config(&server.url, &local);
    cfg.e2ee = Some(kolimi_sync::E2eeOptions {
        passphrase: Some("e2ee passphrase 123".to_string()),
        recovery_code: None,
        prf_secret: None,
        encrypted_roots: Vec::new(),
        mls: false,
    });
    kolimi_sync::upload_keyring(&cfg, &keyring).await.unwrap();

    let client = reqwest::Client::new();
    let mkcol = client
        .request(
            reqwest::Method::from_bytes(b"MKCOL").unwrap(),
            format!("{}/dav/Secret", server.url),
        )
        .basic_auth("alice", Some(PASS))
        .send()
        .await
        .unwrap();
    assert_eq!(mkcol.status(), reqwest::StatusCode::CREATED);
    let enc = client
        .post(format!("{}/api/files/encrypt", server.url))
        .basic_auth("alice", Some(PASS))
        .json(&serde_json::json!({ "path": "/Secret", "encrypted": true }))
        .send()
        .await
        .unwrap();
    assert_eq!(enc.status(), reqwest::StatusCode::OK);

    std::fs::write(local.join("Secret/one.txt"), b"first secret").unwrap();
    sync_once(&cfg).await.unwrap();

    // Second file created locally: next pass must run incrementally (no tree
    // walk), still encrypt Secret/two.txt from persisted encrypted_dirs.
    let trees_before = server.tree_gets.load(Ordering::SeqCst);
    std::fs::write(local.join("Secret/two.txt"), b"second secret").unwrap();
    sync_once(&cfg).await.unwrap();
    assert_eq!(
        server.tree_gets.load(Ordering::SeqCst),
        trees_before,
        "second pass should stay incremental"
    );

    // Server must have received an encoded/encrypted node, never plaintext
    // `two.txt`.
    let dav_plain = client
        .get(format!("{}/dav/Secret/two.txt", server.url))
        .basic_auth("alice", Some(PASS))
        .send()
        .await
        .unwrap();
    assert_eq!(dav_plain.status(), reqwest::StatusCode::NOT_FOUND);

    let listing: serde_json::Value = client
        .get(format!("{}/api/browse?path=%2FSecret", server.url))
        .basic_auth("alice", Some(PASS))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let entries = listing["entries"].as_array().unwrap();
    assert_eq!(entries.len(), 2);
    assert!(entries.iter().all(|entry| entry["encrypted"] == true));
    assert!(
        entries.iter().all(|entry| entry["name"] != "two.txt"),
        "name must be encrypted on server: {entries:?}"
    );

    // Deleting the local file must delete the encoded remote node and not
    // resurrect on the following pass.
    std::fs::remove_file(local.join("Secret/two.txt")).unwrap();
    let deletes_before = server.dav_deletes.load(Ordering::SeqCst);
    sync_once(&cfg).await.unwrap();
    assert_eq!(
        server.dav_deletes.load(Ordering::SeqCst),
        deletes_before + 1
    );

    let after: serde_json::Value = client
        .get(format!("{}/api/browse?path=%2FSecret", server.url))
        .basic_auth("alice", Some(PASS))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(after["entries"].as_array().unwrap().len(), 1);

    sync_once(&cfg).await.unwrap();
    assert!(!local.join("Secret/two.txt").exists());

    server.handle.abort();
}

fn walkdir(root: &Path) -> Vec<std::path::PathBuf> {
    let mut out = Vec::new();
    if let Ok(entries) = std::fs::read_dir(root) {
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                out.extend(walkdir(&path));
            } else {
                out.push(path);
            }
        }
    }
    out
}
