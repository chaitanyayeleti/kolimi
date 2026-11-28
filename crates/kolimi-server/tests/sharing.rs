//! M3 integration tests: shares, groups, public links, and the
//! permission engine as seen over HTTP (WebDAV + JSON API).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use axum::{
    Router,
    body::Body,
    http::{HeaderMap, Request, StatusCode, header},
};
use base64::{Engine, engine::general_purpose::STANDARD};
use http_body_util::BodyExt;
use kolimi_auth::password::hash_password;
use kolimi_server::{AppState, build_app};
use serde_json::{Value, json};
use tower::ServiceExt;

const ALICE: &str = "alice";
const BOB: &str = "bob";
const CAROL: &str = "carol";
const PASS: &str = "test password 123";
const ORIGIN: &str = "http://localhost:8080";

struct TestServer {
    app: Router,
    state: AppState,
    _dir: tempfile::TempDir,
}

async fn setup() -> TestServer {
    let dir = tempfile::tempdir().unwrap();
    let state = AppState::init(dir.path(), false, ORIGIN).await.unwrap();
    for user in [ALICE, BOB, CAROL] {
        state
            .db
            .create_user(user, &hash_password(PASS).unwrap())
            .await
            .unwrap();
    }
    let app = build_app(state.clone());
    TestServer {
        app,
        state,
        _dir: dir,
    }
}

fn basic(username: &str) -> String {
    format!("Basic {}", STANDARD.encode(format!("{username}:{PASS}")))
}

fn request(method: &str, uri: &str, username: &str, body: Option<&[u8]>) -> Request<Body> {
    let mut builder = Request::builder()
        .method(method)
        .uri(uri)
        .header(header::AUTHORIZATION, basic(username));
    if body.is_some() {
        builder = builder.header(header::CONTENT_TYPE, "application/octet-stream");
    }
    builder
        .body(Body::from(body.unwrap_or_default().to_vec()))
        .unwrap()
}

fn json_request(method: &str, uri: &str, username: &str, value: &Value) -> Request<Body> {
    Request::builder()
        .method(method)
        .uri(uri)
        .header(header::AUTHORIZATION, basic(username))
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(value.to_string()))
        .unwrap()
}

async fn send(app: &Router, request: Request<Body>) -> (StatusCode, HeaderMap, Vec<u8>) {
    let response = app.clone().oneshot(request).await.unwrap();
    let status = response.status();
    let headers = response.headers().clone();
    let body = response
        .into_body()
        .collect()
        .await
        .unwrap()
        .to_bytes()
        .to_vec();
    (status, headers, body)
}

fn json_body(body: &[u8]) -> Value {
    serde_json::from_slice(body).unwrap()
}

async fn mkdir(server: &TestServer, username: &str, path: &str) {
    let (status, _, _) = send(&server.app, request("MKCOL", path, username, None)).await;
    assert_eq!(status, StatusCode::CREATED, "mkdir {path}");
}

async fn upload(server: &TestServer, username: &str, path: &str, data: &[u8]) -> StatusCode {
    send(&server.app, request("PUT", path, username, Some(data)))
        .await
        .0
}

async fn share(
    server: &TestServer,
    username: &str,
    path: &str,
    kind: &str,
    recipient: Option<&str>,
    permission: &str,
) -> (StatusCode, Value) {
    let mut payload = json!({ "path": path, "kind": kind, "permission": permission });
    if let Some(recipient) = recipient {
        payload["recipient"] = json!(recipient);
    }
    let (status, _, body) = send(
        &server.app,
        json_request("POST", "/api/shares", username, &payload),
    )
    .await;
    (status, json_body(&body))
}

#[tokio::test]
async fn user_share_lifecycle_over_http() {
    let server = setup().await;
    mkdir(&server, ALICE, "/dav/docs").await;
    assert_eq!(
        upload(&server, ALICE, "/dav/docs/a.txt", b"hello bob").await,
        StatusCode::CREATED
    );

    // Share, duplicate rejected.
    let (status, body) = share(&server, ALICE, "/docs", "user", Some(BOB), "read").await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    assert_eq!(body["kind"], "user");
    assert_eq!(body["recipient"], BOB);
    assert_eq!(body["path"], "/docs");
    let share_id = body["id"].as_i64().unwrap();
    let (status, _) = share(&server, ALICE, "/docs", "user", Some(BOB), "read").await;
    assert_eq!(status, StatusCode::CONFLICT);

    // Alice sees the share on the node.
    let (status, _, body) = send(
        &server.app,
        request("GET", "/api/shares?path=/docs", ALICE, None),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(json_body(&body)["shares"].as_array().unwrap().len(), 1);

    // The owned list preloads path, recipient, and kind.
    let (status, _, body) = send(
        &server.app,
        request("GET", "/api/shares/owned", ALICE, None),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let owned = json_body(&body);
    let entry = &owned["shares"].as_array().unwrap()[0];
    assert_eq!(entry["path"], "/docs");
    assert_eq!(entry["name"], "docs");
    assert_eq!(entry["recipient"], BOB);
    assert_eq!(entry["is_dir"], true);
    assert_eq!(entry["missing"], false);
    assert_eq!(entry["encrypted"], false);

    // Bob sees the mount.
    let (status, _, body) = send(
        &server.app,
        request("GET", "/api/shares/received", BOB, None),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let mounts = json_body(&body);
    assert_eq!(mounts["mounts"][0]["owner"], ALICE);
    assert_eq!(mounts["mounts"][0]["mount"], "/Shared with me/docs");
    assert_eq!(mounts["mounts"][0]["permission"], "read");

    // Read through WebDAV works; write is forbidden.
    let (status, _, body) = send(
        &server.app,
        request("GET", "/dav/Shared%20with%20me/docs/a.txt", BOB, None),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, b"hello bob");
    assert_eq!(
        upload(
            &server,
            BOB,
            "/dav/Shared%20with%20me/docs/new.txt",
            b"nope"
        )
        .await,
        StatusCode::FORBIDDEN
    );
    // The mount root cannot be deleted by the recipient.
    let (status, _, _) = send(
        &server.app,
        request("DELETE", "/dav/Shared%20with%20me/docs", BOB, None),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // PROPFIND on the virtual root lists the mount.
    let (status, _, body) = send(
        &server.app,
        Request::builder()
            .method("PROPFIND")
            .uri("/dav/Shared%20with%20me")
            .header(header::AUTHORIZATION, basic(BOB))
            .header("depth", "1")
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::MULTI_STATUS);
    let xml = String::from_utf8_lossy(&body);
    assert!(xml.contains("/dav/Shared%20with%20me/docs"), "{xml}");

    // Revocation is immediate.
    let (status, _, _) = send(
        &server.app,
        request("DELETE", &format!("/api/shares/{share_id}"), ALICE, None),
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let (status, _, _) = send(
        &server.app,
        request("GET", "/dav/Shared%20with%20me/docs/a.txt", BOB, None),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn write_share_and_group_membership() {
    let server = setup().await;
    mkdir(&server, ALICE, "/dav/proj").await;
    assert_eq!(
        upload(&server, ALICE, "/dav/proj/notes.txt", b"v1").await,
        StatusCode::CREATED
    );
    let group = server.state.db.create_group("team").await.unwrap();
    let bob = server.state.db.find_user(BOB).await.unwrap().unwrap();
    server
        .state
        .db
        .add_group_member(group.id, bob.id)
        .await
        .unwrap();

    let (status, body) = share(&server, ALICE, "/proj", "group", Some("team"), "write").await;
    assert_eq!(status, StatusCode::CREATED, "{body}");

    // A member can create and overwrite inside the mount.
    assert_eq!(
        upload(
            &server,
            BOB,
            "/dav/Shared%20with%20me/proj/sub.txt",
            b"made by bob"
        )
        .await,
        StatusCode::CREATED
    );
    assert_eq!(
        upload(
            &server,
            BOB,
            "/dav/Shared%20with%20me/proj/notes.txt",
            b"v2"
        )
        .await,
        StatusCode::NO_CONTENT
    );
    // Alice sees both changes in her tree and version history.
    let (status, _, body) = send(
        &server.app,
        request("GET", "/dav/proj/sub.txt", ALICE, None),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, b"made by bob");
    let (status, _, body) = send(
        &server.app,
        request("GET", "/dav/proj/notes.txt", ALICE, None),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, b"v2");

    // Non-members see nothing.
    let (status, _, body) = send(
        &server.app,
        request("GET", "/api/shares/received", CAROL, None),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(json_body(&body)["mounts"].as_array().unwrap().is_empty());

    // A member can remove the group share from their own view.
    let share_id = body_share_id(&server, ALICE, "/proj").await;
    let (status, _, _) = send(
        &server.app,
        request("DELETE", &format!("/api/shares/{share_id}"), BOB, None),
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let (_, _, body) = send(
        &server.app,
        request("GET", "/api/shares/received", BOB, None),
    )
    .await;
    assert!(json_body(&body)["mounts"].as_array().unwrap().is_empty());

    // Non-recipients cannot revoke shares, and the status does not reveal
    // whether the share id exists.
    let (status, _) = share(&server, ALICE, "/proj", "user", Some(CAROL), "read").await;
    assert_eq!(status, StatusCode::CREATED);
    let share_id = body_share_id(&server, ALICE, "/proj").await;
    let (status, _, _) = send(
        &server.app,
        request("DELETE", &format!("/api/shares/{share_id}"), BOB, None),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

async fn body_share_id(server: &TestServer, owner: &str, path: &str) -> i64 {
    let (_, _, body) = send(
        &server.app,
        request("GET", &format!("/api/shares?path={path}"), owner, None),
    )
    .await;
    json_body(&body)["shares"][0]["id"].as_i64().unwrap()
}

#[tokio::test]
async fn link_share_password_expiry_and_revocation() {
    let server = setup().await;
    mkdir(&server, ALICE, "/dav/pub").await;
    assert_eq!(
        upload(&server, ALICE, "/dav/pub/report.txt", b"public data").await,
        StatusCode::CREATED
    );

    // Password omitted: one is generated and returned once.
    let (status, body) = share(&server, ALICE, "/pub/report.txt", "link", None, "read").await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    let generated = body["password"].as_str().unwrap();
    assert_eq!(generated.len(), 12);
    let token = body["token"].as_str().unwrap().to_string();
    let share_id = body["id"].as_i64().unwrap();
    assert_eq!(body["url"], format!("/s/{token}"));
    assert!(body["expires_at"].as_i64().unwrap() > kolimi_db::now_millis());

    // Locked: metadata and download require the password.
    let (status, _, body) = send(
        &server.app,
        request("GET", &format!("/public/{token}"), BOB, None),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(json_body(&body)["password_required"], true);

    // Rotate to a known password.
    let (status, _, _) = send(
        &server.app,
        json_request(
            "PATCH",
            &format!("/api/shares/{share_id}"),
            ALICE,
            &json!({ "password": "knownpass1" }),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    // Wrong password is rejected; correct password unlocks.
    let (status, _, _) = send(
        &server.app,
        Request::builder()
            .method("POST")
            .uri(format!("/public/{token}/unlock"))
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(json!({ "password": "wrong" }).to_string()))
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let (status, headers, _) = send(
        &server.app,
        Request::builder()
            .method("POST")
            .uri(format!("/public/{token}/unlock"))
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(json!({ "password": "knownpass1" }).to_string()))
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let cookie = headers
        .get(header::SET_COOKIE)
        .unwrap()
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_string();
    assert!(cookie.starts_with(&format!("kolimi_link_{share_id}=")));

    let (status, headers, body) = send(
        &server.app,
        Request::builder()
            .method("GET")
            .uri(format!("/public/{token}"))
            .header(header::COOKIE, &cookie)
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(json_body(&body)["name"], "report.txt");
    assert_eq!(headers.get(header::CACHE_CONTROL).unwrap(), "no-store");

    let (status, headers, body) = send(
        &server.app,
        Request::builder()
            .method("GET")
            .uri(format!("/public/{token}/download"))
            .header(header::COOKIE, &cookie)
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, b"public data");
    assert_eq!(headers.get(header::CACHE_CONTROL).unwrap(), "no-store");
    // No cookie: locked again.
    let (status, _, _) = send(
        &server.app,
        request("GET", &format!("/public/{token}/download"), BOB, None),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    // Clearing the password opens the link.
    let (status, _, _) = send(
        &server.app,
        json_request(
            "PATCH",
            &format!("/api/shares/{share_id}"),
            ALICE,
            &json!({ "password": "" }),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (status, _, body) = send(
        &server.app,
        request("GET", &format!("/public/{token}"), BOB, None),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(json_body(&body)["size"], 11);

    // Expiry: force the timestamp into the past.
    server
        .state
        .db
        .update_share_expiry(share_id, Some(kolimi_db::now_millis() - 1))
        .await
        .unwrap();
    let (status, _, _) = send(
        &server.app,
        request("GET", &format!("/public/{token}"), BOB, None),
    )
    .await;
    assert_eq!(status, StatusCode::GONE);

    // Revocation.
    server
        .state
        .db
        .update_share_expiry(share_id, None)
        .await
        .unwrap();
    let (status, _, _) = send(
        &server.app,
        request("DELETE", &format!("/api/shares/{share_id}"), ALICE, None),
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let (status, _, _) = send(
        &server.app,
        request("GET", &format!("/public/{token}"), BOB, None),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn link_unlock_is_rate_limited() {
    let server = setup().await;
    assert_eq!(
        upload(&server, ALICE, "/dav/secret.txt", b"s").await,
        StatusCode::CREATED
    );
    let (_, body) = share(&server, ALICE, "/secret.txt", "link", None, "read").await;
    let token = body["token"].as_str().unwrap().to_string();
    let share_id = body["id"].as_i64().unwrap();
    send(
        &server.app,
        json_request(
            "PATCH",
            &format!("/api/shares/{share_id}"),
            ALICE,
            &json!({ "password": "hunter2pass" }),
        ),
    )
    .await;

    for _ in 0..5 {
        let (status, _, _) = send(
            &server.app,
            Request::builder()
                .method("POST")
                .uri(format!("/public/{token}/unlock"))
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(json!({ "password": "wrong" }).to_string()))
                .unwrap(),
        )
        .await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
    }
    let (status, _, _) = send(
        &server.app,
        Request::builder()
            .method("POST")
            .uri(format!("/public/{token}/unlock"))
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(json!({ "password": "hunter2pass" }).to_string()))
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
}

#[tokio::test]
async fn link_folder_listing_and_traversal_rejected() {
    let server = setup().await;
    mkdir(&server, ALICE, "/dav/folder").await;
    assert_eq!(
        upload(&server, ALICE, "/dav/folder/one.txt", b"1").await,
        StatusCode::CREATED
    );
    assert_eq!(
        upload(&server, ALICE, "/dav/folder/two.txt", b"2").await,
        StatusCode::CREATED
    );
    let (status, body) = share(&server, ALICE, "/folder", "link", None, "read").await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    let token = body["token"].as_str().unwrap().to_string();
    let share_id = body["id"].as_i64().unwrap();
    send(
        &server.app,
        json_request(
            "PATCH",
            &format!("/api/shares/{share_id}"),
            ALICE,
            &json!({ "password": "" }),
        ),
    )
    .await;

    let (status, _, body) = send(
        &server.app,
        request("GET", &format!("/public/{token}"), BOB, None),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let meta = json_body(&body);
    assert_eq!(meta["kind"], "dir");
    assert_eq!(meta["entries"].as_array().unwrap().len(), 2);

    let (status, _, body) = send(
        &server.app,
        request("GET", &format!("/public/{token}/list"), BOB, None),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(json_body(&body)["entries"].as_array().unwrap().len(), 2);

    let (status, _, body) = send(
        &server.app,
        request(
            "GET",
            &format!("/public/{token}/download/one.txt"),
            BOB,
            None,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, b"1");

    // Traversal and unknown paths are rejected.
    let (status, _, _) = send(
        &server.app,
        request(
            "GET",
            &format!("/public/{token}/download/..%2Fsecret.txt"),
            BOB,
            None,
        ),
    )
    .await;
    assert!(status == StatusCode::BAD_REQUEST || status == StatusCode::NOT_FOUND);
    let (status, _, _) = send(
        &server.app,
        request(
            "GET",
            &format!("/public/{token}/download/nope.txt"),
            BOB,
            None,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn browse_merges_mounts_and_reports_permissions() {
    let server = setup().await;
    mkdir(&server, ALICE, "/dav/docs").await;
    assert_eq!(
        upload(&server, ALICE, "/dav/docs/a.txt", b"a").await,
        StatusCode::CREATED
    );
    let (status, _) = share(&server, ALICE, "/docs", "user", Some(BOB), "read").await;
    assert_eq!(status, StatusCode::CREATED);

    let (status, _, body) =
        send(&server.app, request("GET", "/api/browse?path=/", BOB, None)).await;
    assert_eq!(status, StatusCode::OK);
    let root = json_body(&body);
    let entries = root["entries"].as_array().unwrap();
    // Bob's own default folders (Photos/Videos/Images/Vault) come first;
    // the received share is the one flagged `shared`.
    let received: Vec<&Value> = entries
        .iter()
        .filter(|entry| entry["shared"].as_bool() == Some(true))
        .collect();
    assert_eq!(received.len(), 1, "{root}");
    let entries = received;
    assert_eq!(entries[0]["shared"], true);
    assert_eq!(entries[0]["owner"], ALICE);
    assert_eq!(entries[0]["permission"], "read");

    let (status, _, body) = send(
        &server.app,
        request("GET", "/api/browse?path=/Shared%20with%20me", BOB, None),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let virtual_root = json_body(&body);
    assert_eq!(virtual_root["entries"].as_array().unwrap().len(), 1);
    assert_eq!(virtual_root["parent"], "/");

    let (status, _, body) = send(
        &server.app,
        request(
            "GET",
            "/api/browse?path=/Shared%20with%20me/docs",
            BOB,
            None,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let listing = json_body(&body);
    assert_eq!(listing["entries"][0]["name"], "a.txt");
    assert_eq!(listing["entries"][0]["shared"], true);
    assert_eq!(listing["parent"], "/Shared with me");
}

#[tokio::test]
async fn cross_owner_moves_are_rejected_over_dav() {
    let server = setup().await;
    mkdir(&server, ALICE, "/dav/docs").await;
    assert_eq!(
        upload(&server, ALICE, "/dav/docs/a.txt", b"a").await,
        StatusCode::CREATED
    );
    let (status, _) = share(&server, ALICE, "/docs", "user", Some(BOB), "write").await;
    assert_eq!(status, StatusCode::CREATED);

    let (status, _, _) = send(
        &server.app,
        Request::builder()
            .method("MOVE")
            .uri("/dav/Shared%20with%20me/docs/a.txt")
            .header(header::AUTHORIZATION, basic(BOB))
            .header("destination", "/dav/stolen.txt")
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);
    // Same-owner MOVE inside the share works.
    let (status, _, _) = send(
        &server.app,
        Request::builder()
            .method("MOVE")
            .uri("/dav/Shared%20with%20me/docs/a.txt")
            .header(header::AUTHORIZATION, basic(BOB))
            .header("destination", "/dav/Shared%20with%20me/docs/b.txt")
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
}

#[tokio::test]
async fn sharing_requires_ownership_and_non_root() {
    let server = setup().await;
    mkdir(&server, ALICE, "/dav/docs").await;
    assert_eq!(
        upload(&server, ALICE, "/dav/docs/a.txt", b"a").await,
        StatusCode::CREATED
    );
    // Bob cannot see or share Alice's path.
    let (status, _) = share(&server, BOB, "/docs", "user", Some(CAROL), "read").await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    // The root cannot be shared.
    let (status, _) = share(&server, ALICE, "/", "user", Some(BOB), "read").await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    // Unknown recipients are rejected.
    let (status, _) = share(&server, ALICE, "/docs", "user", Some("nobody"), "read").await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let (status, _) = share(&server, ALICE, "/docs", "group", Some("nogroup"), "read").await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    // Sharing with yourself is rejected.
    let (status, _) = share(&server, ALICE, "/docs", "user", Some(ALICE), "read").await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    // Upload-only links are allowed on a plaintext folder.
    let (status, body) = share(&server, ALICE, "/docs", "link", None, "write").await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    assert_eq!(body["upload_only"], true);
    // Sharing a trashed node is rejected.
    let (status, _, _) = send(
        &server.app,
        request("DELETE", "/dav/docs/a.txt", ALICE, None),
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let (status, _) = share(&server, ALICE, "/docs/a.txt", "user", Some(BOB), "read").await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn write_recipient_cannot_change_folder_encryption() {
    let server = setup().await;
    mkdir(&server, ALICE, "/dav/vault").await;
    let (status, _, body) = send(
        &server.app,
        json_request(
            "POST",
            "/api/files/encrypt",
            ALICE,
            &json!({ "path": "/vault", "encrypted": true }),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{:?}", json_body(&body));

    let (status, _) = share(&server, ALICE, "/vault", "user", Some(BOB), "write").await;
    assert_eq!(status, StatusCode::CREATED);

    // A write recipient must not be able to downgrade the owner's folder.
    let (status, _, _) = send(
        &server.app,
        json_request(
            "POST",
            "/api/files/encrypt",
            BOB,
            &json!({ "path": "/Shared with me/vault", "encrypted": false }),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    let (status, _, body) = send(
        &server.app,
        request("GET", "/api/files/info?path=/vault", ALICE, None),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(json_body(&body)["encrypted"], true);
}

#[tokio::test]
async fn upload_only_links_accept_files_without_listing_or_overwrite() {
    let server = setup().await;
    mkdir(&server, ALICE, "/dav/drop").await;
    let (status, _, body) = send(
        &server.app,
        json_request(
            "POST",
            "/api/shares",
            ALICE,
            &json!({
                "path": "/drop",
                "kind": "link",
                "permission": "write",
                "password": "",
                "expires_in_secs": 0,
                "max_files": 2,
                "max_bytes": 1024
            }),
        ),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::CREATED,
        "{}",
        String::from_utf8_lossy(&body)
    );
    let created = json_body(&body);
    assert_eq!(created["upload_only"], true);
    assert_eq!(created["permission"], "write");
    let url = created["url"].as_str().unwrap().to_string();
    let token = url.trim_start_matches("/s/").to_string();

    // Metadata reveals the limits but never the folder contents.
    let (status, _, body) = send(
        &server.app,
        request("GET", &format!("/public/{token}"), BOB, None),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let meta = json_body(&body);
    assert_eq!(meta["upload_only"], true);
    assert_eq!(meta["max_files"], 2);
    assert_eq!(meta["entries"].as_array().unwrap().len(), 0);

    // Two uploads succeed; the second colliding name gets a suffix.
    let upload = |name: &str, data: &[u8]| {
        Request::builder()
            .method("PUT")
            .uri(format!("/public/{token}/upload?name={name}"))
            .header(header::CONTENT_LENGTH, data.len().to_string())
            .body(Body::from(data.to_vec()))
            .unwrap()
    };
    let (status, _, body) = send(&server.app, upload("note.txt", b"hello")).await;
    assert_eq!(
        status,
        StatusCode::CREATED,
        "{}",
        String::from_utf8_lossy(&body)
    );
    let first = json_body(&body);
    assert_eq!(first["name"], "note.txt");

    let (status, _, body) = send(&server.app, upload("note.txt", b"again")).await;
    assert_eq!(
        status,
        StatusCode::CREATED,
        "{}",
        String::from_utf8_lossy(&body)
    );
    let second = json_body(&body);
    assert_eq!(second["name"], "note (2).txt");

    // The owner sees ordinary files in the chosen folder.
    let (status, _, body) = send(
        &server.app,
        request("GET", "/dav/drop/note.txt", ALICE, None),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, b"hello");
    let (status, _, body) = send(
        &server.app,
        request("GET", "/dav/drop/note%20%282%29.txt", ALICE, None),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, b"again");

    // The third upload exceeds max_files.
    let (status, _, _) = send(&server.app, upload("third.txt", b"nope")).await;
    assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE);

    // Write links never list or download.
    let (status, _, _) = send(
        &server.app,
        request("GET", &format!("/public/{token}/list"), BOB, None),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, _, _) = send(
        &server.app,
        request("GET", &format!("/public/{token}/download"), BOB, None),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // Path traversal in the filename is rejected.
    let (status, _, _) = send(
        &server.app,
        Request::builder()
            .method("PUT")
            .uri(format!("/public/{token}/upload?name=..%2Fescape.txt"))
            .header(header::CONTENT_LENGTH, "5")
            .body(Body::from("hello"))
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn upload_only_links_reject_files_caps_and_encrypted_targets() {
    let server = setup().await;
    mkdir(&server, ALICE, "/dav/drop").await;
    assert_eq!(
        upload(&server, ALICE, "/dav/drop/plain.txt", b"plain").await,
        StatusCode::CREATED
    );

    // A write link cannot target a file.
    let (status, _) = share(&server, ALICE, "/drop/plain.txt", "link", None, "write").await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    // A write link cannot target an encrypted folder.
    mkdir(&server, ALICE, "/dav/vault").await;
    let alice = server.state.db.find_user(ALICE).await.unwrap().unwrap();
    let vault = server.state.vfs.resolve(alice.id, "/vault").await.unwrap();
    server
        .state
        .db
        .set_folder_encrypted(alice.id, vault.id, true)
        .await
        .unwrap();
    let (status, _) = share(&server, ALICE, "/vault", "link", None, "write").await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    // Byte caps are enforced too.
    let (status, _, body) = send(
        &server.app,
        json_request(
            "POST",
            "/api/shares",
            ALICE,
            &json!({
                "path": "/drop",
                "kind": "link",
                "permission": "write",
                "password": "",
                "expires_in_secs": 0,
                "max_files": 10,
                "max_bytes": 8
            }),
        ),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::CREATED,
        "{}",
        String::from_utf8_lossy(&body)
    );
    let token = json_body(&body)["url"]
        .as_str()
        .unwrap()
        .trim_start_matches("/s/")
        .to_string();
    let upload = |name: &str, data: &[u8]| {
        Request::builder()
            .method("PUT")
            .uri(format!("/public/{token}/upload?name={name}"))
            .header(header::CONTENT_LENGTH, data.len().to_string())
            .body(Body::from(data.to_vec()))
            .unwrap()
    };
    let (status, _, _) = send(&server.app, upload("a.txt", b"12345")).await;
    assert_eq!(status, StatusCode::CREATED);
    let (status, _, _) = send(&server.app, upload("b.txt", b"67890")).await;
    assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE);
}

#[tokio::test]
async fn browse_pages_large_directories_without_duplicates() {
    let server = setup().await;
    mkdir(&server, ALICE, "/dav/big").await;
    let alice = server.state.db.find_user(ALICE).await.unwrap().unwrap();
    let big = server.state.vfs.resolve(alice.id, "/big").await.unwrap();
    let now = kolimi_db::now_millis();
    for index in 0..250 {
        server
            .state
            .db
            .insert_node(
                alice.id,
                Some(big.id),
                &format!("file-{index:04}.txt"),
                "file",
                None,
                1,
                now,
            )
            .await
            .unwrap();
    }

    let (status, _, body) = send(
        &server.app,
        request("GET", "/api/browse?path=/big&limit=100", ALICE, None),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let first = json_body(&body);
    let first_entries = first["entries"].as_array().unwrap();
    assert_eq!(first_entries.len(), 100);
    assert_eq!(first["has_more"], true);
    let cursor = first["next_cursor"].as_str().unwrap().to_string();
    assert_eq!(
        first_entries.last().unwrap()["name"].as_str().unwrap(),
        cursor
    );

    let (status, _, body) = send(
        &server.app,
        request(
            "GET",
            &format!("/api/browse?path=/big&limit=100&cursor={}", cursor),
            ALICE,
            None,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let second = json_body(&body);
    let second_entries = second["entries"].as_array().unwrap();
    assert_eq!(second_entries.len(), 100);
    assert_eq!(second["has_more"], true);
    let names: std::collections::HashSet<&str> = first_entries
        .iter()
        .chain(second_entries.iter())
        .filter_map(|entry| entry["name"].as_str())
        .collect();
    assert_eq!(names.len(), 200, "pages must not overlap");

    let cursor = second["next_cursor"].as_str().unwrap().to_string();
    let (status, _, body) = send(
        &server.app,
        request(
            "GET",
            &format!("/api/browse?path=/big&limit=100&cursor={}", cursor),
            ALICE,
            None,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let third = json_body(&body);
    assert_eq!(third["entries"].as_array().unwrap().len(), 50);
    assert_eq!(third["has_more"], false);
    assert_eq!(third["next_cursor"], Value::Null);
}

#[tokio::test]
async fn shareable_lists_users_and_groups() {
    let server = setup().await;
    server.state.db.create_group("team").await.unwrap();
    let (status, _, body) = send(&server.app, request("GET", "/api/shareable", BOB, None)).await;
    assert_eq!(status, StatusCode::OK);
    let shareable = json_body(&body);
    let users: Vec<&str> = shareable["users"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect();
    assert_eq!(users, vec![ALICE, CAROL]);
    assert_eq!(shareable["groups"][0], "team");
}

#[tokio::test]
async fn shared_encrypted_folder_blocks_webdav_put_copy_move_and_preview_and_marks_sync_trees() {
    let server = setup().await;
    mkdir(&server, ALICE, "/dav/EncVault").await;
    mkdir(&server, ALICE, "/dav/EncVault/sub").await;
    let (status, _, _) = send(
        &server.app,
        json_request(
            "POST",
            "/api/files/encrypt",
            ALICE,
            &json!({ "path": "/EncVault", "encrypted": true }),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    // Put a file directly under /EncVault/sub via chunk + manifest API so
    // /EncVault/sub/notes.txt exists inside an inherited encrypted folder.
    let data = b"ciphertext-blob";
    let hash = kolimi_chunk::Hash::of(data).to_hex();
    let (status, _, _) = send(
        &server.app,
        request("PUT", &format!("/api/chunks/{hash}"), ALICE, Some(data)),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let (status, _, _) = send(
        &server.app,
        json_request(
            "PUT",
            "/api/files?path=%2FEncVault%2Fsub%2Fnotes.txt",
            ALICE,
            &json!({
                "version": 1,
                "chunks": [{ "hash": hash, "len": data.len() }],
                "size": data.len(),
                "wrapped_key": STANDARD.encode(b"wrapped"),
            }),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    mkdir(&server, ALICE, "/dav/plain").await;
    assert_eq!(
        upload(&server, ALICE, "/dav/plain/a.txt", b"plaintext").await,
        StatusCode::CREATED
    );
    let (status, _) = share(&server, ALICE, "/EncVault", "user", Some(BOB), "write").await;
    assert_eq!(status, StatusCode::CREATED);
    let (status, _) = share(&server, ALICE, "/EncVault/sub", "user", Some(BOB), "write").await;
    assert_eq!(status, StatusCode::CREATED);
    let (status, _) = share(&server, ALICE, "/plain", "user", Some(BOB), "write").await;
    assert_eq!(status, StatusCode::CREATED);

    // WebDAV PUT into shared encrypted folder fails with 403.
    assert_eq!(
        upload(
            &server,
            BOB,
            "/dav/Shared%20with%20me/EncVault/plain.txt",
            b"bad"
        )
        .await,
        StatusCode::FORBIDDEN
    );

    // COPY and MOVE into own or shared encrypted folder fail with 403.
    for method in ["COPY", "MOVE"] {
        let (status, _, _) = send(
            &server.app,
            Request::builder()
                .method(method)
                .uri("/dav/plain/a.txt")
                .header(header::AUTHORIZATION, basic(ALICE))
                .header("destination", "/dav/EncVault/leak.txt")
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN);

        let (status, _, _) = send(
            &server.app,
            Request::builder()
                .method(method)
                .uri("/dav/Shared%20with%20me/plain/a.txt")
                .header(header::AUTHORIZATION, basic(BOB))
                .header("destination", "/dav/Shared%20with%20me/EncVault/leak.txt")
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN);
    }

    // Preview on shared encrypted folder contents must refuse (415).
    let (status, _, _) = send(
        &server.app,
        request(
            "GET",
            "/api/preview?path=%2FShared%20with%20me%2FEncVault%2Fsub%2Fnotes.txt&size=64",
            BOB,
            None,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::UNSUPPORTED_MEDIA_TYPE);

    // Browse and shared-tree reflect inherited encryption accurately.
    let (status, _, body) = send(
        &server.app,
        request("GET", "/api/browse?path=%2F", BOB, None),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let root_listing = json_body(&body);
    let shared_mounts = root_listing["entries"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|e| e["shared"] == true)
        .collect::<Vec<_>>();
    assert!(
        shared_mounts
            .iter()
            .any(|e| e["name"] == "sub" && e["encrypted"] == true),
        "shared subfolder under encrypted EncVault must report encrypted=true: {shared_mounts:?}"
    );

    let (status, _, body) = send(
        &server.app,
        request("GET", "/api/sync/shared-tree", BOB, None),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let tree = json_body(&body);
    let tree_entries = tree["entries"].as_array().unwrap();
    assert!(
        tree_entries
            .iter()
            .filter(|e| e["path"].as_str().is_some_and(|p| p.contains("notes.txt")))
            .all(|e| e["encrypted"] == true),
        "shared-tree entries under encrypted ancestors must report encrypted=true: {tree_entries:?}"
    );
}

#[tokio::test]
async fn password_change_revokes_existing_public_link_sessions() {
    let server = setup().await;
    mkdir(&server, ALICE, "/dav/pub").await;
    assert_eq!(
        upload(&server, ALICE, "/dav/pub/readme.txt", b"hello").await,
        StatusCode::CREATED
    );
    let (status, _, body) = send(
        &server.app,
        json_request(
            "POST",
            "/api/shares",
            ALICE,
            &json!({
                "path": "/pub",
                "kind": "link",
                "permission": "read",
                "password": "first-password-123",
            }),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{:?}", json_body(&body));
    let created = json_body(&body);
    let share_id = created["id"].as_i64().unwrap();
    let token = created["token"].as_str().unwrap().to_string();

    let (status, headers, _) = send(
        &server.app,
        Request::builder()
            .method("POST")
            .uri(format!("/public/{token}/unlock"))
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(
                json!({ "password": "first-password-123" }).to_string(),
            ))
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let link_cookie = headers
        .get_all(header::SET_COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .map(|s| s.split(';').next().unwrap_or("").to_string())
        .find(|s| s.starts_with(&format!("kolimi_link_{share_id}=")))
        .unwrap();

    // Active cookie can access the public listing before password rotation.
    let (status, _, _) = send(
        &server.app,
        Request::builder()
            .method("GET")
            .uri(format!("/public/{token}/list"))
            .header(header::COOKIE, &link_cookie)
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    // Owner updates link password; old unlock session must immediately fail.
    let (status, _, _) = send(
        &server.app,
        json_request(
            "PATCH",
            &format!("/api/shares/{share_id}"),
            ALICE,
            &json!({ "password": "second-password-456" }),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let (status, _, _) = send(
        &server.app,
        Request::builder()
            .method("GET")
            .uri(format!("/public/{token}/list"))
            .header(header::COOKIE, &link_cookie)
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn concurrent_public_drop_uploads_do_not_overwrite() {
    let server = setup().await;
    mkdir(&server, ALICE, "/dav/drop").await;
    let (status, _, body) = send(
        &server.app,
        json_request(
            "POST",
            "/api/shares",
            ALICE,
            &json!({
                "path": "/drop",
                "kind": "link",
                "permission": "write",
                "password": "",
                "max_files": 10,
                "max_bytes": 4096,
            }),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let token = json_body(&body)["token"].as_str().unwrap().to_string();

    let futures = (0..6).map(|i| {
        let app = server.app.clone();
        let token = token.clone();
        async move {
            let payload = format!("upload-{i}");
            let len = payload.len().to_string();
            send(
                &app,
                Request::builder()
                    .method("PUT")
                    .uri(format!("/public/{token}/upload?name=report.txt"))
                    .header(header::CONTENT_LENGTH, len)
                    .body(Body::from(payload))
                    .unwrap(),
            )
            .await
        }
    });
    let results = futures_util::future::join_all(futures).await;
    let mut names = std::collections::HashSet::new();
    for (status, _, body) in results {
        assert_eq!(
            status,
            StatusCode::CREATED,
            "{}",
            String::from_utf8_lossy(&body)
        );
        let uploaded = json_body(&body);
        names.insert(uploaded["name"].as_str().unwrap().to_string());
    }
    assert_eq!(names.len(), 6, "concurrent drops must get distinct names");

    let (status, _, body) = send(
        &server.app,
        request("GET", "/api/browse?path=%2Fdrop", ALICE, None),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(json_body(&body)["entries"].as_array().unwrap().len(), 6);
}

#[tokio::test]
async fn leaving_group_preserves_share_keys_when_direct_share_remains() {
    let server = setup().await;
    mkdir(&server, ALICE, "/dav/teamdoc").await;
    let alice = server.state.db.find_user(ALICE).await.unwrap().unwrap();
    let bob = server.state.db.find_user(BOB).await.unwrap().unwrap();
    let doc = server
        .state
        .vfs
        .resolve(alice.id, "/teamdoc")
        .await
        .unwrap();
    server
        .state
        .db
        .set_share_key(doc.id, bob.id, b"wrapped-for-bob")
        .await
        .unwrap();

    let group = server.state.db.create_group("Team").await.unwrap();
    server
        .state
        .db
        .add_group_member(group.id, bob.id)
        .await
        .unwrap();

    let (status, user_share) = share(&server, ALICE, "/teamdoc", "user", Some(BOB), "read").await;
    assert_eq!(status, StatusCode::CREATED);
    let user_share_id = user_share["id"].as_i64().unwrap();

    let (status, group_share) =
        share(&server, ALICE, "/teamdoc", "group", Some("Team"), "write").await;
    assert_eq!(status, StatusCode::CREATED);
    let group_share_id = group_share["id"].as_i64().unwrap();

    // Leaving the group share must preserve Bob's wrapped key while the direct
    // user share still exists.
    let (status, _, _) = send(
        &server.app,
        request(
            "DELETE",
            &format!("/api/shares/{group_share_id}"),
            BOB,
            None,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    assert!(
        server
            .state
            .db
            .share_key(doc.id, bob.id)
            .await
            .unwrap()
            .is_some()
    );

    // Deleting the group itself also preserves keys covered by other shares.
    server
        .state
        .db
        .add_group_member(group.id, bob.id)
        .await
        .unwrap();
    assert!(server.state.db.delete_group(group.id).await.unwrap());
    assert!(
        server
            .state
            .db
            .share_key(doc.id, bob.id)
            .await
            .unwrap()
            .is_some()
    );

    // Revoking the final direct share clears the key.
    let (status, _, _) = send(
        &server.app,
        request(
            "DELETE",
            &format!("/api/shares/{user_share_id}"),
            ALICE,
            None,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    assert!(
        server
            .state
            .db
            .share_key(doc.id, bob.id)
            .await
            .unwrap()
            .is_none()
    );
}
