//! Kolimi desktop sync core (alpha).
//!
//! Mirrors a local directory against a Kolimi server using the native
//! delta protocol (RFC 0002):
//!
//! - **pull**: server tree snapshot → manifests → only the chunks missing
//!   from the local cache are downloaded, then files are written
//!   atomically; remotely deleted files are removed locally
//! - **push**: changed local files are chunked client-side (FastCDC +
//!   BLAKE3, identical to the server), missing chunks are uploaded, and
//!   the manifest is committed with `if_content_id` conflict detection;
//!   conflicts keep the server version and preserve local edits as a
//!   `.conflict-<timestamp>` copy
//!
//! State lives in `<local>/.kolimi/state.json`; the chunk cache in
//! `<local>/.kolimi/chunks/` doubles as the delta base in both
//! directions. This is the core the desktop/mobile shells wrap; it is
//! intentionally one-shot (call it from a timer or file watcher).

pub mod mls;
pub mod mls_store;

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use base64::{Engine, engine::general_purpose::STANDARD};
use percent_encoding::{NON_ALPHANUMERIC, utf8_percent_encode};
use std::io::Write;

use kolimi_chunk::{ChunkRef, Hash, Manifest, chunker};
use kolimi_crypto::{
    Argon2Params, CryptoError, FileKey, Identity, Keyring, MasterKey, enrollment_code, fingerprint,
    generate_recovery_code, hex_decode, hex_encode, normalize_code, recovery_code_parse,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Local directory mirroring files shared with this user.
pub const SHARED_MOUNT: &str = "Shared with me";

/// Pluggable storage for enrolled-device private keys (a platform keystore
/// on mobile/desktop shells). Registered once at startup; when absent (or
/// when its methods fail) the `keystore` feature/fallback file is used.
pub trait DeviceKeyStore: Send + Sync {
    /// Stores `secret` under `alias`; true when stored durably.
    fn put(&self, alias: &str, secret: &str) -> bool;
    /// Reads the secret stored under `alias`.
    fn get(&self, alias: &str) -> Option<String>;
    /// Removes the secret stored under `alias` (best effort).
    fn remove(&self, alias: &str);
}

static DEVICE_KEY_STORE: std::sync::OnceLock<std::sync::Arc<dyn DeviceKeyStore>> =
    std::sync::OnceLock::new();

/// Registers the process-wide device key store. Returns false if one was
/// already registered.
pub fn set_device_key_store(store: std::sync::Arc<dyn DeviceKeyStore>) -> bool {
    DEVICE_KEY_STORE.set(store).is_ok()
}

fn ensure_tls_provider() {
    static ONCE: std::sync::OnceLock<()> = std::sync::OnceLock::new();
    ONCE.get_or_init(|| {
        #[allow(deprecated)]
        let provider = rustls::crypto::ring::default_provider();
        let _ = provider.install_default();
    });
}

fn http_client_builder() -> Result<reqwest::ClientBuilder, SyncError> {
    ensure_tls_provider();
    let builder = reqwest::Client::builder();
    #[cfg(target_os = "android")]
    {
        #[allow(deprecated)]
        let provider = std::sync::Arc::new(rustls::crypto::ring::default_provider());
        let roots = rustls::RootCertStore {
            roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
        };
        let config = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|error| SyncError::E2ee(format!("TLS setup failed: {error}")))?
            .with_root_certificates(roots)
            .with_no_client_auth();
        Ok(builder.use_preconfigured_tls(config))
    }
    #[cfg(not(target_os = "android"))]
    {
        Ok(builder)
    }
}

/// Configuration for one sync root.
#[derive(Clone)]
pub struct SyncConfig {
    /// Base URL, e.g. `https://cloud.example.com`.
    pub server: String,
    /// Username (HTTP Basic, and the account identity for shares).
    pub username: String,
    /// Password for HTTP Basic authentication (empty when `token` is set).
    pub password: String,
    /// Bearer token (mobile session/API token). When set, requests use
    /// `Authorization: Bearer <token>` instead of HTTP Basic — so the app can
    /// authenticate without retaining the password (and honors TOTP).
    pub token: Option<String>,
    /// Local directory to mirror.
    pub local_dir: PathBuf,
    /// End-to-end encryption settings (RFC 0007); `None` syncs plaintext.
    pub e2ee: Option<E2eeOptions>,
}

impl std::fmt::Debug for SyncConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Never print the basic-auth password or bearer token.
        f.debug_struct("SyncConfig")
            .field("server", &self.server)
            .field("username", &self.username)
            .field("password", &"[redacted]")
            .field("token", &self.token.as_ref().map(|_| "[redacted]"))
            .field("local_dir", &self.local_dir)
            .field("e2ee", &self.e2ee)
            .finish()
    }
}

/// E2EE settings for a sync root.
#[derive(Clone)]
pub struct E2eeOptions {
    /// Passphrase used to unlock the master key.
    pub passphrase: Option<String>,
    /// Recovery code (alternative unlock path).
    pub recovery_code: Option<String>,
    /// WebAuthn PRF output (32 bytes) for passkey unlock; platform shells
    /// obtain it from the authenticator and pass it here (RFC 0007).
    pub prf_secret: Option<Vec<u8>>,
    /// Relative paths whose files are encrypted end-to-end.
    pub encrypted_roots: Vec<String>,
    /// Opt in to MLS group shares (RFC 9420): shared folders carry an
    /// epoch-bound keyring, and write recipients can add files. Off by
    /// default until the external review is complete.
    pub mls: bool,
}

impl std::fmt::Debug for E2eeOptions {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Never print unlock material.
        f.debug_struct("E2eeOptions")
            .field(
                "passphrase",
                &self.passphrase.as_ref().map(|_| "[redacted]"),
            )
            .field(
                "recovery_code",
                &self.recovery_code.as_ref().map(|_| "[redacted]"),
            )
            .field(
                "prf_secret",
                &self.prf_secret.as_ref().map(|_| "[redacted]"),
            )
            .field("encrypted_roots", &self.encrypted_roots)
            .finish()
    }
}

impl E2eeOptions {
    /// Whether `rel` (a relative path) is covered by an encrypted root.
    pub fn covers(&self, rel: &str) -> bool {
        self.encrypted_roots.iter().any(|root| {
            let root = root.trim_matches('/');
            rel == root || rel.starts_with(&format!("{root}/"))
        })
    }
}

/// Which relative paths must be encrypted on this pass.
///
/// The authoritative source is the server's per-folder flag, exposed in the
/// sync tree: a file is encrypted when any ancestor folder is declared
/// encrypted. `encrypted_roots` from the local config is only a fallback for
/// servers that predate the flag (and for the CLI's `--e2ee-root`), so an
/// account can mix encrypted and plaintext folders with no per-pair setting.
#[derive(Debug, Default, Clone)]
struct EncryptPolicy {
    /// Relative folder prefixes reported by the server, e.g. `Vault`.
    prefixes: Vec<String>,
    /// Local config fallback, used when the server reports no flags.
    fallback: Vec<String>,
}

impl EncryptPolicy {
    fn covers(&self, rel: &str) -> bool {
        // Union, not replacement: a folder configured locally (older setups
        // and the CLI's --e2ee-root) must stay encrypted even after the
        // server starts reporting its own flags. Erring toward encryption is
        // the only safe direction.
        self.prefixes
            .iter()
            .chain(self.fallback.iter())
            .any(|root| root.trim_matches('/').is_empty() || is_under(rel, root))
    }

    /// The *outermost* encrypted prefix covering `rel`, relative to the
    /// sync root. Everything below it is name-encoded.
    fn encrypted_prefix(&self, rel: &str) -> Option<&str> {
        self.prefixes
            .iter()
            .chain(self.fallback.iter())
            .filter(|root| {
                let root = root.trim_matches('/');
                root.is_empty() || is_under(rel, root)
            })
            .min_by_key(|root| {
                root.trim_matches('/')
                    .split('/')
                    .filter(|segment| !segment.is_empty())
                    .count()
            })
            .map(String::as_str)
    }
}

/// Whether `rel` is `root` itself or lives beneath it.
fn is_under(rel: &str, root: &str) -> bool {
    let root = root.trim_matches('/');
    rel == root || rel.starts_with(&format!("{root}/"))
}

/// What one sync pass did.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct SyncReport {
    /// Files written locally from the server.
    pub pulled: u64,
    /// Files uploaded to the server.
    pub pushed: u64,
    /// Locally deleted files (deleted remotely).
    pub removed_local: u64,
    /// Push conflicts (server version kept, local copy preserved).
    pub conflicts: u64,
    /// Remote files deleted because they were deleted locally.
    pub removed_remote: u64,
    /// Local files renamed with a server-side MOVE.
    pub moved: u64,
    /// Files skipped this pass due to a per-file error (not fatal).
    pub failed: u64,
    /// Directories enumerated during incremental push.
    pub dirs_walked: u64,
    /// Directories skipped because their mtime was unchanged.
    pub dirs_cached: u64,
}

impl SyncReport {
    /// Whether this pass moved no files in either direction.
    pub fn is_quiescent(&self) -> bool {
        self.pulled == 0
            && self.pushed == 0
            && self.removed_local == 0
            && self.removed_remote == 0
            && self.moved == 0
            && self.conflicts == 0
            && self.failed == 0
    }
}

/// Errors from the sync core.
#[derive(Debug, thiserror::Error)]
pub enum SyncError {
    /// Local filesystem failure.
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    /// JSON failure.
    #[error("json error: {0}")]
    Json(#[from] serde_json::Error),
    /// HTTP transport failure.
    #[error("http error: {0}")]
    Http(#[from] reqwest::Error),
    /// The server rejected a request.
    #[error("server error: {status} for {path}")]
    Server {
        /// HTTP status.
        status: u16,
        /// Request path.
        path: String,
    },
    /// The server returned an unexpected or malformed response.
    #[error("protocol error: {0}")]
    Protocol(String),
    /// E2EE failure (missing keyring, wrong secret, mixed plaintext state).
    #[error("e2ee error: {0}")]
    E2ee(String),
    /// E2EE is configured but **locked**: no keyring exists yet, no usable
    /// unlock material is held locally, or the stored secret did not unlock
    /// it. This is a *state the user resolves* (enter the passphrase, use the
    /// recovery code, enroll the device), not a sync failure — clients should
    /// surface it as "locked", not as an error.
    #[error("e2ee locked: {0}")]
    Locked(String),
    /// Crypto primitive failure.
    #[error("crypto error: {0}")]
    Crypto(#[from] kolimi_crypto::CryptoError),
}

impl SyncError {
    /// Whether this is an E2EE **locked** state (user action needed) rather
    /// than a genuine failure.
    pub fn is_locked(&self) -> bool {
        matches!(self, SyncError::Locked(_))
    }
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct State {
    files: BTreeMap<String, StateFile>,
    /// Wrapped file keys by relative path (base64), cached from the server.
    #[serde(default)]
    keys: BTreeMap<String, String>,
    /// Directories already created on the server (absolute paths).
    #[serde(default)]
    created_dirs: BTreeSet<String>,
    /// Local-only conflict copies we created (relative paths); never pushed.
    #[serde(default)]
    conflicts: BTreeSet<String>,
    /// Last applied change-feed sequence for the owned tree.
    #[serde(default)]
    change_seq: Option<i64>,
    /// Local directory mtimes, relative path (`""` = root). Push skips
    /// `read_dir` for directories whose mtime is unchanged and stats only
    /// their tracked files.
    #[serde(default)]
    dirs: BTreeMap<String, i64>,
    /// Encrypted folder prefixes (relative paths) learned from the server.
    /// `None` means no full snapshot has recorded them yet.
    #[serde(default)]
    encrypted_dirs: Option<Vec<String>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct StateFile {
    content_id: String,
    size: u64,
    /// Local modification time in nanoseconds since the epoch.
    mtime_ns: i64,
    /// Set when the local file disappeared after having been synced; push
    /// propagates the deletion. Pull keeps the tombstone so a later remote
    /// edit cannot resurrect a file the user deleted.
    #[serde(default)]
    deleted: bool,
    /// Set when pull saw a matching remote entry but the local file is gone.
    /// Unlike `deleted`, this still allows push to detect a local rename.
    #[serde(default)]
    missing: bool,
    /// True for files that live under `Shared with me/` (read-only here;
    /// push never uploads or deletes them).
    #[serde(default)]
    shared: bool,
    /// Server path (including encrypted name components) last seen for this
    /// file. Avoids a full tree walk on every push after the first sync.
    #[serde(default)]
    server_path: Option<String>,
    /// Device id for local rename detection (Unix).
    #[serde(default)]
    dev: Option<u64>,
    /// Inode number for local rename detection (Unix).
    #[serde(default)]
    ino: Option<u64>,
}

impl State {
    fn state_path(local: &Path) -> PathBuf {
        local.join(".kolimi").join("state.json")
    }

    fn load(local: &Path) -> Result<Self, SyncError> {
        let path = Self::state_path(local);
        match std::fs::read(&path) {
            Ok(bytes) => Ok(serde_json::from_slice(&bytes)?),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(Self::default()),
            Err(error) => Err(error.into()),
        }
    }

    fn save(&self, local: &Path) -> Result<(), SyncError> {
        let path = Self::state_path(local);
        let tmp = local.join(".kolimi").join("state.json.tmp");
        let mut file = std::fs::File::create(&tmp)?;
        file.write_all(&serde_json::to_vec_pretty(self)?)?;
        file.sync_all()?;
        std::fs::rename(&tmp, &path)?;
        Ok(())
    }
}

/// Removes stale temp files left behind by interrupted sync passes.
fn cleanup_stale_temp_files(local: &Path) {
    let kolimi = local.join(".kolimi");
    if let Ok(entries) = std::fs::read_dir(&kolimi) {
        for entry in entries.flatten() {
            let name = entry.file_name();
            let name = name.to_string_lossy();
            if name.ends_with(".tmp") {
                let _ = std::fs::remove_file(entry.path());
            }
        }
    }
}

/// Guard that removes the sync lockfile when the pass ends, on every path
/// (success or error).
struct SyncLock {
    path: PathBuf,
}

impl Drop for SyncLock {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
    }
}

/// Runs one full sync pass: pull, then push.
pub async fn sync_once(config: &SyncConfig) -> Result<SyncReport, SyncError> {
    sync_once_rooted(config, "/").await
}

/// Like [`sync_once`], but scoped to a remote subfolder: `remote` is an
/// absolute server path (e.g. `/Documents`) that this local directory mirrors.
/// `"/"` mirrors the whole account (identical to [`sync_once`]).
pub async fn sync_once_rooted(config: &SyncConfig, remote: &str) -> Result<SyncReport, SyncError> {
    let root = remote_prefix(remote);
    let http = Http::new(config)?;
    std::fs::create_dir_all(config.local_dir.join(".kolimi"))?;
    // Best-effort inter-process lock: another sync pass holding the lock
    // wins, this one returns an empty report early.
    let lock_path = config.local_dir.join(".kolimi").join("lock");
    let _lock = match std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&lock_path)
    {
        Ok(_) => SyncLock { path: lock_path },
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
            return Ok(SyncReport::default());
        }
        Err(error) => return Err(error.into()),
    };
    let mut state = State::load(&config.local_dir)?;
    cleanup_stale_temp_files(&config.local_dir);
    let e2ee = unlock_e2ee(&http, config).await?;
    let mut mls = match e2ee.as_ref().filter(|e2ee| e2ee.mls) {
        Some(e2ee) => {
            let mut mls = crate::mls::MlsClient::load(config, &e2ee.master)?;
            // A device/package cap or a transient MLS error must not block
            // ordinary file sync. Explicit share operations still surface it.
            if let Err(error) = mls.publish_key_package(&http, &e2ee.master).await {
                eprintln!("kolimi-sync: MLS key package publish failed: {error}");
            }
            Some(mls)
        }
        None => None,
    };
    // If a recipient lost MLS state, its next sync publishes a fresh key
    // package. An owner pass re-adds that device automatically; no manual
    // re-share is needed.
    if let (Some(mls), Some(e2ee)) = (mls.as_mut(), e2ee.as_ref())
        && let Err(error) = mls.refresh_owned_groups(&http, &e2ee.master, &root).await
    {
        eprintln!("kolimi-sync: MLS owned-share refresh failed: {error}");
    }
    // Publish CLI/desktop encrypted roots before the pull, so the web UI
    // sees the same state and this pass consumes the folder-change event.
    publish_encrypted_roots(&http, config, &root).await?;
    // The server's folder flags are the source of truth; local
    // `encrypted_roots` is only a fallback for older servers.
    let mut policy = EncryptPolicy {
        prefixes: state.encrypted_dirs.clone().unwrap_or_default(),
        fallback: config
            .e2ee
            .as_ref()
            .map(|options| options.encrypted_roots.clone())
            .unwrap_or_default(),
    };
    let mut report = SyncReport::default();
    // A server restored from an older backup can rewind the feed, and a state
    // file from before encrypted_dirs persistence lacks folder policy; fall
    // back to a full snapshot in either case.
    let head = change_head(&http).await?;
    let mut full = state.encrypted_dirs.is_none()
        || !matches!((state.change_seq, head), (Some(seq), Some(head)) if head >= seq);
    if !full {
        if !apply_incremental_changes(
            &http,
            config,
            &root,
            e2ee.as_ref(),
            mls.as_mut(),
            &mut policy,
            &mut state,
            &mut report,
        )
        .await?
        {
            full = true;
        } else {
            // Received shares are still reconciled from their snapshot:
            // share membership changes do not appear in the owner's change
            // feed.
            let shared = shared_remote_files(&http, &root, e2ee.as_ref()).await?;
            let failed_before = report.failed;
            pull(
                &http,
                config,
                &shared,
                &[],
                false,
                false,
                e2ee.as_ref(),
                mls.as_mut(),
                &mut policy,
                &mut state,
                &mut report,
            )
            .await?;
            if report.failed == failed_before {
                let stale: Vec<String> = state
                    .files
                    .iter()
                    .filter(|(rel, file)| file.shared && !shared.contains_key(*rel))
                    .map(|(rel, _)| rel.clone())
                    .collect();
                for rel in stale {
                    remove_local_file(config, &mut state, &mut report, &rel)?;
                }
            }
        }
    }
    if full {
        // Capture the feed head before the snapshot. Any change committed
        // while the tree is walked is replayed on the next incremental pass.
        let (remote, encrypted_dirs) = remote_files(&http, &root, e2ee.as_ref()).await?;
        let failed_before = report.failed;
        pull(
            &http,
            config,
            &remote,
            &encrypted_dirs,
            true,
            true,
            e2ee.as_ref(),
            mls.as_mut(),
            &mut policy,
            &mut state,
            &mut report,
        )
        .await?;
        if report.failed == failed_before {
            state.change_seq = head;
        }
        // A per-file failure leaves the old sequence in place so the next
        // pass retries the change instead of silently skipping it.
    }
    // Persist pull progress before push: a push failure must not lose the
    // pulled state and cause false conflicts on the next pass.
    let _ = state.save(&config.local_dir);
    push(
        &http,
        config,
        &root,
        e2ee.as_ref(),
        mls.as_mut(),
        &policy,
        &mut state,
        &mut report,
    )
    .await?;
    if report.conflicts > 0 {
        // Fetch the winning server versions for the conflicted paths. This
        // is rare; a full pull is simpler than tracking individual paths.
        let (remote, encrypted_dirs) = remote_files(&http, &root, e2ee.as_ref()).await?;
        pull(
            &http,
            config,
            &remote,
            &encrypted_dirs,
            false,
            false,
            e2ee.as_ref(),
            mls.as_mut(),
            &mut policy,
            &mut state,
            &mut report,
        )
        .await?;
    }
    state.save(&config.local_dir)?;
    Ok(report)
}

/// Marks every locally configured encrypted root encrypted on the server.
///
/// `--e2ee-root` (and the desktop equivalent) used to be client-local, so a
/// browser session saw the folder as plaintext and uploaded without
/// encryption. The endpoint is owner-only and idempotent; a received share
/// is skipped (its owner sets the flag), and a folder that does not exist
/// yet is retried on the next pass.
async fn publish_encrypted_roots(
    http: &Http,
    config: &SyncConfig,
    root: &str,
) -> Result<(), SyncError> {
    let Some(e2ee) = config.e2ee.as_ref() else {
        return Ok(());
    };
    for relative in &e2ee.encrypted_roots {
        let relative = relative.trim_matches('/');
        // An empty relative path means the whole sync root is encrypted.
        if relative.is_empty() && root.is_empty() {
            continue;
        }
        // Only an owned local tree. A recipient's configured root normally
        // lives under "Shared with me"; creating a same-named folder in
        // their own namespace would be surprising and useless.
        if !relative.is_empty() && !config.local_dir.join(relative).is_dir() {
            continue;
        }
        let path = if relative.is_empty() {
            root.to_string()
        } else if root.is_empty() {
            format!("/{relative}")
        } else {
            format!("{root}/{relative}")
        };
        // Already flagged (directly or through an ancestor)? Re-sending the
        // flag would only bump the folder mtime and create a change event.
        let info_path = format!("/api/files/info?path={}", encode(&path));
        let (status, info) = http.get_json(&info_path).await?;
        match status {
            200 if info["encrypted"].as_bool() == Some(true) => continue,
            200 | 404 => {}
            403 => continue,
            _ => {
                return Err(SyncError::Server {
                    status,
                    path: info_path,
                });
            }
        }
        // Ensure the folder and its parents exist before marking it, so the
        // flag change lands in this pass rather than after the file push.
        let mut current = String::new();
        for segment in path.trim_matches('/').split('/') {
            current.push('/');
            current.push_str(segment);
            mkcol(http, &current).await?;
        }
        let (status, body) = http
            .post_json(
                "/api/files/encrypt",
                &serde_json::json!({ "path": path, "encrypted": true }),
            )
            .await?;
        match status {
            200 => {}
            // A received share: the owner controls the encryption flag.
            403 => {}
            400 => {
                return Err(SyncError::E2ee(format!(
                    "encrypted root {path} still contains plaintext files; move or delete them before syncing ({body})"
                )));
            }
            _ => {
                return Err(SyncError::Server {
                    status,
                    path: "/api/files/encrypt".to_string(),
                });
            }
        }
    }
    Ok(())
}

/// Normalize a remote root: `"/"` or empty -> `""` (account root); otherwise
/// `"/prefix"` without a trailing slash.
fn remote_prefix(remote: &str) -> String {
    let trimmed = remote.trim().trim_matches('/');
    if trimmed.is_empty() {
        String::new()
    } else {
        format!("/{trimmed}")
    }
}

/// The path of `server_path` relative to `root`, or `None` when it is not
/// under `root` (or is the root itself).
fn relative_to_root(server_path: &str, root: &str) -> Option<String> {
    if root.is_empty() {
        return Some(server_path.trim_start_matches('/').to_string());
    }
    let rest = server_path.strip_prefix(root)?;
    let rel = rest.strip_prefix('/')?;
    Some(rel.to_string())
}

/// Maps every local relative path to its stored server path (encoded names
/// included). Sharing and unsharing happen by server path, so a client that
/// only knows the local name must resolve it first.
async fn server_path_map(
    http: &Http,
    root: &str,
    e2ee: Option<&E2ee>,
) -> Result<std::collections::HashMap<String, String>, SyncError> {
    let mut map = std::collections::HashMap::new();
    let mut after = 0i64;
    loop {
        let path = format!("/api/sync/tree?after_id={after}&limit=1000");
        let (status, body) = http.get_json(&path).await?;
        if status != 200 {
            return Err(SyncError::Server { status, path });
        }
        let Some(entries) = body["entries"].as_array() else {
            return Err(SyncError::Protocol(format!(
                "sync tree response for {path} has no 'entries' array"
            )));
        };
        let mut advanced = false;
        for entry in entries {
            if let Some(id) = entry["id"].as_i64()
                && id > after
            {
                after = id;
                advanced = true;
            }
            let Some(server_path) = entry["path"].as_str() else {
                continue;
            };
            let Some(rel) = local_rel_from_server(server_path, root, e2ee) else {
                continue;
            };
            if rel.is_empty() {
                continue;
            }
            map.insert(rel, server_path.to_string());
        }
        if !body["has_more"].as_bool().unwrap_or(false) || !advanced {
            break;
        }
    }
    Ok(map)
}

fn is_safe_component(part: &str) -> bool {
    if part.is_empty()
        || part == "."
        || part == ".."
        || part.contains(['/', '\\', ':'])
        || part.ends_with(' ')
        || part.ends_with('.')
        || part.chars().any(|c| c == '\0' || c.is_control())
    {
        return false;
    }
    // Windows reserves these names (case-insensitively) in every directory,
    // with or without an extension. A sync mirror must not create them.
    let stem = part
        .split('.')
        .next()
        .unwrap_or(part)
        .trim_end_matches(' ')
        .to_ascii_uppercase();
    !matches!(
        stem.as_str(),
        "CON"
            | "PRN"
            | "AUX"
            | "NUL"
            | "COM1"
            | "COM2"
            | "COM3"
            | "COM4"
            | "COM5"
            | "COM6"
            | "COM7"
            | "COM8"
            | "COM9"
            | "LPT1"
            | "LPT2"
            | "LPT3"
            | "LPT4"
            | "LPT5"
            | "LPT6"
            | "LPT7"
            | "LPT8"
            | "LPT9"
    )
}

/// Rejects a server-controlled relative path that could escape the sync root
/// or touch internal `.kolimi` state.
///
/// Remote tree entries are untrusted: a `..` component, `.kolimi`, control
/// characters, an absolute path, or a Windows separator would otherwise let
/// `local_dir.join(rel)` corrupt sync state or write outside the mirror.
fn safe_rel(rel: &str) -> Result<(), SyncError> {
    let mut parts = rel.split('/');
    let first = parts.next().unwrap_or("");
    let unsafe_path = rel.is_empty()
        || rel.starts_with('/')
        || first.eq_ignore_ascii_case(".kolimi")
        || !is_safe_component(first)
        || !parts.all(is_safe_component);
    if unsafe_path {
        return Err(SyncError::Protocol(format!("unsafe remote path: {rel:?}")));
    }
    Ok(())
}

/// Whether `local` itself or any ancestor under `local_dir` is a symlink.
/// The remote tree is untrusted: following a planted symlink would write
/// outside the mirror, so pull skips such files instead.
fn has_symlink_ancestor(local_dir: &Path, local: &Path) -> bool {
    let mut current: Option<&Path> = Some(local);
    while let Some(path) = current {
        // Only consider paths inside the mirror (including `local` itself);
        // stop at (excluding) the mirror root.
        if path != local_dir {
            if !path.starts_with(local_dir) {
                break;
            }
            if let Ok(meta) = std::fs::symlink_metadata(path)
                && meta.file_type().is_symlink()
            {
                return true;
            }
        }
        if path == local_dir {
            break;
        }
        current = path.parent();
    }
    false
}

/// Whether an ancestor directory of `path` (not `path` itself) is a symlink.
fn has_symlink_parent(local_dir: &Path, path: &Path) -> bool {
    path.parent()
        .is_some_and(|parent| has_symlink_ancestor(local_dir, parent))
}

/// Moves aside any file that blocks directory creation for a pull: if an
/// ancestor of `local` (under `local_dir`) exists as a file, it is renamed
/// to a conflict copy so `create_dir_all` can succeed.
fn ensure_parent_dirs(
    local_dir: &Path,
    parent: &Path,
    state: &mut State,
    _report: &mut SyncReport,
) -> Result<(), SyncError> {
    // Walk from the topmost component under `local_dir` down to `parent`;
    // moving aside the first blocking file fixes the whole chain because each
    // level is then created by `create_dir_all`.
    let mut chain: Vec<PathBuf> = Vec::new();
    let mut current: Option<&Path> = Some(parent);
    while let Some(path) = current {
        if path == local_dir || !path.starts_with(local_dir) {
            break;
        }
        chain.push(path.to_path_buf());
        current = path.parent();
    }
    for ancestor in chain.iter().rev() {
        if let Ok(meta) = std::fs::symlink_metadata(ancestor)
            && !meta.file_type().is_dir()
            && !meta.file_type().is_symlink()
        {
            let conflict = conflict_path(ancestor);
            std::fs::rename(ancestor, &conflict)?;
            record_conflict(state, local_dir, &conflict);
            break;
        }
    }
    Ok(())
}

/// Unlocked E2EE session state.
struct E2ee {
    master: MasterKey,
    identity: Identity,
    mls: bool,
}

impl E2ee {
    /// Encodes an absolute plaintext path for storage.
    ///
    /// Segments up to and including `prefix` (the encrypted root) stay
    /// plaintext; everything below is encrypted under the per-folder key
    /// chain. For a pair rooted inside an encrypted folder, `prefix` is the
    /// pair root itself.
    fn encode_abs(&self, absolute: &str, prefix: &str) -> Result<String, SyncError> {
        let prefix_segments = prefix
            .trim_matches('/')
            .split('/')
            .filter(|segment| !segment.is_empty())
            .count();
        let mut key = kolimi_crypto::name_key_for_path(&self.master, prefix)?;
        let mut out: Vec<String> = Vec::new();
        for (index, segment) in absolute
            .trim_matches('/')
            .split('/')
            .filter(|segment| !segment.is_empty())
            .enumerate()
        {
            if index < prefix_segments {
                out.push(segment.to_string());
            } else {
                out.push(key.encode(segment)?);
                key = key.child(segment)?;
            }
        }
        let joined = out.join("/");
        if absolute.starts_with('/') {
            Ok(format!("/{joined}"))
        } else {
            Ok(joined)
        }
    }

    /// Decodes every stored segment it can. Legacy names (root-key encrypted
    /// at every depth) are handled by the crypto fallback.
    fn decode_abs(&self, path: &str) -> String {
        kolimi_crypto::decode_name_path(&self.master, path)
    }
}

fn join_abs(root: &str, rel: &str) -> String {
    let root = root.trim_end_matches('/');
    let rel = rel.trim_start_matches('/');
    if rel.is_empty() {
        if root.is_empty() {
            "/".to_string()
        } else {
            root.to_string()
        }
    } else {
        format!("{root}/{rel}")
    }
}

/// Encodes a local relative path for the server when it is covered by an
/// encrypted root. Returns the absolute server path.
fn remote_rel(
    root: &str,
    rel: &str,
    policy: &EncryptPolicy,
    e2ee: Option<&E2ee>,
) -> Result<String, SyncError> {
    let absolute = join_abs(root, rel);
    let Some(prefix) = policy.encrypted_prefix(rel) else {
        return Ok(absolute);
    };
    let Some(e2ee) = e2ee else {
        return Err(SyncError::Locked(format!(
            "/{rel} is in an encrypted folder — unlock encryption before syncing it"
        )));
    };
    e2ee.encode_abs(&absolute, &join_abs(root, prefix))
}

/// Decodes an owned server path and makes it relative to the sync root.
fn local_rel_from_server(server_path: &str, root: &str, e2ee: Option<&E2ee>) -> Option<String> {
    let decoded = e2ee
        .map(|e2ee| e2ee.decode_abs(server_path))
        .unwrap_or_else(|| server_path.to_string());
    relative_to_root(&decoded, root)
}

async fn unlock_e2ee(http: &Http, config: &SyncConfig) -> Result<Option<E2ee>, SyncError> {
    let Some(options) = &config.e2ee else {
        return Ok(None);
    };
    let (status, body) = http.get_json("/api/e2ee/keyring").await?;
    match status {
        200 => {}
        404 => {
            return Err(SyncError::Locked(
                "no keyring on the server yet; set up encryption first".to_string(),
            ));
        }
        status => {
            return Err(SyncError::Server {
                status,
                path: "/api/e2ee/keyring".to_string(),
            });
        }
    }
    let keyring_json = body["keyring"]
        .as_str()
        .ok_or_else(|| SyncError::E2ee("malformed keyring response".to_string()))?;
    let keyring = Keyring::from_json(keyring_json)?;
    // Anti-rollback: once this device has seen an integrity-tagged keyring, the
    // server must not serve an untagged (legacy) one, nor an older epoch.
    let seen_epoch = read_keyring_epoch(&config.local_dir)?;
    if seen_epoch > 0 && keyring.mac.is_none() {
        return Err(SyncError::E2ee(
            "keyring downgrade detected: the server offered a keyring without its integrity tag; \
             refusing to unlock"
                .to_string(),
        ));
    }
    let master = if let Some(passphrase) = &options.passphrase {
        keyring
            .unlock_with_passphrase(passphrase)
            .map_err(|error| unlock_failure(error, "wrong encryption passphrase"))?
    } else if let Some(code) = &options.recovery_code {
        let code = recovery_code_parse(code)?;
        keyring
            .unlock_with_recovery(&code)
            .map_err(|error| unlock_failure(error, "wrong recovery code"))?
    } else if let Some(prf) = &options.prf_secret {
        let prf: [u8; 32] = prf
            .as_slice()
            .try_into()
            .map_err(|_| SyncError::E2ee("PRF secret must be exactly 32 bytes".to_string()))?;
        keyring
            .unlock_with_prf(&prf)
            .map_err(|error| unlock_failure(error, "passkey (PRF) does not unlock the keyring"))?
    } else if let Some(device) = load_device_file(&config.local_dir)? {
        // Enrolled device: unlock the master key from the device key, whether
        // it lives in the OS keystore or (fallback) the local device file.
        let secret = resolve_device_secret(&config.local_dir, &device)?;
        let secret: [u8; 32] = secret
            .try_into()
            .map_err(|_| SyncError::E2ee("device key must be 32 bytes".to_string()))?;
        let wrapped = STANDARD
            .decode(&device.wrapped_master_key)
            .map_err(|error| SyncError::E2ee(format!("device key: {error}")))?;
        MasterKey::from_bytes(kolimi_crypto::unwrap_secret(&secret, &wrapped)?)
    } else {
        return Err(SyncError::Locked(
            "enter your encryption passphrase to unlock these folders".to_string(),
        ));
    };
    // Verify the integrity tag (this also covers the device-enrollment path,
    // where the master key does not come from a wrap) and refuse a rolled-back
    // keyring so a rotated-away secret cannot be resurrected.
    keyring.verify(&master).map_err(|_| {
        SyncError::E2ee(
            "keyring integrity check failed (tampered or spliced); refusing to unlock".to_string(),
        )
    })?;
    if keyring.epoch < seen_epoch {
        return Err(SyncError::E2ee(format!(
            "keyring rollback detected: the server offered epoch {}, we have seen {seen_epoch}; \
             refusing to unlock",
            keyring.epoch
        )));
    }
    if keyring.epoch > seen_epoch {
        write_keyring_epoch(&config.local_dir, keyring.epoch)?;
    }
    let identity = ensure_identity(http, &master).await?;
    Ok(Some(E2ee {
        master,
        identity,
        mls: options.mls,
    }))
}

/// Loads the user's X25519 identity, creating and publishing one on first
/// use (the private key is wrapped under the master key).
async fn ensure_identity(http: &Http, master: &MasterKey) -> Result<Identity, SyncError> {
    let (status, body) = http.get_json("/api/e2ee/identity").await?;
    match status {
        200 => {
            let wrapped =
                STANDARD
                    .decode(body["wrapped_private"].as_str().ok_or_else(|| {
                        SyncError::E2ee("malformed identity response".to_string())
                    })?)
                    .map_err(|error| SyncError::E2ee(format!("identity: {error}")))?;
            Ok(master.unwrap_identity(&wrapped)?)
        }
        404 => {
            let identity = Identity::generate()?;
            let wrapped = master.wrap_identity(&identity)?;
            let payload = serde_json::json!({
                "public_key": STANDARD.encode(identity.public_key()),
                "wrapped_private": STANDARD.encode(&wrapped),
            });
            let (status, _) = http.put_json("/api/e2ee/identity", &payload).await?;
            if status != 204 {
                return Err(SyncError::Server {
                    status,
                    path: "/api/e2ee/identity".to_string(),
                });
            }
            Ok(identity)
        }
        status => Err(SyncError::Server {
            status,
            path: "/api/e2ee/identity".to_string(),
        }),
    }
}

/// Creates a keyring (setup side); returns it plus the recovery code.
pub fn create_keyring(passphrase: &str) -> Result<(Keyring, [u8; 32]), SyncError> {
    create_keyring_with_params(passphrase, &Argon2Params::default())
}

/// Creates a keyring with explicit Argon2id parameters (tests).
pub fn create_keyring_with_params(
    passphrase: &str,
    params: &Argon2Params,
) -> Result<(Keyring, [u8; 32]), SyncError> {
    let master = MasterKey::generate()?;
    let recovery = generate_recovery_code()?;
    let keyring = Keyring::create(&master, passphrase, params, &recovery)?;
    Ok((keyring, recovery))
}

/// First-time E2EE setup: creates a keyring with `passphrase`, uploads it, and
/// publishes this user's identity. Returns the recovery code to show once.
pub async fn setup_keyring(config: &SyncConfig, passphrase: &str) -> Result<String, SyncError> {
    if passphrase.trim().is_empty() {
        return Err(SyncError::E2ee(
            "the passphrase must not be empty".to_string(),
        ));
    }
    let (keyring, recovery) = create_keyring(passphrase)?;
    upload_keyring(config, &keyring).await?;
    let mut identity_config = config.clone();
    identity_config.e2ee = Some(E2eeOptions {
        passphrase: Some(passphrase.to_string()),
        recovery_code: None,
        prf_secret: None,
        encrypted_roots: config
            .e2ee
            .as_ref()
            .map(|options| options.encrypted_roots.clone())
            .unwrap_or_default(),
        mls: config.e2ee.as_ref().is_some_and(|options| options.mls),
    });
    publish_identity(&identity_config).await?;
    Ok(kolimi_crypto::recovery_code_display(&recovery))
}

/// Access level granted by a share.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SharePermission {
    /// Recipient can read and sync the shared path.
    Read,
    /// Recipient can also write (encrypted folders use MLS groups).
    Write,
}

impl SharePermission {
    /// The server's permission string.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Read => "read",
            Self::Write => "write",
        }
    }
}

/// Who a share targets.
#[derive(Debug, Clone)]
pub enum ShareTarget {
    /// A single user.
    User(String),
    /// Every member of a group (keys wrapped per member).
    Group(String),
}

impl ShareTarget {
    /// `"user"` or `"group"`.
    pub fn kind(&self) -> &'static str {
        match self {
            ShareTarget::User(_) => "user",
            ShareTarget::Group(_) => "group",
        }
    }

    /// The recipient name.
    pub fn name(&self) -> &str {
        match self {
            ShareTarget::User(name) | ShareTarget::Group(name) => name,
        }
    }
}

/// Shares a path with one user, wrapping encrypted file keys for them.
pub async fn share_file(
    config: &SyncConfig,
    root: &str,
    rel_path: &str,
    recipient: &str,
) -> Result<u64, SyncError> {
    share_path(
        config,
        root,
        rel_path,
        ShareTarget::User(recipient.to_string()),
    )
    .await
}

/// Shares a path with a group, wrapping encrypted file keys for every
/// member (per-member X25519 wrapping; not MLS — see RFC 0007).
pub async fn share_file_to_group(
    config: &SyncConfig,
    root: &str,
    rel_path: &str,
    group: &str,
) -> Result<u64, SyncError> {
    share_path(
        config,
        root,
        rel_path,
        ShareTarget::Group(group.to_string()),
    )
    .await
}

/// Shares a path with a user or group. Returns how many key wraps were
/// uploaded. Plaintext files are shared through the normal ACL path and
/// need no keys.
///
/// `root` is the scoped remote root this local directory mirrors (as passed
/// to [`sync_once_rooted`); `"/"` for the whole account. Server paths are
/// built as `{root}/{rel}`.
pub async fn share_path(
    config: &SyncConfig,
    root: &str,
    rel_path: &str,
    target: ShareTarget,
) -> Result<u64, SyncError> {
    share_path_with_permission(config, root, rel_path, target, SharePermission::Read).await
}

/// Like [`share_path`], but with an explicit access level.
///
/// Write shares of encrypted folders require MLS (`E2eeOptions::mls`); the
/// owner creates the node group and publishes the epoch-bound keyring so the
/// recipient can add files that other members can read.
pub async fn share_path_with_permission(
    config: &SyncConfig,
    root: &str,
    rel_path: &str,
    target: ShareTarget,
    permission: SharePermission,
) -> Result<u64, SyncError> {
    let http = Http::new(config)?;
    let Some(e2ee) = unlock_e2ee(&http, config).await? else {
        return Err(SyncError::E2ee(
            "sharing encrypted files requires e2ee options".to_string(),
        ));
    };
    let root = remote_prefix(root);
    let rel_path = rel_path.trim_start_matches('/');
    // Names inside encrypted folders are stored encoded, so the plaintext
    // local path must be resolved through the tree before sharing.
    let server_paths = server_path_map(&http, &root, Some(&e2ee)).await?;
    let server_path = server_paths.get(rel_path).cloned().ok_or_else(|| {
        SyncError::E2ee(format!(
            "{rel_path} is not on the server yet — sync it before sharing"
        ))
    })?;
    let info_path = format!("/api/files/info?path={}", encode(&server_path));
    let (status, info) = http.get_json(&info_path).await?;
    if status != 200 {
        return Err(SyncError::Server {
            status,
            path: info_path,
        });
    }
    // Older sync-created folders carry no server-side encrypted flag; the
    // pair's configured encrypted roots are the fallback (same rule pull
    // uses for a mixed account).
    let encrypted = info["encrypted"].as_bool().unwrap_or(false)
        || config
            .e2ee
            .as_ref()
            .is_some_and(|options| options.covers(rel_path));
    if permission == SharePermission::Write {
        if !e2ee.mls {
            return Err(SyncError::E2ee(
                "write shares require MLS; enable it first (E2eeOptions::mls)".to_string(),
            ));
        }
        if !encrypted {
            return Err(SyncError::E2ee(
                "write shares are supported for encrypted content only".to_string(),
            ));
        }
    }

    // Resolve the recipients (group members, minus ourselves).
    let members: Vec<String> = match &target {
        ShareTarget::User(name) => vec![name.clone()],
        ShareTarget::Group(name) => {
            let path = format!("/api/groups/{}/members", encode(name));
            let (status, body) = http.get_json(&path).await?;
            if status == 403 {
                return Err(SyncError::E2ee(format!(
                    "you must be a member of group {name} to share encrypted files with it"
                )));
            }
            if status != 200 {
                return Err(SyncError::E2ee(format!("no such group: {name}")));
            }
            body["members"]
                .as_array()
                .map(|list| {
                    list.iter()
                        .filter_map(|value| value.as_str().map(str::to_string))
                        .collect()
                })
                .unwrap_or_default()
        }
    };
    let mut recipients: Vec<(String, [u8; 32])> = Vec::new();
    let mut recipient_names: Vec<String> = Vec::new();
    for member in members {
        if member == config.username {
            continue;
        }
        let path = format!("/api/e2ee/identity/{}", encode(&member));
        let (status, body) = http.get_json(&path).await?;
        if status != 200 {
            return Err(SyncError::E2ee(format!(
                "{member} has no E2EE identity (they must unlock E2EE once first)"
            )));
        }
        let public_key: [u8; 32] =
            STANDARD
                .decode(body["public_key"].as_str().ok_or_else(|| {
                    SyncError::E2ee(format!("{member}: malformed identity response"))
                })?)
                .map_err(|error| SyncError::E2ee(format!("{member} key: {error}")))?
                .try_into()
                .map_err(|_| SyncError::E2ee(format!("{member} key must be 32 bytes")))?;
        // Trust on first use: pin the recipient's key, and refuse a share if a
        // pinned key changes (a possible server-side key substitution).
        check_recipient_key(&config.local_dir, &member, &public_key)?;
        recipient_names.push(member.clone());
        recipients.push((member, public_key));
    }
    if recipients.is_empty() {
        return Err(SyncError::E2ee(
            "no recipients with an E2EE identity".to_string(),
        ));
    }

    let (status, share_body) = http
        .post_json(
            "/api/shares",
            &serde_json::json!({
                "path": server_path,
                "kind": target.kind(),
                "recipient": target.name(),
                "permission": permission.as_str(),
            }),
        )
        .await?;
    let created = status == 201;
    if !created && status != 409 {
        return Err(SyncError::Server {
            status,
            path: "/api/shares".to_string(),
        });
    }
    let share_id = share_body["id"].as_i64();

    let local_root = config.local_dir.join(rel_path);
    let mut files = Vec::new();
    if local_root.is_file() {
        files.push(rel_path.to_string());
    } else if local_root.is_dir() {
        let state = State::load(&config.local_dir)?;
        collect_all_files(&config.local_dir, &local_root, &mut files, &state)?;
    } else {
        return Err(SyncError::E2ee(format!(
            "{rel_path} does not exist locally"
        )));
    }

    // MLS is authoritative for encrypted folders when enabled: the group
    // keyring replaces per-file wrapping (which cannot cover new files).
    let use_mls = encrypted && e2ee.mls;
    // Wrap keys inside an async block so any failure rolls the share back.
    let result: Result<u64, SyncError> = async {
        let mut wrapped_count = 0u64;
        let mut mls_keys: Vec<(String, [u8; 32])> = Vec::new();
        for rel in files {
            let Some(stored_path) = server_paths.get(&rel) else {
                return Err(SyncError::E2ee(format!(
                    "{rel} is not on the server yet — sync it before sharing"
                )));
            };
            let key_path = format!("/api/files/key?path={}", encode(stored_path));
            let (status, body) = http.get_json(&key_path).await?;
            if status == 404 {
                continue; // plaintext file
            }
            if status != 200 {
                return Err(SyncError::Server {
                    status,
                    path: key_path,
                });
            }
            let wrapped =
                STANDARD
                    .decode(body["wrapped_key"].as_str().ok_or_else(|| {
                        SyncError::E2ee("malformed file key response".to_string())
                    })?)
                    .map_err(|error| SyncError::E2ee(format!("file key: {error}")))?;
            let file_key = e2ee.master.unwrap_file_key(&wrapped)?;
            if encrypted && let Some(relative) = stored_path.strip_prefix(&server_path) {
                let relative = relative.trim_start_matches('/');
                mls_keys.push((
                    if relative.is_empty() {
                        ".".to_string()
                    } else {
                        relative.to_string()
                    },
                    *file_key.as_bytes(),
                ));
            }
            if !use_mls {
                for (member, public_key) in &recipients {
                    let share_key = e2ee.identity.wrap_file_key_for(public_key, &file_key)?;
                    let path = format!(
                        "/api/e2ee/share-key?path={}&recipient={}",
                        encode(stored_path),
                        encode(member)
                    );
                    let status = http.put_bytes(&path, &share_key).await?;
                    if status != 204 {
                        return Err(SyncError::Server { status, path });
                    }
                    wrapped_count += 1;
                }
            }
        }

        // The recipient also needs the plaintext mount name and, for a
        // folder, the per-folder name key that decodes its contents.
        let plain_abs = join_abs(&root, rel_path);
        let name = rel_path.rsplit('/').next().unwrap_or(rel_path).to_string();
        let key = if local_root.is_dir() {
            Some(kolimi_crypto::name_key_for_path(&e2ee.master, &plain_abs)?)
        } else {
            None
        };
        let payload = serde_json::to_vec(&serde_json::json!({
            "v": 1,
            "name": name,
            "key": key.map(|key| STANDARD.encode(key.to_bytes())),
        }))
        .map_err(|error| SyncError::E2ee(format!("share name payload: {error}")))?;
        for (member, public_key) in &recipients {
            let wrapped = kolimi_crypto::wrap_share_metadata_for(public_key, &payload)?;
            let path = format!(
                "/api/e2ee/share-name?path={}&recipient={}",
                encode(&server_path),
                encode(member)
            );
            let status = http.put_bytes(&path, &wrapped).await?;
            if status != 204 {
                return Err(SyncError::Server { status, path });
            }
        }

        // MLS group + epoch-bound keyring for encrypted folders. The v1
        // wraps above remain as a fallback for older clients.
        if use_mls {
            let mls_result: Result<(), SyncError> = async {
                let mut mls = crate::mls::MlsClient::load(config, &e2ee.master)?;
                mls.publish_key_package(&http, &e2ee.master).await?;
                mls.create_group(&http, &e2ee.master, &server_path, &recipient_names)
                    .await?;
                let mut keyring = kolimi_mls::keyring::ShareKeyring::new();
                for (relative, file_key) in &mls_keys {
                    keyring.insert(relative, file_key);
                }
                mls.publish_keyring(&http, &e2ee.master, &server_path, &keyring)
                    .await?;
                Ok(())
            }
            .await;
            // Without the group there is no usable key path; fail the
            // share rather than leave a read ACL with no keys.
            mls_result?;
        }
        Ok(wrapped_count)
    }
    .await;
    if result.is_err() && created {
        // Don't leave a recipient with a read ACL but no wrapped keys.
        rollback_share(&http, share_id).await;
    }
    result
}

/// Lists this account's MLS device roster and the share roots where this
/// client can see each device.
///
/// Requires unlocked E2EE options and MLS enabled. `warnings` lists groups
/// this client cannot inspect (for example after its own state was reset).
pub async fn mls_devices(config: &SyncConfig) -> Result<crate::mls::MlsDeviceList, SyncError> {
    let http = Http::new(config)?;
    let Some(e2ee) = unlock_e2ee(&http, config).await? else {
        return Err(SyncError::E2ee(
            "listing MLS devices requires e2ee options".to_string(),
        ));
    };
    if !e2ee.mls {
        return Err(SyncError::E2ee(
            "enable MLS (E2eeOptions::mls) first".to_string(),
        ));
    }
    let mut mls = crate::mls::MlsClient::load(config, &e2ee.master)?;
    mls.devices(&http, &e2ee.master).await
}

/// Lists another account's public MLS devices (id, name, signature key) with
/// the groups this client can inspect. Multiply-authenticated users already
/// see each other's key packages; this exposes the same public metadata so a
/// share owner can remove one recipient device.
pub async fn mls_user_devices(
    config: &SyncConfig,
    username: &str,
) -> Result<crate::mls::MlsDeviceList, SyncError> {
    let http = Http::new(config)?;
    let Some(e2ee) = unlock_e2ee(&http, config).await? else {
        return Err(SyncError::E2ee(
            "listing MLS devices requires e2ee options".to_string(),
        ));
    };
    if !e2ee.mls {
        return Err(SyncError::E2ee(
            "enable MLS (E2eeOptions::mls) first".to_string(),
        ));
    }
    let mut mls = crate::mls::MlsClient::load(config, &e2ee.master)?;
    mls.devices_for(&http, &e2ee.master, username).await
}

/// Revokes one MLS device: removes its leaf from every group this client can
/// inspect, rotates each keyring, then clears the server roster row and its
/// unpublished packages.
///
/// Call this from a device that can open every affected share. If the device
/// is still in a read-only share, nothing is removed; the owner of that share
/// must call [`mls_revoke_recipient_device`] first, or the share must be
/// recreated.
pub async fn mls_revoke_device(
    config: &SyncConfig,
    device_id: &str,
) -> Result<crate::mls::MlsRevokeReport, SyncError> {
    let http = Http::new(config)?;
    let Some(e2ee) = unlock_e2ee(&http, config).await? else {
        return Err(SyncError::E2ee(
            "revoking an MLS device requires e2ee options".to_string(),
        ));
    };
    if !e2ee.mls {
        return Err(SyncError::E2ee(
            "enable MLS (E2eeOptions::mls) first".to_string(),
        ));
    }
    let mut mls = crate::mls::MlsClient::load(config, &e2ee.master)?;
    mls.revoke_device(&http, &e2ee.master, device_id).await
}

/// Removes one device belonging to `username` from every group this client
/// can write. A share owner uses this when a recipient loses a device.
///
/// The recipient's roster entry is intentionally left alone: only they can
/// decide when every group they participate in has been cleaned up.
pub async fn mls_revoke_recipient_device(
    config: &SyncConfig,
    username: &str,
    device_id: &str,
) -> Result<crate::mls::MlsRevokeReport, SyncError> {
    let http = Http::new(config)?;
    let Some(e2ee) = unlock_e2ee(&http, config).await? else {
        return Err(SyncError::E2ee(
            "revoking an MLS device requires e2ee options".to_string(),
        ));
    };
    if !e2ee.mls {
        return Err(SyncError::E2ee(
            "enable MLS (E2eeOptions::mls) first".to_string(),
        ));
    }
    let mut mls = crate::mls::MlsClient::load(config, &e2ee.master)?;
    mls.revoke_recipient_device(&http, &e2ee.master, username, device_id)
        .await
}

/// Reports the MLS epoch and members for an owned/joined path.
///
/// `root` is the scoped remote root and `rel_path` the local relative path,
/// matching [`share_path`].
pub async fn mls_status(
    config: &SyncConfig,
    root: &str,
    rel_path: &str,
) -> Result<Option<(u64, Vec<(String, u32)>)>, SyncError> {
    let http = Http::new(config)?;
    let Some(e2ee) = unlock_e2ee(&http, config).await? else {
        return Ok(None);
    };
    if !e2ee.mls {
        return Err(SyncError::E2ee(
            "enable MLS (E2eeOptions::mls) first".to_string(),
        ));
    }
    let root = remote_prefix(root);
    let rel_path = rel_path.trim_start_matches('/');
    let server_paths = server_path_map(&http, &root, Some(&e2ee)).await?;
    let server_path = server_paths
        .get(rel_path)
        .cloned()
        .unwrap_or_else(|| format!("{root}/{rel_path}"));
    let mut mls = crate::mls::MlsClient::load(config, &e2ee.master)?;
    let Some((epoch, members)) = mls.status(&http, &e2ee.master, &server_path).await? else {
        return Ok(None);
    };
    let members = members
        .into_iter()
        .map(|member| {
            (
                String::from_utf8_lossy(&member.identity).to_string(),
                member.index,
            )
        })
        .collect();
    Ok(Some((epoch, members)))
}

/// Migrates existing encrypted folder shares to MLS groups + keyrings.
///
/// The ACL and permission are left untouched; only the key path changes.
/// Recipients that have not published a key package are reported and their
/// share keeps working through the legacy per-file wraps.
pub async fn migrate_mls_shares(config: &SyncConfig) -> Result<Vec<String>, SyncError> {
    let http = Http::new(config)?;
    let Some(e2ee) = unlock_e2ee(&http, config).await? else {
        return Err(SyncError::E2ee(
            "migration requires e2ee options".to_string(),
        ));
    };
    if !e2ee.mls {
        return Err(SyncError::E2ee(
            "enable MLS (E2eeOptions::mls) before migrating".to_string(),
        ));
    }
    let (status, body) = http.get_json("/api/shares/owned").await?;
    if status != 200 {
        return Err(SyncError::Server {
            status,
            path: "/api/shares/owned".to_string(),
        });
    }
    // One group per shared node, with all recipients merged.
    let mut nodes: BTreeMap<String, (Vec<String>, bool)> = BTreeMap::new();
    for share in body["shares"].as_array().cloned().unwrap_or_default() {
        let Some(path) = share["path"].as_str().filter(|path| !path.is_empty()) else {
            continue;
        };
        let permission = share["permission"].as_str().unwrap_or("read");
        let mut members = Vec::new();
        match share["kind"].as_str() {
            Some("user") => {
                if let Some(user) = share["recipient"].as_str() {
                    members.push(user.to_string());
                }
            }
            Some("group") => {
                if let Some(group) = share["recipient"].as_str() {
                    let path = format!("/api/groups/{}/members", encode(group));
                    if let Ok((200, body)) = http.get_json(&path).await {
                        members.extend(
                            body["members"]
                                .as_array()
                                .map(|list| {
                                    list.iter()
                                        .filter_map(|name| name.as_str().map(str::to_string))
                                        .collect::<Vec<_>>()
                                })
                                .unwrap_or_default(),
                        );
                    }
                }
            }
            _ => continue,
        }
        let entry = nodes.entry(path.to_string()).or_insert((Vec::new(), false));
        for member in members {
            if member != config.username && !entry.0.contains(&member) {
                entry.0.push(member);
            }
        }
        entry.1 |= permission == "write";
    }
    let mut migrated = Vec::new();
    for (path, (recipients, _write)) in nodes {
        let info_path = format!("/api/files/info?path={}", encode(&path));
        let Ok((200, info)) = http.get_json(&info_path).await else {
            continue;
        };
        let is_dir = info["kind"].as_str() == Some("dir");
        let mut files = Vec::new();
        if is_dir {
            collect_server_files(&http, &path, &mut files).await?;
        } else if info["encrypted"].as_bool() == Some(true) {
            files.push(path.clone());
        }
        // Sync-created folders may not carry the server's encrypted flag;
        // at least one encrypted file is proof the tree uses client keys.
        if info["encrypted"].as_bool() != Some(true) && files.is_empty() {
            continue;
        }
        let mut mls = crate::mls::MlsClient::load(config, &e2ee.master)?;
        mls.publish_key_package(&http, &e2ee.master).await?;
        mls.create_group(&http, &e2ee.master, &path, &recipients)
            .await?;
        let mut keyring = kolimi_mls::keyring::ShareKeyring::new();
        for file in files {
            let key_path = format!("/api/files/key?path={}", encode(&file));
            let Ok((200, body)) = http.get_json(&key_path).await else {
                continue;
            };
            let Some(encoded) = body["wrapped_key"].as_str() else {
                continue;
            };
            let Ok(wrapped) = STANDARD.decode(encoded) else {
                continue;
            };
            let Ok(file_key) = e2ee.master.unwrap_file_key(&wrapped) else {
                continue;
            };
            if let Some(relative) = file.strip_prefix(&path) {
                let relative = relative.trim_start_matches('/');
                keyring.insert(
                    if relative.is_empty() { "." } else { relative },
                    file_key.as_bytes(),
                );
            }
        }
        mls.publish_keyring(&http, &e2ee.master, &path, &keyring)
            .await?;
        migrated.push(path);
    }
    Ok(migrated)
}

async fn collect_server_files(
    http: &Http,
    path: &str,
    out: &mut Vec<String>,
) -> Result<(), SyncError> {
    let url = format!("/api/browse?path={}", encode(path));
    let (status, body) = http.get_json(&url).await?;
    if status != 200 {
        return Err(SyncError::Server { status, path: url });
    }
    let mut dirs = Vec::new();
    for entry in body["entries"].as_array().cloned().unwrap_or_default() {
        let Some(entry_path) = entry["path"].as_str() else {
            continue;
        };
        if entry["kind"].as_str() == Some("dir") {
            dirs.push(entry_path.to_string());
        } else if entry["encrypted"].as_bool() == Some(true) {
            out.push(entry_path.to_string());
        }
    }
    for dir in dirs {
        Box::pin(collect_server_files(http, &dir, out)).await?;
    }
    Ok(())
}

/// Best-effort revoke of a share we just created (mid-share failure).
async fn rollback_share(http: &Http, share_id: Option<i64>) {
    if let Some(id) = share_id {
        let _ = http.delete(&format!("/api/shares/{id}")).await;
    }
}

/// Changes an existing share's permission. Upgrading an encrypted folder
/// to write also creates/joins the MLS group and keyring.
pub async fn set_share_permission(
    config: &SyncConfig,
    root: &str,
    rel_path: &str,
    target: &ShareTarget,
    permission: SharePermission,
) -> Result<(), SyncError> {
    let http = Http::new(config)?;
    let root = remote_prefix(root);
    let rel_path = rel_path.trim_start_matches('/');
    let e2ee = unlock_e2ee(&http, config).await?;
    let server_paths = server_path_map(&http, &root, e2ee.as_ref()).await?;
    let server_path = server_paths
        .get(rel_path)
        .cloned()
        .unwrap_or_else(|| format!("{root}/{rel_path}"));
    let list_path = format!("/api/shares?path={}", encode(&server_path));
    let (status, body) = http.get_json(&list_path).await?;
    if status != 200 {
        return Err(SyncError::Server {
            status,
            path: list_path,
        });
    }
    let share_id = body["shares"]
        .as_array()
        .and_then(|shares| {
            shares.iter().find(|share| {
                share["kind"] == target.kind() && share["recipient"].as_str() == Some(target.name())
            })
        })
        .and_then(|share| share["id"].as_i64())
        .ok_or_else(|| {
            SyncError::E2ee(format!(
                "no share of {server_path} with {} {}",
                target.kind(),
                target.name()
            ))
        })?;
    let path = format!("/api/shares/{share_id}");
    let response = http
        .auth(http.client.patch(http.url(&path)))
        .json(&serde_json::json!({ "permission": permission.as_str() }))
        .send()
        .await?;
    let status = response.status().as_u16();
    if status != 200 {
        return Err(SyncError::Server { status, path });
    }
    if permission == SharePermission::Write && e2ee.as_ref().is_some_and(|e2ee| e2ee.mls) {
        // Reuse the share flow for the group/keyring side effects. The POST
        // returns 409 for the existing share; that is fine.
        let _ =
            share_path_with_permission(config, &root, rel_path, target.clone(), permission).await?;
    }
    Ok(())
}

/// Revokes a user share of `rel_path` (the server also drops the
/// recipient's wrapped keys).
pub async fn unshare_file(
    config: &SyncConfig,
    root: &str,
    rel_path: &str,
    recipient: &str,
) -> Result<(), SyncError> {
    unshare_path(
        config,
        root,
        rel_path,
        ShareTarget::User(recipient.to_string()),
    )
    .await
}

/// Revokes a share of `rel_path` from a user or group.
///
/// `root` is the scoped remote root (see [`share_path`]).
pub async fn unshare_path(
    config: &SyncConfig,
    root: &str,
    rel_path: &str,
    target: ShareTarget,
) -> Result<(), SyncError> {
    let http = Http::new(config)?;
    let root = remote_prefix(root);
    let rel_path = rel_path.trim_start_matches('/');
    let e2ee = unlock_e2ee(&http, config).await?;
    let server_paths = server_path_map(&http, &root, e2ee.as_ref()).await?;
    let server_path = server_paths
        .get(rel_path)
        .cloned()
        .unwrap_or_else(|| format!("{root}/{rel_path}"));
    let list_path = format!("/api/shares?path={}", encode(&server_path));
    let (status, body) = http.get_json(&list_path).await?;
    if status != 200 {
        return Err(SyncError::Server {
            status,
            path: list_path,
        });
    }
    let share_id = body["shares"]
        .as_array()
        .and_then(|shares| {
            shares.iter().find(|share| {
                share["kind"] == target.kind() && share["recipient"].as_str() == Some(target.name())
            })
        })
        .and_then(|share| share["id"].as_i64());
    let Some(share_id) = share_id else {
        return Err(SyncError::E2ee(format!(
            "no share of {server_path} with {} {}",
            target.kind(),
            target.name()
        )));
    };
    // Who was covered by the share being revoked (expand groups before the
    // share row disappears).
    let candidates: Vec<String> = match &target {
        ShareTarget::User(name) => vec![name.clone()],
        ShareTarget::Group(name) => {
            let response = http
                .get_json(&format!("/api/groups/{}/members", encode(name)))
                .await?;
            if response.0 == 200 {
                response.1["members"]
                    .as_array()
                    .map(|list| {
                        list.iter()
                            .filter_map(|name| name.as_str().map(str::to_string))
                            .collect()
                    })
                    .unwrap_or_default()
            } else {
                Vec::new()
            }
        }
    };
    let path = format!("/api/shares/{share_id}");
    let status = http.delete(&path).await?;
    if status != 204 {
        return Err(SyncError::Server { status, path });
    }
    // Rotate the MLS group when nobody else still has this node shared.
    if let Some(e2ee) = e2ee.filter(|e2ee| e2ee.mls) {
        let mut remaining: BTreeSet<String> = BTreeSet::new();
        if let Ok((200, body)) = http.get_json(&list_path).await {
            for share in body["shares"].as_array().cloned().unwrap_or_default() {
                match share["kind"].as_str() {
                    Some("user") => {
                        if let Some(name) = share["recipient"].as_str() {
                            remaining.insert(name.to_string());
                        }
                    }
                    Some("group") => {
                        if let Some(name) = share["recipient"].as_str()
                            && let Ok((200, body)) = http
                                .get_json(&format!("/api/groups/{}/members", encode(name)))
                                .await
                        {
                            for member in body["members"].as_array().cloned().unwrap_or_default() {
                                if let Some(member) = member.as_str() {
                                    remaining.insert(member.to_string());
                                }
                            }
                        }
                    }
                    _ => {}
                }
            }
        }
        let remove: Vec<String> = candidates
            .into_iter()
            .filter(|name| name != &config.username && !remaining.contains(name))
            .collect();
        if !remove.is_empty() {
            match crate::mls::MlsClient::load(config, &e2ee.master) {
                Ok(mut mls) => {
                    if let Err(error) = mls
                        .remove_recipients(&http, &e2ee.master, &server_path, &remove)
                        .await
                    {
                        // The ACL is already revoked; a failed rotation is
                        // logged rather than resurrecting the share.
                        eprintln!("kolimi-sync: MLS removal failed for {server_path}: {error}");
                    }
                }
                Err(error) => {
                    eprintln!("kolimi-sync: could not load MLS state: {error}");
                }
            }
        }
    }
    Ok(())
}

/// Publishes this user's X25519 identity, creating it on first use.
///
/// Part of E2EE setup: after this, other users can wrap file keys for
/// this account. Requires unlocked E2EE options (passphrase/recovery).
pub async fn publish_identity(config: &SyncConfig) -> Result<(), SyncError> {
    let http = Http::new(config)?;
    if unlock_e2ee(&http, config).await?.is_none() {
        return Err(SyncError::E2ee(
            "identity setup requires e2ee options".to_string(),
        ));
    }
    Ok(())
}

/// Uploads a keyring to the server (setup and rotation).
///
/// Replacing an existing keyring requires a fresh re-authentication proof;
/// the password from the sync config is exchanged for a single-use token.
/// The current epoch is sent as `if_epoch` so a concurrent rotation cannot
/// be silently overwritten.
pub async fn upload_keyring(config: &SyncConfig, keyring: &Keyring) -> Result<(), SyncError> {
    let http = Http::new(config)?;
    let path = "/api/e2ee/keyring";
    let (status, body) = http.get_json(path).await?;
    let current = match status {
        200 => body["epoch"].as_u64().unwrap_or(0),
        404 => 0,
        status => {
            return Err(SyncError::Server {
                status,
                path: path.to_string(),
            });
        }
    };
    let mut headers: Vec<(&str, &str)> = Vec::new();
    let token = if status == 200 {
        Some(reauthenticate(&http, config).await?)
    } else {
        None
    };
    if let Some(token) = token.as_deref() {
        headers.push(("x-reauth-token", token));
    }
    // Omit `if_epoch` on create: the server treats that as "create only",
    // so a concurrent setup cannot silently replace the winner's keyring.
    let path = if status == 200 {
        format!("{path}?if_epoch={current}")
    } else {
        path.to_string()
    };
    let status = http
        .put_bytes_with_headers(&path, keyring.to_json()?.as_bytes(), &headers)
        .await?;
    if status != 204 {
        return Err(SyncError::Server { status, path });
    }
    Ok(())
}

/// Exchanges the configured password for a short-lived re-authentication
/// token. Token-only configs cannot rotate a keyring without a password.
async fn reauthenticate(http: &Http, config: &SyncConfig) -> Result<String, SyncError> {
    if config.password.is_empty() {
        return Err(SyncError::E2ee(
            "changing the keyring requires password re-authentication; \
             a token-only sync config cannot rotate it"
                .to_string(),
        ));
    }
    // Accounts with TOTP must supply the current code as well as the
    // password. Non-interactive daemons can set KOLIMI_REAUTH_CODE for the
    // short window in which they rotate the keyring.
    let mut body = serde_json::json!({ "password": config.password });
    if let Ok(code) = std::env::var("KOLIMI_REAUTH_CODE")
        && !code.trim().is_empty()
    {
        body["code"] = serde_json::json!(code.trim());
    }
    let (status, body) = http.post_json("/api/reauth", &body).await?;
    if status != 200 {
        return Err(SyncError::Server {
            status,
            path: "/api/reauth".to_string(),
        });
    }
    body["token"]
        .as_str()
        .map(str::to_string)
        .ok_or_else(|| SyncError::E2ee("reauth response has no token".to_string()))
}

/// Unlocks the account master key using the configured passphrase, recovery
/// code, PRF secret or an enrolled device key. This runs the same integrity
/// and keyring-epoch rollback checks as file sync and advances the local
/// seen-epoch marker, so shells can reuse the sync crate's E2EE unlock policy.
/// Returns `None` when `config.e2ee` is not configured.
pub async fn unlock_master_key(config: &SyncConfig) -> Result<Option<MasterKey>, SyncError> {
    let http = Http::new(config)?;
    Ok(unlock_e2ee(&http, config).await?.map(|e2ee| e2ee.master))
}

/// Whether the account has a keyring on the server yet (E2EE set up).
pub async fn keyring_exists(config: &SyncConfig) -> Result<bool, SyncError> {
    let http = Http::new(config)?;
    let (status, _) = http.get_json("/api/e2ee/keyring").await?;
    Ok(status == 200)
}

/// Verifies that the configured unlock material actually opens the keyring.
/// Shells use it to reject a wrong passphrase before storing it.
pub async fn verify_unlock(config: &SyncConfig) -> Result<(), SyncError> {
    let http = Http::new(config)?;
    match unlock_e2ee(&http, config).await? {
        Some(_) => Ok(()),
        None => Err(SyncError::E2ee("no e2ee options configured".to_string())),
    }
}

/// Device-enrollment file stored under `.kolimi/device.json` (RFC 0008).
///
/// Note: this holds the device key **and** the wrapped master key, so the
/// file is equivalent to the master key at rest; it is written `0600` and
/// is intended to be replaced by an OS keystore / passkey-PRF wrap in the
/// desktop shell.
#[derive(Clone, Serialize, Deserialize)]
pub struct DeviceFile {
    /// Label of this device.
    pub name: String,
    /// X25519 private key (hex). Empty when the key is held in the OS
    /// keystore; present only for the file fallback.
    #[serde(default)]
    pub device_secret: String,
    /// Master key wrapped for this device (base64).
    pub wrapped_master_key: String,
    /// This device's X25519 public key (base64).
    pub device_public_key: String,
}

impl std::fmt::Debug for DeviceFile {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Never print the device secret or the wrapped master key.
        f.debug_struct("DeviceFile")
            .field("name", &self.name)
            .field("device_secret", &"[redacted]")
            .field("wrapped_master_key", &"[redacted]")
            .field("device_public_key", &self.device_public_key)
            .finish()
    }
}

fn device_file_path(local: &Path) -> PathBuf {
    local.join(".kolimi").join("device.json")
}

fn load_device_file(local: &Path) -> Result<Option<DeviceFile>, SyncError> {
    match std::fs::read(device_file_path(local)) {
        Ok(bytes) => Ok(Some(serde_json::from_slice(&bytes)?)),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error.into()),
    }
}

fn write_device_file(local: &Path, file: &DeviceFile) -> Result<(), SyncError> {
    let dir = local.join(".kolimi");
    std::fs::create_dir_all(&dir)?;
    let tmp = dir.join("device.json.tmp");
    let mut f = std::fs::File::create(&tmp)?;
    f.write_all(&serde_json::to_vec_pretty(file)?)?;
    f.sync_all()?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600))?;
    }
    std::fs::rename(&tmp, device_file_path(local))?;
    Ok(())
}

/// Keychain service name for the CLI device key.
#[cfg(feature = "keystore")]
const KEYSTORE_SERVICE: &str = "kolimi-sync-device";

/// Stores `secret` for `account` in the OS keystore (Secret Service /
/// Keychain / Credential Manager). Returns whether it was stored; on any
/// failure — no Secret Service, a headless server, or a build without the
/// `keystore` feature — the caller keeps the secret in the `0600` file.
fn keystore_store(account: &str, secret: &str) -> bool {
    if let Some(store) = DEVICE_KEY_STORE.get() {
        return store.put(account, secret);
    }
    #[cfg(feature = "keystore")]
    {
        keyring::Entry::new(KEYSTORE_SERVICE, account)
            .and_then(|entry| entry.set_password(secret))
            .is_ok()
    }
    #[cfg(not(feature = "keystore"))]
    {
        let _ = (account, secret);
        false
    }
}

/// Reads the device secret for `account` back from the OS keystore.
fn keystore_get(account: &str) -> Option<String> {
    if let Some(store) = DEVICE_KEY_STORE.get() {
        return store.get(account);
    }
    #[cfg(feature = "keystore")]
    {
        keyring::Entry::new(KEYSTORE_SERVICE, account)
            .ok()
            .and_then(|entry| entry.get_password().ok())
    }
    #[cfg(not(feature = "keystore"))]
    {
        let _ = account;
        None
    }
}

/// Removes a device secret from the OS keystore (best effort).
fn keystore_forget(account: &str) {
    if let Some(store) = DEVICE_KEY_STORE.get() {
        store.remove(account);
        return;
    }
    #[cfg(feature = "keystore")]
    if let Ok(entry) = keyring::Entry::new(KEYSTORE_SERVICE, account) {
        let _ = entry.delete_credential();
    }
    #[cfg(not(feature = "keystore"))]
    let _ = account;
}

/// Forgets this device locally: removes the OS-keystore entry (when the key
/// lives there) and the `.kolimi/device.json` file. Returns whether a device
/// record existed.
pub fn forget_device(local: &Path) -> Result<bool, SyncError> {
    let Some(file) = load_device_file(local)? else {
        return Ok(false);
    };
    keystore_forget(&file.device_public_key);
    match std::fs::remove_file(device_file_path(local)) {
        Ok(()) => Ok(true),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error.into()),
    }
}

/// Resolves the device private key: from the OS keystore when the file omits
/// it, otherwise from the file. A legacy plaintext file is migrated to the
/// keystore on first use (and then rewritten without the secret).
fn resolve_device_secret(local: &Path, file: &DeviceFile) -> Result<Vec<u8>, SyncError> {
    if !file.device_secret.is_empty() {
        if keystore_store(&file.device_public_key, &file.device_secret) {
            let mut migrated = file.clone();
            migrated.device_secret.clear();
            if let Err(error) = write_device_file(local, &migrated) {
                eprintln!("kolimi-sync: could not rewrite device file after migration: {error}");
            }
        }
        return Ok(hex_decode(&file.device_secret)?);
    }
    match keystore_get(&file.device_public_key) {
        Some(secret) => Ok(hex_decode(&secret)?),
        None => Err(SyncError::E2ee(
            "this device's key is missing from the OS keystore; re-enroll with --e2ee-enroll"
                .to_string(),
        )),
    }
}

/// Path of the pinned recipient-key store (TOFU, RFC 0007 sharing).
fn known_keys_path(local: &Path) -> PathBuf {
    local.join(".kolimi").join("known_keys.json")
}

fn load_known_keys(local: &Path) -> Result<BTreeMap<String, String>, SyncError> {
    match std::fs::read(known_keys_path(local)) {
        Ok(bytes) => Ok(serde_json::from_slice(&bytes)?),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(BTreeMap::new()),
        Err(error) => Err(error.into()),
    }
}

fn save_known_keys(local: &Path, keys: &BTreeMap<String, String>) -> Result<(), SyncError> {
    let dir = local.join(".kolimi");
    std::fs::create_dir_all(&dir)?;
    let tmp = dir.join("known_keys.json.tmp");
    std::fs::write(&tmp, serde_json::to_vec_pretty(keys)?)?;
    std::fs::rename(&tmp, known_keys_path(local))?;
    Ok(())
}

/// Renders a stored pinned key (hex) as a fingerprint.
fn pin_fingerprint(pinned_hex: &str) -> String {
    hex_decode(pinned_hex)
        .ok()
        .and_then(|bytes| <[u8; 32]>::try_from(bytes.as_slice()).ok())
        .map(|key| fingerprint(&key))
        .unwrap_or_else(|| pinned_hex.to_string())
}

/// Trust-on-first-use check for a recipient's published key: pin it on first
/// use, and refuse a share when a pinned key changes (a possible server-side
/// key substitution) until the user re-pins it.
pub fn check_recipient_key(
    local: &Path,
    member: &str,
    public_key: &[u8; 32],
) -> Result<(), SyncError> {
    let mut keys = load_known_keys(local)?;
    let hex = hex_encode(public_key);
    match keys.get(member) {
        Some(pinned) if pinned != &hex => Err(SyncError::E2ee(format!(
            "{member}'s encryption key changed (pinned {}, server offered {}) — refusing to share. \
             Verify the new fingerprint out of band, then delete {} to re-pin.",
            pin_fingerprint(pinned),
            fingerprint(public_key),
            known_keys_path(local).display(),
        ))),
        Some(_) => Ok(()),
        None => {
            keys.insert(member.to_string(), hex);
            save_known_keys(local, &keys)
        }
    }
}

/// The recipient keys pinned on this device (member -> fingerprint), for
/// out-of-band verification.
pub fn known_recipient_keys(local: &Path) -> Result<Vec<(String, String)>, SyncError> {
    Ok(load_known_keys(local)?
        .into_iter()
        .map(|(member, hex)| (member, pin_fingerprint(&hex)))
        .collect())
}

/// Path of the highest keyring epoch this device has accepted.
fn keyring_epoch_path(local: &Path) -> PathBuf {
    local.join(".kolimi").join("keyring.epoch")
}

fn read_keyring_epoch(local: &Path) -> Result<u64, SyncError> {
    match std::fs::read_to_string(keyring_epoch_path(local)) {
        Ok(text) => Ok(text.trim().parse().unwrap_or(0)),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(0),
        Err(error) => Err(error.into()),
    }
}

fn write_keyring_epoch(local: &Path, epoch: u64) -> Result<(), SyncError> {
    let dir = local.join(".kolimi");
    std::fs::create_dir_all(&dir)?;
    std::fs::write(keyring_epoch_path(local), epoch.to_string())?;
    Ok(())
}

/// Maps an unlock failure: an integrity-tag failure means tampering (not a
/// wrong secret), so it must not be reported as the "locked" state.
fn unlock_failure(error: CryptoError, locked: &str) -> SyncError {
    match error {
        CryptoError::Keyring(message) => {
            SyncError::E2ee(format!("keyring integrity check failed: {message}"))
        }
        _ => SyncError::Locked(locked.to_string()),
    }
}

/// Details of a device enrollment (RFC 0008), shown for comparison.
#[derive(Debug, Clone)]
pub struct Enrollment {
    /// Server-side enrollment id.
    pub id: i64,
    /// Device label.
    pub name: String,
    /// Short code both devices must show. It commits to the device's public
    /// key and the enrollment id, so a substituted key yields a different code.
    pub code: String,
    /// Fingerprint of the device's public key.
    pub fingerprint: String,
}

/// A device enrollment this client started, holding its key material until the
/// approving device approves it.
#[derive(Clone)]
pub struct PendingDevice {
    /// Details to display (id, name, code, fingerprint).
    pub details: Enrollment,
    device: Identity,
}

impl PendingDevice {
    /// The enrollment id.
    pub fn id(&self) -> i64 {
        self.details.id
    }
}

/// Starts a device enrollment (RFC 0008): generates this device's key, creates
/// the enrollment, and returns the code to compare on the approving device.
/// Call [`finish_enrollment`] to wait for approval and persist the device key.
pub async fn start_enrollment(
    config: &SyncConfig,
    device_name: &str,
) -> Result<PendingDevice, SyncError> {
    let http = Http::new(config)?;
    let device = Identity::generate()?;
    let public = device.public_key();
    let (status, body) = http
        .post_json(
            "/api/e2ee/enrollments",
            &serde_json::json!({
                "device_name": device_name,
                "device_public_key": STANDARD.encode(public),
            }),
        )
        .await?;
    if status != 200 {
        return Err(SyncError::Server {
            status,
            path: "/api/e2ee/enrollments".to_string(),
        });
    }
    let id = body["id"]
        .as_i64()
        .ok_or_else(|| SyncError::E2ee("malformed enrollment response".to_string()))?;
    Ok(PendingDevice {
        details: Enrollment {
            id,
            name: device_name.to_string(),
            code: enrollment_code(&public, id),
            fingerprint: fingerprint(&public),
        },
        device,
    })
}

/// Waits for an enrollment to be approved, unwraps the master key, and writes
/// `.kolimi/device.json`. Returns the enrollment id.
pub async fn finish_enrollment(
    config: &SyncConfig,
    pending: &PendingDevice,
) -> Result<i64, SyncError> {
    let http = Http::new(config)?;
    let id = pending.details.id;

    // Wait for an unlocked device to approve (up to five minutes).
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(300);
    let wrapped = loop {
        let path = format!("/api/e2ee/enrollments/{id}");
        let (status, body) = http.get_json(&path).await?;
        if status != 200 {
            return Err(SyncError::Server { status, path });
        }
        if body["approved"].as_bool() == Some(true) {
            let wrapped = body["wrapped_master_key"]
                .as_str()
                .ok_or_else(|| SyncError::E2ee("malformed enrollment response".to_string()))?;
            break STANDARD
                .decode(wrapped)
                .map_err(|error| SyncError::E2ee(format!("wrapped key: {error}")))?;
        }
        if std::time::Instant::now() > deadline {
            return Err(SyncError::E2ee(
                "enrollment was not approved in time".to_string(),
            ));
        }
        tokio::time::sleep(std::time::Duration::from_secs(2)).await;
    };

    // Verify the wrap opens with our key before persisting anything; keep the
    // unwrapped master key zeroized on drop.
    let _master: zeroize::Zeroizing<[u8; 32]> = zeroize::Zeroizing::new(
        kolimi_crypto::unwrap_secret(&pending.device.private_bytes(), &wrapped)?,
    );

    let public_key = STANDARD.encode(pending.device.public_key());
    let secret = hex_encode(&pending.device.private_bytes());
    // Prefer the OS keystore; keep the secret in the `0600` file only when no
    // keystore is available (headless server, or a build without the feature).
    let in_keystore = keystore_store(&public_key, &secret);
    write_device_file(
        &config.local_dir,
        &DeviceFile {
            name: pending.details.name.clone(),
            device_secret: if in_keystore { String::new() } else { secret },
            wrapped_master_key: STANDARD.encode(&wrapped),
            device_public_key: public_key,
        },
    )?;
    Ok(id)
}

/// Fetches a pending enrollment's details — name, key fingerprint, and the
/// code to compare with the new device — so an approving device can verify
/// them before approving.
pub async fn pending_enrollment(config: &SyncConfig, id: i64) -> Result<Enrollment, SyncError> {
    let http = Http::new(config)?;
    let (name, public) = fetch_pending(&http, id).await?;
    Ok(Enrollment {
        id,
        name,
        code: enrollment_code(&public, id),
        fingerprint: fingerprint(&public),
    })
}

/// Lists the account's pending device enrollments (RFC 0008), each with the
/// code and fingerprint an approving device shows before approving.
pub async fn list_enrollments(config: &SyncConfig) -> Result<Vec<Enrollment>, SyncError> {
    let http = Http::new(config)?;
    let path = "/api/e2ee/enrollments".to_string();
    let (status, body) = http.get_json(&path).await?;
    if status != 200 {
        return Err(SyncError::Server { status, path });
    }
    let mut out = Vec::new();
    for item in body["enrollments"].as_array().cloned().unwrap_or_default() {
        let id = item["id"]
            .as_i64()
            .ok_or_else(|| SyncError::E2ee("malformed enrollment response".to_string()))?;
        let name = item["device_name"].as_str().unwrap_or_default().to_string();
        let public = STANDARD
            .decode(item["device_public_key"].as_str().unwrap_or_default())
            .map_err(|error| SyncError::E2ee(format!("device public key: {error}")))?;
        let public: [u8; 32] = public
            .try_into()
            .map_err(|_| SyncError::E2ee("device public key must be 32 bytes".to_string()))?;
        out.push(Enrollment {
            id,
            name,
            code: enrollment_code(&public, id),
            fingerprint: fingerprint(&public),
        });
    }
    Ok(out)
}

/// Fetches a pending enrollment's device name and public key.
async fn fetch_pending(http: &Http, id: i64) -> Result<(String, [u8; 32]), SyncError> {
    let path = format!("/api/e2ee/enrollments/{id}");
    let (status, body) = http.get_json(&path).await?;
    if status != 200 {
        return Err(SyncError::Server { status, path });
    }
    let name = body["device_name"]
        .as_str()
        .ok_or_else(|| SyncError::E2ee("malformed enrollment response".to_string()))?
        .to_string();
    let public = STANDARD
        .decode(
            body["device_public_key"]
                .as_str()
                .ok_or_else(|| SyncError::E2ee("malformed enrollment response".to_string()))?,
        )
        .map_err(|error| SyncError::E2ee(format!("device public key: {error}")))?;
    let public: [u8; 32] = public
        .try_into()
        .map_err(|_| SyncError::E2ee("device public key must be 32 bytes".to_string()))?;
    Ok((name, public))
}

/// Approves a pending enrollment by wrapping this (unlocked) device's master
/// key for the new device.
///
/// `expected_code` must be the code shown on the new device: it commits to the
/// device's public key, so a server that substituted the key produces a
/// mismatch here and the approval is refused. Returns the new device's name.
pub async fn approve_device(
    config: &SyncConfig,
    id: i64,
    expected_code: &str,
) -> Result<String, SyncError> {
    let (http, e2ee, name, public) = approvable_device(config, id).await?;
    let code = enrollment_code(&public, id);
    if normalize_code(&code) != normalize_code(expected_code) {
        return Err(SyncError::E2ee(format!(
            "enrollment code mismatch for “{name}”: the server offered key {} but you confirmed a \
             different code. This may mean the server substituted the device key — refusing to approve.",
            fingerprint(&public),
        )));
    }
    finish_approval(&http, id, &e2ee.master, &public).await?;
    Ok(name)
}

/// Approves a pending enrollment without comparing codes (trust-on-first-use).
///
/// Convenient on a server you operate yourself; weaker against a malicious
/// server, which could substitute the device key. Prefer [`approve_device`]
/// with a compared code when you don't fully trust the server.
pub async fn approve_device_unverified(config: &SyncConfig, id: i64) -> Result<String, SyncError> {
    let (http, e2ee, name, public) = approvable_device(config, id).await?;
    finish_approval(&http, id, &e2ee.master, &public).await?;
    Ok(name)
}

async fn approvable_device(
    config: &SyncConfig,
    id: i64,
) -> Result<(Http, E2ee, String, [u8; 32]), SyncError> {
    let http = Http::new(config)?;
    let e2ee = match unlock_e2ee(&http, config).await {
        Ok(Some(e2ee)) => e2ee,
        Ok(None) | Err(SyncError::Locked(_)) => {
            return Err(SyncError::Locked(
                "approving a device needs your encryption passphrase — unlock encryption first"
                    .to_string(),
            ));
        }
        Err(error) => return Err(error),
    };

    let (name, public) = fetch_pending(&http, id).await?;
    Ok((http, e2ee, name, public))
}

async fn finish_approval(
    http: &Http,
    id: i64,
    master: &MasterKey,
    public: &[u8; 32],
) -> Result<(), SyncError> {
    let wrapped = kolimi_crypto::wrap_secret_for(public, master.as_bytes())?;

    let approve = format!("/api/e2ee/enrollments/{id}/approve");
    let (status, _) = http
        .post_json(
            &approve,
            &serde_json::json!({ "wrapped_master_key": STANDARD.encode(&wrapped) }),
        )
        .await?;
    if status != 204 {
        return Err(SyncError::Server {
            status,
            path: approve,
        });
    }
    Ok(())
}

struct Http {
    client: reqwest::Client,
    base: String,
    username: String,
    password: String,
    token: Option<String>,
}

impl Http {
    fn new(config: &SyncConfig) -> Result<Self, SyncError> {
        // Bound connection setup and the whole request so a hung or stalled
        // server can never block a sync pass forever. Chunks are small, so a
        // per-request ceiling is safe.
        let client = http_client_builder()?
            .connect_timeout(Duration::from_secs(15))
            .timeout(Duration::from_secs(300))
            .build()?;
        Ok(Self {
            client,
            base: config.server.trim_end_matches('/').to_string(),
            username: config.username.clone(),
            password: config.password.clone(),
            token: config.token.clone(),
        })
    }

    fn url(&self, path: &str) -> String {
        format!("{}{}", self.base, path)
    }

    /// Applies the configured credentials: a bearer token when present,
    /// otherwise HTTP Basic.
    fn auth(&self, request: reqwest::RequestBuilder) -> reqwest::RequestBuilder {
        match &self.token {
            Some(token) => request.bearer_auth(token),
            None => request.basic_auth(&self.username, Some(&self.password)),
        }
    }

    async fn get(&self, path: &str) -> Result<(u16, Vec<u8>), SyncError> {
        let response = self.auth(self.client.get(self.url(path))).send().await?;
        let status = response.status().as_u16();
        Ok((status, response.bytes().await?.to_vec()))
    }

    async fn get_json(&self, path: &str) -> Result<(u16, Value), SyncError> {
        let (status, bytes) = self.get(path).await?;
        let value = if bytes.is_empty() {
            Value::Null
        } else {
            serde_json::from_slice(&bytes).unwrap_or(Value::Null)
        };
        Ok((status, value))
    }

    async fn delete(&self, path: &str) -> Result<u16, SyncError> {
        let response = self.auth(self.client.delete(self.url(path))).send().await?;
        Ok(response.status().as_u16())
    }

    async fn dav_move(&self, from: &str, to: &str) -> Result<u16, SyncError> {
        let method = reqwest::Method::from_bytes(b"MOVE").map_err(|error| SyncError::Server {
            status: 0,
            path: format!("MOVE ({error})"),
        })?;
        let source = self.url(&format!("/dav{}", encode_path(from)));
        let destination = self.url(&format!("/dav{}", encode_path(to)));
        let response = self
            .auth(
                self.client
                    .request(method, source)
                    .header("Destination", destination),
            )
            .send()
            .await?;
        Ok(response.status().as_u16())
    }

    async fn put_bytes(&self, path: &str, body: &[u8]) -> Result<u16, SyncError> {
        self.put_bytes_with_headers(path, body, &[]).await
    }

    async fn put_bytes_with_headers(
        &self,
        path: &str,
        body: &[u8],
        headers: &[(&str, &str)],
    ) -> Result<u16, SyncError> {
        let mut request = self.auth(self.client.put(self.url(path)));
        for (name, value) in headers {
            request = request.header(*name, *value);
        }
        let response = request.body(body.to_vec()).send().await?;
        Ok(response.status().as_u16())
    }

    /// Asks the server which of `hashes` it does not already hold, so a push
    /// uploads only new chunks. Returns `None` when the server predates the
    /// endpoint, in which case the caller uploads everything.
    async fn chunks_missing(
        &self,
        hashes: &[Hash],
        context: Option<&str>,
    ) -> Result<Option<HashSet<Hash>>, SyncError> {
        if hashes.is_empty() {
            return Ok(Some(HashSet::new()));
        }
        let mut body = serde_json::json!({
            "hashes": hashes.iter().map(|hash| hash.to_hex()).collect::<Vec<_>>(),
        });
        if let Some(context) = context {
            body["path"] = serde_json::json!(context);
        }
        let (status, value) = self.post_json("/api/chunks/exist", &body).await?;
        if status == 404 || status == 405 {
            return Ok(None);
        }
        if status != 200 {
            return Err(SyncError::Server {
                status,
                path: "/api/chunks/exist".to_string(),
            });
        }
        let missing = value["missing"]
            .as_array()
            .map(|items| {
                items
                    .iter()
                    .filter_map(|item| item.as_str())
                    .filter_map(|hex| hex.parse::<Hash>().ok())
                    .collect()
            })
            .unwrap_or_default();
        Ok(Some(missing))
    }

    async fn post_json(&self, path: &str, value: &Value) -> Result<(u16, Value), SyncError> {
        let response = self
            .auth(self.client.post(self.url(path)))
            .json(value)
            .send()
            .await?;
        let status = response.status().as_u16();
        let bytes = response.bytes().await?.to_vec();
        let value = if bytes.is_empty() {
            Value::Null
        } else {
            serde_json::from_slice(&bytes).unwrap_or(Value::Null)
        };
        Ok((status, value))
    }

    async fn put_json(&self, path: &str, value: &Value) -> Result<(u16, Value), SyncError> {
        let response = self
            .auth(self.client.put(self.url(path)))
            .json(value)
            .send()
            .await?;
        let status = response.status().as_u16();
        let bytes = response.bytes().await?.to_vec();
        let value = if bytes.is_empty() {
            Value::Null
        } else {
            serde_json::from_slice(&bytes).unwrap_or(Value::Null)
        };
        Ok((status, value))
    }
}

fn encode(value: &str) -> String {
    utf8_percent_encode(value, NON_ALPHANUMERIC).to_string()
}

fn encode_path(path: &str) -> String {
    path.split('/')
        .map(|part| utf8_percent_encode(part, NON_ALPHANUMERIC).to_string())
        .collect::<Vec<_>>()
        .join("/")
}

struct RemoteFile {
    /// Absolute server path (`/docs/a.txt`).
    path: String,
    /// BLAKE3 manifest identity.
    content_id: String,
    /// Whether the server holds this file encrypted (RFC 0007).
    encrypted: bool,
    /// True for entries under `Shared with me/`.
    shared: bool,
}

/// One received encrypted share whose display name (and folder name key)
/// was wrapped for this account.
struct SharedName {
    /// Server-side mount path: `/Shared with me/<stored name>`.
    prefix: String,
    /// The owner's plaintext name for the mount.
    name: String,
    /// Key for a shared folder's children.
    key: Option<kolimi_crypto::NameKey>,
    /// Server permission (`read`/`write`).
    permission: String,
    /// Whether the mount is an encrypted folder.
    encrypted: bool,
    /// `"file"` or `"dir"` (single-file shares have no child name key).
    kind: String,
}

#[derive(serde::Deserialize)]
struct ShareNamePayload {
    v: u8,
    name: String,
    #[serde(default)]
    key: Option<String>,
}

/// Loads and unwraps the name metadata of every received encrypted share.
async fn load_shared_names(http: &Http, e2ee: Option<&E2ee>) -> Result<Vec<SharedName>, SyncError> {
    let Some(e2ee) = e2ee else {
        return Ok(Vec::new());
    };
    let (status, body) = http.get_json("/api/shares/received").await?;
    if status != 200 {
        return Ok(Vec::new());
    }
    let mounts = body["mounts"].as_array().cloned().unwrap_or_default();
    let mut names = Vec::new();
    for mount in mounts {
        let (Some(prefix), Some(wrapped)) =
            (mount["mount"].as_str(), mount["wrapped_name"].as_str())
        else {
            continue;
        };
        let Ok(wrapped) = STANDARD.decode(wrapped) else {
            continue;
        };
        let Ok(metadata) =
            kolimi_crypto::unwrap_share_metadata(&e2ee.identity.private_bytes(), &wrapped)
        else {
            continue;
        };
        let Ok(payload) = serde_json::from_slice::<ShareNamePayload>(&metadata) else {
            continue;
        };
        if payload.v != 1
            || payload.name.eq_ignore_ascii_case(".kolimi")
            || !is_safe_component(&payload.name)
        {
            continue;
        }
        let key = payload
            .key
            .and_then(|encoded| STANDARD.decode(encoded).ok())
            .and_then(|bytes| <[u8; 32]>::try_from(bytes).ok())
            .map(kolimi_crypto::NameKey::from_bytes);
        names.push(SharedName {
            prefix: prefix.to_string(),
            name: payload.name,
            key,
            permission: mount["permission"].as_str().unwrap_or("read").to_string(),
            encrypted: mount["encrypted"].as_bool().unwrap_or(false),
            kind: mount["kind"].as_str().unwrap_or("dir").to_string(),
        });
    }
    Ok(names)
}

/// A received file or folder this account may write to through MLS.
struct SharedWriteMount {
    /// Local relative prefix (`Shared with me/<name>`).
    local_prefix: String,
    /// Stored server mount (`/Shared with me/<stored name>`).
    server_prefix: String,
    /// Name key for a folder's children; `None` for a single-file share.
    key: Option<kolimi_crypto::NameKey>,
}

impl SharedWriteMount {
    /// Encodes a local path inside the mount and returns the server path plus
    /// the parent directories that must exist first. A single-file mount has
    /// no children: the mount path *is* the file.
    fn encode(&self, rel_inside: &str) -> Result<(String, Vec<String>), SyncError> {
        let Some(key) = self.key.clone() else {
            if rel_inside.is_empty() {
                return Ok((self.server_prefix.clone(), Vec::new()));
            }
            return Err(SyncError::Protocol(
                "a single-file share cannot contain children".to_string(),
            ));
        };
        let segments: Vec<&str> = rel_inside
            .split('/')
            .filter(|part| !part.is_empty())
            .collect();
        if segments.is_empty() {
            return Err(SyncError::Protocol("empty shared path".to_string()));
        }
        let mut key = key;
        let mut stored = self.server_prefix.clone();
        let mut parents = Vec::new();
        for (index, segment) in segments.iter().enumerate() {
            let encoded = key
                .encode(segment)
                .map_err(|error| SyncError::E2ee(format!("shared name: {error}")))?;
            stored.push('/');
            stored.push_str(&encoded);
            if index + 1 < segments.len() {
                parents.push(stored.clone());
                key = key
                    .child(segment)
                    .map_err(|error| SyncError::E2ee(format!("shared name key: {error}")))?;
            }
        }
        Ok((stored, parents))
    }
}

fn shared_write_mounts(shares: &[SharedName], root: &str) -> Vec<SharedWriteMount> {
    shares
        .iter()
        .filter(|share| share.permission == "write" && share.encrypted)
        .filter_map(|share| {
            let decoded = format!("/{}/{}", SHARED_MOUNT, share.name);
            let local_prefix = relative_to_root(&decoded, root)?;
            // A file mount has no name key; a folder mount must have one to
            // encode child names.
            if share.kind != "file" && share.key.is_none() {
                return None;
            }
            Some(SharedWriteMount {
                local_prefix,
                server_prefix: share.prefix.clone(),
                key: share.key.clone(),
            })
        })
        .collect()
}

fn shared_mount_for<'a>(
    mounts: &'a [SharedWriteMount],
    rel: &str,
) -> Option<(&'a SharedWriteMount, String)> {
    mounts.iter().find_map(|mount| {
        if mount.key.is_none() {
            // Single-file share: the mount root itself is the writable file.
            return (rel == mount.local_prefix).then(|| (mount, String::new()));
        }
        let rest = rel.strip_prefix(&mount.local_prefix)?;
        let rest = rest.strip_prefix('/')?;
        (!rest.is_empty()).then(|| (mount, rest.to_string()))
    })
}

/// Decodes a shared server path with the wrapped mount name and folder key.
fn decode_shared_abs(path: &str, names: &[SharedName]) -> String {
    for shared in names {
        let Some(rest) = path.strip_prefix(&shared.prefix) else {
            continue;
        };
        if !rest.is_empty() && !rest.starts_with('/') {
            continue;
        }
        let mut out = vec![shared.name.clone()];
        let mut key = shared.key.clone();
        for segment in rest.split('/').filter(|segment| !segment.is_empty()) {
            let decoded = key.as_ref().and_then(|key| key.decode(segment));
            match decoded {
                Some(name) => {
                    if let Some(current) = key.as_ref() {
                        key = current.child(&name).ok();
                    }
                    out.push(name);
                }
                None => {
                    if let Some(current) = key.as_ref() {
                        key = current.child(segment).ok();
                    }
                    out.push(segment.to_string());
                }
            }
        }
        return format!("/{}/{}", SHARED_MOUNT, out.join("/"));
    }
    path.to_string()
}

async fn remote_files(
    http: &Http,
    root: &str,
    e2ee: Option<&E2ee>,
) -> Result<(BTreeMap<String, RemoteFile>, Vec<String>), SyncError> {
    let mut remote = BTreeMap::new();
    let mut encrypted_dirs: Vec<String> = Vec::new();
    let mut after = 0i64;
    loop {
        let path = format!("/api/sync/tree?after_id={after}&limit=1000");
        let (status, body) = http.get_json(&path).await?;
        if status != 200 {
            return Err(SyncError::Server { status, path });
        }
        // A malformed/absent `entries` array must never be read as "the
        // server has no files" — that would make the caller delete every
        // locally tracked file.
        let Some(entries) = body["entries"].as_array() else {
            return Err(SyncError::Protocol(format!(
                "sync tree response for {path} has no 'entries' array"
            )));
        };
        let mut advanced = false;
        for entry in entries {
            if let Some(id) = entry["id"].as_i64()
                && id > after
            {
                after = id;
                advanced = true;
            }
            // Folder-level encryption policy comes from the server, so a
            // mixed account (plaintext media + encrypted Vault) needs no
            // per-pair configuration.
            if entry["kind"].as_str() == Some("dir")
                && entry["encrypted"].as_bool() == Some(true)
                && let Some(server_path) = entry["path"].as_str()
            {
                if let Some(rel) = local_rel_from_server(server_path, root, e2ee) {
                    if rel.is_empty() {
                        // The pair's root folder itself is encrypted: every
                        // path below it is name-encoded.
                        encrypted_dirs.push(String::new());
                    } else {
                        encrypted_dirs.push(rel);
                    }
                } else if root.is_empty() {
                    encrypted_dirs.push(
                        e2ee.map(|e2ee| e2ee.decode_abs(server_path))
                            .unwrap_or_else(|| server_path.to_string())
                            .trim_matches('/')
                            .to_string(),
                    );
                }
            }
            if entry["kind"].as_str() != Some("file") {
                continue;
            }
            let Some(server_path) = entry["path"].as_str() else {
                continue;
            };
            let Some(content_id) = entry["content_id"].as_str() else {
                continue;
            };
            // Decode the stored names into the local relative path; the
            // RemoteFile keeps the encoded server path for HTTP requests.
            let Some(rel) = local_rel_from_server(server_path, root, e2ee) else {
                continue;
            };
            remote.insert(
                rel,
                RemoteFile {
                    path: server_path.to_string(),
                    content_id: content_id.to_string(),
                    encrypted: entry["encrypted"].as_bool().unwrap_or(true),
                    shared: false,
                },
            );
        }
        if !body["has_more"].as_bool().unwrap_or(false) || !advanced {
            break;
        }
    }

    // Files shared with the user (read-only mirror under `Shared with me/`).
    let shared = shared_remote_files(http, root, e2ee).await?;
    remote.extend(shared);
    Ok((remote, encrypted_dirs))
}

/// Fetches the received-share mirror under `/Shared with me/`.
async fn shared_remote_files(
    http: &Http,
    root: &str,
    e2ee: Option<&E2ee>,
) -> Result<BTreeMap<String, RemoteFile>, SyncError> {
    let mut remote = BTreeMap::new();
    let (status, body) = http.get_json("/api/sync/shared-tree").await?;
    if status != 200 {
        return Err(SyncError::Server {
            status,
            path: "/api/sync/shared-tree".to_string(),
        });
    }
    let Some(entries) = body["entries"].as_array() else {
        return Err(SyncError::Protocol(
            "shared-tree response has no 'entries' array".to_string(),
        ));
    };
    let shared_names = load_shared_names(http, e2ee).await?;
    for entry in entries {
        let Some(server_path) = entry["path"].as_str() else {
            continue;
        };
        let Some(content_id) = entry["content_id"].as_str() else {
            continue;
        };
        let decoded = decode_shared_abs(server_path, &shared_names);
        let Some(rel) = relative_to_root(&decoded, root) else {
            continue;
        };
        remote.insert(
            rel,
            RemoteFile {
                path: server_path.to_string(),
                content_id: content_id.to_string(),
                encrypted: entry["encrypted"].as_bool().unwrap_or(true),
                shared: true,
            },
        );
    }
    Ok(remote)
}

#[allow(clippy::too_many_arguments)]
async fn pull(
    http: &Http,
    config: &SyncConfig,
    remote: &BTreeMap<String, RemoteFile>,
    encrypted_dirs: &[String],
    replace_policy: bool,
    prune_stale: bool,
    e2ee: Option<&E2ee>,
    mut mls: Option<&mut crate::mls::MlsClient>,
    policy: &mut EncryptPolicy,
    state: &mut State,
    report: &mut SyncReport,
) -> Result<(), SyncError> {
    if replace_policy {
        policy.prefixes = encrypted_dirs.to_vec();
        state.encrypted_dirs = Some(encrypted_dirs.to_vec());
    }

    for (rel, file) in remote {
        // One bad file must not abort the whole pass: capture a per-file error
        // and keep going. State is only mutated on success.
        let outcome: Result<(), SyncError> = async {
            // The remote tree is untrusted: never join a path that could escape
            // the sync root.
            safe_rel(rel)?;
            // Validate encryption requirements before touching the local path.
            if file.encrypted {
                let Some(_e2ee) = e2ee else {
                    return Err(SyncError::E2ee(format!(
                        "remote file /{rel} is encrypted but encryption is not configured"
                    )));
                };
                // Shared files are encrypted by their owner; the policy only
                // governs which of *our* folders are encrypted.
                if !file.shared && !policy.covers(rel) {
                    return Err(SyncError::E2ee(format!(
                        "remote file /{rel} is encrypted but its folder is not marked encrypted"
                    )));
                }
            }
            if !file.encrypted && !file.shared && policy.covers(rel) {
                return Err(SyncError::E2ee(format!(
                    "remote file /{rel} is not encrypted but is under a configured e2ee root; refusing (possible downgrade)"
                )));
            }
            let local = config.local_dir.join(rel);
            if has_symlink_ancestor(&config.local_dir, &local) {
                return Err(SyncError::Protocol(format!(
                    "refusing to write /{rel}: a path component is a symlink"
                )));
            }
            if let Some(known) = state.files.get(rel).cloned() {
                if known.content_id == file.content_id {
                    if local.exists() {
                        return Ok(());
                    }
                    // Synced before and gone locally: the user deleted or
                    // renamed it. Mark it missing; push either moves it or
                    // propagates the deletion.
                    if let Some(entry) = state.files.get_mut(rel) {
                        entry.missing = true;
                    }
                    return Ok(());
                }
                // The remote changed. If the local copy was modified since the
                // last sync, leave it alone: push will detect the conflict.
                //
                // Size+mtime is a heuristic: it can miss content changes that
                // preserve both size and mtime (e.g. same-length writes within
                // the same nanosecond, or files restored from backups). This is
                // a known tradeoff — the server's content_id remains the
                // authoritative conflict detector.
                let locally_modified = !known.deleted
                    && !known.missing
                    && match std::fs::metadata(&local) {
                        Ok(metadata) => {
                            metadata.len() != known.size || mtime_ns(&local)? != known.mtime_ns
                        }
                        Err(_) => false,
                    };
                if known.deleted || known.missing || locally_modified {
                    return Ok(());
                }
            } else if local.exists() || local.symlink_metadata().is_ok() {
                // Untracked local file collides with a remote file
                // (created locally before first sync, or create-create race).
                // Never overwrite it: preserve it as a conflict copy, then
                // pull the server version.
                let conflict = conflict_path(&local);
                std::fs::rename(&local, &conflict)?;
                record_conflict(state, &config.local_dir, &conflict);
                report.conflicts += 1;
            }
            let manifest_path = format!("/api/files/manifest?path={}", encode(&file.path));
            let (status, manifest_value) = http.get_json(&manifest_path).await?;
            if status == 404 {
                // Raced with a delete; the next pass will clean up.
                return Ok(());
            }
            if status != 200 {
                return Err(SyncError::Server {
                    status,
                    path: manifest_path,
                });
            }
            let manifest: Manifest = serde_json::from_value(manifest_value)?;
            if !manifest.is_consistent() {
                return Err(SyncError::E2ee(format!(
                    "manifest for /{rel} has inconsistent size"
                )));
            }
            if manifest.content_id().to_hex() != file.content_id {
                return Err(SyncError::Protocol(format!(
                    "manifest content_id mismatch for /{rel}: tree says {}, manifest says {}",
                    file.content_id,
                    manifest.content_id().to_hex()
                )));
            }
            let file_key = if file.encrypted {
                let e2ee = e2ee.ok_or_else(|| {
                    SyncError::E2ee(
                        "remote file is encrypted but e2ee is not configured".to_string(),
                    )
                })?;
                if file.shared {
                    match mls.as_deref_mut() {
                        Some(mls) => match mls.file_key(http, &e2ee.master, &file.path).await? {
                            Some(key) => Some(key),
                            None => {
                                Some(load_shared_file_key(http, state, e2ee, &file.path).await?)
                            }
                        },
                        None => Some(load_shared_file_key(http, state, e2ee, &file.path).await?),
                    }
                } else {
                    Some(
                        load_file_key(http, state, e2ee, mls.as_deref_mut(), rel, &file.path)
                            .await?,
                    )
                }
            } else {
                None
            };
            let mut data = Vec::with_capacity(manifest.size as usize);
            let chunk_context = file.shared.then_some(file.path.as_str());
            for chunk in &manifest.chunks {
                let bytes = chunk_bytes(http, config, &chunk.hash.to_hex(), chunk_context).await?;
                // The bytes we got (from cache or the server) must match the hash
                // the manifest names — this also validates cached chunks.
                if kolimi_chunk::Hash::of(&bytes) != chunk.hash {
                    return Err(SyncError::Protocol(format!(
                        "chunk {} failed its integrity check for /{rel}",
                        chunk.hash.to_hex()
                    )));
                }
                match &file_key {
                    Some(key) => data.extend_from_slice(key.decrypt_chunk(&bytes)?.as_slice()),
                    None => data.extend_from_slice(&bytes),
                }
            }
            // Encrypted files carry a length header and zero padding; strip
            // it before writing the local file. Legacy files pass through.
            let data = if file_key.is_some() {
                kolimi_crypto::unpad_file(&data).map_err(|error| {
                    SyncError::E2ee(format!("padded file for /{rel}: {error}"))
                })?
            } else {
                data
            };
            // For plaintext files the manifest describes `data` itself. An
            // *encrypted* manifest hashes the ciphertext chunks, so the whole-file
            // check does not apply to decrypted data; each chunk was authenticated
            // above and by its AEAD tag.
            if file_key.is_none() {
                kolimi_chunk::verify(&data, &manifest).map_err(|error| {
                    SyncError::E2ee(format!("verification failed for /{rel}: {error}"))
                })?;
            }
            if let Some(parent) = local.parent() {
                ensure_parent_dirs(&config.local_dir, parent, state, report)?;
                std::fs::create_dir_all(parent)?;
            }
            // Type clash: a directory sits where the remote file goes. An
            // empty directory is removed; a non-empty one is preserved as a
            // conflict copy.
            if local.is_dir() {
                let is_link = std::fs::symlink_metadata(&local)
                    .map(|m| m.file_type().is_symlink())
                    .unwrap_or(false);
                if !is_link && std::fs::remove_dir(&local).is_err() {
                    let conflict = conflict_path(&local);
                    std::fs::rename(&local, &conflict)?;
                    record_conflict(state, &config.local_dir, &conflict);
                }
            }
            let tmp = config
                .local_dir
                .join(".kolimi")
                .join(format!("pull-{}.tmp", std::process::id()));
            {
                let mut file = std::fs::File::create(&tmp)?;
                file.write_all(&data)?;
                file.sync_all()?;
            }
            std::fs::rename(&tmp, &local)?;
            let (dev, ino) = std::fs::metadata(&local)
                .ok()
                .map(|metadata| identity_fields(&metadata))
                .unwrap_or((None, None));
            state.files.insert(
                rel.clone(),
                StateFile {
                    content_id: file.content_id.clone(),
                    size: data.len() as u64,
                    mtime_ns: mtime_ns(&local)?,
                    deleted: false,
                    missing: false,
                    shared: file.shared,
                    server_path: Some(file.path.clone()),
                    dev,
                    ino,
                },
            );
            report.pulled += 1;
            Ok(())
        }
        .await;
        if let Err(error) = outcome {
            report.failed += 1;
            eprintln!("kolimi-sync: skipped /{rel}: {error}");
        }
    }

    // Remote deletions (full reconciliation only).
    if prune_stale {
        let stale: Vec<String> = state
            .files
            .keys()
            .filter(|rel| !remote.contains_key(*rel))
            .cloned()
            .collect();
        for rel in stale {
            remove_local_file(config, state, report, &rel)?;
        }
    }
    Ok(())
}

/// Removes one locally synced file after the server deleted it. A local edit
/// is preserved as a conflict copy instead.
fn remove_local_file(
    config: &SyncConfig,
    state: &mut State,
    report: &mut SyncReport,
    rel: &str,
) -> Result<(), SyncError> {
    let local = config.local_dir.join(rel);
    if local.exists() || local.symlink_metadata().is_ok() {
        let locally_modified = if let Some(known) = state.files.get(rel) {
            match std::fs::metadata(&local) {
                Ok(metadata) => {
                    metadata.len() != known.size || mtime_ns(&local).unwrap_or(0) != known.mtime_ns
                }
                Err(_) => false,
            }
        } else {
            false
        };
        if locally_modified {
            let conflict = conflict_path(&local);
            std::fs::rename(&local, &conflict)?;
            record_conflict(state, &config.local_dir, &conflict);
        } else {
            std::fs::remove_file(&local)?;
        }
    }
    state.files.remove(rel);
    state.keys.remove(rel);
    report.removed_local += 1;
    Ok(())
}

fn set_encrypted_dir(policy: &mut EncryptPolicy, state: &mut State, rel: &str, encrypted: bool) {
    if encrypted {
        if !policy.prefixes.iter().any(|p| p == rel) {
            policy.prefixes.push(rel.to_string());
        }
        let dirs = state.encrypted_dirs.get_or_insert_with(Vec::new);
        if !dirs.iter().any(|p| p == rel) {
            dirs.push(rel.to_string());
        }
    } else {
        policy.prefixes.retain(|p| p != rel);
        if let Some(dirs) = state.encrypted_dirs.as_mut() {
            dirs.retain(|p| p != rel);
        }
    }
}

fn remove_encrypted_prefix(policy: &mut EncryptPolicy, state: &mut State, rel: &str) {
    let sub = format!("{rel}/");
    policy.prefixes.retain(|p| p != rel && !p.starts_with(&sub));
    if let Some(dirs) = state.encrypted_dirs.as_mut() {
        dirs.retain(|p| p != rel && !p.starts_with(&sub));
    }
}

fn move_encrypted_prefix(
    policy: &mut EncryptPolicy,
    state: &mut State,
    from_rel: &str,
    to_rel: &str,
) {
    let sub = format!("{from_rel}/");
    let rewrite = |list: &mut Vec<String>| {
        for p in list.iter_mut() {
            if p == from_rel {
                *p = to_rel.to_string();
            } else if let Some(rest) = p.strip_prefix(&sub) {
                *p = format!("{to_rel}/{rest}");
            }
        }
    };
    rewrite(&mut policy.prefixes);
    if let Some(dirs) = state.encrypted_dirs.as_mut() {
        rewrite(dirs);
    }
}

/// Applies change-feed rows incrementally: file upserts, directory creates,
/// deletes, and moves. Returns `false` only when a row is outside this fast
/// path (unknown op/kind, missing fields, or an old server), which makes the
/// caller fall back to a full tree reconciliation.
#[allow(clippy::too_many_arguments)]
async fn apply_incremental_changes(
    http: &Http,
    config: &SyncConfig,
    root: &str,
    e2ee: Option<&E2ee>,
    mut mls: Option<&mut crate::mls::MlsClient>,
    policy: &mut EncryptPolicy,
    state: &mut State,
    report: &mut SyncReport,
) -> Result<bool, SyncError> {
    let Some(since) = state.change_seq else {
        return Ok(false);
    };
    let mut after = since;
    let mut applied = since;
    loop {
        let path = format!("/api/sync/changes?since={after}&limit=1000");
        let (status, body) = http.get_json(&path).await?;
        if status == 404 {
            return Ok(false);
        }
        if status != 200 {
            return Err(SyncError::Server { status, path });
        }
        let Some(rows) = body["changes"].as_array() else {
            return Ok(false);
        };
        for change in rows {
            let seq = change["seq"].as_i64().unwrap_or(after);
            let op = change["op"].as_str().unwrap_or_default();
            let kind = change["kind"].as_str();
            let Some(server_path) = change["path"].as_str() else {
                return Ok(false);
            };
            let target = local_rel_from_server(server_path, root, e2ee);
            match op {
                "upsert" => {
                    let Some(rel) = target else {
                        applied = seq;
                        continue;
                    };
                    if rel.is_empty() {
                        if kind == Some("dir")
                            && let Some(encrypted) = change["encrypted"].as_bool()
                        {
                            set_encrypted_dir(policy, state, "", encrypted);
                        }
                        applied = seq;
                        continue;
                    }
                    match kind {
                        Some("dir") => {
                            if let Some(encrypted) = change["encrypted"].as_bool() {
                                set_encrypted_dir(policy, state, &rel, encrypted);
                            }
                            // A locally deleted directory may reappear in the
                            // feed as our own earlier MKCOL. Do not recreate
                            // it; push will delete it remotely.
                            let locally_deleted = state.dirs.contains_key(&rel)
                                && !config.local_dir.join(&rel).exists();
                            if !locally_deleted {
                                create_local_dir(config, state, report, &rel)?;
                                state.created_dirs.insert(server_path.to_string());
                            }
                        }
                        Some("file") => {
                            let Some(content_id) = change["content_id"].as_str() else {
                                return Ok(false);
                            };
                            let encrypted = change["encrypted"].as_bool().unwrap_or(true);
                            if !apply_remote_file(
                                http,
                                config,
                                e2ee,
                                mls.as_deref_mut(),
                                policy,
                                state,
                                report,
                                &rel,
                                server_path,
                                content_id,
                                encrypted,
                            )
                            .await?
                            {
                                state.change_seq = Some(applied);
                                return Ok(true);
                            }
                        }
                        _ => return Ok(false),
                    }
                }
                "delete" => {
                    let Some(rel) = target else {
                        applied = seq;
                        continue;
                    };
                    remove_encrypted_prefix(policy, state, &rel);
                    apply_remote_delete(config, state, report, &rel)?;
                }
                "move" => {
                    let from_server = change["from_path"].as_str().unwrap_or_default();
                    let from_rel = (!from_server.is_empty())
                        .then(|| local_rel_from_server(from_server, root, e2ee))
                        .flatten();
                    match target {
                        Some(to_rel) if !to_rel.is_empty() => match from_rel {
                            Some(from_rel) if !from_rel.is_empty() => {
                                if !apply_remote_move(
                                    config,
                                    state,
                                    &from_rel,
                                    &to_rel,
                                    from_server,
                                    server_path,
                                    kind,
                                )? {
                                    return Ok(false);
                                }
                                move_encrypted_prefix(policy, state, &from_rel, &to_rel);
                                if kind == Some("dir")
                                    && let Some(encrypted) = change["encrypted"].as_bool()
                                {
                                    set_encrypted_dir(policy, state, &to_rel, encrypted);
                                }
                            }
                            // Moved into this sync root from outside it:
                            // treat the destination as a create.
                            _ => match kind {
                                Some("dir") => {
                                    if let Some(encrypted) = change["encrypted"].as_bool() {
                                        set_encrypted_dir(policy, state, &to_rel, encrypted);
                                    }
                                    create_local_dir(config, state, report, &to_rel)?;
                                    state.created_dirs.insert(server_path.to_string());
                                }
                                Some("file") => {
                                    let Some(content_id) = change["content_id"].as_str() else {
                                        return Ok(false);
                                    };
                                    let encrypted = change["encrypted"].as_bool().unwrap_or(true);
                                    if !apply_remote_file(
                                        http,
                                        config,
                                        e2ee,
                                        mls.as_deref_mut(),
                                        policy,
                                        state,
                                        report,
                                        &to_rel,
                                        server_path,
                                        content_id,
                                        encrypted,
                                    )
                                    .await?
                                    {
                                        state.change_seq = Some(applied);
                                        return Ok(true);
                                    }
                                }
                                _ => return Ok(false),
                            },
                        },
                        // Moved out of this sync root: remove the old copy.
                        _ => {
                            if let Some(from_rel) = from_rel.filter(|rel| !rel.is_empty()) {
                                remove_encrypted_prefix(policy, state, &from_rel);
                                apply_remote_delete(config, state, report, &from_rel)?;
                            }
                        }
                    }
                }
                _ => return Ok(false),
            }
            applied = seq;
        }
        let next = body["next_seq"].as_i64().unwrap_or(after);
        let has_more = body["has_more"].as_bool().unwrap_or(false);
        if has_more && next <= after {
            return Ok(false);
        }
        after = next;
        if !has_more {
            break;
        }
    }
    state.change_seq = Some(after);
    Ok(true)
}

/// Pulls one changed file. Returns false when the per-file pull failed (the
/// caller keeps the sequence so the next pass retries).
#[allow(clippy::too_many_arguments)]
async fn apply_remote_file(
    http: &Http,
    config: &SyncConfig,
    e2ee: Option<&E2ee>,
    mls: Option<&mut crate::mls::MlsClient>,
    policy: &EncryptPolicy,
    state: &mut State,
    report: &mut SyncReport,
    rel: &str,
    server_path: &str,
    content_id: &str,
    encrypted: bool,
) -> Result<bool, SyncError> {
    let mut changed = BTreeMap::new();
    changed.insert(
        rel.to_string(),
        RemoteFile {
            path: server_path.to_string(),
            content_id: content_id.to_string(),
            encrypted,
            shared: false,
        },
    );
    let failed_before = report.failed;
    pull(
        http,
        config,
        &changed,
        &[],
        false,
        false,
        e2ee,
        mls,
        &mut EncryptPolicy {
            prefixes: policy.prefixes.clone(),
            fallback: policy.fallback.clone(),
        },
        state,
        report,
    )
    .await?;
    Ok(report.failed == failed_before)
}

fn create_local_dir(
    config: &SyncConfig,
    state: &mut State,
    report: &mut SyncReport,
    rel: &str,
) -> Result<(), SyncError> {
    safe_rel(rel)?;
    let local = config.local_dir.join(rel);
    if has_symlink_ancestor(&config.local_dir, &local) {
        return Err(SyncError::Protocol(format!(
            "refusing to create /{rel}: a symlink is in the way"
        )));
    }
    if local.exists() && !local.is_dir() {
        // A local file occupies the path the server turned into a folder.
        // Preserve it as a conflict copy instead of failing the pass.
        let conflict = conflict_path(&local);
        std::fs::rename(&local, &conflict)?;
        record_conflict(state, &config.local_dir, &conflict);
        report.conflicts += 1;
    }
    std::fs::create_dir_all(local)?;
    Ok(())
}

/// Removes a path the server deleted. Tracked files are removed (modified
/// ones become conflict copies); untracked local content is preserved.
fn apply_remote_delete(
    config: &SyncConfig,
    state: &mut State,
    report: &mut SyncReport,
    rel: &str,
) -> Result<(), SyncError> {
    if rel.is_empty() {
        return Ok(());
    }
    safe_rel(rel)?;
    let local = config.local_dir.join(rel);
    let prefix = format!("{rel}/");
    let tracked: Vec<String> = state
        .files
        .keys()
        .filter(|path| *path == rel || path.starts_with(&prefix))
        .cloned()
        .collect();

    // Never follow a symlink out of the mirror.
    if has_symlink_parent(&config.local_dir, &local) {
        return Err(SyncError::Protocol(format!(
            "refusing to delete /{rel}: a symlink is in the path"
        )));
    }
    let is_symlink = std::fs::symlink_metadata(&local)
        .map(|metadata| metadata.file_type().is_symlink())
        .unwrap_or(false);
    if is_symlink {
        std::fs::remove_file(&local)?;
    } else if local.is_dir() {
        for file in &tracked {
            remove_local_file(config, state, report, file)?;
        }
        // Conflict copies (and any untracked local files) keep the directory.
        remove_empty_dirs(&local)?;
    } else if local.exists() {
        if state.files.contains_key(rel) {
            remove_local_file(config, state, report, rel)?;
        } else {
            let conflict = conflict_path(&local);
            std::fs::rename(&local, &conflict)?;
            record_conflict(state, &config.local_dir, &conflict);
            report.conflicts += 1;
        }
    }
    state
        .files
        .retain(|path, _| path != rel && !path.starts_with(&prefix));
    state
        .keys
        .retain(|path, _| path != rel && !path.starts_with(&prefix));
    state
        .dirs
        .retain(|path, _| path != rel && !path.starts_with(&prefix));
    Ok(())
}

/// Removes empty directories bottom-up. Returns whether `dir` itself was
/// removed.
fn remove_empty_dirs(dir: &Path) -> Result<bool, SyncError> {
    let mut empty = true;
    for entry in std::fs::read_dir(dir)? {
        let entry = entry?;
        let path = entry.path();
        if entry.file_type()?.is_dir() {
            if !remove_empty_dirs(&path)? {
                empty = false;
            }
        } else {
            empty = false;
        }
    }
    if empty {
        std::fs::remove_dir(dir)?;
        Ok(true)
    } else {
        Ok(false)
    }
}

/// Applies a server-side move/rename locally. Returns false when the
/// destination already exists locally (caller falls back to a full pull).
fn apply_remote_move(
    config: &SyncConfig,
    state: &mut State,
    from_rel: &str,
    to_rel: &str,
    from_server: &str,
    to_server: &str,
    kind: Option<&str>,
) -> Result<bool, SyncError> {
    safe_rel(from_rel)?;
    safe_rel(to_rel)?;
    let from_local = config.local_dir.join(from_rel);
    let to_local = config.local_dir.join(to_rel);
    let from_meta = std::fs::symlink_metadata(&from_local).ok();
    let is_dir = from_meta
        .as_ref()
        .map(|metadata| metadata.is_dir())
        .unwrap_or(kind == Some("dir"));
    if to_local.exists() || std::fs::symlink_metadata(&to_local).is_ok() {
        // The local move may already be applied: this is the owner's next
        // pass replaying its own change-feed MOVE. Only accept that when the
        // source is gone and the destination is already tracked.
        let destination_tracked = state.files.contains_key(to_rel)
            || state
                .files
                .keys()
                .any(|path| path.starts_with(&format!("{to_rel}/")));
        if from_meta.is_none() && destination_tracked {
            if is_dir {
                move_state_subtree(state, from_rel, to_rel, from_server, to_server);
            } else {
                if let Some(mut known) = state.files.remove(from_rel) {
                    known.server_path = Some(to_server.to_string());
                    state.files.insert(to_rel.to_string(), known);
                }
                if let Some(file) = state.files.get_mut(to_rel) {
                    file.server_path = Some(to_server.to_string());
                }
                if let Some(key) = state.keys.remove(from_rel) {
                    state.keys.insert(to_rel.to_string(), key);
                }
            }
            return Ok(true);
        }
        return Ok(false);
    }
    if has_symlink_parent(&config.local_dir, &from_local)
        || has_symlink_parent(&config.local_dir, &to_local)
    {
        return Err(SyncError::Protocol(format!(
            "refusing to move /{from_rel} to /{to_rel}: a symlink is in the path"
        )));
    }
    if let Some(parent) = to_local.parent() {
        std::fs::create_dir_all(parent)?;
    }
    if from_meta.is_some() {
        std::fs::rename(&from_local, &to_local)?;
    }
    if is_dir {
        move_state_subtree(state, from_rel, to_rel, from_server, to_server);
    } else {
        if let Some(mut known) = state.files.remove(from_rel) {
            known.server_path = Some(to_server.to_string());
            state.files.insert(to_rel.to_string(), known);
        }
        if let Some(key) = state.keys.remove(from_rel) {
            state.keys.insert(to_rel.to_string(), key);
        }
    }
    Ok(true)
}

fn move_state_subtree(
    state: &mut State,
    from_rel: &str,
    to_rel: &str,
    from_server: &str,
    to_server: &str,
) {
    let prefix = format!("{from_rel}/");
    let files: Vec<(String, StateFile)> = state
        .files
        .iter()
        .filter(|(path, _)| path.starts_with(&prefix))
        .map(|(path, file)| (path.clone(), file.clone()))
        .collect();
    for (old_rel, mut file) in files {
        let suffix = &old_rel[prefix.len()..];
        let new_rel = format!("{to_rel}/{suffix}");
        if let Some(path) = file.server_path.as_mut()
            && let Some(rest) = path.strip_prefix(from_server)
        {
            *path = format!("{to_server}{rest}");
        }
        state.files.remove(&old_rel);
        state.files.insert(new_rel, file);
    }
    let keys: Vec<(String, String)> = state
        .keys
        .iter()
        .filter(|(path, _)| path.starts_with(&prefix))
        .map(|(path, key)| (path.clone(), key.clone()))
        .collect();
    for (old_rel, key) in keys {
        let suffix = &old_rel[prefix.len()..];
        state.keys.remove(&old_rel);
        state.keys.insert(format!("{to_rel}/{suffix}"), key);
    }

    let local_dirs: Vec<(String, String, i64)> = state
        .dirs
        .iter()
        .filter(|(path, _)| *path == from_rel || path.starts_with(&prefix))
        .map(|(path, mtime)| {
            let new_rel = if path == from_rel {
                to_rel.to_string()
            } else {
                format!("{to_rel}/{}", &path[prefix.len()..])
            };
            (path.clone(), new_rel, *mtime)
        })
        .collect();
    for (old_path, new_path, mtime) in local_dirs {
        state.dirs.remove(&old_path);
        state.dirs.insert(new_path, mtime);
    }

    let from_prefix = from_server.trim_end_matches('/');
    let to_prefix = to_server.trim_end_matches('/');
    let dirs: Vec<(String, String)> = state
        .created_dirs
        .iter()
        .filter(|path| *path == from_prefix || path.starts_with(&format!("{from_prefix}/")))
        .map(|path| {
            (
                path.clone(),
                format!(
                    "{to_prefix}{}",
                    path.strip_prefix(from_prefix).unwrap_or_default()
                ),
            )
        })
        .collect();
    for (old_path, new_path) in dirs {
        state.created_dirs.remove(&old_path);
        state.created_dirs.insert(new_path);
    }
}

/// The change-feed head, or `None` on a server predating `/api/sync/head`.
async fn change_head(http: &Http) -> Result<Option<i64>, SyncError> {
    let path = "/api/sync/head";
    let (status, body) = http.get_json(path).await?;
    if status == 404 {
        return Ok(None);
    }
    if status != 200 {
        return Err(SyncError::Server {
            status,
            path: path.to_string(),
        });
    }
    Ok(body["change_seq"].as_i64())
}

async fn load_file_key(
    http: &Http,
    state: &mut State,
    e2ee: &E2ee,
    mls: Option<&mut crate::mls::MlsClient>,
    rel: &str,
    server_path: &str,
) -> Result<FileKey, SyncError> {
    if let Some(cached) = state.keys.get(rel).cloned() {
        let cached_result: Result<FileKey, SyncError> = (|| {
            let wrapped = STANDARD
                .decode(&cached)
                .map_err(|error| SyncError::E2ee(format!("cached key: {error}")))?;
            Ok(e2ee.master.unwrap_file_key(&wrapped)?)
        })();
        match cached_result {
            Ok(key) => return Ok(key),
            Err(_) => {
                // Stale/corrupt cache (e.g. rotated key): drop it and fetch
                // once from the server below.
                state.keys.remove(rel);
            }
        }
    }
    let path = format!("/api/files/key?path={}", encode(server_path));
    let (status, body) = http.get_json(&path).await?;
    let mut key_error = None;
    if status == 200
        && let Some(encoded) = body["wrapped_key"].as_str()
    {
        match STANDARD
            .decode(encoded)
            .map_err(|error| SyncError::E2ee(format!("file key: {error}")))
            .and_then(|wrapped| Ok(e2ee.master.unwrap_file_key(&wrapped)?))
        {
            Ok(key) => {
                state.keys.insert(rel.to_string(), encoded.to_string());
                return Ok(key);
            }
            Err(error) => key_error = Some(error),
        }
    } else if status != 200 && status != 404 {
        return Err(SyncError::Server { status, path });
    }
    // A recipient may have written this file into an MLS-managed folder;
    // its node key is not wrapped for us, but the share keyring is.
    if let Some(mls) = mls
        && let Some(key) = mls.file_key(http, &e2ee.master, server_path).await?
    {
        return Ok(key);
    }
    Err(key_error.unwrap_or_else(|| {
        SyncError::E2ee(format!("no file key for {server_path} (HTTP {status})"))
    }))
}

/// Fetches and unwraps the share key for a file shared with this user.
async fn load_shared_file_key(
    http: &Http,
    state: &mut State,
    e2ee: &E2ee,
    server_path: &str,
) -> Result<FileKey, SyncError> {
    if let Some(cached) = state.keys.get(server_path).cloned() {
        let cached_result: Result<FileKey, SyncError> = (|| {
            let wrapped = STANDARD
                .decode(&cached)
                .map_err(|error| SyncError::E2ee(format!("cached share key: {error}")))?;
            Ok(e2ee.identity.unwrap_file_key(&wrapped)?)
        })();
        match cached_result {
            Ok(key) => return Ok(key),
            Err(_) => {
                state.keys.remove(server_path);
            }
        }
    }
    let path = format!("/api/e2ee/share-key?path={}", encode(server_path));
    let (status, body) = http.get_json(&path).await?;
    if status != 200 {
        return Err(SyncError::E2ee(format!(
            "no share key for {server_path}; ask the owner to re-share it"
        )));
    }
    let encoded = body["wrapped_key"]
        .as_str()
        .ok_or_else(|| SyncError::E2ee("malformed share key response".to_string()))?;
    let wrapped = STANDARD
        .decode(encoded)
        .map_err(|error| SyncError::E2ee(format!("share key: {error}")))?;
    let file_key = e2ee.identity.unwrap_file_key(&wrapped)?;
    state
        .keys
        .insert(server_path.to_string(), encoded.to_string());
    Ok(file_key)
}

/// Loads an existing file key or generates one for a new encrypted file.
///
/// Returns the key plus, for new files, the wrapped blob to upload after
/// the manifest commit has created the node (the server stores keys per
/// node, so the node must exist first).
async fn fetch_or_create_file_key(
    http: &Http,
    state: &mut State,
    mls: Option<&mut crate::mls::MlsClient>,
    e2ee: &E2ee,
    rel: &str,
    server_path: &str,
) -> Result<(FileKey, Option<Vec<u8>>), SyncError> {
    if let Some(cached) = state.keys.get(rel) {
        let wrapped = STANDARD
            .decode(cached)
            .map_err(|error| SyncError::E2ee(format!("cached key: {error}")))?;
        return Ok((e2ee.master.unwrap_file_key(&wrapped)?, None));
    }
    let path = format!("/api/files/key?path={}", encode(server_path));
    let (status, body) = http.get_json(&path).await?;
    match status {
        200 => {
            let encoded = body["wrapped_key"]
                .as_str()
                .ok_or_else(|| SyncError::E2ee("malformed file key response".to_string()))?;
            let wrapped = STANDARD
                .decode(encoded)
                .map_err(|error| SyncError::E2ee(format!("file key: {error}")))?;
            match e2ee.master.unwrap_file_key(&wrapped) {
                Ok(file_key) => {
                    state.keys.insert(rel.to_string(), encoded.to_string());
                    Ok((file_key, None))
                }
                Err(_) => {
                    if let Some(mls) = mls
                        && let Some(key) = mls.file_key(http, &e2ee.master, server_path).await?
                    {
                        return Ok((key, None));
                    }
                    Err(SyncError::E2ee(format!(
                        "the file key for {server_path} is not wrapped for this account"
                    )))
                }
            }
        }
        404 => {
            if let Some(mls) = mls
                && let Some(key) = mls.file_key(http, &e2ee.master, server_path).await?
            {
                return Ok((key, None));
            }
            let file_key = FileKey::generate()?;
            let wrapped = e2ee.master.wrap_file_key(&file_key)?;
            Ok((file_key, Some(wrapped)))
        }
        status => Err(SyncError::Server { status, path }),
    }
}

async fn chunk_bytes(
    http: &Http,
    config: &SyncConfig,
    hash: &str,
    context: Option<&str>,
) -> Result<Vec<u8>, SyncError> {
    let cached = config
        .local_dir
        .join(".kolimi")
        .join("chunks")
        .join(&hash[..2])
        .join(hash);
    if let Ok(bytes) = std::fs::read(&cached) {
        // Only serve a cache hit that actually matches the requested hash;
        // a torn write or bit-rot must not be trusted (it would be hashed
        // into a content_id and pushed back as "correct").
        if kolimi_chunk::Hash::of(&bytes).to_hex() == *hash {
            return Ok(bytes);
        }
        let _ = std::fs::remove_file(&cached);
    }
    let path = match context {
        Some(context) => format!("/api/chunks/{hash}?path={}", encode(context)),
        None => format!("/api/chunks/{hash}"),
    };
    let (status, bytes) = http.get(&path).await?;
    if status != 200 {
        return Err(SyncError::Server { status, path });
    }
    if let Some(parent) = cached.parent() {
        std::fs::create_dir_all(parent)?;
    }
    {
        let mut file = std::fs::File::create(&cached)?;
        file.write_all(&bytes)?;
        file.sync_all()?;
    }
    Ok(bytes)
}

#[allow(clippy::too_many_arguments)]
async fn push(
    http: &Http,
    config: &SyncConfig,
    root: &str,
    e2ee: Option<&E2ee>,
    mut mls: Option<&mut crate::mls::MlsClient>,
    policy: &EncryptPolicy,
    state: &mut State,
    report: &mut SyncReport,
) -> Result<(), SyncError> {
    // Existing server paths keyed by local relative path. This keeps a
    // legacy plaintext-named file (created before names were encrypted) in
    // place instead of creating a second, encoded copy beside it. State
    // records the path after the first sync; only an old state file needs
    // the one-time full tree map.
    let mut stored_paths: std::collections::HashMap<String, String> = state
        .files
        .iter()
        .filter_map(|(rel, file)| {
            file.server_path
                .as_ref()
                .map(|path| (rel.clone(), path.clone()))
        })
        .collect();
    if e2ee.is_some()
        && state
            .files
            .values()
            .any(|file| !file.shared && file.server_path.is_none())
    {
        stored_paths.extend(server_path_map(http, root, e2ee).await?);
        // Backfill the cache for unchanged files so this is a one-time walk.
        for (rel, file) in &mut state.files {
            if file.server_path.is_none()
                && let Some(path) = stored_paths.get(rel)
            {
                file.server_path = Some(path.clone());
            }
        }
    }
    let mut locals: Vec<String> = Vec::new();
    // Drop conflict-copy records whose file no longer exists, then collect.
    state
        .conflicts
        .retain(|rel| config.local_dir.join(rel).exists());
    // Incremental push: unchanged directories are not enumerated. Their
    // tracked files are still stat'ed, so content edits are caught; new or
    // removed entries change the directory mtime and trigger a scan.
    let known_files = files_by_parent(state);
    let known_dirs = dirs_by_parent(state);
    let mut visited_dirs = BTreeMap::new();
    collect_changed_files(
        &config.local_dir,
        &config.local_dir,
        &mut locals,
        state,
        &known_files,
        &known_dirs,
        &mut visited_dirs,
        report,
    )?;
    // Writable received shares are the one exception to the read-only
    // `Shared with me/` mirror. Only MLS write mounts are ever uploaded.
    let shared_writes = match e2ee {
        Some(e2ee) if e2ee.mls => {
            let shares = load_shared_names(http, Some(e2ee)).await?;
            shared_write_mounts(&shares, root)
        }
        _ => Vec::new(),
    };
    for mount in &shared_writes {
        let dir = config.local_dir.join(&mount.local_prefix);
        if dir.is_dir() {
            collect_changed_files(
                &config.local_dir,
                &dir,
                &mut locals,
                state,
                &known_files,
                &known_dirs,
                &mut visited_dirs,
                report,
            )?;
        } else if dir.is_file() && mount.key.is_none() {
            // A writable single-file share: include the mount itself.
            locals.push(mount.local_prefix.clone());
        }
    }
    locals.sort();
    locals.dedup();
    state.dirs = visited_dirs;

    // Deleted tracked files keyed by inode, for local rename detection.
    // Ambiguous identities (hard links) are dropped.
    let mut rename_candidates: BTreeMap<(u64, u64), Option<String>> = BTreeMap::new();
    for (rel, known) in &state.files {
        if known.deleted || known.shared {
            continue;
        }
        let local = config.local_dir.join(rel);
        if local.exists() || local.symlink_metadata().is_ok() {
            continue;
        }
        let (Some(dev), Some(ino)) = (known.dev, known.ino) else {
            continue;
        };
        match rename_candidates.entry((dev, ino)) {
            std::collections::btree_map::Entry::Vacant(entry) => {
                entry.insert(Some(rel.clone()));
            }
            std::collections::btree_map::Entry::Occupied(mut entry) => {
                entry.insert(None);
            }
        }
    }

    // Create remote directories for every parent path first.
    let mut dirs: BTreeSet<String> = BTreeSet::new();
    if !root.is_empty() {
        dirs.insert(root.to_string());
    }
    for rel in &locals {
        if shared_mount_for(&shared_writes, rel).is_some() {
            continue;
        }
        let mut parts: Vec<&str> = rel.split('/').collect();
        parts.pop();
        let mut current = String::new();
        for part in parts {
            current.push('/');
            current.push_str(part);
            let local_rel = current.trim_start_matches('/');
            let stored = match stored_paths.get(local_rel) {
                Some(stored) => stored.clone(),
                None => remote_rel(root, local_rel, policy, e2ee)?,
            };
            dirs.insert(stored);
        }
    }
    for dir in &dirs {
        if state.created_dirs.contains(dir) {
            continue;
        }
        mkcol(http, dir).await?;
        state.created_dirs.insert(dir.clone());
    }

    for rel in locals {
        let local_path = config.local_dir.join(&rel);
        let metadata = std::fs::metadata(&local_path)?;
        let mtime = mtime_ns(&local_path)?;
        let known = state.files.get(&rel).cloned();
        if let Some(known) = &known
            && !known.deleted
            && !known.missing
            && known.size == metadata.len()
            && known.mtime_ns == mtime
        {
            continue;
        }
        let shared = shared_mount_for(&shared_writes, &rel);
        let (remote_path, shared_parents) = match &shared {
            Some((mount, inside)) => {
                let (path, parents) = mount.encode(inside)?;
                (path, parents)
            }
            None => (
                match stored_paths.get(&rel) {
                    Some(stored) => stored.clone(),
                    None => remote_rel(root, &rel, policy, e2ee)?,
                },
                Vec::new(),
            ),
        };
        // Ensure the encoded parent folders exist in the owner's tree.
        for parent in &shared_parents {
            if state.created_dirs.contains(parent) {
                continue;
            }
            mkcol(http, parent).await?;
            state.created_dirs.insert(parent.clone());
        }
        // A local rename keeps the inode and the content unchanged. Move the
        // remote node instead of deleting and re-uploading it.
        if known
            .as_ref()
            .is_none_or(|known| known.deleted || known.missing)
            && let Some((dev, ino)) = file_identity(&metadata)
            && let Some(Some(old_rel)) = rename_candidates.remove(&(dev, ino))
            && let Some(old) = state.files.get(&old_rel).cloned()
            && old.size == metadata.len()
            && old.mtime_ns == mtime
            && policy.covers(&old_rel) == (policy.covers(&rel) || shared.is_some())
        {
            let old_server = old
                .server_path
                .clone()
                .or_else(|| stored_paths.get(&old_rel).cloned())
                .or_else(|| remote_rel(root, &old_rel, policy, e2ee).ok());
            if let Some(old_server) = old_server {
                let status = http.dav_move(&old_server, &remote_path).await?;
                if status == 201 || status == 204 {
                    state.files.remove(&old_rel);
                    if let Some(key) = state.keys.remove(&old_rel) {
                        state.keys.insert(rel.clone(), key);
                    }
                    let (dev, ino) = identity_fields(&metadata);
                    state.files.insert(
                        rel.clone(),
                        StateFile {
                            content_id: old.content_id,
                            size: metadata.len(),
                            mtime_ns: mtime,
                            deleted: false,
                            missing: false,
                            shared: shared.is_some() || old.shared,
                            server_path: Some(remote_path.clone()),
                            dev,
                            ino,
                        },
                    );
                    report.moved += 1;
                    continue;
                }
            }
        }
        // Pre-check: when we have a known content_id, fetch the current
        // remote manifest and compare before uploading any chunks. If the
        // server moved on, take the 409-conflict path locally (keep the
        // server version, preserve local edits) without uploading.
        if let Some(known) = known {
            let manifest_path = format!("/api/files/manifest?path={}", encode(&remote_path));
            let (status, manifest_value) = http.get_json(&manifest_path).await?;
            if status == 200
                && let Ok(remote_manifest) = serde_json::from_value::<Manifest>(manifest_value)
                && remote_manifest.content_id().to_hex() != known.content_id
            {
                let conflict = conflict_path(&local_path);
                std::fs::rename(&local_path, &conflict)?;
                record_conflict(state, &config.local_dir, &conflict);
                state.files.remove(&rel);
                state.keys.remove(&rel);
                report.conflicts += 1;
                continue;
            }
        }
        let data = std::fs::read(&local_path)?;
        // Hide the exact length from the server: header + zero padding to a
        // coarse bucket, inside the ciphertext.
        let encrypt_this = policy.covers(&rel) || shared.is_some();
        let padded = encrypt_this.then(|| kolimi_crypto::pad_file(&data));
        let encrypted_source = padded
            .as_ref()
            .map(|bytes| bytes.as_slice())
            .unwrap_or(&data);
        let mut pending_key: Option<Vec<u8>> = None;
        let mut file_key: Option<FileKey> = None;
        if encrypt_this && e2ee.is_none() {
            // An encrypted folder must never receive plaintext, even as a
            // fallback: refuse rather than leak.
            return Err(SyncError::Locked(format!(
                "/{rel} is in an encrypted folder — unlock encryption (passphrase or device key) before syncing it"
            )));
        }
        let manifest = if let Some(e2ee) = e2ee.filter(|_| encrypt_this) {
            // Encrypt-then-chunk (RFC 0007): chunk boundaries follow the
            // plaintext so edits stay delta-friendly; the manifest hashes
            // ciphertext chunks.
            let (key, pending) = if shared.is_some() {
                let existing = match mls.as_deref_mut() {
                    Some(mls) => mls.file_key(http, &e2ee.master, &remote_path).await?,
                    None => None,
                };
                let key = match existing {
                    Some(key) => key,
                    None => FileKey::generate()?,
                };
                // The node still carries an opaque wrapped key so the server
                // flags the file encrypted; group members read the MLS
                // keyring instead.
                let wrapped = e2ee.master.wrap_file_key(&key)?;
                (key, Some(wrapped))
            } else {
                fetch_or_create_file_key(http, state, mls.as_deref_mut(), e2ee, &rel, &remote_path)
                    .await?
            };
            pending_key = pending;
            let mut chunks = Vec::new();
            let mut total = 0u64;
            for chunk in chunker::split(encrypted_source) {
                let ciphertext = key.encrypt_chunk(chunk.data)?;
                total += ciphertext.len() as u64;
                chunks.push(ChunkRef {
                    hash: Hash::of(&ciphertext),
                    len: ciphertext.len() as u32,
                });
            }
            file_key = Some(key);
            Manifest {
                version: Manifest::VERSION,
                size: total,
                chunks,
            }
        } else {
            Manifest::for_data(&data)
        };

        // Ask the server which chunks it is missing before uploading, so an
        // edit only sends the chunks that actually changed. When the server
        // predates the endpoint (`missing` is `None`), upload every chunk.
        let chunk_context = shared.as_ref().map(|(_, _)| remote_path.as_str());
        let missing = http
            .chunks_missing(
                &manifest
                    .chunks
                    .iter()
                    .map(|chunk| chunk.hash)
                    .collect::<Vec<_>>(),
                chunk_context,
            )
            .await?;
        let needs_upload = |hash: &Hash| match &missing {
            Some(set) => set.contains(hash),
            None => true,
        };

        if let Some(key) = &file_key {
            for chunk in chunker::split(encrypted_source) {
                let ciphertext = key.encrypt_chunk(chunk.data)?;
                if !needs_upload(&Hash::of(&ciphertext)) {
                    continue;
                }
                let path = match chunk_context {
                    Some(context) => format!(
                        "/api/chunks/{}?path={}",
                        Hash::of(&ciphertext).to_hex(),
                        encode(context)
                    ),
                    None => format!("/api/chunks/{}", Hash::of(&ciphertext).to_hex()),
                };
                let status = http.put_bytes(&path, &ciphertext).await?;
                if status != 201 && status != 204 {
                    return Err(SyncError::Server { status, path });
                }
            }
        } else {
            for chunk in chunker::split(&data) {
                if !needs_upload(&chunk.hash) {
                    continue;
                }
                let path = match chunk_context {
                    Some(context) => format!(
                        "/api/chunks/{}?path={}",
                        chunk.hash.to_hex(),
                        encode(context)
                    ),
                    None => format!("/api/chunks/{}", chunk.hash.to_hex()),
                };
                let status = http.put_bytes(&path, chunk.data).await?;
                if status != 201 && status != 204 {
                    return Err(SyncError::Server { status, path });
                }
            }
        }
        let content_id = manifest.content_id().to_hex();
        let mut path = format!("/api/files?path={}", encode(&remote_path));
        if let Some(known) = state.files.get(&rel) {
            path.push_str(&format!("&if_content_id={}", known.content_id));
        }
        // Send the wrapped key with the manifest: one request, so a crash
        // can never leave ciphertext on the server without its key, and the
        // server can enforce "encrypted folders require a key".
        let mut body = serde_json::to_value(&manifest)?;
        if let Some(wrapped) = &pending_key {
            body["wrapped_key"] = serde_json::json!(STANDARD.encode(wrapped));
        }
        let (status, _) = http.put_json(&path, &body).await?;
        match status {
            200 => {
                if let Some(wrapped) = pending_key {
                    // The node now exists: store the wrapped file key so
                    // the server can flag the file as encrypted.
                    let key_path = format!("/api/files/key?path={}", encode(&remote_path));
                    let status = http.put_bytes(&key_path, &wrapped).await?;
                    if status != 204 {
                        // Roll back the just-committed node: without its key
                        // the server would serve the ciphertext as plaintext.
                        let rollback = format!("/dav{}", encode_path(&remote_path));
                        let _ = http.delete(&rollback).await;
                        return Err(SyncError::Server {
                            status,
                            path: key_path,
                        });
                    }
                    state.keys.insert(rel.clone(), STANDARD.encode(&wrapped));
                }
                if let (Some(mls), Some(key), Some(e2ee)) =
                    (mls.as_deref_mut(), file_key.as_ref(), e2ee)
                {
                    mls.record_file_key(http, &e2ee.master, &remote_path, key)
                        .await?;
                }
                let (dev, ino) = identity_fields(&metadata);
                state.files.insert(
                    rel,
                    StateFile {
                        content_id,
                        size: metadata.len(),
                        mtime_ns: mtime,
                        deleted: false,
                        missing: false,
                        shared: shared.is_some(),
                        server_path: Some(remote_path.clone()),
                        dev,
                        ino,
                    },
                );
                report.pushed += 1;
            }
            409 => {
                // Keep the server version; preserve local edits alongside.
                let conflict = conflict_path(&local_path);
                std::fs::rename(&local_path, &conflict)?;
                record_conflict(state, &config.local_dir, &conflict);
                state.files.remove(&rel);
                state.keys.remove(&rel);
                report.conflicts += 1;
            }
            // A missing parent (e.g. the remote folder was deleted) surfaces
            // as 400 here because MKCOL was skipped via `created_dirs`.
            // Evict the cached parents so the next pass re-creates them.
            400 => {
                let mut prefix = String::new();
                let mut parts: Vec<&str> = rel.split('/').collect();
                parts.pop();
                for part in parts {
                    prefix.push('/');
                    prefix.push_str(part);
                    state.created_dirs.remove(&format!("{root}{prefix}"));
                }
                state.created_dirs.remove(root);
                return Err(SyncError::Server { status, path });
            }
            status => return Err(SyncError::Server { status, path }),
        }
    }

    // Local deletions propagate: any known file that is gone locally (and
    // was not already removed by pull) is deleted remotely. Read-only
    // received shares are never deleted; a writable MLS share is.
    //
    // Group by the shallowest missing ancestor directory so deleting a whole
    // local folder is one DELETE instead of one per file. A group is only
    // used when every tracked file below it is missing locally.
    let missing: Vec<(String, bool)> = state
        .files
        .iter()
        .filter(|(rel, _)| !config.local_dir.join(rel.as_str()).exists())
        .map(|(rel, known)| (rel.clone(), known.shared))
        .collect();
    let missing_set: HashSet<String> = missing.iter().map(|(rel, _)| rel.clone()).collect();
    let mut groups: BTreeMap<String, Vec<(String, bool)>> = BTreeMap::new();
    for (rel, was_shared) in missing {
        let key = missing_ancestor(config, &rel).unwrap_or_else(|| rel.clone());
        groups.entry(key).or_default().push((rel, was_shared));
    }
    let mut final_groups: BTreeMap<String, Vec<(String, bool)>> = BTreeMap::new();
    for (key, files) in groups {
        let is_dir = files[0].0 != key;
        let prefix = format!("{key}/");
        let all_missing = !is_dir
            || state
                .files
                .keys()
                .filter(|path| path.starts_with(&prefix))
                .all(|path| missing_set.contains(path));
        if all_missing {
            final_groups.insert(key, files);
        } else {
            for (rel, was_shared) in files {
                final_groups.insert(rel.clone(), vec![(rel, was_shared)]);
            }
        }
    }

    for (key, files) in final_groups {
        let group_is_dir = files[0].0 != key;
        let was_shared = files[0].1;
        let target = if was_shared {
            match shared_mount_for(&shared_writes, &key) {
                // Recipients cannot delete a share's mount root; for a
                // single-file share the root *is* the file, so leave it to
                // the next pull to restore the local copy.
                Some((mount, _)) if mount.key.is_none() => continue,
                Some((mount, inside)) => mount.encode(&inside)?.0,
                None => continue,
            }
        } else if group_is_dir {
            let depth_diff = files[0]
                .0
                .split('/')
                .count()
                .saturating_sub(key.split('/').count());
            let from_stored = stored_paths.get(&files[0].0).and_then(|sample| {
                let mut current = sample.as_str();
                for _ in 0..depth_diff {
                    current = current.rsplit_once('/')?.0;
                }
                (!current.is_empty() && current != root).then(|| current.to_string())
            });
            match from_stored {
                Some(stored) => stored,
                None => remote_rel(root, &key, policy, e2ee)?,
            }
        } else if let Some(stored) = stored_paths.get(&key) {
            stored.clone()
        } else {
            remote_rel(root, &key, policy, e2ee)?
        };
        let path = format!("/dav{}", encode_path(&target));
        let status = http.delete(&path).await?;
        if status != 204 && status != 404 {
            return Err(SyncError::Server { status, path });
        }
        if !group_is_dir && let (Some(mls), Some(e2ee)) = (mls.as_deref_mut(), e2ee) {
            mls.remove_file_key(http, &e2ee.master, &target).await?;
        }
        for (rel, _) in &files {
            state.files.remove(rel);
            state.keys.remove(rel);
        }
        report.removed_remote += files.len() as u64;
    }
    Ok(())
}

/// The shallowest ancestor directory of `rel` that is missing locally.
/// Returns `None` when the file itself is missing but its parent exists.
fn missing_ancestor(config: &SyncConfig, rel: &str) -> Option<String> {
    let mut parts = rel.split('/').peekable();
    let mut prefix = String::new();
    while let Some(part) = parts.next() {
        if parts.peek().is_none() {
            break;
        }
        if !prefix.is_empty() {
            prefix.push('/');
        }
        prefix.push_str(part);
        if !config.local_dir.join(&prefix).exists() {
            return Some(prefix);
        }
    }
    None
}

async fn mkcol(http: &Http, dir: &str) -> Result<(), SyncError> {
    let path = format!("/dav{}", encode_path(dir));
    let method = reqwest::Method::from_bytes(b"MKCOL").map_err(|error| SyncError::Server {
        status: 0,
        path: format!("{path} ({error})"),
    })?;
    let response = http
        .auth(http.client.request(method, http.url(&path)))
        .send()
        .await?;
    let status = response.status().as_u16();
    // 201 created, 405 already exists.
    if status != 201 && status != 405 {
        return Err(SyncError::Server { status, path });
    }
    Ok(())
}

/// Records a local-only conflict copy (relative path) so `collect_files`
/// Never pushes it back to the server.
fn record_conflict(state: &mut State, local_dir: &Path, conflict: &Path) {
    if let Ok(rel) = conflict.strip_prefix(local_dir) {
        state
            .conflicts
            .insert(rel.to_string_lossy().to_string().replace('\\', "/"));
    }
}

fn conflict_path(local: &Path) -> PathBuf {
    let stamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let name = local
        .file_name()
        .map(|name| name.to_string_lossy().to_string())
        .unwrap_or_else(|| "file".to_string());
    local.with_file_name(format!("{name}.conflict-{stamp}"))
}

/// Direct child files by parent relative path (`""` = sync root).
fn files_by_parent(state: &State) -> BTreeMap<String, Vec<String>> {
    let mut out: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for rel in state.files.keys() {
        out.entry(parent_rel(rel)).or_default().push(rel.clone());
    }
    out
}

/// Direct child directories by parent relative path (`""` = sync root).
fn dirs_by_parent(state: &State) -> BTreeMap<String, Vec<String>> {
    let mut out: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for rel in state.dirs.keys() {
        if !rel.is_empty() {
            out.entry(parent_rel(rel)).or_default().push(rel.clone());
        }
    }
    out
}

fn parent_rel(rel: &str) -> String {
    rel.rsplit_once('/')
        .map(|(parent, _)| parent.to_string())
        .unwrap_or_default()
}

fn relative_path(root: &Path, path: &Path) -> String {
    path.strip_prefix(root)
        .map(|path| path.to_string_lossy().replace('\\', "/"))
        .unwrap_or_default()
}

/// Collects local files that need pushing.
///
/// A directory whose mtime matches the last scan is not re-enumerated: its
/// tracked files are stat'ed, its known subdirectories are visited with the
/// same rule, and nothing else can have appeared without changing the
/// directory mtime. New, removed, or renamed entries change the mtime and
/// force a full `read_dir` of that directory.
#[allow(clippy::too_many_arguments)]
fn collect_changed_files(
    root: &Path,
    dir: &Path,
    out: &mut Vec<String>,
    state: &State,
    known_files: &BTreeMap<String, Vec<String>>,
    known_dirs: &BTreeMap<String, Vec<String>>,
    visited: &mut BTreeMap<String, i64>,
    report: &mut SyncReport,
) -> Result<(), SyncError> {
    let rel_dir = relative_path(root, dir);
    let mtime = match mtime_ns(dir) {
        Ok(mtime) => mtime,
        Err(SyncError::Io(error)) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error),
    };
    if state.dirs.get(&rel_dir) == Some(&mtime) {
        report.dirs_cached += 1;
        if let Some(files) = known_files.get(&rel_dir) {
            for rel in files {
                maybe_add_changed_file(root, rel, out, state)?;
            }
        }
        if let Some(dirs) = known_dirs.get(&rel_dir) {
            for child in dirs {
                collect_changed_files(
                    root,
                    &root.join(child),
                    out,
                    state,
                    known_files,
                    known_dirs,
                    visited,
                    report,
                )?;
            }
        }
    } else {
        report.dirs_walked += 1;
        for entry in std::fs::read_dir(dir)? {
            let entry = entry?;
            // Never follow symlinks: they can point outside the root (reading
            // files we must not mirror) or form cycles (infinite recursion).
            let file_type = entry.file_type()?;
            if file_type.is_symlink() {
                continue;
            }
            let path = entry.path();
            let name = entry.file_name().to_string_lossy().to_string();
            if name == ".kolimi" {
                continue;
            }
            // Shared files are read-only mirrors of someone else's tree.
            if name == SHARED_MOUNT && dir == root {
                continue;
            }
            if file_type.is_dir() {
                collect_changed_files(
                    root,
                    &path,
                    out,
                    state,
                    known_files,
                    known_dirs,
                    visited,
                    report,
                )?;
            } else if file_type.is_file() {
                let rel = relative_path(root, &path);
                maybe_add_changed_file(root, &rel, out, state)?;
            }
        }
    }
    visited.insert(rel_dir, mtime);
    Ok(())
}

fn maybe_add_changed_file(
    root: &Path,
    rel: &str,
    out: &mut Vec<String>,
    state: &State,
) -> Result<(), SyncError> {
    if state.conflicts.contains(rel) {
        return Ok(());
    }
    let path = root.join(rel);
    let metadata = match std::fs::metadata(&path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error.into()),
    };
    let changed = match state.files.get(rel) {
        Some(known) => {
            known.deleted || known.size != metadata.len() || known.mtime_ns != mtime_ns(&path)?
        }
        None => true,
    };
    if changed {
        out.push(rel.to_string());
    }
    Ok(())
}

/// Recursively lists every local file below `dir`. Used by share operations,
/// which need the full subtree rather than the incremental change set.
fn collect_all_files(
    root: &Path,
    dir: &Path,
    out: &mut Vec<String>,
    state: &State,
) -> Result<(), SyncError> {
    for entry in std::fs::read_dir(dir)? {
        let entry = entry?;
        let file_type = entry.file_type()?;
        if file_type.is_symlink() {
            continue;
        }
        let path = entry.path();
        let name = entry.file_name().to_string_lossy().to_string();
        if name == ".kolimi" {
            continue;
        }
        if name == SHARED_MOUNT && dir == root {
            continue;
        }
        if file_type.is_dir() {
            collect_all_files(root, &path, out, state)?;
        } else if file_type.is_file() {
            let rel = relative_path(root, &path);
            if state.conflicts.contains(&rel) {
                continue;
            }
            out.push(rel);
        }
    }
    Ok(())
}

fn mtime_ns(path: &Path) -> Result<i64, SyncError> {
    let modified = std::fs::metadata(path)?.modified()?;
    Ok(modified
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_nanos() as i64)
        .unwrap_or(1))
}

/// Stable file identity for rename detection. `None` on platforms without
/// inode numbers (renames then fall back to delete + upload).
fn file_identity(metadata: &std::fs::Metadata) -> Option<(u64, u64)> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        Some((metadata.dev(), metadata.ino()))
    }
    #[cfg(not(unix))]
    {
        let _ = metadata;
        None
    }
}

fn identity_fields(metadata: &std::fs::Metadata) -> (Option<u64>, Option<u64>) {
    file_identity(metadata)
        .map(|(dev, ino)| (Some(dev), Some(ino)))
        .unwrap_or((None, None))
}

#[cfg(test)]
mod root_tests {
    use super::{SyncError, relative_to_root, remote_prefix, safe_rel};

    #[test]
    fn rejects_unsafe_remote_paths() {
        assert!(safe_rel("a/b.txt").is_ok());
        assert!(safe_rel("a b/c.txt").is_ok());
        assert!(safe_rel("../etc/passwd").is_err());
        assert!(safe_rel("a/../../b").is_err());
        assert!(safe_rel("/abs").is_err());
        assert!(safe_rel("").is_err());
        assert!(safe_rel("a//b").is_err());
        assert!(safe_rel("a\\b").is_err());
        assert!(safe_rel("./a").is_err());
        assert!(safe_rel(".kolimi").is_err());
        assert!(safe_rel(".kolimi/state.json").is_err());
        assert!(safe_rel("a\0b").is_err());
        assert!(safe_rel("a\nb").is_err());
        assert!(safe_rel("C:/Windows/Temp/evil.txt").is_err());
        assert!(safe_rel("C:evil.txt").is_err());
        assert!(safe_rel(".KOLIMI/state.json").is_err());
        assert!(safe_rel("CON").is_err());
        assert!(safe_rel("a.").is_err());
        assert!(safe_rel("a ").is_err());
        assert!(!super::is_safe_component("foo/bar"));
        assert!(!super::is_safe_component(".."));
        assert!(!super::is_safe_component("C:"));
        assert!(super::is_safe_component("normal.txt"));
    }

    #[test]
    fn locked_is_distinct_from_e2ee_error() {
        assert!(SyncError::Locked("enter passphrase".into()).is_locked());
        assert!(!SyncError::E2ee("mixed plaintext".into()).is_locked());
        assert!(!SyncError::Protocol("bad response".into()).is_locked());
    }

    #[test]
    fn prefix_normalization() {
        assert_eq!(remote_prefix("/"), "");
        assert_eq!(remote_prefix(""), "");
        assert_eq!(remote_prefix("Documents"), "/Documents");
        assert_eq!(remote_prefix("/Documents/"), "/Documents");
        assert_eq!(remote_prefix("/a/b/"), "/a/b");
    }

    #[test]
    fn relative_paths() {
        // Account root: strip the leading slash only.
        assert_eq!(
            relative_to_root("/docs/a.txt", "").as_deref(),
            Some("docs/a.txt")
        );
        // Scoped root: strip the prefix and its separator.
        assert_eq!(
            relative_to_root("/Docs/a.txt", "/Docs").as_deref(),
            Some("a.txt")
        );
        assert_eq!(
            relative_to_root("/Docs/sub/a.txt", "/Docs").as_deref(),
            Some("sub/a.txt")
        );
        // The root itself is not a file.
        assert_eq!(relative_to_root("/Docs", "/Docs"), None);
        // Sibling with a shared prefix must not match.
        assert_eq!(relative_to_root("/Docsx/a.txt", "/Docs"), None);
        // Unrelated path is excluded.
        assert_eq!(relative_to_root("/Other/a.txt", "/Docs"), None);
    }
}
