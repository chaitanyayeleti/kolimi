//! Portable account settings models and normalization helpers.
//!
//! Platform-specific paths, autostart, keychain and tray/sync-status types stay
//! in each app; these types are the shared on-disk/server-facing model.

use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use url::Url;

/// Top-level settings. Secrets are *not* stored here.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Settings {
    #[serde(default = "default_version")]
    pub version: u32,
    #[serde(default)]
    pub accounts: Vec<Account>,
    /// Launch in the background on login (XDG autostart entry on desktop).
    #[serde(default)]
    pub autostart: bool,
}

impl Default for Settings {
    fn default() -> Self {
        Settings {
            version: 2,
            accounts: Vec::new(),
            autostart: false,
        }
    }
}

fn default_version() -> u32 {
    2
}

/// A signed-in server account.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Account {
    pub server: String,
    pub username: String,
    #[serde(default)]
    pub pairs: Vec<SyncPair>,
    /// Automatically approve pending device enrollments when this machine
    /// is unlocked (default on).
    #[serde(default = "default_true")]
    pub auto_approve_devices: bool,
}

fn default_true() -> bool {
    true
}

/// One local directory mirrored to a remote subpath.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SyncPair {
    pub local_dir: String,
    #[serde(default = "default_remote")]
    pub remote: String,
    #[serde(default)]
    pub encrypted_roots: Vec<String>,
    /// Opt in to MLS group shares (write-enabled encrypted shares).
    #[serde(default)]
    pub mls: bool,
    /// Last successful sync for this folder (Unix milliseconds).
    #[serde(default)]
    pub last_synced_at: Option<i64>,
}

fn default_remote() -> String {
    "/".to_string()
}

/// v1 on-disk shape: a single account + directory (migrated on load).
#[derive(Debug, Clone, Deserialize)]
pub struct V1Config {
    pub server: String,
    pub username: String,
    #[serde(default)]
    pub password: String,
    pub local_dir: String,
    #[serde(default)]
    pub encrypted_roots: Vec<String>,
    #[serde(default)]
    pub e2ee_passphrase: Option<String>,
    #[serde(default)]
    pub autostart: bool,
}

/// Pure v1 -> v2 shape conversion (no keychain access).
pub fn migrated_settings(v1: &V1Config) -> Settings {
    Settings {
        version: 2,
        autostart: v1.autostart,
        accounts: vec![Account {
            server: v1.server.clone(),
            username: v1.username.clone(),
            auto_approve_devices: true,
            pairs: vec![SyncPair {
                local_dir: v1.local_dir.clone(),
                remote: "/".to_string(),
                encrypted_roots: v1.encrypted_roots.clone(),
                mls: false,
                last_synced_at: None,
            }],
        }],
    }
}

/// Trims whitespace and trailing slashes from a server URL.
pub fn normalize_server(server: &str) -> String {
    server.trim().trim_end_matches('/').to_string()
}

/// Validates an http(s) server URL with a host.
pub fn validate_server_url(raw: &str) -> Result<Url, String> {
    let normalized = normalize_server(raw);
    let url = Url::parse(&normalized).map_err(|error| format!("invalid server URL: {error}"))?;
    if !matches!(url.scheme(), "http" | "https") || url.host_str().is_none() {
        return Err("server URL must use http:// or https:// with a valid host".to_string());
    }
    Ok(url)
}

/// Whether two URLs share an origin.
pub fn origin_matches(a: &Url, b: &Url) -> bool {
    a.scheme() == b.scheme()
        && a.host_str() == b.host_str()
        && a.port_or_known_default() == b.port_or_known_default()
}

/// The origin string (`scheme://host[:port]`) of a URL.
pub fn origin_string(url: &Url) -> String {
    url.origin().ascii_serialization()
}

/// Normalizes a remote folder path (`""`/`"/"` -> `"/"`, `"a/b"` -> `"/a/b"`).
pub fn normalize_remote(remote: &str) -> String {
    let trimmed = remote.trim().trim_matches('/');
    if trimmed.is_empty() {
        "/".to_string()
    } else {
        format!("/{trimmed}")
    }
}

/// Normalizes a list of encrypted-root paths (relative, no leading/trailing
/// slashes, no empties). `"."` is the sentinel for the whole sync root and
/// becomes `""`.
pub fn normalize_roots(roots: Vec<String>) -> Vec<String> {
    roots
        .into_iter()
        .filter_map(|root| {
            let root = root.trim().trim_matches('/');
            if root == "." {
                Some(String::new())
            } else if root.is_empty() {
                None
            } else {
                Some(root.to_string())
            }
        })
        .collect()
}

/// The last path component, for labels.
pub fn short_dir(path: &str) -> String {
    path.rsplit('/').next().unwrap_or(path).to_string()
}

/// Current Unix time in milliseconds.
pub fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_millis() as i64)
        .unwrap_or(0)
}

/// Human-friendly relative time for a timestamp in ms.
pub fn relative_time(ms: Option<i64>) -> String {
    let Some(ms) = ms else {
        return String::new();
    };
    let seconds = (now_ms() - ms).max(0) / 1000;
    if seconds < 60 {
        "just now".to_string()
    } else if seconds < 3600 {
        format!("{}m ago", seconds / 60)
    } else if seconds < 86_400 {
        format!("{}h ago", seconds / 3600)
    } else {
        format!("{}d ago", seconds / 86_400)
    }
}

/// Keychain account key for an account (`user@server`).
pub fn account_key(server: &str, username: &str) -> String {
    format!("{username}@{server}")
}

/// Build the sync configuration for one folder.
#[cfg(feature = "e2ee")]
pub fn pair_sync_config(
    account: &Account,
    pair: &SyncPair,
    secrets: &crate::secrets::Secrets,
    e2ee_enabled: bool,
) -> kolimi_sync::SyncConfig {
    kolimi_sync::SyncConfig {
        server: account.server.clone(),
        username: account.username.clone(),
        password: secrets.sync_password().to_string(),
        token: None,
        local_dir: std::path::PathBuf::from(&pair.local_dir),
        // Enable E2EE whenever the account has encryption configured, even if
        // this pair lists no local roots: the server's folder flags decide
        // which paths are encrypted.
        e2ee: (e2ee_enabled || !pair.encrypted_roots.is_empty()).then(|| {
            kolimi_sync::E2eeOptions {
                passphrase: secrets.e2ee_passphrase.clone(),
                recovery_code: None,
                prf_secret: None,
                encrypted_roots: pair.encrypted_roots.clone(),
                mls: pair.mls || std::env::var_os("KOLIMI_MLS_SHARES").is_some(),
            }
        }),
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
    use super::*;

    #[test]
    fn normalize_helpers() {
        assert_eq!(normalize_server("https://x.y/"), "https://x.y");
        assert_eq!(normalize_remote(""), "/");
        assert_eq!(normalize_remote("Private/"), "/Private");
        assert_eq!(normalize_remote("/a/b"), "/a/b");
        assert_eq!(
            normalize_roots(vec![" Private/ ".into(), "/Photos".into(), ".".into()]),
            vec!["Private".to_string(), "Photos".to_string(), String::new()]
        );
        assert!(normalize_roots(vec![" ".into(), "/".into()]).is_empty());
    }

    #[test]
    fn migrate_v1_to_v2() {
        let v1 = V1Config {
            server: "https://cloud.example.com/".to_string(),
            username: "alice".to_string(),
            password: "pw".to_string(),
            local_dir: "/home/alice/Kolimi".to_string(),
            encrypted_roots: vec!["Private".to_string()],
            e2ee_passphrase: Some("pp".to_string()),
            autostart: true,
        };
        let settings = migrated_settings(&v1);
        assert_eq!(settings.version, 2);
        assert!(settings.autostart);
        assert_eq!(settings.accounts.len(), 1);
        let account = &settings.accounts[0];
        assert_eq!(account.username, "alice");
        let pair = &account.pairs[0];
        assert_eq!(pair.local_dir, "/home/alice/Kolimi");
        assert_eq!(pair.remote, "/");
        assert_eq!(pair.encrypted_roots, vec!["Private".to_string()]);
    }

    #[test]
    fn server_url_validation() {
        assert!(validate_server_url("https://kolimi.example.com/").is_ok());
        assert!(validate_server_url("http://127.0.0.1:8080").is_ok());
        assert!(validate_server_url("javascript:alert(1)").is_err());
        assert!(validate_server_url("file:///etc/passwd").is_err());

        let a = Url::parse("https://kolimi.example.com/app/").unwrap();
        let b = Url::parse("https://kolimi.example.com/settings").unwrap();
        let c = Url::parse("https://evil.example/app/").unwrap();
        assert!(origin_matches(&a, &b));
        assert!(!origin_matches(&a, &c));
    }
}
