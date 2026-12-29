//! Secrets (OS keychain, session keyring and `0600` fallback), keyed by
//! `user@server`. The keychain service and key format match earlier desktop
//! releases, so existing accounts work without re-entering anything.

use std::collections::BTreeMap;
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

use crate::config::{V1Config, account_key};

/// Secrets kept in the OS keychain.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Secrets {
    /// Empty when the account is signed out but the E2EE passphrase is kept.
    #[serde(default)]
    pub password: String,
    #[serde(default)]
    pub e2ee_passphrase: Option<String>,
    /// Long-lived per-device app password used for background sync.
    #[serde(default)]
    pub app_password: Option<String>,
    /// Monotonic write marker so newer copies win if a backend is stale.
    #[serde(default)]
    pub updated_at_ms: i64,
}

impl Secrets {
    pub fn signed_in(&self) -> bool {
        !self.password.is_empty() || self.app_password.is_some()
    }

    pub fn sync_password(&self) -> &str {
        self.app_password.as_deref().unwrap_or(&self.password)
    }
}

/// Keychain service name for secret entries.
pub const KEYRING_SERVICE: &str = "kolimi-desktop";

fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_millis() as i64)
        .unwrap_or(0)
}

fn parse_secret(raw: &str) -> Option<Secrets> {
    serde_json::from_str::<Secrets>(raw).ok()
}

fn secrets_file_path() -> std::path::PathBuf {
    crate::config::config_base()
        .join("kolimi")
        .join("secrets.json")
}

fn read_secrets_file() -> BTreeMap<String, Secrets> {
    let path = secrets_file_path();
    let Ok(bytes) = std::fs::read(path) else {
        return BTreeMap::new();
    };
    serde_json::from_slice(&bytes).unwrap_or_default()
}

fn write_secrets_file(map: &BTreeMap<String, Secrets>) -> bool {
    let path = secrets_file_path();
    let Some(parent) = path.parent() else {
        return false;
    };
    if std::fs::create_dir_all(parent).is_err() {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700));
    }
    let Ok(json) = serde_json::to_vec_pretty(map) else {
        return false;
    };
    let tmp = path.with_extension(format!("tmp-{}", std::process::id()));
    if std::fs::write(&tmp, &json).is_err() {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600)).is_err() {
            let _ = std::fs::remove_file(&tmp);
            return false;
        }
    }
    if std::fs::rename(&tmp, &path).is_err() {
        let _ = std::fs::remove_file(&tmp);
        return false;
    }
    true
}

fn file_secret_get(key: &str) -> Option<Secrets> {
    read_secrets_file().remove(key)
}

fn file_secret_set(key: &str, secrets: Option<&Secrets>) -> bool {
    let mut map = read_secrets_file();
    match secrets {
        Some(value) => {
            map.insert(key.to_string(), value.clone());
        }
        None => {
            if map.remove(key).is_none() && !secrets_file_path().exists() {
                return false;
            }
        }
    }
    write_secrets_file(&map)
}

/// Read stored secrets, preferring the most recently written backend.
pub fn keyring_get(key: &str) -> Option<Secrets> {
    let from_keychain = secret_service_get(key).and_then(|raw| parse_secret(&raw));
    let from_session = session_get(key).and_then(|raw| parse_secret(&raw));
    let from_file = file_secret_get(key);
    // Later candidates win ties, preserving keychain-first preference for
    // legacy entries that predate `updated_at_ms`.
    from_file
        .into_iter()
        .chain(from_session)
        .chain(from_keychain)
        .max_by_key(|secrets| secrets.updated_at_ms)
}

/// Store secrets: OS keychain, else session keyring, else a private file.
pub fn store_secrets(key: &str, secrets: &Secrets) -> SecretStorage {
    let mut stamped = secrets.clone();
    stamped.updated_at_ms = now_ms().max(secrets.updated_at_ms);
    let Ok(raw) = serde_json::to_string(&stamped) else {
        return SecretStorage::File;
    };
    if secret_service_set(key, &raw) {
        keyctl::session_delete(&session_description(key));
        // Drop a stale file fallback copy once the keychain is authoritative.
        let _ = file_secret_set(key, None);
        return SecretStorage::Keychain;
    }
    if session_set(key, &raw) {
        return SecretStorage::Session;
    }
    let _ = file_secret_set(key, Some(&stamped));
    SecretStorage::File
}

/// Delete one account's secrets from all storage backends.
pub fn delete_secrets(key: &str) {
    if let Ok(entry) = keyring::Entry::new(KEYRING_SERVICE, key)
        && let Err(error) = entry.delete_credential()
    {
        eprintln!("kolimi-desktop: failed to delete keychain entry for {key}: {error}");
    }
    keyctl::session_delete(&session_description(key));
    let _ = file_secret_set(key, None);
}

/// Forgets an account's password while **preserving its E2EE passphrase**, so
/// signing out never destroys the key needed to decrypt encrypted folders.
/// If there is no passphrase to keep, the entry is removed entirely.
pub fn forget_password(key: &str) {
    let Some(mut secrets) = keyring_get(key) else {
        return;
    };
    if secrets.e2ee_passphrase.is_none() {
        delete_secrets(key);
        return;
    }
    secrets.password.clear();
    secrets.app_password = None;
    store_secrets(key, &secrets);
}

fn secret_service_get(key: &str) -> Option<String> {
    let entry = keyring::Entry::new(KEYRING_SERVICE, key).ok()?;
    entry.get_password().ok()
}

fn secret_service_set(key: &str, raw: &str) -> bool {
    let Ok(entry) = keyring::Entry::new(KEYRING_SERVICE, key) else {
        return false;
    };
    entry.set_password(raw).is_ok()
}

fn session_description(key: &str) -> String {
    format!("{KEYRING_SERVICE}:{key}")
}

fn session_set(key: &str, raw: &str) -> bool {
    keyctl::session_set(&session_description(key), raw.as_bytes())
}

fn session_get(key: &str) -> Option<String> {
    let bytes = keyctl::session_get(&session_description(key))?;
    String::from_utf8(bytes).ok()
}

/// Moves v1 secrets from the bare server URL key to `user@server`, or adopts
/// inline secrets if the v1 file held them.
pub fn migrate_v1(v1: &V1Config) {
    let secrets = keyring_get(&v1.server).or_else(|| {
        (!v1.password.is_empty() || v1.e2ee_passphrase.is_some()).then(|| Secrets {
            password: v1.password.clone(),
            e2ee_passphrase: v1.e2ee_passphrase.clone(),
            app_password: None,
            updated_at_ms: 0,
        })
    });
    let Some(secrets) = secrets else {
        return;
    };
    let new_key = account_key(&v1.server, &v1.username);
    store_secrets(&new_key, &secrets);
    // Only remove the legacy key once the new entry is actually readable.
    if new_key != v1.server && keyring_get(&new_key).is_some() {
        delete_secrets(&v1.server);
    }
}

/// Where the account secrets ended up.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum SecretStorage {
    /// OS keychain (encrypted at rest, out of the config file).
    Keychain,
    /// Linux kernel session keyring (session-only, never written to disk).
    Session,
    /// Fallback: written into the `0600` config file (nothing else available).
    File,
}

/// Linux kernel session keyring (`keyctl`): a session-only fallback that never
/// touches disk. Non-Linux platforms are no-ops.
#[cfg(target_os = "linux")]
#[allow(unsafe_code)]
mod keyctl {
    use std::ffi::CString;

    const KEY_SPEC_SESSION_KEYRING: libc::c_long = -3;
    const KEYCTL_SEARCH: libc::c_long = 10;
    const KEYCTL_READ: libc::c_long = 11;
    const KEYCTL_UNLINK: libc::c_long = 9;

    /// Add or update a "user" key in the session keyring.
    pub fn session_set(description: &str, payload: &[u8]) -> bool {
        let Ok(key_type) = CString::new("user") else {
            return false;
        };
        let Ok(description) = CString::new(description) else {
            return false;
        };
        let id = unsafe {
            libc::syscall(
                libc::SYS_add_key,
                key_type.as_ptr(),
                description.as_ptr(),
                payload.as_ptr(),
                payload.len(),
                KEY_SPEC_SESSION_KEYRING,
            )
        };
        id >= 0
    }

    /// Find a "user" key in the session keyring, returning its serial.
    fn find(description: &str) -> Option<libc::c_long> {
        let key_type = CString::new("user").ok()?;
        let description = CString::new(description).ok()?;
        let id = unsafe {
            libc::syscall(
                libc::SYS_keyctl,
                KEYCTL_SEARCH,
                KEY_SPEC_SESSION_KEYRING,
                key_type.as_ptr(),
                description.as_ptr(),
                0,
            )
        };
        (id >= 0).then_some(id)
    }

    /// Read the payload of a "user" key in the session keyring.
    pub fn session_get(description: &str) -> Option<Vec<u8>> {
        let id = find(description)?;
        let len = unsafe {
            libc::syscall(
                libc::SYS_keyctl,
                KEYCTL_READ,
                id,
                std::ptr::null_mut::<u8>(),
                0,
            )
        };
        if len < 0 {
            return None;
        }
        let mut buffer = vec![0u8; len as usize];
        let read = unsafe {
            libc::syscall(
                libc::SYS_keyctl,
                KEYCTL_READ,
                id,
                buffer.as_mut_ptr(),
                buffer.len(),
            )
        };
        if read < 0 {
            return None;
        }
        buffer.truncate(read as usize);
        Some(buffer)
    }

    /// Remove a "user" key from the session keyring.
    pub fn session_delete(description: &str) {
        if let Some(id) = find(description) {
            unsafe {
                libc::syscall(
                    libc::SYS_keyctl,
                    KEYCTL_UNLINK,
                    id,
                    KEY_SPEC_SESSION_KEYRING,
                );
            }
        }
    }
}

#[cfg(not(target_os = "linux"))]
mod keyctl {
    pub fn session_set(_description: &str, _payload: &[u8]) -> bool {
        false
    }
    pub fn session_get(_description: &str) -> Option<Vec<u8>> {
        None
    }
    pub fn session_delete(_description: &str) {}
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn secrets_accept_an_app_password_without_a_password() {
        let app_only = Secrets {
            password: String::new(),
            e2ee_passphrase: None,
            app_password: Some("app-password".to_string()),
            updated_at_ms: 0,
        };
        assert!(app_only.signed_in());
        assert_eq!(app_only.sync_password(), "app-password");

        let password_only = Secrets {
            password: "account-password".to_string(),
            e2ee_passphrase: None,
            app_password: None,
            updated_at_ms: 0,
        };
        assert!(password_only.signed_in());
        assert_eq!(password_only.sync_password(), "account-password");

        let signed_out = Secrets {
            password: String::new(),
            e2ee_passphrase: Some("pp".to_string()),
            app_password: None,
            updated_at_ms: 0,
        };
        assert!(!signed_out.signed_in());
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn session_keyring_round_trip() {
        use super::keyctl as sys;

        let description = "kolimi-desktop:selftest";
        if !sys::session_set(description, b"secret-value") {
            return;
        }
        assert_eq!(
            sys::session_get(description),
            Some(b"secret-value".to_vec())
        );
        assert!(sys::session_set(description, b"other"));
        assert_eq!(sys::session_get(description), Some(b"other".to_vec()));
        sys::session_delete(description);
        assert_eq!(sys::session_get(description), None);
    }
}
