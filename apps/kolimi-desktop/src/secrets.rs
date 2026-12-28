//! Secrets (OS keychain, session keyring and `0600` fallback), keyed by
//! `user@server`. The keychain service and key format match earlier desktop
//! releases, so existing accounts work without re-entering anything.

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

/// Read stored secrets: OS keychain first, then the session keyring.
pub fn keyring_get(key: &str) -> Option<Secrets> {
    let raw = secret_service_get(key).or_else(|| session_get(key))?;
    serde_json::from_str(&raw).ok()
}

/// Store secrets: OS keychain, else session keyring, else the file.
pub fn store_secrets(key: &str, secrets: &Secrets) -> SecretStorage {
    let Ok(raw) = serde_json::to_string(secrets) else {
        return SecretStorage::File;
    };
    if secret_service_set(key, &raw) {
        return SecretStorage::Keychain;
    }
    if session_set(key, &raw) {
        return SecretStorage::Session;
    }
    SecretStorage::File
}

/// Delete one account's secrets from the keychain and session keyring.
pub fn delete_secrets(key: &str) {
    if let Ok(entry) = keyring::Entry::new(KEYRING_SERVICE, key)
        && let Err(error) = entry.delete_credential()
    {
        eprintln!("kolimi-desktop: failed to delete keychain entry for {key}: {error}");
    }
    keyctl::session_delete(&session_description(key));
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
        (!v1.password.is_empty()).then(|| Secrets {
            password: v1.password.clone(),
            e2ee_passphrase: v1.e2ee_passphrase.clone(),
            app_password: None,
        })
    });
    let Some(secrets) = secrets else {
        return;
    };
    let new_key = account_key(&v1.server, &v1.username);
    let stored = store_secrets(&new_key, &secrets);
    if new_key != v1.server && stored != SecretStorage::File {
        delete_secrets(&v1.server);
    }
    if stored == SecretStorage::File {
        delete_secrets(&new_key);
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
        };
        assert!(app_only.signed_in());
        assert_eq!(app_only.sync_password(), "app-password");

        let password_only = Secrets {
            password: "account-password".to_string(),
            e2ee_passphrase: None,
            app_password: None,
        };
        assert!(password_only.signed_in());
        assert_eq!(password_only.sync_password(), "account-password");

        let signed_out = Secrets {
            password: String::new(),
            e2ee_passphrase: Some("pp".to_string()),
            app_password: None,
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
