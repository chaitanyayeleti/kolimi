//! Portable account secrets model and storage contract.
//!
//! The model is what desktops store in their OS keychain and Android encrypts
//! with Android Keystore; the `SecretStore` trait is implemented by each
//! platform backend.

use std::collections::BTreeMap;
use std::sync::Mutex;

use serde::{Deserialize, Serialize};

/// Secrets kept for one account (keyed by `user@server`).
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

/// Platform secret storage contract keyed by an account/alias identifier.
pub trait SecretStore: Send + Sync {
    fn put(&self, alias: &str, secret: &[u8]) -> Result<(), String>;
    fn get(&self, alias: &str) -> Result<Option<Vec<u8>>, String>;
    fn remove(&self, alias: &str) -> Result<(), String>;
}

/// In-memory `SecretStore` for host/headless tests.
#[derive(Default)]
pub struct MemorySecretStore {
    values: Mutex<BTreeMap<String, Vec<u8>>>,
}

impl SecretStore for MemorySecretStore {
    fn put(&self, alias: &str, secret: &[u8]) -> Result<(), String> {
        let mut values = self
            .values
            .lock()
            .map_err(|_| "secret store lock poisoned".to_string())?;
        values.insert(alias.to_string(), secret.to_vec());
        Ok(())
    }

    fn get(&self, alias: &str) -> Result<Option<Vec<u8>>, String> {
        let values = self
            .values
            .lock()
            .map_err(|_| "secret store lock poisoned".to_string())?;
        Ok(values.get(alias).cloned())
    }

    fn remove(&self, alias: &str) -> Result<(), String> {
        let mut values = self
            .values
            .lock()
            .map_err(|_| "secret store lock poisoned".to_string())?;
        values.remove(alias);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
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
    fn memory_store_round_trip() {
        let store = MemorySecretStore::default();
        store.put("alice@example", b"secret").unwrap();
        assert_eq!(
            store.get("alice@example").unwrap(),
            Some(b"secret".to_vec())
        );
        store.remove("alice@example").unwrap();
        assert_eq!(store.get("alice@example").unwrap(), None);
    }
}
