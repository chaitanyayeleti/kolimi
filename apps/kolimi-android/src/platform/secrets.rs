//! Shared secret-store contract: Android Keystore on devices, an in-memory
//! stub for host/headless tests.

use std::collections::BTreeMap;
use std::sync::Mutex;

pub trait SecretStore: Send + Sync {
    fn put(&self, alias: &str, secret: &[u8]) -> Result<(), String>;
    fn get(&self, alias: &str) -> Result<Option<Vec<u8>>, String>;
    fn remove(&self, alias: &str) -> Result<(), String>;
}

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
