//! Host-side stubs for the Phase A0 probes (headless tests/build checks).

use super::secrets::{MemorySecretStore, SecretStore};

pub fn run_probes() -> (String, String) {
    let keystore = match memory_roundtrip() {
        Ok(()) => "ok (memory stub)".to_string(),
        Err(error) => format!("error: {error}"),
    };
    let sync_job = "host (not scheduled)".to_string();
    (keystore, sync_job)
}

fn memory_roundtrip() -> Result<(), String> {
    let store = MemorySecretStore::default();
    let alias = "dev.kolimi.android.a0.probe";
    let secret = b"kolimi-a0-keystore-probe";
    store.put(alias, secret)?;
    let read = store
        .get(alias)?
        .ok_or_else(|| "missing value".to_string())?;
    store.remove(alias)?;
    if read != secret {
        return Err("roundtrip mismatch".to_string());
    }
    Ok(())
}
