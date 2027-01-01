//! Platform capabilities for the Android client.
//!
//! Phase A0 spikes live behind small interfaces here: the Android
//! implementations use JNI and the tiny Java glue library, while host tests
//! use in-memory stubs.

pub mod secrets;
pub mod tls;

#[cfg(target_os = "android")]
mod android;
#[cfg(not(target_os = "android"))]
mod host;

pub use secrets::{MemorySecretStore, SecretStore};

/// Platform secret store: Android Keystore on devices, memory stub on host.
#[cfg(target_os = "android")]
pub fn secret_store() -> &'static dyn SecretStore {
    static STORE: android::AndroidKeystoreStore = android::AndroidKeystoreStore;
    &STORE
}

/// Platform secret store: Android Keystore on devices, memory stub on host.
#[cfg(not(target_os = "android"))]
pub fn secret_store() -> &'static dyn SecretStore {
    static STORE: std::sync::OnceLock<MemorySecretStore> = std::sync::OnceLock::new();
    STORE.get_or_init(MemorySecretStore::default)
}

/// Bridges `kolimi-sync`'s enrolled-device key storage to the platform
/// secret store (Android Keystore on devices) instead of a plaintext file.
struct PlatformDeviceKeyStore;

impl kolimi_sync::DeviceKeyStore for PlatformDeviceKeyStore {
    fn put(&self, alias: &str, secret: &str) -> bool {
        secret_store()
            .put(&format!("device:{alias}"), secret.as_bytes())
            .is_ok()
    }

    fn get(&self, alias: &str) -> Option<String> {
        secret_store()
            .get(&format!("device:{alias}"))
            .ok()
            .flatten()
            .and_then(|bytes| String::from_utf8(bytes).ok())
    }

    fn remove(&self, alias: &str) {
        let _ = secret_store().remove(&format!("device:{alias}"));
    }
}

/// Registers the platform device-key store with `kolimi-sync` once.
pub fn init_device_key_store() {
    static INIT: std::sync::Once = std::sync::Once::new();
    INIT.call_once(|| {
        let _ = kolimi_sync::set_device_key_store(std::sync::Arc::new(PlatformDeviceKeyStore));
    });
}

/// Results of the Phase A0 platform probes, shown on the skeleton screen.
#[derive(Clone, Debug)]
pub struct ProbeReport {
    pub tls: String,
    pub keystore: String,
    pub sync_job: String,
}

/// Runs the probes once per process and returns the cached report.
pub fn probe_report() -> ProbeReport {
    static REPORT: std::sync::OnceLock<ProbeReport> = std::sync::OnceLock::new();
    REPORT.get_or_init(run_probes).clone()
}

fn run_probes() -> ProbeReport {
    let tls = match tls::self_test() {
        Ok(()) => "ok (rustls + ring)".to_string(),
        Err(error) => format!("error: {error}"),
    };
    #[cfg(target_os = "android")]
    let (keystore, sync_job) = android::run_probes();
    #[cfg(not(target_os = "android"))]
    let (keystore, sync_job) = host::run_probes();
    let report = ProbeReport {
        tls,
        keystore,
        sync_job,
    };
    log::info!(
        target: "KolimiProbe",
        "probes: tls={}; keystore={}; sync_job={}",
        report.tls,
        report.keystore,
        report.sync_job
    );
    report
}
