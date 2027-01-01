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
