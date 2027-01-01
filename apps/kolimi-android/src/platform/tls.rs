//! Rustls/ring cross-compile and initialization spike.

use std::sync::Arc;

/// Builds a rustls client config using the ring provider without touching the
/// network; proves the TLS stack links and initializes on Android.
pub fn self_test() -> Result<(), String> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let _config = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|error| error.to_string())?
        .with_root_certificates(rustls::RootCertStore::empty())
        .with_no_client_auth();
    Ok(())
}
