//! Rustls/ring cross-compile and initialization spike.

use std::sync::Arc;

/// Builds a rustls client config using the ring provider without touching the
/// network; proves the TLS stack links and initializes on Android.
pub fn self_test() -> Result<(), String> {
    // rustls 0.23.48 deprecates the ring provider for lacking post-quantum
    // algorithms; ring remains the Android cross-compile baseline for now.
    #[allow(deprecated)]
    let ring = rustls::crypto::ring::default_provider();
    let provider = Arc::new(ring);
    let _config = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|error| error.to_string())?
        .with_root_certificates(rustls::RootCertStore::empty())
        .with_no_client_auth();
    Ok(())
}
