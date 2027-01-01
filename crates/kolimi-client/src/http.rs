//! Shared reqwest client builder with a rustls/ring provider.
//! Desktop uses the platform verifier; Android uses bundled Mozilla roots
//! because NSH packages have no Gradle step for the platform verifier AAR.

use std::sync::OnceLock;

#[allow(deprecated)]
fn ring_provider() -> rustls::crypto::CryptoProvider {
    rustls::crypto::ring::default_provider()
}

fn ensure_provider() {
    static ONCE: OnceLock<()> = OnceLock::new();
    ONCE.get_or_init(|| {
        let _ = ring_provider().install_default();
    });
}

#[cfg(target_os = "android")]
fn android_tls_config() -> Result<rustls::ClientConfig, String> {
    let provider = std::sync::Arc::new(ring_provider());
    let roots = rustls::RootCertStore {
        roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
    };
    let config = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|error| format!("TLS setup failed: {error}"))?
        .with_root_certificates(roots)
        .with_no_client_auth();
    Ok(config)
}

pub(crate) fn client_builder() -> Result<reqwest::ClientBuilder, String> {
    ensure_provider();
    #[cfg(target_os = "android")]
    {
        Ok(reqwest::Client::builder().use_preconfigured_tls(android_tls_config()?))
    }
    #[cfg(not(target_os = "android"))]
    {
        Ok(reqwest::Client::builder())
    }
}
