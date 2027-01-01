//! Headless check of the Phase A0 Android root screen.

use nsh_engine::{EngineConfig, Root};
use nsh_testing::Headless;

use kolimi_android::App;

#[test]
fn android_root_renders_shared_kit() -> Result<(), String> {
    let mut app =
        Headless::start(EngineConfig::new(Root::of::<App>())).map_err(|error| error.to_string())?;
    app.wait_for("Kolimi")?;
    app.wait_for("NSH Rust build · no WebView · no Google Play Services")?;
    app.wait_for("Shared NSH UI")?;
    app.wait_for("TLS: ok (rustls + ring)")?;
    app.wait_for("Keystore: ok (memory stub)")?;
    app.wait_for("Sync job: host (not scheduled)")?;
    app.wait_for("Taps: 0")?;
    app.press("Tap test")?;
    app.wait_for("Taps: 1")?;
    Ok(())
}
