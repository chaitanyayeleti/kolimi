//! Headless checks of the Phase A2 Android onboarding and mobile shell.

use nsh_engine::{EngineConfig, Root};
use nsh_testing::Headless;

use kolimi_android::App;

#[test]
fn onboarding_modes_and_shell_render() -> Result<(), String> {
    let dir = tempfile::tempdir().map_err(|error| error.to_string())?;
    #[allow(unsafe_code)]
    unsafe {
        std::env::set_var("KOLIMI_ANDROID_DATA", dir.path());
    }
    let mut app =
        Headless::start(EngineConfig::new(Root::of::<App>())).map_err(|error| error.to_string())?;
    app.wait_for("Kolimi")?;
    app.wait_for("Connect your self-hosted server")?;
    app.wait_for("Server URL")?;
    app.wait_for("Username")?;
    app.wait_for("Password")?;
    app.wait_for("Sign in")?;
    app.wait_for("Two-factor or recovery code (if enabled)")?;

    app.press("App password")?;
    app.wait_for("App password")?;
    app.wait_for("Add account")?;
    app.press("Browser pairing")?;
    app.wait_for("Pair with browser")?;
    app.wait_for("Native Rust on Native Shell")?;
    app.press("Password")?;
    app.wait_for("Sign in")?;
    Ok(())
}
