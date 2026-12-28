//! Headless checks of the native Accounts & Sync window.

use nsh_engine::{EngineConfig, Root};
use nsh_testing::Headless;

use kolimi_desktop::App;

#[test]
fn empty_state_and_add_account_form_render() -> Result<(), String> {
    let dir = tempfile::tempdir().map_err(|error| error.to_string())?;
    let config_path = dir.path().join("desktop.json");
    // This integration test binary is its own process; the env var keeps the
    // headless app away from the developer's real config/keychain accounts.
    #[allow(unsafe_code)]
    unsafe {
        std::env::set_var("KOLIMI_DESKTOP_CONFIG", &config_path);
        std::env::set_var("XDG_CONFIG_HOME", dir.path());
    }

    let mut app =
        Headless::start(EngineConfig::new(Root::of::<App>())).map_err(|error| error.to_string())?;
    app.wait_for("Accounts & Sync")?;
    app.wait_for("No accounts yet")?;
    app.wait_for("Add account")?;
    app.wait_for("Connect another Kolimi server")?;
    app.wait_for("Use current web session")?;
    app.wait_for("Start Kolimi on login")?;
    app.wait_for("Keys stay on this device. The server never receives your passphrase.")?;

    // The form validates required fields before touching the network.
    app.press("Sign in")?;
    app.wait_for("server and username are required")?;

    // The autostart switch writes the same XDG entry the tray menu uses and
    // persists the setting shared with the tray's checkbox (Linux only).
    let autostart = dir.path().join("autostart").join("kolimi-desktop.desktop");
    app.press("label:Start Kolimi on login")?;
    #[cfg(target_os = "linux")]
    {
        let entry = std::fs::read_to_string(&autostart).map_err(|error| error.to_string())?;
        if !entry.contains("--hidden") {
            return Err(format!("autostart entry did not start hidden: {entry}"));
        }
    }
    let saved = std::fs::read_to_string(&config_path).map_err(|error| error.to_string())?;
    let saved: serde_json::Value =
        serde_json::from_str(&saved).map_err(|error| error.to_string())?;
    if saved["autostart"] != serde_json::json!(true) {
        return Err(format!("autostart setting was not persisted: {saved}"));
    }
    app.press("label:Start Kolimi on login")?;
    #[cfg(target_os = "linux")]
    if autostart.exists() {
        return Err("disabling autostart left the desktop entry behind".to_string());
    }
    Ok(())
}
