//! Headless check that a configured (signed-out) account card renders.

use nsh_engine::{EngineConfig, Root};
use nsh_testing::Headless;

use kolimi_desktop_nsh::App;

#[test]
fn signed_out_account_card_renders_folders_and_encryption() -> Result<(), String> {
    let dir = tempfile::tempdir().map_err(|error| error.to_string())?;
    let config_path = dir.path().join("desktop.json");
    let local = dir.path().join("Kolimi");
    std::fs::create_dir_all(&local).map_err(|error| error.to_string())?;
    let local_text = local.to_string_lossy().into_owned();
    let config = serde_json::json!({
        "version": 2,
        "accounts": [{
            "server": "https://kolimi.invalid",
            "username": "bob",
            "pairs": [{
                "local_dir": local_text,
                "remote": "/remote",
                "encrypted_roots": ["Private"],
                "mls": true,
                "last_synced_at": null
            }],
            "auto_approve_devices": true
        }],
        "autostart": false
    });
    std::fs::write(
        &config_path,
        serde_json::to_vec_pretty(&config).map_err(|error| error.to_string())?,
    )
    .map_err(|error| error.to_string())?;

    #[allow(unsafe_code)]
    unsafe {
        std::env::set_var("KOLIMI_DESKTOP_CONFIG", &config_path);
        std::env::set_var("XDG_CONFIG_HOME", dir.path());
        std::env::set_var("KOLIMI_OPEN_SETTINGS", "1");
    }

    let mut app =
        Headless::start(EngineConfig::new(Root::of::<App>())).map_err(|error| error.to_string())?;
    app.wait_for("Accounts & Sync")?;
    app.wait_for("bob")?;
    app.wait_for("text:https://kolimi.invalid")?;
    app.wait_for("Signed out")?;
    app.wait_for("E2EE unavailable")?;
    app.wait_for("Synced folders")?;
    app.wait_for("1 encrypted")?;
    app.wait_for("MLS")?;
    app.wait_for("Share / MLS")?;
    app.wait_for("End-to-end encryption")?;
    app.wait_for("Sign in to manage encryption.")?;
    app.wait_for("Remove account")?;
    Ok(())
}
