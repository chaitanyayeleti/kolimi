//! Optional live integration test against a running Kolimi server.
//!
//! Ignored by default. Run with the server URL and an account's credentials:
//!
//! ```sh
//! KOLIMI_LIVE_SERVER=http://localhost:18092 \
//! KOLIMI_LIVE_USER=pilot KOLIMI_LIVE_PASSWORD=pilot-password-123 \
//! cargo test --test live -- --ignored --nocapture
//! ```
//!
//! Use a throwaway server data directory and an isolated session bus/keychain.

use std::time::Duration;

use nsh_engine::{EngineConfig, Points, Root, Size};
use nsh_testing::{DialogAnswer, Headless};

use kolimi_desktop_nsh::App;

const LONG: Duration = Duration::from_secs(30);

fn wait_text(app: &mut Headless, needle: &str, what: &str) -> Result<(), String> {
    app.wait_until(what, LONG, |screen| {
        screen.texts().iter().any(|text| text.contains(needle))
    })
}

#[test]
#[ignore = "requires a running Kolimi server and KOLIMI_LIVE_* env vars"]
fn live_sign_in_sync_e2ee_enroll_and_remove() -> Result<(), String> {
    let server = std::env::var("KOLIMI_LIVE_SERVER").map_err(|error| error.to_string())?;
    let user = std::env::var("KOLIMI_LIVE_USER").map_err(|error| error.to_string())?;
    let password = std::env::var("KOLIMI_LIVE_PASSWORD").map_err(|error| error.to_string())?;

    let dir = tempfile::tempdir().map_err(|error| error.to_string())?;
    let config_path = dir.path().join("desktop.json");
    let local = dir.path().join("Kolimi");
    std::fs::create_dir_all(&local).map_err(|error| error.to_string())?;
    std::fs::write(local.join("hello.txt"), b"hello from the NSH pilot\n")
        .map_err(|error| error.to_string())?;
    let local_text = local.to_string_lossy().into_owned();

    #[allow(unsafe_code)]
    unsafe {
        std::env::set_var("KOLIMI_DESKTOP_CONFIG", &config_path);
        std::env::set_var("XDG_CONFIG_HOME", dir.path());
        std::env::set_var("KOLIMI_OPEN_SETTINGS", "1");
    }

    let config = EngineConfig {
        viewport: Size::new(Points(1000.0), Points(900.0)),
        ..EngineConfig::new(Root::of::<App>())
    };
    let mut app = Headless::start(config).map_err(|error| error.to_string())?;
    app.wait_for("Accounts & Sync")?;
    app.wait_for("Add account")?;

    // --- sign in ---------------------------------------------------------
    app.type_text("text:https://cloud.example.com", &server)?;
    app.type_text("text:alice", &user)?;
    app.type_text("text:Password or app password", &password)?;
    app.press("Sign in")?;
    app.wait_for_within("Signed in", LONG)?;
    wait_text(&mut app, "E2EE not set up", "encryption status")?;

    // --- add a folder and sync a file ------------------------------------
    app.type_text("text:~/Kolimi", &local_text)?;
    app.press("Add folder")?;
    wait_text(&mut app, "Synced 1 folder", "first sync")?;
    let state = local.join(".kolimi/state.json");
    assert!(state.is_file(), "sync state was not written");

    // --- E2EE setup, recovery phrase, forget/unlock ----------------------
    app.type_text("text:New passphrase", "pilot-passphrase-123")?;
    app.type_text("text:Repeat passphrase", "pilot-passphrase-123")?;
    app.press("Set up encryption")?;
    wait_text(&mut app, "Recovery phrase", "recovery phrase")?;
    app.press("I saved it")?;
    app.wait_for_within("E2EE unlocked", LONG)?;
    app.wait_for("Automatically approve new devices")?;

    app.press("Forget passphrase")?;
    app.wait_for_within("E2EE locked", LONG)?;
    app.type_text("text:Encryption passphrase", "pilot-passphrase-123")?;
    app.press("Unlock")?;
    app.wait_for_within("E2EE unlocked", LONG)?;

    // --- device enrollment ----------------------------------------------
    app.type_text("text:e.g. this laptop", "nsh-live-test")?;
    app.press("Start enrollment")?;
    wait_text(&mut app, "compare this code", "enrollment code")?;
    app.press("Refresh")?;
    app.wait_for_within("Approve", LONG)?;
    app.press("Approve")?;
    wait_text(&mut app, "Approved", "enrollment approval")?;
    app.press("Finish (wait for approval)")?;
    let device_key = local.join(".kolimi/device.json");
    app.wait_until("device key saved", LONG, |_| device_key.is_file())?;

    // --- sign out, then remove the account ------------------------------
    app.press("Sign out")?;
    app.wait_for_within("Signed out", LONG)?;
    app.on_dialog(|_| DialogAnswer::Press("Remove".to_owned()));
    app.press("Remove account")?;
    app.wait_for_within("No accounts yet", LONG)?;

    let saved = std::fs::read_to_string(&config_path).unwrap_or_default();
    assert!(
        !saved.contains(&user) || saved.contains("\"accounts\": []"),
        "account was not removed from settings: {saved}"
    );
    Ok(())
}
