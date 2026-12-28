//! Headless checks of second-launch/reopen window restoration.

use std::time::Duration;

use nsh_core::platform::{Idiom, Os};
use nsh_engine::{EngineConfig, Root};
use nsh_testing::Headless;

use kolimi_desktop_nsh::App;

const WAIT: Duration = Duration::from_secs(5);

fn start_desktop() -> Result<Headless, String> {
    let mut config = EngineConfig::new(Root::of::<App>());
    config.environment.os = Os::Linux;
    config.environment.idiom = Idiom::Desktop;
    Headless::start(config).map_err(|error| error.to_string())
}

fn wait_for_windows(app: &mut Headless, expected: &[&str]) -> Result<(), String> {
    let want: Vec<String> = expected.iter().map(|id| (*id).to_string()).collect();
    let mut last = Vec::new();
    for _ in 0..100 {
        last = app.window_ids()?;
        if last == want {
            return Ok(());
        }
        app.wait(Duration::from_millis(20))?;
    }
    Err(format!("expected windows {want:?}, got {last:?}"))
}

#[test]
fn reopen_restores_and_focuses_closed_windows() -> Result<(), String> {
    let dir = tempfile::tempdir().map_err(|error| error.to_string())?;
    let config_path = dir.path().join("desktop.json");
    // This integration test binary is its own process; keep it away from the
    // developer's real config and accounts.
    #[allow(unsafe_code)]
    unsafe {
        std::env::set_var("KOLIMI_DESKTOP_CONFIG", &config_path);
        std::env::set_var("XDG_CONFIG_HOME", dir.path());
        std::env::remove_var("KOLIMI_OPEN_SETTINGS");
        std::env::remove_var("KOLIMI_START_HIDDEN");
    }

    // With no accounts the app opens Accounts & Sync. Closing it leaves the
    // tray app running with no window, and a second launch (`reopen`) brings
    // the window back focused.
    let mut app = start_desktop()?;
    app.wait_for("Accounts & Sync")?;
    wait_for_windows(&mut app, &["settings"])?;
    let state = app
        .window_state("settings")?
        .ok_or_else(|| "settings window has no state".to_string())?;
    if !state.visible || !state.focused {
        return Err("settings window should open focused".to_string());
    }
    app.press_window_close("settings")?;
    wait_for_windows(&mut app, &[])?;
    app.reopen()?;
    app.wait_until("settings window reopened", WAIT, |screen| {
        screen.matches("Accounts & Sync") == Ok(true)
    })?;
    wait_for_windows(&mut app, &["settings"])?;
    let state = app
        .window_state("settings")?
        .ok_or_else(|| "reopened settings window has no state".to_string())?;
    if !state.visible || !state.focused {
        return Err("reopened settings window should be visible and focused".to_string());
    }
    drop(app);

    // A hidden launch with a configured account starts in the tray with no
    // windows; a second launch opens and focuses the main window.
    let config = serde_json::json!({
        "version": 2,
        "accounts": [{
            "server": "https://kolimi.invalid",
            "username": "bob",
            "pairs": [],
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
        std::env::set_var("KOLIMI_START_HIDDEN", "1");
    }

    let mut app = start_desktop()?;
    app.wait(Duration::from_millis(100))?;
    let ids = app.window_ids()?;
    if !ids.is_empty() {
        return Err(format!("hidden launch should open no windows, got {ids:?}"));
    }
    app.reopen()?;
    wait_for_windows(&mut app, &["main"])?;
    let state = app
        .window_state("main")?
        .ok_or_else(|| "main window has no state".to_string())?;
    if !state.visible || !state.focused {
        return Err("reopened main window should be visible and focused".to_string());
    }
    Ok(())
}
