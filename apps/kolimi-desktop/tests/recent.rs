//! Headless checks of the native Recent activity workspace.

use nsh_engine::{EngineConfig, Root};
use nsh_testing::{DialogAnswer, Headless};

use kolimi_desktop::App;

#[test]
fn recent_screen_lists_activity_and_clears_it() -> Result<(), String> {
    let dir = tempfile::tempdir().map_err(|error| error.to_string())?;
    let config_path = dir.path().join("desktop.json");
    let activity_path = dir.path().join("activity.json");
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
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|error| error.to_string())?
        .as_millis() as i64;
    let activity = serde_json::json!({
        "entries": [
            {
                "id": 2,
                "kind": "downloaded",
                "name": "Field Notes.pdf",
                "path": "/Documents/Field Notes.pdf",
                "detail": "Saved to Downloads/Field Notes.pdf",
                "server": "https://kolimi.invalid",
                "username": "bob",
                "is_dir": false,
                "at": now
            },
            {
                "id": 1,
                "kind": "folder_created",
                "name": "Archive",
                "path": "/Archive",
                "detail": "in /",
                "server": "https://kolimi.invalid",
                "username": "bob",
                "is_dir": true,
                "at": now - 3_600_000
            }
        ]
    });
    std::fs::write(
        &activity_path,
        serde_json::to_vec_pretty(&activity).map_err(|error| error.to_string())?,
    )
    .map_err(|error| error.to_string())?;

    #[allow(unsafe_code)]
    unsafe {
        std::env::set_var("KOLIMI_DESKTOP_CONFIG", &config_path);
        std::env::set_var("KOLIMI_DESKTOP_ACTIVITY", &activity_path);
        std::env::set_var("XDG_CONFIG_HOME", dir.path());
        std::env::remove_var("KOLIMI_OPEN_SETTINGS");
        std::env::remove_var("KOLIMI_START_HIDDEN");
    }

    let config = EngineConfig {
        viewport: nsh_engine::Size::new(nsh_engine::Points(1240.0), nsh_engine::Points(800.0)),
        ..EngineConfig::new(Root::of::<App>())
    };
    let mut app = Headless::start(config).map_err(|error| error.to_string())?;
    app.wait_for("Files")?;
    app.press("label:Recent")?;
    app.wait_for("2 events")?;
    app.wait_for("Field Notes.pdf")?;
    app.wait_for("Downloaded · Saved to Downloads/Field Notes.pdf · /Documents/Field Notes.pdf")?;
    app.wait_for("Archive")?;
    app.wait_for("Created folder · in / · /Archive")?;

    app.answer_dialogs_myself();
    app.press("Clear activity")?;
    let dialog = app
        .pending_dialog()
        .ok_or("pressing Clear activity did not open a dialog")?;
    if dialog.title.as_deref() != Some("Clear recent activity?") {
        return Err(format!("unexpected clear dialog: {dialog:?}"));
    }
    app.answer_dialog(DialogAnswer::Press("Clear".to_string()))?;
    app.wait_for("No recent activity yet")?;
    app.wait_for("0 events")?;

    let saved = std::fs::read_to_string(&activity_path).map_err(|error| error.to_string())?;
    let saved: serde_json::Value =
        serde_json::from_str(&saved).map_err(|error| error.to_string())?;
    if saved["entries"] != serde_json::json!([]) {
        return Err(format!("activity was not cleared on disk: {saved}"));
    }
    Ok(())
}
