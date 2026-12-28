//! Headless checks of the native main shell, navigation, gallery and command
//! palette.

use nsh_engine::{EngineConfig, Points, Root, Size};
use nsh_testing::Headless;

use kolimi_desktop::App;

#[test]
fn native_shell_navigation_gallery_and_palette_work() -> Result<(), String> {
    let dir = tempfile::tempdir().map_err(|error| error.to_string())?;
    let config_path = dir.path().join("desktop.json");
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
        std::env::set_var("KOLIMI_DESKTOP_CONFIG", &config_path);
        std::env::set_var("XDG_CONFIG_HOME", dir.path());
        std::env::remove_var("KOLIMI_OPEN_SETTINGS");
        std::env::remove_var("KOLIMI_START_HIDDEN");
    }

    let config = EngineConfig {
        viewport: Size::new(Points(1240.0), Points(800.0)),
        ..EngineConfig::new(Root::of::<App>())
    };
    let mut app = Headless::start(config).map_err(|error| error.to_string())?;
    app.wait_for("Files")?;
    app.wait_for("bob @ https://kolimi.invalid")?;
    app.wait_for("My files")?;
    app.wait_for("Search or run a command…")?;

    // Sidebar navigation swaps native screens without any WebView.
    app.press("label:Search")?;
    app.wait_for("Search your files")?;
    app.press("label:Shared")?;
    app.wait_for("Received")?;
    app.wait_for("Shared by me")?;
    app.press("label:Trash")?;
    app.wait_for("Items here can be restored or permanently deleted.")?;
    app.press("label:Admin")?;
    app.wait_for("Server administration")?;
    app.wait_for("Unlock administration")?;
    app.wait_for("Unlock admin")?;
    app.press("label:Settings")?;
    app.wait_for("Sign in to servers and choose which local folders stay in sync.")?;
    app.wait_for("Start Kolimi on login")?;

    // Component gallery renders the native kit and the virtualized list demo.
    app.press("label:Component gallery")?;
    app.wait_for("Virtualized file list")?;
    app.wait_for("10,000 rows rendered natively; only visible cells exist and are recycled.")?;
    app.wait_for("Show in folder")?;

    // Command palette opens, filters, supports keyboard selection and navigates.
    app.press("Open command palette")?;
    app.wait_for("Search files, actions and settings…")?;
    app.type_text("text:Search files, actions and settings…", "Trash")?;
    app.wait_for("Go to Trash")?;
    app.press_key("enter")?;
    app.wait_for("Items here can be restored or permanently deleted.")?;
    app.press_key("mod+k")?;
    app.wait_for("Search files, actions and settings…")?;
    app.press_key("escape")?;
    app.wait_for_gone(
        "text:Search files, actions and settings…",
        std::time::Duration::from_secs(5),
    )?;
    app.press_key("mod+k")?;
    app.wait_for("Search files, actions and settings…")?;
    app.press_key("down")?;
    app.press_key("enter")?;
    app.wait_for("Search your files")?;
    Ok(())
}
