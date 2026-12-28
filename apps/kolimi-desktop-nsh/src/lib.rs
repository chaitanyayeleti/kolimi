//! Kolimi desktop client — NSH pilot.
//!
//! Pure Rust (no TSX, no QuickJS): the native desktop surface of the Tauri
//! client (tray, background sync, keychain, Accounts & Sync window) plus the
//! main window's remote web UI in an NSH WebView.

pub mod assets;
pub mod auth;
pub mod config;
pub mod secrets;
pub mod store;
pub mod ui;

use nsh_core::element::desktop::{MenuItem, on_reopen, quit, set_tray, tray};
use nsh_core::prelude::*;

use crate::assets::{TRAY_ERROR, TRAY_IDLE, TRAY_SYNCING};
use crate::ui::{accounts, main_window, theme};

/// The app's UI set (`nsh.json` `"rust"`): the shipped assets and the root.
#[native_module("kolimi/native")]
fn native(registry: &mut Registry) {
    registry.assets(assets!());
    registry.register::<App>();
}

/// The app root: declares both windows, installs the tray, and keeps the
/// injected sync status in the main window current.
#[component]
pub fn App() -> impl IntoElement {
    let web_ref = element_ref();
    spawn(async move {
        store::set_main_web(Some(web_ref));
        store::init();
    });

    install_tray();
    // With `singleInstance`, a second launch delivers `reopen` here (and
    // macOS's Dock reopen does too). Bring the appropriate window forward.
    on_reopen(store::reopen_app);

    // Push sync status changes into the main window page.
    effect(move || {
        let _ = store::current_status();
        main_window::push_status(web_ref);
    });

    view()
        .flex_1()
        .bg(theme::BACKGROUND)
        .text_color(theme::FG)
        .child(accounts::window())
        .child(main_window::window(web_ref))
}

fn install_tray() {
    effect(move || {
        let status = store::current_status();
        let paused = store::paused().get();
        let autostart = store::settings().with(|settings| settings.autostart);
        let icon = match status.icon_state() {
            "syncing" => TRAY_SYNCING,
            "error" => TRAY_ERROR,
            _ => TRAY_IDLE,
        };
        let tooltip = status.tray_tooltip();
        let pause_label = if paused {
            "Resume syncing"
        } else {
            "Pause syncing"
        };
        let autostart_next = !autostart;
        set_tray(
            tray()
                .icon(icon)
                .tooltip(tooltip)
                .menu([
                    MenuItem::new(status.tray_text()).disabled(true),
                    MenuItem::separator(),
                    MenuItem::new("Open Kolimi").on_select(store::open_first_account),
                    MenuItem::new("Open folder").on_select(store::open_first_folder),
                    MenuItem::new("Sync now").on_select(store::run_sync),
                    MenuItem::new(pause_label).on_select(move || {
                        store::apply_pause(!store::paused().get_untracked());
                    }),
                    MenuItem::new("Start on login")
                        .checked(autostart)
                        .on_select(move || {
                            if let Err(err) = store::set_autostart_enabled(autostart_next) {
                                store::error(format!("autostart: {err}"));
                                store::notify_user("Kolimi", &format!("autostart: {err}"));
                            }
                        }),
                    MenuItem::separator(),
                    MenuItem::new("Accounts & Sync…").on_select(store::open_settings_window),
                    MenuItem::separator(),
                    MenuItem::new("Quit").on_select(quit),
                ])
                .on_click(|_| store::open_first_account()),
        );
    });
}
