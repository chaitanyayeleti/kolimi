//! Kolimi Android client (Native Shell / NSH), Phase A0 skeleton.
//!
//! Pure Rust UI on NSH's Android backend: no WebView, no QuickJS and no Google
//! Play Services dependency. The existing Rust core (`kolimi-sync`,
//! `kolimi-crypto`) and shared NSH component kit are wired in from Phase A1.

pub mod platform;
pub mod storage;
pub mod store;
pub mod ui;

use nsh_core::element::desktop::window as app_window;
use nsh_core::prelude::*;

/// The app's UI set (`nsh.json` `"rust"`): what a TSX entry or tests see.
#[native_module("kolimi/native")]
fn native(registry: &mut Registry) {
    registry.register::<App>();
}

/// The application root: one surface on Android, phones and tablets.
#[component]
pub fn App() -> impl IntoElement {
    app_window().id("main").content(ui::screen)
}
