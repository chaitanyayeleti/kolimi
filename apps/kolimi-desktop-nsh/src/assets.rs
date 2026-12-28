//! The files this crate ships (`assets/`), registered with the UI set.

use nsh_core::element::{FontAsset, ImageAsset, asset};

/// Tray icons for the three states.
pub const TRAY_IDLE: ImageAsset = asset!("tray-idle.png");
pub const TRAY_SYNCING: ImageAsset = asset!("tray-syncing.png");
pub const TRAY_ERROR: ImageAsset = asset!("tray-error.png");

/// Keeps the font import meaningful if fonts are added later.
#[allow(dead_code)]
pub const _FONT_TYPE: Option<FontAsset> = None;
