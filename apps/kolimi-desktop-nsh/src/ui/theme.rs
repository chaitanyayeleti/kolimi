//! Kolimi's shared palette (the same tokens as the web UI and the Tauri
//! Accounts & Sync window) as adaptive colors.

use nsh_core::element::{AdaptiveColor, Rgba, rgb, rgba};

/// `#rrggbb` at opacity `alpha`.
pub const fn rgb_a(hex: u32, alpha: f32) -> Rgba {
    rgba(hex << 8 | (alpha * 255.0 + 0.5) as u32)
}

/// One color for the light and dark appearances.
const fn tone(light: Rgba, dark: Rgba) -> AdaptiveColor {
    AdaptiveColor {
        light: light.to_hsla(),
        dark: dark.to_hsla(),
    }
}

pub const BACKGROUND: AdaptiveColor = tone(rgb(0xf7f5f0), rgb(0x080b12));
pub const BG_SOFT: AdaptiveColor = tone(rgb(0xf1eee7), rgb(0x0b0f18));
pub const SURFACE: AdaptiveColor = tone(rgb(0xfffdfa), rgb(0x10141d));
pub const SURFACE_2: AdaptiveColor = tone(rgb(0xf1eee7), rgb(0x161b26));
pub const SURFACE_3: AdaptiveColor = tone(rgb(0xe6e1d8), rgb(0x202634));
pub const FG: AdaptiveColor = tone(rgb(0x111827), rgb(0xe8eaf0));
pub const MUTED: AdaptiveColor = tone(rgb(0x5f6b7d), rgb(0x9aa4b2));
pub const FAINT: AdaptiveColor = tone(rgb(0x94a3b8), rgb(0x6b7484));
pub const BORDER: AdaptiveColor = tone(rgb(0xe6e1d8), rgb(0x232a37));
pub const BORDER_STRONG: AdaptiveColor = tone(rgb(0xd5cec2), rgb(0x313847));
pub const ACCENT: AdaptiveColor = tone(rgb(0x4338ca), rgb(0xa5b4fc));
pub const ACCENT_HOVER: AdaptiveColor = tone(rgb(0x3730a3), rgb(0xc7d2fe));
pub const ACCENT_SOFT: AdaptiveColor = tone(rgb(0xecebff), rgb(0x1b2130));
pub const BRAND: AdaptiveColor = tone(rgb(0xfb7185), rgb(0xfb7185));
pub const ACCENT_FG: AdaptiveColor = tone(rgb(0xffffff), rgb(0x0b0d12));
pub const OK: AdaptiveColor = tone(rgb(0x15803d), rgb(0x4ade80));
pub const OK_SOFT: AdaptiveColor = tone(rgb(0xf0fdf4), rgb(0x12251a));
pub const WARN: AdaptiveColor = tone(rgb(0xb45309), rgb(0xfbbf24));
pub const WARN_SOFT: AdaptiveColor = tone(rgb(0xfffbeb), rgb(0x2a2214));
pub const DANGER: AdaptiveColor = tone(rgb(0xb91c1c), rgb(0xf87171));
pub const DANGER_SOFT: AdaptiveColor = tone(rgb(0xfef2f2), rgb(0x2a1618));
pub const WHITE: AdaptiveColor = tone(rgb(0xffffff), rgb(0xffffff));

/// Corner radii, in points.
pub mod radius {
    pub const CARD: f32 = 16.0;
    pub const CONTROL: f32 = 8.0;
    pub const INSET: f32 = 10.0;
    pub const PILL: f32 = 999.0;
}
