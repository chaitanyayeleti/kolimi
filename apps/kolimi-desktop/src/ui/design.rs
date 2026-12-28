//! Kolimi desktop design tokens: adaptive colors, spacing, radii, type and
//! motion. Screens and components use these instead of one-off values.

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

// Surfaces and ink.
pub const BACKGROUND: AdaptiveColor = tone(rgb(0xf6f6f3), rgb(0x090b10));
pub const BG_SOFT: AdaptiveColor = tone(rgb(0xf0efeb), rgb(0x0d1016));
pub const SIDEBAR: AdaptiveColor = tone(rgb(0xefeeea), rgb(0x0c0f15));
pub const SIDEBAR_ACTIVE: AdaptiveColor = tone(rgb(0xe7e6ff), rgb(0x1a2030));
pub const SIDEBAR_HOVER: AdaptiveColor = tone(rgb(0xe5e4df), rgb(0x151a23));
pub const HEADER: AdaptiveColor = tone(rgb(0xfaf9f6), rgb(0x0f131a));
pub const SURFACE: AdaptiveColor = tone(rgb(0xffffff), rgb(0x12161e));
pub const SURFACE_2: AdaptiveColor = tone(rgb(0xf3f2ee), rgb(0x171c26));
pub const SURFACE_3: AdaptiveColor = tone(rgb(0xe8e6e0), rgb(0x222936));
pub const SURFACE_RAISED: AdaptiveColor = tone(rgb(0xffffff), rgb(0x181e28));
pub const OVERLAY: AdaptiveColor = tone(rgb(0xffffff), rgb(0x151a23));
pub const BACKDROP: AdaptiveColor = tone(rgb_a(0x111827, 0.30), rgb_a(0x000000, 0.62));
pub const FG: AdaptiveColor = tone(rgb(0x141821), rgb(0xf0f2f6));
pub const MUTED: AdaptiveColor = tone(rgb(0x5e6675), rgb(0x9ba5b7));
pub const FAINT: AdaptiveColor = tone(rgb(0x8d94a3), rgb(0x6e788a));
pub const BORDER: AdaptiveColor = tone(rgb(0xe3e1db), rgb(0x232a36));
pub const BORDER_STRONG: AdaptiveColor = tone(rgb(0xcfccc3), rgb(0x323b4b));
pub const SHADOW: AdaptiveColor = tone(rgb_a(0x0f172a, 0.14), rgb_a(0x000000, 0.45));

// Brand and semantics.
pub const ACCENT: AdaptiveColor = tone(rgb(0x4f46e5), rgb(0xa5b4fc));
pub const ACCENT_HOVER: AdaptiveColor = tone(rgb(0x4338ca), rgb(0xc7d2fe));
pub const ACCENT_SOFT: AdaptiveColor = tone(rgb(0xeeefff), rgb(0x1b2233));
pub const BRAND: AdaptiveColor = tone(rgb(0xf43f5e), rgb(0xfb7185));
pub const ACCENT_FG: AdaptiveColor = tone(rgb(0xffffff), rgb(0x0b0d12));
pub const OK: AdaptiveColor = tone(rgb(0x15803d), rgb(0x4ade80));
pub const OK_SOFT: AdaptiveColor = tone(rgb(0xeffcf3), rgb(0x12251a));
pub const WARN: AdaptiveColor = tone(rgb(0xb45309), rgb(0xfbbf24));
pub const WARN_SOFT: AdaptiveColor = tone(rgb(0xfffbeb), rgb(0x2a2214));
pub const DANGER: AdaptiveColor = tone(rgb(0xb91c1c), rgb(0xf87171));
pub const DANGER_SOFT: AdaptiveColor = tone(rgb(0xfef2f2), rgb(0x2a1618));
pub const WHITE: AdaptiveColor = tone(rgb(0xffffff), rgb(0xffffff));

/// Corner radii, in points.
pub mod radius {
    pub const WINDOW: f32 = 14.0;
    pub const CARD: f32 = 14.0;
    pub const CONTROL: f32 = 8.0;
    pub const INSET: f32 = 10.0;
    pub const PILL: f32 = 999.0;
    pub const SMALL: f32 = 6.0;
}

/// Spacing scale, in points (4 pt base).
pub mod space {
    pub const XS: f32 = 4.0;
    pub const SM: f32 = 8.0;
    pub const MD: f32 = 12.0;
    pub const LG: f32 = 16.0;
    pub const XL: f32 = 20.0;
    pub const XXL: f32 = 24.0;
    pub const XXXL: f32 = 32.0;
}

/// Type scale, in points.
pub mod type_size {
    pub const DISPLAY: f32 = 26.0;
    pub const TITLE: f32 = 20.0;
    pub const HEADING: f32 = 16.0;
    pub const BODY: f32 = 13.5;
    pub const SMALL: f32 = 12.5;
    pub const META: f32 = 11.5;
    pub const MICRO: f32 = 10.5;
}

/// Motion constants (milliseconds), respecting reduced motion in components.
pub mod motion {
    pub const FAST_MS: u32 = 120;
    pub const BASE_MS: u32 = 180;
    pub const SLOW_MS: u32 = 280;
}

/// Sidebar and inspector widths.
pub const SIDEBAR_WIDTH: f32 = 236.0;
pub const INSPECTOR_WIDTH: f32 = 286.0;
pub const TOOLBAR_HEIGHT: f32 = 58.0;
pub const ROW_HEIGHT: f32 = 44.0;
