//! Material 3 (Material You) skin for the shared NSH kit.
//!
//! Opt-in: the Android client's screens import [`prelude`] instead of
//! `kolimi_nsh_ui::kit::prelude`, while the desktop keeps the original kit.
//! Colours follow the system dynamic accent when NSH exposes one (Android
//! 12+) and fall back to Kolimi's indigo brand colour otherwise.

use nsh_base::{Input, input};
use nsh_core::AccessibilityValue;
use nsh_core::Ripple;
use nsh_core::element::SharedString;
use nsh_core::prelude::*;

pub use crate::design::{motion, radius, space, type_size};
pub use crate::kit::icon::{Icon, icon};

const fn rgb_a(hex: u32, alpha: f32) -> Rgba {
    rgba(hex << 8 | (alpha * 255.0 + 0.5) as u32)
}

const fn tone(light: Rgba, dark: Rgba) -> AdaptiveColor {
    AdaptiveColor {
        light: light.to_hsla(),
        dark: dark.to_hsla(),
    }
}

// Material 3 colour roles, seeded from Kolimi's indigo.
pub const BACKGROUND: AdaptiveColor = tone(rgb(0xf7f8fc), rgb(0x101218));
pub const BG_SOFT: AdaptiveColor = tone(rgb(0xeff1f8), rgb(0x161820));
pub const SURFACE: AdaptiveColor = tone(rgb(0xffffff), rgb(0x191c23));
pub const SURFACE_2: AdaptiveColor = tone(rgb(0xf1f3fa), rgb(0x21242d));
pub const SURFACE_3: AdaptiveColor = tone(rgb(0xe7e9f2), rgb(0x2a2e39));
pub const SURFACE_RAISED: AdaptiveColor = tone(rgb(0xffffff), rgb(0x20232c));
pub const OVERLAY: AdaptiveColor = tone(rgb(0xffffff), rgb(0x1d2028));
pub const BACKDROP: AdaptiveColor = tone(rgb_a(0x111827, 0.32), rgb_a(0x000000, 0.64));
pub const FG: AdaptiveColor = tone(rgb(0x1a1c22), rgb(0xe3e4ec));
pub const MUTED: AdaptiveColor = tone(rgb(0x5c5f6b), rgb(0xb9bcc8));
pub const FAINT: AdaptiveColor = tone(rgb(0x8a8d98), rgb(0x858994));
pub const BORDER: AdaptiveColor = tone(rgb(0xe1e3ec), rgb(0x30343f));
pub const BORDER_STRONG: AdaptiveColor = tone(rgb(0xbfc2ce), rgb(0x454956));
pub const SHADOW: AdaptiveColor = tone(rgb_a(0x0f172a, 0.16), rgb_a(0x000000, 0.5));

pub const ACCENT: AdaptiveColor = tone(rgb(0x4f46e5), rgb(0xc0c1ff));
pub const ACCENT_HOVER: AdaptiveColor = tone(rgb(0x4338ca), rgb(0xd6d7ff));
pub const ACCENT_SOFT: AdaptiveColor = tone(rgb(0xe4e2ff), rgb(0x2d2a5e));
pub const ACCENT_FG: AdaptiveColor = tone(rgb(0xffffff), rgb(0x1c175e));
pub const BRAND: AdaptiveColor = tone(rgb(0xf43f5e), rgb(0xffb3be));
pub const OK: AdaptiveColor = tone(rgb(0x146c43), rgb(0x6dd58c));
pub const OK_SOFT: AdaptiveColor = tone(rgb(0xdff5e8), rgb(0x12351f));
pub const WARN: AdaptiveColor = tone(rgb(0x8a5300), rgb(0xf5c26b));
pub const WARN_SOFT: AdaptiveColor = tone(rgb(0xfff1d6), rgb(0x3a2a11));
pub const DANGER: AdaptiveColor = tone(rgb(0xb3261e), rgb(0xffb4ab));
pub const DANGER_SOFT: AdaptiveColor = tone(rgb(0xffdad6), rgb(0x4a1514));
pub const WHITE: AdaptiveColor = tone(rgb(0xffffff), rgb(0xffffff));

const ON_ACCENT_SOFT: AdaptiveColor = tone(rgb(0x1f1a5e), rgb(0xe3e2ff));

/// The Material press ripple for Android views.
pub fn press_ripple() -> Ripple {
    Ripple {
        foreground: true,
        ..Ripple::default()
    }
}

fn accent_value() -> AdaptiveColor {
    accent_color().unwrap_or(ACCENT)
}

fn on_primary_value() -> AdaptiveColor {
    if accent_color().is_some() {
        AdaptiveColor {
            light: rgb(0xffffff).to_hsla(),
            dark: rgb(0x1d1b20).to_hsla(),
        }
    } else {
        ACCENT_FG
    }
}

fn primary_container_value() -> AdaptiveColor {
    match accent_color() {
        Some(accent) => AdaptiveColor {
            light: Hsla {
                h: accent.light.h,
                s: (accent.light.s * 0.55).clamp(0.0, 0.45),
                l: 0.90,
                a: 1.0,
            },
            dark: Hsla {
                h: accent.dark.h,
                s: (accent.dark.s * 0.65).clamp(0.0, 0.55),
                l: 0.28,
                a: 1.0,
            },
        },
        None => ACCENT_SOFT,
    }
}

fn on_primary_container_value() -> AdaptiveColor {
    match accent_color() {
        Some(accent) => AdaptiveColor {
            light: Hsla {
                h: accent.light.h,
                s: (accent.light.s * 0.85).clamp(0.0, 0.8),
                l: 0.20,
                a: 1.0,
            },
            dark: Hsla {
                h: accent.dark.h,
                s: (accent.dark.s * 0.45).clamp(0.0, 0.45),
                l: 0.90,
                a: 1.0,
            },
        },
        None => ON_ACCENT_SOFT,
    }
}

fn tone_color(tone: Tone) -> AdaptiveColor {
    match tone {
        Tone::Neutral => MUTED,
        Tone::Accent => accent_value(),
        Tone::Ok => OK,
        Tone::Warn => WARN,
        Tone::Danger => DANGER,
    }
}

fn tone_tint(tone: Tone) -> AdaptiveColor {
    match tone {
        Tone::Neutral => SURFACE_2,
        Tone::Accent => primary_container_value(),
        Tone::Ok => OK_SOFT,
        Tone::Warn => WARN_SOFT,
        Tone::Danger => DANGER_SOFT,
    }
}

/// Semantic tone for badges, status dots and notices.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Tone {
    #[default]
    Neutral,
    Accent,
    Ok,
    Warn,
    Danger,
}

/// The primary action colour (system dynamic accent when available).
pub fn primary() -> impl IntoReactive<AdaptiveColor> {
    accent_value
}

/// Foreground on a primary-coloured surface.
pub fn on_primary() -> impl IntoReactive<AdaptiveColor> {
    on_primary_value
}

/// Tonal primary container colour.
pub fn primary_container() -> impl IntoReactive<AdaptiveColor> {
    primary_container_value
}

/// Foreground on a primary container.
pub fn on_primary_container() -> impl IntoReactive<AdaptiveColor> {
    move || on_primary_container_value()
}

/// The Material button kinds, matching the kit's names.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ButtonKind {
    Primary,
    Secondary,
    Ghost,
    Danger,
}

impl ButtonKind {
    fn bg(self) -> AdaptiveColor {
        match self {
            ButtonKind::Primary => accent_value(),
            ButtonKind::Secondary => primary_container_value(),
            ButtonKind::Ghost => SURFACE.opacity(0.0),
            ButtonKind::Danger => DANGER_SOFT,
        }
    }

    fn fg(self) -> AdaptiveColor {
        match self {
            ButtonKind::Primary => on_primary_value(),
            ButtonKind::Secondary => on_primary_container_value(),
            ButtonKind::Ghost => accent_value(),
            ButtonKind::Danger => DANGER,
        }
    }

    fn hover_bg(self) -> AdaptiveColor {
        match self {
            ButtonKind::Primary => ACCENT_HOVER,
            ButtonKind::Secondary => SURFACE_2,
            ButtonKind::Ghost => SURFACE_2,
            ButtonKind::Danger => SURFACE_2,
        }
    }
}

/// A Material 3 filled, tonal, text or error button.
pub fn button(
    label: impl IntoReactive<SharedString>,
    kind: ButtonKind,
    disabled: impl IntoReactive<bool>,
    on_press: impl Fn() + 'static,
) -> impl IntoElement {
    let label = label.into_reactive();
    let label_text = label.clone();
    let disabled = disabled.into_reactive();
    let disabled_state = disabled.clone();
    view()
        .ripple(press_ripple())
        .hit_slop(Edges::all(px(3.0)))
        .role(AccessibilityRole::Button)
        .label(label)
        .accessibility_state(move || AccessibilityState {
            disabled: disabled_state.get(),
            ..AccessibilityState::default()
        })
        .disabled(move || disabled.get())
        .on_press(on_press)
        .h(px(38.0))
        .px(px(16.0))
        .flex_row()
        .items_center()
        .justify_center()
        .gap(px(space::SM))
        .rounded(px(radius::PILL))
        .bg(move || kind.bg())
        .hover(move |s| s.bg(kind.hover_bg()))
        .active(|s| s.opacity(0.82))
        .disabled_style(|s| s.opacity(0.38))
        .focus_visible(move |s| {
            s.outline(px(2.0))
                .outline_color(kind.fg())
                .outline_offset(px(2.0))
        })
        .child(
            text(label_text)
                .text_size(px(type_size::SMALL))
                .font_weight(FontWeight::MEDIUM)
                .number_of_lines(1)
                .text_color(move || kind.fg()),
        )
}

/// A Material 3 circular icon button.
pub fn icon_button(
    glyph: Icon,
    label: &'static str,
    kind: ButtonKind,
    disabled: impl IntoReactive<bool>,
    on_press: impl Fn() + 'static,
) -> impl IntoElement {
    let disabled = disabled.into_reactive();
    let disabled_state = disabled.clone();
    view()
        .ripple(press_ripple())
        .tooltip(text(label))
        .hit_slop(Edges::all(px(5.0)))
        .role(AccessibilityRole::Button)
        .label(label)
        .accessibility_state(move || AccessibilityState {
            disabled: disabled_state.get(),
            ..AccessibilityState::default()
        })
        .disabled(move || disabled.get())
        .on_press(on_press)
        .size(px(38.0))
        .flex_none()
        .items_center()
        .justify_center()
        .rounded(px(19.0))
        .bg(move || kind.bg())
        .hover(move |s| s.bg(kind.hover_bg()))
        .active(|s| s.opacity(0.82))
        .disabled_style(|s| s.opacity(0.38))
        .focus_visible(move |s| {
            s.outline(px(2.0))
                .outline_color(kind.fg())
                .outline_offset(px(1.0))
        })
        .child(icon(glyph, 19.0).text_color(move || kind.fg()))
}

/// A Material 3 button with a leading icon and label.
pub fn button_icon(
    glyph: Icon,
    label: impl IntoReactive<SharedString>,
    kind: ButtonKind,
    disabled: impl IntoReactive<bool>,
    on_press: impl Fn() + 'static,
) -> impl IntoElement {
    let label = label.into_reactive();
    let label_text = label.clone();
    let disabled = disabled.into_reactive();
    let disabled_state = disabled.clone();
    view()
        .ripple(press_ripple())
        .hit_slop(Edges::all(px(3.0)))
        .role(AccessibilityRole::Button)
        .label(label)
        .accessibility_state(move || AccessibilityState {
            disabled: disabled_state.get(),
            ..AccessibilityState::default()
        })
        .disabled(move || disabled.get())
        .on_press(on_press)
        .h(px(38.0))
        .px(px(14.0))
        .flex_row()
        .items_center()
        .justify_center()
        .gap(px(space::SM))
        .rounded(px(radius::PILL))
        .bg(move || kind.bg())
        .hover(move |s| s.bg(kind.hover_bg()))
        .active(|s| s.opacity(0.82))
        .disabled_style(|s| s.opacity(0.38))
        .focus_visible(move |s| {
            s.outline(px(2.0))
                .outline_color(kind.fg())
                .outline_offset(px(2.0))
        })
        .child(icon(glyph, 17.0).text_color(move || kind.fg()))
        .child(
            text(label_text)
                .text_size(px(type_size::SMALL))
                .font_weight(FontWeight::MEDIUM)
                .number_of_lines(1)
                .text_color(move || kind.fg()),
        )
}

/// A compact Material text button.
pub fn text_button(
    label: impl IntoReactive<SharedString>,
    on_press: impl Fn() + 'static,
) -> impl IntoElement {
    let label = label.into_reactive();
    let label_text = label.clone();
    view()
        .ripple(press_ripple())
        .hit_slop(Edges::all(px(5.0)))
        .role(AccessibilityRole::Button)
        .label(label)
        .on_press(on_press)
        .h(px(30.0))
        .px(px(10.0))
        .items_center()
        .justify_center()
        .rounded(px(radius::PILL))
        .hover(|s| s.bg(SURFACE_2))
        .focus_visible(|s| {
            s.outline(px(2.0))
                .outline_color(accent_value())
                .outline_offset(px(1.0))
        })
        .child(
            text(label_text)
                .text_size(px(type_size::SMALL))
                .font_weight(FontWeight::MEDIUM)
                .text_color(accent_value),
        )
}

/// A Material 3 filter chip-like segment button.
pub fn segment(
    label: impl IntoReactive<SharedString>,
    selected: impl IntoReactive<bool>,
    on_press: impl Fn() + 'static,
) -> impl IntoElement {
    let label = label.into_reactive();
    let label_text = label.clone();
    let selected = selected.into_reactive();
    let state = selected.clone();
    let bg = selected.clone();
    let text_color = selected;
    view()
        .ripple(press_ripple())
        .role(AccessibilityRole::Tab)
        .label(label)
        .accessibility_state(move || AccessibilityState {
            selected: state.get(),
            ..AccessibilityState::default()
        })
        .on_press(on_press)
        .h(px(32.0))
        .px(px(12.0))
        .items_center()
        .justify_center()
        .rounded(px(radius::PILL))
        .bg(move || {
            if bg.get() {
                primary_container_value()
            } else {
                SURFACE.opacity(0.0)
            }
        })
        .hover(|s| s.bg(SURFACE_2))
        .focus_visible(|s| {
            s.outline(px(2.0))
                .outline_color(accent_value())
                .outline_offset(px(1.0))
        })
        .child(
            text(label_text)
                .text_size(px(type_size::SMALL))
                .font_weight(FontWeight::MEDIUM)
                .text_color(move || {
                    if text_color.get() {
                        on_primary_container_value()
                    } else {
                        MUTED
                    }
                }),
        )
}

/// A horizontal Material 3 segmented button group.
pub fn segmented<T: Clone + PartialEq + 'static>(
    options: &[(T, &'static str)],
    selected: Signal<T>,
) -> impl IntoElement {
    let options = options.to_vec();
    view()
        .flex_row()
        .items_center()
        .gap(px(2.0))
        .p(px(2.0))
        .rounded(px(radius::PILL))
        .bg(SURFACE_2)
        .children(options.into_iter().map(move |(value, label)| {
            let current = selected;
            let target = value.clone();
            let is_selected = {
                let value = value.clone();
                move || current.get() == value
            };
            let state = is_selected.clone();
            let bg = is_selected.clone();
            let fg = is_selected;
            view()
                .ripple(press_ripple())
                .role(AccessibilityRole::Tab)
                .label(label)
                .accessibility_state(move || AccessibilityState {
                    selected: state(),
                    ..AccessibilityState::default()
                })
                .on_press(move || current.set(target.clone()))
                .h(px(30.0))
                .px(px(11.0))
                .items_center()
                .justify_center()
                .rounded(px(radius::PILL))
                .bg(move || {
                    if bg() {
                        primary_container_value()
                    } else {
                        SURFACE_2
                    }
                })
                .focus_visible(|s| {
                    s.outline(px(2.0))
                        .outline_color(accent_value())
                        .outline_offset(px(1.0))
                })
                .child(
                    text(label)
                        .text_size(px(type_size::SMALL))
                        .font_weight(FontWeight::MEDIUM)
                        .text_color(move || {
                            if fg() {
                                on_primary_container_value()
                            } else {
                                MUTED
                            }
                        }),
                )
        }))
}

/// A Material 3 filled card.
pub fn card() -> View {
    view()
        .flex_col()
        .gap(px(space::MD))
        .p(px(space::LG))
        .rounded(px(16.0))
        .bg(SURFACE)
        .border_1()
        .border_color(BORDER)
}

/// A tonal inset surface for nested forms and callouts.
pub fn inset() -> View {
    view()
        .flex_col()
        .gap(px(space::SM))
        .p(px(space::MD))
        .rounded(px(12.0))
        .bg(SURFACE_2)
}

/// A hairline divider.
pub fn divider() -> impl IntoElement {
    view().h(px(1.0)).w_full().bg(BORDER)
}

/// A section heading with optional supporting copy.
pub fn section_header(title: &'static str, subtitle: &'static str) -> impl IntoElement {
    view()
        .flex_col()
        .gap(px(space::XS))
        .child(
            text(title)
                .text_size(px(type_size::HEADING))
                .font_weight(FontWeight::SEMIBOLD)
                .text_color(FG),
        )
        .child(
            text(subtitle)
                .text_size(px(type_size::SMALL))
                .text_color(MUTED),
        )
}

/// An explicit empty state with icon, title, supporting copy and optional action.
pub fn empty_state(
    glyph: Icon,
    title: &'static str,
    body: impl IntoReactive<SharedString>,
    action: Option<impl IntoElement>,
) -> impl IntoElement {
    let mut root = view()
        .flex_col()
        .items_center()
        .justify_center()
        .gap(px(space::SM))
        .p(px(space::XXXL))
        .rounded(px(16.0))
        .bg(SURFACE)
        .child(
            view()
                .size(px(52.0))
                .items_center()
                .justify_center()
                .rounded(px(26.0))
                .bg(primary_container_value)
                .child(icon(glyph, 24.0).text_color(accent_value)),
        )
        .child(
            text(title)
                .text_size(px(type_size::HEADING))
                .font_weight(FontWeight::SEMIBOLD)
                .text_color(FG),
        )
        .child(
            text(body)
                .text_size(px(type_size::BODY))
                .text_color(MUTED)
                .text_center()
                .max_w(px(420.0)),
        );
    if let Some(action) = action {
        root = root.child(action);
    }
    root
}

/// The Kolimi keyhole mark drawn in views/text (no image decode needed).
pub fn brand_mark(size: f32) -> impl IntoElement {
    let tile = AdaptiveColor::rgb(0x111827, 0x1e293b);
    view()
        .size(px(size))
        .flex_none()
        .relative()
        .items_center()
        .justify_center()
        .rounded(px(size * 0.28))
        .bg(tile)
        .border_1()
        .border_color(WHITE.opacity(0.12))
        .child(
            text("K")
                .text_size(px(size * 0.5))
                .font_weight(FontWeight::BOLD)
                .text_color(WHITE),
        )
        .child(
            view()
                .absolute()
                .top(px(size * 0.42))
                .left(px(size * 0.61))
                .size(px(size * 0.18))
                .rounded(px(size * 0.09))
                .bg(BRAND),
        )
}

/// Small supporting copy.
pub fn muted_text(content: impl IntoReactive<SharedString>) -> Text {
    text(content)
        .text_size(px(type_size::SMALL))
        .text_color(MUTED)
}

/// Medium-weight body text.
pub fn label(content: impl IntoReactive<SharedString>) -> Text {
    text(content)
        .text_size(px(type_size::BODY))
        .font_weight(FontWeight::MEDIUM)
        .text_color(FG)
}

/// A small keyboard-key/shortcut hint.
pub fn key_hint(label: impl IntoReactive<SharedString>) -> impl IntoElement {
    view()
        .h(px(20.0))
        .px(px(6.0))
        .items_center()
        .justify_center()
        .rounded(px(6.0))
        .bg(SURFACE_2)
        .child(
            text(label)
                .text_size(px(type_size::MICRO))
                .font_weight(FontWeight::MEDIUM)
                .text_color(MUTED),
        )
}

/// A Material 3 outlined text field bound to `value`.
pub fn text_input(value: Signal<String>, placeholder: impl Into<String>) -> Input {
    input()
        .value(move || value.get())
        .on_change(move |text: &str| value.set(text.to_owned()))
        .spell_check(false)
        .auto_correct(false)
        .placeholder(placeholder.into())
        .placeholder_color(move || color(FAINT))
        .caret_color(move || color(accent_value()))
        .selection_color(move || color(accent_value()).opacity(0.28))
        .h(px(42.0))
        .px(px(13.0))
        .text_size(px(type_size::SMALL))
        .text_color(FG)
        .bg(SURFACE)
        .rounded(px(12.0))
        .border_1()
        .border_color(BORDER_STRONG)
        .focus(|s| {
            s.border_color(accent_value())
                .outline(px(2.0))
                .outline_color(accent_value().opacity(0.28))
                .outline_offset(px(1.0))
        })
}

/// A labelled field row: caption above the input.
pub fn field(label: &'static str, input: impl IntoElement) -> impl IntoElement {
    view()
        .flex_col()
        .gap(px(6.0))
        .flex_1()
        .child(
            text(label)
                .text_size(px(type_size::META))
                .font_weight(FontWeight::MEDIUM)
                .text_color(MUTED),
        )
        .child(input)
}

/// A Material 3 search bar with a leading icon.
pub fn search_input(value: Signal<String>, placeholder: impl Into<String>) -> impl IntoElement {
    view()
        .flex_row()
        .items_center()
        .gap(px(space::SM))
        .h(px(42.0))
        .px(px(14.0))
        .flex_1()
        .rounded(px(21.0))
        .bg(SURFACE_2)
        .child(icon(Icon::Search, 17.0).text_color(MUTED))
        .child(
            input()
                .value(move || value.get())
                .on_change(move |text: &str| value.set(text.to_owned()))
                .spell_check(false)
                .auto_correct(false)
                .placeholder(placeholder.into())
                .placeholder_color(move || color(FAINT))
                .caret_color(move || color(accent_value()))
                .selection_color(move || color(accent_value()).opacity(0.28))
                .flex_1()
                .text_size(px(type_size::SMALL))
                .text_color(FG)
                .bg(transparent_black())
                .border_none()
                .focus(|s| {
                    s.outline(px(2.0))
                        .outline_color(accent_value().opacity(0.28))
                        .outline_offset(px(1.0))
                }),
        )
}

/// A compact tonal badge.
pub fn badge(
    label: impl IntoReactive<SharedString>,
    tone: impl IntoReactive<Tone>,
) -> impl IntoElement {
    let tone = tone.into_reactive();
    let bg_tone = tone.clone();
    let fg_tone = tone;
    view()
        .h(px(24.0))
        .px(px(10.0))
        .flex_row()
        .items_center()
        .justify_center()
        .rounded(px(8.0))
        .bg(move || tone_tint(bg_tone.get()))
        .child(
            text(label)
                .text_size(px(type_size::META))
                .font_weight(FontWeight::MEDIUM)
                .number_of_lines(1)
                .text_color(move || tone_color(fg_tone.get())),
        )
}

/// A small colored status dot.
pub fn dot(tone: impl IntoReactive<Tone>, size: f32) -> impl IntoElement {
    let tone = tone.into_reactive();
    view()
        .size(px(size))
        .flex_none()
        .rounded(px(size / 2.0))
        .bg(move || tone_color(tone.get()))
}

/// A Material 3 linear progress indicator from 0 to 100.
pub fn progress_bar(value: impl IntoReactive<f32>) -> impl IntoElement {
    let value = value.into_reactive();
    let fill = value.clone();
    let accessible = value;
    view()
        .role(AccessibilityRole::Progressbar)
        .label("Progress")
        .accessibility_value(move || {
            let now = accessible.get().clamp(0.0, 100.0);
            Some(AccessibilityValue {
                min: Some(0.0),
                max: Some(100.0),
                now: Some(now),
                ..AccessibilityValue::default()
            })
        })
        .h(px(4.0))
        .w_full()
        .rounded(px(2.0))
        .bg(SURFACE_3)
        .overflow_hidden()
        .child(
            view()
                .h_full()
                .rounded(px(2.0))
                .bg(accent_value)
                .style_with(move |s| s.w(relative(fill.get().clamp(0.0, 100.0) / 100.0))),
        )
}

/// A loading placeholder block.
pub fn skeleton(width: f32, height: f32) -> impl IntoElement {
    view()
        .w(px(width))
        .h(px(height))
        .rounded(px(8.0))
        .bg(SURFACE_2)
}

/// A Material snackbar/callout notice.
pub fn notice(
    tone: impl IntoReactive<Tone>,
    message: impl IntoReactive<SharedString>,
) -> impl IntoElement {
    let tone = tone.into_reactive();
    let tint = tone.clone();
    let dot_tone = tone.clone();
    let text_tone = tone;
    view()
        .flex_row()
        .items_center()
        .gap(px(space::SM))
        .p(px(space::MD))
        .rounded(px(12.0))
        .bg(move || tone_tint(tint.get()))
        .child(dot(move || dot_tone.get(), 8.0))
        .child(
            text(message)
                .text_size(px(type_size::SMALL))
                .text_color(move || tone_color(text_tone.get())),
        )
}

/// A Material 3 switch.
pub fn toggle(
    checked: Signal<bool>,
    label: &'static str,
    on_change: impl Fn(bool) + 'static,
) -> impl IntoElement {
    view()
        .ripple(press_ripple())
        .role(AccessibilityRole::Switch)
        .label(label)
        .accessibility_state(move || AccessibilityState {
            checked: Some(if checked.get() {
                nsh_core::Checked::True
            } else {
                nsh_core::Checked::False
            }),
            ..AccessibilityState::default()
        })
        .on_press(move || {
            let next = !checked.get_untracked();
            checked.set(next);
            on_change(next);
        })
        .w(px(48.0))
        .h(px(28.0))
        .flex_row()
        .items_center()
        .p(px(3.0))
        .rounded(px(14.0))
        .bg(move || {
            if checked.get() {
                accent_value()
            } else {
                SURFACE_3
            }
        })
        .focus_visible(|s| {
            s.outline(px(2.0))
                .outline_color(accent_value())
                .outline_offset(px(2.0))
        })
        .child(
            view()
                .size(px(22.0))
                .rounded(px(11.0))
                .bg(move || {
                    if checked.get() {
                        on_primary_value()
                    } else {
                        MUTED
                    }
                })
                .ml(move || if checked.get() { px(20.0) } else { px(0.0) }),
        )
}

/// A Material 3 checkbox row.
pub fn checkbox_row(
    checked: Signal<bool>,
    label: &'static str,
    on_change: impl Fn(bool) + 'static,
) -> impl IntoElement {
    view()
        .ripple(press_ripple())
        .role(AccessibilityRole::Checkbox)
        .label(label)
        .accessibility_state(move || AccessibilityState {
            checked: Some(if checked.get() {
                nsh_core::Checked::True
            } else {
                nsh_core::Checked::False
            }),
            ..AccessibilityState::default()
        })
        .on_press(move || {
            let next = !checked.get_untracked();
            checked.set(next);
            on_change(next);
        })
        .flex_row()
        .items_center()
        .gap(px(space::SM))
        .py(px(2.0))
        .focus_visible(|s| {
            s.outline(px(2.0))
                .outline_color(accent_value())
                .outline_offset(px(2.0))
        })
        .child(
            view()
                .size(px(20.0))
                .flex_none()
                .items_center()
                .justify_center()
                .rounded(px(4.0))
                .border_1()
                .border_color(move || {
                    if checked.get() {
                        accent_value()
                    } else {
                        BORDER_STRONG
                    }
                })
                .bg(move || {
                    if checked.get() {
                        accent_value()
                    } else {
                        SURFACE
                    }
                })
                .child(
                    text(move || if checked.get() { "✓" } else { "" })
                        .text_size(px(13.0))
                        .font_weight(FontWeight::BOLD)
                        .text_color(on_primary_value),
                ),
        )
        .child(text(label).text_size(px(type_size::BODY)).text_color(FG))
}

/// A compact Material status chip.
pub fn status_pill(
    glyph: Icon,
    label: impl IntoReactive<SharedString>,
    tone: impl IntoReactive<Tone>,
) -> impl IntoElement {
    let tone = tone.into_reactive();
    let dot_tone = tone.clone();
    let bg_tone = tone.clone();
    let icon_tone = tone.clone();
    let text_tone = tone;
    view()
        .role(AccessibilityRole::Status)
        .h(px(28.0))
        .px(px(10.0))
        .flex_row()
        .items_center()
        .gap(px(6.0))
        .rounded(px(8.0))
        .bg(move || tone_tint(bg_tone.get()))
        .child(icon(glyph, 14.0).text_color(move || tone_color(icon_tone.get())))
        .child(
            text(label)
                .text_size(px(type_size::MICRO))
                .font_weight(FontWeight::MEDIUM)
                .text_color(move || tone_color(text_tone.get())),
        )
        .child(dot(move || dot_tone.get(), 6.0))
}

/// A Material 3 bottom navigation destination with an active pill indicator.
pub fn navigation_item(
    glyph: Icon,
    label: &'static str,
    active: impl IntoReactive<bool>,
    on_press: impl Fn() + 'static,
) -> impl IntoElement {
    let active = active.into_reactive();
    let state = active.clone();
    let pill = active.clone();
    let icon_active = active.clone();
    let text_active = active;
    view()
        .ripple(press_ripple())
        .hit_slop(Edges::all(px(2.0)))
        .role(AccessibilityRole::Button)
        .label(label)
        .accessibility_state(move || AccessibilityState {
            selected: state.get(),
            ..AccessibilityState::default()
        })
        .on_press(on_press)
        .flex_1()
        .flex_col()
        .items_center()
        .justify_center()
        .gap(px(3.0))
        .py(px(5.0))
        .rounded(px(14.0))
        .focus_visible(|s| {
            s.outline(px(2.0))
                .outline_color(accent_value())
                .outline_offset(px(1.0))
        })
        .child(
            view()
                .h(px(30.0))
                .px(px(20.0))
                .flex_row()
                .items_center()
                .justify_center()
                .rounded(px(15.0))
                .bg(move || {
                    if pill.get() {
                        primary_container_value()
                    } else {
                        SURFACE.opacity(0.0)
                    }
                })
                .child(icon(glyph, 21.0).text_color(move || {
                    if icon_active.get() {
                        on_primary_container_value()
                    } else {
                        MUTED
                    }
                })),
        )
        .child(
            text(label)
                .text_size(px(type_size::MICRO))
                .font_weight(FontWeight::MEDIUM)
                .text_color(move || {
                    if text_active.get() {
                        on_primary_container_value()
                    } else {
                        MUTED
                    }
                }),
        )
}

/// A Material 3 floating action button.
pub fn fab(glyph: Icon, label: &'static str, on_press: impl Fn() + 'static) -> impl IntoElement {
    view()
        .ripple(press_ripple())
        .hit_slop(Edges::all(px(4.0)))
        .role(AccessibilityRole::Button)
        .label(label)
        .tooltip(text(label))
        .on_press(on_press)
        .size(px(56.0))
        .items_center()
        .justify_center()
        .rounded(px(16.0))
        .bg(accent_value)
        .hover(|s| s.opacity(0.92))
        .active(|s| s.opacity(0.82))
        .focus_visible(|s| {
            s.outline(px(2.0))
                .outline_color(accent_value())
                .outline_offset(px(2.0))
        })
        .child(icon(glyph, 24.0).text_color(on_primary_value))
}

pub mod prelude {
    pub use super::{ACCENT, ACCENT_FG, ACCENT_HOVER, ACCENT_SOFT, press_ripple};
    pub use super::{
        BACKDROP, BACKGROUND, BG_SOFT, BORDER, BORDER_STRONG, BRAND, ButtonKind, DANGER,
        DANGER_SOFT, FAINT, FG, Icon, MUTED, OK, OK_SOFT, OVERLAY, SHADOW, SURFACE, SURFACE_2,
        SURFACE_3, SURFACE_RAISED, Tone, WARN, WARN_SOFT, WHITE, badge, brand_mark, button,
        button_icon, card, checkbox_row, divider, dot, empty_state, fab, field, icon, icon_button,
        inset, key_hint, label, motion, muted_text, navigation_item, notice, on_primary,
        on_primary_container, primary, primary_container, progress_bar, radius, search_input,
        section_header, segment, segmented, skeleton, space, status_pill, text_button, text_input,
        toggle, type_size,
    };
}
