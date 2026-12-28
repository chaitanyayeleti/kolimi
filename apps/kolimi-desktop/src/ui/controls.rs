//! Small styled controls shared by the Accounts & Sync window.

use nsh_base::{Input, button as base_button, input};
use nsh_core::element::SharedString;
use nsh_core::prelude::*;

use super::theme::*;

nsh_core::static_reactive!(Tone: Tone);

/// A semantic tone for badges, status dots and notices.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Tone {
    #[default]
    Neutral,
    Accent,
    Ok,
    Warn,
    Danger,
}

impl Tone {
    pub const fn color(self) -> AdaptiveColor {
        match self {
            Tone::Neutral => MUTED,
            Tone::Accent => ACCENT,
            Tone::Ok => OK,
            Tone::Warn => WARN,
            Tone::Danger => DANGER,
        }
    }

    pub const fn tint(self) -> AdaptiveColor {
        match self {
            Tone::Neutral => SURFACE_2,
            Tone::Accent => ACCENT_SOFT,
            Tone::Ok => OK_SOFT,
            Tone::Warn => WARN_SOFT,
            Tone::Danger => DANGER_SOFT,
        }
    }
}

/// The kind of button: its colors and emphasis.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ButtonKind {
    Primary,
    Secondary,
    Ghost,
    Danger,
}

impl ButtonKind {
    const fn bg(self) -> AdaptiveColor {
        match self {
            ButtonKind::Primary => ACCENT,
            ButtonKind::Secondary => SURFACE,
            ButtonKind::Ghost => SURFACE,
            ButtonKind::Danger => DANGER_SOFT,
        }
    }

    const fn fg(self) -> AdaptiveColor {
        match self {
            ButtonKind::Primary => ACCENT_FG,
            ButtonKind::Secondary | ButtonKind::Ghost => FG,
            ButtonKind::Danger => DANGER,
        }
    }

    const fn border(self) -> AdaptiveColor {
        match self {
            ButtonKind::Primary => ACCENT,
            ButtonKind::Secondary => BORDER_STRONG,
            ButtonKind::Ghost => BORDER,
            ButtonKind::Danger => DANGER_SOFT,
        }
    }

    const fn hover_bg(self) -> AdaptiveColor {
        match self {
            ButtonKind::Primary => ACCENT_HOVER,
            ButtonKind::Secondary => SURFACE_2,
            ButtonKind::Ghost => SURFACE_2,
            ButtonKind::Danger => SURFACE_2,
        }
    }
}

/// A styled accessible button (`nsh_base::button`).
pub fn button(
    label: impl IntoReactive<SharedString>,
    kind: ButtonKind,
    disabled: impl IntoReactive<bool>,
    on_press: impl Fn() + 'static,
) -> impl IntoElement {
    let disabled = disabled.into_reactive();
    base_button()
        .disabled(move || disabled.get())
        .on_press(on_press)
        .h(px(34.0))
        .px(px(13.0))
        .flex_row()
        .items_center()
        .justify_center()
        .gap(px(6.0))
        .rounded(px(radius::CONTROL))
        .border_1()
        .bg(kind.bg())
        .border_color(kind.border())
        .hover(move |s| s.bg(kind.hover_bg()))
        .active(|s| s.opacity(0.78))
        .disabled_style(|s| s.opacity(0.5))
        .focus_visible(|s| {
            s.outline(px(2.0))
                .outline_color(ACCENT)
                .outline_offset(px(2.0))
        })
        .child(
            text(label)
                .text_size(px(13.0))
                .font_weight(FontWeight::MEDIUM)
                .number_of_lines(1)
                .text_color(kind.fg()),
        )
}

/// A compact pill badge.
pub fn badge(
    label: impl IntoReactive<SharedString>,
    tone: impl IntoReactive<Tone>,
) -> impl IntoElement {
    let tone = tone.into_reactive();
    let tone_bg = tone.clone();
    view()
        .h(px(22.0))
        .px(px(9.0))
        .flex_row()
        .items_center()
        .justify_center()
        .rounded(px(radius::PILL))
        .bg(move || tone_bg.get().tint())
        .child(
            text(label)
                .text_size(px(11.5))
                .font_weight(FontWeight::MEDIUM)
                .number_of_lines(1)
                .text_color(move || tone.get().color()),
        )
}

/// A small colored status dot.
pub fn dot(tone: impl IntoReactive<Tone>, size: f32) -> impl IntoElement {
    let tone = tone.into_reactive();
    view()
        .size(px(size))
        .flex_none()
        .rounded(px(size / 2.0))
        .bg(move || tone.get().color())
}

/// A rounded surface card with padding and a gap between children.
pub fn card() -> View {
    view()
        .flex_col()
        .gap(px(12.0))
        .p(px(18.0))
        .rounded(px(radius::CARD))
        .border_1()
        .border_color(BORDER)
        .bg(SURFACE)
}

/// A hairline divider.
pub fn divider() -> impl IntoElement {
    view().h(px(1.0)).w_full().bg(BORDER)
}

/// A labelled text field bound to `value`.
pub fn text_input(value: Signal<String>, placeholder: impl Into<String>) -> Input {
    input()
        .value(move || value.get())
        .on_change(move |text: &str| value.set(text.to_owned()))
        .placeholder(placeholder.into())
        .placeholder_color(move || color(FAINT))
        .caret_color(move || color(ACCENT))
        .selection_color(move || color(ACCENT).opacity(0.28))
        .h(px(36.0))
        .px(px(11.0))
        .text_size(px(13.5))
        .text_color(FG)
        .bg(SURFACE)
        .rounded(px(radius::CONTROL))
        .border_1()
        .border_color(BORDER_STRONG)
        .focus(|s| {
            s.border_color(ACCENT)
                .outline(px(2.0))
                .outline_color(ACCENT.opacity(0.35))
                .outline_offset(px(1.0))
        })
}

/// A labelled field row: caption above the input.
pub fn field(label: &'static str, input: impl IntoElement) -> impl IntoElement {
    view()
        .flex_col()
        .gap(px(5.0))
        .flex_1()
        .child(
            text(label)
                .text_size(px(12.0))
                .font_weight(FontWeight::MEDIUM)
                .text_color(MUTED),
        )
        .child(input)
}

/// An on/off switch bound to `checked`.
pub fn toggle(
    checked: Signal<bool>,
    label: &'static str,
    on_change: impl Fn(bool) + 'static,
) -> impl IntoElement {
    base_button()
        .role(AccessibilityRole::Switch)
        .accessibility_label(label)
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
        .w(px(42.0))
        .h(px(24.0))
        .flex_row()
        .items_center()
        .p(px(2.0))
        .rounded(px(12.0))
        .bg(move || if checked.get() { ACCENT } else { SURFACE_3 })
        .focus_visible(|s| {
            s.outline(px(2.0))
                .outline_color(ACCENT)
                .outline_offset(px(2.0))
        })
        .child(
            view()
                .size(px(20.0))
                .rounded(px(10.0))
                .bg(WHITE)
                .ml(move || if checked.get() { px(18.0) } else { px(0.0) }),
        )
}

/// A checkbox row with a label.
pub fn checkbox_row(
    checked: Signal<bool>,
    label: &'static str,
    on_change: impl Fn(bool) + 'static,
) -> impl IntoElement {
    base_button()
        .role(AccessibilityRole::Checkbox)
        .on_press(move || {
            let next = !checked.get_untracked();
            checked.set(next);
            on_change(next);
        })
        .flex_row()
        .items_center()
        .gap(px(8.0))
        .py(px(2.0))
        .focus_visible(|s| {
            s.outline(px(2.0))
                .outline_color(ACCENT)
                .outline_offset(px(2.0))
        })
        .child(
            view()
                .size(px(18.0))
                .flex_none()
                .items_center()
                .justify_center()
                .rounded(px(4.0))
                .border_1()
                .border_color(move || if checked.get() { ACCENT } else { BORDER_STRONG })
                .bg(move || if checked.get() { ACCENT } else { SURFACE })
                .child(
                    text(move || if checked.get() { "✓" } else { "" })
                        .text_size(px(12.0))
                        .font_weight(FontWeight::BOLD)
                        .text_color(ACCENT_FG),
                ),
        )
        .child(text(label).text_size(px(13.0)).text_color(FG))
}

/// A selectable input line with a status dot, title and detail (sync card).
pub fn muted_text(content: impl IntoReactive<SharedString>) -> Text {
    text(content).text_size(px(12.5)).text_color(MUTED)
}

pub fn label(content: impl IntoReactive<SharedString>) -> Text {
    text(content)
        .text_size(px(13.0))
        .font_weight(FontWeight::MEDIUM)
        .text_color(FG)
}

/// The Kolimi keyhole mark drawn in views/text (no image decode needed).
pub fn brand_mark(size: f32) -> impl IntoElement {
    let tile = AdaptiveColor::rgb(0x0f172a, 0x1e293b);
    view()
        .size(px(size))
        .flex_none()
        .relative()
        .items_center()
        .justify_center()
        .rounded(px(size * 0.24))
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
