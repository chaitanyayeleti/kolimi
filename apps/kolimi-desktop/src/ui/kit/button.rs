//! Accessible buttons, icon buttons and button kinds.

use nsh_base::button as base_button;
use nsh_core::element::SharedString;
use nsh_core::prelude::*;

use crate::ui::design::*;
use crate::ui::kit::icon::{Icon, icon};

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
        .gap(px(space::SM))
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
                .text_size(px(type_size::BODY))
                .font_weight(FontWeight::MEDIUM)
                .number_of_lines(1)
                .text_color(kind.fg()),
        )
}

/// A compact icon-only button with an accessibility label and tooltip.
pub fn icon_button(
    glyph: Icon,
    label: &'static str,
    kind: ButtonKind,
    disabled: impl IntoReactive<bool>,
    on_press: impl Fn() + 'static,
) -> impl IntoElement {
    let disabled = disabled.into_reactive();
    base_button()
        .accessibility_label(label)
        .tooltip(text(label))
        .disabled(move || disabled.get())
        .on_press(on_press)
        .size(px(34.0))
        .flex_none()
        .items_center()
        .justify_center()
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
        .child(icon(glyph, 17.0).text_color(kind.fg()))
}

/// A button with a leading vector icon.
pub fn button_icon(
    glyph: Icon,
    label: impl IntoReactive<SharedString>,
    kind: ButtonKind,
    disabled: impl IntoReactive<bool>,
    on_press: impl Fn() + 'static,
) -> impl IntoElement {
    let disabled = disabled.into_reactive();
    let label_copy = label.into_reactive();
    base_button()
        .disabled(move || disabled.get())
        .on_press(on_press)
        .h(px(34.0))
        .px(px(12.0))
        .flex_row()
        .items_center()
        .justify_center()
        .gap(px(space::SM))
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
        .child(icon(glyph, 16.0).text_color(kind.fg()))
        .child(
            text(label_copy)
                .text_size(px(type_size::BODY))
                .font_weight(FontWeight::MEDIUM)
                .number_of_lines(1)
                .text_color(kind.fg()),
        )
}

/// A bare text button for compact bars and footers.
pub fn text_button(
    label: impl IntoReactive<SharedString>,
    on_press: impl Fn() + 'static,
) -> impl IntoElement {
    base_button()
        .on_press(on_press)
        .h(px(24.0))
        .px(px(6.0))
        .items_center()
        .justify_center()
        .rounded(px(radius::SMALL))
        .hover(|s| s.bg(SURFACE_2))
        .focus_visible(|s| {
            s.outline(px(2.0))
                .outline_color(ACCENT)
                .outline_offset(px(1.0))
        })
        .child(
            text(label)
                .text_size(px(type_size::SMALL))
                .font_weight(FontWeight::MEDIUM)
                .text_color(MUTED),
        )
}

/// A small segmented-control style button used by toolbars and pickers.
pub fn segment(
    label: impl IntoReactive<SharedString>,
    selected: impl IntoReactive<bool>,
    on_press: impl Fn() + 'static,
) -> impl IntoElement {
    let selected = selected.into_reactive();
    let selected_style = selected.clone();
    let selected_bg = selected.clone();
    let selected_text = selected.clone();
    base_button()
        .role(AccessibilityRole::Tab)
        .accessibility_state(move || AccessibilityState {
            selected: selected_style.get(),
            ..AccessibilityState::default()
        })
        .on_press(on_press)
        .h(px(30.0))
        .px(px(10.0))
        .items_center()
        .justify_center()
        .rounded(px(radius::SMALL))
        .bg(move || {
            if selected_bg.get() {
                ACCENT_SOFT
            } else {
                SURFACE
            }
        })
        .hover(|s| s.bg(SURFACE_2))
        .focus_visible(|s| {
            s.outline(px(2.0))
                .outline_color(ACCENT)
                .outline_offset(px(1.0))
        })
        .child(
            text(label)
                .text_size(px(type_size::SMALL))
                .font_weight(FontWeight::MEDIUM)
                .text_color(move || if selected_text.get() { ACCENT } else { MUTED }),
        )
}
