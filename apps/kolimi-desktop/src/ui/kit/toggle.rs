//! Switches and checkboxes.

use nsh_base::button as base_button;
use nsh_core::prelude::*;

use crate::ui::design::*;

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
        .flex_row()
        .items_center()
        .gap(px(space::SM))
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
        .child(text(label).text_size(px(type_size::BODY)).text_color(FG))
}
