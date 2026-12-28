//! Segmented controls and tab-like pickers.

use nsh_base::button as base_button;
use nsh_core::prelude::*;

use crate::ui::design::*;

/// A horizontal segmented control. `options` are `(value, label)` pairs.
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
        .rounded(px(radius::CONTROL))
        .border_1()
        .border_color(BORDER)
        .bg(BG_SOFT)
        .children(options.into_iter().map(move |(value, label)| {
            let selected = selected;
            let is_selected = {
                let value = value.clone();
                move || selected.get() == value
            };
            let current = selected;
            let target = value.clone();
            base_button()
                .role(AccessibilityRole::Tab)
                .accessibility_label(label)
                .accessibility_state({
                    let is_selected = is_selected.clone();
                    move || AccessibilityState {
                        selected: is_selected(),
                        ..AccessibilityState::default()
                    }
                })
                .on_press(move || current.set(target.clone()))
                .h(px(28.0))
                .px(px(10.0))
                .items_center()
                .justify_center()
                .rounded(px(radius::SMALL))
                .bg({
                    let is_selected = is_selected.clone();
                    move || {
                        if is_selected() { SURFACE } else { BG_SOFT }
                    }
                })
                .focus_visible(|s| {
                    s.outline(px(2.0))
                        .outline_color(ACCENT)
                        .outline_offset(px(1.0))
                })
                .child(
                    text(label)
                        .text_size(px(type_size::SMALL))
                        .font_weight(FontWeight::MEDIUM)
                        .text_color({
                            let is_selected = is_selected.clone();
                            move || {
                                if is_selected() { FG } else { MUTED }
                            }
                        }),
                )
        }))
}
