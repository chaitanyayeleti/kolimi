//! Text fields, search fields and labelled field rows.

use nsh_base::{Input, input};
use nsh_core::prelude::*;

use crate::ui::design::*;
use crate::ui::kit::icon::{Icon, icon};

/// A labelled text field bound to `value`.
pub fn text_input(value: Signal<String>, placeholder: impl Into<String>) -> Input {
    input()
        .value(move || value.get())
        .on_change(move |text: &str| value.set(text.to_owned()))
        .spell_check(false)
        .auto_correct(false)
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
                .text_size(px(type_size::META))
                .font_weight(FontWeight::MEDIUM)
                .text_color(MUTED),
        )
        .child(input)
}

/// A search field with a leading icon, styled as an inset control.
pub fn search_input(value: Signal<String>, placeholder: impl Into<String>) -> impl IntoElement {
    view()
        .flex_row()
        .items_center()
        .gap(px(space::SM))
        .h(px(36.0))
        .px(px(10.0))
        .flex_1()
        .rounded(px(radius::CONTROL))
        .border_1()
        .border_color(BORDER)
        .bg(SURFACE)
        .child(icon(Icon::Search, 15.0).text_color(FAINT))
        .child(
            input()
                .value(move || value.get())
                .on_change(move |text: &str| value.set(text.to_owned()))
                .spell_check(false)
                .auto_correct(false)
                .placeholder(placeholder.into())
                .placeholder_color(move || color(FAINT))
                .caret_color(move || color(ACCENT))
                .selection_color(move || color(ACCENT).opacity(0.28))
                .flex_1()
                .text_size(px(type_size::BODY))
                .text_color(FG)
                .bg(transparent_black())
                .border_none()
                .focus(|s| {
                    s.outline(px(2.0))
                        .outline_color(ACCENT.opacity(0.35))
                        .outline_offset(px(1.0))
                }),
        )
}
