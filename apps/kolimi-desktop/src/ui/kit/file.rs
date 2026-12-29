//! File rows, tiles and upload activity items.

use std::rc::Rc;

use nsh_base::button as base_button;
use nsh_core::prelude::*;

use crate::ui::design::*;
use crate::ui::kit::button::{ButtonKind, button_icon, icon_button};
use crate::ui::kit::feedback::progress_bar;
use crate::ui::kit::icon::{Icon, icon};

fn selection_box(checked: impl IntoReactive<bool>) -> impl IntoElement {
    let checked = checked.into_reactive();
    let checked_bg = checked.clone();
    let checked_border = checked.clone();
    let checked_tick = checked.clone();
    let checked_color = checked;
    view()
        .size(px(18.0))
        .flex_none()
        .items_center()
        .justify_center()
        .rounded(px(4.0))
        .border_1()
        .border_color(move || {
            if checked_border.get() {
                ACCENT
            } else {
                BORDER_STRONG
            }
        })
        .bg(move || if checked_bg.get() { ACCENT } else { SURFACE })
        .child(
            text(move || if checked_tick.get() { "✓" } else { "" })
                .text_size(px(11.0))
                .font_weight(FontWeight::BOLD)
                .text_color(move || if checked_color.get() { ACCENT_FG } else { FG }),
        )
}

/// A file row in the list view.
pub fn file_row(
    glyph: Icon,
    name: impl IntoReactive<SharedString>,
    meta: impl IntoReactive<SharedString>,
    selected: impl IntoReactive<bool>,
    select_mode: impl IntoReactive<bool>,
    checked: impl IntoReactive<bool>,
    on_press: impl Fn() + 'static,
) -> impl IntoElement {
    let selected = selected.into_reactive();
    let select_mode = select_mode.into_reactive();
    let checked = checked.into_reactive();
    let selected_state = selected.clone();
    let selected_bg = selected.clone();
    let selected_tile = selected.clone();
    let selected_icon = selected.clone();
    base_button()
        .selected(move || selected_state.get())
        .on_press(on_press)
        .h(px(ROW_HEIGHT))
        .w_full()
        .px(px(space::MD))
        .flex_row()
        .items_center()
        .gap(px(space::MD))
        .rounded(px(radius::CONTROL))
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
                .outline_offset(px(-2.0))
        })
        .child(when(
            move || select_mode.get(),
            move || selection_box(checked.clone()),
        ))
        .child(
            view()
                .size(px(28.0))
                .flex_none()
                .items_center()
                .justify_center()
                .rounded(px(radius::SMALL))
                .bg(move || {
                    if selected_tile.get() {
                        SURFACE
                    } else {
                        SURFACE_2
                    }
                })
                .child(
                    icon(glyph, 16.0).text_color(
                        move || {
                            if selected_icon.get() { ACCENT } else { MUTED }
                        },
                    ),
                ),
        )
        .child(
            text(name)
                .flex_1()
                .text_size(px(type_size::BODY))
                .font_weight(FontWeight::MEDIUM)
                .number_of_lines(1)
                .text_color(FG),
        )
        .child(
            text(meta)
                .text_size(px(type_size::SMALL))
                .text_color(MUTED)
                .number_of_lines(1),
        )
}

/// A file tile in the grid view.
pub fn file_tile(
    glyph: Icon,
    name: impl IntoReactive<SharedString>,
    meta: impl IntoReactive<SharedString>,
    selected: impl IntoReactive<bool>,
    select_mode: impl IntoReactive<bool>,
    checked: impl IntoReactive<bool>,
    on_press: impl Fn() + 'static,
) -> impl IntoElement {
    let selected = selected.into_reactive();
    let select_mode = select_mode.into_reactive();
    let checked = checked.into_reactive();
    let selected_state = selected.clone();
    let selected_border = selected.clone();
    let selected_bg = selected.clone();
    base_button()
        .selected(move || selected_state.get())
        .on_press(on_press)
        .w(px(156.0))
        .flex_col()
        .items_center()
        .gap(px(space::SM))
        .p(px(space::MD))
        .rounded(px(radius::INSET))
        .border_1()
        .border_color(move || {
            if selected_border.get() {
                ACCENT
            } else {
                BORDER
            }
        })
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
                .outline_offset(px(2.0))
        })
        .child(when(
            move || select_mode.get(),
            move || selection_box(checked.clone()),
        ))
        .child(
            view()
                .size(px(52.0))
                .items_center()
                .justify_center()
                .rounded(px(radius::INSET))
                .bg(SURFACE_2)
                .child(icon(glyph, 24.0).text_color(ACCENT)),
        )
        .child(
            text(name)
                .text_size(px(type_size::SMALL))
                .font_weight(FontWeight::MEDIUM)
                .text_color(FG)
                .text_center()
                .number_of_lines(1),
        )
        .child(
            text(meta)
                .text_size(px(type_size::MICRO))
                .text_color(MUTED)
                .number_of_lines(1),
        )
}

/// One row in the upload/download transfer tray.
#[allow(clippy::too_many_arguments)]
pub fn transfer_item(
    glyph: Icon,
    name: impl IntoReactive<SharedString>,
    detail: impl IntoReactive<SharedString>,
    progress: impl IntoReactive<f32>,
    retryable: impl IntoReactive<bool>,
    retry_label: &'static str,
    on_retry: impl Fn() + 'static,
    on_close: impl Fn() + 'static,
) -> impl IntoElement {
    let retryable = retryable.into_reactive();
    let on_retry = Rc::new(on_retry);
    view()
        .flex_col()
        .gap(px(6.0))
        .p(px(space::MD))
        .rounded(px(radius::CONTROL))
        .bg(SURFACE)
        .border_1()
        .border_color(BORDER)
        .child(
            view()
                .flex_row()
                .items_center()
                .gap(px(space::SM))
                .child(icon(glyph, 15.0).text_color(ACCENT))
                .child(
                    view()
                        .flex_col()
                        .flex_1()
                        .min_w(px(0.0))
                        .gap(px(2.0))
                        .child(
                            text(name)
                                .text_size(px(type_size::SMALL))
                                .font_weight(FontWeight::MEDIUM)
                                .text_color(FG)
                                .number_of_lines(1),
                        )
                        .child(
                            text(detail)
                                .text_size(px(type_size::MICRO))
                                .text_color(MUTED)
                                .number_of_lines(1),
                        ),
                )
                .child(when(
                    move || retryable.get(),
                    move || {
                        let on_retry = Rc::clone(&on_retry);
                        icon_button(
                            Icon::Refresh,
                            retry_label,
                            ButtonKind::Ghost,
                            false,
                            move || on_retry(),
                        )
                    },
                ))
                .child(icon_button(
                    Icon::Close,
                    "Cancel or dismiss transfer",
                    ButtonKind::Ghost,
                    false,
                    on_close,
                )),
        )
        .child(progress_bar(progress))
}

/// A completed download row with native Open and Show-in-folder actions.
pub fn download_item(
    name: impl IntoReactive<SharedString>,
    detail: impl IntoReactive<SharedString>,
    on_open: impl Fn() + 'static,
    on_reveal: impl Fn() + 'static,
    on_close: impl Fn() + 'static,
) -> impl IntoElement {
    let on_open = Rc::new(on_open);
    let on_reveal = Rc::new(on_reveal);
    view()
        .flex_col()
        .gap(px(8.0))
        .p(px(space::MD))
        .rounded(px(radius::CONTROL))
        .bg(SURFACE)
        .border_1()
        .border_color(BORDER)
        .child(
            view()
                .flex_row()
                .items_center()
                .gap(px(space::SM))
                .child(
                    view()
                        .size(px(30.0))
                        .flex_none()
                        .items_center()
                        .justify_center()
                        .rounded(px(radius::SMALL))
                        .bg(OK_SOFT)
                        .child(icon(Icon::Check, 16.0).text_color(OK)),
                )
                .child(
                    view()
                        .flex_col()
                        .flex_1()
                        .min_w(px(0.0))
                        .gap(px(2.0))
                        .child(
                            text(name)
                                .text_size(px(type_size::SMALL))
                                .font_weight(FontWeight::MEDIUM)
                                .text_color(FG)
                                .number_of_lines(1),
                        )
                        .child(
                            text(detail)
                                .text_size(px(type_size::MICRO))
                                .text_color(MUTED)
                                .number_of_lines(1),
                        ),
                )
                .child(icon_button(
                    Icon::Close,
                    "Dismiss download",
                    ButtonKind::Ghost,
                    false,
                    on_close,
                )),
        )
        .child(
            view()
                .flex_row()
                .items_center()
                .gap(px(space::SM))
                .child(button_icon(
                    Icon::File,
                    "Open",
                    ButtonKind::Primary,
                    false,
                    move || on_open(),
                ))
                .child(button_icon(
                    Icon::Folder,
                    "Show in folder",
                    ButtonKind::Secondary,
                    false,
                    move || on_reveal(),
                )),
        )
}

/// A detail row in the right-hand inspector pane.
pub fn inspector_field(
    label: &'static str,
    value: impl IntoReactive<SharedString>,
) -> impl IntoElement {
    view()
        .flex_col()
        .gap(px(2.0))
        .child(
            text(label)
                .text_size(px(type_size::MICRO))
                .font_weight(FontWeight::MEDIUM)
                .text_color(MUTED),
        )
        .child(text(value).text_size(px(type_size::SMALL)).text_color(FG))
}

/// A quick action row inside the inspector.
pub fn inspector_action(
    glyph: Icon,
    label: &'static str,
    on_press: impl Fn() + 'static,
) -> impl IntoElement {
    base_button()
        .on_press(on_press)
        .h(px(34.0))
        .w_full()
        .px(px(space::SM))
        .flex_row()
        .items_center()
        .gap(px(space::SM))
        .rounded(px(radius::CONTROL))
        .hover(|s| s.bg(SURFACE_2))
        .focus_visible(|s| {
            s.outline(px(2.0))
                .outline_color(ACCENT)
                .outline_offset(px(-2.0))
        })
        .child(icon(glyph, 15.0).text_color(MUTED))
        .child(text(label).text_size(px(type_size::SMALL)).text_color(FG))
}
