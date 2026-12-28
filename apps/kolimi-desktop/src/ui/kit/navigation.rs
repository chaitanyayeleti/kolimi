//! Sidebar navigation, breadcrumbs, toolbars and status chrome.

use nsh_base::button as base_button;
use nsh_core::prelude::*;

use crate::ui::design::*;
use crate::ui::kit::feedback::{Tone, badge, dot};
use crate::ui::kit::icon::{Icon, icon};

/// A sidebar destination row with an icon, label and optional trailing badge.
pub fn sidebar_item(
    glyph: Icon,
    label: &'static str,
    active: impl IntoReactive<bool>,
    on_press: impl Fn() + 'static,
) -> impl IntoElement {
    let active = active.into_reactive();
    let active_style = active.clone();
    let active_bg = active.clone();
    let active_icon = active.clone();
    let active_text = active.clone();
    base_button()
        .selected(move || active_style.get())
        .accessibility_label(label)
        .on_press(on_press)
        .h(px(36.0))
        .w_full()
        .px(px(10.0))
        .flex_row()
        .items_center()
        .gap(px(10.0))
        .rounded(px(radius::CONTROL))
        .bg(move || {
            if active_bg.get() {
                SIDEBAR_ACTIVE
            } else {
                SIDEBAR
            }
        })
        .hover(|s| s.bg(SIDEBAR_HOVER))
        .focus_visible(|s| {
            s.outline(px(2.0))
                .outline_color(ACCENT)
                .outline_offset(px(2.0))
        })
        .child(icon(glyph, 17.0).text_color(move || if active_icon.get() { ACCENT } else { MUTED }))
        .child(
            text(label)
                .flex_1()
                .text_size(px(type_size::BODY))
                .font_weight(FontWeight::MEDIUM)
                .text_color(move || if active_text.get() { FG } else { MUTED }),
        )
}

/// A small uppercase section label inside the sidebar.
pub fn sidebar_heading(label: &'static str) -> impl IntoElement {
    view().px(px(10.0)).pt(px(8.0)).pb(px(4.0)).child(
        text(label)
            .text_size(px(type_size::MICRO))
            .font_weight(FontWeight::SEMIBOLD)
            .text_color(FAINT),
    )
}

/// A breadcrumb trail separated by chevrons.
pub fn breadcrumb(parts: &[&'static str]) -> impl IntoElement {
    let parts = parts.to_vec();
    let count = parts.len();
    view()
        .flex_row()
        .items_center()
        .gap(px(space::XS))
        .children(parts.into_iter().enumerate().map(move |(index, part)| {
            let last = index + 1 == count;
            view()
                .flex_row()
                .items_center()
                .gap(px(space::XS))
                .child(
                    text(part)
                        .text_size(px(type_size::SMALL))
                        .font_weight(if last {
                            FontWeight::SEMIBOLD
                        } else {
                            FontWeight::MEDIUM
                        })
                        .text_color(if last { FG } else { MUTED }),
                )
                .when(!last, |v| {
                    v.child(icon(Icon::ChevronRight, 13.0).text_color(FAINT))
                })
        }))
}

/// A breadcrumb trail from owned/dynamic labels (for server paths).
pub fn breadcrumb_owned(parts: Vec<String>) -> impl IntoElement {
    let count = parts.len();
    view()
        .flex_row()
        .items_center()
        .gap(px(space::XS))
        .children(parts.into_iter().enumerate().map(move |(index, part)| {
            let last = index + 1 == count;
            view()
                .flex_row()
                .items_center()
                .gap(px(space::XS))
                .child(
                    text(part)
                        .text_size(px(type_size::SMALL))
                        .font_weight(if last {
                            FontWeight::SEMIBOLD
                        } else {
                            FontWeight::MEDIUM
                        })
                        .text_color(if last { FG } else { MUTED })
                        .number_of_lines(1),
                )
                .when(!last, |v| {
                    v.child(icon(Icon::ChevronRight, 13.0).text_color(FAINT))
                })
        }))
}

/// A slim status row item: icon, label, optional tone dot.
pub fn status_pill(
    glyph: Icon,
    label: impl IntoReactive<SharedString>,
    tone: impl IntoReactive<Tone>,
) -> impl IntoElement {
    let tone = tone.into_reactive();
    let tone_dot = tone.clone();
    base_button()
        .h(px(28.0))
        .px(px(9.0))
        .flex_row()
        .items_center()
        .gap(px(7.0))
        .rounded(px(radius::PILL))
        .hover(|s| s.bg(SURFACE_2))
        .focus_visible(|s| {
            s.outline(px(2.0))
                .outline_color(ACCENT)
                .outline_offset(px(1.0))
        })
        .child(icon(glyph, 14.0).text_color(MUTED))
        .child(
            text(label)
                .text_size(px(type_size::SMALL))
                .text_color(MUTED),
        )
        .child(dot(move || tone_dot.get(), 7.0))
}

/// A compact stat chip for headers and cards.
pub fn stat_chip(
    label: impl IntoReactive<SharedString>,
    value: impl IntoReactive<SharedString>,
    tone: Tone,
) -> impl IntoElement {
    view()
        .flex_col()
        .gap(px(2.0))
        .px(px(space::MD))
        .py(px(space::SM))
        .rounded(px(radius::INSET))
        .bg(SURFACE)
        .border_1()
        .border_color(BORDER)
        .child(
            text(label)
                .text_size(px(type_size::MICRO))
                .font_weight(FontWeight::MEDIUM)
                .text_color(MUTED),
        )
        .child(badge(value, tone))
}

/// A toolbar container with a subtle bottom border.
pub fn toolbar() -> View {
    view()
        .h(px(TOOLBAR_HEIGHT))
        .w_full()
        .flex_row()
        .items_center()
        .justify_between()
        .gap(px(space::MD))
        .px(px(space::XL))
        .border_b_1()
        .border_b_color(BORDER)
        .bg(HEADER)
}
