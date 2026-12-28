//! Surfaces, cards, dividers and empty states.

use nsh_core::prelude::*;

use crate::ui::design::*;
use crate::ui::kit::icon::{Icon, icon};

/// A rounded surface card with padding and a gap between children.
pub fn card() -> View {
    view()
        .flex_col()
        .gap(px(space::MD))
        .p(px(space::LG))
        .rounded(px(radius::CARD))
        .border_1()
        .border_color(BORDER)
        .bg(SURFACE)
}

/// A quieter inset surface for nested forms and callouts.
pub fn inset() -> View {
    view()
        .flex_col()
        .gap(px(space::SM))
        .p(px(space::MD))
        .rounded(px(radius::INSET))
        .border_1()
        .border_color(BORDER)
        .bg(BG_SOFT)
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
        .rounded(px(radius::CARD))
        .border_1()
        .border_color(BORDER)
        .bg(SURFACE)
        .child(
            view()
                .size(px(44.0))
                .items_center()
                .justify_center()
                .rounded(px(radius::INSET))
                .bg(ACCENT_SOFT)
                .child(icon(glyph, 22.0).text_color(ACCENT)),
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
        .rounded(px(size * 0.26))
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
        .rounded(px(radius::SMALL))
        .border_1()
        .border_color(BORDER)
        .bg(SURFACE_2)
        .child(
            text(label)
                .text_size(px(type_size::MICRO))
                .font_weight(FontWeight::MEDIUM)
                .text_color(MUTED),
        )
}
