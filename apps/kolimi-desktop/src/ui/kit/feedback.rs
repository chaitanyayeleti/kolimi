//! Badges, status dots, progress, spinners, skeletons and toasts.

use nsh_core::AccessibilityValue;
use nsh_core::element::SharedString;
use nsh_core::prelude::*;

use crate::ui::design::*;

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
                .text_size(px(type_size::META))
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

/// A linear progress bar from 0 to 100.
pub fn progress_bar(value: impl IntoReactive<f32>) -> impl IntoElement {
    let value = value.into_reactive();
    let fill = value.clone();
    let accessible = value.clone();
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
        .h(px(6.0))
        .w_full()
        .rounded(px(radius::PILL))
        .bg(SURFACE_3)
        .overflow_hidden()
        .child(
            view()
                .h_full()
                .rounded(px(radius::PILL))
                .bg(ACCENT)
                .style_with(move |s| s.w(relative(fill.get().clamp(0.0, 100.0) / 100.0))),
        )
}

/// A loading placeholder block.
pub fn skeleton(width: f32, height: f32) -> impl IntoElement {
    view()
        .w(px(width))
        .h(px(height))
        .rounded(px(radius::SMALL))
        .bg(SURFACE_2)
}

/// A compact inline error/info callout.
pub fn notice(
    tone: impl IntoReactive<Tone>,
    message: impl IntoReactive<SharedString>,
) -> impl IntoElement {
    let tone = tone.into_reactive();
    let tint = tone.clone();
    let dot_tone = tone.clone();
    let text_tone = tone.clone();
    view()
        .flex_row()
        .items_center()
        .gap(px(space::SM))
        .p(px(space::MD))
        .rounded(px(radius::INSET))
        .bg(move || tint.get().tint())
        .child(dot(move || dot_tone.get(), 8.0))
        .child(
            text(message)
                .text_size(px(type_size::SMALL))
                .text_color(move || text_tone.get().color()),
        )
}
