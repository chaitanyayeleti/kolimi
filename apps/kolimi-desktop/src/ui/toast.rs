//! Shared toast overlay for the main and Accounts & Sync windows.

use nsh_core::LiveRegion;
use nsh_core::prelude::*;

use crate::store;
use crate::ui::design::*;

/// A centered transient toast pinned above the window's bottom edge.
pub fn overlay() -> impl IntoElement {
    view()
        .role(AccessibilityRole::Status)
        .accessibility_live_region(|| LiveRegion::Polite)
        .absolute()
        .bottom(px(18.0))
        .left(px(0.0))
        .right(px(0.0))
        .pointer_events(PointerEvents::None)
        .flex_row()
        .justify_center()
        .child(dynamic(move || match store::toast_state().get() {
            None => view().into_element(),
            Some(toast) => view()
                .px(px(14.0))
                .py(px(9.0))
                .rounded(px(radius::PILL))
                .bg(if toast.error { DANGER } else { ACCENT })
                .shadow_lg()
                .child(
                    text(toast.text)
                        .text_size(px(type_size::SMALL))
                        .font_weight(FontWeight::MEDIUM)
                        .text_color(ACCENT_FG),
                )
                .into_element(),
        }))
}
