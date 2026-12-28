//! Overlays: command palette, modal scrim and toast banners.

use std::rc::Rc;

use nsh_base::{button as base_button, input};
use nsh_core::prelude::*;

use crate::ui::design::*;
use crate::ui::kit::icon::{Icon, icon};
use crate::ui::kit::surface::key_hint;

/// One action in the command palette.
#[derive(Clone)]
pub struct CommandAction {
    pub id: &'static str,
    pub label: &'static str,
    pub group: &'static str,
    pub shortcut: &'static str,
    pub run: Rc<dyn Fn()>,
}

impl CommandAction {
    pub fn new(
        id: &'static str,
        label: &'static str,
        group: &'static str,
        shortcut: &'static str,
        run: impl Fn() + 'static,
    ) -> Self {
        Self {
            id,
            label,
            group,
            shortcut,
            run: Rc::new(run),
        }
    }
}

impl PartialEq for CommandAction {
    fn eq(&self, other: &Self) -> bool {
        self.id == other.id
    }
}

/// A native modal command palette. The palette owns filtering and keyboard
/// focus of its search field; Escape is bound by the shell.
pub fn command_palette(
    query_get: impl Fn() -> String + Copy + 'static,
    query_set: impl Fn(String) + Copy + 'static,
    actions: Vec<CommandAction>,
    dismiss: impl Fn() + 'static,
) -> impl IntoElement {
    let actions_for_list = actions.clone();
    let filtered = move || {
        let needle = query_get().trim().to_lowercase();
        actions_for_list
            .iter()
            .filter(|action| {
                needle.is_empty()
                    || action.label.to_lowercase().contains(&needle)
                    || action.group.to_lowercase().contains(&needle)
                    || action.id.to_lowercase().contains(&needle)
            })
            .cloned()
            .collect::<Vec<_>>()
    };
    view()
        .absolute()
        .inset(px(0.0))
        .z_index(1000)
        .bg(BACKDROP)
        .items_center()
        .pt(px(84.0))
        .child(
            view()
                .w(px(580.0))
                .max_w(relative(0.9))
                .flex_col()
                .rounded(px(radius::CARD))
                .border_1()
                .border_color(BORDER_STRONG)
                .bg(OVERLAY)
                .overflow_hidden()
                .child(
                    view()
                        .flex_row()
                        .items_center()
                        .gap(px(space::SM))
                        .px(px(space::MD))
                        .h(px(48.0))
                        .border_b_1()
                        .border_b_color(BORDER)
                        .child(icon(Icon::Search, 16.0).text_color(FAINT))
                        .child(
                            input()
                                .value(query_get)
                                .on_change(move |text: &str| query_set(text.to_owned()))
                                .placeholder("Search files, actions and settings…")
                                .placeholder_color(move || color(FAINT))
                                .caret_color(move || color(ACCENT))
                                .selection_color(move || color(ACCENT).opacity(0.28))
                                .auto_focus(true)
                                .flex_1()
                                .h(px(32.0))
                                .text_size(px(type_size::BODY))
                                .text_color(FG)
                                .bg(transparent_black())
                                .border_none(),
                        )
                        .child(key_hint("Esc")),
                )
                .child(
                    scroll()
                        .max_h(px(380.0))
                        .child(view().flex_col().p(px(6.0)).child(each(
                            filtered,
                            |action| action.id,
                            |action, _| {
                                let action = action.get_untracked();
                                let run = action.run.clone();
                                base_button()
                                    .accessibility_label(action.label)
                                    .on_press(move || (run)())
                                    .h(px(38.0))
                                    .w_full()
                                    .px(px(10.0))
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
                                    .child(
                                        text(action.label)
                                            .flex_1()
                                            .text_size(px(type_size::BODY))
                                            .text_color(FG),
                                    )
                                    .child(
                                        text(action.group)
                                            .text_size(px(type_size::MICRO))
                                            .text_color(FAINT),
                                    )
                                    .when(!action.shortcut.is_empty(), |v| {
                                        v.child(key_hint(action.shortcut))
                                    })
                            },
                        ))),
                )
                .child(
                    view()
                        .flex_row()
                        .items_center()
                        .justify_between()
                        .px(px(space::MD))
                        .h(px(38.0))
                        .border_t_1()
                        .border_t_color(BORDER)
                        .bg(BG_SOFT)
                        .child(
                            text("↑↓ to move · Enter to run · Esc to close")
                                .text_size(px(type_size::MICRO))
                                .text_color(FAINT),
                        )
                        .child(
                            base_button()
                                .accessibility_label("Close command palette")
                                .on_press(dismiss)
                                .h(px(26.0))
                                .px(px(8.0))
                                .flex_row()
                                .items_center()
                                .gap(px(4.0))
                                .rounded(px(radius::SMALL))
                                .hover(|s| s.bg(SURFACE_2))
                                .child(icon(Icon::Close, 13.0).text_color(MUTED))
                                .child(
                                    text("Close")
                                        .text_size(px(type_size::MICRO))
                                        .text_color(MUTED),
                                ),
                        ),
                ),
        )
}
