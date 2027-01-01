//! Files screen: path toolbar, filter/sort/view controls, selection bar,
//! active transfers and the list/grid browser.

use nsh_base::button as base_button;
use nsh_core::prelude::*;

use kolimi_nsh_ui::kit::prelude::*;

use super::notice_bar;
use crate::store::files::{self, BrowseEntry, ViewMode};

fn selection_indicator(checked: bool) -> impl IntoElement {
    view()
        .size(px(20.0))
        .flex_none()
        .items_center()
        .justify_center()
        .rounded(px(5.0))
        .border_1()
        .border_color(if checked { ACCENT } else { BORDER_STRONG })
        .bg(if checked { ACCENT } else { SURFACE })
        .child(
            text(if checked { "✓" } else { "" })
                .text_size(px(12.0))
                .font_weight(FontWeight::BOLD)
                .text_color(ACCENT_FG),
        )
}

fn row_more_button(name: String, entry: BrowseEntry) -> impl IntoElement {
    base_button()
        .accessibility_label(format!("Actions for {name}"))
        .on_press(move || files::prompt_entry_actions(entry.clone()))
        .size(px(40.0))
        .flex_none()
        .items_center()
        .justify_center()
        .rounded(px(radius::CONTROL))
        .bg(SURFACE)
        .border_1()
        .border_color(BORDER)
        .hover(|s| s.bg(SURFACE_2))
        .child(icon(Icon::More, 18.0).text_color(MUTED))
}

fn entry_row(entry: BrowseEntry, selecting: bool, checked: bool) -> impl IntoElement {
    let is_dir = entry.is_dir();
    let name = entry.name.clone();
    let meta = files::entry_meta(&entry);
    let encrypted = entry.encrypted;
    let press_entry = entry.clone();
    let more_name = entry.name.clone();
    view()
        .flex_row()
        .items_center()
        .gap(px(space::SM))
        .child(
            base_button()
                .accessibility_label(format!("Open {name}"))
                .on_press(move || {
                    if selecting {
                        files::toggle_selected(press_entry.path.clone());
                    } else {
                        files::open_entry(press_entry.clone());
                    }
                })
                .flex_1()
                .min_w(px(0.0))
                .h(px(58.0))
                .px(px(space::MD))
                .flex_row()
                .items_center()
                .gap(px(space::MD))
                .rounded(px(radius::CONTROL))
                .border_1()
                .border_color(if checked { ACCENT } else { BORDER })
                .bg(if checked { ACCENT_SOFT } else { SURFACE })
                .hover(|s| s.bg(SURFACE_2))
                .child(
                    when(move || selecting, move || selection_indicator(checked)).otherwise(view),
                )
                .child(
                    view()
                        .size(px(34.0))
                        .flex_none()
                        .items_center()
                        .justify_center()
                        .rounded(px(radius::SMALL))
                        .bg(SURFACE_2)
                        .child(
                            icon(if is_dir { Icon::Folder } else { Icon::File }, 18.0)
                                .text_color(if is_dir { ACCENT } else { MUTED }),
                        ),
                )
                .child(
                    view()
                        .flex_col()
                        .flex_1()
                        .min_w(px(0.0))
                        .gap(px(2.0))
                        .child(
                            text(name)
                                .text_size(px(type_size::BODY))
                                .font_weight(FontWeight::MEDIUM)
                                .text_color(FG)
                                .number_of_lines(1),
                        )
                        .child(
                            text(meta)
                                .text_size(px(type_size::MICRO))
                                .text_color(MUTED)
                                .number_of_lines(1),
                        ),
                )
                .when(encrypted, |view| {
                    view.child(badge("Encrypted", Tone::Accent))
                }),
        )
        .child(
            when(
                move || !selecting,
                move || row_more_button(more_name.clone(), entry.clone()),
            )
            .otherwise(view),
        )
}

fn entry_tile(entry: BrowseEntry, selecting: bool, checked: bool) -> impl IntoElement {
    let is_dir = entry.is_dir();
    let name = entry.name.clone();
    let meta = files::entry_meta(&entry);
    let press_entry = entry;
    base_button()
        .accessibility_label(format!("Open {name}"))
        .on_press(move || {
            if selecting {
                files::toggle_selected(press_entry.path.clone());
            } else {
                files::open_entry(press_entry.clone());
            }
        })
        .w_full()
        .flex_col()
        .items_center()
        .gap(px(space::XS))
        .p(px(space::MD))
        .rounded(px(radius::INSET))
        .border_1()
        .border_color(if checked { ACCENT } else { BORDER })
        .bg(if checked { ACCENT_SOFT } else { SURFACE })
        .hover(|s| s.bg(SURFACE_2))
        .child(when(move || selecting, move || selection_indicator(checked)).otherwise(view))
        .child(
            view()
                .size(px(46.0))
                .items_center()
                .justify_center()
                .rounded(px(radius::INSET))
                .bg(SURFACE_2)
                .child(
                    icon(if is_dir { Icon::Folder } else { Icon::File }, 22.0)
                        .text_color(if is_dir { ACCENT } else { MUTED }),
                ),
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
                .text_center()
                .number_of_lines(1),
        )
}

fn open_files_menu() {
    let answer = nsh_base::alert_dialog()
        .title("Files")
        .action_sheet()
        .cancel("cancel", "Cancel")
        .action("new_folder", "New folder")
        .action("upload", "Upload files")
        .action("search", "Search")
        .action("trash", "Trash")
        .show();
    crate::store::spawn_detached(async move {
        let Ok(result) = answer.await else {
            return;
        };
        match result.action.as_deref() {
            Some("new_folder") => files::prompt_new_folder(),
            Some("upload") => files::pick_and_upload(),
            Some("search") => files::open_search(),
            Some("trash") => files::open_trash(),
            _ => {}
        }
    });
}

fn toolbar() -> impl IntoElement {
    let files_state = files::files_state();
    let prefs = files::prefs();
    let filter_signal = files::filter();
    view()
        .px(px(space::LG))
        .py(px(space::SM))
        .gap(px(space::SM))
        .child(
            view()
                .flex_row()
                .items_center()
                .gap(px(space::SM))
                .child(button_icon(
                    Icon::ArrowLeft,
                    "Up",
                    ButtonKind::Ghost,
                    move || files_state.with(|state| state.path.is_empty() || state.path == "/"),
                    files::parent_folder,
                ))
                .child(
                    text(move || {
                        let path = files_state.with(|state| {
                            if state.display_path.is_empty() {
                                state.path.clone()
                            } else {
                                state.display_path.clone()
                            }
                        });
                        if path.is_empty() {
                            "/".to_string()
                        } else {
                            path
                        }
                    })
                    .text_size(px(type_size::SMALL))
                    .text_color(MUTED)
                    .flex_1()
                    .number_of_lines(1),
                )
                .child(icon_button(
                    Icon::Refresh,
                    "Refresh folder",
                    ButtonKind::Ghost,
                    move || files_state.with(|state| state.loading),
                    files::refresh_files,
                ))
                .child(icon_button(
                    Icon::More,
                    "Files menu",
                    ButtonKind::Ghost,
                    false,
                    open_files_menu,
                )),
        )
        .child(
            view()
                .flex_row()
                .items_center()
                .gap(px(space::SM))
                .child(search_input(filter_signal, "Filter this folder"))
                .child(
                    when(
                        move || prefs.with(|prefs| prefs.view == ViewMode::List),
                        || {
                            icon_button(
                                Icon::Grid,
                                "Switch to grid",
                                ButtonKind::Ghost,
                                false,
                                files::toggle_view,
                            )
                        },
                    )
                    .otherwise(|| {
                        icon_button(
                            Icon::List,
                            "Switch to list",
                            ButtonKind::Ghost,
                            false,
                            files::toggle_view,
                        )
                    }),
                )
                .child(dynamic(move || {
                    let label = format!("Sort: {}", prefs.with(|prefs| prefs.sort.label()));
                    button(label, ButtonKind::Ghost, false, files::cycle_sort)
                }))
                .child(text_button(
                    move || {
                        if prefs.with(|prefs| prefs.descending) {
                            "Descending"
                        } else {
                            "Ascending"
                        }
                    },
                    files::toggle_sort_direction,
                )),
        )
        .child(
            view()
                .flex_row()
                .items_center()
                .flex_wrap()
                .gap(px(space::SM))
                .child(button_icon(
                    Icon::Plus,
                    "New folder",
                    ButtonKind::Secondary,
                    false,
                    files::prompt_new_folder,
                ))
                .child(button_icon(
                    Icon::Upload,
                    "Upload",
                    ButtonKind::Secondary,
                    false,
                    files::pick_and_upload,
                ))
                .child(
                    when(
                        move || files_state.with(|state| state.selecting),
                        || button("Done", ButtonKind::Ghost, false, files::stop_selecting),
                    )
                    .otherwise(|| {
                        button("Select", ButtonKind::Ghost, false, files::toggle_selecting)
                    }),
                )
                .child(button_icon(
                    Icon::Trash,
                    "Trash",
                    ButtonKind::Ghost,
                    false,
                    files::open_trash,
                ))
                .child(button_icon(
                    Icon::Search,
                    "Search files",
                    ButtonKind::Ghost,
                    false,
                    files::open_search,
                )),
        )
        .child(
            when(
                move || files_state.with(|state| state.selecting),
                move || {
                    let count_label = move || {
                        format!(
                            "{} selected",
                            files_state.with(|state| state.selected.len())
                        )
                    };
                    let none_selected = move || files_state.with(|state| state.selected.is_empty());
                    view()
                        .flex_row()
                        .items_center()
                        .flex_wrap()
                        .gap(px(space::SM))
                        .p(px(space::MD))
                        .rounded(px(radius::CONTROL))
                        .bg(ACCENT_SOFT)
                        .border_1()
                        .border_color(BORDER)
                        .child(
                            text(count_label)
                                .text_size(px(type_size::SMALL))
                                .font_weight(FontWeight::SEMIBOLD)
                                .text_color(FG),
                        )
                        .child(button(
                            "Move",
                            ButtonKind::Secondary,
                            none_selected,
                            files::move_selected,
                        ))
                        .child(button(
                            "Copy",
                            ButtonKind::Secondary,
                            none_selected,
                            files::copy_selected,
                        ))
                        .child(button(
                            "Move to trash",
                            ButtonKind::Danger,
                            none_selected,
                            files::trash_selected,
                        ))
                },
            )
            .otherwise(view),
        )
}

pub fn screen() -> impl IntoElement {
    let files_state = files::files_state();
    let prefs = files::prefs();
    let filter_signal = files::filter();
    view().flex_col().flex_1().child(toolbar()).child(
        scroll().flex_1().child(
            view()
                .px(px(space::LG))
                .pb(px(space::LG))
                .gap(px(space::SM))
                .child(notice_bar())
                .child(super::transfers::panel(false))
                .child(
                    when(
                        move || files_state.with(|state| state.loading && !state.loaded),
                        || card().child(muted_text("Loading files…")),
                    )
                    .otherwise(view),
                )
                .child(
                    when(
                        move || files_state.with(|state| !state.error.is_empty()),
                        move || {
                            card().child(notice(
                                Tone::Danger,
                                files_state.with(|state| state.error.clone()),
                            ))
                        },
                    )
                    .otherwise(view),
                )
                .child(
                    when(
                        move || {
                            files_state.with(|state| {
                                state.loaded
                                    && state.entries.is_empty()
                                    && state.error.is_empty()
                                    && filter_signal.with(|value| value.trim().is_empty())
                            })
                        },
                        || card().child(muted_text("This folder is empty.")),
                    )
                    .otherwise(view),
                )
                .child(
                    when(
                        move || {
                            files_state.with(|state| state.loaded && !state.entries.is_empty())
                                && files::visible_entries().is_empty()
                        },
                        || card().child(muted_text("No files match this filter.")),
                    )
                    .otherwise(view),
                )
                .child(
                    when(
                        move || prefs.with(|prefs| prefs.view == ViewMode::List),
                        move || {
                            dynamic(move || {
                                let entries = files::visible_entries();
                                let selecting = files_state.with(|state| state.selecting);
                                let selected = files_state.with(|state| state.selected.clone());
                                view().flex_col().gap(px(space::SM)).children(
                                    entries.into_iter().map(|entry| {
                                        let checked = selected.contains(&entry.path);
                                        entry_row(entry, selecting, checked)
                                    }),
                                )
                            })
                        },
                    )
                    .otherwise(move || {
                        dynamic(move || {
                            let entries = files::visible_entries();
                            let selecting = files_state.with(|state| state.selecting);
                            let selected = files_state.with(|state| state.selected.clone());
                            view().grid().grid_cols(2_u16).gap(px(space::SM)).children(
                                entries.into_iter().map(|entry| {
                                    let checked = selected.contains(&entry.path);
                                    entry_tile(entry, selecting, checked)
                                }),
                            )
                        })
                    }),
                ),
        ),
    )
}
