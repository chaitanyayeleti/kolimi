//! Full-screen mobile pages for previews, move/copy destination selection,
//! Trash, file versions and server search.

use nsh_base::button as base_button;
use nsh_core::element::ImageSrc;
use nsh_core::prelude::*;

use kolimi_nsh_ui::material::prelude::*;

use super::notice_bar;
use crate::store::files::{self, MoveCopyOp, PreviewOutcome};
use crate::store::format_size;

fn header(
    back: impl Fn() + 'static,
    title: impl IntoReactive<SharedString>,
    subtitle: impl IntoReactive<SharedString>,
) -> impl IntoElement {
    view()
        .pt_safe_area()
        .px(px(space::LG))
        .py(px(space::SM))
        .bg(BG_SOFT)
        .border_b_1()
        .border_b_color(BORDER)
        .flex_row()
        .items_center()
        .gap(px(space::SM))
        .child(button_icon(
            Icon::ArrowLeft,
            "Back",
            ButtonKind::Ghost,
            false,
            back,
        ))
        .child(
            view()
                .flex_col()
                .flex_1()
                .min_w(px(0.0))
                .gap(px(2.0))
                .child(
                    text(title)
                        .text_size(px(type_size::HEADING))
                        .font_weight(FontWeight::SEMIBOLD)
                        .text_color(FG)
                        .number_of_lines(1),
                )
                .child(
                    text(subtitle)
                        .text_size(px(type_size::MICRO))
                        .text_color(MUTED)
                        .number_of_lines(1),
                ),
        )
}

pub fn preview_screen() -> impl IntoElement {
    let state = files::preview_state();
    let title = move || state.with(|state| state.name.clone());
    let subtitle = move || {
        state.with(|state| {
            if state.display_path.is_empty() {
                state.path.clone()
            } else {
                state.display_path.clone()
            }
        })
    };
    view()
        .flex_col()
        .flex_1()
        .child(header(files::close_page, title, subtitle))
        .child(
            scroll().flex_1().child(
                view()
                    .px(px(space::LG))
                    .py(px(space::MD))
                    .gap(px(space::MD))
                    .child(notice_bar())
                    .child(
                        view()
                            .flex_row()
                            .items_center()
                            .flex_wrap()
                            .gap(px(space::SM))
                            .child(button_icon(
                                Icon::Download,
                                "Download",
                                ButtonKind::Primary,
                                false,
                                || files::preview_download(false),
                            ))
                            .child(button_icon(
                                Icon::Share,
                                "Open with system app",
                                ButtonKind::Secondary,
                                false,
                                || files::preview_download(true),
                            ))
                            .child(button(
                                "Share",
                                ButtonKind::Secondary,
                                false,
                                files::preview_share,
                            ))
                            .child(button(
                                "Rename",
                                ButtonKind::Secondary,
                                false,
                                files::preview_rename,
                            ))
                            .child(button("Move", ButtonKind::Secondary, false, || {
                                files::preview_move(MoveCopyOp::Move)
                            }))
                            .child(button("Copy", ButtonKind::Secondary, false, || {
                                files::preview_move(MoveCopyOp::Copy)
                            }))
                            .child(button(
                                "Versions",
                                ButtonKind::Secondary,
                                false,
                                files::preview_versions,
                            ))
                            .child(button(
                                "Move to trash",
                                ButtonKind::Danger,
                                false,
                                files::preview_trash,
                            )),
                    )
                    .child(
                        card()
                            .gap(px(space::XS))
                            .child(muted_text(move || {
                                state.with(|state| {
                                    format!(
                                        "{} · modified {}",
                                        format_size(state.size),
                                        kolimi_client::config::relative_time(Some(state.modified_at))
                                    )
                                })
                            }))
                            .child(muted_text(move || state.with(|state| state.path.clone()))),
                    )
                    .child(dynamic(move || {
                        let outcome = state.with(|state| state.outcome.clone());
                        match outcome {
                            PreviewOutcome::Loading => {
                                card().child(muted_text("Loading preview…")).into_element()
                            }
                            PreviewOutcome::Image(uri) => card()
                                .gap(px(space::SM))
                                .child(
                                    image(ImageSrc::from(uri))
                                        .w_full()
                                        .h(px(260.0))
                                        .object_fit(ResizeMode::Contain),
                                )
                                .child(muted_text("Image preview"))
                                .into_element(),
                            PreviewOutcome::Text(preview) => card()
                                .child(
                                    text(preview)
                                        .font_family("monospace")
                                        .text_size(px(type_size::SMALL))
                                        .text_color(FG)
                                        .selectable(true),
                                )
                                .into_element(),
                            PreviewOutcome::Unsupported => card()
                                .gap(px(space::SM))
                                .child(
                                    text("No inline preview")
                                        .text_size(px(type_size::HEADING))
                                        .font_weight(FontWeight::SEMIBOLD)
                                        .text_color(FG),
                                )
                                .child(muted_text(
                                    "Open this file with a system app or download it to the device.",
                                ))
                                .into_element(),
                            PreviewOutcome::Error(error) => view()
                                .flex_col()
                                .gap(px(space::SM))
                                .child(notice(Tone::Danger, error))
                                .child(button(
                                    "Try preview again",
                                    ButtonKind::Secondary,
                                    false,
                                    files::retry_preview,
                                ))
                                .into_element(),
                        }
                    })),
            ),
        )
}

pub fn destination_screen() -> impl IntoElement {
    let state = files::destination_state();
    let title = move || format!("{} to", state.with(|state| state.op.verb()));
    let subtitle = move || {
        state.with(|state| {
            if state.display_path.is_empty() {
                state.path.clone()
            } else {
                state.display_path.clone()
            }
        })
    };
    view()
        .flex_col()
        .flex_1()
        .child(header(files::destination_cancel, title, subtitle))
        .child(
            scroll().flex_1().child(
                view()
                    .px(px(space::LG))
                    .py(px(space::MD))
                    .gap(px(space::SM))
                    .child(notice_bar())
                    .child(muted_text("Choose a destination folder."))
                    .child(
                        view()
                            .flex_row()
                            .items_center()
                            .gap(px(space::SM))
                            .child(button_icon(
                                Icon::ArrowLeft,
                                "Up",
                                ButtonKind::Ghost,
                                move || {
                                    state.with(|state| state.path.is_empty() || state.path == "/")
                                },
                                files::destination_up,
                            ))
                            .child(
                                text(move || {
                                    state.with(|state| {
                                        if state.display_path.is_empty() {
                                            state.path.clone()
                                        } else {
                                            state.display_path.clone()
                                        }
                                    })
                                })
                                .text_size(px(type_size::SMALL))
                                .text_color(MUTED)
                                .flex_1()
                                .number_of_lines(1),
                            ),
                    )
                    .child(
                        when(
                            move || state.with(|state| state.loading),
                            || card().child(muted_text("Loading folders…")),
                        )
                        .otherwise(view),
                    )
                    .child(
                        when(
                            move || state.with(|state| !state.error.is_empty()),
                            move || {
                                card().child(notice(
                                    Tone::Danger,
                                    state.with(|state| state.error.clone()),
                                ))
                            },
                        )
                        .otherwise(view),
                    )
                    .child(dynamic(move || {
                        let folders = files::destination_folders();
                        let choosing = state.with(|state| state.busy);
                        let loading = state.with(|state| state.loading);
                        let mut list = view().flex_col().gap(px(space::XS));
                        if folders.is_empty() && !choosing && !loading {
                            list = list.child(muted_text("No subfolders here."));
                        }
                        for entry in folders {
                            let path = entry.path.clone();
                            let name = entry.name.clone();
                            list = list.child(
                                base_button()
                                    .accessibility_label(format!("Open folder {name}"))
                                    .on_press(move || {
                                        files::destination_open_folder(path.clone());
                                    })
                                    .w_full()
                                    .h(px(50.0))
                                    .px(px(space::MD))
                                    .flex_row()
                                    .items_center()
                                    .gap(px(space::MD))
                                    .rounded(px(radius::CONTROL))
                                    .bg(SURFACE)
                                    .border_1()
                                    .border_color(BORDER)
                                    .hover(|style| style.bg(SURFACE_2))
                                    .child(icon(Icon::Folder, 18.0).text_color(ACCENT))
                                    .child(
                                        text(name)
                                            .text_size(px(type_size::BODY))
                                            .font_weight(FontWeight::MEDIUM)
                                            .text_color(FG)
                                            .number_of_lines(1),
                                    ),
                            );
                        }
                        list
                    }))
                    .child(
                        view()
                            .flex_row()
                            .items_center()
                            .flex_wrap()
                            .gap(px(space::SM))
                            .child(dynamic(move || {
                                let label = format!("{} here", state.with(|state| state.op.verb()));
                                button(
                                    label,
                                    ButtonKind::Primary,
                                    move || state.with(|state| state.busy),
                                    files::choose_destination,
                                )
                            }))
                            .child(button(
                                "Cancel",
                                ButtonKind::Ghost,
                                false,
                                files::destination_cancel,
                            )),
                    ),
            ),
        )
}

pub fn trash_screen() -> impl IntoElement {
    let state = files::trash_state();
    view()
        .flex_col()
        .flex_1()
        .child(header(
            files::close_page,
            "Trash",
            "Items here can be restored or permanently deleted.",
        ))
        .child(
            scroll().flex_1().child(
                view()
                    .px(px(space::LG))
                    .py(px(space::MD))
                    .gap(px(space::SM))
                    .child(notice_bar())
                    .child(
                        view()
                            .flex_row()
                            .items_center()
                            .gap(px(space::SM))
                            .child(button_icon(
                                Icon::Refresh,
                                "Refresh trash",
                                ButtonKind::Secondary,
                                false,
                                files::refresh_trash,
                            )),
                    )
                    .child(
                        when(
                            move || state.with(|state| state.loading),
                            || card().child(muted_text("Loading trash…")),
                        )
                        .otherwise(view),
                    )
                    .child(
                        when(
                            move || state.with(|state| !state.error.is_empty()),
                            move || {
                                card().child(notice(
                                    Tone::Danger,
                                    state.with(|state| state.error.clone()),
                                ))
                            },
                        )
                        .otherwise(view),
                    )
                    .child(dynamic(move || {
                        let entries = state.with(|state| state.entries.clone());
                        if entries.is_empty() && !state.with(|state| state.loading) {
                            return card().child(muted_text("Trash is empty.")).into_element();
                        }
                        view()
                            .flex_col()
                            .gap(px(space::SM))
                            .children(entries.into_iter().map(|entry| {
                                let restore_entry = entry.clone();
                                let purge_entry = entry.clone();
                                let name = entry.name.clone();
                                let kind = if entry.is_dir() {
                                    "Folder".to_string()
                                } else {
                                    format_size(entry.size)
                                };
                                let detail = format!(
                                    "{} · {}",
                                    kind,
                                    entry.original_path.clone().unwrap_or_default()
                                );
                                view()
                                    .flex_col()
                                    .gap(px(space::SM))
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
                                                icon(
                                                    if entry.is_dir() {
                                                        Icon::Folder
                                                    } else {
                                                        Icon::File
                                                    },
                                                    18.0,
                                                )
                                                .text_color(MUTED),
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
                                                        text(detail)
                                                            .text_size(px(type_size::MICRO))
                                                            .text_color(MUTED)
                                                            .number_of_lines(1),
                                                    ),
                                            ),
                                    )
                                    .child(
                                        view()
                                            .flex_row()
                                            .items_center()
                                            .flex_wrap()
                                            .gap(px(space::SM))
                                            .child(button(
                                                "Restore",
                                                ButtonKind::Secondary,
                                                move || state.with(|state| state.busy),
                                                move || {
                                                    files::restore_trash_item(restore_entry.clone())
                                                },
                                            ))
                                            .child(button(
                                                "Delete permanently",
                                                ButtonKind::Danger,
                                                false,
                                                move || {
                                                    files::prompt_purge_trash(purge_entry.clone())
                                                },
                                            )),
                                    )
                            }))
                            .into_element()
                    })),
            ),
        )
}

pub fn versions_screen() -> impl IntoElement {
    let state = files::versions_state();
    let subtitle = move || {
        state.with(|state| {
            if state.path.is_empty() {
                "Version history".to_string()
            } else {
                format!("{} · {}", state.name, state.path)
            }
        })
    };
    view()
        .flex_col()
        .flex_1()
        .child(header(files::close_page, "Versions", subtitle))
        .child(
            scroll().flex_1().child(
                view()
                    .px(px(space::LG))
                    .py(px(space::MD))
                    .gap(px(space::SM))
                    .child(notice_bar())
                    .child(button_icon(
                        Icon::Refresh,
                        "Refresh versions",
                        ButtonKind::Secondary,
                        false,
                        files::refresh_versions,
                    ))
                    .child(
                        when(
                            move || state.with(|state| state.loading),
                            || card().child(muted_text("Loading versions…")),
                        )
                        .otherwise(view),
                    )
                    .child(
                        when(
                            move || state.with(|state| !state.error.is_empty()),
                            move || {
                                card().child(notice(
                                    Tone::Danger,
                                    state.with(|state| state.error.clone()),
                                ))
                            },
                        )
                        .otherwise(view),
                    )
                    .child(dynamic(move || {
                        let entries = state.with(|state| state.entries.clone());
                        if entries.is_empty() && !state.with(|state| state.loading) {
                            return card()
                                .child(muted_text("No older versions yet."))
                                .into_element();
                        }
                        view()
                            .flex_col()
                            .gap(px(space::SM))
                            .children(entries.into_iter().map(|version| {
                                let restore_version = version.clone();
                                let meta = format!(
                                    "{} · {}",
                                    format_size(version.size),
                                    kolimi_client::config::relative_time(Some(version.created_at))
                                );
                                view()
                                    .flex_row()
                                    .items_center()
                                    .gap(px(space::MD))
                                    .p(px(space::MD))
                                    .rounded(px(radius::CONTROL))
                                    .bg(SURFACE)
                                    .border_1()
                                    .border_color(BORDER)
                                    .child(icon(Icon::Recent, 16.0).text_color(MUTED))
                                    .child(
                                        text(meta)
                                            .flex_1()
                                            .text_size(px(type_size::SMALL))
                                            .font_weight(FontWeight::MEDIUM)
                                            .text_color(FG),
                                    )
                                    .child(button(
                                        "Restore",
                                        ButtonKind::Secondary,
                                        move || state.with(|state| state.busy),
                                        move || {
                                            files::prompt_restore_version(restore_version.clone())
                                        },
                                    ))
                            }))
                            .into_element()
                    })),
            ),
        )
}

pub fn search_screen() -> impl IntoElement {
    let state = files::search_state();
    let query = signal(state.with(|state| state.query.clone()));
    let submit = move || {
        files::run_search(query.get_untracked());
    };
    view()
        .flex_col()
        .flex_1()
        .child(header(
            files::close_page,
            "Search",
            "Search filenames and contents on the server.",
        ))
        .child(
            scroll().flex_1().child(
                view()
                    .px(px(space::LG))
                    .py(px(space::MD))
                    .gap(px(space::SM))
                    .child(notice_bar())
                    .child(
                        view()
                            .flex_row()
                            .items_center()
                            .gap(px(space::SM))
                            .child(view().flex_1().child(
                                text_input(query, "Search files and contents").on_submit(
                                    move |_: &str| {
                                        files::run_search(query.get_untracked());
                                    },
                                ),
                            ))
                            .child(button(
                                "Search server",
                                ButtonKind::Primary,
                                move || state.with(|state| state.loading),
                                submit,
                            )),
                    )
                    .child(
                        when(
                            move || state.with(|state| state.loading),
                            || card().child(muted_text("Searching…")),
                        )
                        .otherwise(view),
                    )
                    .child(
                        when(
                            move || state.with(|state| !state.error.is_empty()),
                            move || {
                                card().child(notice(
                                    Tone::Danger,
                                    state.with(|state| state.error.clone()),
                                ))
                            },
                        )
                        .otherwise(view),
                    )
                    .child(dynamic(move || {
                        let snapshot = state.get();
                        let Some(results) = snapshot.results else {
                            return view().into_element();
                        };
                        if results.is_empty() {
                            return card()
                                .child(muted_text("No matching files."))
                                .into_element();
                        }
                        view()
                            .flex_col()
                            .gap(px(space::SM))
                            .children(results.into_iter().map(|hit| {
                                let open_hit = hit.clone();
                                let name = hit.name.clone();
                                let meta = if hit.is_dir {
                                    "Folder".to_string()
                                } else {
                                    format_size(hit.size)
                                };
                                let snippet = hit.snippet.clone();
                                base_button()
                                    .accessibility_label(format!("Open result {name}"))
                                    .on_press(move || files::open_search_hit(open_hit.clone()))
                                    .w_full()
                                    .flex_col()
                                    .items_start()
                                    .gap(px(2.0))
                                    .p(px(space::MD))
                                    .rounded(px(radius::CONTROL))
                                    .bg(SURFACE)
                                    .border_1()
                                    .border_color(BORDER)
                                    .hover(|style| style.bg(SURFACE_2))
                                    .child(
                                        text(name)
                                            .text_size(px(type_size::BODY))
                                            .font_weight(FontWeight::MEDIUM)
                                            .text_color(FG)
                                            .number_of_lines(1),
                                    )
                                    .child(
                                        text(hit.path)
                                            .text_size(px(type_size::MICRO))
                                            .text_color(MUTED)
                                            .number_of_lines(1),
                                    )
                                    .child(
                                        text(meta)
                                            .text_size(px(type_size::MICRO))
                                            .text_color(MUTED),
                                    )
                                    .when(!snippet.is_empty(), |view| {
                                        view.child(
                                            text(snippet)
                                                .text_size(px(type_size::SMALL))
                                                .text_color(MUTED)
                                                .number_of_lines(2),
                                        )
                                    })
                            }))
                            .into_element()
                    })),
            ),
        )
}

pub fn share_screen() -> impl IntoElement {
    let draft = crate::store::sharing::share_draft();
    let recipient_input = signal(String::new());
    let password_input = signal(String::new());
    let title = move || format!("Share “{}”", draft.with(|draft| draft.name.clone()));
    let subtitle = move || draft.with(|draft| draft.path.clone());
    view()
        .flex_col()
        .flex_1()
        .child(header(
            crate::store::sharing::close_share,
            title,
            subtitle,
        ))
        .child(scroll().flex_1().child(
            view()
                .px(px(space::LG))
                .py(px(space::MD))
                .gap(px(space::MD))
                .child(notice_bar())
                .child(dynamic(move || {
                    let snapshot = draft.get();
                    if let Some(share) = snapshot.result.clone() {
                        return share_result(snapshot, share);
                    }
                    let is_link = snapshot.kind == "link";
                    let is_encrypted = snapshot.encrypted;
                    let mut body = view().flex_col().gap(px(space::MD));
                    body = body.child(
                        view()
                            .flex_row()
                            .items_center()
                            .gap(px(space::SM))
                            .child(share_kind_button("Public link", "link", snapshot.kind == "link"))
                            .child(share_kind_button("Person", "user", snapshot.kind == "user"))
                            .child(share_kind_button("Group", "group", snapshot.kind == "group")),
                    );
                    if !is_link {
                        body = body.child(field(
                            if snapshot.kind == "group" {
                                "Group name"
                            } else {
                                "Username or group name"
                            },
                            text_input(recipient_input, "Username").masked(false),
                        ));
                        body = body.child(
                            view()
                                .flex_row()
                                .items_center()
                                .gap(px(space::SM))
                                .child(share_permission_button(
                                    "Can view",
                                    "read",
                                    snapshot.permission == "read",
                                ))
                                .child(share_permission_button(
                                    "Can edit",
                                    "write",
                                    snapshot.permission == "write",
                                )),
                        );
                    }
                    if is_link {
                        body = body
                            .child(
                                view()
                                    .flex_row()
                                    .items_center()
                                    .gap(px(space::SM))
                                    .child(share_permission_button(
                                        "Can view",
                                        "read",
                                        snapshot.permission == "read",
                                    ))
                                    .child(share_permission_button(
                                        "Can edit",
                                        "write",
                                        snapshot.permission == "write",
                                    )),
                            )
                            .child(
                                view()
                                    .flex_row()
                                    .items_center()
                                    .flex_wrap()
                                    .gap(px(space::SM))
                                    .child(share_expiry_button(
                                        "1 day",
                                        "1d",
                                        snapshot.expiry == "1d",
                                    ))
                                    .child(share_expiry_button(
                                        "7 days",
                                        "7d",
                                        snapshot.expiry == "7d",
                                    ))
                                    .child(share_expiry_button(
                                        "30 days",
                                        "30d",
                                        snapshot.expiry == "30d",
                                    ))
                                    .child(share_expiry_button(
                                        "Never",
                                        "0",
                                        snapshot.expiry == "0",
                                    )),
                            )
                            .child(button(
                                if snapshot.password_protect {
                                    "Password required"
                                } else {
                                    "Require a password"
                                },
                                ButtonKind::Ghost,
                                false,
                                crate::store::sharing::toggle_password_protect,
                            ));
                        if snapshot.password_protect {
                            body = body.child(field(
                                "Link password (optional, 10+ characters)",
                                text_input(password_input, "Link password").masked(true),
                            ));
                        }
                    }
                    if is_encrypted {
                        body = body.child(muted_text(if is_link {
                            "The file key travels in the link fragment and is rebuilt locally when you copy the link."
                        } else {
                            "Encrypted file keys and names are wrapped for the recipient before sharing."
                        }));
                    }
                    if !snapshot.error.is_empty() {
                        body = body.child(notice(Tone::Danger, snapshot.error.clone()));
                    }
                    body.child(
                        view()
                            .flex_row()
                            .items_center()
                            .flex_wrap()
                            .gap(px(space::SM))
                            .child(button(
                                if is_link {
                                    "Create link"
                                } else {
                                    "Share"
                                },
                                ButtonKind::Primary,
                                move || draft.with(|draft| draft.busy),
                                move || {
                                    crate::store::sharing::set_recipient(
                                        recipient_input.get_untracked(),
                                    );
                                    crate::store::sharing::set_password(
                                        password_input.get_untracked(),
                                    );
                                    crate::store::sharing::submit_share();
                                },
                            ))
                            .child(button(
                                "Cancel",
                                ButtonKind::Ghost,
                                false,
                                crate::store::sharing::close_share,
                            )),
                    )
                    .into_element()
                })),
        ))
}

fn share_kind_button(label: &'static str, kind: &'static str, selected: bool) -> impl IntoElement {
    button(
        label,
        if selected {
            ButtonKind::Primary
        } else {
            ButtonKind::Secondary
        },
        false,
        move || crate::store::sharing::set_kind(kind),
    )
}

fn share_permission_button(
    label: &'static str,
    permission: &'static str,
    selected: bool,
) -> impl IntoElement {
    button(
        label,
        if selected {
            ButtonKind::Primary
        } else {
            ButtonKind::Secondary
        },
        false,
        move || crate::store::sharing::set_permission(permission),
    )
}

fn share_expiry_button(
    label: &'static str,
    expiry: &'static str,
    selected: bool,
) -> impl IntoElement {
    button(
        label,
        if selected {
            ButtonKind::Primary
        } else {
            ButtonKind::Secondary
        },
        false,
        move || crate::store::sharing::set_expiry(expiry),
    )
}

fn share_result(
    snapshot: crate::store::sharing::ShareDraft,
    share: kolimi_client::api::ShareEntry,
) -> AnyElement {
    let mut body = view()
        .flex_col()
        .gap(px(space::MD))
        .child(if share.is_link() {
            text(format!(
                "Anyone with this link can access “{}”.",
                snapshot.name
            ))
        } else {
            text(format!(
                "“{}” is now shared with {} ({}).",
                snapshot.name,
                share
                    .recipient
                    .clone()
                    .unwrap_or_else(|| snapshot.recipient.clone()),
                crate::store::sharing::share_permission_label(&share.permission, false)
            ))
        })
        .text_size(px(type_size::SMALL))
        .text_color(MUTED);
    if share.is_link() {
        let server = crate::store::current_account()
            .map(|(server, _)| server)
            .unwrap_or_default();
        let url = crate::store::sharing::full_share_url(&server, &share)
            .unwrap_or_else(|| "Unavailable".to_string());
        body = body.child(
            view()
                .flex_col()
                .gap(px(space::XS))
                .child(
                    text("LINK")
                        .text_size(px(type_size::MICRO))
                        .font_weight(FontWeight::SEMIBOLD)
                        .text_color(FAINT),
                )
                .child(
                    view()
                        .p(px(space::SM))
                        .rounded(px(radius::CONTROL))
                        .border_1()
                        .border_color(BORDER)
                        .bg(BG_SOFT)
                        .child(
                            text(url)
                                .text_size(px(type_size::SMALL))
                                .text_color(FG)
                                .selectable(true),
                        ),
                ),
        );
        if let Some(password) = share.password.clone() {
            body = body.child(
                view()
                    .flex_col()
                    .gap(px(space::XS))
                    .child(
                        text("PASSWORD")
                            .text_size(px(type_size::MICRO))
                            .font_weight(FontWeight::SEMIBOLD)
                            .text_color(FAINT),
                    )
                    .child(
                        view()
                            .p(px(space::SM))
                            .rounded(px(radius::CONTROL))
                            .border_1()
                            .border_color(BORDER)
                            .bg(BG_SOFT)
                            .child(
                                text(password)
                                    .text_size(px(type_size::SMALL))
                                    .text_color(FG)
                                    .selectable(true),
                            ),
                    ),
            );
        }
        let copy_share = share.clone();
        body = body.child(
            view()
                .flex_row()
                .items_center()
                .flex_wrap()
                .gap(px(space::SM))
                .child(button_icon(
                    Icon::Share,
                    "Copy link",
                    ButtonKind::Primary,
                    false,
                    move || crate::store::sharing::copy_public_link(copy_share.clone()),
                ))
                .child(button(
                    "Done",
                    ButtonKind::Ghost,
                    false,
                    crate::store::sharing::close_share,
                )),
        );
    } else {
        body = body.child(
            view()
                .flex_row()
                .items_center()
                .gap(px(space::SM))
                .child(button("View shared", ButtonKind::Secondary, false, || {
                    crate::store::sharing::close_share();
                    crate::store::select_section(crate::store::Section::Shared);
                }))
                .child(button(
                    "Done",
                    ButtonKind::Ghost,
                    false,
                    crate::store::sharing::close_share,
                )),
        );
    }
    body.into_element()
}
