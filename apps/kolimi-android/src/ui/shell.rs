//! Android mobile shell: top bar, tabbed content, full-screen pages and
//! bottom navigation.

use nsh_base::{alert_dialog, button as base_button};
use nsh_core::prelude::*;

use kolimi_client::api::ReceivedMount;
use kolimi_nsh_ui::kit::prelude::*;

use super::{files, notice_bar, pages, transfers};
use crate::store::files::{self as files_store, OpenPage};
use crate::store::recent::{self, RecentEntry};
use crate::store::{self, Section, e2ee, sharing};

pub fn screen() -> impl IntoElement {
    let page = files_store::open_page();
    view().flex_1().bg(BACKGROUND).text_color(FG).child(
        view()
            .flex_col()
            .flex_1()
            .child(when(move || page.get() == OpenPage::None, top_bar).otherwise(view))
            .child(content())
            .child(when(move || page.get() == OpenPage::None, bottom_nav).otherwise(view)),
    )
}

fn top_bar() -> impl IntoElement {
    let account = store::active_account();
    view()
        .pt_safe_area()
        .bg(BG_SOFT)
        .border_b_1()
        .border_b_color(BORDER)
        .px(px(space::LG))
        .py(px(space::MD))
        .flex_row()
        .items_center()
        .gap(px(space::MD))
        .child(brand_mark(34.0))
        .child(
            view()
                .flex_col()
                .flex_1()
                .min_w(px(0.0))
                .gap(px(2.0))
                .child(
                    text("Kolimi")
                        .text_size(px(type_size::HEADING))
                        .font_weight(FontWeight::BOLD)
                        .text_color(FG),
                )
                .child(
                    text(move || match account.with(|account| account.0.clone()) {
                        Some((server, username)) => format!("{username} · {server}"),
                        None => "No account".to_string(),
                    })
                    .text_size(px(type_size::MICRO))
                    .text_color(MUTED)
                    .number_of_lines(1),
                ),
        )
        .child(match account.with(|account| account.0.clone()) {
            Some(_) => status_pill(Icon::Check, "Signed in", Tone::Ok),
            None => status_pill(Icon::Lock, "Signed out", Tone::Warn),
        })
}

fn content() -> impl IntoElement {
    let page = files_store::open_page();
    let section = store::ui_state();
    view()
        .flex_col()
        .flex_1()
        .min_h(px(0.0))
        .child(dynamic(move || match page.get() {
            OpenPage::Preview => pages::preview_screen().into_element(),
            OpenPage::Destination => pages::destination_screen().into_element(),
            OpenPage::Trash => pages::trash_screen().into_element(),
            OpenPage::Versions => pages::versions_screen().into_element(),
            OpenPage::Search => pages::search_screen().into_element(),
            OpenPage::Share => pages::share_screen().into_element(),
            OpenPage::None => match section.with(|state| state.section) {
                Section::Files => files::screen().into_element(),
                Section::Shared => shared_screen().into_element(),
                Section::Recent => recent_screen().into_element(),
                Section::Settings => settings_screen().into_element(),
            },
        }))
}

fn shared_screen() -> impl IntoElement {
    let shared = sharing::shared();
    view().flex_col().flex_1().child(
        scroll().flex_1().child(
            view()
                .px(px(space::LG))
                .py(px(space::MD))
                .gap(px(space::LG))
                .child(notice_bar())
                .child(
                    view()
                        .flex_row()
                        .items_center()
                        .gap(px(space::SM))
                        .child(button_icon(
                            Icon::Refresh,
                            "Refresh shared",
                            ButtonKind::Ghost,
                            false,
                            sharing::refresh_shared,
                        )),
                )
                .child(
                    when(
                        move || shared.with(|state| state.loading && !state.loaded),
                        || card().child(muted_text("Loading shares…")),
                    )
                    .otherwise(view),
                )
                .child(
                    when(
                        move || shared.with(|state| !state.error.is_empty()),
                        move || {
                            card().child(notice(
                                Tone::Danger,
                                shared.with(|state| state.error.clone()),
                            ))
                        },
                    )
                    .otherwise(view),
                )
                .child(
                    card()
                        .gap(px(space::SM))
                        .child(section_header("Received", "Shares others sent to you."))
                        .child(dynamic(move || {
                            let entries = shared.with(|state| state.received.clone());
                            if entries.is_empty() {
                                return muted_text("Nothing shared with you yet.").into_element();
                            }
                            view()
                                .flex_col()
                                .gap(px(space::SM))
                                .children(entries.into_iter().map(received_row))
                                .into_element()
                        })),
                )
                .child(
                    card()
                        .gap(px(space::SM))
                        .child(section_header(
                            "Shared by me",
                            "Files and folders shared with people or groups.",
                        ))
                        .child(dynamic(move || {
                            let entries = shared.with(|state| state.user_shares());
                            if entries.is_empty() {
                                return muted_text("No shared files or folders yet.")
                                    .into_element();
                            }
                            view()
                                .flex_col()
                                .gap(px(space::SM))
                                .children(entries.into_iter().map(owned_share_row))
                                .into_element()
                        })),
                )
                .child(
                    card()
                        .gap(px(space::SM))
                        .child(section_header(
                            "Public links",
                            "Links accessible outside your account.",
                        ))
                        .child(dynamic(move || {
                            let entries = shared.with(|state| state.links());
                            if entries.is_empty() {
                                return muted_text("No public links yet.").into_element();
                            }
                            view()
                                .flex_col()
                                .gap(px(space::SM))
                                .children(entries.into_iter().map(link_row))
                                .into_element()
                        })),
                ),
        ),
    )
}

fn received_row(entry: ReceivedMount) -> impl IntoElement {
    let display = if entry.encrypted {
        "Encrypted share".to_string()
    } else if entry.name.trim().is_empty() {
        "Shared item".to_string()
    } else {
        entry.name.clone()
    };
    let glyph = if entry.is_dir() {
        Icon::Folder
    } else {
        Icon::File
    };
    let meta = format!(
        "from {} · {} · {}",
        entry.owner,
        sharing::share_permission_label(&entry.permission, false),
        if entry.is_dir() {
            "Folder".to_string()
        } else {
            format!(
                "{} · {}",
                crate::store::format_size(entry.size),
                kolimi_client::config::relative_time(Some(entry.modified_at))
            )
        }
    );
    let share_id = entry.share_id;
    let remove_name = display.clone();
    let mount_path = entry.mount.clone();
    let encrypted = entry.encrypted;
    let busy = move || sharing::shared().with(|state| state.busy);
    view()
        .flex_col()
        .gap(px(space::SM))
        .p(px(space::MD))
        .rounded(px(radius::CONTROL))
        .bg(SURFACE_2)
        .border_1()
        .border_color(BORDER)
        .child(
            view()
                .flex_row()
                .items_center()
                .gap(px(space::SM))
                .child(icon(glyph, 18.0).text_color(MUTED))
                .child(
                    view()
                        .flex_col()
                        .flex_1()
                        .min_w(px(0.0))
                        .gap(px(2.0))
                        .child(
                            view()
                                .flex_row()
                                .items_center()
                                .gap(px(space::SM))
                                .child(
                                    text(display)
                                        .text_size(px(type_size::BODY))
                                        .font_weight(FontWeight::MEDIUM)
                                        .text_color(FG)
                                        .number_of_lines(1),
                                )
                                .when(encrypted, |view| {
                                    view.child(badge("Encrypted", Tone::Accent))
                                }),
                        )
                        .child(
                            text(meta)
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
                .child(button("Open", ButtonKind::Secondary, busy, move || {
                    sharing::open_received_mount(mount_path.clone())
                }))
                .child(button("Remove", ButtonKind::Danger, busy, move || {
                    sharing::remove_received(share_id, remove_name.clone())
                })),
        )
}

fn owned_share_row(share: kolimi_client::api::ShareEntry) -> impl IntoElement {
    let name = if !share.display_path.is_empty() {
        share
            .display_path
            .rsplit('/')
            .next()
            .unwrap_or_default()
            .to_string()
    } else if share.name.is_empty() {
        share.path.clone()
    } else if share.encrypted {
        "Encrypted share".to_string()
    } else {
        share.name.clone()
    };
    let recipient = share
        .recipient
        .clone()
        .unwrap_or_else(|| "Unknown recipient".to_string());
    let kind_label = if share.kind == "group" {
        "Group"
    } else {
        "User"
    };
    let permission = sharing::share_permission_label(&share.permission, false);
    let next_label = if share.permission == "write" {
        "Make read-only"
    } else {
        "Allow edit"
    };
    let display_path = if share.display_path.is_empty() {
        share.path.clone()
    } else {
        share.display_path.clone()
    };
    let meta = format!(
        "{} · {} · {} · {}",
        recipient, kind_label, permission, display_path
    );
    let share_id = share.id;
    let permission_value = share.permission.clone();
    let name_for_permission = name.clone();
    let name_for_revoke = name.clone();
    let missing = share.missing;
    let encrypted = share.encrypted;
    let busy = move || sharing::shared().with(|state| state.busy) || missing;
    view()
        .flex_col()
        .gap(px(space::SM))
        .p(px(space::MD))
        .rounded(px(radius::CONTROL))
        .bg(SURFACE_2)
        .border_1()
        .border_color(BORDER)
        .child(
            view()
                .flex_row()
                .items_center()
                .gap(px(space::SM))
                .child(icon(Icon::Users, 18.0).text_color(MUTED))
                .child(
                    view()
                        .flex_col()
                        .flex_1()
                        .min_w(px(0.0))
                        .gap(px(2.0))
                        .child(
                            view()
                                .flex_row()
                                .items_center()
                                .gap(px(space::SM))
                                .child(
                                    text(name)
                                        .text_size(px(type_size::BODY))
                                        .font_weight(FontWeight::MEDIUM)
                                        .text_color(FG)
                                        .number_of_lines(1),
                                )
                                .when(missing, |view| view.child(badge("Missing", Tone::Danger)))
                                .when(encrypted, |view| {
                                    view.child(badge("Encrypted", Tone::Accent))
                                }),
                        )
                        .child(
                            text(meta)
                                .text_size(px(type_size::MICRO))
                                .text_color(MUTED)
                                .number_of_lines(2),
                        ),
                ),
        )
        .child(
            view()
                .flex_row()
                .items_center()
                .flex_wrap()
                .gap(px(space::SM))
                .child(button(next_label, ButtonKind::Secondary, busy, move || {
                    sharing::toggle_share_permission(
                        share_id,
                        permission_value.clone(),
                        name_for_permission.clone(),
                    )
                }))
                .child(button("Revoke", ButtonKind::Danger, busy, move || {
                    sharing::revoke_owned(share_id, name_for_revoke.clone(), false)
                })),
        )
}

fn link_row(share: kolimi_client::api::ShareEntry) -> impl IntoElement {
    let name = if !share.display_path.is_empty() {
        share
            .display_path
            .rsplit('/')
            .next()
            .unwrap_or_default()
            .to_string()
    } else if share.name.is_empty() {
        share.path.clone()
    } else if share.encrypted {
        "Encrypted share".to_string()
    } else {
        share.name.clone()
    };
    let expired = sharing::is_expired(&share);
    let upload_only = share.upload_only;
    let mut parts = vec![
        sharing::share_permission_label(&share.permission, upload_only).to_string(),
        sharing::expiry_label(share.expires_at),
    ];
    if upload_only {
        parts.push(format!(
            "{} of {} files",
            share.uploaded_files,
            share.max_files.unwrap_or(20)
        ));
    }
    parts.push(if share.display_path.is_empty() {
        share.path.clone()
    } else {
        share.display_path.clone()
    });
    let meta = parts.join(" · ");
    let share_id = share.id;
    let name_for_revoke = name.clone();
    let copy_share = share.clone();
    let missing = share.missing;
    let encrypted = share.encrypted;
    let busy = move || sharing::shared().with(|state| state.busy);
    let copy_disabled = move || busy() || missing || expired;
    let revoke_disabled = move || busy();
    view()
        .flex_col()
        .gap(px(space::SM))
        .p(px(space::MD))
        .rounded(px(radius::CONTROL))
        .bg(SURFACE_2)
        .border_1()
        .border_color(BORDER)
        .child(
            view()
                .flex_row()
                .items_center()
                .gap(px(space::SM))
                .child(icon(Icon::Share, 18.0).text_color(MUTED))
                .child(
                    view()
                        .flex_col()
                        .flex_1()
                        .min_w(px(0.0))
                        .gap(px(2.0))
                        .child(
                            view()
                                .flex_row()
                                .items_center()
                                .gap(px(space::SM))
                                .child(
                                    text(name)
                                        .text_size(px(type_size::BODY))
                                        .font_weight(FontWeight::MEDIUM)
                                        .text_color(FG)
                                        .number_of_lines(1),
                                )
                                .when(missing, |view| view.child(badge("Missing", Tone::Danger)))
                                .when(expired, |view| view.child(badge("Expired", Tone::Danger)))
                                .when(encrypted, |view| {
                                    view.child(badge("Encrypted", Tone::Accent))
                                })
                                .when(upload_only, |view| {
                                    view.child(badge("File request", Tone::Warn))
                                }),
                        )
                        .child(
                            text(meta)
                                .text_size(px(type_size::MICRO))
                                .text_color(MUTED)
                                .number_of_lines(2),
                        ),
                ),
        )
        .child(
            view()
                .flex_row()
                .items_center()
                .flex_wrap()
                .gap(px(space::SM))
                .child(button_icon(
                    Icon::Share,
                    "Copy link",
                    ButtonKind::Secondary,
                    copy_disabled,
                    move || sharing::copy_public_link(copy_share.clone()),
                ))
                .child(button_icon(
                    Icon::Trash,
                    "Revoke",
                    ButtonKind::Danger,
                    revoke_disabled,
                    move || sharing::revoke_owned(share_id, name_for_revoke.clone(), true),
                )),
        )
}

fn e2ee_card() -> impl IntoElement {
    let state = e2ee::state();
    let passphrase = signal(String::new());
    let confirm = signal(String::new());
    let unlock_passphrase = signal(String::new());
    let recovery_input = signal(String::new());
    let device_name = signal(String::new());
    let approval_code = signal(String::new());
    card()
        .gap(px(space::SM))
        .child(
            view()
                .flex_row()
                .items_center()
                .gap(px(space::SM))
                .child(
                    text("End-to-end encryption")
                        .text_size(px(type_size::HEADING))
                        .font_weight(FontWeight::SEMIBOLD)
                        .text_color(FG),
                )
                .child(badge(
                    move || match state.with(|state| state.status.clone()) {
                        e2ee::E2eeStatus::Checking => "Checking".to_string(),
                        e2ee::E2eeStatus::NotConfigured => "Not set up".to_string(),
                        e2ee::E2eeStatus::Locked => "Locked".to_string(),
                        e2ee::E2eeStatus::Unlocked => "Unlocked".to_string(),
                        e2ee::E2eeStatus::Error(_) => "Unavailable".to_string(),
                    },
                    move || match state.with(|state| state.status.clone()) {
                        e2ee::E2eeStatus::Unlocked => Tone::Ok,
                        e2ee::E2eeStatus::Locked => Tone::Warn,
                        e2ee::E2eeStatus::NotConfigured => Tone::Neutral,
                        e2ee::E2eeStatus::Checking => Tone::Accent,
                        e2ee::E2eeStatus::Error(_) => Tone::Danger,
                    },
                )),
        )
        .child(muted_text(
            "Keys stay on this device. The server never receives your passphrase.",
        ))
        .child(dynamic(move || {
            let snapshot = state.get();
            if let Some(code) = snapshot.recovery_code.clone() {
                return view()
                    .flex_col()
                    .gap(px(space::SM))
                    .child(muted_text(
                        "Recovery phrase — 24 words, save them now, shown once:",
                    ))
                    .child(
                        text(code)
                            .text_size(px(type_size::SMALL))
                            .font_weight(FontWeight::MEDIUM)
                            .text_color(FG)
                            .selectable(true),
                    )
                    .child(button(
                        "I saved it",
                        ButtonKind::Primary,
                        false,
                        e2ee::dismiss_recovery,
                    ))
                    .into_element();
            }
            match snapshot.status {
                e2ee::E2eeStatus::Checking => {
                    muted_text("Checking encryption status…").into_element()
                }
                e2ee::E2eeStatus::NotConfigured => view()
                    .flex_col()
                    .gap(px(space::SM))
                    .child(muted_text(
                        "Encryption is not set up for this account yet. Choose a passphrase — it never leaves this device.",
                    ))
                    .child(field(
                        "New passphrase",
                        text_input(passphrase, "Choose a passphrase").masked(true),
                    ))
                    .child(field(
                        "Repeat passphrase",
                        text_input(confirm, "Type it again").masked(true),
                    ))
                    .child(button(
                        "Set up encryption",
                        ButtonKind::Primary,
                        move || state.with(|state| state.busy),
                        move || {
                            let pass = passphrase.get_untracked();
                            let repeat = confirm.get_untracked();
                            if pass != repeat {
                                store::set_notice("Passphrases do not match", true);
                                return;
                            }
                            if pass.trim().is_empty() {
                                store::set_notice("Enter an encryption passphrase", true);
                                return;
                            }
                            passphrase.set(String::new());
                            confirm.set(String::new());
                            e2ee::setup(pass);
                        },
                    ))
                    .into_element(),
                e2ee::E2eeStatus::Locked => view()
                    .flex_col()
                    .gap(px(space::SM))
                    .child(muted_text(
                        "Encryption is locked. Enter your passphrase or recovery code to decrypt encrypted folders.",
                    ))
                    .child(field(
                        "Encryption passphrase",
                        text_input(unlock_passphrase, "Enter passphrase").masked(true),
                    ))
                    .child(button(
                        "Unlock",
                        ButtonKind::Primary,
                        move || state.with(|state| state.busy),
                        move || {
                            let pass = unlock_passphrase.get_untracked();
                            unlock_passphrase.set(String::new());
                            e2ee::unlock(pass);
                        },
                    ))
                    .child(field(
                        "Recovery code",
                        text_input(recovery_input, "Enter recovery code").masked(true),
                    ))
                    .child(button(
                        "Unlock with recovery code",
                        ButtonKind::Secondary,
                        move || state.with(|state| state.busy),
                        move || {
                            let code = recovery_input.get_untracked();
                            recovery_input.set(String::new());
                            e2ee::unlock_with_recovery(code);
                        },
                    ))
                    .into_element(),
                e2ee::E2eeStatus::Unlocked => {
                    let pending = snapshot.pending_enrollment.clone();
                    let enrollments = snapshot.enrollments.clone();
                    let mut body = view()
                        .flex_col()
                        .gap(px(space::SM))
                        .child(muted_text(
                            "Encryption is unlocked — encrypted folders and previews are available.",
                        ))
                        .child(button(
                            "Forget passphrase",
                            ButtonKind::Ghost,
                            move || state.with(|state| state.busy),
                            e2ee::forget_passphrase,
                        ))
                        .child(
                            view()
                                .flex_col()
                                .gap(px(space::SM))
                                .p(px(space::MD))
                                .rounded(px(radius::CONTROL))
                                .bg(SURFACE_2)
                                .border_1()
                                .border_color(BORDER)
                                .child(
                                    text("Enroll this device")
                                        .text_size(px(type_size::BODY))
                                        .font_weight(FontWeight::MEDIUM)
                                        .text_color(FG),
                                )
                                .child(field(
                                    "Device name",
                                    text_input(device_name, "e.g. this phone"),
                                ))
                                .child(
                                    view()
                                        .flex_row()
                                        .items_center()
                                        .flex_wrap()
                                        .gap(px(space::SM))
                                        .child(button(
                                            "Start enrollment",
                                            ButtonKind::Secondary,
                                            move || state.with(|state| state.busy),
                                            move || {
                                                let name = device_name.get_untracked();
                                                e2ee::start_enrollment(name);
                                            },
                                        )),
                                ),
                        );
                    if let Some(pending) = pending {
                        body = body.child(
                            view()
                                .flex_col()
                                .gap(px(space::SM))
                                .p(px(space::MD))
                                .rounded(px(radius::CONTROL))
                                .bg(WARN_SOFT)
                                .border_1()
                                .border_color(BORDER)
                                .child(muted_text(format!(
                                    "Enrollment {} — compare this code on an approving device:",
                                    pending.id
                                )))
                                .child(
                                    text(pending.code)
                                        .text_size(px(type_size::TITLE))
                                        .font_weight(FontWeight::BOLD)
                                        .text_color(FG)
                                        .selectable(true),
                                )
                                .child(muted_text(format!(
                                    "Device: {} · Fingerprint: {}",
                                    pending.name, pending.fingerprint
                                )))
                                .child(
                                    view()
                                        .flex_row()
                                        .items_center()
                                        .flex_wrap()
                                        .gap(px(space::SM))
                                        .child(button(
                                            "Finish enrollment",
                                            ButtonKind::Primary,
                                            move || state.with(|state| state.busy),
                                            e2ee::finish_enrollment,
                                        ))
                                        .child(button(
                                            "Cancel enrollment",
                                            ButtonKind::Ghost,
                                            false,
                                            e2ee::cancel_enrollment,
                                        )),
                                ),
                        );
                    }
                    body = body.child(
                        view()
                            .flex_col()
                            .gap(px(space::SM))
                            .p(px(space::MD))
                            .rounded(px(radius::CONTROL))
                            .bg(SURFACE_2)
                            .border_1()
                            .border_color(BORDER)
                            .child(
                                text("Pending enrollments")
                                    .text_size(px(type_size::BODY))
                                    .font_weight(FontWeight::MEDIUM)
                                    .text_color(FG),
                            )
                            .child(button(
                                "Refresh pending devices",
                                ButtonKind::Secondary,
                                move || state.with(|state| state.enrollments_loading),
                                e2ee::refresh_enrollments,
                            ))
                            .child(field(
                                "Approval code (optional)",
                                text_input(approval_code, "Code from the new device"),
                            ))
                            .children(enrollments.into_iter().map(|enrollment| {
                                let id = enrollment.id;
                                let code = approval_code;
                                view()
                                    .flex_col()
                                    .gap(px(space::XS))
                                    .p(px(space::SM))
                                    .rounded(px(radius::CONTROL))
                                    .bg(SURFACE)
                                    .border_1()
                                    .border_color(BORDER)
                                    .child(
                                        text(format!("{} · enrollment {}", enrollment.name, enrollment.id))
                                            .text_size(px(type_size::SMALL))
                                            .font_weight(FontWeight::MEDIUM)
                                            .text_color(FG),
                                    )
                                    .child(muted_text(format!(
                                        "Code: {} · Fingerprint: {}",
                                        enrollment.code, enrollment.fingerprint
                                    )))
                                    .child(button(
                                        "Approve",
                                        ButtonKind::Primary,
                                        move || state.with(|state| state.busy),
                                        move || {
                                            e2ee::approve_enrollment(
                                                id,
                                                code.get_untracked(),
                                            );
                                        },
                                    ))
                            })),
                    );
                    body.into_element()
                }
                e2ee::E2eeStatus::Error(error) => view()
                    .flex_col()
                    .gap(px(space::SM))
                    .child(notice(Tone::Danger, error))
                    .child(button(
                        "Retry",
                        ButtonKind::Secondary,
                        false,
                        e2ee::refresh_status,
                    ))
                    .into_element(),
            }
        }))
}

fn clear_recent_prompt() {
    let answer = alert_dialog()
        .title("Clear recent files?")
        .description("Removes the local list of recently opened files.")
        .cancel("cancel", "Cancel")
        .destructive("clear", "Clear")
        .show();
    store::spawn_detached(async move {
        if answer
            .await
            .is_ok_and(|answer| answer.action.as_deref() == Some("clear"))
        {
            recent::clear();
        }
    });
}

fn recent_row(entry: RecentEntry) -> impl IntoElement {
    let is_dir = entry.is_dir();
    let name = entry.name.clone();
    let press_entry = entry.clone();
    base_button()
        .accessibility_label(format!("Open recent {name}"))
        .on_press(move || files_store::open_recent(press_entry.clone()))
        .w_full()
        .h(px(54.0))
        .px(px(space::MD))
        .flex_row()
        .items_center()
        .gap(px(space::MD))
        .rounded(px(radius::CONTROL))
        .bg(SURFACE_2)
        .border_1()
        .border_color(BORDER)
        .hover(|style| style.bg(SURFACE_3))
        .child(
            icon(if is_dir { Icon::Folder } else { Icon::File }, 18.0).text_color(if is_dir {
                ACCENT
            } else {
                MUTED
            }),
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
                    text(entry.path.clone())
                        .text_size(px(type_size::MICRO))
                        .text_color(MUTED)
                        .number_of_lines(1),
                ),
        )
        .child(
            text(kolimi_client::config::relative_time(Some(entry.opened_at)))
                .text_size(px(type_size::MICRO))
                .text_color(MUTED),
        )
}

fn recent_screen() -> impl IntoElement {
    let recent_signal = recent::recent();
    view().flex_col().flex_1().child(
        scroll().flex_1().child(
            view()
                .px(px(space::LG))
                .py(px(space::MD))
                .gap(px(space::LG))
                .child(notice_bar())
                .child(
                    card()
                        .gap(px(space::SM))
                        .child(section_header(
                            "Transfers",
                            "Uploads and downloads on this device.",
                        ))
                        .child(transfers::panel(true)),
                )
                .child(
                    card()
                        .gap(px(space::SM))
                        .child(section_header(
                            "Recent files",
                            "Files and folders you opened recently.",
                        ))
                        .child(
                            view()
                                .flex_row()
                                .items_center()
                                .gap(px(space::SM))
                                .child(button(
                                    "Clear recent",
                                    ButtonKind::Ghost,
                                    false,
                                    clear_recent_prompt,
                                )),
                        )
                        .child(dynamic(move || {
                            let _ = recent_signal.get();
                            let entries = recent::visible();
                            if entries.is_empty() {
                                return view()
                                    .child(muted_text("Nothing opened yet."))
                                    .into_element();
                            }
                            view()
                                .flex_col()
                                .gap(px(space::SM))
                                .children(entries.into_iter().map(recent_row))
                                .into_element()
                        })),
                ),
        ),
    )
}

fn settings_screen() -> impl IntoElement {
    let settings = store::settings();
    let active = store::active_account();
    let probes = crate::platform::probe_report();
    scroll().flex_1().child(
        view()
            .px(px(space::LG))
            .py(px(space::MD))
            .gap(px(space::LG))
            .child(notice_bar())
            .child(e2ee_card())
            .child(
                card()
                    .gap(px(space::SM))
                    .child(section_header(
                        "Accounts",
                        "Tap an account to switch; sign out revokes this device's app password.",
                    ))
                    .child(dynamic(move || {
                        view().flex_col().gap(px(space::SM)).children(
                            settings
                                .with(|settings| settings.accounts.clone())
                                .into_iter()
                                .map(|account| {
                                    let server = account.server.clone();
                                    let username = account.username.clone();
                                    let is_active = active.with(|active| {
                                        active.0.as_ref().is_some_and(|(server, username)| {
                                            server == &account.server
                                                && username == &account.username
                                        })
                                    });
                                    view()
                                        .flex_row()
                                        .items_center()
                                        .gap(px(space::SM))
                                        .p(px(space::MD))
                                        .rounded(px(radius::CONTROL))
                                        .bg(if is_active { ACCENT_SOFT } else { SURFACE_2 })
                                        .border_1()
                                        .border_color(if is_active { ACCENT } else { BORDER })
                                        .on_press({
                                            let server = server.clone();
                                            let username = username.clone();
                                            move || {
                                                if !is_active {
                                                    store::switch_account(
                                                        server.clone(),
                                                        username.clone(),
                                                    );
                                                }
                                            }
                                        })
                                        .child(brand_mark(28.0))
                                        .child(
                                            view()
                                                .flex_col()
                                                .flex_1()
                                                .min_w(px(0.0))
                                                .gap(px(2.0))
                                                .child(
                                                    text(username.clone())
                                                        .text_size(px(type_size::BODY))
                                                        .font_weight(FontWeight::MEDIUM)
                                                        .text_color(FG),
                                                )
                                                .child(
                                                    text(server.clone())
                                                        .text_size(px(type_size::MICRO))
                                                        .text_color(MUTED)
                                                        .number_of_lines(1),
                                                ),
                                        )
                                        .when(is_active, |view| {
                                            view.child(badge("Active", Tone::Ok))
                                        })
                                        .child(button("Sign out", ButtonKind::Ghost, false, {
                                            let server = server.clone();
                                            let username = username.clone();
                                            move || {
                                                store::sign_out(server.clone(), username.clone())
                                            }
                                        }))
                                }),
                        )
                    })),
            )
            .child(
                card()
                    .gap(px(space::XS))
                    .child(section_header(
                        "Platform diagnostics",
                        "Phase A0 probes on this device.",
                    ))
                    .child(probe_line("TLS", &probes.tls))
                    .child(probe_line("Keystore", &probes.keystore))
                    .child(probe_line("Sync job", &probes.sync_job)),
            )
            .child(
                card()
                    .gap(px(space::XS))
                    .child(section_header(
                        "About",
                        "Kolimi Android · Native Shell (NSH)",
                    ))
                    .child(muted_text(format!("Version {}", env!("CARGO_PKG_VERSION")))),
            ),
    )
}

fn probe_line(label: &'static str, value: &str) -> impl IntoElement {
    text(format!("{label}: {value}"))
        .text_size(px(type_size::SMALL))
        .text_color(MUTED)
}

fn bottom_nav() -> impl IntoElement {
    let ui = store::ui_state();
    let items = [
        (Section::Files, Icon::Files, "Files"),
        (Section::Shared, Icon::Shared, "Shared"),
        (Section::Recent, Icon::Recent, "Recent"),
        (Section::Settings, Icon::Settings, "Settings"),
    ];
    view()
        .pb_safe_area()
        .bg(BG_SOFT)
        .border_t_1()
        .border_t_color(BORDER)
        .flex_row()
        .items_center()
        .justify_between()
        .px(px(space::SM))
        .py(px(space::XS))
        .children(items.into_iter().map(|(section, glyph, label)| {
            let active = ui.with(|state| state.section) == section;
            view()
                .flex_col()
                .flex_1()
                .items_center()
                .justify_center()
                .gap(px(3.0))
                .py(px(8.0))
                .rounded(px(radius::CONTROL))
                .role(AccessibilityRole::Button)
                .label(label)
                .on_press(move || store::select_section(section))
                .child(icon(glyph, 20.0).text_color(if active { ACCENT } else { MUTED }))
                .child(
                    text(label)
                        .text_size(px(type_size::MICRO))
                        .font_weight(if active {
                            FontWeight::SEMIBOLD
                        } else {
                            FontWeight::NORMAL
                        })
                        .text_color(if active { ACCENT } else { MUTED }),
                )
        }))
}
