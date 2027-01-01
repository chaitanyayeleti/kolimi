//! The native Accounts & Sync window.

use std::time::Duration;

use nsh_base::alert_dialog;
use nsh_core::element::desktop::window as app_window;
use nsh_core::prelude::*;

use crate::auth;
use crate::config::{self, Account, SyncPair, SyncStatus, account_key, relative_time};
use crate::store::{self, EnrollmentView, RecipientView};
use crate::ui::kit::prelude::*;
use crate::ui::spawn_detached;
use crate::ui::toast;

/// The Accounts & Sync window content.
pub fn screen() -> impl IntoElement {
    view()
        .flex_1()
        .relative()
        .bg(BACKGROUND)
        .text_color(FG)
        .child(view().flex_col().flex_1().child(topbar()).child(body()))
        .child(toast::overlay())
}

/// The scrollable Accounts & Sync content, reusable inside the main Settings
/// section and the standalone tray/settings window.
pub fn body() -> impl IntoElement {
    scroll().flex_1().child(
        view()
            .w_full()
            .max_w(px(860.0))
            .self_center()
            .px(px(24.0))
            .py(px(20.0))
            .gap(px(16.0))
            .flex_col()
            .child(hero())
            .child(summary_strip())
            .child(sync_card())
            .child(account_list())
            .child(when(
                move || store::settings().with(|s| s.accounts.is_empty()),
                empty_state,
            ))
            .child(add_account_card())
            .child(invite_card())
            .child(pair_card())
            .child(settings_card())
            .child(appearance_card())
            .child(about_card())
            .child(
                view().flex_col().items_center().p(px(10.0)).child(
                    text("Keys stay on this device. The server never receives your passphrase.")
                        .text_size(px(12.0))
                        .text_color(FAINT)
                        .text_center(),
                ),
            ),
    )
}

fn appearance_card() -> impl IntoElement {
    card()
        .child(section_header(
            "Appearance",
            "Kolimi follows the system light or dark appearance with native adaptive tokens.",
        ))
        .child(
            view()
                .flex_row()
                .gap(px(8.0))
                .child(badge("Adaptive light/dark", Tone::Accent))
                .child(badge("Native Rust UI", Tone::Ok))
                .child(badge("Fully native", Tone::Neutral)),
        )
}

fn about_card() -> impl IntoElement {
    card()
        .child(section_header(
            "About",
            "Kolimi Desktop · dev.kolimi.desktop · Native Shell (NSH)",
        ))
        .child(
            text(format!("Version {}", env!("CARGO_PKG_VERSION")))
                .text_size(px(type_size::SMALL))
                .text_color(MUTED),
        )
}

fn topbar() -> impl IntoElement {
    view()
        .h(px(60.0))
        .flex_row()
        .items_center()
        .justify_between()
        .gap(px(14.0))
        .px(px(24.0))
        .border_b_1()
        .border_b_color(BORDER)
        .bg(BG_SOFT)
        .child(
            view()
                .flex_row()
                .items_center()
                .gap(px(10.0))
                .child(brand_mark(32.0))
                .child(
                    view()
                        .flex_col()
                        .child(
                            text("Kolimi")
                                .text_size(px(15.0))
                                .font_weight(FontWeight::BOLD)
                                .text_color(FG),
                        )
                        .child(
                            text("Accounts & Sync")
                                .text_size(px(11.5))
                                .text_color(MUTED),
                        ),
                ),
        )
        .child(button("Sync now", ButtonKind::Primary, false, || {
            store::run_sync();
            store::okay("Sync started — see the tray for status");
        }))
}

fn hero() -> impl IntoElement {
    let count = move || store::settings().with(|s| s.accounts.len());
    view()
        .flex_row()
        .items_end()
        .justify_between()
        .gap(px(12.0))
        .child(
            view()
                .flex_col()
                .gap(px(4.0))
                .flex_1()
                .child(
                    text("Accounts & Sync")
                        .text_size(px(24.0))
                        .font_weight(FontWeight::BOLD)
                        .text_color(FG),
                )
                .child(
                    text("Sign in to servers and choose which local folders stay in sync.")
                        .text_size(px(13.0))
                        .text_color(MUTED),
                ),
        )
        .child(
            view()
                .h(px(26.0))
                .px(px(11.0))
                .items_center()
                .justify_center()
                .rounded(px(radius::PILL))
                .bg(ACCENT_SOFT)
                .child(
                    text(move || {
                        let n = count();
                        format!("{n} account{}", if n == 1 { "" } else { "s" })
                    })
                    .text_size(px(12.0))
                    .font_weight(FontWeight::MEDIUM)
                    .text_color(ACCENT),
                ),
        )
}

fn summary_strip() -> impl IntoElement {
    view()
        .flex_row()
        .items_center()
        .gap(px(space::SM))
        .flex_wrap()
        .child(stat_chip(
            "Accounts",
            move || {
                let n = store::settings().with(|s| s.accounts.len());
                n.to_string()
            },
            Tone::Accent,
        ))
        .child(stat_chip(
            "Synced folders",
            move || {
                let n: usize = store::settings()
                    .with(|s| s.accounts.iter().map(|account| account.pairs.len()).sum());
                n.to_string()
            },
            Tone::Neutral,
        ))
        .child(stat_chip(
            "Encrypted folders",
            move || {
                let n: usize = store::settings().with(|s| {
                    s.accounts
                        .iter()
                        .flat_map(|account| account.pairs.iter())
                        .map(|pair| pair.encrypted_roots.len())
                        .sum()
                });
                n.to_string()
            },
            Tone::Ok,
        ))
}

fn status_detail_display(status: &SyncStatus) -> String {
    let mut text = status.detail.clone();
    if let Some(synced_at) = status.synced_at
        && (status.state == "idle" || status.state == "conflict")
    {
        let age = relative_time(Some(synced_at));
        if !age.is_empty() {
            text.push_str(" · ");
            text.push_str(&age);
        }
    }
    text
}

fn status_tone(status: &SyncStatus) -> Tone {
    match status.state.as_str() {
        "idle" => Tone::Ok,
        "syncing" | "paused" | "locked" | "conflict" => Tone::Warn,
        "error" => Tone::Danger,
        _ => Tone::Neutral,
    }
}

fn sync_card() -> impl IntoElement {
    let paused_label = move || {
        SharedString::from(if store::paused().get() {
            "Resume"
        } else {
            "Pause"
        })
    };
    card()
        .child(
            view()
                .flex_row()
                .items_center()
                .gap(px(12.0))
                .child(dot(move || status_tone(&store::current_status()), 10.0))
                .child(
                    view()
                        .flex_col()
                        .flex_1()
                        .gap(px(2.0))
                        .child(
                            text(move || store::current_status().title())
                                .text_size(px(15.0))
                                .font_weight(FontWeight::SEMIBOLD)
                                .text_color(FG),
                        )
                        .child(
                            text(move || status_detail_display(&store::current_status()))
                                .text_size(px(12.5))
                                .text_color(MUTED),
                        ),
                )
                .child(button(paused_label, ButtonKind::Ghost, false, || {
                    let next = !store::paused().get_untracked();
                    store::apply_pause(next);
                    if next {
                        store::okay("Syncing paused");
                    } else {
                        store::okay("Syncing resumed");
                    }
                }))
                .child(button("Sync now", ButtonKind::Ghost, false, || {
                    store::run_sync();
                    store::okay("Sync started — see the tray for status");
                })),
        )
        .child(when(
            move || !store::status().get().errors.is_empty(),
            || {
                view()
                    .flex_col()
                    .gap(px(5.0))
                    .p(px(10.0))
                    .rounded(px(radius::INSET))
                    .bg(DANGER_SOFT)
                    .children(
                        store::status()
                            .get()
                            .errors
                            .into_iter()
                            .map(|err| text(err).text_size(px(12.0)).text_color(DANGER)),
                    )
            },
        ))
}

fn account_list() -> impl IntoElement {
    view().flex_col().gap(px(14.0)).child(
        each(
            move || store::settings().with(|s| s.accounts.clone()),
            |account| account_key(&account.server, &account.username),
            |account, _| account_card(account),
        )
        .into_element(),
    )
}

fn empty_state() -> AnyElement {
    card()
        .items_center()
        .py(px(26.0))
        .child(brand_mark(42.0))
        .child(
            text("No accounts yet")
                .text_size(px(17.0))
                .font_weight(FontWeight::BOLD)
                .text_color(FG),
        )
        .child(
            text("Add a Kolimi server below to start syncing folders.")
                .text_size(px(13.0))
                .text_color(MUTED),
        )
        .child(
            text("1. Add your Kolimi account    2. Choose a local folder    3. Unlock encryption if needed")
                .text_size(px(12.0))
                .text_color(FAINT)
                .text_center(),
        )
        .into_element()
}

fn e2ee_badge_label(state: &str) -> &'static str {
    match state {
        "none" => "E2EE not set up",
        "locked" => "E2EE locked",
        "unlocked" => "E2EE unlocked",
        "signed_out" => "E2EE unavailable",
        _ => "E2EE unknown",
    }
}

fn e2ee_badge_tone(state: &str) -> Tone {
    match state {
        "none" => Tone::Neutral,
        "locked" => Tone::Warn,
        "unlocked" => Tone::Ok,
        _ => Tone::Neutral,
    }
}

fn account_card(account: ReadSignal<Account>) -> AnyElement {
    let initial_account = account.get_untracked();
    let server = initial_account.server.clone();
    let username = initial_account.username.clone();
    let key = account_key(&server, &username);

    let meta_key = key.clone();
    let meta = computed(move || {
        store::account_meta().with(|map| map.get(&meta_key).cloned().unwrap_or_default())
    });
    let signed_in = computed(move || meta.get().signed_in);
    let e2ee = computed(move || meta.get().e2ee);
    let last_sync = computed(move || {
        account
            .get()
            .pairs
            .iter()
            .filter_map(|pair| pair.last_synced_at)
            .max()
    });

    // Shared form state that must survive state changes.
    let recovery = signal(Option::<String>::None);
    let auto_approve = signal(initial_account.auto_approve_devices);
    let device_name = signal(String::new());
    let enroll_out = signal(Option::<EnrollmentView>::None);
    let pending = signal(Option::<Vec<EnrollmentView>>::None);
    let pins = signal(Option::<Vec<RecipientView>>::None);
    let devices_reload = signal(0_u32);

    // Refresh pending enrollments and pinned keys whenever the account becomes
    // usable or a device action asks for it.
    let effect_server = server.clone();
    let effect_username = username.clone();
    effect(move || {
        let _ = devices_reload.get();
        let is_signed_in = signed_in.get();
        let state = e2ee.get();
        if is_signed_in && state != "unknown" && state != "none" && state != "signed_out" {
            spawn_refresh_devices(
                effect_server.clone(),
                effect_username.clone(),
                pending,
                pins,
            );
        }
    });

    let avatar_initial = username
        .chars()
        .next()
        .map(|c| c.to_uppercase().collect::<String>())
        .unwrap_or_else(|| "?".to_string());

    let header_server = server.clone();
    let header_username = username.clone();
    let header = view()
        .flex_row()
        .items_center()
        .gap(px(12.0))
        .child(
            view()
                .size(px(42.0))
                .flex_none()
                .items_center()
                .justify_center()
                .rounded(px(21.0))
                .bg(ACCENT_SOFT)
                .child(
                    text(avatar_initial)
                        .text_size(px(16.0))
                        .font_weight(FontWeight::BOLD)
                        .text_color(ACCENT),
                ),
        )
        .child(
            view()
                .flex_col()
                .gap(px(2.0))
                .flex_1()
                .child(
                    text(header_username)
                        .text_size(px(15.0))
                        .font_weight(FontWeight::BOLD)
                        .text_color(FG),
                )
                .child(
                    text(header_server)
                        .text_size(px(12.0))
                        .text_color(MUTED)
                        .number_of_lines(1),
                )
                .child(
                    text(move || {
                        last_sync
                            .get()
                            .map(|ms| format!("Last sync {}", relative_time(Some(ms))))
                            .unwrap_or_default()
                    })
                    .text_size(px(11.5))
                    .text_color(FAINT),
                ),
        )
        .child(
            view()
                .flex_row()
                .items_center()
                .gap(px(6.0))
                .child(badge(
                    move || {
                        SharedString::from(if signed_in.get() {
                            "Signed in"
                        } else {
                            "Signed out"
                        })
                    },
                    move || {
                        if signed_in.get() {
                            Tone::Ok
                        } else {
                            Tone::Neutral
                        }
                    },
                ))
                .child(badge(
                    move || SharedString::from(e2ee_badge_label(&e2ee.get())),
                    move || e2ee_badge_tone(&e2ee.get()),
                ))
                .child(when(move || signed_in.get(), {
                    let server = server.clone();
                    let username = username.clone();
                    move || {
                        let server = server.clone();
                        let username = username.clone();
                        button("Open", ButtonKind::Ghost, false, move || {
                            if let Err(err) = store::open_account_window(&server, &username) {
                                store::error(err);
                            }
                        })
                    }
                }))
                .child(when(move || signed_in.get(), {
                    let server = server.clone();
                    let username = username.clone();
                    move || {
                        let server = server.clone();
                        let username = username.clone();
                        button("Security", ButtonKind::Ghost, false, move || {
                            store::open_security_window(&server, &username);
                        })
                    }
                })),
        );

    // Signed-out re-authentication block.
    let signout_server = server.clone();
    let signout_username = username.clone();
    let signed_out = when(
        move || !signed_in.get(),
        move || signed_out_section(signout_server.clone(), signout_username.clone()),
    );

    // Synced folders.
    let pairs_server = server.clone();
    let pairs_username = username.clone();
    let pair_list = view()
        .flex_col()
        .gap(px(8.0))
        .child(
            view()
                .flex_row()
                .items_center()
                .justify_between()
                .child(
                    text("Synced folders")
                        .text_size(px(13.5))
                        .font_weight(FontWeight::SEMIBOLD)
                        .text_color(FG),
                )
                .child(
                    text(move || {
                        let count = account.get().pairs.len();
                        format!("{count} folder{}", if count == 1 { "" } else { "s" })
                    })
                    .text_size(px(12.0))
                    .text_color(MUTED),
                ),
        )
        .child(when(
            move || account.get().pairs.is_empty(),
            || {
                view()
                    .p(px(12.0))
                    .rounded(px(radius::INSET))
                    .bg(BG_SOFT)
                    .child(
                        text("No synced folders yet.")
                            .text_size(px(12.5))
                            .text_color(MUTED),
                    )
            },
        ))
        .child(
            each(
                move || account.get().pairs,
                |pair| pair.local_dir.clone(),
                move |pair, _| {
                    pair_row(account, pair, pairs_server.clone(), pairs_username.clone())
                },
            )
            .into_element(),
        );

    let add_pair_server = server.clone();
    let add_pair_username = username.clone();
    let add_pair = when(
        move || signed_in.get(),
        move || add_pair_form(add_pair_server.clone(), add_pair_username.clone()),
    );

    // E2EE.
    let e2ee_server = server.clone();
    let e2ee_username = username.clone();
    let e2ee_auto_approve = auto_approve;
    let e2ee_section = e2ee_section(
        e2ee_server.clone(),
        e2ee_username.clone(),
        e2ee,
        recovery,
        e2ee_auto_approve,
    );

    // Devices & keys.
    let dev_server = server.clone();
    let dev_username = username.clone();
    let devices = when(
        move || {
            let state = e2ee.get();
            signed_in.get() && state != "none" && state != "signed_out" && state != "unknown"
        },
        move || {
            devices_section(
                dev_server.clone(),
                dev_username.clone(),
                e2ee,
                device_name,
                enroll_out,
                pending,
                pins,
                devices_reload,
            )
        },
    );

    // Footer.
    let foot_server = server.clone();
    let foot_username = username.clone();
    let footer = view()
        .flex_row()
        .items_center()
        .justify_end()
        .gap(px(8.0))
        .child(when(move || signed_in.get(), {
            let server = foot_server.clone();
            let username = foot_username.clone();
            move || {
                let server = server.clone();
                let username = username.clone();
                button("Sign out", ButtonKind::Ghost, false, move || {
                    let server = server.clone();
                    let username = username.clone();
                    spawn_detached(async move {
                        store::sign_out(server.clone(), username.clone()).await;
                        store::okay(format!("Signed out of {username}"));
                    });
                })
            }
        }))
        .child({
            let server = foot_server.clone();
            let username = foot_username.clone();
            button("Remove account", ButtonKind::Danger, false, move || {
                let server = server.clone();
                let username = username.clone();
                let answer = alert_dialog()
                    .title(format!("Remove {username} and its synced directories?"))
                    .cancel("cancel", "Cancel")
                    .destructive("remove", "Remove")
                    .show();
                spawn_detached(async move {
                    if answer
                        .await
                        .is_ok_and(|answer| answer.action.as_deref() == Some("remove"))
                    {
                        match store::remove_account(server, username.clone()).await {
                            Ok(()) => store::okay(format!("Removed {username}")),
                            Err(err) => store::error(err),
                        }
                    }
                });
            })
        });

    // The account card.
    let mut card_view = card();
    card_view = card_view
        .child(header)
        .child(signed_out)
        .child(divider())
        .child(pair_list)
        .child(add_pair)
        .child(divider())
        .child(e2ee_section)
        .child(devices)
        .child(divider())
        .child(footer);
    card_view.into_element()
}

fn signed_out_section(server: String, username: String) -> AnyElement {
    let password = signal(String::new());
    let code = signal(String::new());
    let busy = signal(false);

    let submit_server = server.clone();
    let submit_username = username.clone();
    let submit = move || {
        if busy.get_untracked() {
            return;
        }
        let pass = password.get_untracked();
        let code_value = code.get_untracked();
        if pass.is_empty() {
            store::error("Enter your password or app password");
            return;
        }
        busy.set(true);
        let server = submit_server.clone();
        let username = submit_username.clone();
        spawn_detached(async move {
            let result = store::sign_in(server, username.clone(), pass, Some(code_value)).await;
            busy.set(false);
            match result {
                Ok(true) => store::error(format!(
                    "Enter the two-factor or recovery code for {username}"
                )),
                Ok(false) => {
                    password.set(String::new());
                    code.set(String::new());
                    store::okay(format!("Signed in to {username}"));
                }
                Err(err) => store::error(err),
            }
        });
    };

    view()
        .flex_col()
        .gap(px(10.0))
        .p(px(12.0))
        .rounded(px(radius::INSET))
        .bg(BG_SOFT)
        .child(
            text("Sign in again to resume background sync and manage encryption. Sync keeps working while the window is closed.")
                .text_size(px(12.0))
                .text_color(MUTED),
        )
        .child(
            view()
                .flex_row()
                .items_end()
                .gap(px(8.0))
                .child(field(
                    "Password or app password",
                    text_input(password, "Password or app password").masked(true),
                ))
                .child(field(
                    "Two-factor / recovery code (if enabled)",
                    text_input(code, "Code"),
                ))
                .child(button("Sign in", ButtonKind::Primary, busy, submit)),
        )
        .into_element()
}

fn add_pair_form(server: String, username: String) -> AnyElement {
    let dir = signal(String::new());
    let remote = signal(String::new());
    let roots = signal(String::new());
    let encrypt_all = signal(false);
    let mls = signal(false);

    let add_server = server;
    let add_username = username;
    card()
        .bg(BG_SOFT)
        .border_color(BORDER)
        .gap(px(10.0))
        .child(
            text("Add synced folder")
                .text_size(px(13.5))
                .font_weight(FontWeight::SEMIBOLD)
                .text_color(FG),
        )
        .child(
            view()
                .flex_row()
                .gap(px(10.0))
                .child(field("Local folder", text_input(dir, "~/Kolimi")))
                .child(field(
                    "Remote folder (optional; default /)",
                    text_input(remote, "/"),
                )),
        )
        .child(field(
            "Encrypted folders (relative, comma-separated)",
            text_input(roots, "e.g. Private, Photos (blank = no encryption)"),
        ))
        .child(checkbox_row(
            encrypt_all,
            "Encrypt the entire sync folder",
            |_| {},
        ))
        .child(checkbox_row(
            mls,
            "Enable MLS group shares for encrypted folders",
            |_| {},
        ))
        .child(button(
            "Add folder",
            ButtonKind::Primary,
            false,
            move || {
                let dir_value = dir.get_untracked();
                if dir_value.trim().is_empty() {
                    store::error("directory is required");
                    return;
                }
                let encrypted_roots = if encrypt_all.get_untracked() {
                    vec![".".to_string()]
                } else {
                    roots
                        .get_untracked()
                        .split(',')
                        .map(|value| value.trim().to_string())
                        .filter(|value| !value.is_empty())
                        .collect()
                };
                match store::add_pair(
                    &add_server,
                    &add_username,
                    &dir_value,
                    &remote.get_untracked(),
                    encrypted_roots,
                    mls.get_untracked(),
                ) {
                    Ok(()) => {
                        store::okay(format!("Added {}", dir_value.trim()));
                        dir.set(String::new());
                    }
                    Err(err) => store::error(err),
                }
            },
        ))
        .into_element()
}

fn pair_row(
    account: ReadSignal<Account>,
    pair: ReadSignal<SyncPair>,
    server: String,
    username: String,
) -> AnyElement {
    let editing = signal(false);
    let edit_dir = signal(String::new());
    let edit_remote = signal(String::new());
    let edit_roots = signal(String::new());
    let edit_encrypt_all = signal(false);
    let edit_mls = signal(false);

    let sharing = signal(false);
    let share_path = signal(String::new());
    let share_recipient = signal(String::new());
    let share_group = signal(false);
    let share_write = signal(false);
    let share_output = signal(Option::<String>::None);

    let local_dir = pair.get_untracked().local_dir;
    let server_for_row = server.clone();
    let username_for_row = username.clone();

    let edit_server = server.clone();
    let edit_username = username.clone();
    let edit_local = local_dir.clone();
    let edit_button = button("Edit", ButtonKind::Ghost, false, move || {
        let current = pair.get_untracked();
        edit_dir.set(current.local_dir.clone());
        edit_remote.set(current.remote.clone());
        edit_roots.set(
            current
                .encrypted_roots
                .iter()
                .map(|root| if root.is_empty() { "." } else { root.as_str() })
                .collect::<Vec<_>>()
                .join(", "),
        );
        edit_encrypt_all.set(current.encrypted_roots.iter().any(String::is_empty));
        edit_mls.set(current.mls);
        editing.set(true);
    });

    let remove_server = server.clone();
    let remove_username = username.clone();
    let remove_local = local_dir.clone();

    let edit_form = when(
        move || editing.get(),
        move || {
            let edit_server = edit_server.clone();
            let edit_username = edit_username.clone();
            let edit_local = edit_local.clone();
            view()
                .flex_col()
                .gap(px(8.0))
                .p(px(10.0))
                .rounded(px(radius::INSET))
                .bg(SURFACE_2)
                .child(
                    view()
                        .flex_row()
                        .gap(px(8.0))
                        .child(field("Local folder", text_input(edit_dir, "~/Kolimi")))
                        .child(field("Remote folder", text_input(edit_remote, "/"))),
                )
                .child(field(
                    "Encrypted folders (relative, comma-separated)",
                    text_input(edit_roots, "e.g. Private, Photos"),
                ))
                .child(checkbox_row(
                    edit_encrypt_all,
                    "Encrypt the entire sync folder",
                    move |checked| {
                        if !checked {
                            edit_roots.set(String::new());
                        }
                    },
                ))
                .child(checkbox_row(
                    edit_mls,
                    "Enable MLS group shares for encrypted folders",
                    |_| {},
                ))
                .child(
                    view()
                        .flex_row()
                        .gap(px(8.0))
                        .justify_end()
                        .child(button("Cancel", ButtonKind::Ghost, false, move || {
                            editing.set(false);
                        }))
                        .child(button("Save", ButtonKind::Primary, false, move || {
                            let new_dir = edit_dir.get_untracked();
                            let roots = if edit_encrypt_all.get_untracked() {
                                vec![".".to_string()]
                            } else {
                                edit_roots
                                    .get_untracked()
                                    .split(',')
                                    .map(|value| value.trim().to_string())
                                    .filter(|value| !value.is_empty())
                                    .collect()
                            };
                            match store::update_pair(
                                &edit_server,
                                &edit_username,
                                &edit_local,
                                &new_dir,
                                &edit_remote.get_untracked(),
                                roots,
                                Some(edit_mls.get_untracked()),
                            ) {
                                Ok(()) => {
                                    store::okay(format!("Updated {}", new_dir.trim()));
                                    editing.set(false);
                                }
                                Err(err) => store::error(err),
                            }
                        })),
                )
                .into_element()
        },
    );

    let share_form = when(
        move || sharing.get(),
        move || {
            let share_server = server_for_row.clone();
            let share_username = username_for_row.clone();
            view()
                .flex_col()
                .gap(px(8.0))
                .p(px(10.0))
                .rounded(px(radius::INSET))
                .bg(SURFACE_2)
                .child(
                    text("MLS sharing for this encrypted folder")
                        .text_size(px(12.5))
                        .font_weight(FontWeight::SEMIBOLD)
                        .text_color(FG),
                )
                .child(
                    view()
                        .flex_row()
                        .gap(px(8.0))
                        .child(field(
                            "Path inside the folder",
                            text_input(share_path, "e.g. Private/notes.txt"),
                        ))
                        .child(field(
                            "Recipient (user or group)",
                            text_input(share_recipient, "username or group"),
                        )),
                )
                .child(
                    view()
                        .flex_row()
                        .gap(px(14.0))
                        .child(checkbox_row(share_group, "Recipient is a group", |_| {}))
                        .child(checkbox_row(share_write, "Write access", |_| {})),
                )
                .child(
                    view()
                        .flex_row()
                        .flex_wrap()
                        .gap(px(8.0))
                        .child(button("Share", ButtonKind::Primary, false, {
                            let share_server = share_server.clone();
                            let share_username = share_username.clone();
                            move || {
                                let server = share_server.clone();
                                let username = share_username.clone();
                                let dir = pair.get_untracked().local_dir;
                                let path = share_path.get_untracked();
                                let recipient = share_recipient.get_untracked();
                                let kind = if share_group.get_untracked() {
                                    "group"
                                } else {
                                    "user"
                                };
                                let write = share_write.get_untracked();
                                spawn_detached(async move {
                                    match store::share_mls(
                                        server,
                                        username,
                                        dir,
                                        path.clone(),
                                        kind.to_string(),
                                        recipient.clone(),
                                        write,
                                    )
                                    .await
                                    {
                                        Ok(id) => {
                                            let message = format!(
                                                "Shared {path} with {recipient} (share {id})"
                                            );
                                            share_output.set(Some(message.clone()));
                                            store::okay(message);
                                        }
                                        Err(err) => {
                                            share_output.set(Some(err.clone()));
                                            store::error(err);
                                        }
                                    }
                                });
                            }
                        }))
                        .child(button("Unshare", ButtonKind::Ghost, false, {
                            let share_server = share_server.clone();
                            let share_username = share_username.clone();
                            move || {
                                let server = share_server.clone();
                                let username = share_username.clone();
                                let dir = pair.get_untracked().local_dir;
                                let path = share_path.get_untracked();
                                let recipient = share_recipient.get_untracked();
                                let kind = if share_group.get_untracked() {
                                    "group"
                                } else {
                                    "user"
                                };
                                spawn_detached(async move {
                                    match store::unshare_mls(
                                        server,
                                        username,
                                        dir,
                                        path.clone(),
                                        kind.to_string(),
                                        recipient.clone(),
                                    )
                                    .await
                                    {
                                        Ok(()) => {
                                            let message =
                                                format!("Unshared {path} from {recipient}");
                                            share_output.set(Some(message.clone()));
                                            store::okay(message);
                                        }
                                        Err(err) => {
                                            share_output.set(Some(err.clone()));
                                            store::error(err);
                                        }
                                    }
                                });
                            }
                        }))
                        .child(button("MLS status", ButtonKind::Ghost, false, {
                            let share_server = share_server.clone();
                            let share_username = share_username.clone();
                            move || {
                                let server = share_server.clone();
                                let username = share_username.clone();
                                let dir = pair.get_untracked().local_dir;
                                let path = share_path.get_untracked();
                                spawn_detached(async move {
                                    match store::mls_status(server, username, dir, path.clone())
                                        .await
                                    {
                                        Ok(Some(status)) => {
                                            let message = format!(
                                                "MLS epoch {} · members: {}",
                                                status.epoch,
                                                if status.members.is_empty() {
                                                    "none".to_string()
                                                } else {
                                                    status.members.join(", ")
                                                }
                                            );
                                            share_output.set(Some(message));
                                        }
                                        Ok(None) => share_output
                                            .set(Some("No MLS group on this path".to_string())),
                                        Err(err) => {
                                            share_output.set(Some(err.clone()));
                                            store::error(err);
                                        }
                                    }
                                });
                            }
                        }))
                        .child(button("Migrate MLS", ButtonKind::Ghost, false, {
                            let share_server = share_server.clone();
                            let share_username = share_username.clone();
                            move || {
                                let server = share_server.clone();
                                let username = share_username.clone();
                                let dir = pair.get_untracked().local_dir;
                                spawn_detached(async move {
                                    match store::migrate_mls(server, username, dir).await {
                                        Ok(migrated) => {
                                            let message = if migrated.is_empty() {
                                                "Nothing to migrate".to_string()
                                            } else {
                                                format!("Migrated: {}", migrated.join(", "))
                                            };
                                            share_output.set(Some(message.clone()));
                                            store::okay(message);
                                        }
                                        Err(err) => {
                                            share_output.set(Some(err.clone()));
                                            store::error(err);
                                        }
                                    }
                                });
                            }
                        })),
                )
                .child(when(
                    move || share_output.get().is_some(),
                    move || {
                        text(move || share_output.get().unwrap_or_default())
                            .text_size(px(12.0))
                            .text_color(MUTED)
                    },
                ))
                .into_element()
        },
    );

    let row =
        view()
            .flex_col()
            .gap(px(6.0))
            .p(px(12.0))
            .rounded(px(radius::INSET))
            .bg(BG_SOFT)
            .border_1()
            .border_color(BORDER)
            .child(
                view()
                    .flex_row()
                    .items_center()
                    .gap(px(10.0))
                    .child(
                        view()
                            .flex_col()
                            .gap(px(2.0))
                            .flex_1()
                            .child(
                                text(move || pair.get().local_dir)
                                    .text_size(px(13.0))
                                    .font_weight(FontWeight::MEDIUM)
                                    .text_color(FG)
                                    .number_of_lines(1),
                            )
                            .child(
                                view()
                                    .flex_row()
                                    .items_center()
                                    .flex_wrap()
                                    .gap(px(6.0))
                                    .child(
                                        text(move || format!("→ {}", pair.get().remote))
                                            .text_size(px(11.5))
                                            .text_color(MUTED),
                                    )
                                    .child(when(
                                        move || !pair.get().encrypted_roots.is_empty(),
                                        move || {
                                            badge(
                                                move || {
                                                    let roots = pair.get().encrypted_roots;
                                                    if roots.iter().any(String::is_empty) {
                                                        SharedString::from("Encrypted")
                                                    } else {
                                                        SharedString::from(format!(
                                                            "{} encrypted",
                                                            roots.len()
                                                        ))
                                                    }
                                                },
                                                Tone::Accent,
                                            )
                                        },
                                    ))
                                    .child(when(
                                        move || pair.get().mls,
                                        || badge("MLS", Tone::Accent),
                                    ))
                                    .child(when(
                                        move || pair.get().last_synced_at.is_some(),
                                        move || {
                                            text(move || relative_time(pair.get().last_synced_at))
                                                .text_size(px(11.5))
                                                .text_color(FAINT)
                                        },
                                    )),
                            ),
                    )
                    .child(edit_button)
                    .child(button("Share / MLS", ButtonKind::Ghost, false, move || {
                        sharing.update(|open| *open = !*open);
                    }))
                    .child(button("Remove", ButtonKind::Danger, false, move || {
                        match store::remove_pair(&remove_server, &remove_username, &remove_local) {
                            Ok(()) => store::okay(format!("Removed {}", remove_local)),
                            Err(err) => store::error(err),
                        }
                    })),
            )
            .child(edit_form)
            .child(share_form);
    let _ = account;
    row.into_element()
}

fn e2ee_section(
    server: String,
    username: String,
    e2ee: Memo<String>,
    recovery: Signal<Option<String>>,
    auto_approve: Signal<bool>,
) -> AnyElement {
    let passphrase = signal(String::new());
    let confirm = signal(String::new());
    let busy = signal(false);

    let body = view()
        .flex_col()
        .gap(px(10.0))
        .child(
            view()
                .flex_row()
                .items_center()
                .gap(px(8.0))
                .child(
                    text("End-to-end encryption")
                        .text_size(px(13.5))
                        .font_weight(FontWeight::SEMIBOLD)
                        .text_color(FG),
                )
                .child(badge(
                    move || SharedString::from(e2ee_badge_label(&e2ee.get())),
                    move || e2ee_badge_tone(&e2ee.get()),
                )),
        )
        .child(dynamic(move || {
            if let Some(code) = recovery.get() {
                return view()
                    .flex_col()
                    .gap(px(8.0))
                    .child(
                        text("Recovery phrase — 24 words, save them now, shown once:")
                            .text_size(px(12.0))
                            .text_color(MUTED),
                    )
                    .child(
                        text(code)
                            .text_size(px(13.0))
                            .font_weight(FontWeight::MEDIUM)
                            .text_color(FG)
                            .selectable(true),
                    )
                    .child(button("I saved it", ButtonKind::Primary, false, move || {
                        recovery.set(None);
                        store::okay("Encryption set up");
                    }))
                    .into_element();
            }
            let state = e2ee.get();
            match state.as_str() {
                "none" => {
                    let setup_server = server.clone();
                    let setup_username = username.clone();
                    view()
                        .flex_col()
                        .gap(px(8.0))
                        .child(
                            text("Encryption is not set up for this account yet. Choose a passphrase — it never leaves this computer.")
                                .text_size(px(12.0))
                                .text_color(MUTED),
                        )
                        .child(
                            view()
                                .flex_row()
                                .gap(px(8.0))
                                .child(field(
                                    "New passphrase",
                                    text_input(passphrase, "New passphrase").masked(true),
                                ))
                                .child(field(
                                    "Repeat passphrase",
                                    text_input(confirm, "Repeat passphrase").masked(true),
                                )),
                        )
                        .child(
                            button("Set up encryption", ButtonKind::Primary, busy, move || {
                                if busy.get_untracked() {
                                    return;
                                }
                                let pass = passphrase.get_untracked();
                                let repeat = confirm.get_untracked();
                                if pass != repeat {
                                    store::error("Passphrases do not match");
                                    return;
                                }
                                if pass.trim().is_empty() {
                                    store::error("Enter a passphrase");
                                    return;
                                }
                                busy.set(true);
                                let server = setup_server.clone();
                                let username = setup_username.clone();
                                spawn_detached(async move {
                                    let result =
                                        store::setup_e2ee(server, username, pass.clone()).await;
                                    let _ = busy.try_set(false);
                                    match result {
                                        Ok(code) => {
                                            let _ = passphrase.try_set(String::new());
                                            let _ = confirm.try_set(String::new());
                                            let _ = recovery.try_set(Some(code));
                                            store::okay("Save your recovery phrase (24 words), then click “I saved it”.");
                                        }
                                        Err(err) => store::error(err),
                                    }
                                });
                            }),
                        )
                        .into_element()
                }
                "locked" => {
                    let unlock_server = server.clone();
                    let unlock_username = username.clone();
                    view()
                        .flex_col()
                        .gap(px(8.0))
                        .child(
                            text("Encryption is locked. Enter your passphrase to sync encrypted folders and approve new devices.")
                                .text_size(px(12.0))
                                .text_color(MUTED),
                        )
                        .child(field(
                            "Encryption passphrase",
                            text_input(passphrase, "Encryption passphrase").masked(true),
                        ))
                        .child(
                            button("Unlock", ButtonKind::Primary, busy, move || {
                                if busy.get_untracked() {
                                    return;
                                }
                                let pass = passphrase.get_untracked();
                                if pass.trim().is_empty() {
                                    store::error("Enter the encryption passphrase");
                                    return;
                                }
                                busy.set(true);
                                let server = unlock_server.clone();
                                let username = unlock_username.clone();
                                spawn_detached(async move {
                                    let result = store::set_e2ee_passphrase(
                                        server,
                                        username,
                                        pass,
                                    )
                                    .await;
                                    let _ = busy.try_set(false);
                                    match result {
                                        Ok(()) => {
                                            let _ = passphrase.try_set(String::new());
                                            store::okay("Encryption unlocked");
                                        }
                                        Err(err) => store::error(err),
                                    }
                                });
                            }),
                        )
                        .into_element()
                }
                "unlocked" => {
                    let forget_server = server.clone();
                    let forget_username = username.clone();
                    view()
                        .flex_col()
                        .gap(px(8.0))
                        .child(
                            text("Encryption is unlocked — encrypted folders sync, and you can approve new devices.")
                                .text_size(px(12.0))
                                .text_color(MUTED),
                        )
                        .child(
                            view()
                                .flex_row()
                                .items_center()
                                .justify_between()
                                .gap(px(12.0))
                                .child(
                                    view()
                                        .flex_col()
                                        .gap(px(2.0))
                                        .flex_1()
                                        .child(
                                            text("Automatically approve new devices")
                                                .text_size(px(13.0))
                                                .font_weight(FontWeight::MEDIUM)
                                                .text_color(FG),
                                        )
                                        .child(
                                            text("Uncheck if you don't fully trust the server.")
                                                .text_size(px(11.5))
                                                .text_color(MUTED),
                                        ),
                                )
                                .child(toggle(
                                    auto_approve,
                                    "Automatically approve new devices",
                                    {
                                        let server = server.clone();
                                        let username = username.clone();
                                        move |enabled| {
                                            match store::set_auto_approve(
                                                &server, &username, enabled,
                                            ) {
                                                Ok(()) => store::okay(if enabled {
                                                    "New devices will be approved automatically"
                                                } else {
                                                    "New devices need manual approval"
                                                }),
                                                Err(err) => {
                                                    auto_approve.set(!enabled);
                                                    store::error(err);
                                                }
                                            }
                                        }
                                    },
                                )),
                        )
                        .child(
                            button("Forget passphrase", ButtonKind::Ghost, busy, move || {
                                if busy.get_untracked() {
                                    return;
                                }
                                busy.set(true);
                                let server = forget_server.clone();
                                let username = forget_username.clone();
                                spawn_detached(async move {
                                    let result = store::set_e2ee_passphrase(
                                        server,
                                        username,
                                        String::new(),
                                    )
                                    .await;
                                    let _ = busy.try_set(false);
                                    match result {
                                        Ok(()) => {
                                            let _ = passphrase.try_set(String::new());
                                            store::okay("Encryption passphrase forgotten");
                                        }
                                        Err(err) => store::error(err),
                                    }
                                });
                            }),
                        )
                        .into_element()
                }
                "signed_out" => muted_text("Sign in to manage encryption.").into_element(),
                _ => muted_text("Checking encryption status…").into_element(),
            }
        }));

    view()
        .flex_col()
        .gap(px(10.0))
        .p(px(12.0))
        .rounded(px(radius::INSET))
        .bg(BG_SOFT)
        .border_1()
        .border_color(BORDER)
        .child(body)
        .into_element()
}

fn spawn_refresh_devices(
    server: String,
    username: String,
    pending: Signal<Option<Vec<EnrollmentView>>>,
    pins: Signal<Option<Vec<RecipientView>>>,
) {
    spawn_detached(async move {
        let list = store::list_enrollments(server.clone(), username.clone())
            .await
            .unwrap_or_default();
        let key_list = store::recipient_fingerprints(&server, &username).unwrap_or_default();
        let _ = pending.try_set(Some(list));
        let _ = pins.try_set(Some(key_list));
    });
}

#[allow(clippy::too_many_arguments)]
fn devices_section(
    server: String,
    username: String,
    e2ee: Memo<String>,
    device_name: Signal<String>,
    enroll_out: Signal<Option<EnrollmentView>>,
    pending: Signal<Option<Vec<EnrollmentView>>>,
    pins: Signal<Option<Vec<RecipientView>>>,
    reload: Signal<u32>,
) -> AnyElement {
    let start_server = server.clone();
    let start_username = username.clone();
    let refresh_server = server.clone();
    let refresh_username = username.clone();
    let enroll_server = server.clone();
    let enroll_username = username.clone();

    view()
        .flex_col()
        .gap(px(10.0))
        .p(px(12.0))
        .rounded(px(radius::INSET))
        .bg(BG_SOFT)
        .border_1()
        .border_color(BORDER)
        .child(
            text("Devices & keys")
                .text_size(px(13.5))
                .font_weight(FontWeight::SEMIBOLD)
                .text_color(FG),
        )
        .child(
            text("Enroll this machine so it can sync encrypted folders without the passphrase, and review the keys pinned for people you share with.")
                .text_size(px(12.0))
                .text_color(MUTED),
        )
        .child(when(
            move || e2ee.get() != "unlocked",
            || {
                text("Unlock encryption above first — approving a device needs your master key.")
                    .text_size(px(12.0))
                    .text_color(DANGER)
            },
        ))
        .child(field(
            "Device name",
            text_input(device_name, "e.g. this laptop"),
        ))
        .child(
            view()
                .flex_row()
                .gap(px(8.0))
                .child(button("Start enrollment", ButtonKind::Primary, false, move || {
                    let server = start_server.clone();
                    let username = start_username.clone();
                    let name = device_name.get_untracked();
                    if name.trim().is_empty() {
                        store::error("Enter a device name");
                        return;
                    }
                    spawn_detached(async move {
                        match store::enroll_device(server, username, name).await {
                            Ok(view) => {
                                let _ = enroll_out.try_set(Some(view));
                            }
                            Err(err) => store::error(err),
                        }
                    });
                }))
                .child(button("Refresh", ButtonKind::Ghost, false, move || {
                    let server = refresh_server.clone();
                    let username = refresh_username.clone();
                    spawn_refresh_devices(server, username, pending, pins);
                })),
        )
        .child(when(
            move || enroll_out.get().is_some(),
            move || {
                let finish_server = enroll_server.clone();
                let finish_username = enroll_username.clone();
                view()
                    .flex_col()
                    .gap(px(6.0))
                    .p(px(10.0))
                    .rounded(px(radius::INSET))
                    .bg(SURFACE)
                    .border_1()
                    .border_color(BORDER)
                    .child(
                        text(move || {
                            let details = enroll_out.get().unwrap_or(EnrollmentView {
                                id: 0,
                                name: String::new(),
                                code: String::new(),
                                fingerprint: String::new(),
                            });
                            format!(
                                "Enrollment {} — compare this code on an approving device:",
                                details.id
                            )
                        })
                        .text_size(px(12.0))
                        .text_color(MUTED),
                    )
                    .child(
                        text(move || {
                            enroll_out
                                .get()
                                .map(|details| details.code)
                                .unwrap_or_default()
                        })
                        .text_size(px(13.0))
                        .font_weight(FontWeight::MEDIUM)
                        .font_family("monospace")
                        .text_color(FG)
                        .selectable(true),
                    )
                    .child(
                        text(move || {
                            enroll_out
                                .get()
                                .map(|details| format!("key {}", details.fingerprint))
                                .unwrap_or_default()
                        })
                        .text_size(px(11.5))
                        .font_family("monospace")
                        .text_color(FAINT)
                        .selectable(true),
                    )
                    .child(
                        button("Finish (wait for approval)", ButtonKind::Ghost, false, move || {
                            let server = finish_server.clone();
                            let username = finish_username.clone();
                            spawn_detached(async move {
                                match store::finish_enrollment(server, username).await {
                                    Ok(_) => {
                                        let _ = enroll_out.try_set(None);
                                        if let Some(n) = reload.try_get() { let _ = reload.try_set(n + 1); }
                                        store::okay("This machine is enrolled");
                                    }
                                    Err(err) => store::error(err),
                                }
                            });
                        }),
                    )
                    .into_element()
            },
        ))
        .child(
            text("Pending enrollments")
                .text_size(px(12.0))
                .font_weight(FontWeight::SEMIBOLD)
                .text_color(MUTED),
        )
        .child(dynamic(move || match pending.get() {
            None => muted_text("Loading pending enrollments…").into_element(),
            Some(list) if list.is_empty() => {
                muted_text("No pending enrollments").into_element()
            }
            Some(list) => {
                let server = server.clone();
                let username = username.clone();
                let items = list;
                each(
                    move || items.clone(),
                    |enrollment| enrollment.id,
                    move |enrollment: ReadSignal<EnrollmentView>, _| {
                        pending_row(server.clone(), username.clone(), enrollment, reload)
                    },
                )
                .into_element()
            }
        }))
        .child(
            text("Pinned recipient keys")
                .text_size(px(12.0))
                .font_weight(FontWeight::SEMIBOLD)
                .text_color(MUTED),
        )
        .child(dynamic(move || match pins.get() {
            None => muted_text("Loading pinned keys…").into_element(),
            Some(list) if list.is_empty() => {
                muted_text("No recipient keys pinned yet").into_element()
            }
            Some(list) => {
                let items = list;
                each(move || items.clone(), |pin| pin.member.clone(), |pin, _| {
                let pin = pin.get();
                view()
                    .flex_col()
                    .gap(px(2.0))
                    .p(px(8.0))
                    .rounded(px(radius::INSET))
                    .bg(SURFACE)
                    .border_1()
                    .border_color(BORDER)
                    .child(
                        text(pin.member.clone())
                            .text_size(px(12.5))
                            .font_weight(FontWeight::MEDIUM)
                            .text_color(FG),
                    )
                    .child(
                        text(pin.fingerprint)
                            .text_size(px(11.0))
                            .font_family("monospace")
                            .text_color(FAINT)
                            .selectable(true),
                    )
                    .into_element()
                })
                .into_element()
            }
        }))
        .into_element()
}

fn pending_row(
    server: String,
    username: String,
    enrollment: ReadSignal<EnrollmentView>,
    reload: Signal<u32>,
) -> AnyElement {
    let code = signal(String::new());
    let details = enrollment.get_untracked();
    view()
        .flex_col()
        .gap(px(6.0))
        .p(px(10.0))
        .rounded(px(radius::INSET))
        .bg(SURFACE)
        .border_1()
        .border_color(BORDER)
        .child(
            view()
                .flex_row()
                .items_center()
                .gap(px(8.0))
                .child(
                    text(move || enrollment.get().name)
                        .text_size(px(12.5))
                        .font_weight(FontWeight::MEDIUM)
                        .text_color(FG),
                )
                .child(
                    text(move || format!("enrollment {}", enrollment.get().id))
                        .text_size(px(11.5))
                        .text_color(MUTED),
                )
                .child(
                    text(details.code)
                        .text_size(px(11.5))
                        .font_family("monospace")
                        .text_color(FAINT)
                        .selectable(true),
                ),
        )
        .child(
            view()
                .flex_row()
                .items_end()
                .gap(px(8.0))
                .child(field(
                    "Optional: type the code shown on the new device to verify it",
                    text_input(code, "Code from the new device"),
                ))
                .child(button("Approve", ButtonKind::Primary, false, move || {
                    let server = server.clone();
                    let username = username.clone();
                    let id = enrollment.get_untracked().id;
                    let code = code.get_untracked();
                    spawn_detached(async move {
                        match store::approve_device(server, username, id, code).await {
                            Ok(name) => {
                                reload.update(|n| *n += 1);
                                store::okay(format!("Approved {name}"));
                            }
                            Err(err) => store::error(err),
                        }
                    });
                })),
        )
        .into_element()
}

fn pair_card() -> impl IntoElement {
    let server = signal(String::new());
    let username = signal(String::new());
    let device_name = signal(config::device_label());
    let pairing = signal(Option::<auth::PairStart>::None);
    let pair_job = signal(0_u64);
    let status = signal(String::new());
    let error = signal(Option::<String>::None);
    let busy = signal(false);
    let completing = signal(false);
    let start = move || {
        if busy.get_untracked() || pairing.get_untracked().is_some() {
            return;
        }
        let server_value = server.get_untracked();
        let username_value = username.get_untracked().trim().to_string();
        let device_value = device_name.get_untracked().trim().to_string();
        if let Err(message) = config::validate_server_url(&server_value) {
            error.set(Some(message));
            return;
        }
        if username_value.is_empty() {
            error.set(Some("Username is required".to_string()));
            return;
        }
        let normalized = config::normalize_server(&server_value);
        error.set(None);
        completing.set(false);
        busy.set(true);
        status.set("Starting browser pairing…".to_string());
        spawn_detached(async move {
            match auth::start_pairing(&normalized, &username_value, &device_value).await {
                Ok(started) => {
                    busy.set(false);
                    let link = format!(
                        "{}{}",
                        normalized.trim_end_matches('/'),
                        started.verification_uri
                    );
                    drop(open_url(link));
                    pairing.set(Some(started.clone()));
                    status.set(format!(
                        "Waiting for approval in your browser. Code: {}",
                        started.user_code
                    ));
                    let job = pair_job.get_untracked().wrapping_add(1);
                    pair_job.set(job);
                    let poll_server = normalized.clone();
                    let device_code = started.device_code.clone();
                    let polls = (started.expires_in_secs / 2).max(15);
                    spawn_detached(async move {
                        for _ in 0..polls {
                            timer(Duration::from_secs(2)).await;
                            if pair_job.get_untracked() != job || pairing.get_untracked().is_none()
                            {
                                return;
                            }
                            let poll = auth::poll_pairing(&poll_server, &device_code).await;
                            // Cancel or a newer pairing may have happened while
                            // the poll request was in flight.
                            if pair_job.get_untracked() != job || pairing.get_untracked().is_none()
                            {
                                return;
                            }
                            match poll {
                                Ok(auth::PairPoll::Pending) => continue,
                                Ok(auth::PairPoll::Approved {
                                    token,
                                    username: paired_user,
                                }) => {
                                    let name = if paired_user.is_empty() {
                                        username_value.clone()
                                    } else {
                                        paired_user
                                    };
                                    completing.set(true);
                                    status.set("Completing pairing…".to_string());
                                    let result = store::complete_pairing(
                                        poll_server.clone(),
                                        name.clone(),
                                        token,
                                    )
                                    .await;
                                    completing.set(false);
                                    if pair_job.get_untracked() != job
                                        || pairing.get_untracked().is_none()
                                    {
                                        return;
                                    }
                                    match result {
                                        Ok(()) => {
                                            pair_job.update(|value| *value = value.wrapping_add(1));
                                            pairing.set(None);
                                            status.set(format!("Paired {name}"));
                                            busy.set(false);
                                            store::okay(format!("Paired {name}"));
                                        }
                                        Err(message) => {
                                            pair_job.update(|value| *value = value.wrapping_add(1));
                                            pairing.set(None);
                                            status.set(String::new());
                                            error.set(Some(message));
                                            busy.set(false);
                                        }
                                    }
                                    return;
                                }
                                Ok(auth::PairPoll::Expired) => {
                                    pair_job.update(|value| *value = value.wrapping_add(1));
                                    pairing.set(None);
                                    status.set(String::new());
                                    error.set(Some(
                                        "The pairing code expired. Start pairing again."
                                            .to_string(),
                                    ));
                                    busy.set(false);
                                    return;
                                }
                                Err(message) => {
                                    pair_job.update(|value| *value = value.wrapping_add(1));
                                    pairing.set(None);
                                    status.set(String::new());
                                    error.set(Some(message));
                                    busy.set(false);
                                    return;
                                }
                            }
                        }
                        if pair_job.get_untracked() == job && pairing.get_untracked().is_some() {
                            pair_job.update(|value| *value = value.wrapping_add(1));
                            pairing.set(None);
                            status.set(String::new());
                            error.set(Some("Pairing timed out. Start pairing again.".to_string()));
                            busy.set(false);
                        }
                    });
                }
                Err(message) => {
                    busy.set(false);
                    status.set(String::new());
                    error.set(Some(message));
                }
            }
        });
    };
    let cancel = move || {
        if completing.get_untracked() {
            return;
        }
        pair_job.update(|value| *value = value.wrapping_add(1));
        pairing.set(None);
        status.set(String::new());
        busy.set(false);
    };
    card()
        .child(section_header(
            "Pair with browser",
            "For devices or passkey-only accounts: approve a short code in a signed-in browser and this app receives its own scoped app password.",
        ))
        .child(
            view()
                .flex_row()
                .items_end()
                .gap(px(8.0))
                .flex_wrap()
                .child(field(
                    "Server URL",
                    text_input(server, "https://cloud.example.com"),
                ))
                .child(field("Username", text_input(username, "alice")))
                .child(field(
                    "Device name",
                    text_input(device_name, "Kolimi Desktop on this device"),
                ))
                .child(button(
                    "Start browser pairing",
                    ButtonKind::Primary,
                    move || busy.get() || pairing.with(|pairing| pairing.is_some()),
                    start,
                )),
        )
        .child(when(
            move || pairing.get().is_some(),
            move || {
                let info = pairing.get().unwrap_or(auth::PairStart {
                    device_code: String::new(),
                    user_code: String::new(),
                    verification_uri: String::new(),
                    expires_in_secs: 0,
                });
                let open_link = format!(
                    "{}{}",
                    config::normalize_server(&server.get_untracked()),
                    info.verification_uri
                );
                view()
                    .flex_col()
                    .gap(px(8.0))
                    .p(px(12.0))
                    .rounded(px(radius::INSET))
                    .bg(WARN_SOFT)
                    .border_1()
                    .border_color(BORDER)
                    .child(
                        text("APPROVAL CODE")
                            .text_size(px(type_size::MICRO))
                            .font_weight(FontWeight::SEMIBOLD)
                            .text_color(WARN),
                    )
                    .child(
                        text(info.user_code.clone())
                            .text_size(px(22.0))
                            .font_family("monospace")
                            .font_weight(FontWeight::BOLD)
                            .text_color(FG)
                            .selectable(true),
                    )
                    .child(
                        text("Approve this code in Kolimi in your browser. The browser should open automatically; if it does not, open this URL manually:")
                            .text_size(px(type_size::SMALL))
                            .text_color(MUTED),
                    )
                    .child(
                        text(open_link.clone())
                            .text_size(px(type_size::SMALL))
                            .font_family("monospace")
                            .text_color(FG)
                            .selectable(true),
                    )
                    .child(
                        view()
                            .flex_row()
                            .gap(px(8.0))
                            .flex_wrap()
                            .child(button("Open browser again", ButtonKind::Secondary, false, move || {
                                drop(open_url(open_link.clone()));
                            }))
                            .child(button("Cancel pairing", ButtonKind::Ghost, completing, cancel)),
                    )
            },
        ))
        .child(when(
            move || !status.get().is_empty(),
            move || {
                text(move || status.get())
                    .text_size(px(type_size::SMALL))
                    .text_color(MUTED)
            },
        ))
        .child(when(
            move || error.get().is_some(),
            move || {
                view().child(notice(Tone::Danger, move || {
                    SharedString::from(error.get().unwrap_or_default())
                }))
            },
        ))
}

fn invite_card() -> impl IntoElement {
    let server = signal(store::settings().with_untracked(|s| {
        s.accounts
            .first()
            .map(|a| a.server.clone())
            .unwrap_or_default()
    }));
    let invite = signal(String::new());
    let password = signal(String::new());
    let busy = signal(false);
    let error = signal(Option::<String>::None);
    let accepted = signal(Option::<String>::None);
    let submit = move || {
        if busy.get_untracked() {
            return;
        }
        let server_value = server.get_untracked();
        let invite_value = invite.get_untracked();
        let password_value = password.get_untracked();
        if server_value.trim().is_empty() {
            error.set(Some("Server URL is required".to_string()));
            return;
        }
        if let Err(message) = config::validate_server_url(&server_value) {
            error.set(Some(message));
            return;
        }
        if invite_value.trim().is_empty() {
            error.set(Some("Paste the invite link or token".to_string()));
            return;
        }
        if password_value.chars().count() < 10 {
            error.set(Some("Password must be at least 10 characters".to_string()));
            return;
        }
        busy.set(true);
        error.set(None);
        accepted.set(None);
        spawn_detached(async move {
            match auth::accept_invite(&server_value, &invite_value, &password_value).await {
                Ok(result) => {
                    busy.set(false);
                    password.set(String::new());
                    invite.set(String::new());
                    accepted.set(Some(format!(
                        "Account “{}” is ready. Sign in above with your new password; two-factor setup is required at first sign-in.",
                        result.username
                    )));
                    store::okay(format!("Invite accepted for {}", result.username));
                }
                Err(message) => {
                    busy.set(false);
                    error.set(Some(message));
                }
            }
        });
    };
    card()
        .child(section_header(
            "Accept an invite",
            "Have an invite link from a server administrator? Set your password here, then sign in above.",
        ))
        .child(
            view()
                .flex_row()
                .items_end()
                .gap(px(8.0))
                .flex_wrap()
                .child(field(
                    "Server URL",
                    text_input(server, "https://cloud.example.com"),
                ))
                .child(field(
                    "Invite link or token",
                    text_input(invite, "https://server/invite#token=…"),
                ))
                .child(field(
                    "Choose a password",
                    text_input(password, "At least 10 characters").masked(true),
                ))
                .child(button(
                    "Accept invite",
                    ButtonKind::Primary,
                    busy,
                    submit,
                )),
        )
        .child(when(
            move || error.get().is_some(),
            move || {
                view().child(notice(Tone::Danger, move || {
                    SharedString::from(error.get().unwrap_or_default())
                }))
            },
        ))
        .child(when(
            move || accepted.get().is_some(),
            move || {
                view().child(notice(Tone::Ok, move || {
                    SharedString::from(accepted.get().unwrap_or_default())
                }))
            },
        ))
}

fn add_account_card() -> impl IntoElement {
    let server = signal(String::new());
    let username = signal(String::new());
    let password = signal(String::new());
    let code = signal(String::new());
    let busy = signal(false);

    let submit = {
        move || {
            if busy.get_untracked() {
                return;
            }
            let server_value = server.get_untracked();
            let username_value = username.get_untracked();
            let password_value = password.get_untracked();
            let code_value = code.get_untracked();
            if server_value.trim().is_empty() || username_value.trim().is_empty() {
                store::error("server and username are required");
                return;
            }
            if password_value.is_empty() {
                store::error("Enter your password or app password");
                return;
            }
            busy.set(true);
            store::toast("Signing in…", false);
            spawn_detached(async move {
                let result = store::sign_in(
                    server_value,
                    username_value.clone(),
                    password_value,
                    Some(code_value),
                )
                .await;
                busy.set(false);
                match result {
                    Ok(true) => store::error(format!(
                        "Enter the two-factor or recovery code for {username_value}"
                    )),
                    Ok(false) => {
                        password.set(String::new());
                        code.set(String::new());
                        store::okay(format!("Signed in to {username_value}"));
                    }
                    Err(err) => store::error(err),
                }
            });
        }
    };

    card()
        .child(
            view()
                .flex_col()
                .gap(px(2.0))
                .child(
                    text("Add account")
                        .text_size(px(15.0))
                        .font_weight(FontWeight::BOLD)
                        .text_color(FG),
                )
                .child(
                    text("Connect another Kolimi server")
                        .text_size(px(12.0))
                        .text_color(MUTED),
                ),
        )
        .child(
            view()
                .flex_row()
                .items_center()
                .gap(px(space::SM))
                .flex_wrap()
                .child(badge("Password + TOTP", Tone::Accent))
                .child(badge("App password", Tone::Neutral))
                .child(badge("Keychain storage", Tone::Ok)),
        )
        .child(
            view()
                .flex_row()
                .items_end()
                .gap(px(8.0))
                .child(field(
                    "Server URL",
                    text_input(server, "https://cloud.example.com"),
                ))
                .child(field(
                    "Username",
                    text_input(username, "alice"),
                )),
        )
        .child(
            view()
                .flex_row()
                .items_end()
                .gap(px(8.0))
                .child(field(
                    "Password or app password",
                    text_input(password, "Password or app password").masked(true),
                ))
                .child(field(
                    "Two-factor / recovery code (if enabled)",
                    text_input(code, "Code"),
                ))
                .child(button("Sign in", ButtonKind::Primary, busy, submit)),
        )
        .child(
            text("Background sync keeps running when the window is closed. Enter a current code if your account has two-factor authentication. Passkey-only accounts can paste an app password created in the browser app.")
                .text_size(px(12.0))
                .text_color(MUTED),
        )
}

fn settings_card() -> impl IntoElement {
    let autostart = signal(store::settings().with_untracked(|s| s.autostart));
    effect(move || {
        let current = store::settings().with(|s| s.autostart);
        if autostart.get_untracked() != current {
            autostart.set(current);
        }
    });
    card().child(
        view()
            .flex_row()
            .items_center()
            .justify_between()
            .gap(px(12.0))
            .child(
                view()
                    .flex_col()
                    .gap(px(2.0))
                    .flex_1()
                    .child(
                        text("Start Kolimi on login")
                            .text_size(px(13.0))
                            .font_weight(FontWeight::MEDIUM)
                            .text_color(FG),
                    )
                    .child(
                        text("Keeps your folders synced in the background.")
                            .text_size(px(11.5))
                            .text_color(MUTED),
                    ),
            )
            .child(toggle(autostart, "Start Kolimi on login", move |enabled| {
                match store::set_autostart_enabled(enabled) {
                    Ok(()) => store::okay(if enabled {
                        "Kolimi will start on login"
                    } else {
                        "Kolimi will not start on login"
                    }),
                    Err(err) => {
                        autostart.set(!enabled);
                        store::error(err);
                    }
                }
            })),
    )
}

/// The Accounts & Sync window, declared by the app root.
pub fn window() -> nsh_core::element::desktop::Window {
    let mut attributes = nsh_core::desktop::WindowAttributes::default();
    attributes.min_size = Some(Some(size(px(540.0), px(560.0))));
    attributes.smooth_wheel = Some(true);
    app_window()
        .id("settings")
        .title("Kolimi — Accounts & Sync")
        .default_size(size(px(680.0), px(740.0)))
        .attributes(attributes)
        .open(store::settings_open())
        .on_open_change(|change| {
            if !change.open {
                store::settings_open().set(false);
                store::clear_settings_window();
            }
        })
        .content(|| {
            store::register_settings_window();
            screen()
        })
}
