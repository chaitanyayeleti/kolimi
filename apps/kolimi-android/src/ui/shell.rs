//! Android mobile shell: top bar, tabbed content and bottom navigation.

use nsh_core::prelude::*;

use kolimi_nsh_ui::kit::prelude::*;

use crate::store::{self, Section};

pub fn screen() -> impl IntoElement {
    view().flex_1().bg(BACKGROUND).text_color(FG).child(
        view()
            .flex_col()
            .flex_1()
            .child(top_bar())
            .child(content())
            .child(bottom_nav()),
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
    let section = store::ui_state();
    view()
        .flex_col()
        .flex_1()
        .child(
            when(
                move || section.with(|state| state.section) == Section::Files,
                files_screen,
            )
            .otherwise(|| view()),
        )
        .child(
            when(
                move || section.with(|state| state.section) == Section::Shared,
                shared_screen,
            )
            .otherwise(|| view()),
        )
        .child(
            when(
                move || section.with(|state| state.section) == Section::Recent,
                recent_screen,
            )
            .otherwise(|| view()),
        )
        .child(
            when(
                move || section.with(|state| state.section) == Section::Settings,
                settings_screen,
            )
            .otherwise(|| view()),
        )
}

fn muted_card(title: &'static str, body: &'static str) -> impl IntoElement {
    card()
        .gap(px(space::SM))
        .child(section_header(title, body))
        .child(muted_text("Coming in a later Android phase."))
}

fn shared_screen() -> impl IntoElement {
    scroll()
        .flex_1()
        .child(view().p(px(space::LG)).gap(px(space::LG)).child(muted_card(
            "Shared",
            "Received shares, owned shares and public links will appear here in Phase A4.",
        )))
}

fn recent_screen() -> impl IntoElement {
    scroll()
        .flex_1()
        .child(view().p(px(space::LG)).gap(px(space::LG)).child(muted_card(
            "Recent",
            "Recent activity and transfers will appear here in Phase A3.",
        )))
}

fn files_screen() -> impl IntoElement {
    let files = store::files_state();
    let loading = move || files.with(|state| state.loading);
    view()
        .flex_col()
        .flex_1()
        .child(
            view()
                .px(px(space::LG))
                .py(px(space::SM))
                .flex_row()
                .items_center()
                .gap(px(space::SM))
                .child(button(
                    "Up",
                    ButtonKind::Ghost,
                    move || files.with(|state| state.path.is_empty() || state.path == "/"),
                    crate::store::parent_folder,
                ))
                .child(
                    text(move || {
                        let path = files.with(|state| state.path.clone());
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
                .child(button(
                    "Refresh",
                    ButtonKind::Ghost,
                    loading,
                    crate::store::refresh_files,
                )),
        )
        .child(
            scroll().flex_1().child(
                view()
                    .px(px(space::LG))
                    .pb(px(space::LG))
                    .gap(px(space::SM))
                    .child(notice_bar())
                    .child(when(
                        move || files.with(|state| state.loading && !state.loaded),
                        || card().child(muted_text("Loading files…")),
                    ))
                    .child(when(
                        move || files.with(|state| !state.error.is_empty()),
                        move || {
                            card().child(notice(
                                Tone::Danger,
                                files.with(|state| state.error.clone()),
                            ))
                        },
                    ))
                    .child(when(
                        move || {
                            files.with(|state| {
                                state.loaded && state.entries.is_empty() && state.error.is_empty()
                            })
                        },
                        || card().child(muted_text("This folder is empty.")),
                    ))
                    .child(dynamic(move || {
                        view().flex_col().gap(px(space::SM)).children(
                            files
                                .with(|state| state.entries.clone())
                                .into_iter()
                                .map(|entry| {
                                    let is_dir = entry.kind == "dir";
                                    let path = entry.path.clone();
                                    let name = entry.name.clone();
                                    let detail = if is_dir {
                                        "Folder".to_string()
                                    } else {
                                        format!("{} · {} bytes", entry.kind, entry.size)
                                    };
                                    let badge = entry.encrypted;
                                    view()
                                        .flex_row()
                                        .items_center()
                                        .gap(px(space::SM))
                                        .p(px(space::MD))
                                        .rounded(px(radius::CONTROL))
                                        .bg(SURFACE)
                                        .border_1()
                                        .border_color(BORDER)
                                        .role(AccessibilityRole::Button)
                                        .accessibility_label(format!("Open {name}"))
                                        .on_press(move || {
                                            if is_dir {
                                                crate::store::load_files(path.clone());
                                            }
                                        })
                                        .child(
                                            icon(
                                                if is_dir { Icon::Folder } else { Icon::File },
                                                20.0,
                                            )
                                            .text_color(if is_dir { ACCENT } else { MUTED }),
                                        )
                                        .child(
                                            view()
                                                .flex_col()
                                                .flex_1()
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
                                                        .text_color(MUTED),
                                                ),
                                        )
                                        .when(badge, |v| {
                                            v.child(badge_component("Encrypted", Tone::Accent))
                                        })
                                }),
                        )
                    })),
            ),
        )
}

fn badge_component(label: &'static str, tone: Tone) -> impl IntoElement {
    badge(label, tone)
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
                                        active.0.as_ref()
                                            == Some(&(
                                                account.server.clone(),
                                                account.username.clone(),
                                            ))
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
                                                    crate::store::switch_account(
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
                                        .when(is_active, |v| v.child(badge("Active", Tone::Ok)))
                                        .child(button("Sign out", ButtonKind::Ghost, false, {
                                            let server = server.clone();
                                            let username = username.clone();
                                            move || {
                                                crate::store::sign_out(
                                                    server.clone(),
                                                    username.clone(),
                                                )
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
                        "End-to-end encryption",
                        "Vault unlock, enrollment and MLS sharing arrive in Phase A4.",
                    ))
                    .child(badge("Not set up yet", Tone::Neutral))
                    .child(muted_text(
                        "App passwords and account secrets are stored in Android Keystore.",
                    )),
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
                .accessibility_label(label)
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
