//! Android mobile shell: top bar, tabbed content, full-screen pages and
//! bottom navigation.

use nsh_base::{alert_dialog, button as base_button};
use nsh_core::prelude::*;

use kolimi_nsh_ui::kit::prelude::*;

use super::{files, notice_bar, pages, transfers};
use crate::store::files::{self as files_store, OpenPage};
use crate::store::recent::{self, RecentEntry};
use crate::store::{self, Section};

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
            OpenPage::None => match section.with(|state| state.section) {
                Section::Files => files::screen().into_element(),
                Section::Shared => shared_screen().into_element(),
                Section::Recent => recent_screen().into_element(),
                Section::Settings => settings_screen().into_element(),
            },
        }))
}

fn shared_screen() -> impl IntoElement {
    scroll().flex_1().child(
        view()
            .p(px(space::LG))
            .gap(px(space::LG))
            .child(notice_bar())
            .child(
                card()
                    .gap(px(space::SM))
                    .child(section_header(
                        "Shared",
                        "Received shares, owned shares and public links will appear here in Phase A4.",
                    ))
                    .child(muted_text("Coming in a later Android phase.")),
            ),
    )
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
