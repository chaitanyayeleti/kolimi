//! Android onboarding: password + TOTP sign-in, pasted app password and
//! browser-assisted pairing.

use nsh_core::prelude::*;

use kolimi_nsh_ui::kit::prelude::*;

use super::notice_bar;
use crate::store;

pub fn screen() -> impl IntoElement {
    let mode = signal(0_u8);
    let server = signal(String::new());
    let username = signal(String::new());
    let password = signal(String::new());
    let code = signal(String::new());
    let app_password = signal(String::new());
    let ui = store::ui_state();

    let busy = move || ui.with(|state| state.busy);
    let server_value = move || server.get_untracked().trim().to_string();
    let username_value = move || username.get_untracked().trim().to_string();

    view()
        .flex_1()
        .bg(BACKGROUND)
        .child(
            scroll().flex_1().child(
                view()
                    .w_full()
                    .pt_safe_area_plus(px(space::XL))
                    .pb_safe_area_plus(px(space::XL))
                    .px(px(space::LG))
                    .flex_col()
                    .gap(px(space::LG))
                    .child(
                        view()
                            .flex_row()
                            .items_center()
                            .gap(px(space::MD))
                            .child(brand_mark(46.0))
                            .child(
                                view()
                                    .flex_col()
                                    .gap(px(2.0))
                                    .child(
                                        text("Kolimi")
                                            .text_size(px(type_size::TITLE))
                                            .font_weight(FontWeight::BOLD)
                                            .text_color(FG),
                                    )
                                    .child(muted_text("Connect your self-hosted server")),
                            ),
                    )
                    .child(notice_bar())
                    .child(
                        card()
                            .gap(px(space::MD))
                            .child(
                                view()
                                    .flex_row()
                                    .gap(px(space::XS))
                                    .child(button(
                                        "Password",
                                        if mode.get() == 0 {
                                            ButtonKind::Primary
                                        } else {
                                            ButtonKind::Ghost
                                        },
                                        false,
                                        move || mode.set(0),
                                    ))
                                    .child(button(
                                        "App password",
                                        if mode.get() == 1 {
                                            ButtonKind::Primary
                                        } else {
                                            ButtonKind::Ghost
                                        },
                                        false,
                                        move || mode.set(1),
                                    ))
                                    .child(button(
                                        "Browser pairing",
                                        if mode.get() == 2 {
                                            ButtonKind::Primary
                                        } else {
                                            ButtonKind::Ghost
                                        },
                                        false,
                                        move || mode.set(2),
                                    )),
                            )
                            .child(field(
                                "Server URL",
                                text_input(server, "https://cloud.example.com"),
                            ))
                            .child(field("Username", text_input(username, "alice")))
                            .child(when(
                                move || mode.get() == 0,
                                move || {
                                    view()
                                        .flex_col()
                                        .gap(px(space::MD))
                                        .child(field(
                                            "Password",
                                            text_input(password, "Account password").masked(true),
                                        ))
                                        .child(field(
                                            "Two-factor or recovery code (if enabled)",
                                            text_input(code, "123456 or recovery code"),
                                        ))
                                        .child(button(
                                            "Sign in",
                                            ButtonKind::Primary,
                                            busy,
                                            move || {
                                                store::sign_in(
                                                    server_value(),
                                                    username_value(),
                                                    password.get_untracked(),
                                                    code.get_untracked(),
                                                );
                                            },
                                        ))
                                },
                            ))
                            .child(when(
                                move || mode.get() == 1,
                                move || {
                                    view()
                                        .flex_col()
                                        .gap(px(space::MD))
                                        .child(
                                            muted_text("Paste a scoped app password created in Settings → Passkeys / App passwords."),
                                        )
                                        .child(field(
                                            "App password",
                                            text_input(app_password, "kolimi_…").masked(true),
                                        ))
                                        .child(button(
                                            "Add account",
                                            ButtonKind::Primary,
                                            busy,
                                            move || {
                                                store::sign_in_with_app_password(
                                                    server_value(),
                                                    username_value(),
                                                    app_password.get_untracked(),
                                                );
                                            },
                                        ))
                                },
                            ))
                            .child(when(move || mode.get() == 2, move || {
                                    view()
                                        .flex_col()
                                        .gap(px(space::MD))
                                        .child(muted_text(
                                            "Approve this device in your browser; the app password is delivered without typing it here.",
                                        ))
                                        .child(button(
                                            "Pair with browser",
                                            ButtonKind::Primary,
                                            move || busy() || ui.with(|state| state.pairing.is_some()),
                                            move || {
                                                store::start_pairing(server_value(), username_value());
                                            },
                                        ))
                                        .child(when(
                                            move || ui.with(|state| state.pairing.is_some()),
                                            move || {
                                                let pairing = ui.with(|state| state.pairing.clone());
                                                let code = pairing
                                                    .as_ref()
                                                    .map(|pairing| pairing.user_code.clone())
                                                    .unwrap_or_default();
                                                view()
                                                    .flex_col()
                                                    .gap(px(space::SM))
                                                    .p(px(space::MD))
                                                    .rounded(px(radius::CONTROL))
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
                                                        text(code)
                                                            .text_size(px(type_size::TITLE))
                                                            .font_weight(FontWeight::BOLD)
                                                            .text_color(FG)
                                                            .selectable(true),
                                                    )
                                                    .child(
                                                        muted_text("Approve this code in Kolimi in your browser. The browser should open automatically."),
                                                    )
                                                    .child(button(
                                                        "Cancel",
                                                        ButtonKind::Ghost,
                                                        false,
                                                        move || store::cancel_pairing(),
                                                    ))
                                            },
                                        ))
                                }),
                            ),
                    )
                    .child(
                        card()
                            .gap(px(space::XS))
                            .child(
                                text("Native Rust on Native Shell")
                                    .text_size(px(type_size::SMALL))
                                    .text_color(FG),
                            )
                            .child(
                                muted_text("No WebView, no Google Play Services. Secrets are sealed with Android Keystore."),
                            ),
                    ),
            ),
        )
}
