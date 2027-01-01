//! Native Account Security window: sessions, app passwords, TOTP and password.

use std::sync::atomic::{AtomicU64, Ordering};

use nsh_base::alert_dialog;
use nsh_core::element::desktop::{Window, window as app_window};
use nsh_core::prelude::*;

use crate::api_session::{
    AppPasswordInfo, CreatedAppPassword, MeInfo, PasskeyInfo, SessionClient, SessionInfo,
    TotpBegin, TotpStatus,
};
use crate::auth::{self, SessionLogin};
use crate::config::relative_time;
use crate::store;
use crate::ui::kit::prelude::*;
use crate::ui::toast;

/// Runs a task owned by the app rather than the calling task or view, so
/// nested refreshes survive after the triggering action finishes.
fn spawn_bg(future: impl std::future::Future<Output = ()> + 'static) {
    crate::ui::spawn_detached(future);
}

/// Incremented whenever the security window is closed, locked, retargeted or
/// a new unlock attempt starts. Async work captures it and discards results
/// that no longer belong to the current window/session.
static SECURITY_GENERATION: AtomicU64 = AtomicU64::new(1);

fn current_security_generation() -> u64 {
    SECURITY_GENERATION.load(Ordering::SeqCst)
}

fn bump_security_generation() -> u64 {
    SECURITY_GENERATION
        .fetch_add(1, Ordering::SeqCst)
        .wrapping_add(1)
}

fn update_security_state(generation: u64, f: impl FnOnce(&mut SecurityState)) -> bool {
    if current_security_generation() != generation {
        return false;
    }
    security_state().update(f);
    true
}

#[derive(Clone, Default, PartialEq)]
struct SecurityState {
    server: String,
    username: String,
    token: Option<String>,
    me: Option<MeInfo>,
    sessions: Option<Vec<SessionInfo>>,
    app_passwords: Option<Vec<AppPasswordInfo>>,
    passkeys: Option<Vec<PasskeyInfo>>,
    totp: Option<TotpStatus>,
    loading: bool,
    error: Option<String>,
    created_app_password: Option<CreatedAppPassword>,
    totp_setup: Option<TotpBegin>,
    recovery_codes: Option<Vec<String>>,
}

fn security_state() -> Signal<SecurityState> {
    global::<SecurityState>()
}

/// The Account Security window, declared by the app root.
pub fn window() -> Window {
    let mut attributes = nsh_core::desktop::WindowAttributes::default();
    attributes.min_size = Some(Some(size(px(560.0), px(520.0))));
    attributes.smooth_wheel = Some(true);
    app_window()
        .id("security")
        .title("Kolimi — Account security")
        .default_size(size(px(760.0), px(800.0)))
        .attributes(attributes)
        .open(store::security_open())
        .on_open_change(|change| {
            if !change.open {
                store::security_open().set(false);
                store::clear_security_window();
                on_closed();
            }
        })
        .content(|| {
            store::register_security_window();
            screen()
        })
}

fn sync_target() {
    let target = store::security_target().get_untracked();
    let state = security_state().get_untracked();
    if state.server != target.server || state.username != target.username {
        bump_security_generation();
        if let Some(token) = state.token {
            let server = state.server.clone();
            spawn_bg(async move {
                auth::revoke_session(&server, &token).await;
            });
        }
        security_state().set(SecurityState {
            server: target.server,
            username: target.username,
            ..Default::default()
        });
    }
}

fn close_window() {
    store::security_open().set(false);
    on_closed();
}

fn on_closed() {
    bump_security_generation();
    let state = security_state().get_untracked();
    if let Some(token) = state.token {
        let server = state.server.clone();
        spawn_bg(async move {
            auth::revoke_session(&server, &token).await;
        });
    }
    let target = store::security_target().get_untracked();
    security_state().set(SecurityState {
        server: target.server,
        username: target.username,
        ..Default::default()
    });
}

/// The Account Security window content.
pub fn screen() -> impl IntoElement {
    effect(move || {
        let _ = store::security_target().get();
        sync_target();
    });
    view()
        .relative()
        .flex_col()
        .flex_1()
        .h_full()
        .bg(BACKGROUND)
        .text_color(FG)
        .child(topbar())
        .child(
            scroll().flex_1().child(
                view()
                    .w_full()
                    .max_w(px(780.0))
                    .self_center()
                    .px(px(24.0))
                    .py(px(20.0))
                    .flex_col()
                    .gap(px(space::LG))
                    .child(hero())
                    .child(when(
                        move || security_state().with(|s| s.token.is_some()),
                        unlocked_body,
                    ))
                    .child(when(
                        move || security_state().with(|s| s.token.is_none()),
                        unlock_card,
                    )),
            ),
        )
        .child(toast::overlay())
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
                            text("Account security")
                                .text_size(px(11.5))
                                .text_color(MUTED),
                        ),
                ),
        )
        .child(when(
            move || security_state().with(|s| s.token.is_some()),
            || {
                view()
                    .flex_row()
                    .items_center()
                    .gap(px(8.0))
                    .child(button(
                        "Lock session",
                        ButtonKind::Ghost,
                        false,
                        lock_session,
                    ))
                    .child(button("Close", ButtonKind::Secondary, false, close_window))
            },
        ))
}

fn hero() -> impl IntoElement {
    view()
        .flex_col()
        .gap(px(4.0))
        .child(
            text("Account security")
                .text_size(px(24.0))
                .font_weight(FontWeight::BOLD)
                .text_color(FG),
        )
        .child(
            text(move || {
                let state = security_state().get();
                format!("{} @ {}", state.username, state.server)
            })
            .text_size(px(13.0))
            .text_color(MUTED),
        )
}

fn unlock_card() -> impl IntoElement {
    let password = signal(String::new());
    let code = signal(String::new());
    let submit = move || {
        let state = security_state().get_untracked();
        if state.loading || state.token.is_some() {
            return;
        }
        let pass = password.get_untracked();
        let code_value = code.get_untracked();
        if pass.is_empty() {
            security_state().update(|s| {
                s.error = Some("Enter your account password".to_string());
            });
            return;
        }
        let server = state.server.clone();
        let username = state.username.clone();
        if server.is_empty() || username.is_empty() {
            store::error("No account selected");
            return;
        }
        security_state().update(|s| {
            s.loading = true;
            s.error = None;
        });
        spawn_bg(async move {
            unlock_work(server, username, pass, code_value, password, code).await;
        });
    };
    card()
        .gap(px(12.0))
        .child(section_header(
            "Unlock account security",
            "Sign in with your account password to manage sessions, app passwords and two-factor authentication. This creates a temporary session that ends when you lock or close this window.",
        ))
        .child(
            view()
                .flex_col()
                .gap(px(10.0))
                .child(field(
                    "Account password",
                    text_input(password, "Account password").masked(true),
                ))
                .child(field(
                    "Two-factor / recovery code (if enabled)",
                    text_input(code, "6-digit or recovery code"),
                )),
        )
        .child(when(
            move || security_state().with(|s| s.error.is_some()),
            || {
                view().child(notice(Tone::Danger, move || {
                    SharedString::from(
                        security_state()
                            .with(|s| s.error.clone())
                            .unwrap_or_default(),
                    )
                }))
            },
        ))
        .child(
            view()
                .flex_row()
                .items_center()
                .justify_between()
                .gap(px(12.0))
                .child(
                    text("Passkey-only accounts manage passkeys in the browser app.")
                        .text_size(px(type_size::MICRO))
                        .text_color(FAINT),
                )
                .child(button(
                    "Unlock security",
                    ButtonKind::Primary,
                    move || security_state().with(|s| s.loading),
                    submit,
                )),
        )
}

async fn unlock_work(
    server: String,
    username: String,
    password: String,
    code: String,
    password_signal: Signal<String>,
    code_signal: Signal<String>,
) {
    let generation = bump_security_generation();
    let login = auth::session_login(&server, &username, &password, &code).await;
    if current_security_generation() != generation {
        if let Ok(SessionLogin::Success { token, .. }) = login {
            auth::revoke_session(&server, &token).await;
        }
        return;
    }
    match login {
        Ok(SessionLogin::Success { token, .. }) => {
            password_signal.set(String::new());
            code_signal.set(String::new());
            let fetched = fetch_security_data(server.clone(), token.clone()).await;
            if current_security_generation() != generation {
                auth::revoke_session(&server, &token).await;
                return;
            }
            match fetched {
                Ok((me, sessions, app_passwords, passkeys, totp)) => {
                    let mut accepted = false;
                    accepted = update_security_state(generation, |s| {
                        if s.server == server && s.username == username {
                            s.token = Some(token.clone());
                            s.me = Some(me);
                            s.sessions = Some(sessions);
                            s.app_passwords = Some(app_passwords);
                            s.passkeys = Some(passkeys);
                            s.totp = Some(totp);
                            s.loading = false;
                            s.error = None;
                            accepted = true;
                        }
                    }) && accepted;
                    if !accepted {
                        auth::revoke_session(&server, &token).await;
                    }
                }
                Err(error) => {
                    auth::revoke_session(&server, &token).await;
                    let _ = update_security_state(generation, |s| {
                        if s.server == server && s.username == username {
                            s.loading = false;
                            s.error = Some(error);
                        }
                    });
                }
            }
        }
        Ok(SessionLogin::TotpRequired) => {
            let _ = update_security_state(generation, |s| {
                if s.server == server && s.username == username {
                    s.loading = false;
                    s.error = Some(format!(
                        "Enter the two-factor or recovery code for {username}"
                    ));
                }
            });
        }
        Ok(SessionLogin::MfaSetupRequired) => {
            let _ = update_security_state(generation, |s| {
                if s.server == server && s.username == username {
                    s.loading = false;
                    s.error =
                        Some("Finish two-factor or passkey setup in the browser app first.".into());
                }
            });
        }
        Err(error) => {
            let _ = update_security_state(generation, |s| {
                if s.server == server && s.username == username {
                    s.loading = false;
                    s.error = Some(error);
                }
            });
        }
    }
}

async fn fetch_security_data(
    server: String,
    token: String,
) -> Result<
    (
        MeInfo,
        Vec<SessionInfo>,
        Vec<AppPasswordInfo>,
        Vec<PasskeyInfo>,
        TotpStatus,
    ),
    String,
> {
    let client = SessionClient::new(&server, &token).map_err(|error| error.to_string())?;
    let me = client.me().await.map_err(|error| error.to_string())?;
    let sessions = client.sessions().await.map_err(|error| error.to_string())?;
    let app_passwords = client
        .app_passwords()
        .await
        .map_err(|error| error.to_string())?;
    let passkeys = client.passkeys().await.map_err(|error| error.to_string())?;
    let totp = client
        .totp_status()
        .await
        .map_err(|error| error.to_string())?;
    Ok((me, sessions, app_passwords, passkeys, totp))
}

fn session_client() -> Result<SessionClient, String> {
    let state = security_state().get_untracked();
    let token = state
        .token
        .ok_or_else(|| "security session is locked".to_string())?;
    SessionClient::new(&state.server, &token).map_err(|error| error.to_string())
}

fn lock_session() {
    bump_security_generation();
    let state = security_state().get_untracked();
    let Some(token) = state.token.clone() else {
        return;
    };
    let server = state.server.clone();
    spawn_bg(async move {
        auth::revoke_session(&server, &token).await;
    });
    security_state().set(SecurityState {
        server: state.server,
        username: state.username,
        ..Default::default()
    });
    store::okay("Security session locked");
}

fn unlocked_body() -> impl IntoElement {
    view()
        .flex_col()
        .gap(px(space::LG))
        .child(summary_strip())
        .child(when(
            move || security_state().with(|s| s.loading),
            || {
                card().items_center().py(px(26.0)).child(
                    view()
                        .flex_col()
                        .items_center()
                        .gap(px(space::SM))
                        .child(skeleton(220.0, 14.0))
                        .child(skeleton(300.0, 12.0))
                        .child(
                            text("Loading security details…")
                                .text_size(px(type_size::SMALL))
                                .text_color(MUTED),
                        ),
                )
            },
        ))
        .child(when(
            move || !security_state().with(|s| s.loading),
            security_cards,
        ))
}

fn summary_strip() -> impl IntoElement {
    view()
        .flex_row()
        .items_center()
        .gap(px(space::SM))
        .flex_wrap()
        .child(stat_chip(
            "Two-factor",
            move || {
                security_state().with(|s| match &s.totp {
                    Some(totp) if totp.enabled => "Enabled".to_string(),
                    Some(_) => "Off".to_string(),
                    None => "…".to_string(),
                })
            },
            Tone::Accent,
        ))
        .child(stat_chip(
            "Sessions",
            move || {
                security_state().with(|s| {
                    s.sessions
                        .as_ref()
                        .map(|sessions| sessions.len().to_string())
                        .unwrap_or_else(|| "…".to_string())
                })
            },
            Tone::Neutral,
        ))
        .child(stat_chip(
            "App passwords",
            move || {
                security_state().with(|s| {
                    s.app_passwords
                        .as_ref()
                        .map(|passwords| passwords.len().to_string())
                        .unwrap_or_else(|| "…".to_string())
                })
            },
            Tone::Neutral,
        ))
        .child(when(
            move || security_state().with(|s| s.me.as_ref().is_some_and(|me| me.is_admin)),
            || badge("Administrator", Tone::Ok),
        ))
}

fn error_notice(error: Signal<Option<String>>) -> impl IntoElement {
    when(
        move || error.get().is_some(),
        move || {
            notice(Tone::Danger, move || {
                SharedString::from(error.get().unwrap_or_default())
            })
        },
    )
}

fn refresh_sessions() {
    let Ok(client) = session_client() else {
        return;
    };
    let generation = current_security_generation();
    spawn_bg(async move {
        match client.sessions().await {
            Ok(sessions) => {
                update_security_state(generation, |s| s.sessions = Some(sessions));
            }
            Err(error) => {
                update_security_state(generation, |s| s.error = Some(error.to_string()));
            }
        }
    });
}

fn refresh_app_passwords() {
    let Ok(client) = session_client() else {
        return;
    };
    let generation = current_security_generation();
    spawn_bg(async move {
        match client.app_passwords().await {
            Ok(passwords) => {
                update_security_state(generation, |s| s.app_passwords = Some(passwords));
            }
            Err(error) => {
                update_security_state(generation, |s| s.error = Some(error.to_string()));
            }
        }
    });
}

fn refresh_passkeys() {
    let Ok(client) = session_client() else {
        return;
    };
    let generation = current_security_generation();
    spawn_bg(async move {
        match client.passkeys().await {
            Ok(passkeys) => {
                update_security_state(generation, |s| s.passkeys = Some(passkeys));
            }
            Err(error) => {
                update_security_state(generation, |s| s.error = Some(error.to_string()));
            }
        }
    });
}

fn security_cards() -> impl IntoElement {
    view()
        .flex_col()
        .gap(px(space::LG))
        .child(profile_card())
        .child(sessions_card())
        .child(app_passwords_card())
        .child(totp_card())
        .child(passkey_card())
        .child(password_card())
}

fn profile_card() -> impl IntoElement {
    let display_name = signal(
        security_state()
            .with(|s| s.me.as_ref().and_then(|me| me.display_name.clone()))
            .unwrap_or_default(),
    );
    let email = signal(
        security_state()
            .with(|s| s.me.as_ref().and_then(|me| me.email.clone()))
            .unwrap_or_default(),
    );
    let error = signal(Option::<String>::None);
    let busy = signal(false);
    let save = move || {
        if busy.get_untracked() {
            return;
        }
        let Ok(client) = session_client() else {
            return;
        };
        let name_value = display_name.get_untracked();
        let email_value = email.get_untracked();
        if !email_value.trim().is_empty()
            && (!email_value.trim().contains('@')
                || email_value.trim().contains(char::is_whitespace))
        {
            error.set(Some("Enter a valid email address".to_string()));
            return;
        }
        busy.set(true);
        error.set(None);
        let generation = current_security_generation();
        spawn_bg(async move {
            let result = client
                .update_me(Some(&name_value), Some(&email_value))
                .await;
            if current_security_generation() != generation {
                return;
            }
            busy.set(false);
            match result {
                Ok(profile) => {
                    update_security_state(generation, |s| {
                        if let Some(me) = s.me.as_mut() {
                            me.display_name = profile.display_name;
                            me.email = profile.email;
                        }
                    });
                    store::okay("Profile updated");
                }
                Err(error_value) => error.set(Some(error_value.to_string())),
            }
        });
    };
    card()
        .gap(px(12.0))
        .child(section_header(
            "Profile",
            "Optional display name and contact email shown to collaborators. Email is informational only.",
        ))
        .child(error_notice(error))
        .child(
            view()
                .flex_row()
                .items_end()
                .gap(px(8.0))
                .child(field(
                    "Display name",
                    text_input(display_name, "Your name"),
                ))
                .child(field(
                    "Email",
                    text_input(email, "name@example.com"),
                ))
                .child(button("Save profile", ButtonKind::Secondary, busy, save)),
        )
}

fn session_title(session: &SessionInfo) -> String {
    if let Some(label) = session
        .label
        .as_deref()
        .map(str::trim)
        .filter(|label| !label.is_empty())
    {
        return label.to_string();
    }
    if let Some(agent) = session
        .user_agent
        .as_deref()
        .map(str::trim)
        .filter(|agent| !agent.is_empty())
    {
        return agent.chars().take(56).collect();
    }
    "Unknown client".to_string()
}

fn session_meta(session: &SessionInfo) -> String {
    let mut parts = Vec::new();
    if let Some(ip) = session.ip.as_deref().filter(|ip| !ip.trim().is_empty()) {
        parts.push(ip.to_string());
    }
    parts.push(format!(
        "Seen {}",
        relative_time(Some(session.last_seen_at))
    ));
    parts.push(format!(
        "Started {}",
        relative_time(Some(session.created_at))
    ));
    if session.expires_at > 0 {
        parts.push(expiry_label(Some(session.expires_at)));
    }
    parts.join(" · ")
}

fn expiry_label(at: Option<i64>) -> String {
    let Some(at) = at else {
        return "Never expires".to_string();
    };
    let remaining = at - crate::config::now_ms();
    if remaining <= 0 {
        return "Expired".to_string();
    }
    let minutes = remaining / 60_000;
    if minutes < 60 {
        format!("Expires in {}m", minutes.max(1))
    } else if minutes < 24 * 60 {
        format!("Expires in {}h", minutes / 60)
    } else {
        format!("Expires in {}d", minutes / (24 * 60))
    }
}

fn sessions_card() -> impl IntoElement {
    let error = signal(Option::<String>::None);
    let busy = signal(false);
    let revoke_others = move || {
        let answer = alert_dialog()
            .title("Revoke all other sessions?")
            .description(
                "Every browser session except this temporary security window will be signed out.",
            )
            .cancel("cancel", "Cancel")
            .destructive("revoke", "Revoke others")
            .show();
        spawn_bg(async move {
            if !answer
                .await
                .is_ok_and(|answer| answer.action.as_deref() == Some("revoke"))
            {
                return;
            }
            let Ok(client) = session_client() else {
                return;
            };
            busy.set(true);
            error.set(None);
            let result = client.revoke_other_sessions().await;
            busy.set(false);
            match result {
                Ok(()) => {
                    store::okay("Other sessions revoked");
                    refresh_sessions();
                }
                Err(error_value) => error.set(Some(error_value.to_string())),
            }
        });
    };
    card()
        .gap(px(12.0))
        .child(
            view()
                .flex_row()
                .items_center()
                .justify_between()
                .gap(px(12.0))
                .child(
                    view().flex_col().flex_1().min_w(px(0.0)).child(section_header(
                        "Active sessions",
                        "Browser and app sessions. This security window uses a temporary session removed when you lock or close it.",
                    )),
                )
                .child(button(
                    "Revoke other sessions",
                    ButtonKind::Secondary,
                    busy,
                    revoke_others,
                )),
        )
        .child(error_notice(error))
        .child(dynamic(move || {
            let sessions = security_state().with(|s| s.sessions.clone().unwrap_or_default());
            if sessions.is_empty() {
                return text("No active sessions found.")
                    .text_size(px(type_size::SMALL))
                    .text_color(MUTED)
                    .into_element();
            }
            view()
                .flex_col()
                .gap(px(8.0))
                .children(sessions.into_iter().map(|session| {
                    let id = session.id;
                    let current = session.current;
                    let title = session_title(&session);
                    let meta = session_meta(&session);
                    view()
                        .flex_row()
                        .items_center()
                        .gap(px(10.0))
                        .p(px(10.0))
                        .rounded(px(radius::INSET))
                        .bg(BG_SOFT)
                        .border_1()
                        .border_color(BORDER)
                        .child(
                            icon(Icon::Shield, 16.0)
                                .text_color(if current { ACCENT } else { MUTED }),
                        )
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
                                        .gap(px(6.0))
                                        .child(
                                            text(title)
                                                .text_size(px(type_size::SMALL))
                                                .font_weight(FontWeight::MEDIUM)
                                                .text_color(FG)
                                                .number_of_lines(1),
                                        )
                                        .when(current, |row| row.child(badge("This window", Tone::Accent))),
                                )
                                .child(
                                    text(meta)
                                        .text_size(px(type_size::MICRO))
                                        .text_color(MUTED)
                                        .number_of_lines(1),
                                ),
                        )
                        .when(!current, |row| {
                            row.child(button("Revoke", ButtonKind::Danger, busy, move || {
                                let answer = alert_dialog()
                                    .title("Revoke this session?")
                                    .description("That browser or client will have to sign in again.")
                                    .cancel("cancel", "Cancel")
                                    .destructive("revoke", "Revoke")
                                    .show();
                                spawn_bg(async move {
                                    if !answer
                                        .await
                                        .is_ok_and(|answer| {
                                            answer.action.as_deref() == Some("revoke")
                                        })
                                    {
                                        return;
                                    }
                                    let Ok(client) = session_client() else {
                                        return;
                                    };
                                    busy.set(true);
                                    error.set(None);
                                    let result = client.revoke_session(id).await;
                                    busy.set(false);
                                    match result {
                                        Ok(()) => {
                                            store::okay("Session revoked");
                                            refresh_sessions();
                                        }
                                        Err(error_value) => {
                                            error.set(Some(error_value.to_string()))
                                        }
                                    }
                                });
                            }))
                        })
                        .into_element()
                }))
                .into_element()
        }))
}

fn created_token_panel() -> impl IntoElement {
    view()
        .flex_col()
        .gap(px(6.0))
        .p(px(12.0))
        .rounded(px(radius::INSET))
        .bg(WARN_SOFT)
        .border_1()
        .border_color(BORDER)
        .child(
            text("NEW APP PASSWORD · SHOWN ONCE")
                .text_size(px(type_size::MICRO))
                .font_weight(FontWeight::SEMIBOLD)
                .text_color(WARN),
        )
        .child(
            text(move || {
                security_state().with(|s| {
                    s.created_app_password
                        .as_ref()
                        .map(|created| created.info.name.clone())
                        .unwrap_or_default()
                })
            })
            .text_size(px(type_size::SMALL))
            .font_weight(FontWeight::MEDIUM)
            .text_color(FG),
        )
        .child(
            text(move || {
                security_state().with(|s| {
                    s.created_app_password
                        .as_ref()
                        .map(|created| created.token.clone())
                        .unwrap_or_default()
                })
            })
            .text_size(px(type_size::SMALL))
            .font_family("monospace")
            .text_color(FG)
            .selectable(true),
        )
        .child(
            view()
                .flex_row()
                .justify_end()
                .gap(px(8.0))
                .child(button("Copy token", ButtonKind::Secondary, false, || {
                    let token = security_state().with(|s| {
                        s.created_app_password
                            .as_ref()
                            .map(|created| created.token.clone())
                            .unwrap_or_default()
                    });
                    copy_text(token, "App password copied");
                }))
                .child(button("Dismiss", ButtonKind::Ghost, false, || {
                    security_state().update(|s| s.created_app_password = None);
                })),
        )
}

fn app_password_meta(password: &AppPasswordInfo) -> String {
    let scopes = if password.scopes.iter().any(|scope| scope == "*") {
        "Full access".to_string()
    } else if password.scopes.is_empty() {
        "Default scopes".to_string()
    } else {
        password.scopes.join(" · ")
    };
    let last_used = password
        .last_used_at
        .map(|at| format!("used {}", relative_time(Some(at))))
        .unwrap_or_else(|| "never used".to_string());
    format!(
        "{} · Created {} · {} · {}",
        scopes,
        relative_time(Some(password.created_at)),
        last_used,
        expiry_label(password.expires_at)
    )
}

#[derive(Clone, PartialEq)]
enum AppPasswordPending {
    Create { name: String, expires: Option<i64> },
    Revoke { id: i64, name: String },
}

enum AppPasswordOutcome {
    Created(Box<CreatedAppPassword>),
    Revoked(i64),
}

fn app_passwords_card() -> impl IntoElement {
    let name = signal(String::new());
    let lifetime = signal("90d".to_string());
    let error = signal(Option::<String>::None);
    let busy = signal(false);
    let reauth_password = signal(String::new());
    let reauth_code = signal(String::new());
    let pending = signal(Option::<AppPasswordPending>::None);
    let lifetime_options = [
        ("30d".to_string(), "30 days"),
        ("90d".to_string(), "90 days"),
        ("never".to_string(), "Never"),
    ];
    let create = move || {
        if busy.get_untracked() {
            return;
        }
        let name_value = name.get_untracked().trim().to_string();
        if name_value.is_empty() {
            error.set(Some("Enter a name for the app password".to_string()));
            return;
        }
        let expires = match lifetime.get_untracked().as_str() {
            "30d" => Some(30 * 86_400),
            "never" => Some(0),
            _ => Some(90 * 86_400),
        };
        error.set(None);
        reauth_password.set(String::new());
        reauth_code.set(String::new());
        pending.set(Some(AppPasswordPending::Create {
            name: name_value,
            expires,
        }));
    };
    let cancel_reauth = move || {
        pending.set(None);
        reauth_password.set(String::new());
        reauth_code.set(String::new());
        error.set(None);
    };
    let confirm = move || {
        if busy.get_untracked() {
            return;
        }
        let Some(action) = pending.get_untracked() else {
            return;
        };
        let password_value = reauth_password.get_untracked();
        let code_value = reauth_code.get_untracked();
        if password_value.is_empty() {
            error.set(Some("Enter your account password".to_string()));
            return;
        }
        let Ok(client) = session_client() else {
            return;
        };
        error.set(None);
        busy.set(true);
        let generation = current_security_generation();
        spawn_bg(async move {
            let result: Result<AppPasswordOutcome, String> = async {
                let token = client
                    .reauth(&password_value, &code_value)
                    .await
                    .map_err(|error| error.to_string())?;
                let authed = client.with_reauth(&token);
                match &action {
                    AppPasswordPending::Create { name, expires } => authed
                        .create_app_password(name, *expires)
                        .await
                        .map(|created| AppPasswordOutcome::Created(Box::new(created)))
                        .map_err(|error| error.to_string()),
                    AppPasswordPending::Revoke { id, .. } => authed
                        .revoke_app_password(*id)
                        .await
                        .map(|()| AppPasswordOutcome::Revoked(*id))
                        .map_err(|error| error.to_string()),
                }
            }
            .await;
            if current_security_generation() != generation {
                return;
            }
            busy.set(false);
            match result {
                Ok(outcome) => {
                    pending.set(None);
                    reauth_password.set(String::new());
                    reauth_code.set(String::new());
                    match outcome {
                        AppPasswordOutcome::Created(created) => {
                            name.set(String::new());
                            update_security_state(generation, |s| {
                                s.created_app_password = Some(*created)
                            });
                            store::okay("App password created");
                        }
                        AppPasswordOutcome::Revoked(id) => {
                            update_security_state(generation, |s| {
                                if s.created_app_password
                                    .as_ref()
                                    .is_some_and(|created| created.info.id == id)
                                {
                                    s.created_app_password = None;
                                }
                            });
                            store::okay("App password revoked");
                        }
                    }
                    refresh_app_passwords();
                }
                Err(error_value) => error.set(Some(error_value)),
            }
        });
    };
    card()
        .gap(px(12.0))
        .child(section_header(
            "App passwords",
            "Long-lived tokens for sync, WebDAV and other devices. The token is shown once when created.",
        ))
        .child(error_notice(error))
        .child(when(
            move || {
                security_state().with(|s| s.created_app_password.is_some())
            },
            created_token_panel,
        ))
        .child(
            view()
                .flex_col()
                .gap(px(8.0))
                .child(
                    view()
                        .flex_row()
                        .items_end()
                        .gap(px(8.0))
                        .child(field(
                            "Name",
                            text_input(name, "e.g. Laptop sync"),
                        ))
                        .child(field(
                            "Lifetime",
                            segmented(&lifetime_options, lifetime),
                        )),
                )
                .child(
                    view()
                        .flex_row()
                        .justify_end()
                        .child(button(
                            "Create app password",
                            ButtonKind::Primary,
                            busy,
                            create,
                        )),
                ),
        )
        .child(when(
            move || pending.get().is_some(),
            move || {
                let summary = match pending.get_untracked() {
                    Some(AppPasswordPending::Create { name, .. }) => {
                        format!("Create app password “{name}”")
                    }
                    Some(AppPasswordPending::Revoke { name, .. }) => {
                        format!("Revoke app password “{name}”")
                    }
                    None => String::new(),
                };
                view()
                    .flex_col()
                    .gap(px(8.0))
                    .p(px(12.0))
                    .rounded(px(radius::INSET))
                    .bg(BG_SOFT)
                    .border_1()
                    .border_color(BORDER)
                    .child(
                        text("Confirm it's you")
                            .text_size(px(type_size::SMALL))
                            .font_weight(FontWeight::SEMIBOLD)
                            .text_color(FG),
                    )
                    .child(
                        text(summary)
                            .text_size(px(type_size::SMALL))
                            .text_color(MUTED),
                    )
                    .child(
                        text("App password changes require a fresh password and two-factor confirmation. If you just unlocked this window, wait for the next 30-second code.")
                            .text_size(px(type_size::MICRO))
                            .text_color(MUTED),
                    )
                    .child(field(
                        "Account password",
                        text_input(reauth_password, "Current password").masked(true),
                    ))
                    .child(field(
                        "Two-factor / recovery code (if enabled)",
                        text_input(reauth_code, "6-digit or recovery code"),
                    ))
                    .child(
                        view()
                            .flex_row()
                            .justify_end()
                            .gap(px(8.0))
                            .child(button("Cancel", ButtonKind::Ghost, false, cancel_reauth))
                            .child(button(
                                "Confirm",
                                ButtonKind::Primary,
                                busy,
                                confirm,
                            )),
                    )
            },
        ))
        .child(dynamic(move || {
            let passwords = security_state().with(|s| s.app_passwords.clone().unwrap_or_default());
            if passwords.is_empty() {
                return text("No app passwords yet.")
                    .text_size(px(type_size::SMALL))
                    .text_color(MUTED)
                    .into_element();
            }
            view()
                .flex_col()
                .gap(px(8.0))
                .children(passwords.into_iter().map(|password| {
                    let id = password.id;
                    let name = password.name.clone();
                    let meta = app_password_meta(&password);
                    view()
                        .flex_row()
                        .items_center()
                        .gap(px(10.0))
                        .p(px(10.0))
                        .rounded(px(radius::INSET))
                        .bg(BG_SOFT)
                        .border_1()
                        .border_color(BORDER)
                        .child(icon(Icon::Key, 15.0).text_color(MUTED))
                        .child(
                            view()
                                .flex_col()
                                .flex_1()
                                .min_w(px(0.0))
                                .gap(px(2.0))
                                .child(
                                    text(name.clone())
                                        .text_size(px(type_size::SMALL))
                                        .font_weight(FontWeight::MEDIUM)
                                        .text_color(FG)
                                        .number_of_lines(1),
                                )
                                .child(
                                    text(meta)
                                        .text_size(px(type_size::MICRO))
                                        .text_color(MUTED)
                                        .number_of_lines(2),
                                ),
                        )
                        .child(button("Revoke", ButtonKind::Danger, busy, move || {
                            let answer = alert_dialog()
                                .title(format!("Revoke app password “{name}”?"))
                                .description(
                                    "If this device uses that token, background sync stops until you sign in again.",
                                )
                                .cancel("cancel", "Cancel")
                                .destructive("revoke", "Revoke")
                                .show();
                            let generation = current_security_generation();
                            let name_for_pending = name.clone();
                            spawn_bg(async move {
                                if !answer
                                    .await
                                    .is_ok_and(|answer| {
                                        answer.action.as_deref() == Some("revoke")
                                    })
                                {
                                    return;
                                }
                                if current_security_generation() != generation {
                                    return;
                                }
                                error.set(None);
                                reauth_password.set(String::new());
                                reauth_code.set(String::new());
                                pending.set(Some(AppPasswordPending::Revoke {
                                    id,
                                    name: name_for_pending,
                                }));
                            });
                        }))
                        .into_element()
                }))
                .into_element()
        }))
}

fn totp_card() -> impl IntoElement {
    let code = signal(String::new());
    let error = signal(Option::<String>::None);
    let busy = signal(false);
    card()
        .gap(px(12.0))
        .child(
            view()
                .flex_row()
                .items_center()
                .justify_between()
                .gap(px(12.0))
                .child(
                    view()
                        .flex_col()
                        .flex_1()
                        .min_w(px(0.0))
                        .child(section_header(
                            "Two-factor authentication",
                            "Protect sign-in with a time-based code from an authenticator app.",
                        )),
                )
                .child(badge(
                    move || {
                        security_state().with(|s| match &s.totp {
                            Some(totp) if totp.enabled => SharedString::from("Enabled"),
                            Some(_) => SharedString::from("Off"),
                            None => SharedString::from("…"),
                        })
                    },
                    move || {
                        security_state().with(|s| match &s.totp {
                            Some(totp) if totp.enabled => Tone::Ok,
                            Some(_) => Tone::Warn,
                            None => Tone::Neutral,
                        })
                    },
                )),
        )
        .child(error_notice(error))
        .child(when(
            move || security_state().with(|s| s.totp.as_ref().is_some_and(|totp| totp.enabled)),
            move || enabled_totp_ui(code, error, busy),
        ))
        .child(when(
            move || security_state().with(|s| s.totp.as_ref().is_some_and(|totp| !totp.enabled)),
            move || disabled_totp_ui(code, error, busy),
        ))
        .child(when(
            move || security_state().with(|s| s.recovery_codes.is_some()),
            || {
                let codes = security_state()
                    .with(|s| s.recovery_codes.clone())
                    .unwrap_or_default();
                recovery_codes_panel(codes)
            },
        ))
}

fn enabled_totp_ui(
    code: Signal<String>,
    error: Signal<Option<String>>,
    busy: Signal<bool>,
) -> impl IntoElement {
    let disable = move || {
        if busy.get_untracked() {
            return;
        }
        let code_value = code.get_untracked().trim().to_string();
        if code_value.is_empty() {
            error.set(Some("Enter a current code or recovery code".to_string()));
            return;
        }
        let answer = alert_dialog()
            .title("Disable two-factor authentication?")
            .description("Your account will only require a password to sign in.")
            .cancel("cancel", "Cancel")
            .destructive("disable", "Disable")
            .show();
        let generation = current_security_generation();
        spawn_bg(async move {
            if !answer
                .await
                .is_ok_and(|answer| answer.action.as_deref() == Some("disable"))
            {
                return;
            }
            if current_security_generation() != generation {
                return;
            }
            let Ok(client) = session_client() else {
                return;
            };
            busy.set(true);
            error.set(None);
            let result = client.totp_disable(&code_value).await;
            if current_security_generation() != generation {
                return;
            }
            busy.set(false);
            match result {
                Ok(()) => {
                    code.set(String::new());
                    update_security_state(generation, |s| {
                        s.totp = Some(TotpStatus {
                            enabled: false,
                            recovery_codes_remaining: 0,
                        });
                        s.recovery_codes = None;
                    });
                    store::okay("Two-factor authentication disabled");
                }
                Err(error_value) => error.set(Some(error_value.to_string())),
            }
        });
    };
    view()
        .flex_col()
        .gap(px(8.0))
        .child(
            text(move || {
                security_state().with(|s| {
                    format!(
                        "Recovery codes remaining: {}",
                        s.totp
                            .as_ref()
                            .map(|totp| totp.recovery_codes_remaining)
                            .unwrap_or(0)
                    )
                })
            })
            .text_size(px(type_size::SMALL))
            .text_color(MUTED),
        )
        .child(
            text("Use a fresh code: if you just unlocked this window, the code you typed may already be consumed.")
                .text_size(px(type_size::MICRO))
                .text_color(FAINT),
        )
        .child(field(
            "Code or recovery code",
            text_input(code, "6-digit or recovery code"),
        ))
        .child(
            view()
                .flex_row()
                .justify_end()
                .child(button(
                    "Disable two-factor",
                    ButtonKind::Danger,
                    busy,
                    disable,
                )),
        )
}

fn disabled_totp_ui(
    code: Signal<String>,
    error: Signal<Option<String>>,
    busy: Signal<bool>,
) -> impl IntoElement {
    let start = move || {
        if busy.get_untracked() {
            return;
        }
        let Ok(client) = session_client() else {
            return;
        };
        busy.set(true);
        error.set(None);
        let generation = current_security_generation();
        spawn_bg(async move {
            let result = client.totp_begin().await;
            if current_security_generation() != generation {
                return;
            }
            busy.set(false);
            match result {
                Ok(setup) => {
                    update_security_state(generation, |s| s.totp_setup = Some(setup));
                }
                Err(error_value) => error.set(Some(error_value.to_string())),
            }
        });
    };
    let enable = move || {
        if busy.get_untracked() {
            return;
        }
        let code_value = code.get_untracked().trim().to_string();
        if code_value.is_empty() {
            error.set(Some(
                "Enter the 6-digit code from your authenticator".to_string(),
            ));
            return;
        }
        let Some(setup) = security_state().with(|s| s.totp_setup.clone()) else {
            return;
        };
        let Ok(client) = session_client() else {
            return;
        };
        busy.set(true);
        error.set(None);
        let generation = current_security_generation();
        spawn_bg(async move {
            let result = client.totp_enable(&setup.secret, &code_value).await;
            if current_security_generation() != generation {
                return;
            }
            busy.set(false);
            match result {
                Ok(enabled) => {
                    code.set(String::new());
                    update_security_state(generation, |s| {
                        s.totp = Some(TotpStatus {
                            enabled: true,
                            recovery_codes_remaining: enabled.recovery_codes.len() as i64,
                        });
                        s.totp_setup = None;
                        s.recovery_codes = Some(enabled.recovery_codes);
                    });
                    store::okay("Two-factor authentication enabled");
                    refresh_sessions();
                }
                Err(error_value) => error.set(Some(error_value.to_string())),
            }
        });
    };
    view()
        .flex_col()
        .gap(px(10.0))
        .child(
            text("Add a second factor so a password alone cannot sign in to your account.")
                .text_size(px(type_size::SMALL))
                .text_color(MUTED),
        )
        .child(when(
            move || security_state().with(|s| s.totp_setup.is_some()),
            move || {
                let setup = security_state()
                    .with(|s| s.totp_setup.clone())
                    .unwrap_or_default();
                view()
                    .flex_col()
                    .gap(px(8.0))
                    .p(px(12.0))
                    .rounded(px(radius::INSET))
                    .bg(BG_SOFT)
                    .border_1()
                    .border_color(BORDER)
                    .child(
                        text("1 · Add this secret to your authenticator")
                            .text_size(px(type_size::SMALL))
                            .font_weight(FontWeight::SEMIBOLD)
                            .text_color(FG),
                    )
                    .child(
                        text(setup.secret.clone())
                            .text_size(px(type_size::BODY))
                            .font_family("monospace")
                            .text_color(FG)
                            .selectable(true),
                    )
                    .child(
                        text(setup.otpauth_url.clone())
                            .text_size(px(type_size::MICRO))
                            .text_color(MUTED)
                            .selectable(true),
                    )
                    .child(
                        view()
                            .flex_row()
                            .gap(px(8.0))
                            .child(button(
                                "Copy secret",
                                ButtonKind::Secondary,
                                false,
                                move || {
                                    copy_text(setup.secret.clone(), "Secret copied");
                                },
                            ))
                            .child(button(
                                "Copy setup link",
                                ButtonKind::Secondary,
                                false,
                                move || {
                                    copy_text(setup.otpauth_url.clone(), "Setup link copied");
                                },
                            )),
                    )
                    .child(
                        text("2 · Enter the 6-digit code from your authenticator")
                            .text_size(px(type_size::SMALL))
                            .font_weight(FontWeight::SEMIBOLD)
                            .text_color(FG),
                    )
                    .child(field("Code", text_input(code, "123456")))
                    .child(
                        view()
                            .flex_row()
                            .justify_end()
                            .gap(px(8.0))
                            .child(button("Cancel", ButtonKind::Ghost, false, move || {
                                security_state().update(|s| s.totp_setup = None);
                            }))
                            .child(button(
                                "Enable two-factor",
                                ButtonKind::Primary,
                                busy,
                                enable,
                            )),
                    )
            },
        ))
        .child(when(
            move || security_state().with(|s| s.totp_setup.is_none()),
            move || {
                view().flex_row().justify_end().child(button(
                    "Set up two-factor",
                    ButtonKind::Primary,
                    busy,
                    start,
                ))
            },
        ))
}

fn recovery_codes_panel(codes: Vec<String>) -> impl IntoElement {
    let joined = codes.join("\n");
    view()
        .flex_col()
        .gap(px(6.0))
        .p(px(12.0))
        .rounded(px(radius::INSET))
        .bg(WARN_SOFT)
        .border_1()
        .border_color(BORDER)
        .child(
            text("RECOVERY CODES · SHOWN ONCE")
                .text_size(px(type_size::MICRO))
                .font_weight(FontWeight::SEMIBOLD)
                .text_color(WARN),
        )
        .child(
            text(
                "Store these somewhere safe. Each code works once if you lose your authenticator.",
            )
            .text_size(px(type_size::SMALL))
            .text_color(FG),
        )
        .child(
            text(joined.clone())
                .font_family("monospace")
                .text_size(px(type_size::SMALL))
                .text_color(FG)
                .selectable(true),
        )
        .child(
            view()
                .flex_row()
                .justify_end()
                .gap(px(8.0))
                .child(button(
                    "Copy codes",
                    ButtonKind::Secondary,
                    false,
                    move || {
                        copy_text(joined.clone(), "Recovery codes copied");
                    },
                ))
                .child(button("Dismiss", ButtonKind::Ghost, false, || {
                    security_state().update(|s| s.recovery_codes = None);
                })),
        )
}

fn passkey_card() -> impl IntoElement {
    let error = signal(Option::<String>::None);
    let busy = signal(false);
    let pending = signal(Option::<PasskeyInfo>::None);
    let reauth_password = signal(String::new());
    let reauth_code = signal(String::new());
    let confirm = move || {
        if busy.get_untracked() {
            return;
        }
        let Some(target) = pending.get_untracked() else {
            return;
        };
        let password_value = reauth_password.get_untracked();
        let code_value = reauth_code.get_untracked();
        if password_value.is_empty() {
            error.set(Some("Enter your account password".to_string()));
            return;
        }
        let Ok(client) = session_client() else {
            return;
        };
        busy.set(true);
        error.set(None);
        let generation = current_security_generation();
        spawn_bg(async move {
            let result = async {
                let token = client
                    .reauth(&password_value, &code_value)
                    .await
                    .map_err(|error| error.to_string())?;
                client
                    .with_reauth(&token)
                    .delete_passkey(target.id)
                    .await
                    .map_err(|error| error.to_string())?;
                Ok::<(), String>(())
            }
            .await;
            if current_security_generation() != generation {
                return;
            }
            busy.set(false);
            match result {
                Ok(()) => {
                    pending.set(None);
                    reauth_password.set(String::new());
                    reauth_code.set(String::new());
                    store::okay(format!("Removed passkey “{}”", target.name));
                    refresh_passkeys();
                }
                Err(error_value) => error.set(Some(error_value)),
            }
        });
    };
    let cancel = move || {
        pending.set(None);
        reauth_password.set(String::new());
        reauth_code.set(String::new());
        error.set(None);
    };
    card()
        .gap(px(12.0))
        .child(section_header(
            "Passkeys",
            "Passkey credentials registered for this account. Add new passkeys in the browser app; remove ones you no longer use.",
        ))
        .child(error_notice(error))
        .child(dynamic(move || {
            let passkeys = security_state().with(|s| s.passkeys.clone().unwrap_or_default());
            if passkeys.is_empty() {
                return text("No passkeys registered.")
                    .text_size(px(type_size::SMALL))
                    .text_color(MUTED)
                    .into_element();
            }
            view()
                .flex_col()
                .gap(px(8.0))
                .children(passkeys.into_iter().map(|passkey| {
                    let remove_target = passkey.clone();
                    let last_used = passkey
                        .last_used_at
                        .map(|at| format!("Last used {}", relative_time(Some(at))))
                        .unwrap_or_else(|| "Never used".to_string());
                    let meta = format!(
                        "Added {} · {}",
                        relative_time(Some(passkey.created_at)),
                        last_used
                    );
                    view()
                        .flex_row()
                        .items_center()
                        .gap(px(10.0))
                        .p(px(10.0))
                        .rounded(px(radius::INSET))
                        .bg(BG_SOFT)
                        .border_1()
                        .border_color(BORDER)
                        .child(icon(Icon::Key, 15.0).text_color(MUTED))
                        .child(
                            view()
                                .flex_col()
                                .flex_1()
                                .min_w(px(0.0))
                                .gap(px(2.0))
                                .child(
                                    text(passkey.name.clone())
                                        .text_size(px(type_size::SMALL))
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
                        .child(button("Remove", ButtonKind::Danger, busy, move || {
                            pending.set(Some(remove_target.clone()));
                            reauth_password.set(String::new());
                            reauth_code.set(String::new());
                            error.set(None);
                        }))
                        .into_element()
                }))
                .into_element()
        }))
        .child(when(
            move || pending.get().is_some(),
            move || {
                let passkey = pending.get().unwrap_or_default();
                view()
                    .flex_col()
                    .gap(px(8.0))
                    .p(px(12.0))
                    .rounded(px(radius::INSET))
                    .bg(BG_SOFT)
                    .border_1()
                    .border_color(BORDER)
                    .child(
                        text(format!("Remove passkey “{}”?", passkey.name))
                            .text_size(px(type_size::SMALL))
                            .font_weight(FontWeight::SEMIBOLD)
                            .text_color(FG),
                    )
                    .child(
                        text("Confirm with your account password and a fresh two-factor code. If you just unlocked this window, wait for the next 30-second code.")
                            .text_size(px(type_size::MICRO))
                            .text_color(MUTED),
                    )
                    .child(field(
                        "Account password",
                        text_input(reauth_password, "Current password").masked(true),
                    ))
                    .child(field(
                        "Two-factor / recovery code (if enabled)",
                        text_input(reauth_code, "6-digit or recovery code"),
                    ))
                    .child(
                        view()
                            .flex_row()
                            .justify_end()
                            .gap(px(8.0))
                            .child(button("Cancel", ButtonKind::Ghost, false, cancel))
                            .child(button(
                                "Remove passkey",
                                ButtonKind::Danger,
                                busy,
                                confirm,
                            )),
                    )
            },
        ))
}

fn password_card() -> AnyElement {
    if security_state().with(|s| s.me.as_ref().is_some_and(|me| !me.password_login)) {
        return card()
            .child(section_header(
                "Password",
                "This account signs in with passkeys; manage passkeys in the browser app.",
            ))
            .into_element();
    }
    let new_password = signal(String::new());
    let confirm = signal(String::new());
    let reauth_open = signal(false);
    let reauth_password = signal(String::new());
    let reauth_code = signal(String::new());
    let error = signal(Option::<String>::None);
    let busy = signal(false);
    let start = move || {
        if busy.get_untracked() {
            return;
        }
        let new_value = new_password.get_untracked();
        let confirm_value = confirm.get_untracked();
        if new_value.chars().count() < 10 {
            error.set(Some(
                "New password must be at least 10 characters".to_string(),
            ));
            return;
        }
        if new_value != confirm_value {
            error.set(Some("Passwords do not match".to_string()));
            return;
        }
        error.set(None);
        reauth_open.set(true);
    };
    let confirm_change = move || {
        if busy.get_untracked() {
            return;
        }
        let new_value = new_password.get_untracked();
        let password_value = reauth_password.get_untracked();
        let code_value = reauth_code.get_untracked();
        if password_value.is_empty() {
            error.set(Some("Enter your current password".to_string()));
            return;
        }
        if new_value.chars().count() < 10 {
            error.set(Some(
                "New password must be at least 10 characters".to_string(),
            ));
            return;
        }
        if new_value != confirm.get_untracked() {
            error.set(Some("Passwords do not match".to_string()));
            return;
        }
        let Ok(client) = session_client() else {
            return;
        };
        busy.set(true);
        error.set(None);
        let generation = current_security_generation();
        spawn_bg(async move {
            let result = async {
                let token = client
                    .reauth(&password_value, &code_value)
                    .await
                    .map_err(|error| error.to_string())?;
                client
                    .with_reauth(&token)
                    .change_password(&new_value)
                    .await
                    .map_err(|error| error.to_string())?;
                Ok::<(), String>(())
            }
            .await;
            if current_security_generation() != generation {
                return;
            }
            busy.set(false);
            match result {
                Ok(()) => {
                    new_password.set(String::new());
                    confirm.set(String::new());
                    reauth_password.set(String::new());
                    reauth_code.set(String::new());
                    reauth_open.set(false);
                    store::okay("Password changed; other sessions were signed out");
                    refresh_sessions();
                }
                Err(error_value) => error.set(Some(error_value)),
            }
        });
    };
    card()
        .gap(px(12.0))
        .child(section_header(
            "Password",
            "Change your account password. Other sign-in sessions are signed out; this device keeps its sync app password.",
        ))
        .child(error_notice(error))
        .child(
            view()
                .flex_row()
                .gap(px(8.0))
                .child(field(
                    "New password",
                    text_input(new_password, "At least 10 characters").masked(true),
                ))
                .child(field(
                    "Confirm new password",
                    text_input(confirm, "Repeat new password").masked(true),
                )),
        )
        .child(when(
            move || reauth_open.get(),
            move || {
                let cancel = move || {
                    reauth_open.set(false);
                    reauth_password.set(String::new());
                    reauth_code.set(String::new());
                };
                view()
                    .flex_col()
                    .gap(px(8.0))
                    .p(px(12.0))
                    .rounded(px(radius::INSET))
                    .bg(BG_SOFT)
                    .border_1()
                    .border_color(BORDER)
                    .child(
                        text("Confirm it's you")
                            .text_size(px(type_size::SMALL))
                            .font_weight(FontWeight::SEMIBOLD)
                            .text_color(FG),
                    )
                    .child(
                        text("Enter your current password and a fresh two-factor code. If you just unlocked this window, wait for the next 30-second code.")
                            .text_size(px(type_size::MICRO))
                            .text_color(MUTED),
                    )
                    .child(field(
                        "Current password",
                        text_input(reauth_password, "Current password").masked(true),
                    ))
                    .child(field(
                        "Two-factor / recovery code (if enabled)",
                        text_input(reauth_code, "6-digit or recovery code"),
                    ))
                    .child(
                        view()
                            .flex_row()
                            .justify_end()
                            .gap(px(8.0))
                            .child(button("Cancel", ButtonKind::Ghost, false, cancel))
                            .child(button(
                                "Confirm and change",
                                ButtonKind::Primary,
                                busy,
                                confirm_change,
                            )),
                    )
            },
        ))
        .child(when(
            move || !reauth_open.get(),
            move || {
                view().flex_row().justify_end().child(button(
                    "Change password…",
                    ButtonKind::Primary,
                    busy,
                    start,
                ))
            },
        ))
        .into_element()
}

fn copy_text(text: String, message: &'static str) {
    if text.trim().is_empty() {
        store::error("Nothing to copy");
        return;
    }
    spawn_bg(async move {
        match set_clipboard_text(text).await {
            ClipboardWrite::Failed => store::error("The system clipboard refused the text"),
            _ => store::okay(message),
        }
    });
}
