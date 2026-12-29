//! Native Server Administration workspace: users, invites, groups and audit.

use std::sync::atomic::{AtomicU64, Ordering};

use nsh_base::alert_dialog;
use nsh_core::prelude::*;

use crate::api_session::{
    AdminUser, AuditEntryView, AuditPage, AuditVerifyResult, CreatedInvite, GroupInfo, InviteInfo,
    NewAdminUser, SessionClient, TabData, UsersPage,
};
use crate::auth::{self, SessionLogin};
use crate::config::relative_time;
use crate::store;
use crate::ui::kit::prelude::*;
use crate::ui::shell::{Section, navigate};

/// Runs a task owned by the app rather than the calling task or view, so
/// nested refreshes survive after the triggering action finishes.
fn spawn_bg(future: impl std::future::Future<Output = ()> + 'static) {
    Owner::detached().run(|| {
        drop(spawn(future));
    });
}

#[derive(Clone, Default, PartialEq)]
struct AdminState {
    server: String,
    username: String,
    token: Option<String>,
    loading: bool,
    error: Option<String>,
    tab: String,
    users: Option<UsersPage>,
    invites: Option<Vec<InviteInfo>>,
    groups: Option<Vec<GroupInfo>>,
    audit: Option<AuditPage>,
    audit_verify: Option<AuditVerifyResult>,
    flash: Option<String>,
    invite_url: Option<String>,
}

#[derive(Clone, Copy, Default, PartialEq, Eq)]
struct AdminJob(u64);

fn next_admin_job() -> u64 {
    static NEXT: AtomicU64 = AtomicU64::new(1);
    NEXT.fetch_add(1, Ordering::Relaxed)
}

/// Incremented whenever the admin session locks, the target account changes,
/// or a new unlock starts; async completions from an older state are ignored.
static ADMIN_GENERATION: AtomicU64 = AtomicU64::new(1);

fn current_admin_generation() -> u64 {
    ADMIN_GENERATION.load(Ordering::SeqCst)
}

fn bump_admin_generation() -> u64 {
    ADMIN_GENERATION
        .fetch_add(1, Ordering::SeqCst)
        .wrapping_add(1)
}

fn admin_state() -> Signal<AdminState> {
    global::<AdminState>()
}

#[derive(Clone, PartialEq)]
enum AdminAction {
    SetDisabled {
        username: String,
        disabled: bool,
    },
    SetAdmin {
        username: String,
        admin: bool,
    },
    SetQuota {
        username: String,
        quota_bytes: Option<i64>,
    },
    DeleteUser {
        username: String,
    },
    RecoverUser {
        username: String,
    },
    LogoutUser {
        username: String,
    },
    CreateUser {
        username: String,
        password: String,
        admin: bool,
        quota_bytes: Option<i64>,
    },
    CreateInvite {
        username: String,
        display_name: String,
        email: String,
        expires_in_secs: i64,
    },
    RevokeInvite {
        id: i64,
        username: String,
    },
    CreateGroup {
        name: String,
    },
    DeleteGroup {
        name: String,
    },
    AddGroupMember {
        group: String,
        username: String,
    },
    RemoveGroupMember {
        group: String,
        username: String,
    },
}

impl AdminAction {
    fn summary(&self) -> String {
        match self {
            AdminAction::SetDisabled { username, disabled } => {
                format!(
                    "{} user {username}",
                    if *disabled { "Disable" } else { "Enable" }
                )
            }
            AdminAction::SetAdmin { username, admin } => format!(
                "{} administrator rights {}",
                if *admin { "Grant" } else { "Revoke" },
                match admin {
                    true => format!("to {username}"),
                    false => format!("from {username}"),
                }
            ),
            AdminAction::SetQuota { username, .. } => format!("Change quota for {username}"),
            AdminAction::DeleteUser { username } => format!("Delete user {username}"),
            AdminAction::RecoverUser { username } => format!("Recover account {username}"),
            AdminAction::LogoutUser { username } => {
                format!("Sign out every session for {username}")
            }
            AdminAction::CreateUser { username, .. } => format!("Create user {username}"),
            AdminAction::CreateInvite { username, .. } => format!("Create invite for {username}"),
            AdminAction::RevokeInvite { username, .. } => format!("Revoke invite for {username}"),
            AdminAction::CreateGroup { name } => format!("Create group {name}"),
            AdminAction::DeleteGroup { name } => format!("Delete group {name}"),
            AdminAction::AddGroupMember { group, username } => {
                format!("Add {username} to {group}")
            }
            AdminAction::RemoveGroupMember { group, username } => {
                format!("Remove {username} from {group}")
            }
        }
    }
}

#[derive(Clone, Default, PartialEq)]
struct AdminPrompt {
    open: bool,
    action: Option<AdminAction>,
    busy: bool,
    error: Option<String>,
}

fn admin_prompt() -> Signal<AdminPrompt> {
    global::<AdminPrompt>()
}

fn request_admin_action(action: AdminAction) {
    admin_prompt().set(AdminPrompt {
        open: true,
        action: Some(action),
        busy: false,
        error: None,
    });
}

/// Whether the re-authentication prompt is open.
pub fn prompt_is_open() -> bool {
    admin_prompt().with(|prompt| prompt.open)
}

/// Closes the re-authentication prompt unless it is currently submitting.
pub fn cancel_prompt() {
    if !admin_prompt().with(|prompt| prompt.busy) {
        close_admin_prompt();
    }
}

fn close_admin_prompt() {
    admin_prompt().set(AdminPrompt::default());
}

fn current_target() -> Option<(String, String)> {
    let server = store::main_server().get();
    store::settings().with(|settings| {
        settings
            .accounts
            .iter()
            .find(|account| account.server == server)
            .or_else(|| settings.accounts.first())
            .map(|account| (account.server.clone(), account.username.clone()))
    })
}

fn sync_target() {
    let state = admin_state().get_untracked();
    let Some((server, username)) = current_target() else {
        if state.token.is_some()
            || !state.server.is_empty()
            || !state.username.is_empty()
            || state.loading
            || state.error.is_some()
        {
            bump_admin_generation();
            if let Some(token) = state.token {
                let old_server = state.server.clone();
                spawn_bg(async move {
                    auth::revoke_session(&old_server, &token).await;
                });
            }
            admin_prompt().set(AdminPrompt::default());
            admin_state().set(AdminState::default());
        }
        return;
    };
    if state.server != server || state.username != username {
        bump_admin_generation();
        if let Some(token) = state.token.clone() {
            let old_server = state.server.clone();
            spawn_bg(async move {
                auth::revoke_session(&old_server, &token).await;
            });
        }
        admin_prompt().set(AdminPrompt::default());
        admin_state().set(AdminState {
            server,
            username,
            tab: "users".to_string(),
            ..Default::default()
        });
    } else if state.tab.is_empty() {
        admin_state().update(|s| s.tab = "users".to_string());
    }
}

/// Locks the admin session and clears all loaded data. Called when leaving
/// the Admin screen.
pub fn lock_session() {
    bump_admin_generation();
    let state = admin_state().get_untracked();
    if let Some(token) = state.token.clone() {
        let server = state.server.clone();
        spawn_bg(async move {
            auth::revoke_session(&server, &token).await;
        });
    }
    admin_prompt().set(AdminPrompt::default());
    admin_state().set(AdminState {
        server: state.server,
        username: state.username,
        tab: "users".to_string(),
        ..Default::default()
    });
}

/// The Admin workspace inside the main shell.
pub fn screen() -> AnyElement {
    effect(move || {
        let _ = store::main_server().get();
        let _ = store::settings().get();
        sync_target();
    });
    view()
        .relative()
        .flex_col()
        .flex_1()
        .h_full()
        .min_h(px(0.0))
        .child(when(
            move || store::settings().with(|s| s.accounts.is_empty()),
            || {
                view()
                    .flex_1()
                    .h_full()
                    .items_center()
                    .justify_center()
                    .p(px(space::XXL))
                    .child(view().w_full().max_w(px(560.0)).child(empty_state(
                        Icon::Admin,
                        "Connect your Kolimi server",
                        "Add an account in Accounts & Sync to administer users, groups and invites.",
                        Some(button_icon(
                            Icon::Key,
                            "Open Accounts & Sync",
                            ButtonKind::Primary,
                            false,
                            || navigate(Section::Settings),
                        )),
                    )))
            },
        ))
        .child(when(
            move || !store::settings().with(|s| s.accounts.is_empty()),
            admin_workspace,
        ))
        .child(admin_prompt_overlay())
        .into_element()
}

fn admin_workspace() -> impl IntoElement {
    view()
        .flex_col()
        .flex_1()
        .h_full()
        .min_h(px(0.0))
        .child(when(
            move || admin_state().with(|s| s.token.is_none()),
            admin_unlock_view,
        ))
        .child(when(
            move || admin_state().with(|s| s.token.is_some()),
            admin_console,
        ))
}

fn admin_unlock_view() -> impl IntoElement {
    let password = signal(String::new());
    let code = signal(String::new());
    let submit = move || {
        let state = admin_state().get_untracked();
        if state.loading || state.token.is_some() {
            return;
        }
        let pass = password.get_untracked();
        let code_value = code.get_untracked();
        if pass.is_empty() {
            admin_state().update(|s| {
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
        admin_state().update(|s| {
            s.loading = true;
            s.error = None;
        });
        spawn_bg(async move {
            unlock_work(server, username, pass, code_value, password, code).await;
        });
    };
    view()
        .flex_col()
        .flex_1()
        .h_full()
        .min_h(px(0.0))
        .child(
            scroll().flex_1().child(
                view()
                    .w_full()
                    .max_w(px(760.0))
                    .self_center()
                    .px(px(24.0))
                    .py(px(20.0))
                    .flex_col()
                    .gap(px(space::LG))
                    .child(
                        view()
                            .flex_col()
                            .gap(px(4.0))
                            .child(
                                text("Server administration")
                                    .text_size(px(24.0))
                                    .font_weight(FontWeight::BOLD)
                                    .text_color(FG),
                            )
                            .child(
                                text(move || {
                                    let state = admin_state().get();
                                    format!("{} @ {}", state.username, state.server)
                                })
                                .text_size(px(13.0))
                                .text_color(MUTED),
                            ),
                    )
                    .child(
                        card()
                            .gap(px(12.0))
                            .child(section_header(
                                "Unlock administration",
                                "Sign in with an administrator account to manage users, invites, groups and the audit log. Changes require a fresh re-authentication confirmation and are never saved with your password.",
                            ))
                            .child(
                                view()
                                    .flex_col()
                                    .gap(px(10.0))
                                    .child(field(
                                        "Administrator password",
                                        text_input(password, "Account password").masked(true),
                                    ))
                                    .child(field(
                                        "Two-factor / recovery code (if enabled)",
                                        text_input(code, "6-digit or recovery code"),
                                    )),
                            )
                            .child(when(
                                move || admin_state().with(|s| s.error.is_some()),
                                || {
                                    notice(Tone::Danger, move || {
                                        SharedString::from(
                                            admin_state()
                                                .with(|s| s.error.clone())
                                                .unwrap_or_default(),
                                        )
                                    })
                                },
                            ))
                            .child(
                                view()
                                    .flex_row()
                                    .items_center()
                                    .justify_between()
                                    .gap(px(12.0))
                                    .child(
                                        text("This creates a temporary session that is revoked when you lock or leave Admin.")
                                            .text_size(px(type_size::MICRO))
                                            .text_color(FAINT),
                                    )
                                    .child(button(
                                        "Unlock admin",
                                        ButtonKind::Primary,
                                        move || admin_state().with(|s| s.loading),
                                        submit,
                                    )),
                            ),
                    ),
            ),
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
    let generation = bump_admin_generation();
    let login = auth::session_login(&server, &username, &password, &code).await;
    if current_admin_generation() != generation {
        if let Ok(SessionLogin::Success { token, .. }) = login {
            auth::revoke_session(&server, &token).await;
        }
        return;
    }
    match login {
        Ok(SessionLogin::Success { token, is_admin }) => {
            password_signal.set(String::new());
            code_signal.set(String::new());
            if !is_admin {
                auth::revoke_session(&server, &token).await;
                admin_state().update(|s| {
                    if s.server == server && s.username == username {
                        s.loading = false;
                        s.error = Some(format!("{username} is not a server administrator"));
                    }
                });
                return;
            }
            let mut accepted = false;
            if current_admin_generation() == generation {
                admin_state().update(|s| {
                    if s.server == server && s.username == username {
                        s.token = Some(token.clone());
                        s.tab = "users".to_string();
                        s.users = None;
                        s.invites = None;
                        s.groups = None;
                        s.audit = None;
                        s.audit_verify = None;
                        s.flash = None;
                        s.invite_url = None;
                        s.loading = true;
                        s.error = None;
                        accepted = true;
                    }
                });
            }
            if accepted {
                admin_reload();
            } else {
                auth::revoke_session(&server, &token).await;
            }
        }
        Ok(SessionLogin::TotpRequired) => {
            if current_admin_generation() == generation {
                admin_state().update(|s| {
                    if s.server == server && s.username == username {
                        s.loading = false;
                        s.error = Some(format!(
                            "Enter the two-factor or recovery code for {username}"
                        ));
                    }
                });
            }
        }
        Ok(SessionLogin::MfaSetupRequired) => {
            if current_admin_generation() == generation {
                admin_state().update(|s| {
                    if s.server == server && s.username == username {
                        s.loading = false;
                        s.error = Some(
                            "Finish two-factor or passkey setup in the browser app first.".into(),
                        );
                    }
                });
            }
        }
        Err(error) => {
            if current_admin_generation() == generation {
                admin_state().update(|s| {
                    if s.server == server && s.username == username {
                        s.loading = false;
                        s.error = Some(error);
                    }
                });
            }
        }
    }
}

fn admin_client() -> Result<SessionClient, String> {
    let state = admin_state().get_untracked();
    let token = state
        .token
        .ok_or_else(|| "admin session is locked".to_string())?;
    SessionClient::new(&state.server, &token).map_err(|error| error.to_string())
}

fn admin_reload() {
    let state = admin_state().get_untracked();
    let Some(token) = state.token.clone() else {
        return;
    };
    if state.tab.is_empty() {
        admin_state().update(|s| s.tab = "users".to_string());
    }
    let state = admin_state().get_untracked();
    let tab = if state.tab.is_empty() {
        "users".to_string()
    } else {
        state.tab.clone()
    };
    let job = next_admin_job();
    global::<AdminJob>().set(AdminJob(job));
    let generation = current_admin_generation();
    admin_state().update(|s| {
        s.loading = true;
        s.error = None;
    });
    let server = state.server.clone();
    spawn_bg(async move {
        let result: Result<TabData, String> = async {
            let client = SessionClient::new(&server, &token).map_err(|error| error.to_string())?;
            fetch_tab(&client, &tab)
                .await
                .map_err(|error| error.to_string())
        }
        .await;
        if current_admin_generation() != generation || global::<AdminJob>().get_untracked().0 != job
        {
            return;
        }
        admin_state().update(|s| {
            s.loading = false;
            match result {
                Ok(data) => {
                    match data {
                        TabData::Users(page) => s.users = Some(page),
                        TabData::Invites(invites) => s.invites = Some(invites),
                        TabData::Groups(groups) => s.groups = Some(groups),
                        TabData::Audit(page) => s.audit = Some(page),
                    }
                    s.error = None;
                }
                Err(error) => s.error = Some(error),
            }
        });
    });
}

async fn fetch_tab(client: &SessionClient, tab: &str) -> Result<TabData, crate::api::ApiError> {
    match tab {
        "invites" => client.list_invites().await.map(TabData::Invites),
        "groups" => client.list_groups().await.map(TabData::Groups),
        "audit" => client
            .list_audit(200, None, None, None)
            .await
            .map(TabData::Audit),
        _ => client.list_users(500).await.map(TabData::Users),
    }
}

fn switch_tab(tab: &'static str) {
    admin_state().update(|s| {
        s.tab = tab.to_string();
        s.error = None;
    });
    admin_reload();
}

fn admin_console() -> impl IntoElement {
    view()
        .flex_col()
        .flex_1()
        .h_full()
        .min_h(px(0.0))
        .child(
            view()
                .h(px(48.0))
                .px(px(space::LG))
                .flex_row()
                .items_center()
                .gap(px(space::SM))
                .border_b_1()
                .border_b_color(BORDER)
                .bg(BACKGROUND)
                .child(icon(Icon::Admin, 16.0).text_color(MUTED))
                .child(
                    text(move || {
                        let state = admin_state().get();
                        format!("{} @ {}", state.username, state.server)
                    })
                    .text_size(px(type_size::SMALL))
                    .font_weight(FontWeight::SEMIBOLD)
                    .text_color(FG),
                )
                .child(view().flex_1())
                .child(segment(
                    "Users",
                    move || admin_state().with(|s| s.tab == "users"),
                    || switch_tab("users"),
                ))
                .child(segment(
                    "Invites",
                    move || admin_state().with(|s| s.tab == "invites"),
                    || switch_tab("invites"),
                ))
                .child(segment(
                    "Groups",
                    move || admin_state().with(|s| s.tab == "groups"),
                    || switch_tab("groups"),
                ))
                .child(segment(
                    "Audit",
                    move || admin_state().with(|s| s.tab == "audit"),
                    || switch_tab("audit"),
                ))
                .child(icon_button(
                    Icon::Refresh,
                    "Refresh",
                    ButtonKind::Ghost,
                    move || admin_state().with(|s| s.loading),
                    admin_reload,
                ))
                .child(button("Lock", ButtonKind::Secondary, false, lock_session)),
        )
        .child(
            view()
                .flex_col()
                .flex_1()
                .min_h(px(0.0))
                .child(when(
                    move || admin_state().with(|s| s.flash.is_some()),
                    admin_flash_notice,
                ))
                .child(when(
                    move || admin_state().with(|s| s.error.is_some()),
                    || {
                        view().px(px(space::XL)).pt(px(space::MD)).child(notice(
                            Tone::Danger,
                            move || {
                                SharedString::from(
                                    admin_state().with(|s| s.error.clone()).unwrap_or_default(),
                                )
                            },
                        ))
                    },
                ))
                .child(when(
                    move || admin_state().with(|s| s.tab == "users"),
                    users_tab,
                ))
                .child(when(
                    move || admin_state().with(|s| s.tab == "invites"),
                    invites_tab,
                ))
                .child(when(
                    move || admin_state().with(|s| s.tab == "groups"),
                    groups_tab,
                ))
                .child(when(
                    move || admin_state().with(|s| s.tab == "audit"),
                    audit_tab,
                )),
        )
}

fn admin_flash_notice() -> impl IntoElement {
    view()
        .mx(px(space::XL))
        .mt(px(space::MD))
        .flex_col()
        .gap(px(8.0))
        .p(px(space::MD))
        .rounded(px(radius::INSET))
        .bg(WARN_SOFT)
        .border_1()
        .border_color(BORDER)
        .child(
            text("ONE-TIME RESULT")
                .text_size(px(type_size::MICRO))
                .font_weight(FontWeight::SEMIBOLD)
                .text_color(WARN),
        )
        .child(
            text(move || admin_state().with(|s| s.flash.clone().unwrap_or_default()))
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
                .child(button("Copy result", ButtonKind::Secondary, false, || {
                    let text = admin_state().with(|s| s.flash.clone().unwrap_or_default());
                    copy_text(text, "Result copied");
                }))
                .child(button("Dismiss", ButtonKind::Ghost, false, || {
                    admin_state().update(|s| s.flash = None);
                })),
        )
}

fn format_bytes(bytes: i64) -> String {
    let bytes = bytes.max(0) as f64;
    const KB: f64 = 1024.0;
    const MB: f64 = KB * 1024.0;
    const GB: f64 = MB * 1024.0;
    if bytes < KB {
        format!("{} B", bytes as i64)
    } else if bytes < MB {
        format!("{:.1} KB", bytes / KB)
    } else if bytes < GB {
        format!("{:.1} MB", bytes / MB)
    } else {
        format!("{:.1} GB", bytes / GB)
    }
}

fn quota_text(quota_bytes: Option<i64>) -> String {
    match quota_bytes {
        None => "server default".to_string(),
        Some(0) => "unlimited".to_string(),
        Some(bytes) => format_bytes(bytes),
    }
}

fn parse_quota_gb(raw: &str) -> Result<Option<i64>, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    let value: i64 = trimmed.parse().map_err(|_| {
        "Quota must be a whole number of GB (blank = default, 0 = unlimited)".to_string()
    })?;
    if value < 0 {
        return Err("Quota must be zero or positive".to_string());
    }
    if value == 0 {
        return Ok(Some(0));
    }
    value
        .checked_mul(1024 * 1024 * 1024)
        .map(Some)
        .ok_or_else(|| "Quota is too large".to_string())
}

fn tab_loading(label: &'static str) -> impl IntoElement {
    view()
        .flex_1()
        .items_center()
        .justify_center()
        .p(px(space::XXL))
        .child(
            view()
                .flex_col()
                .items_center()
                .gap(px(space::SM))
                .child(skeleton(220.0, 14.0))
                .child(skeleton(300.0, 12.0))
                .child(
                    text(label)
                        .text_size(px(type_size::SMALL))
                        .text_color(MUTED),
                ),
        )
}

fn users_tab() -> impl IntoElement {
    let new_username = signal(String::new());
    let new_password = signal(String::new());
    let new_quota = signal(String::new());
    let new_admin = signal(false);
    let create = move || {
        let username = new_username.get_untracked().trim().to_string();
        let password = new_password.get_untracked();
        if username.is_empty() {
            store::error("Enter a username");
            return;
        }
        if password.chars().count() < 10 {
            store::error("Initial password must be at least 10 characters");
            return;
        }
        let quota_bytes = match parse_quota_gb(&new_quota.get_untracked()) {
            Ok(quota) => quota,
            Err(error) => {
                store::error(error);
                return;
            }
        };
        let admin = new_admin.get_untracked();
        request_admin_action(AdminAction::CreateUser {
            username,
            password,
            admin,
            quota_bytes,
        });
        new_username.set(String::new());
        new_password.set(String::new());
        new_quota.set(String::new());
        new_admin.set(false);
    };
    scroll().flex_1().child(
        view()
            .w_full()
            .max_w(px(980.0))
            .self_center()
            .px(px(space::XXL))
            .py(px(space::XL))
            .flex_col()
            .gap(px(space::MD))
            .child(
                card()
                    .gap(px(10.0))
                    .child(section_header(
                        "Create user",
                        "Create a local account directly. New accounts must set up two-factor authentication at first sign-in.",
                    ))
                    .child(
                        view()
                            .flex_row()
                            .items_end()
                            .gap(px(8.0))
                            .flex_wrap()
                            .child(field(
                                "Username",
                                text_input(new_username, "username"),
                            ))
                            .child(field(
                                "Initial password",
                                text_input(new_password, "At least 10 characters").masked(true),
                            ))
                            .child(field(
                                "Quota in GB (blank = default, 0 = unlimited)",
                                text_input(new_quota, "default"),
                            )),
                    )
                    .child(
                        view()
                            .flex_row()
                            .items_center()
                            .justify_between()
                            .gap(px(12.0))
                            .child(checkbox_row(
                                new_admin,
                                "Grant administrator rights",
                                |_| {},
                            ))
                            .child(button(
                                "Create user",
                                ButtonKind::Primary,
                                false,
                                create,
                            )),
                    ),
            )
            .child(dynamic(move || {
                let state = admin_state().get();
                let Some(page) = state.users else {
                    if state.loading {
                        return tab_loading("Loading users…").into_element();
                    }
                    return view().into_element();
                };
                if page.users.is_empty() {
                    return text("No users found.")
                        .text_size(px(type_size::SMALL))
                        .text_color(MUTED)
                        .into_element();
                }
                view()
                    .flex_col()
                    .gap(px(space::SM))
                    .children(page.users.into_iter().map(admin_user_row))
                    .into_element()
            })),
    )
}

fn admin_user_row(user: AdminUser) -> AnyElement {
    let username = user.username.clone();
    let quota_input = signal(
        user.quota_bytes
            .filter(|bytes| *bytes > 0)
            .map(|bytes| (bytes / (1024 * 1024 * 1024)).to_string())
            .unwrap_or_default(),
    );
    let set_quota_name = username.clone();
    let disable_name = username.clone();
    let admin_name = username.clone();
    let logout_name = username.clone();
    let recover_name = username.clone();
    let delete_name = username.clone();
    let disabled = user.disabled;
    let is_admin = user.is_admin;
    let display_line = match (&user.display_name, &user.email) {
        (Some(name), Some(email)) if !name.trim().is_empty() => {
            format!("{name} · {email}")
        }
        (Some(name), _) if !name.trim().is_empty() => name.clone(),
        (_, Some(email)) if !email.trim().is_empty() => email.clone(),
        _ => format!("User #{}", user.id),
    };
    let usage = format!(
        "{} of {} · created {}",
        format_bytes(user.used_bytes),
        quota_text(user.quota_bytes),
        relative_time(Some(user.created_at))
    );
    card()
        .gap(px(10.0))
        .child(
            view()
                .flex_row()
                .items_center()
                .gap(px(12.0))
                .child(
                    view()
                        .size(px(34.0))
                        .flex_none()
                        .items_center()
                        .justify_center()
                        .rounded(px(radius::SMALL))
                        .bg(ACCENT_SOFT)
                        .child(
                            text(username
                                .chars()
                                .next()
                                .map(|ch| ch.to_uppercase().collect::<String>())
                                .unwrap_or_else(|| "?".to_string()))
                            .text_size(px(type_size::SMALL))
                            .font_weight(FontWeight::BOLD)
                            .text_color(ACCENT),
                        ),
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
                                .flex_wrap()
                                .child(
                                    text(username.clone())
                                        .text_size(px(type_size::BODY))
                                        .font_weight(FontWeight::SEMIBOLD)
                                        .text_color(FG),
                                )
                                .when(is_admin, |row| row.child(badge("Admin", Tone::Accent)))
                                .when(disabled, |row| row.child(badge("Disabled", Tone::Danger)))
                                .when(user.must_change_password, |row| {
                                    row.child(badge("Must change password", Tone::Warn))
                                }),
                        )
                        .child(
                            text(display_line)
                                .text_size(px(type_size::SMALL))
                                .text_color(MUTED)
                                .number_of_lines(1),
                        )
                        .child(
                            text(usage)
                                .text_size(px(type_size::MICRO))
                                .text_color(FAINT)
                                .number_of_lines(1),
                        ),
                ),
        )
        .child(
            view()
                .flex_row()
                .items_center()
                .gap(px(6.0))
                .flex_wrap()
                .child(button(
                    if disabled { "Enable" } else { "Disable" },
                    ButtonKind::Secondary,
                    false,
                    move || {
                        request_admin_action(AdminAction::SetDisabled {
                            username: disable_name.clone(),
                            disabled: !disabled,
                        });
                    },
                ))
                .child(button(
                    if is_admin { "Revoke admin" } else { "Grant admin" },
                    ButtonKind::Secondary,
                    false,
                    move || {
                        request_admin_action(AdminAction::SetAdmin {
                            username: admin_name.clone(),
                            admin: !is_admin,
                        });
                    },
                ))
                .child(button("Log out", ButtonKind::Secondary, false, move || {
                    request_admin_action(AdminAction::LogoutUser {
                        username: logout_name.clone(),
                    });
                }))
                .child(button("Recover", ButtonKind::Secondary, false, move || {
                    let target = recover_name.clone();
                    let answer = alert_dialog()
                        .title(format!("Recover account {}?", target))
                        .description("Drops all sessions, clears TOTP and passkeys, and generates a new temporary password shown once.")
                        .cancel("cancel", "Cancel")
                        .destructive("recover", "Recover")
                        .show();
                    spawn_bg(async move {
                        if answer
                            .await
                            .is_ok_and(|answer| answer.action.as_deref() == Some("recover"))
                        {
                            request_admin_action(AdminAction::RecoverUser { username: target });
                        }
                    });
                }))
                .child(button("Delete", ButtonKind::Danger, false, move || {
                    let target = delete_name.clone();
                    let answer = alert_dialog()
                        .title(format!("Delete user {}?", target))
                        .description("This removes the account, its files, shares and search index. This cannot be undone.")
                        .cancel("cancel", "Cancel")
                        .destructive("delete", "Delete user")
                        .show();
                    spawn_bg(async move {
                        if answer
                            .await
                            .is_ok_and(|answer| answer.action.as_deref() == Some("delete"))
                        {
                            request_admin_action(AdminAction::DeleteUser { username: target });
                        }
                    });
                })),
        )
        .child(
            view()
                .flex_row()
                .items_end()
                .gap(px(8.0))
                .child(field(
                    "Quota in GB (blank = default, 0 = unlimited)",
                    text_input(quota_input, "default"),
                ))
                .child(button("Set quota", ButtonKind::Secondary, false, move || {
                    match parse_quota_gb(&quota_input.get_untracked()) {
                        Ok(quota_bytes) => request_admin_action(AdminAction::SetQuota {
                            username: set_quota_name.clone(),
                            quota_bytes,
                        }),
                        Err(error) => store::error(error),
                    }
                })),
        )
        .into_element()
}

fn invites_tab() -> impl IntoElement {
    let username = signal(String::new());
    let display_name = signal(String::new());
    let email = signal(String::new());
    let expiry = signal("7d".to_string());
    let expiry_options = [
        ("1d".to_string(), "1 day"),
        ("7d".to_string(), "7 days"),
        ("30d".to_string(), "30 days"),
    ];
    let create = move || {
        let user = username.get_untracked().trim().to_string();
        if user.is_empty() {
            store::error("Enter a username for the invite");
            return;
        }
        let expires_in_secs = match expiry.get_untracked().as_str() {
            "1d" => 86_400,
            "30d" => 30 * 86_400,
            _ => 7 * 86_400,
        };
        request_admin_action(AdminAction::CreateInvite {
            username: user,
            display_name: display_name.get_untracked(),
            email: email.get_untracked(),
            expires_in_secs,
        });
        username.set(String::new());
        display_name.set(String::new());
        email.set(String::new());
    };
    scroll().flex_1().child(
        view()
            .w_full()
            .max_w(px(980.0))
            .self_center()
            .px(px(space::XXL))
            .py(px(space::XL))
            .flex_col()
            .gap(px(space::MD))
            .child(
                card()
                    .gap(px(10.0))
                    .child(section_header(
                        "Create invite",
                        "Generate a one-time onboarding link for a new account. The link is shown once and expires at the chosen time.",
                    ))
                    .child(
                        view()
                            .flex_row()
                            .items_end()
                            .gap(px(8.0))
                            .flex_wrap()
                            .child(field(
                                "Username",
                                text_input(username, "username"),
                            ))
                            .child(field(
                                "Display name (optional)",
                                text_input(display_name, "Display name"),
                            ))
                            .child(field(
                                "Email (optional)",
                                text_input(email, "name@example.com"),
                            ))
                            .child(field(
                                "Lifetime",
                                segmented(&expiry_options, expiry),
                            )),
                    )
                    .child(
                        view()
                            .flex_row()
                            .justify_end()
                            .child(button(
                                "Create invite",
                                ButtonKind::Primary,
                                false,
                                create,
                            )),
                    ),
            )
            .child(when(
                move || admin_state().with(|s| s.invite_url.is_some()),
                invite_url_panel,
            ))
            .child(dynamic(move || {
                let state = admin_state().get();
                let Some(invites) = state.invites else {
                    if state.loading {
                        return tab_loading("Loading invites…").into_element();
                    }
                    return view().into_element();
                };
                if invites.is_empty() {
                    return text("No pending invites.")
                        .text_size(px(type_size::SMALL))
                        .text_color(MUTED)
                        .into_element();
                }
                view()
                    .flex_col()
                    .gap(px(space::SM))
                    .children(invites.into_iter().map(invite_row))
                    .into_element()
            })),
    )
}

fn invite_url_panel() -> impl IntoElement {
    view()
        .flex_col()
        .gap(px(6.0))
        .p(px(space::MD))
        .rounded(px(radius::INSET))
        .bg(WARN_SOFT)
        .border_1()
        .border_color(BORDER)
        .child(
            text("INVITE LINK · SHOWN ONCE")
                .text_size(px(type_size::MICRO))
                .font_weight(FontWeight::SEMIBOLD)
                .text_color(WARN),
        )
        .child(
            text(move || admin_state().with(|s| s.invite_url.clone().unwrap_or_default()))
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
                .child(button("Copy link", ButtonKind::Secondary, false, || {
                    let url = admin_state().with(|s| s.invite_url.clone().unwrap_or_default());
                    copy_text(url, "Invite link copied");
                }))
                .child(button("Dismiss", ButtonKind::Ghost, false, || {
                    admin_state().update(|s| s.invite_url = None);
                })),
        )
}

fn invite_row(invite: InviteInfo) -> AnyElement {
    let username = invite.username.clone();
    let profile = match (&invite.display_name, &invite.email) {
        (Some(name), Some(email)) if !name.trim().is_empty() => format!("{name} · {email}"),
        (Some(name), _) if !name.trim().is_empty() => name.clone(),
        (_, Some(email)) if !email.trim().is_empty() => email.clone(),
        _ => "No profile details".to_string(),
    };
    let expiry = if invite.expired {
        "Expired".to_string()
    } else {
        let remaining = invite.expires_at - crate::config::now_ms();
        if remaining <= 0 {
            "Expired".to_string()
        } else {
            let hours = remaining / 3_600_000;
            if hours >= 24 {
                format!("Expires in {}d", hours / 24)
            } else {
                format!("Expires in {}h", hours.max(1))
            }
        }
    };
    card()
        .p(px(space::MD))
        .child(
            view()
                .flex_row()
                .items_center()
                .gap(px(12.0))
                .child(
                    view()
                        .size(px(32.0))
                        .flex_none()
                        .items_center()
                        .justify_center()
                        .rounded(px(radius::SMALL))
                        .bg(SURFACE_2)
                        .child(icon(Icon::Users, 16.0).text_color(ACCENT)),
                )
                .child(
                    view()
                        .flex_col()
                        .flex_1()
                        .min_w(px(0.0))
                        .gap(px(2.0))
                        .child(
                            text(invite.username.clone())
                                .text_size(px(type_size::BODY))
                                .font_weight(FontWeight::MEDIUM)
                                .text_color(FG),
                        )
                        .child(
                            text(profile)
                                .text_size(px(type_size::SMALL))
                                .text_color(MUTED),
                        )
                        .child(
                            text(format!(
                                "{expiry} · created {}",
                                relative_time(Some(invite.created_at))
                            ))
                            .text_size(px(type_size::MICRO))
                            .text_color(FAINT),
                        ),
                )
                .child(button("Revoke", ButtonKind::Danger, false, move || {
                    let target = username.clone();
                    let answer = alert_dialog()
                        .title(format!("Revoke invite for {target}?"))
                        .description("The onboarding link will stop working immediately.")
                        .cancel("cancel", "Cancel")
                        .destructive("revoke", "Revoke")
                        .show();
                    let id = invite.id;
                    spawn_bg(async move {
                        if answer
                            .await
                            .is_ok_and(|answer| answer.action.as_deref() == Some("revoke"))
                        {
                            request_admin_action(AdminAction::RevokeInvite {
                                id,
                                username: target,
                            });
                        }
                    });
                })),
        )
        .into_element()
}

fn groups_tab() -> impl IntoElement {
    let name = signal(String::new());
    let create = move || {
        let value = name.get_untracked().trim().to_string();
        if value.is_empty() {
            store::error("Enter a group name");
            return;
        }
        request_admin_action(AdminAction::CreateGroup { name: value });
        name.set(String::new());
    };
    scroll().flex_1().child(
        view()
            .w_full()
            .max_w(px(980.0))
            .self_center()
            .px(px(space::XXL))
            .py(px(space::XL))
            .flex_col()
            .gap(px(space::MD))
            .child(
                card()
                    .gap(px(10.0))
                    .child(section_header(
                        "Create group",
                        "Groups make it easier to share with several people. Changing membership requires re-sharing affected encrypted folders.",
                    ))
                    .child(
                        view()
                            .flex_row()
                            .items_end()
                            .gap(px(8.0))
                            .child(field("Group name", text_input(name, "e.g. design")))
                            .child(button("Create group", ButtonKind::Primary, false, create)),
                    ),
            )
            .child(dynamic(move || {
                let state = admin_state().get();
                let Some(groups) = state.groups else {
                    if state.loading {
                        return tab_loading("Loading groups…").into_element();
                    }
                    return view().into_element();
                };
                if groups.is_empty() {
                    return text("No groups yet.")
                        .text_size(px(type_size::SMALL))
                        .text_color(MUTED)
                        .into_element();
                }
                view()
                    .flex_col()
                    .gap(px(space::SM))
                    .children(groups.into_iter().map(group_row))
                    .into_element()
            })),
    )
}

fn group_row(group: GroupInfo) -> AnyElement {
    let name = group.name.clone();
    let delete_name = name.clone();
    let member_input = signal(String::new());
    let add_group = name.clone();
    let add = move || {
        let member = member_input.get_untracked().trim().to_string();
        if member.is_empty() {
            store::error("Enter a username to add");
            return;
        }
        request_admin_action(AdminAction::AddGroupMember {
            group: add_group.clone(),
            username: member,
        });
        member_input.set(String::new());
    };
    card()
        .gap(px(10.0))
        .child(
            view()
                .flex_row()
                .items_center()
                .justify_between()
                .gap(px(12.0))
                .child(
                    view()
                        .flex_row()
                        .items_center()
                        .gap(px(8.0))
                        .child(icon(Icon::Users, 16.0).text_color(ACCENT))
                        .child(
                            text(name.clone())
                                .text_size(px(type_size::BODY))
                                .font_weight(FontWeight::SEMIBOLD)
                                .text_color(FG),
                        )
                        .child(
                            text(format!(
                                "{} member{}",
                                group.members.len(),
                                if group.members.len() == 1 { "" } else { "s" }
                            ))
                            .text_size(px(type_size::SMALL))
                            .text_color(MUTED),
                        ),
                )
                .child(button(
                    "Delete group",
                    ButtonKind::Danger,
                    false,
                    move || {
                        let target = delete_name.clone();
                        let answer = alert_dialog()
                            .title(format!("Delete group {target}?"))
                            .description(
                                "Group shares granted through this group will stop working.",
                            )
                            .cancel("cancel", "Cancel")
                            .destructive("delete", "Delete group")
                            .show();
                        spawn_bg(async move {
                            if answer
                                .await
                                .is_ok_and(|answer| answer.action.as_deref() == Some("delete"))
                            {
                                request_admin_action(AdminAction::DeleteGroup { name: target });
                            }
                        });
                    },
                )),
        )
        .child(
            view()
                .flex_row()
                .items_center()
                .gap(px(6.0))
                .flex_wrap()
                .when(group.members.is_empty(), |row| {
                    row.child(
                        text("No members yet.")
                            .text_size(px(type_size::SMALL))
                            .text_color(MUTED),
                    )
                })
                .children(group.members.into_iter().map(|member| {
                    let group_name = name.clone();
                    let member_name = member.clone();
                    view()
                        .flex_row()
                        .items_center()
                        .gap(px(4.0))
                        .px(px(8.0))
                        .py(px(4.0))
                        .rounded(px(radius::PILL))
                        .bg(SURFACE_2)
                        .border_1()
                        .border_color(BORDER)
                        .child(
                            text(member.clone())
                                .text_size(px(type_size::SMALL))
                                .text_color(FG),
                        )
                        .child(icon_button(
                            Icon::Close,
                            "Remove member",
                            ButtonKind::Ghost,
                            false,
                            move || {
                                request_admin_action(AdminAction::RemoveGroupMember {
                                    group: group_name.clone(),
                                    username: member_name.clone(),
                                });
                            },
                        ))
                })),
        )
        .child(
            view()
                .flex_row()
                .items_end()
                .gap(px(8.0))
                .child(field("Add member", text_input(member_input, "username")))
                .child(button("Add member", ButtonKind::Secondary, false, add)),
        )
        .into_element()
}

fn audit_tab() -> impl IntoElement {
    let action = signal(String::new());
    let subject = signal(String::new());
    let reload = move || {
        let state = admin_state().get_untracked();
        let Some(token) = state.token.clone() else {
            return;
        };
        let action_value = action.get_untracked().trim().to_string();
        let subject_value = subject.get_untracked().trim().to_string();
        let job = next_admin_job();
        global::<AdminJob>().set(AdminJob(job));
        let generation = current_admin_generation();
        admin_state().update(|s| {
            s.loading = true;
            s.error = None;
        });
        let server = state.server.clone();
        spawn_bg(async move {
            let result = async {
                let client =
                    SessionClient::new(&server, &token).map_err(|error| error.to_string())?;
                client
                    .list_audit(
                        200,
                        (!action_value.is_empty()).then_some(action_value.as_str()),
                        (!subject_value.is_empty()).then_some(subject_value.as_str()),
                        None,
                    )
                    .await
                    .map_err(|error| error.to_string())
            }
            .await;
            if current_admin_generation() != generation
                || global::<AdminJob>().get_untracked().0 != job
            {
                return;
            }
            admin_state().update(|s| {
                s.loading = false;
                match result {
                    Ok(page) => {
                        s.audit = Some(page);
                        s.error = None;
                    }
                    Err(error) => s.error = Some(error),
                }
            });
        });
    };
    let verify = move || {
        let Ok(client) = admin_client() else {
            return;
        };
        let generation = current_admin_generation();
        spawn_bg(async move {
            let result = client.verify_audit().await;
            if current_admin_generation() != generation {
                return;
            }
            match result {
                Ok(result) => admin_state().update(|s| s.audit_verify = Some(result)),
                Err(error) => admin_state().update(|s| s.error = Some(error.to_string())),
            }
        });
    };
    scroll().flex_1().child(
        view()
            .w_full()
            .max_w(px(980.0))
            .self_center()
            .px(px(space::XXL))
            .py(px(space::XL))
            .flex_col()
            .gap(px(space::MD))
            .child(
                card()
                    .gap(px(10.0))
                    .child(section_header(
                        "Audit log",
                        "Newest-first server audit entries. Chain hashes stay on the server; verification checks signatures and anchors.",
                    ))
                    .child(
                        view()
                            .flex_row()
                            .items_end()
                            .gap(px(8.0))
                            .flex_wrap()
                            .child(field(
                                "Action filter",
                                text_input(action, "e.g. user.add"),
                            ))
                            .child(field(
                                "Subject filter",
                                text_input(subject, "username or path"),
                            ))
                            .child(button("Apply filters", ButtonKind::Secondary, false, reload))
                            .child(button("Verify chain", ButtonKind::Primary, false, verify)),
                    )
                    .child(when(
                        move || admin_state().with(|s| s.audit_verify.is_some()),
                        audit_verify_panel,
                    )),
            )
            .child(dynamic(move || {
                let state = admin_state().get();
                let Some(page) = state.audit else {
                    if state.loading {
                        return tab_loading("Loading audit log…").into_element();
                    }
                    return view().into_element();
                };
                if page.entries.is_empty() {
                    return text("No audit entries match.")
                        .text_size(px(type_size::SMALL))
                        .text_color(MUTED)
                        .into_element();
                }
                view()
                    .flex_col()
                    .gap(px(space::SM))
                    .child(
                        text(format!(
                            "{} entries{}",
                            page.entries.len(),
                            if page.has_more { " (newest page)" } else { "" }
                        ))
                        .text_size(px(type_size::MICRO))
                        .text_color(FAINT),
                    )
                    .children(page.entries.into_iter().map(audit_row))
                    .into_element()
            })),
    )
}

fn audit_verify_panel() -> impl IntoElement {
    view()
        .flex_col()
        .gap(px(6.0))
        .p(px(space::MD))
        .rounded(px(radius::INSET))
        .bg(BG_SOFT)
        .border_1()
        .border_color(BORDER)
        .child(
            text(move || {
                admin_state().with(|s| match &s.audit_verify {
                    Some(result) if result.ok => "Audit chain verified".to_string(),
                    Some(_) => "Audit chain FAILED verification".to_string(),
                    None => "Audit chain".to_string(),
                })
            })
            .text_size(px(type_size::SMALL))
            .font_weight(FontWeight::SEMIBOLD)
            .text_color(move || {
                admin_state().with(|s| match &s.audit_verify {
                    Some(result) if result.ok => OK,
                    Some(_) => DANGER,
                    None => MUTED,
                })
            }),
        )
        .child(
            text(move || {
                admin_state().with(|s| {
                    let Some(result) = &s.audit_verify else {
                        return String::new();
                    };
                    let mut text = format!(
                        "{} entries · {} checkpoints ({} signed, {} unsigned) · {} signatures verified · {} anchors checked · trust: {}",
                        result.entries,
                        result.checkpoints,
                        result.signed_checkpoints,
                        result.unsigned_checkpoints,
                        result.verified_signatures,
                        result.anchors_checked,
                        result.trust_source
                    );
                    if result.rollback_detected {
                        text.push_str(" · rollback detected");
                    }
                    if let Some(first_bad) = result.first_bad {
                        text.push_str(&format!(" · first bad entry {first_bad}"));
                    }
                    text
                })
            })
            .text_size(px(type_size::MICRO))
            .text_color(MUTED),
        )
}

fn audit_row(entry: AuditEntryView) -> AnyElement {
    let details = match &entry.details {
        serde_json::Value::Null => String::new(),
        serde_json::Value::String(text) if text.is_empty() => String::new(),
        value => serde_json::to_string(value).unwrap_or_default(),
    };
    let has_details = !details.is_empty();
    let details_text = details.clone();
    let actor = entry
        .actor
        .clone()
        .filter(|actor| !actor.is_empty())
        .unwrap_or_else(|| "system".to_string());
    view()
        .flex_row()
        .items_start()
        .gap(px(10.0))
        .p(px(10.0))
        .rounded(px(radius::CONTROL))
        .border_1()
        .border_color(BORDER)
        .bg(SURFACE)
        .child(
            view()
                .size(px(28.0))
                .flex_none()
                .items_center()
                .justify_center()
                .rounded(px(radius::SMALL))
                .bg(SURFACE_2)
                .child(icon(Icon::Shield, 14.0).text_color(MUTED)),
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
                        .flex_wrap()
                        .child(
                            text(entry.action.clone())
                                .text_size(px(type_size::SMALL))
                                .font_family("monospace")
                                .font_weight(FontWeight::SEMIBOLD)
                                .text_color(ACCENT),
                        )
                        .child(
                            text(format!("by {actor}"))
                                .text_size(px(type_size::MICRO))
                                .text_color(MUTED),
                        )
                        .child(
                            text(relative_time(Some(entry.ts)))
                                .text_size(px(type_size::MICRO))
                                .text_color(FAINT),
                        ),
                )
                .child(
                    text(format!("subject: {}", entry.subject))
                        .text_size(px(type_size::SMALL))
                        .text_color(FG)
                        .number_of_lines(1),
                )
                .child(when(
                    move || has_details,
                    move || {
                        text(details_text.clone())
                            .text_size(px(type_size::MICRO))
                            .font_family("monospace")
                            .text_color(MUTED)
                            .number_of_lines(2)
                    },
                )),
        )
        .into_element()
}

fn admin_prompt_overlay() -> impl IntoElement {
    when(move || admin_prompt().get().open, admin_prompt_card).into_element()
}

fn admin_prompt_card() -> impl IntoElement {
    let password = signal(String::new());
    let code = signal(String::new());
    let submit = move || {
        let prompt = admin_prompt().get_untracked();
        if prompt.busy {
            return;
        }
        let Some(action) = prompt.action.clone() else {
            return;
        };
        let password_value = password.get_untracked();
        let code_value = code.get_untracked();
        if password_value.is_empty() {
            admin_prompt().update(|p| p.error = Some("Enter your account password".into()));
            return;
        }
        let state = admin_state().get_untracked();
        let Some(token) = state.token.clone() else {
            return;
        };
        let generation = current_admin_generation();
        admin_prompt().update(|p| {
            p.busy = true;
            p.error = None;
        });
        spawn_bg(async move {
            let result: Result<String, String> = async {
                let client =
                    SessionClient::new(&state.server, &token).map_err(|error| error.to_string())?;
                let reauth = client
                    .reauth(&password_value, &code_value)
                    .await
                    .map_err(|error| error.to_string())?;
                run_admin_action(&client.with_reauth(&reauth), &action, generation).await
            }
            .await;
            if current_admin_generation() != generation {
                return;
            }
            match result {
                Ok(message) => {
                    admin_prompt().set(AdminPrompt::default());
                    store::okay(message);
                    admin_reload();
                }
                Err(error) => {
                    admin_prompt().update(|p| {
                        p.busy = false;
                        p.error = Some(error);
                    });
                }
            }
        });
    };
    let cancel = move || {
        if !admin_prompt().get_untracked().busy {
            close_admin_prompt();
        }
    };
    view()
        .absolute()
        .inset(px(0.0))
        .z_index(1200)
        .bg(BACKDROP)
        .items_center()
        .justify_center()
        .child(
            view()
                .w(px(430.0))
                .max_w(relative(0.92))
                .flex_col()
                .gap(px(12.0))
                .p(px(16.0))
                .rounded(px(radius::CARD))
                .border_1()
                .border_color(BORDER_STRONG)
                .bg(OVERLAY)
                .shadow_lg()
                .child(
                    text("Confirm it's you")
                        .text_size(px(type_size::HEADING))
                        .font_weight(FontWeight::SEMIBOLD)
                        .text_color(FG),
                )
                .child(
                    text(move || {
                        admin_prompt()
                            .with(|p| p.action.as_ref().map(AdminAction::summary))
                            .unwrap_or_default()
                    })
                    .text_size(px(type_size::SMALL))
                    .text_color(MUTED),
                )
                .child(
                    text("Enter your account password and, if enabled, a fresh two-factor code. If you just unlocked the console, wait for the next 30-second code.")
                        .text_size(px(type_size::MICRO))
                        .text_color(FAINT),
                )
                .child(field(
                    "Account password",
                    text_input(password, "Account password").masked(true),
                ))
                .child(field(
                    "Two-factor / recovery code (if enabled)",
                    text_input(code, "6-digit or recovery code"),
                ))
                .child(when(
                    move || admin_prompt().with(|p| p.error.is_some()),
                    || {
                        notice(Tone::Danger, move || {
                            SharedString::from(
                                admin_prompt()
                                    .with(|p| p.error.clone())
                                    .unwrap_or_default(),
                            )
                        })
                    },
                ))
                .child(
                    view()
                        .flex_row()
                        .justify_end()
                        .gap(px(8.0))
                        .child(button("Cancel", ButtonKind::Ghost, false, cancel))
                        .child(button(
                            "Confirm",
                            ButtonKind::Primary,
                            move || admin_prompt().with(|p| p.busy),
                            submit,
                        )),
                ),
        )
        .into_element()
}

async fn run_admin_action(
    client: &SessionClient,
    action: &AdminAction,
    generation: u64,
) -> Result<String, String> {
    match action {
        AdminAction::SetDisabled { username, disabled } => {
            client
                .set_user_disabled(username, *disabled)
                .await
                .map_err(|error| error.to_string())?;
            Ok(format!(
                "{} {username}",
                if *disabled { "Disabled" } else { "Enabled" }
            ))
        }
        AdminAction::SetAdmin { username, admin } => {
            client
                .set_user_admin(username, *admin)
                .await
                .map_err(|error| error.to_string())?;
            Ok(format!(
                "{} administrator rights {} {username}",
                if *admin { "Granted" } else { "Revoked" },
                if *admin { "to" } else { "from" }
            ))
        }
        AdminAction::SetQuota {
            username,
            quota_bytes,
        } => {
            client
                .set_user_quota(username, *quota_bytes)
                .await
                .map_err(|error| error.to_string())?;
            Ok(format!("Updated quota for {username}"))
        }
        AdminAction::DeleteUser { username } => {
            client
                .delete_user(username)
                .await
                .map_err(|error| error.to_string())?;
            Ok(format!("Deleted user {username}"))
        }
        AdminAction::RecoverUser { username } => {
            let result = client
                .recover_user(username, None, false, false)
                .await
                .map_err(|error| error.to_string())?;
            let mut message = format!(
                "Recovered {} · {} sessions dropped · {} passkeys removed · {} app passwords revoked",
                result.username,
                result.sessions_dropped,
                result.passkeys_removed,
                result.app_passwords_revoked
            );
            if let Some(password) = result.password {
                message.push_str(&format!("\nTemporary password: {password}"));
            }
            if current_admin_generation() == generation {
                admin_state().update(|s| s.flash = Some(message));
            }
            Ok(format!("Recovered account {username}"))
        }
        AdminAction::LogoutUser { username } => {
            let result = client
                .logout_user(username)
                .await
                .map_err(|error| error.to_string())?;
            Ok(format!(
                "Signed out {} session{} for {username}",
                result.sessions_revoked,
                if result.sessions_revoked == 1 {
                    ""
                } else {
                    "s"
                }
            ))
        }
        AdminAction::CreateUser {
            username,
            password,
            admin,
            quota_bytes,
        } => {
            client
                .create_user(&NewAdminUser {
                    username: username.clone(),
                    password: password.clone(),
                    admin: *admin,
                    quota_bytes: *quota_bytes,
                    display_name: None,
                    email: None,
                    must_change_password: false,
                })
                .await
                .map_err(|error| error.to_string())?;
            Ok(format!("Created user {username}"))
        }
        AdminAction::CreateInvite {
            username,
            display_name,
            email,
            expires_in_secs,
        } => {
            let created = client
                .create_invite(
                    username,
                    (!display_name.trim().is_empty()).then_some(display_name.as_str()),
                    (!email.trim().is_empty()).then_some(email.as_str()),
                    Some(*expires_in_secs),
                )
                .await
                .map_err(|error| error.to_string())?;
            let url = invite_full_url(client.base_url(), &created);
            if current_admin_generation() == generation {
                admin_state().update(|s| s.invite_url = Some(url));
            }
            Ok(format!("Invite created for {}", created.username))
        }
        AdminAction::RevokeInvite { id, username } => {
            client
                .revoke_invite(*id)
                .await
                .map_err(|error| error.to_string())?;
            Ok(format!("Revoked invite for {username}"))
        }
        AdminAction::CreateGroup { name } => {
            client
                .create_group(name)
                .await
                .map_err(|error| error.to_string())?;
            Ok(format!("Created group {name}"))
        }
        AdminAction::DeleteGroup { name } => {
            client
                .delete_group(name)
                .await
                .map_err(|error| error.to_string())?;
            Ok(format!("Deleted group {name}"))
        }
        AdminAction::AddGroupMember { group, username } => {
            client
                .add_group_member(group, username)
                .await
                .map_err(|error| error.to_string())?;
            Ok(format!("Added {username} to {group}"))
        }
        AdminAction::RemoveGroupMember { group, username } => {
            client
                .remove_group_member(group, username)
                .await
                .map_err(|error| error.to_string())?;
            Ok(format!("Removed {username} from {group}"))
        }
    }
}

fn invite_full_url(server: &str, invite: &CreatedInvite) -> String {
    if invite.url.starts_with("http://") || invite.url.starts_with("https://") {
        invite.url.clone()
    } else {
        format!(
            "{}/{}",
            server.trim_end_matches('/'),
            invite.url.trim_start_matches('/')
        )
    }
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quota_parsing_accepts_blank_zero_and_gb() {
        assert_eq!(parse_quota_gb(""), Ok(None));
        assert_eq!(parse_quota_gb(" 0 "), Ok(Some(0)));
        assert_eq!(parse_quota_gb("2"), Ok(Some(2 * 1024 * 1024 * 1024)));
        assert!(parse_quota_gb("-1").is_err());
        assert!(parse_quota_gb("lots").is_err());
    }

    #[test]
    fn invite_urls_resolve_relative_links() {
        let invite = CreatedInvite {
            username: "dave".into(),
            url: "/invite#token=abc".into(),
            ..Default::default()
        };
        assert_eq!(
            invite_full_url("https://cloud.example/", &invite),
            "https://cloud.example/invite#token=abc"
        );
        let absolute = CreatedInvite {
            url: "https://elsewhere.example/invite#token=x".into(),
            ..Default::default()
        };
        assert_eq!(
            invite_full_url("https://cloud.example", &absolute),
            "https://elsewhere.example/invite#token=x"
        );
    }
}
