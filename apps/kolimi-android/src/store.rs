//! Android client state and actions: account storage, onboarding, browser
//! pairing and root browsing over the shared `kolimi-client` core.

use std::time::Duration;

use nsh_core::prelude::*;

use kolimi_client::api::{ApiClient, BrowseResponse};
use kolimi_client::auth::{self, PairPoll, PairStart, SessionLogin};
use kolimi_client::config::{self, Account, Settings};
use kolimi_client::secrets::Secrets;

use crate::storage;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Section {
    #[default]
    Files,
    Shared,
    Recent,
    Settings,
}

impl Section {
    pub const fn title(self) -> &'static str {
        match self {
            Section::Files => "Files",
            Section::Shared => "Shared",
            Section::Recent => "Recent",
            Section::Settings => "Settings",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Default)]
pub struct UiState {
    pub section: Section,
    pub busy: bool,
    pub notice: String,
    pub notice_error: bool,
    pub pairing: Option<PairStart>,
}

#[derive(Debug, Clone, PartialEq, Default)]
pub struct FilesState {
    pub path: String,
    pub entries: Vec<kolimi_client::api::BrowseEntry>,
    pub loaded: bool,
    pub loading: bool,
    pub error: String,
}

#[derive(Debug, Clone, PartialEq, Default)]
pub struct ActiveAccount(pub Option<(String, String)>);

pub fn settings() -> Signal<Settings> {
    global::<Settings>()
}

pub fn ui_state() -> Signal<UiState> {
    global::<UiState>()
}

pub fn files_state() -> Signal<FilesState> {
    global::<FilesState>()
}

pub fn active_account() -> Signal<ActiveAccount> {
    global::<ActiveAccount>()
}

pub fn current_account() -> Option<(String, String)> {
    active_account().get_untracked().0
}

fn set_notice(message: impl Into<String>, error: bool) {
    ui_state().update(|state| {
        state.notice = message.into();
        state.notice_error = error;
    });
}

fn set_busy(busy: bool) {
    ui_state().update(|state| state.busy = busy);
}

/// Loads persisted settings and selects the first account once at startup.
pub fn init() {
    static INIT: std::sync::Once = std::sync::Once::new();
    INIT.call_once(|| {
        let _ = crate::platform::probe_report();
        let loaded = storage::load_settings();
        settings().set(loaded.clone());
        if let Some(account) = loaded.accounts.first() {
            active_account().set(ActiveAccount(Some((
                account.server.clone(),
                account.username.clone(),
            ))));
            let path = "/".to_string();
            spawn(async move {
                load_files_task(path).await;
            });
        }
    });
}

/// Switches the mobile shell tab.
pub fn select_section(section: Section) {
    ui_state().update(|state| state.section = section);
    if section == Section::Files
        && active_account().get_untracked().0.is_some()
        && !files_state().get_untracked().loaded
        && !files_state().get_untracked().loading
    {
        load_files("/".to_string());
    }
}

fn device_label() -> String {
    "Kolimi Android on this device".to_string()
}

#[derive(Debug)]
enum SignInOutcome {
    TotpRequired,
    SignedIn {
        secrets: Secrets,
        response: BrowseResponse,
    },
}

async fn sign_in_request(
    server: &str,
    username: &str,
    password: &str,
    code: &str,
) -> Result<SignInOutcome, String> {
    let (account_password, app_password) =
        match auth::session_login(server, username, password, code).await {
            Ok(SessionLogin::TotpRequired) => return Ok(SignInOutcome::TotpRequired),
            Ok(SessionLogin::MfaSetupRequired) => {
                return Err("finish two-factor or passkey setup in the web app first".to_string());
            }
            Ok(SessionLogin::Success { token, .. }) => {
                let app_password =
                    match auth::create_app_password(server, &token, &device_label()).await {
                        Ok(value) => value,
                        Err(error) => {
                            auth::revoke_session(server, &token).await;
                            return Err(format!("could not create a sync app password: {error}"));
                        }
                    };
                auth::revoke_session(server, &token).await;
                (password.to_string(), app_password)
            }
            Err(error) => return Err(error),
        };
    let client = ApiClient::new(server, username, &app_password)
        .map_err(|error| format!("could not open the server connection: {error}"))?;
    let response = match client.browse("/").await {
        Ok(response) => response,
        Err(error) => {
            auth::revoke_app_password(server, username, &app_password).await;
            return Err(format!("signed in, but could not browse files: {error}"));
        }
    };
    let key = config::account_key(server, username);
    let previous = storage::load_secrets(&key);
    let e2ee_passphrase = previous.and_then(|secrets| secrets.e2ee_passphrase);
    let secrets = Secrets {
        // The scoped app password is the long-lived credential; keep the
        // account password only for this sign-in exchange.
        password: String::new(),
        e2ee_passphrase,
        app_password: Some(app_password),
        updated_at_ms: config::now_ms(),
    };
    let _ = account_password;
    Ok(SignInOutcome::SignedIn { secrets, response })
}

fn complete_signed_in(
    server: &str,
    username: &str,
    secrets: Secrets,
    response: BrowseResponse,
) -> Result<(), String> {
    let mut updated = settings().get_untracked();
    if !updated
        .accounts
        .iter()
        .any(|account| account.server == server && account.username == username)
    {
        updated.accounts.push(Account {
            server: server.to_string(),
            username: username.to_string(),
            pairs: Vec::new(),
            auto_approve_devices: true,
        });
    }
    storage::save_settings(&updated)?;
    let key = config::account_key(server, username);
    storage::save_secrets(&key, &secrets)?;
    settings().set(updated);
    active_account().set(ActiveAccount(Some((
        server.to_string(),
        username.to_string(),
    ))));
    files_state().set(FilesState {
        path: response.path.clone(),
        entries: response.entries,
        loaded: true,
        loading: false,
        error: String::new(),
    });
    ui_state().update(|state| {
        state.busy = false;
        state.section = Section::Files;
        state.notice = format!("Signed in as {username}");
        state.notice_error = false;
    });
    Ok(())
}

/// Signs in with the account password (and TOTP/recovery code when asked),
/// creates a scoped app password, stores it in the platform secret store and
/// browses the root.
pub fn sign_in(server: String, username: String, password: String, code: String) {
    if ui_state().get_untracked().busy {
        return;
    }
    let server = match config::validate_server_url(&server) {
        Ok(url) => config::normalize_server(url.as_str()),
        Err(error) => {
            set_notice(error, true);
            return;
        }
    };
    let username = username.trim().to_string();
    if username.is_empty() {
        set_notice("Username is required", true);
        return;
    }
    if password.is_empty() {
        set_notice("Password is required", true);
        return;
    }
    let code = code.trim().to_string();
    set_busy(true);
    set_notice("Signing in…", false);
    spawn(async move {
        match sign_in_request(&server, &username, &password, &code).await {
            Ok(SignInOutcome::TotpRequired) => {
                set_busy(false);
                set_notice(
                    "Two-factor code required — enter a code or recovery code and try again.",
                    true,
                );
            }
            Ok(SignInOutcome::SignedIn { secrets, response }) => {
                if let Err(error) = complete_signed_in(&server, &username, secrets, response) {
                    set_busy(false);
                    set_notice(error, true);
                }
            }
            Err(error) => {
                set_busy(false);
                set_notice(error, true);
            }
        }
    });
}

async fn app_password_request(
    server: &str,
    username: &str,
    token: &str,
) -> Result<(Secrets, BrowseResponse), String> {
    if !auth::validate_basic_login(server, username, token).await? {
        return Err("The app password was not accepted by the server".to_string());
    }
    let client = ApiClient::new(server, username, token)
        .map_err(|error| format!("could not open the server connection: {error}"))?;
    let response = client
        .browse("/")
        .await
        .map_err(|error| format!("could not browse files: {error}"))?;
    let key = config::account_key(server, username);
    let previous = storage::load_secrets(&key);
    let e2ee_passphrase = previous.and_then(|secrets| secrets.e2ee_passphrase);
    Ok((
        Secrets {
            password: String::new(),
            e2ee_passphrase,
            app_password: Some(token.to_string()),
            updated_at_ms: config::now_ms(),
        },
        response,
    ))
}

/// Adds an account by pasting a scoped app password.
pub fn sign_in_with_app_password(server: String, username: String, token: String) {
    if ui_state().get_untracked().busy {
        return;
    }
    let server = match config::validate_server_url(&server) {
        Ok(url) => config::normalize_server(url.as_str()),
        Err(error) => {
            set_notice(error, true);
            return;
        }
    };
    let username = username.trim().to_string();
    let token = token.trim().to_string();
    if username.is_empty() {
        set_notice("Username is required", true);
        return;
    }
    if token.is_empty() {
        set_notice("App password is required", true);
        return;
    }
    set_busy(true);
    set_notice("Checking app password…", false);
    spawn(async move {
        match app_password_request(&server, &username, &token).await {
            Ok((secrets, response)) => {
                if let Err(error) = complete_signed_in(&server, &username, secrets, response) {
                    set_busy(false);
                    set_notice(error, true);
                }
            }
            Err(error) => {
                set_busy(false);
                set_notice(error, true);
            }
        }
    });
}

async fn load_files_task(path: String) {
    files_state().update(|state| {
        state.loading = true;
        state.error.clear();
    });
    let Some((server, username)) = current_account() else {
        files_state().update(|state| {
            state.loading = false;
            state.error = "Add an account to browse files".to_string();
        });
        return;
    };
    let key = config::account_key(&server, &username);
    let Some(secrets) = storage::load_secrets(&key).filter(Secrets::signed_in) else {
        files_state().update(|state| {
            state.loading = false;
            state.error = "Sign in to browse files for this account".to_string();
        });
        return;
    };
    let client = match ApiClient::new(&server, &username, secrets.sync_password()) {
        Ok(client) => client,
        Err(error) => {
            files_state().update(|state| {
                state.loading = false;
                state.error = error;
            });
            return;
        }
    };
    match client.browse(&path).await {
        Ok(response) => {
            files_state().set(FilesState {
                path: response.path.clone(),
                entries: response.entries,
                loaded: true,
                loading: false,
                error: String::new(),
            });
        }
        Err(error) => {
            files_state().update(|state| {
                state.loading = false;
                state.error = error.to_string();
            });
        }
    }
}

/// Loads a remote folder into the Files tab.
pub fn load_files(path: String) {
    if files_state().get_untracked().loading {
        return;
    }
    spawn(async move {
        load_files_task(path).await;
    });
}

/// Reloads the current Files path.
pub fn refresh_files() {
    let path = files_state().get_untracked().path;
    let path = if path.is_empty() {
        "/".to_string()
    } else {
        path
    };
    load_files(path);
}

/// Navigates up one folder in the Files tab.
pub fn parent_folder() {
    let path = files_state().get_untracked().path;
    if path.is_empty() || path == "/" {
        return;
    }
    let parent = path
        .rsplit_once('/')
        .map(|(parent, _)| {
            if parent.is_empty() {
                "/".to_string()
            } else {
                parent.to_string()
            }
        })
        .unwrap_or_else(|| "/".to_string());
    load_files(parent);
}

/// Switches the active account and loads its root.
pub fn switch_account(server: String, username: String) {
    active_account().set(ActiveAccount(Some((server, username))));
    files_state().set(FilesState::default());
    ui_state().update(|state| {
        state.section = Section::Files;
        state.notice.clear();
    });
    load_files("/".to_string());
}

/// Signs out and removes an account's stored app password and configuration.
pub fn sign_out(server: String, username: String) {
    let key = config::account_key(&server, &username);
    let old_app_password = storage::load_secrets(&key).and_then(|secrets| secrets.app_password);
    let _ = storage::remove_secrets(&key);
    let mut updated = settings().get_untracked();
    updated
        .accounts
        .retain(|account| !(account.server == server && account.username == username));
    let _ = storage::save_settings(&updated);
    settings().set(updated);
    if current_account() == Some((server.clone(), username.clone())) {
        let next = settings()
            .get_untracked()
            .accounts
            .first()
            .map(|account| (account.server.clone(), account.username.clone()));
        active_account().set(ActiveAccount(next));
        files_state().set(FilesState::default());
        if active_account().get_untracked().0.is_some() {
            load_files("/".to_string());
        }
    }
    ui_state().update(|state| {
        state.section = Section::Settings;
        state.notice = format!("Signed out {username}");
        state.notice_error = false;
    });
    match old_app_password {
        Some(token) => {
            spawn(async move {
                auth::revoke_app_password(&server, &username, &token).await;
            });
        }
        None => {}
    }
}

/// Starts browser-assisted pairing, opens the browser and polls for approval.
pub fn start_pairing(server: String, username: String) {
    if ui_state().get_untracked().busy {
        return;
    }
    let server = match config::validate_server_url(&server) {
        Ok(url) => config::normalize_server(url.as_str()),
        Err(error) => {
            set_notice(error, true);
            return;
        }
    };
    let username = username.trim().to_string();
    if username.is_empty() {
        set_notice("Username is required", true);
        return;
    }
    set_busy(true);
    set_notice("Starting browser pairing…", false);
    let label = device_label();
    spawn(async move {
        let started = match auth::start_pairing(&server, &username, &label).await {
            Ok(started) => started,
            Err(error) => {
                set_busy(false);
                set_notice(error, true);
                return;
            }
        };
        let link = format!(
            "{}{}",
            server.trim_end_matches('/'),
            started.verification_uri
        );
        drop(open_url(link));
        let device_code = started.device_code.clone();
        ui_state().update(|state| {
            state.busy = false;
            state.notice = format!(
                "Waiting for approval in your browser. Code: {}",
                started.user_code
            );
            state.notice_error = false;
            state.pairing = Some(started.clone());
        });
        let polls = (started.expires_in_secs / 2).max(15);
        for _ in 0..polls {
            timer(Duration::from_secs(2)).await;
            let still_pairing = ui_state()
                .get_untracked()
                .pairing
                .as_ref()
                .is_some_and(|pairing| pairing.device_code == device_code);
            if !still_pairing {
                return;
            }
            match auth::poll_pairing(&server, &device_code).await {
                Ok(PairPoll::Pending) => continue,
                Ok(PairPoll::Approved {
                    token,
                    username: paired_user,
                }) => {
                    let username = if paired_user.is_empty() {
                        username.clone()
                    } else {
                        paired_user
                    };
                    match app_password_request(&server, &username, &token).await {
                        Ok((secrets, response)) => {
                            if let Err(error) =
                                complete_signed_in(&server, &username, secrets, response)
                            {
                                set_notice(error, true);
                            }
                            ui_state().update(|state| {
                                state.pairing = None;
                                state.busy = false;
                            });
                        }
                        Err(error) => {
                            ui_state().update(|state| {
                                state.pairing = None;
                                state.busy = false;
                            });
                            set_notice(error, true);
                        }
                    }
                    return;
                }
                Ok(PairPoll::Expired) => {
                    ui_state().update(|state| {
                        state.pairing = None;
                        state.busy = false;
                    });
                    set_notice("Pairing expired — start again to get a new code", true);
                    return;
                }
                Err(error) => {
                    ui_state().update(|state| {
                        state.pairing = None;
                        state.busy = false;
                    });
                    set_notice(error, true);
                    return;
                }
            }
        }
        ui_state().update(|state| {
            state.pairing = None;
            state.busy = false;
        });
        set_notice("Pairing expired — start again to get a new code", true);
    });
}

/// Cancels an in-progress pairing poll.
pub fn cancel_pairing() {
    ui_state().update(|state| {
        state.pairing = None;
        state.busy = false;
        state.notice = "Pairing cancelled".to_string();
        state.notice_error = false;
    });
}
