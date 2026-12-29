//! The desktop state and commands, shared by the tray and both windows.
//!
//! Native async work runs on the NSH runtime's blocking/tokio threads
//! (`background`); signals are written back on the engine thread when the
//! awaited work returns. State and commands are plain Rust with no IPC or JS.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::{LazyLock, Mutex, PoisonError};
use std::time::Duration;

use base64::Engine as _;
use nsh_core::desktop::QuitMode;
use nsh_core::element::desktop::{WindowRef, current_window, set_quit_mode};
use nsh_core::notifications::Notification;
use nsh_core::prelude::*;

use crate::activity::{self, ActivityEntry, ActivityKind, ActivityLog};
use crate::api::ApiClient;
use crate::auth::{self, SessionLogin};
use crate::config::{
    self, Account, PairSyncInfo, Settings, SyncPair, SyncStatus, account_key, looks_offline,
    looks_unauthorized, now_ms, pair_sync_config, short_dir,
};
use crate::secrets::{self, SecretStorage, Secrets};

const SYNC_INTERVAL: Duration = Duration::from_secs(60);

// ---------------------------------------------------------------------------
// Reactive state
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq)]
pub struct Toast {
    pub text: String,
    pub error: bool,
}

#[derive(Clone, Default)]
struct InitFlag(bool);

/// Per-account badge state for the Accounts & Sync cards.
#[derive(Debug, Clone, PartialEq)]
pub struct AccountMeta {
    pub signed_in: bool,
    /// `none`, `locked`, `unlocked`, `signed_out` or `unknown`.
    pub e2ee: String,
}

impl Default for AccountMeta {
    fn default() -> Self {
        Self {
            signed_in: false,
            e2ee: "unknown".to_string(),
        }
    }
}

#[derive(Clone, Default)]
struct CloseTipShown(bool);

#[derive(Clone, Default)]
struct LockedTipShown(bool);

/// Which account the native security window is managing.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SecurityTarget {
    pub server: String,
    pub username: String,
}

#[derive(Clone, Default)]
struct WindowRefs(std::rc::Rc<std::cell::RefCell<WindowRefsInner>>);

#[derive(Default)]
struct WindowRefsInner {
    main: Option<WindowRef>,
    settings: Option<WindowRef>,
    security: Option<WindowRef>,
}

pub fn settings() -> Signal<Settings> {
    global::<Settings>()
}

/// The local recent-activity log shown in the Recent workspace.
pub fn activity_log() -> Signal<ActivityLog> {
    global::<ActivityLog>()
}

pub fn status() -> Signal<SyncStatus> {
    global::<SyncStatus>()
}

/// Distinct boolean signals: NSH globals are keyed by type, so each flag needs
/// its own type instead of sharing `global::<bool>()`.
macro_rules! bool_signal {
    ($signal:ident, $flag:ident, $ctor:ident) => {
        #[derive(Clone, Copy, Default, PartialEq, Eq)]
        struct $flag(bool);

        #[derive(Clone, Copy)]
        pub struct $signal(Signal<$flag>);

        impl $signal {
            pub fn get(&self) -> bool {
                self.0.with(|flag| flag.0)
            }

            pub fn get_untracked(&self) -> bool {
                self.0.with_untracked(|flag| flag.0)
            }

            pub fn set(&self, value: bool) {
                self.0.set($flag(value));
            }

            pub fn update(&self, f: impl FnOnce(&mut bool)) {
                self.0.update(|flag| f(&mut flag.0));
            }
        }

        impl IntoReactive<bool> for $signal {
            fn into_reactive(self) -> Reactive<bool> {
                Reactive::Bound(std::rc::Rc::new(move || self.get()))
            }
        }

        pub fn $ctor() -> $signal {
            $signal(global::<$flag>())
        }
    };
}

bool_signal!(PausedSignal, PausedFlag, paused);
bool_signal!(SyncingSignal, SyncingFlag, syncing);
bool_signal!(MainOpenSignal, MainOpenFlag, main_open);
bool_signal!(SettingsOpenSignal, SettingsOpenFlag, settings_open);
bool_signal!(SecurityOpenSignal, SecurityOpenFlag, security_open);

pub fn main_server() -> Signal<String> {
    global::<String>()
}

#[derive(Clone, Default, PartialEq)]
pub struct ActiveAccount(pub Option<(String, String)>);

pub fn active_account() -> Signal<ActiveAccount> {
    global::<ActiveAccount>()
}

/// The active account, falling back to the first account on the active server
/// (or the first account overall) if the remembered one was removed.
pub fn current_account() -> Option<(String, String)> {
    let active = active_account().get().0;
    settings().with(|settings| {
        if let Some((server, username)) = active
            && settings
                .accounts
                .iter()
                .any(|account| account.server == server && account.username == username)
        {
            return Some((server, username));
        }
        let server = main_server().get();
        settings
            .accounts
            .iter()
            .find(|account| account.server == server)
            .or_else(|| settings.accounts.first())
            .map(|account| (account.server.clone(), account.username.clone()))
    })
}

pub fn security_target() -> Signal<SecurityTarget> {
    global::<SecurityTarget>()
}

pub fn account_meta() -> Signal<BTreeMap<String, AccountMeta>> {
    global::<BTreeMap<String, AccountMeta>>()
}

pub fn toast_state() -> Signal<Option<Toast>> {
    global::<Option<Toast>>()
}

// ---------------------------------------------------------------------------
// Init and small helpers
// ---------------------------------------------------------------------------

/// Spawns a task owned by the app rather than by the view or handler that
/// triggered it, so replacing a form/branch does not cancel a refresh or sync.
fn spawn_app(future: impl std::future::Future<Output = ()> + 'static) {
    Owner::detached().run(|| {
        drop(spawn(future));
    });
}

/// Loads settings and starts the background sync timer. Called once by the
/// app root.
pub fn init() {
    if global::<InitFlag>().get_untracked().0 {
        return;
    }
    global::<InitFlag>().set(InitFlag(true));
    set_quit_mode(QuitMode::Explicit);

    let mut loaded = match config::load_settings_file() {
        Ok(settings) => {
            let _ = config::save_settings_file(&settings);
            settings
        }
        Err(_) => Settings::default(),
    };
    loaded.version = 2;
    if loaded.autostart {
        // Rewrite the XDG entry to point at this binary after upgrades or
        // binary moves (the setting and path stay the same).
        if let Err(error) = config::set_autostart(true) {
            log::warn!("could not refresh autostart entry: {error}");
        }
    }

    // Start optimistic so the first frame doesn't flash the signed-out form,
    // and never query the keychain synchronously here: a slow or missing
    // Secret Service must not block the engine from opening windows or
    // handling a second launch. `refresh_account_meta` probes in the background.
    let mut meta = BTreeMap::new();
    for account in &loaded.accounts {
        let key = account_key(&account.server, &account.username);
        meta.insert(
            key,
            AccountMeta {
                signed_in: true,
                e2ee: "unknown".to_string(),
            },
        );
    }
    account_meta().set(meta);

    let first_server = loaded
        .accounts
        .first()
        .map(|account| account.server.clone())
        .unwrap_or_default();
    settings().set(loaded.clone());
    activity_log().set(activity::load());
    main_server().set(first_server.clone());
    active_account().set(ActiveAccount(
        loaded
            .accounts
            .first()
            .map(|account| (account.server.clone(), account.username.clone())),
    ));
    status().set(SyncStatus::default());

    let start_hidden = std::env::args().any(|arg| arg == "--hidden")
        || std::env::var_os("KOLIMI_START_HIDDEN").is_some();
    let force_settings = std::env::args().any(|arg| arg == "--settings")
        || std::env::var_os("KOLIMI_OPEN_SETTINGS").is_some();
    let has_account = !loaded.accounts.is_empty();
    if force_settings {
        settings_open().set(true);
    } else if has_account {
        if !start_hidden {
            main_open().set(true);
        }
    } else {
        settings_open().set(true);
    }

    refresh_account_meta();

    // First sync shortly after startup, then on the interval.
    spawn_app(async move {
        timer(Duration::from_secs(5)).await;
        loop {
            run_sync();
            timer(SYNC_INTERVAL).await;
        }
    });
}

pub fn toast(text: impl Into<String>, error: bool) {
    let toast = Toast {
        text: text.into(),
        error,
    };
    let copy = toast.clone();
    toast_state().set(Some(toast));
    set_timeout(Duration::from_secs(if error { 9 } else { 5 }), move || {
        let same = toast_state().with_untracked(|current| current.as_ref() == Some(&copy));
        if same {
            toast_state().set(None);
        }
    });
}

pub fn okay(text: impl Into<String>) {
    toast(text, false);
}

pub fn error(text: impl Into<String>) {
    toast(text, true);
}

/// Records one local file activity event and persists the capped log.
pub fn record_activity(
    kind: ActivityKind,
    name: impl Into<String>,
    path: impl Into<String>,
    detail: impl Into<String>,
    is_dir: bool,
    server: impl Into<String>,
    username: impl Into<String>,
) {
    let mut log = activity_log().get_untracked();
    log.push(ActivityEntry {
        id: log.next_id(),
        kind,
        name: name.into(),
        path: path.into(),
        detail: detail.into(),
        server: server.into(),
        username: username.into(),
        is_dir,
        at: config::now_ms(),
    });
    if let Err(error) = activity::save(&log) {
        log::warn!("could not save activity log: {error}");
    }
    activity_log().set(log);
}

/// Clears the local recent-activity log.
pub fn clear_activity() {
    let log = ActivityLog::default();
    if let Err(error) = activity::save(&log) {
        log::warn!("could not clear activity log: {error}");
    }
    activity_log().set(log);
}

/// Shows an OS notification (best-effort).
pub fn notify_user(summary: &str, body: &str) {
    let summary = summary.to_string();
    let body = body.to_string();
    spawn_app(async move {
        let _ = show_notification(Notification::new("kolimi-sync", summary, body)).await;
    });
}

/// The current status with live pause/pair fields filled in (tracked).
pub fn current_status() -> SyncStatus {
    status().with(|status| {
        let settings = settings().get();
        let mut out = status.clone();
        out.paused = paused().get();
        out.pairs = settings
            .accounts
            .iter()
            .flat_map(|account| {
                account.pairs.iter().map(|pair| PairSyncInfo {
                    server: account.server.clone(),
                    username: account.username.clone(),
                    local_dir: pair.local_dir.clone(),
                    remote: pair.remote.clone(),
                    last_synced_at: pair.last_synced_at,
                })
            })
            .collect();
        out
    })
}

fn fill_status(status: SyncStatus, settings: &Settings) -> SyncStatus {
    let mut out = status;
    out.paused = paused().get_untracked();
    out.pairs = settings
        .accounts
        .iter()
        .flat_map(|account| {
            account.pairs.iter().map(|pair| PairSyncInfo {
                server: account.server.clone(),
                username: account.username.clone(),
                local_dir: pair.local_dir.clone(),
                remote: pair.remote.clone(),
                last_synced_at: pair.last_synced_at,
            })
        })
        .collect();
    out
}

pub fn set_sync_status(new_status: SyncStatus) {
    let settings = settings().get_untracked();
    status().set(fill_status(new_status, &settings));
}

fn save_settings(settings: &Settings) -> Result<(), String> {
    config::save_settings_file(settings)
}

fn mutate_settings(f: impl FnOnce(&mut Settings) -> Result<(), String>) -> Result<(), String> {
    let mut next = settings().get_untracked();
    f(&mut next)?;
    save_settings(&next)?;
    self::settings().set(next);
    Ok(())
}

fn account_of<'a>(settings: &'a Settings, server: &str, username: &str) -> Option<&'a Account> {
    settings
        .accounts
        .iter()
        .find(|account| account.server == server && account.username == username)
}

fn account_config(
    account: &Account,
    secrets: &Secrets,
    local_dir: PathBuf,
) -> kolimi_sync::SyncConfig {
    kolimi_sync::SyncConfig {
        server: account.server.clone(),
        username: account.username.clone(),
        password: secrets.sync_password().to_string(),
        token: None,
        local_dir,
        e2ee: Some(kolimi_sync::E2eeOptions {
            passphrase: secrets.e2ee_passphrase.clone(),
            recovery_code: None,
            prf_secret: None,
            encrypted_roots: Vec::new(),
            mls: false,
        }),
    }
}

fn with_mls(
    mut config: kolimi_sync::SyncConfig,
    pair: &SyncPair,
    secrets: &Secrets,
) -> kolimi_sync::SyncConfig {
    if config.e2ee.is_none() {
        config.e2ee = Some(kolimi_sync::E2eeOptions {
            passphrase: secrets.e2ee_passphrase.clone(),
            recovery_code: None,
            prf_secret: None,
            encrypted_roots: pair.encrypted_roots.clone(),
            mls: true,
        });
    } else if let Some(e2ee) = config.e2ee.as_mut() {
        e2ee.mls = true;
    }
    config
}

/// Private per-account dir for account-level operations when the account has
/// no sync folder yet. Never the shared `/tmp`: epoch and state files live
/// under the user's config dir.
fn account_state_dir(server: &str, username: &str) -> PathBuf {
    use std::collections::hash_map::DefaultHasher;
    use std::hash::{Hash, Hasher};
    let mut hasher = DefaultHasher::new();
    server.hash(&mut hasher);
    username.hash(&mut hasher);
    let dir = config::config_base()
        .join("kolimi")
        .join("accounts")
        .join(format!("{:016x}", hasher.finish()));
    let _ = std::fs::create_dir_all(&dir);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700));
    }
    dir
}

/// Copies account-level sync state (`device.json`, `keyring.epoch`,
/// `known_keys.json`) from whichever pair has it to every pair.
fn propagate_account_files(account: &Account) {
    const FILES: [&str; 3] = ["device.json", "keyring.epoch", "known_keys.json"];
    let mut dirs: Vec<PathBuf> = account
        .pairs
        .iter()
        .map(|pair| PathBuf::from(&pair.local_dir).join(".kolimi"))
        .collect();
    let account_dir = account_state_dir(&account.server, &account.username).join(".kolimi");
    if !dirs.iter().any(|dir| dir == &account_dir) {
        dirs.push(account_dir);
    }
    for name in FILES {
        if name == "keyring.epoch" {
            // Epoch only ever increases: copy the maximum seen value, never
            // an older file that merely has a newer mtime.
            let max_epoch = dirs
                .iter()
                .filter_map(|dir| std::fs::read_to_string(dir.join(name)).ok())
                .filter_map(|text| text.trim().parse::<u64>().ok())
                .max();
            if let Some(epoch) = max_epoch {
                let bytes = epoch.to_string();
                for dir in &dirs {
                    let dest = dir.join(name);
                    if std::fs::read_to_string(&dest)
                        .ok()
                        .is_some_and(|text| text.trim() == bytes)
                    {
                        continue;
                    }
                    let _ = std::fs::create_dir_all(dir);
                    let tmp = dir.join(format!("{name}.tmp"));
                    if std::fs::write(&tmp, &bytes).is_ok() {
                        let _ = std::fs::rename(&tmp, &dest);
                    }
                }
            }
            continue;
        }
        let mut source: Option<(std::time::SystemTime, PathBuf)> = None;
        for dir in &dirs {
            let path = dir.join(name);
            if let Ok(meta) = std::fs::metadata(&path)
                && let Ok(modified) = meta.modified()
                && source.as_ref().is_none_or(|(time, _)| modified > *time)
            {
                source = Some((modified, path));
            }
        }
        let Some((_, source)) = source else {
            continue;
        };
        if let Ok(bytes) = std::fs::read(&source) {
            for dir in &dirs {
                let dest = dir.join(name);
                if dest == source {
                    continue;
                }
                if std::fs::read(&dest).ok().as_deref() == Some(bytes.as_slice()) {
                    continue;
                }
                let _ = std::fs::create_dir_all(dir);
                let tmp = dir.join(format!("{name}.tmp"));
                if std::fs::write(&tmp, &bytes).is_ok() {
                    let _ = std::fs::rename(&tmp, &dest);
                }
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Account metadata (signed-in flag + E2EE state)
// ---------------------------------------------------------------------------

fn set_account_meta(server: &str, username: &str, meta: AccountMeta) {
    let key = account_key(server, username);
    account_meta().update(|map| {
        map.insert(key, meta);
    });
}

/// Refreshes signed-in and E2EE state for every configured account.
pub fn refresh_account_meta() {
    let settings_snapshot = settings().get_untracked();
    let existing: Vec<(String, String)> = settings_snapshot
        .accounts
        .iter()
        .map(|account| (account.server.clone(), account.username.clone()))
        .collect();

    for (server, username) in existing {
        let account = settings_snapshot
            .accounts
            .iter()
            .find(|account| account.server == server && account.username == username)
            .cloned();
        let Some(account) = account else {
            continue;
        };
        spawn_app(async move {
            let key = account_key(&server, &username);
            let outcome = match background(async move {
                let Some(secrets) = secrets::keyring_get(&key) else {
                    return AccountMeta {
                        signed_in: false,
                        e2ee: "signed_out".to_string(),
                    };
                };
                if !secrets.signed_in() {
                    return AccountMeta {
                        signed_in: false,
                        e2ee: "signed_out".to_string(),
                    };
                }
                let local = account
                    .pairs
                    .first()
                    .map(|pair| PathBuf::from(&pair.local_dir))
                    .unwrap_or_else(|| account_state_dir(&account.server, &account.username));
                let config = account_config(&account, &secrets, local);
                let e2ee = match kolimi_sync::keyring_exists(&config).await {
                    Ok(true) => {
                        let enrolled = account.pairs.iter().any(|pair| {
                            PathBuf::from(&pair.local_dir)
                                .join(".kolimi/device.json")
                                .exists()
                        });
                        if secrets.e2ee_passphrase.is_some() || enrolled {
                            "unlocked"
                        } else {
                            "locked"
                        }
                    }
                    Ok(false) => "none",
                    Err(_) => "unknown",
                };
                AccountMeta {
                    signed_in: true,
                    e2ee: e2ee.to_string(),
                }
            })
            .await
            {
                Ok(meta) => meta,
                Err(error) => {
                    log::warn!("account status failed: {error}");
                    AccountMeta {
                        signed_in: true,
                        e2ee: "unknown".to_string(),
                    }
                }
            };
            // Skip accounts removed while the check ran.
            let still_present = self::settings()
                .get_untracked()
                .accounts
                .iter()
                .any(|account| account.server == server && account.username == username);
            if still_present {
                set_account_meta(&server, &username, outcome);
            }
        });
    }
}

// ---------------------------------------------------------------------------
// Sync
// ---------------------------------------------------------------------------

struct SyncJob {
    server: String,
    username: String,
    local_dir: String,
    remote: String,
    label: String,
    config: kolimi_sync::SyncConfig,
}

struct SyncOutcome {
    pushed: u64,
    pulled: u64,
    conflicts: u64,
    failed: u64,
    errors: Vec<String>,
    locked: Vec<String>,
    synced_pairs: Vec<(String, String, String, String, i64)>,
    approved: Vec<String>,
}

async fn do_sync_work(accounts: Vec<Account>) -> SyncOutcome {
    let mut jobs: Vec<SyncJob> = Vec::new();
    let mut startup_errors: Vec<String> = Vec::new();
    for account in &accounts {
        let secrets = secrets::keyring_get(&account_key(&account.server, &account.username));
        let Some(secrets) = secrets.as_ref().filter(|secrets| secrets.signed_in()) else {
            startup_errors.push(format!(
                "{}@{}: not signed in",
                account.username,
                url::Url::parse(&account.server)
                    .ok()
                    .and_then(|url| url.host_str().map(str::to_string))
                    .unwrap_or_else(|| account.server.clone())
            ));
            continue;
        };
        let probe_dir = e2ee_local_dir(account);
        let device_present = account.pairs.iter().any(|pair| {
            PathBuf::from(&pair.local_dir)
                .join(".kolimi/device.json")
                .is_file()
        }) || probe_dir.join(".kolimi/device.json").is_file();
        let e2ee_enabled = secrets.e2ee_passphrase.is_some()
            || device_present
            || account
                .pairs
                .iter()
                .any(|pair| !pair.encrypted_roots.is_empty())
            || kolimi_sync::keyring_exists(&account_config(account, secrets, probe_dir))
                .await
                .unwrap_or(false);
        for pair in &account.pairs {
            jobs.push(SyncJob {
                server: account.server.clone(),
                username: account.username.clone(),
                local_dir: pair.local_dir.clone(),
                remote: pair.remote.clone(),
                label: short_dir(&pair.local_dir),
                config: pair_sync_config(account, pair, secrets, e2ee_enabled),
            });
        }
    }

    let (mut pushed, mut pulled, mut conflicts, mut failed) = (0u64, 0u64, 0u64, 0u64);
    let mut errors = startup_errors;
    let mut locked: Vec<String> = Vec::new();
    let mut synced_pairs: Vec<(String, String, String, String, i64)> = Vec::new();
    for job in jobs {
        match kolimi_sync::sync_once_rooted(&job.config, &job.remote).await {
            Ok(report) => {
                pushed += report.pushed;
                pulled += report.pulled;
                conflicts += report.conflicts;
                failed += report.failed;
                synced_pairs.push((
                    job.server,
                    job.username,
                    job.local_dir,
                    job.remote,
                    now_ms(),
                ));
            }
            Err(error) if error.is_locked() => locked.push(job.label),
            Err(error) => errors.push(format!("{}: {error}", job.label)),
        }
    }

    for account in &accounts {
        if account.pairs.len() > 1 {
            propagate_account_files(account);
        }
    }

    // Auto-approve pending device enrollments for accounts that opt in.
    let mut approved: Vec<String> = Vec::new();
    for account in &accounts {
        if !account.auto_approve_devices {
            continue;
        }
        let Some(secrets) = secrets::keyring_get(&account_key(&account.server, &account.username))
            .filter(Secrets::signed_in)
        else {
            continue;
        };
        let local = account
            .pairs
            .first()
            .map(|pair| PathBuf::from(&pair.local_dir))
            .unwrap_or_else(|| account_state_dir(&account.server, &account.username));
        let config = account_config(account, &secrets, local);
        let Ok(pending) = kolimi_sync::list_enrollments(&config).await else {
            continue;
        };
        let mut any = false;
        for enrollment in pending {
            match kolimi_sync::approve_device_unverified(&config, enrollment.id).await {
                Ok(name) => {
                    approved.push(format!("{} ({})", name, account.username));
                    any = true;
                }
                Err(kolimi_sync::SyncError::Locked(_)) => break,
                Err(_) => {}
            }
        }
        if any {
            propagate_account_files(account);
        }
    }

    SyncOutcome {
        pushed,
        pulled,
        conflicts,
        failed,
        errors,
        locked,
        synced_pairs,
        approved,
    }
}

/// Runs one sync pass over all configured folders.
pub fn run_sync() {
    if paused().get_untracked() {
        set_sync_status(SyncStatus {
            state: "paused".to_string(),
            detail: "Syncing paused".to_string(),
            paused: true,
            ..Default::default()
        });
        return;
    }
    if syncing().get_untracked() {
        return;
    }
    let settings_snapshot = settings().get_untracked();
    if settings_snapshot.accounts.is_empty() {
        syncing().set(false);
        set_sync_status(SyncStatus {
            state: "no_account".to_string(),
            detail: "Add an account in Accounts & Sync".to_string(),
            ..Default::default()
        });
        return;
    }
    let total = settings_snapshot
        .accounts
        .iter()
        .map(|account| account.pairs.len())
        .sum::<usize>();
    let previous = current_status();
    syncing().set(true);
    set_sync_status(SyncStatus {
        state: "syncing".to_string(),
        detail: format!("Syncing {total} folder(s)…"),
        ..Default::default()
    });
    let accounts = settings_snapshot.accounts.clone();

    spawn_app(async move {
        let outcome = match background(do_sync_work(accounts.clone())).await {
            Ok(outcome) => outcome,
            Err(error) => SyncOutcome {
                pushed: 0,
                pulled: 0,
                conflicts: 0,
                failed: 0,
                errors: vec![format!("sync task failed: {error}")],
                locked: Vec::new(),
                synced_pairs: Vec::new(),
                approved: Vec::new(),
            },
        };

        if !outcome.synced_pairs.is_empty() {
            let mut current = settings().get_untracked();
            for (server, username, local_dir, remote, synced_at) in &outcome.synced_pairs {
                if let Some(pair) = current
                    .accounts
                    .iter_mut()
                    .find(|account| account.server == *server && account.username == *username)
                    .and_then(|account| {
                        account
                            .pairs
                            .iter_mut()
                            .find(|pair| pair.local_dir == *local_dir && pair.remote == *remote)
                    })
                {
                    pair.last_synced_at = Some(*synced_at);
                }
            }
            let _ = save_settings(&current);
            settings().set(current);
        }

        syncing().set(false);
        if paused().get_untracked() {
            let offline = looks_offline(&outcome.errors);
            let detail = if outcome.errors.is_empty() {
                "Syncing paused".to_string()
            } else {
                format!("Syncing paused · {} folder error(s)", outcome.errors.len())
            };
            set_sync_status(SyncStatus {
                state: "paused".to_string(),
                detail,
                conflicts: outcome.conflicts,
                errors: outcome.errors,
                offline,
                paused: true,
                ..Default::default()
            });
            refresh_account_meta();
            return;
        }
        if !outcome.errors.is_empty() {
            let first = outcome.errors.first().cloned().unwrap_or_default();
            let offline = looks_offline(&outcome.errors);
            let detail = if looks_unauthorized(&outcome.errors) {
                "Sync sign-in expired or was revoked — open Accounts & Sync and sign in again."
                    .to_string()
            } else {
                first
            };
            let errors_text = outcome.errors.join("\n");
            set_sync_status(SyncStatus {
                state: "error".to_string(),
                detail: detail.clone(),
                conflicts: outcome.conflicts,
                errors: outcome.errors,
                offline,
                ..Default::default()
            });
            if previous.state != "error" || previous.detail != detail {
                notify_user("Kolimi sync problem", &errors_text);
            }
        } else if !outcome.locked.is_empty() {
            set_sync_status(SyncStatus {
                state: "locked".to_string(),
                detail: format!("Encrypted folders locked: {}", outcome.locked.join(", ")),
                ..Default::default()
            });
            let shown = global::<LockedTipShown>();
            if !shown.with_untracked(|s| s.0) {
                shown.set(LockedTipShown(true));
                notify_user(
                    "Kolimi",
                    "Encrypted folders are locked. Open Accounts & Sync to enter your passphrase.",
                );
            }
        } else {
            let failed_note = if outcome.failed > 0 {
                format!(" · {} skipped", outcome.failed)
            } else {
                String::new()
            };
            let synced_detail = format!(
                "Synced {total} folder{}: ↑{} ↓{}{failed_note}",
                if total == 1 { "" } else { "s" },
                outcome.pushed,
                outcome.pulled
            );
            let (state, detail) = if outcome.conflicts > 0 {
                (
                    "conflict".to_string(),
                    format!(
                        "{} conflict(s) — local edits kept as .conflict-* files",
                        outcome.conflicts
                    ),
                )
            } else {
                ("idle".to_string(), synced_detail)
            };
            set_sync_status(SyncStatus {
                state,
                detail,
                synced_at: Some(now_ms()),
                conflicts: outcome.conflicts,
                errors: Vec::new(),
                offline: false,
                ..Default::default()
            });
            if !outcome.approved.is_empty() {
                notify_user(
                    "Kolimi",
                    &format!(
                        "Approved new device(s): {}. If that wasn't you, remove them under Accounts & Sync → Encryption.",
                        outcome.approved.join(", ")
                    ),
                );
            }
            if outcome.conflicts > 0
                && (previous.state != "conflict" || previous.conflicts != outcome.conflicts)
            {
                notify_user(
                    "Kolimi sync",
                    &format!(
                        "{} conflict(s) — local edits kept as .conflict-* files",
                        outcome.conflicts
                    ),
                );
            }
        }
        refresh_account_meta();
    });
}

/// Pauses or resumes background sync.
pub fn apply_pause(pause: bool) {
    paused().set(pause);
    if pause {
        set_sync_status(SyncStatus {
            state: "paused".to_string(),
            detail: "Syncing paused".to_string(),
            paused: true,
            ..Default::default()
        });
    } else {
        run_sync();
    }
}

/// Builds an authenticated native API client for `(server, username)` using
/// the stored revocable app password. Keychain access runs off the engine
/// thread.
pub async fn api_client_for(server: String, username: String) -> Result<ApiClient, String> {
    let key = account_key(&server, &username);
    background(async move {
        let secrets = secrets::keyring_get(&key)
            .ok_or_else(|| "sign in to browse files for this account".to_string())?;
        if !secrets.signed_in() {
            return Err("sign in to browse files for this account".to_string());
        }
        ApiClient::new(&server, &username, secrets.sync_password())
    })
    .await
    .map_err(|error| format!("account credentials task failed: {error}"))?
}

fn query_path(path: &str, recipient: Option<&str>) -> String {
    let mut query = url::form_urlencoded::Serializer::new(String::new());
    query.append_pair("path", path);
    if let Some(recipient) = recipient {
        query.append_pair("recipient", recipient);
    }
    query.finish()
}

async fn recipient_public_key(client: &ApiClient, username: &str) -> Result<[u8; 32], String> {
    let encoded: String = url::form_urlencoded::byte_serialize(username.as_bytes()).collect();
    let encoded = encoded.replace('+', "%20");
    let value: serde_json::Value = client
        .get_json(&format!("/api/e2ee/identity/{encoded}"))
        .await
        .map_err(|error| match error {
            crate::api::ApiError::NotFound => {
                format!("{username} has not set up encryption yet")
            }
            other => format!("could not load {username}'s encryption key: {other}"),
        })?;
    let raw = base64::engine::general_purpose::STANDARD
        .decode(value["public_key"].as_str().unwrap_or_default())
        .map_err(|_| format!("malformed public key for {username}"))?;
    raw.try_into()
        .map_err(|_| format!("malformed public key for {username}"))
}

#[derive(serde::Serialize)]
struct ShareNamePayload {
    v: u8,
    name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    key: Option<String>,
}

async fn prepare_encrypted_for_recipient(
    client: &ApiClient,
    master: &kolimi_crypto::MasterKey,
    local_dir: &Path,
    path: &str,
    is_dir: bool,
    recipient: &str,
) -> Result<usize, String> {
    let public = recipient_public_key(client, recipient).await?;
    kolimi_sync::check_recipient_key(local_dir, recipient, &public)
        .map_err(|error| error.to_string())?;
    let plaintext = kolimi_crypto::decode_name_path(master, path);
    let name = plaintext
        .rsplit('/')
        .next()
        .filter(|name| !name.is_empty())
        .unwrap_or("shared")
        .to_string();
    let key = if is_dir {
        Some(
            base64::engine::general_purpose::STANDARD.encode(
                kolimi_crypto::name_key_for_path(master, &plaintext)
                    .map_err(|_| "could not derive folder name key".to_string())?
                    .to_bytes(),
            ),
        )
    } else {
        None
    };
    let payload = serde_json::to_vec(&ShareNamePayload { v: 1, name, key })
        .map_err(|_| "could not encode share name".to_string())?;
    let wrapped_name = kolimi_crypto::wrap_share_metadata_for(&public, &payload)
        .map_err(|_| format!("could not wrap share name for {recipient}"))?;
    client
        .put_bytes(
            &format!("/api/e2ee/share-name?{}", query_path(path, Some(recipient))),
            &wrapped_name,
        )
        .await
        .map_err(|error| format!("could not store share name for {recipient}: {error}"))?;

    let mut files: Vec<String> = Vec::new();
    if is_dir {
        let mut stack = vec![path.to_string()];
        while let Some(current) = stack.pop() {
            let listing = client
                .browse(&current)
                .await
                .map_err(|error| format!("could not list encrypted folder: {error}"))?;
            for entry in listing.entries {
                if entry.is_dir() {
                    stack.push(entry.path);
                } else if entry.encrypted {
                    files.push(entry.path);
                }
            }
        }
    } else {
        files.push(path.to_string());
    }
    let mut wrapped_count = 0_usize;
    for file in files {
        let key: serde_json::Value = client
            .get_json(&format!("/api/files/key?{}", query_path(&file, None)))
            .await
            .map_err(|error| format!("could not load file key: {error}"))?;
        let wrapped = base64::engine::general_purpose::STANDARD
            .decode(key["wrapped_key"].as_str().unwrap_or_default())
            .map_err(|_| "malformed wrapped file key".to_string())?;
        let file_key = master
            .unwrap_file_key(&wrapped)
            .map_err(|_| "could not unwrap file key".to_string())?;
        let ephemeral = kolimi_crypto::Identity::generate()
            .map_err(|_| "could not generate wrapping key".to_string())?;
        let wrapped_key = ephemeral
            .wrap_file_key_for(&public, &file_key)
            .map_err(|_| format!("could not wrap file key for {recipient}"))?;
        client
            .put_bytes(
                &format!("/api/e2ee/share-key?{}", query_path(&file, Some(recipient))),
                &wrapped_key,
            )
            .await
            .map_err(|error| format!("could not store file key for {recipient}: {error}"))?;
        wrapped_count += 1;
    }
    Ok(wrapped_count)
}

/// Encodes one or more plaintext names for a destination encrypted folder.
pub async fn encrypt_name_batch(
    server: String,
    username: String,
    folder_stored_path: String,
    names: Vec<String>,
) -> Result<Vec<String>, String> {
    let account = e2ee_account(&server, &username)?;
    background(async move {
        let ctx = unlock_e2ee_context_for(account, server, username).await?;
        let plaintext_folder = kolimi_crypto::decode_name_path(&ctx.master, &folder_stored_path);
        let name_key = kolimi_crypto::name_key_for_path(&ctx.master, &plaintext_folder)
            .map_err(|_| "could not derive folder name key".to_string())?;
        names
            .into_iter()
            .map(|name| {
                name_key
                    .encode(&name)
                    .map_err(|_| "could not encrypt the file name".to_string())
            })
            .collect()
    })
    .await
    .map_err(|error| format!("encrypt name task failed: {error}"))?
}

/// Wraps encrypted share metadata and file keys for a user or every member
/// of a group before the share row is created.
pub async fn prepare_encrypted_share(
    server: String,
    username: String,
    path: String,
    is_dir: bool,
    kind: String,
    recipient: String,
) -> Result<usize, String> {
    let account = e2ee_account(&server, &username)?;
    background(async move {
        let ctx = unlock_e2ee_context_for(account, server.clone(), username.clone()).await?;
        let client = ApiClient::new(&server, &username, ctx.secrets.sync_password())
            .map_err(|error| format!("account credentials task failed: {error}"))?;
        let recipients: Vec<String> = if kind == "group" {
            let encoded: String =
                url::form_urlencoded::byte_serialize(recipient.as_bytes()).collect();
            let encoded = encoded.replace('+', "%20");
            let value: serde_json::Value = client
                .get_json(&format!("/api/groups/{encoded}/members"))
                .await
                .map_err(|error| format!("could not load group members: {error}"))?;
            value["members"]
                .as_array()
                .cloned()
                .unwrap_or_default()
                .into_iter()
                .filter_map(|member| member.as_str().map(str::to_string))
                .filter(|member| member != &username)
                .collect()
        } else {
            vec![recipient]
        };
        if recipients.is_empty() {
            return Err("The group has no other members to share with".to_string());
        }
        let mut total = 0_usize;
        for recipient in recipients {
            total += prepare_encrypted_for_recipient(
                &client,
                &ctx.master,
                &ctx.local_dir,
                &path,
                is_dir,
                &recipient,
            )
            .await?;
        }
        Ok(total)
    })
    .await
    .map_err(|error| format!("encrypted share task failed: {error}"))?
}

/// Builds the `#k=…&l=…&n=…` fragment for an encrypted file link.
pub async fn encrypted_link_fragment(
    server: String,
    username: String,
    path: String,
    name: String,
) -> Result<String, String> {
    let account = e2ee_account(&server, &username)?;
    background(async move {
        let ctx = unlock_e2ee_context_for(account, server.clone(), username.clone()).await?;
        let client = ApiClient::new(&server, &username, ctx.secrets.sync_password())
            .map_err(|error| format!("account credentials task failed: {error}"))?;
        let query = query_path(&path, None);
        let key_response: serde_json::Value = client
            .get_json(&format!("/api/files/key?{query}"))
            .await
            .map_err(|error| format!("could not load file key: {error}"))?;
        let wrapped = base64::engine::general_purpose::STANDARD
            .decode(key_response["wrapped_key"].as_str().unwrap_or_default())
            .map_err(|_| "malformed wrapped file key".to_string())?;
        let file_key = ctx
            .master
            .unwrap_file_key(&wrapped)
            .map_err(|_| "could not unwrap file key".to_string())?;
        let manifest: serde_json::Value = client
            .get_json(&format!("/api/files/manifest?{query}"))
            .await
            .map_err(|error| format!("could not load file manifest: {error}"))?;
        let lengths: Vec<String> = manifest["chunks"]
            .as_array()
            .map(|chunks| {
                chunks
                    .iter()
                    .map(|chunk| chunk["len"].as_u64().unwrap_or(0).to_string())
                    .collect()
            })
            .unwrap_or_default();
        let encoded_key =
            base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(file_key.as_bytes());
        // The stored path segment is ciphertext; link fragments carry the
        // plaintext filename so public downloads save it under the real name.
        let decoded_path = kolimi_crypto::decode_name_path(&ctx.master, &path);
        let display_name = decoded_path
            .rsplit('/')
            .next()
            .filter(|value| !value.is_empty())
            .map(str::to_string)
            .unwrap_or(name);
        let encoded_name: String =
            url::form_urlencoded::byte_serialize(display_name.as_bytes()).collect();
        let encoded_name = encoded_name.replace('+', "%20");
        Ok(format!(
            "#k={encoded_key}&l={}&n={encoded_name}",
            lengths.join(",")
        ))
    })
    .await
    .map_err(|error| format!("encrypted link task failed: {error}"))?
}

/// Downloads and decrypts an own encrypted file to `destination` using the
/// unlocked E2EE key material (passphrase or enrolled device). Writes only
/// plaintext to the caller-provided private temp path; returns the decoded
/// display file name.
pub async fn download_encrypted_file<F>(
    server: String,
    username: String,
    path: String,
    destination: PathBuf,
    cancel: tokio_util::sync::CancellationToken,
    on_progress: F,
) -> Result<String, String>
where
    F: Fn(u64, Option<u64>) + Send + Sync + 'static,
{
    let account = e2ee_account(&server, &username)?;
    let (progress_tx, mut progress_rx) =
        tokio::sync::mpsc::unbounded_channel::<(u64, Option<u64>)>();
    let mut task = background(async move {
        if cancel.is_cancelled() {
            return Err("download cancelled".to_string());
        }
        let ctx = unlock_e2ee_context_for(account, server.clone(), username.clone()).await?;
        let client = ApiClient::new(&server, &username, ctx.secrets.sync_password())
            .map_err(|error| format!("account credentials task failed: {error}"))?;
        let master = &ctx.master;

        let query = url::form_urlencoded::Serializer::new(String::new())
            .append_pair("path", &path)
            .finish();
        let key_response: serde_json::Value = client
            .get_json(&format!("/api/files/key?{query}"))
            .await
            .map_err(|error| format!("could not load wrapped file key: {error}"))?;
        let wrapped = base64::engine::general_purpose::STANDARD
            .decode(key_response["wrapped_key"].as_str().unwrap_or_default())
            .map_err(|_| "Malformed wrapped file key".to_string())?;
        let file_key = master
            .unwrap_file_key(&wrapped)
            .map_err(|_| "Could not unwrap the file key".to_string())?;
        let manifest: serde_json::Value = client
            .get_json(&format!("/api/files/manifest?{query}"))
            .await
            .map_err(|error| format!("could not load file manifest: {error}"))?;
        let chunks = manifest["chunks"].as_array().cloned().unwrap_or_default();
        let total = manifest["size"]
            .as_u64()
            .or_else(|| {
                Some(
                    chunks
                        .iter()
                        .map(|chunk| chunk["len"].as_u64().unwrap_or(0))
                        .sum(),
                )
            })
            .unwrap_or(0);
        let _ = progress_tx.send((0, (total > 0).then_some(total)));
        let mut ciphertext = Vec::new();
        let mut written = 0_u64;
        for chunk in &chunks {
            if cancel.is_cancelled() {
                return Err("download cancelled".to_string());
            }
            let hash = chunk["hash"]
                .as_str()
                .ok_or_else(|| "Malformed chunk hash".to_string())?;
            let expected: kolimi_chunk::Hash = hash
                .parse()
                .map_err(|_| "Malformed chunk hash".to_string())?;
            let bytes = client
                .get_bytes(&format!("/api/chunks/{hash}?{query}"))
                .await
                .map_err(|error| format!("could not download encrypted chunk: {error}"))?;
            if kolimi_chunk::Hash::of(&bytes) != expected {
                return Err("Encrypted chunk failed its integrity check".to_string());
            }
            written = written.saturating_add(bytes.len() as u64);
            ciphertext.extend_from_slice(&bytes);
            let _ = progress_tx.send((written.min(total), (total > 0).then_some(total)));
        }
        if cancel.is_cancelled() {
            return Err("download cancelled".to_string());
        }
        let mut decrypted = Vec::new();
        let mut offset = 0_usize;
        for chunk in &chunks {
            let len = chunk["len"].as_u64().unwrap_or(0) as usize;
            let end = offset.saturating_add(len);
            if end > ciphertext.len() {
                return Err("Truncated encrypted file".to_string());
            }
            let part = file_key
                .decrypt_chunk(&ciphertext[offset..end])
                .map_err(|_| "Decryption failed (wrong key or corrupt data)".to_string())?;
            decrypted.extend_from_slice(&part);
            offset = end;
        }
        let plaintext = kolimi_crypto::unpad_file(&decrypted)
            .map_err(|_| "Decryption failed (corrupt padding)".to_string())?;
        tokio::fs::write(&destination, &plaintext)
            .await
            .map_err(|error| format!("could not write decrypted file: {error}"))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&destination, std::fs::Permissions::from_mode(0o600));
        }
        let decoded_path = kolimi_crypto::decode_name_path(master, &path);
        let name = decoded_path
            .rsplit('/')
            .next()
            .filter(|name| !name.is_empty())
            .unwrap_or("download")
            .to_string();
        Ok(name)
    });
    loop {
        tokio::select! {
            result = &mut task => {
                return result
                    .map_err(|error| format!("decrypt task failed: {error}"))?;
            }
            Some((sent, total)) = progress_rx.recv() => on_progress(sent, total),
        }
    }
}

/// Decrypts an own encrypted file into memory and returns its decoded name
/// and plaintext bytes (used by native previews).
pub async fn decrypt_encrypted_file_bytes(
    server: String,
    username: String,
    path: String,
) -> Result<(String, Vec<u8>), String> {
    const MAX_ENCRYPTED_PREVIEW_BYTES: u64 = 32 * 1024 * 1024;
    let account = e2ee_account(&server, &username)?;
    background(async move {
        let ctx = unlock_e2ee_context_for(account, server.clone(), username.clone()).await?;
        let client = ApiClient::new(&server, &username, ctx.secrets.sync_password())
            .map_err(|error| format!("account credentials task failed: {error}"))?;
        let master = &ctx.master;
        let query = url::form_urlencoded::Serializer::new(String::new())
            .append_pair("path", &path)
            .finish();
        let key_response: serde_json::Value = client
            .get_json(&format!("/api/files/key?{query}"))
            .await
            .map_err(|error| format!("could not load wrapped file key: {error}"))?;
        let wrapped = base64::engine::general_purpose::STANDARD
            .decode(key_response["wrapped_key"].as_str().unwrap_or_default())
            .map_err(|_| "Malformed wrapped file key".to_string())?;
        let file_key = master
            .unwrap_file_key(&wrapped)
            .map_err(|_| "Could not unwrap the file key".to_string())?;
        let manifest: serde_json::Value = client
            .get_json(&format!("/api/files/manifest?{query}"))
            .await
            .map_err(|error| format!("could not load file manifest: {error}"))?;
        if manifest["size"].as_u64().unwrap_or(0) > MAX_ENCRYPTED_PREVIEW_BYTES {
            return Err(
                "This encrypted file is too large to preview. Use Download to open.".to_string(),
            );
        }
        let chunks = manifest["chunks"].as_array().cloned().unwrap_or_default();
        let mut ciphertext = Vec::new();
        for chunk in &chunks {
            let hash = chunk["hash"]
                .as_str()
                .ok_or_else(|| "Malformed chunk hash".to_string())?;
            let expected: kolimi_chunk::Hash = hash
                .parse()
                .map_err(|_| "Malformed chunk hash".to_string())?;
            let bytes = client
                .get_bytes(&format!("/api/chunks/{hash}?{query}"))
                .await
                .map_err(|error| format!("could not download encrypted chunk: {error}"))?;
            if kolimi_chunk::Hash::of(&bytes) != expected {
                return Err("Encrypted chunk failed its integrity check".to_string());
            }
            ciphertext.extend_from_slice(&bytes);
        }
        let mut decrypted = Vec::new();
        let mut offset = 0_usize;
        for chunk in &chunks {
            let len = chunk["len"].as_u64().unwrap_or(0) as usize;
            let end = offset.saturating_add(len);
            if end > ciphertext.len() {
                return Err("Truncated encrypted file".to_string());
            }
            let part = file_key
                .decrypt_chunk(&ciphertext[offset..end])
                .map_err(|_| "Decryption failed (wrong key or corrupt data)".to_string())?;
            decrypted.extend_from_slice(&part);
            offset = end;
        }
        let plaintext = kolimi_crypto::unpad_file(&decrypted)
            .map_err(|_| "Decryption failed (corrupt padding)".to_string())?;
        let decoded_path = kolimi_crypto::decode_name_path(master, &path);
        let name = decoded_path
            .rsplit('/')
            .next()
            .filter(|name| !name.is_empty())
            .unwrap_or("preview")
            .to_string();
        Ok((name, plaintext))
    })
    .await
    .map_err(|error| format!("decrypt task failed: {error}"))?
}

/// Decodes stored E2EE names in a browse response for display and turns
/// `path` into a human-readable breadcrumb path.
pub async fn decode_browse_response(
    server: String,
    username: String,
    mut response: crate::api::BrowseResponse,
) -> Result<(crate::api::BrowseResponse, String), String> {
    let account = e2ee_account(&server, &username)?;
    background(async move {
        let ctx = unlock_e2ee_context_for(account, server, username).await?;
        let decoded_path = kolimi_crypto::decode_name_path(&ctx.master, &response.path);
        for entry in &mut response.entries {
            let decoded = kolimi_crypto::decode_name_path(&ctx.master, &entry.path);
            entry.display_path = decoded.clone();
            if let Some(name) = decoded.rsplit('/').next().filter(|name| !name.is_empty()) {
                entry.name = name.to_string();
            }
        }
        Ok((response, decoded_path))
    })
    .await
    .map_err(|error| format!("decrypt names task failed: {error}"))?
}

/// Encrypts and uploads a local file into one of the account's own encrypted
/// folders. The filename is encoded for the folder and the wrapped file key
/// travels atomically with the manifest.
pub async fn upload_encrypted_file<F>(
    server: String,
    username: String,
    folder_stored_path: String,
    name: String,
    local: PathBuf,
    cancel: tokio_util::sync::CancellationToken,
    on_progress: F,
) -> Result<(), String>
where
    F: Fn(u64, u64) + Send + Sync + 'static,
{
    let account = e2ee_account(&server, &username)?;
    let (progress_tx, mut progress_rx) = tokio::sync::mpsc::unbounded_channel::<(u64, u64)>();
    let mut task = background(async move {
        if cancel.is_cancelled() {
            return Err("upload cancelled".to_string());
        }
        let ctx = unlock_e2ee_context_for(account, server.clone(), username.clone()).await?;
        let client = ApiClient::new(&server, &username, ctx.secrets.sync_password())
            .map_err(|error| format!("account credentials task failed: {error}"))?;
        let master = &ctx.master;
        let plaintext = tokio::fs::read(&local)
            .await
            .map_err(|error| format!("could not read local file: {error}"))?;
        let total = plaintext.len() as u64;
        let padded = kolimi_crypto::pad_file(&plaintext);
        let file_key = kolimi_crypto::FileKey::generate()
            .map_err(|_| "Could not generate file key".to_string())?;
        let decoded_parent = kolimi_crypto::decode_name_path(master, &folder_stored_path);
        let name_key = kolimi_crypto::name_key_for_path(master, &decoded_parent)
            .map_err(|_| "Could not derive folder name key".to_string())?;
        let encoded_name = name_key
            .encode(&name)
            .map_err(|_| "Could not encrypt the file name".to_string())?;
        let target_path = crate::api::join_remote_path(&folder_stored_path, &encoded_name);
        let _ = progress_tx.send((0, total));
        let mut chunks = Vec::new();
        let mut ciphertext_total = 0_u64;
        let mut completed = 0_u64;
        for chunk in kolimi_chunk::chunker::split(&padded) {
            if cancel.is_cancelled() {
                return Err("upload cancelled".to_string());
            }
            let ciphertext = file_key
                .encrypt_chunk(chunk.data)
                .map_err(|_| "Could not encrypt file data".to_string())?;
            let hash = kolimi_chunk::Hash::of(&ciphertext);
            let len = u32::try_from(ciphertext.len())
                .map_err(|_| "Encrypted chunk is too large".to_string())?;
            client
                .put_chunk_bytes(&target_path, &hash, &ciphertext)
                .await
                .map_err(|error| format!("could not upload encrypted chunk: {error}"))?;
            chunks.push(kolimi_chunk::ChunkRef { hash, len });
            ciphertext_total = ciphertext_total.saturating_add(u64::from(len));
            completed = completed.saturating_add(chunk.data.len() as u64);
            let _ = progress_tx.send((completed.min(total), total));
        }
        if cancel.is_cancelled() {
            return Err("upload cancelled".to_string());
        }
        let manifest = kolimi_chunk::Manifest {
            version: kolimi_chunk::Manifest::VERSION,
            size: ciphertext_total,
            chunks,
        };
        let wrapped = master
            .wrap_file_key(&file_key)
            .map_err(|_| "Could not wrap file key".to_string())?;
        let wrapped_b64 = base64::engine::general_purpose::STANDARD.encode(wrapped);
        client
            .commit_manifest(&target_path, &manifest, Some(&wrapped_b64))
            .await
            .map_err(|error| format!("could not commit encrypted file: {error}"))?;
        let _ = progress_tx.send((total, total));
        Ok(())
    });
    loop {
        tokio::select! {
            result = &mut task => {
                return result
                    .map_err(|error| format!("encrypt upload task failed: {error}"))?;
            }
            Some((sent, total)) = progress_rx.recv() => on_progress(sent, total),
        }
    }
}

// ---------------------------------------------------------------------------
// Windows / account actions
// ---------------------------------------------------------------------------

/// Remembers the live ref of a declared window so tray actions, second
/// launches and existing browser links can focus it instead of only setting
/// its open signal again.
pub fn register_main_window() {
    let window = current_window();
    global::<WindowRefs>().with_untracked(|refs| {
        refs.0.borrow_mut().main = Some(window);
    });
}

pub fn clear_main_window() {
    global::<WindowRefs>().with_untracked(|refs| {
        refs.0.borrow_mut().main = None;
    });
}

pub fn register_settings_window() {
    let window = current_window();
    global::<WindowRefs>().with_untracked(|refs| {
        refs.0.borrow_mut().settings = Some(window);
    });
}

pub fn clear_settings_window() {
    global::<WindowRefs>().with_untracked(|refs| {
        refs.0.borrow_mut().settings = None;
    });
}

pub fn register_security_window() {
    let window = current_window();
    global::<WindowRefs>().with_untracked(|refs| {
        refs.0.borrow_mut().security = Some(window);
    });
}

pub fn clear_security_window() {
    global::<WindowRefs>().with_untracked(|refs| {
        refs.0.borrow_mut().security = None;
    });
}

fn focus_main_window() -> bool {
    let window = global::<WindowRefs>().with_untracked(|refs| refs.0.borrow().main.clone());
    match window {
        Some(window) => {
            window.focus();
            true
        }
        None => false,
    }
}

fn focus_settings_window() -> bool {
    let window = global::<WindowRefs>().with_untracked(|refs| refs.0.borrow().settings.clone());
    match window {
        Some(window) => {
            window.focus();
            true
        }
        None => false,
    }
}

pub fn open_settings_window() {
    if settings_open().get_untracked() && focus_settings_window() {
        return;
    }
    settings_open().set(true);
}

fn focus_security_window() -> bool {
    let window = global::<WindowRefs>().with_untracked(|refs| refs.0.borrow().security.clone());
    match window {
        Some(window) => {
            window.focus();
            true
        }
        None => false,
    }
}

/// Opens the native Account Security window for `(server, username)`.
pub fn open_security_window(server: &str, username: &str) {
    security_target().set(SecurityTarget {
        server: config::normalize_server(server),
        username: username.to_string(),
    });
    if security_open().get_untracked() && focus_security_window() {
        return;
    }
    security_open().set(true);
}

pub fn open_account_window(server: &str, username: &str) -> Result<(), String> {
    let url = config::validate_server_url(server)?;
    let normalized = config::normalize_server(url.as_str());
    main_server().set(normalized.clone());
    active_account().set(ActiveAccount(Some((normalized, username.to_string()))));
    if !(main_open().get_untracked() && focus_main_window()) {
        main_open().set(true);
    }
    run_sync();
    Ok(())
}

/// A second launch, macOS Dock reopen, or the OS asking the app to show
/// itself: bring the matching window forward and kick a sync.
pub fn reopen_app() {
    let main = main_open().get_untracked();
    let settings_visible = settings_open().get_untracked();
    let accounts = settings().get_untracked().accounts.len();
    log::debug!(
        "reopen requested: main_open={main} settings_open={settings_visible} accounts={accounts}"
    );
    if main {
        if !focus_main_window() {
            main_open().set(true);
        }
    } else if settings_visible {
        if !focus_settings_window() {
            settings_open().set(true);
        }
    } else if accounts == 0 {
        open_settings_window();
    } else {
        open_first_account();
    }
    run_sync();
}

pub fn open_first_account() {
    let first = settings()
        .get_untracked()
        .accounts
        .first()
        .map(|account| (account.server.clone(), account.username.clone()));
    match first {
        Some((server, username)) => {
            if let Err(err) = open_account_window(&server, &username) {
                error(err);
                open_settings_window();
            }
        }
        None => open_settings_window(),
    }
}

pub fn open_first_folder() {
    let dir = settings()
        .get_untracked()
        .accounts
        .iter()
        .flat_map(|account| account.pairs.iter())
        .map(|pair| pair.local_dir.clone())
        .next();
    if let Some(dir) = dir {
        config::open_folder(&dir);
    } else {
        open_settings_window();
    }
}

/// Called when the main window closes: show the tray tip once.
pub fn note_main_closed() {
    let shown = global::<CloseTipShown>();
    if !shown.with_untracked(|s| s.0) {
        shown.set(CloseTipShown(true));
        notify_user(
            "Kolimi",
            "Still running in the tray — sync continues in the background.",
        );
    }
}

// ---------------------------------------------------------------------------
// Auth commands
// ---------------------------------------------------------------------------

enum AuthOutcome {
    TotpRequired,
    SignedIn,
}

async fn sign_in_work(
    server: String,
    username: String,
    password: String,
    code: String,
) -> Result<AuthOutcome, String> {
    let (account_password, app_password) =
        match auth::session_login(&server, &username, &password, &code).await {
            Ok(SessionLogin::TotpRequired) => return Ok(AuthOutcome::TotpRequired),
            Ok(SessionLogin::MfaSetupRequired) => {
                return Err("finish two-factor or passkey setup in the web app first".to_string());
            }
            Ok(SessionLogin::Success { token, .. }) => {
                let app_name = format!("Kolimi Desktop on {}", config::device_label());
                let app_password = match auth::create_app_password(&server, &token, &app_name).await
                {
                    Ok(password) => Some(password),
                    Err(error) if code.is_empty() => {
                        log::warn!("app-password creation failed: {error}");
                        None
                    }
                    Err(error) => {
                        auth::revoke_session(&server, &token).await;
                        return Err(format!("could not create a sync app password: {error}"));
                    }
                };
                auth::revoke_session(&server, &token).await;
                (password, app_password)
            }
            Err(_)
                if code.is_empty()
                    && auth::validate_basic_login(&server, &username, &password).await? =>
            {
                (String::new(), Some(password))
            }
            Err(error) => return Err(error),
        };

    let key = account_key(&server, &username);
    let previous = secrets::keyring_get(&key);
    if let Some(old) = previous
        .as_ref()
        .and_then(|secrets| secrets.app_password.as_deref())
        && Some(old) != app_password.as_deref()
    {
        auth::revoke_app_password(&server, &username, old).await;
    }
    let e2ee_passphrase = previous.and_then(|secrets| secrets.e2ee_passphrase);
    secrets::store_secrets(
        &key,
        &Secrets {
            password: account_password.clone(),
            e2ee_passphrase,
            app_password: app_password.clone(),
            updated_at_ms: 0,
        },
    );
    let _ = (account_password, app_password);
    Ok(AuthOutcome::SignedIn)
}

/// Signs in (or re-authenticates) an account. Returns `true` when a TOTP
/// code is still needed.
pub async fn sign_in(
    server: String,
    username: String,
    password: String,
    code: Option<String>,
) -> Result<bool, String> {
    let server = config::validate_server_url(&server)?
        .as_str()
        .trim_end_matches('/')
        .to_string();
    if username.is_empty() {
        return Err("server and username are required".to_string());
    }
    let code = code.unwrap_or_default();
    let code_trimmed = code.trim().to_string();
    let work = background(sign_in_work(
        server.clone(),
        username.clone(),
        password,
        code_trimmed,
    ))
    .await
    .map_err(|error| format!("sign-in task failed: {error}"))?;
    let outcome = work?;
    match outcome {
        AuthOutcome::TotpRequired => Ok(true),
        AuthOutcome::SignedIn => {
            mutate_settings(|settings| {
                if !settings
                    .accounts
                    .iter()
                    .any(|account| account.server == server && account.username == username)
                {
                    settings.accounts.push(Account {
                        server: server.clone(),
                        username: username.clone(),
                        pairs: Vec::new(),
                        auto_approve_devices: true,
                    });
                }
                Ok(())
            })?;
            if main_server().get_untracked().is_empty() {
                main_server().set(server.clone());
            }
            if active_account().get_untracked().0.is_none() {
                active_account().set(ActiveAccount(Some((server.clone(), username.clone()))));
            }
            refresh_account_meta();
            run_sync();
            Ok(false)
        }
    }
}

/// Completes browser-assisted device pairing by storing the app password
/// issued by the browser session and adding the account to settings.
pub async fn complete_pairing(
    server: String,
    username: String,
    token: String,
) -> Result<(), String> {
    let server = config::validate_server_url(&server)?
        .as_str()
        .trim_end_matches('/')
        .to_string();
    if username.trim().is_empty() {
        return Err("paired account has no username".to_string());
    }
    if !auth::validate_basic_login(&server, &username, &token).await? {
        return Err("The paired app password was not accepted by the server".to_string());
    }
    let key = account_key(&server, &username);
    let previous = secrets::keyring_get(&key);
    let old_app_password = previous
        .as_ref()
        .and_then(|secrets| secrets.app_password.clone())
        .filter(|old| old != &token);
    let e2ee_passphrase = previous.and_then(|secrets| secrets.e2ee_passphrase);
    secrets::store_secrets(
        &key,
        &Secrets {
            password: String::new(),
            e2ee_passphrase,
            app_password: Some(token),
            updated_at_ms: 0,
        },
    );
    if let Some(old) = old_app_password {
        let revoke_server = server.clone();
        let revoke_username = username.clone();
        drop(background(async move {
            auth::revoke_app_password(&revoke_server, &revoke_username, &old).await;
        }));
    }
    mutate_settings(|settings| {
        if !settings
            .accounts
            .iter()
            .any(|account| account.server == server && account.username == username)
        {
            settings.accounts.push(Account {
                server: server.clone(),
                username: username.clone(),
                pairs: Vec::new(),
                auto_approve_devices: true,
            });
        }
        Ok(())
    })?;
    if main_server().get_untracked().is_empty() {
        main_server().set(server.clone());
    }
    if active_account().get_untracked().0.is_none() {
        active_account().set(ActiveAccount(Some((server.clone(), username.clone()))));
    }
    refresh_account_meta();
    run_sync();
    Ok(())
}

/// Forgets an account's password (keeps its configuration and E2EE passphrase).
pub async fn sign_out(server: String, username: String) {
    let server_clone = server.clone();
    let username_clone = username.clone();
    let result = background(async move {
        let key = account_key(&server_clone, &username_clone);
        let old_password = secrets::keyring_get(&key).and_then(|secrets| secrets.app_password);
        secrets::forget_password(&key);
        if let Some(password) = old_password {
            // Best-effort server revocation must not hold local sign-out
            // hostage when the server is unreachable.
            drop(background(async move {
                auth::revoke_app_password(&server_clone, &username_clone, &password).await;
            }));
        }
    })
    .await;
    if let Err(error) = result {
        log::warn!("sign-out task failed: {error}");
    }
    refresh_account_meta();
    run_sync();
}

/// Removes an account entirely (configuration + secrets).
pub async fn remove_account(server: String, username: String) -> Result<(), String> {
    let server_clone = server.clone();
    let username_clone = username.clone();
    let local_dirs: Vec<PathBuf> = {
        let snapshot = settings().get_untracked();
        let mut dirs: Vec<PathBuf> = snapshot
            .accounts
            .iter()
            .find(|account| account.server == server && account.username == username)
            .map(|account| {
                account
                    .pairs
                    .iter()
                    .map(|pair| PathBuf::from(&pair.local_dir))
                    .collect()
            })
            .unwrap_or_default();
        dirs.push(account_state_dir(&server, &username));
        dirs
    };
    background(async move {
        let key = account_key(&server_clone, &username_clone);
        let old_password = secrets::keyring_get(&key).and_then(|secrets| secrets.app_password);
        for dir in &local_dirs {
            let _ = kolimi_sync::forget_device(dir);
        }
        secrets::delete_secrets(&key);
        if let Some(password) = old_password {
            drop(background(async move {
                auth::revoke_app_password(&server_clone, &username_clone, &password).await;
            }));
        }
    })
    .await
    .map_err(|error| format!("remove account task failed: {error}"))?;
    let was_active = active_account()
        .get_untracked()
        .0
        .as_ref()
        .is_some_and(|(s, u)| s == &server && u == &username);
    mutate_settings(|settings| {
        settings
            .accounts
            .retain(|account| !(account.server == server && account.username == username));
        Ok(())
    })?;
    let remaining = settings().get_untracked().accounts;
    if was_active || active_account().get_untracked().0.is_none() {
        active_account().set(ActiveAccount(
            remaining
                .first()
                .map(|account| (account.server.clone(), account.username.clone())),
        ));
    }
    if remaining
        .iter()
        .all(|account| account.server != main_server().get_untracked())
    {
        let next = remaining
            .first()
            .map(|account| account.server.clone())
            .unwrap_or_default();
        main_server().set(next);
    }
    refresh_account_meta();
    run_sync();
    Ok(())
}

// ---------------------------------------------------------------------------
// Folder management
// ---------------------------------------------------------------------------

fn local_pair_in_use(
    settings: &Settings,
    server: &str,
    username: &str,
    skip_dir: Option<&str>,
    candidate: &str,
) -> bool {
    let candidate = Path::new(candidate);
    settings.accounts.iter().any(|account| {
        account.pairs.iter().any(|pair| {
            let is_current = skip_dir.is_some_and(|skip| {
                account.server == server
                    && account.username == username
                    && Path::new(&pair.local_dir) == Path::new(skip)
            });
            !is_current && Path::new(&pair.local_dir) == candidate
        })
    })
}

/// Adds a directory to sync for an account.
pub fn add_pair(
    server: &str,
    username: &str,
    dir: &str,
    remote: &str,
    encrypted_roots: Vec<String>,
    mls: bool,
) -> Result<(), String> {
    let local = config::expand_home(dir);
    if local.is_empty() {
        return Err("directory is required".to_string());
    }
    std::fs::create_dir_all(&local).map_err(|error| format!("cannot create {local}: {error}"))?;
    let normalized_remote = config::normalize_remote(remote);
    mutate_settings(|settings| {
        if local_pair_in_use(settings, server, username, None, &local) {
            return Err("that directory is already synced".to_string());
        }
        let account = settings
            .accounts
            .iter_mut()
            .find(|account| account.server == server && account.username == username)
            .ok_or_else(|| "account not found".to_string())?;
        if account
            .pairs
            .iter()
            .any(|pair| pair.remote == normalized_remote)
        {
            return Err("another synced folder already uses that remote folder".to_string());
        }
        account.pairs.push(SyncPair {
            local_dir: local.clone(),
            remote: normalized_remote,
            encrypted_roots: config::normalize_roots(encrypted_roots),
            mls,
            last_synced_at: None,
        });
        Ok(())
    })?;
    run_sync();
    Ok(())
}

/// Removes a synced directory (local files are left untouched).
pub fn remove_pair(server: &str, username: &str, dir: &str) -> Result<(), String> {
    let _ = kolimi_sync::forget_device(Path::new(dir));
    mutate_settings(|settings| {
        let account = settings
            .accounts
            .iter_mut()
            .find(|account| account.server == server && account.username == username)
            .ok_or_else(|| "account not found".to_string())?;
        account.pairs.retain(|pair| pair.local_dir != dir);
        Ok(())
    })?;
    run_sync();
    Ok(())
}

/// Changes a synced directory's local path and/or remote subfolder in place.
pub fn update_pair(
    server: &str,
    username: &str,
    dir: &str,
    new_dir: &str,
    remote: &str,
    encrypted_roots: Vec<String>,
    mls: Option<bool>,
) -> Result<(), String> {
    let local = config::expand_home(new_dir);
    if local.is_empty() {
        return Err("directory is required".to_string());
    }
    std::fs::create_dir_all(&local).map_err(|error| format!("cannot create {local}: {error}"))?;
    let normalized_remote = config::normalize_remote(remote);
    let mut cleanup_paths: Vec<PathBuf> = Vec::new();
    mutate_settings(|settings| {
        if local_pair_in_use(settings, server, username, Some(dir), &local) {
            return Err("that directory is already synced".to_string());
        }
        let account = settings
            .accounts
            .iter_mut()
            .find(|account| account.server == server && account.username == username)
            .ok_or_else(|| "account not found".to_string())?;
        if account
            .pairs
            .iter()
            .any(|pair| pair.local_dir != dir && pair.remote == normalized_remote)
        {
            return Err("another synced folder already uses that remote folder".to_string());
        }
        let pair = account
            .pairs
            .iter_mut()
            .find(|pair| pair.local_dir == dir)
            .ok_or_else(|| "directory not found".to_string())?;
        let old_remote = pair.remote.clone();
        let old_local = pair.local_dir.clone();
        pair.local_dir = local.clone();
        pair.remote = normalized_remote;
        pair.encrypted_roots = config::normalize_roots(encrypted_roots);
        pair.mls = mls.unwrap_or(pair.mls);
        if old_remote != pair.remote || old_local != pair.local_dir {
            pair.last_synced_at = None;
            cleanup_paths.push(Path::new(&pair.local_dir).join(".kolimi/state.json"));
            if old_local != pair.local_dir {
                cleanup_paths.push(Path::new(&old_local).join(".kolimi/state.json"));
            }
        }
        Ok(())
    })?;
    for path in cleanup_paths {
        let _ = std::fs::remove_file(path);
    }
    run_sync();
    Ok(())
}

/// Toggles automatic approval of new device enrollments.
pub fn set_auto_approve(server: &str, username: &str, enabled: bool) -> Result<(), String> {
    mutate_settings(|settings| {
        let account = settings
            .accounts
            .iter_mut()
            .find(|account| account.server == server && account.username == username)
            .ok_or_else(|| "account not found".to_string())?;
        account.auto_approve_devices = enabled;
        Ok(())
    })
}

/// Toggles the "start on login" autostart entry.
pub fn set_autostart_enabled(enabled: bool) -> Result<(), String> {
    config::set_autostart(enabled)?;
    mutate_settings(|settings| {
        settings.autostart = enabled;
        Ok(())
    })
}

// ---------------------------------------------------------------------------
// E2EE
// ---------------------------------------------------------------------------

/// Verifies and stores (or clears) the E2EE passphrase, then syncs.
pub async fn set_e2ee_passphrase(
    server: String,
    username: String,
    passphrase: String,
) -> Result<(), String> {
    let settings_snapshot = settings().get_untracked();
    let account = account_of(&settings_snapshot, &server, &username)
        .cloned()
        .ok_or_else(|| "unknown account".to_string())?;
    let server_clone = server.clone();
    let username_clone = username.clone();
    let pass = passphrase.clone();
    background(async move {
        let key = account_key(&server_clone, &username_clone);
        let secrets = secrets::keyring_get(&key)
            .filter(Secrets::signed_in)
            .ok_or_else(|| "sign in to this account first".to_string())?;
        if !pass.trim().is_empty() {
            let local = e2ee_local_dir(&account);
            let mut config = account_config(&account, &secrets, local);
            config.e2ee = Some(kolimi_sync::E2eeOptions {
                passphrase: Some(pass.clone()),
                recovery_code: None,
                prf_secret: None,
                encrypted_roots: Vec::new(),
                mls: false,
            });
            kolimi_sync::verify_unlock(&config)
                .await
                .map_err(|error| error.to_string())?;
        }
        // Re-read after the await so a concurrent sign-out/removal is not
        // undone by writing back a stale secrets snapshot.
        let mut latest = secrets::keyring_get(&key)
            .filter(Secrets::signed_in)
            .ok_or_else(|| "account signed out or was removed".to_string())?;
        latest.e2ee_passphrase = if pass.trim().is_empty() {
            None
        } else {
            Some(pass)
        };
        let stored = secrets::store_secrets(&key, &latest);
        if stored == SecretStorage::File {
            log::warn!("E2EE passphrase could not be stored in a keychain");
        }
        Ok::<(), String>(())
    })
    .await
    .map_err(|error| format!("encryption task failed: {error}"))??;
    refresh_account_meta();
    run_sync();
    Ok(())
}

/// First-time E2EE setup: creates and uploads a keyring, publishes the
/// identity, and stores the passphrase. Returns the recovery code to show once.
pub async fn setup_e2ee(
    server: String,
    username: String,
    passphrase: String,
) -> Result<String, String> {
    if passphrase.trim().is_empty() {
        return Err("Enter a passphrase".to_string());
    }
    let settings_snapshot = settings().get_untracked();
    let account = account_of(&settings_snapshot, &server, &username)
        .cloned()
        .ok_or_else(|| "unknown account".to_string())?;
    let local = e2ee_local_dir(&account);
    let key = account_key(&server, &username);
    let pass = passphrase.clone();
    let recovery = background(async move {
        let secrets = secrets::keyring_get(&key).ok_or_else(|| "sign in first".to_string())?;
        let config = account_config(&account, &secrets, local);
        if kolimi_sync::keyring_exists(&config)
            .await
            .map_err(|error| error.to_string())?
        {
            return Err("Encryption is already set up for this account".to_string());
        }
        let recovery = kolimi_sync::setup_keyring(&config, &pass)
            .await
            .map_err(|error| error.to_string())?;
        let mut latest = secrets::keyring_get(&key)
            .filter(Secrets::signed_in)
            .ok_or_else(|| "account signed out or was removed".to_string())?;
        latest.e2ee_passphrase = Some(pass);
        secrets::store_secrets(&key, &latest);
        Ok(recovery)
    })
    .await
    .map_err(|error| format!("encryption setup task failed: {error}"))??;
    refresh_account_meta();
    run_sync();
    Ok(recovery)
}

// ---------------------------------------------------------------------------
// Device enrollment and MLS sharing
// ---------------------------------------------------------------------------

/// A device enrollment shown in the UI (id, name, approval code, fingerprint).
#[derive(Debug, Clone, PartialEq)]
pub struct EnrollmentView {
    pub id: i64,
    pub name: String,
    pub code: String,
    pub fingerprint: String,
}

impl From<kolimi_sync::Enrollment> for EnrollmentView {
    fn from(enrollment: kolimi_sync::Enrollment) -> Self {
        Self {
            id: enrollment.id,
            name: enrollment.name,
            code: enrollment.code,
            fingerprint: enrollment.fingerprint,
        }
    }
}

/// A pinned recipient key (trust on first use).
#[derive(Debug, Clone, PartialEq)]
pub struct RecipientView {
    pub member: String,
    pub fingerprint: String,
}

/// An enrollment started by `enroll_device`, awaiting approval and `finish`.
static PENDING_ENROLLMENT: LazyLock<Mutex<Option<(String, kolimi_sync::PendingDevice)>>> =
    LazyLock::new(|| Mutex::new(None));

fn lock_pending() -> std::sync::MutexGuard<'static, Option<(String, kolimi_sync::PendingDevice)>> {
    PENDING_ENROLLMENT
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
}

async fn load_account_and_secrets(
    server: String,
    username: String,
) -> Result<(Account, Secrets), String> {
    let settings_snapshot = settings().get_untracked();
    let account = account_of(&settings_snapshot, &server, &username)
        .cloned()
        .ok_or_else(|| "unknown account".to_string())?;
    let key = account_key(&server, &username);
    let secrets = secrets::keyring_get(&key).ok_or_else(|| "sign in first".to_string())?;
    Ok((account, secrets))
}

fn e2ee_account(server: &str, username: &str) -> Result<Account, String> {
    let settings_snapshot = settings().get_untracked();
    account_of(&settings_snapshot, server, username)
        .cloned()
        .ok_or_else(|| "unknown account".to_string())
}

fn e2ee_local_dir(account: &Account) -> PathBuf {
    account
        .pairs
        .first()
        .map(|pair| PathBuf::from(&pair.local_dir))
        .unwrap_or_else(|| account_state_dir(&account.server, &account.username))
}

struct E2eeContext {
    secrets: Secrets,
    master: kolimi_crypto::MasterKey,
    local_dir: PathBuf,
}

/// Unlocks the account master key through the sync crate's shared E2EE path,
/// which handles passphrases, enrolled device keys and keyring rollback checks.
async fn unlock_e2ee_context_for(
    account: Account,
    server: String,
    username: String,
) -> Result<E2eeContext, String> {
    let key = account_key(&server, &username);
    let secrets = secrets::keyring_get(&key)
        .filter(Secrets::signed_in)
        .ok_or_else(|| "Sign in to use encrypted files for this account".to_string())?;
    let local_dir = e2ee_local_dir(&account);
    let config = account_config(&account, &secrets, local_dir.clone());
    let master = kolimi_sync::unlock_master_key(&config)
        .await
        .map_err(|error| match error {
            kolimi_sync::SyncError::Locked(message) => format!("E2EE is locked: {message}"),
            other => format!("could not unlock E2EE: {other}"),
        })?
        .ok_or_else(|| "E2EE is not configured for this account".to_string())?;
    Ok(E2eeContext {
        secrets,
        master,
        local_dir,
    })
}

/// Starts enrolling this machine as a device; returns the code to compare.
pub async fn enroll_device(
    server: String,
    username: String,
    name: String,
) -> Result<EnrollmentView, String> {
    let (account, secrets) = load_account_and_secrets(server.clone(), username.clone()).await?;
    let config = account_config(&account, &secrets, e2ee_local_dir(&account));
    let pending = background(async move {
        kolimi_sync::start_enrollment(&config, &name)
            .await
            .map_err(|error| error.to_string())
    })
    .await
    .map_err(|error| format!("enrollment task failed: {error}"))??;
    let view = EnrollmentView {
        id: pending.details.id,
        name: pending.details.name.clone(),
        code: pending.details.code.clone(),
        fingerprint: pending.details.fingerprint.clone(),
    };
    let account_id = format!("{}@{}", username, server);
    *lock_pending() = Some((account_id, pending));
    Ok(view)
}

/// Waits for the in-progress enrollment to be approved and saves the device key.
pub async fn finish_enrollment(server: String, username: String) -> Result<i64, String> {
    let (account, secrets) = load_account_and_secrets(server.clone(), username.clone()).await?;
    let config = account_config(&account, &secrets, e2ee_local_dir(&account));
    let owner_key = format!("{}@{}", username, server);
    let pending = {
        let mut guard = lock_pending();
        match guard.as_ref() {
            Some((owner, _)) if owner == &owner_key => guard.take().map(|(_, pending)| pending),
            _ => None,
        }
    }
    .ok_or_else(|| "no enrollment in progress".to_string())?;
    let account_clone = account.clone();
    let owner_clone = owner_key.clone();
    let (result, failed_pending) = background(async move {
        match kolimi_sync::finish_enrollment(&config, &pending).await {
            Ok(id) => {
                propagate_account_files(&account_clone);
                (Ok(id), None)
            }
            Err(error) => (Err(error.to_string()), Some(pending)),
        }
    })
    .await
    .map_err(|error| format!("enrollment task failed: {error}"))?;
    if let Some(pending) = failed_pending {
        let mut guard = lock_pending();
        if guard.is_none() {
            *guard = Some((owner_clone, pending));
        }
    }
    let id = result?;
    refresh_account_meta();
    Ok(id)
}

/// Pending device enrollments awaiting approval.
pub async fn list_enrollments(
    server: String,
    username: String,
) -> Result<Vec<EnrollmentView>, String> {
    let (account, secrets) = load_account_and_secrets(server, username).await?;
    let local = account
        .pairs
        .first()
        .map(|pair| PathBuf::from(&pair.local_dir))
        .unwrap_or_else(|| account_state_dir(&account.server, &account.username));
    let config = account_config(&account, &secrets, local);
    let list = background(async move {
        kolimi_sync::list_enrollments(&config)
            .await
            .map_err(|error| error.to_string())
    })
    .await
    .map_err(|error| format!("list enrollments task failed: {error}"))??;
    Ok(list.into_iter().map(EnrollmentView::from).collect())
}

/// Approves a pending enrollment; `code` must match the new device's code
/// unless empty (trust-on-first-use).
pub async fn approve_device(
    server: String,
    username: String,
    id: i64,
    code: String,
) -> Result<String, String> {
    let (account, secrets) = load_account_and_secrets(server, username).await?;
    let config = account_config(&account, &secrets, e2ee_local_dir(&account));
    let account_clone = account.clone();
    background(async move {
        let result = if code.trim().is_empty() {
            kolimi_sync::approve_device_unverified(&config, id).await
        } else {
            kolimi_sync::approve_device(&config, id, &code).await
        }
        .map_err(|error| error.to_string())?;
        propagate_account_files(&account_clone);
        Ok(result)
    })
    .await
    .map_err(|error| format!("approve task failed: {error}"))?
}

/// The recipient keys pinned on this machine (member -> fingerprint).
pub fn recipient_fingerprints(server: &str, username: &str) -> Result<Vec<RecipientView>, String> {
    let settings_snapshot = settings().get_untracked();
    let account = account_of(&settings_snapshot, server, username)
        .ok_or_else(|| "unknown account".to_string())?;
    let mut out: Vec<RecipientView> = Vec::new();
    for pair in &account.pairs {
        if let Ok(keys) = kolimi_sync::known_recipient_keys(Path::new(&pair.local_dir)) {
            for (member, fingerprint) in keys {
                if !out.iter().any(|entry| entry.member == member) {
                    out.push(RecipientView {
                        member,
                        fingerprint,
                    });
                }
            }
        }
    }
    Ok(out)
}

#[derive(Debug, Clone, PartialEq)]
pub struct MlsStatusView {
    pub epoch: u64,
    pub members: Vec<String>,
}

fn pair_for<'a>(account: &'a Account, dir: &str) -> Result<&'a SyncPair, String> {
    account
        .pairs
        .iter()
        .find(|pair| pair.local_dir == dir)
        .ok_or_else(|| "sync folder not found".to_string())
}

/// Adds an MLS recipient (folder shares) for one sync pair.
#[allow(clippy::too_many_arguments)]
pub async fn share_mls(
    server: String,
    username: String,
    dir: String,
    path: String,
    kind: String,
    recipient: String,
    write: bool,
) -> Result<u64, String> {
    let (account, secrets) = load_account_and_secrets(server, username).await?;
    let pair = pair_for(&account, &dir)?.clone();
    let config = with_mls(
        pair_sync_config(&account, &pair, &secrets, true),
        &pair,
        &secrets,
    );
    let remote = pair.remote.clone();
    background(async move {
        let target = if kind == "group" {
            kolimi_sync::ShareTarget::Group(recipient)
        } else {
            kolimi_sync::ShareTarget::User(recipient)
        };
        let permission = if write {
            kolimi_sync::SharePermission::Write
        } else {
            kolimi_sync::SharePermission::Read
        };
        kolimi_sync::share_path_with_permission(&config, &remote, &path, target, permission)
            .await
            .map_err(|error| error.to_string())
    })
    .await
    .map_err(|error| format!("share task failed: {error}"))?
}

/// Revokes an MLS recipient share.
pub async fn unshare_mls(
    server: String,
    username: String,
    dir: String,
    path: String,
    kind: String,
    recipient: String,
) -> Result<(), String> {
    let (account, secrets) = load_account_and_secrets(server, username).await?;
    let pair = pair_for(&account, &dir)?.clone();
    let config = with_mls(
        pair_sync_config(&account, &pair, &secrets, true),
        &pair,
        &secrets,
    );
    let remote = pair.remote.clone();
    background(async move {
        let target = if kind == "group" {
            kolimi_sync::ShareTarget::Group(recipient)
        } else {
            kolimi_sync::ShareTarget::User(recipient)
        };
        kolimi_sync::unshare_path(&config, &remote, &path, target)
            .await
            .map_err(|error| error.to_string())
    })
    .await
    .map_err(|error| format!("unshare task failed: {error}"))?
}

/// Promotes existing encrypted folder shares to MLS groups/keyrings.
pub async fn migrate_mls(
    server: String,
    username: String,
    dir: String,
) -> Result<Vec<String>, String> {
    let (account, secrets) = load_account_and_secrets(server, username).await?;
    let pair = pair_for(&account, &dir)?.clone();
    let config = with_mls(
        pair_sync_config(&account, &pair, &secrets, true),
        &pair,
        &secrets,
    );
    background(async move {
        kolimi_sync::migrate_mls_shares(&config)
            .await
            .map_err(|error| error.to_string())
    })
    .await
    .map_err(|error| format!("migrate task failed: {error}"))?
}

/// Shows the MLS epoch and members for a folder.
pub async fn mls_status(
    server: String,
    username: String,
    dir: String,
    path: String,
) -> Result<Option<MlsStatusView>, String> {
    let (account, secrets) = load_account_and_secrets(server, username).await?;
    let pair = pair_for(&account, &dir)?.clone();
    let config = with_mls(
        pair_sync_config(&account, &pair, &secrets, true),
        &pair,
        &secrets,
    );
    let remote = pair.remote.clone();
    let result = background(async move {
        kolimi_sync::mls_status(&config, &remote, &path)
            .await
            .map_err(|error| error.to_string())
    })
    .await
    .map_err(|error| format!("MLS status task failed: {error}"))??;
    Ok(result.map(|(epoch, members)| MlsStatusView {
        epoch,
        members: members.into_iter().map(|(name, _)| name).collect(),
    }))
}
