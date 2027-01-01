//! Account end-to-end encryption status, setup/unlock, device enrollment and
//! helpers used by files, previews, transfers and sharing.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, OnceLock};

use nsh_core::prelude::*;

use kolimi_client::config;
use kolimi_client::e2ee::E2eeAccount;
use kolimi_client::secrets::Secrets;
use kolimi_sync::{E2eeOptions, SyncConfig};

use crate::storage;

use super::{current_account, set_notice, spawn_detached};

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum E2eeStatus {
    #[default]
    Checking,
    NotConfigured,
    Locked,
    Unlocked,
    Error(String),
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct EnrollmentView {
    pub id: i64,
    pub name: String,
    pub code: String,
    pub fingerprint: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct E2eeState {
    pub status: E2eeStatus,
    pub busy: bool,
    pub recovery_code: Option<String>,
    pub enrollments: Vec<EnrollmentView>,
    pub enrollments_loading: bool,
    pub pending_enrollment: Option<EnrollmentView>,
}

pub fn state() -> Signal<E2eeState> {
    global::<E2eeState>()
}

static STATUS_GEN: AtomicU64 = AtomicU64::new(0);
static ENROLLMENTS_GEN: AtomicU64 = AtomicU64::new(0);

fn recoveries() -> &'static Mutex<HashMap<String, String>> {
    static MAP: OnceLock<Mutex<HashMap<String, String>>> = OnceLock::new();
    MAP.get_or_init(|| Mutex::new(HashMap::new()))
}

fn recoveries_lock() -> std::sync::MutexGuard<'static, HashMap<String, String>> {
    match recoveries().lock() {
        Ok(guard) => guard,
        Err(poisoned) => poisoned.into_inner(),
    }
}

fn pending_enrollments() -> &'static Mutex<HashMap<String, kolimi_sync::PendingDevice>> {
    static MAP: OnceLock<Mutex<HashMap<String, kolimi_sync::PendingDevice>>> = OnceLock::new();
    MAP.get_or_init(|| Mutex::new(HashMap::new()))
}

fn pending_lock() -> std::sync::MutexGuard<'static, HashMap<String, kolimi_sync::PendingDevice>> {
    match pending_enrollments().lock() {
        Ok(guard) => guard,
        Err(poisoned) => poisoned.into_inner(),
    }
}

fn alias(server: &str, username: &str) -> String {
    config::account_key(server, username)
}

fn recovery_for(server: &str, username: &str) -> Option<String> {
    recoveries_lock()
        .get(&alias(server, username))
        .cloned()
        .filter(|code| !code.trim().is_empty())
}

fn set_recovery_session(server: &str, username: &str, code: Option<String>) {
    match code {
        Some(code) => {
            recoveries_lock().insert(alias(server, username), code);
        }
        None => {
            recoveries_lock().remove(&alias(server, username));
        }
    }
}

pub(crate) fn reset_state() {
    let _ = STATUS_GEN.fetch_add(1, Ordering::Relaxed);
    let _ = ENROLLMENTS_GEN.fetch_add(1, Ordering::Relaxed);
    state().set(E2eeState::default());
}

pub fn forget_account_state(server: &str, username: &str) {
    set_recovery_session(server, username, None);
    pending_lock().remove(&alias(server, username));
    if current_account() == Some((server.to_string(), username.to_string())) {
        reset_state();
    }
}

fn local_dir(server: &str, username: &str) -> Result<std::path::PathBuf, String> {
    storage::account_dir(&alias(server, username))
}

fn base_config(server: &str, username: &str) -> Result<(SyncConfig, Secrets), String> {
    let key = alias(server, username);
    let secrets = storage::load_secrets(&key)
        .filter(Secrets::signed_in)
        .ok_or_else(|| "Sign in to manage encryption for this account".to_string())?;
    let local_dir = local_dir(server, username)?;
    let config = SyncConfig {
        server: server.to_string(),
        username: username.to_string(),
        password: secrets.sync_password().to_string(),
        token: None,
        local_dir,
        e2ee: None,
    };
    Ok((config, secrets))
}

fn unlocked_config(server: &str, username: &str) -> Result<SyncConfig, String> {
    let (mut config, secrets) = base_config(server, username)?;
    let passphrase = secrets
        .e2ee_passphrase
        .clone()
        .filter(|pass| !pass.trim().is_empty());
    let recovery = recovery_for(server, username);
    if passphrase.is_none() && recovery.is_none() {
        return Err("Unlock encryption in Settings first".to_string());
    }
    config.e2ee = Some(E2eeOptions {
        passphrase,
        recovery_code: recovery,
        prf_secret: None,
        encrypted_roots: Vec::new(),
        mls: false,
    });
    Ok(config)
}

fn config_with_secret(
    server: &str,
    username: &str,
    passphrase: Option<String>,
    recovery: Option<String>,
) -> Result<SyncConfig, String> {
    let (mut config, _) = base_config(server, username)?;
    config.e2ee = Some(E2eeOptions {
        passphrase,
        recovery_code: recovery,
        prf_secret: None,
        encrypted_roots: Vec::new(),
        mls: false,
    });
    Ok(config)
}

/// Builds an `E2eeAccount` for shared e2ee helpers, including a session-only
/// recovery code when unlocked with one.
pub(crate) fn account_for(server: &str, username: &str) -> Result<E2eeAccount, String> {
    let key = alias(server, username);
    let secrets = storage::load_secrets(&key)
        .filter(Secrets::signed_in)
        .ok_or_else(|| "Sign in to use encrypted files for this account".to_string())?;
    let local = local_dir(server, username)?;
    let account = E2eeAccount::new(server.to_string(), username.to_string(), secrets, local);
    Ok(match recovery_for(server, username) {
        Some(code) => account.with_recovery_code(code),
        None => account,
    })
}

/// Checks whether the active account has E2EE configured and is unlocked.
pub fn refresh_status() {
    let Some((server, username)) = current_account() else {
        state().set(E2eeState::default());
        return;
    };
    let generation = STATUS_GEN.fetch_add(1, Ordering::Relaxed) + 1;
    state().update(|state| {
        state.status = E2eeStatus::Checking;
        state.enrollments.clear();
    });
    spawn_detached(async move {
        let result = async {
            let (config, secrets) = base_config(&server, &username)?;
            let exists = kolimi_sync::keyring_exists(&config)
                .await
                .map_err(|error| error.to_string())?;
            if !exists {
                return Ok(E2eeStatus::NotConfigured);
            }
            let passphrase = secrets
                .e2ee_passphrase
                .clone()
                .filter(|pass| !pass.trim().is_empty());
            let recovery = recovery_for(&server, &username);
            if passphrase.is_none() && recovery.is_none() {
                return Ok(E2eeStatus::Locked);
            }
            let mut verify = config;
            verify.e2ee = Some(E2eeOptions {
                passphrase,
                recovery_code: recovery,
                prf_secret: None,
                encrypted_roots: Vec::new(),
                mls: false,
            });
            match kolimi_sync::verify_unlock(&verify).await {
                Ok(()) => Ok(E2eeStatus::Unlocked),
                Err(error) => {
                    if error.is_locked() {
                        Ok(E2eeStatus::Locked)
                    } else {
                        Ok(E2eeStatus::Error(error.to_string()))
                    }
                }
            }
        }
        .await;
        if STATUS_GEN.load(Ordering::Relaxed) != generation {
            return;
        }
        match result {
            Ok(status) => state().update(|state| state.status = status),
            Err(error) => {
                state().update(|state| state.status = E2eeStatus::Error(error));
            }
        }
    });
}

/// First-time E2EE setup; returns and displays the recovery code once.
pub fn setup(passphrase: String) {
    if state().get_untracked().busy {
        return;
    }
    if passphrase.trim().is_empty() {
        set_notice("Enter an encryption passphrase", true);
        return;
    }
    let Some((server, username)) = current_account() else {
        set_notice("Sign in to manage encryption", true);
        return;
    };
    state().update(|state| state.busy = true);
    spawn_detached(async move {
        let outcome: Result<String, String> = async {
            let (config, _) = base_config(&server, &username)?;
            let exists = kolimi_sync::keyring_exists(&config)
                .await
                .map_err(|error| error.to_string())?;
            if exists {
                return Err("Encryption is already set up for this account".to_string());
            }
            let recovery = kolimi_sync::setup_keyring(&config, &passphrase)
                .await
                .map_err(|error| error.to_string())?;
            let key = alias(&server, &username);
            let mut latest = storage::load_secrets(&key)
                .filter(Secrets::signed_in)
                .ok_or_else(|| "account signed out or was removed".to_string())?;
            latest.e2ee_passphrase = Some(passphrase.clone());
            storage::save_secrets(&key, &latest)?;
            set_recovery_session(&server, &username, None);
            Ok(recovery)
        }
        .await;
        let _ = STATUS_GEN.fetch_add(1, Ordering::Relaxed);
        match outcome {
            Ok(recovery) => {
                state().update(|state| {
                    state.busy = false;
                    state.status = E2eeStatus::Unlocked;
                    state.recovery_code = Some(recovery);
                });
                set_notice(
                    "Save your recovery phrase (24 words), then click “I saved it”.",
                    false,
                );
                super::files::refresh_files();
            }
            Err(error) => {
                state().update(|state| state.busy = false);
                set_notice(error, true);
            }
        }
    });
}

/// Unlocks E2EE with the passphrase and stores it in the Keystore-backed
/// secret store after verifying it opens the keyring.
pub fn unlock(passphrase: String) {
    if state().get_untracked().busy {
        return;
    }
    if passphrase.trim().is_empty() {
        set_notice("Enter the encryption passphrase", true);
        return;
    }
    let Some((server, username)) = current_account() else {
        set_notice("Sign in to manage encryption", true);
        return;
    };
    state().update(|state| state.busy = true);
    spawn_detached(async move {
        let outcome: Result<(), String> = async {
            let config = config_with_secret(&server, &username, Some(passphrase.clone()), None)?;
            kolimi_sync::verify_unlock(&config)
                .await
                .map_err(|error| error.to_string())?;
            let key = alias(&server, &username);
            let mut latest = storage::load_secrets(&key)
                .filter(Secrets::signed_in)
                .ok_or_else(|| "account signed out or was removed".to_string())?;
            latest.e2ee_passphrase = Some(passphrase.clone());
            storage::save_secrets(&key, &latest)?;
            set_recovery_session(&server, &username, None);
            Ok(())
        }
        .await;
        let _ = STATUS_GEN.fetch_add(1, Ordering::Relaxed);
        match outcome {
            Ok(()) => {
                state().update(|state| {
                    state.busy = false;
                    state.status = E2eeStatus::Unlocked;
                });
                set_notice("Encryption unlocked", false);
                super::files::refresh_files();
            }
            Err(error) => {
                state().update(|state| state.busy = false);
                set_notice(error, true);
            }
        }
    });
}

/// Unlocks with the one-time recovery code for this session only.
pub fn unlock_with_recovery(code: String) {
    if state().get_untracked().busy {
        return;
    }
    let code = code.trim().to_string();
    if code.is_empty() {
        set_notice("Enter the recovery code", true);
        return;
    }
    let Some((server, username)) = current_account() else {
        set_notice("Sign in to manage encryption", true);
        return;
    };
    state().update(|state| state.busy = true);
    spawn_detached(async move {
        let outcome: Result<(), String> = async {
            let config = config_with_secret(&server, &username, None, Some(code.clone()))?;
            kolimi_sync::verify_unlock(&config)
                .await
                .map_err(|error| error.to_string())?;
            let key = alias(&server, &username);
            let mut latest = storage::load_secrets(&key)
                .filter(Secrets::signed_in)
                .ok_or_else(|| "account signed out or was removed".to_string())?;
            latest.e2ee_passphrase = None;
            storage::save_secrets(&key, &latest)?;
            set_recovery_session(&server, &username, Some(code));
            Ok(())
        }
        .await;
        let _ = STATUS_GEN.fetch_add(1, Ordering::Relaxed);
        match outcome {
            Ok(()) => {
                state().update(|state| {
                    state.busy = false;
                    state.status = E2eeStatus::Unlocked;
                });
                set_notice("Encryption unlocked with recovery code", false);
                super::files::refresh_files();
            }
            Err(error) => {
                state().update(|state| state.busy = false);
                set_notice(error, true);
            }
        }
    });
}

/// Forgets the stored passphrase and session recovery code, locking E2EE.
pub fn forget_passphrase() {
    if state().get_untracked().busy {
        return;
    }
    let Some((server, username)) = current_account() else {
        return;
    };
    let key = alias(&server, &username);
    let mut latest = match storage::load_secrets(&key).filter(Secrets::signed_in) {
        Some(secrets) => secrets,
        None => {
            set_notice("Sign in to manage encryption", true);
            return;
        }
    };
    latest.e2ee_passphrase = None;
    if let Err(error) = storage::save_secrets(&key, &latest) {
        set_notice(error, true);
        return;
    }
    set_recovery_session(&server, &username, None);
    let _ = STATUS_GEN.fetch_add(1, Ordering::Relaxed);
    state().update(|state| {
        state.status = E2eeStatus::Locked;
        state.recovery_code = None;
    });
    set_notice("Encryption passphrase forgotten", false);
    super::files::refresh_files();
}

pub fn dismiss_recovery() {
    state().update(|state| state.recovery_code = None);
    set_notice("Encryption set up", false);
}

/// Loads pending device enrollments for the active unlocked account.
pub fn refresh_enrollments() {
    let Some((server, username)) = current_account() else {
        return;
    };
    if state().get_untracked().enrollments_loading {
        return;
    }
    let generation = ENROLLMENTS_GEN.fetch_add(1, Ordering::Relaxed) + 1;
    state().update(|state| state.enrollments_loading = true);
    spawn_detached(async move {
        let result: Result<Vec<EnrollmentView>, String> = async {
            let config = unlocked_config(&server, &username)?;
            let list = kolimi_sync::list_enrollments(&config)
                .await
                .map_err(|error| error.to_string())?;
            Ok(list
                .into_iter()
                .map(|enrollment| EnrollmentView {
                    id: enrollment.id,
                    name: enrollment.name,
                    code: enrollment.code,
                    fingerprint: enrollment.fingerprint,
                })
                .collect())
        }
        .await;
        if ENROLLMENTS_GEN.load(Ordering::Relaxed) != generation {
            return;
        }
        match result {
            Ok(list) => {
                state().update(|state| {
                    state.enrollments = list;
                    state.enrollments_loading = false;
                });
            }
            Err(error) => {
                state().update(|state| state.enrollments_loading = false);
                set_notice(error, true);
            }
        }
    });
}

/// Approves a pending device enrollment from another device.
pub fn approve_enrollment(id: i64, code: String) {
    if state().get_untracked().busy {
        return;
    }
    let Some((server, username)) = current_account() else {
        return;
    };
    state().update(|state| state.busy = true);
    spawn_detached(async move {
        let result: Result<(), String> = async {
            let config = unlocked_config(&server, &username)?;
            let code = code.trim();
            if code.is_empty() {
                kolimi_sync::approve_device_unverified(&config, id)
                    .await
                    .map_err(|error| error.to_string())?;
            } else {
                kolimi_sync::approve_device(&config, id, code)
                    .await
                    .map_err(|error| error.to_string())?;
            }
            Ok(())
        }
        .await;
        state().update(|state| state.busy = false);
        match result {
            Ok(()) => {
                set_notice("Device approved", false);
                refresh_enrollments();
            }
            Err(error) => set_notice(error, true),
        }
    });
}

/// Starts enrolling this device; shows the code to compare on an unlocked
/// device.
pub fn start_enrollment(name: String) {
    if state().get_untracked().busy {
        return;
    }
    let name = name.trim().to_string();
    if name.is_empty() {
        set_notice("Enter a device name", true);
        return;
    }
    let Some((server, username)) = current_account() else {
        return;
    };
    state().update(|state| state.busy = true);
    spawn_detached(async move {
        let result = async {
            let config = unlocked_config(&server, &username)?;
            let pending = kolimi_sync::start_enrollment(&config, &name)
                .await
                .map_err(|error| error.to_string())?;
            let view = EnrollmentView {
                id: pending.details.id,
                name: pending.details.name.clone(),
                code: pending.details.code.clone(),
                fingerprint: pending.details.fingerprint.clone(),
            };
            pending_lock().insert(alias(&server, &username), pending);
            Ok::<EnrollmentView, String>(view)
        }
        .await;
        state().update(|state| state.busy = false);
        match result {
            Ok(view) => {
                state().update(|state| state.pending_enrollment = Some(view));
                set_notice(
                    "Enrollment started — compare this code on an unlocked device.",
                    false,
                );
            }
            Err(error) => set_notice(error, true),
        }
    });
}

/// Waits for the in-progress enrollment to be approved and stores the device
/// key through the platform keystore bridge.
pub fn finish_enrollment() {
    if state().get_untracked().busy {
        return;
    }
    let Some((server, username)) = current_account() else {
        return;
    };
    let key = alias(&server, &username);
    let Some(pending) = pending_lock().get(&key).cloned() else {
        set_notice("Start the enrollment first", true);
        return;
    };
    state().update(|state| state.busy = true);
    spawn_detached(async move {
        let result = async {
            let config = unlocked_config(&server, &username)?;
            kolimi_sync::finish_enrollment(&config, &pending)
                .await
                .map_err(|error| error.to_string())
        }
        .await;
        state().update(|state| state.busy = false);
        match result {
            Ok(_) => {
                pending_lock().remove(&key);
                state().update(|state| state.pending_enrollment = None);
                set_notice("This device is enrolled", false);
            }
            Err(error) => set_notice(error, true),
        }
    });
}

pub fn cancel_enrollment() {
    let Some((server, username)) = current_account() else {
        return;
    };
    pending_lock().remove(&alias(&server, &username));
    state().update(|state| state.pending_enrollment = None);
    set_notice("Enrollment cancelled", false);
}

/// Encodes plaintext names for a destination inside an encrypted folder.
pub(crate) async fn encrypt_names(
    server: &str,
    username: &str,
    folder_stored_path: String,
    names: Vec<String>,
) -> Result<Vec<String>, String> {
    let account = account_for(server, username)?;
    kolimi_client::e2ee::encrypt_name_batch(&account, folder_stored_path, names).await
}

pub(crate) async fn prepare_encrypted_share(
    server: &str,
    username: &str,
    path: String,
    is_dir: bool,
    kind: String,
    recipient: String,
) -> Result<usize, String> {
    let account = account_for(server, username)?;
    kolimi_client::e2ee::prepare_encrypted_share(&account, path, is_dir, kind, recipient).await
}

pub(crate) async fn encrypted_link_fragment(
    server: &str,
    username: &str,
    path: String,
    name: String,
) -> Result<String, String> {
    let account = account_for(server, username)?;
    kolimi_client::e2ee::encrypted_link_fragment(&account, path, name).await
}

/// Decodes one stored path with the account master key.
pub(crate) async fn decode_path(
    server: &str,
    username: &str,
    stored_path: &str,
) -> Result<String, String> {
    let account = account_for(server, username)?;
    kolimi_client::e2ee::decode_path(&account, stored_path).await
}
