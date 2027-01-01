//! Shared tab state, share creation (links, users, groups) and link copying.

use std::sync::atomic::{AtomicU64, Ordering};

use nsh_base::alert_dialog;
use nsh_core::prelude::*;

use kolimi_client::api::{NewShare, ReceivedMount, ShareEntry};

use super::files::{self, BrowseEntry, OpenPage};
use super::{api_client, current_account, set_notice, spawn_detached};

#[derive(Debug, Clone, PartialEq, Default)]
pub struct SharedState {
    pub loading: bool,
    pub error: String,
    pub owned: Vec<ShareEntry>,
    pub received: Vec<ReceivedMount>,
    pub busy: bool,
    pub loaded: bool,
}

impl SharedState {
    pub fn user_shares(&self) -> Vec<ShareEntry> {
        self.owned
            .iter()
            .filter(|share| !share.is_link())
            .cloned()
            .collect()
    }

    pub fn links(&self) -> Vec<ShareEntry> {
        self.owned
            .iter()
            .filter(|share| share.is_link())
            .cloned()
            .collect()
    }
}

pub fn shared() -> Signal<SharedState> {
    global::<SharedState>()
}

static SHARED_GEN: AtomicU64 = AtomicU64::new(0);

pub fn reset_for_account() {
    let _ = SHARED_GEN.fetch_add(1, Ordering::Relaxed);
    shared().set(SharedState::default());
    share_draft().set(ShareDraft::default());
}

pub fn load_shared() {
    if current_account().is_none() {
        shared().set(SharedState::default());
        return;
    }
    let generation = SHARED_GEN.fetch_add(1, Ordering::Relaxed) + 1;
    shared().update(|state| {
        state.loading = true;
        state.error.clear();
    });
    spawn_detached(async move {
        let result: Result<(Vec<ShareEntry>, Vec<ReceivedMount>), String> = async {
            let Some((server, username)) = current_account() else {
                return Err("No account selected".to_string());
            };
            let client = api_client(&server, &username)?;
            let mut owned = client
                .owned_shares()
                .await
                .map_err(|error| error.to_string())?;
            for share in &mut owned {
                share.display_path = if share.encrypted {
                    match super::e2ee::decode_path(&server, &username, &share.path).await {
                        Ok(path) => path,
                        Err(_) => String::new(),
                    }
                } else {
                    share.path.clone()
                };
            }
            let received = client
                .received_shares()
                .await
                .map_err(|error| error.to_string())?;
            Ok((owned, received))
        }
        .await;
        if SHARED_GEN.load(Ordering::Relaxed) != generation {
            return;
        }
        match result {
            Ok((owned, received)) => {
                shared().update(|state| {
                    state.owned = owned;
                    state.received = received;
                    state.loading = false;
                    state.loaded = true;
                    state.error.clear();
                });
            }
            Err(error) => {
                shared().update(|state| {
                    state.loading = false;
                    state.error = error;
                });
            }
        }
    });
}

pub fn refresh_shared() {
    load_shared();
}

pub fn share_permission_label(permission: &str, upload_only: bool) -> &'static str {
    match (permission, upload_only) {
        ("write", true) => "Upload only",
        ("write", false) => "Can edit",
        _ => "Can view",
    }
}

pub fn is_expired(share: &ShareEntry) -> bool {
    share
        .expires_at
        .is_some_and(|at| at <= kolimi_client::config::now_ms())
}

pub fn expiry_label(expires_at: Option<i64>) -> String {
    let Some(at) = expires_at else {
        return "Never expires".to_string();
    };
    let remaining = at - kolimi_client::config::now_ms();
    if remaining <= 0 {
        return "Expired".to_string();
    }
    let minutes = remaining / 60_000;
    if minutes < 60 {
        format!("Expires in {minutes}m")
    } else if minutes < 24 * 60 {
        format!("Expires in {}h", minutes / 60)
    } else {
        format!("Expires in {}d", minutes / (24 * 60))
    }
}

pub fn open_received_mount(path: String) {
    files::close_page();
    super::ui_state().update(|state| state.section = super::Section::Files);
    files::load_files(path);
}

pub fn remove_received(share_id: i64, name: String) {
    if shared().get_untracked().busy {
        return;
    }
    let answer = alert_dialog()
        .title(format!("Remove “{name}” from your shares?"))
        .description(
            "Shared items can only be accessed again if the owner shares them with you again.",
        )
        .cancel("cancel", "Cancel")
        .destructive("remove", "Remove")
        .show();
    spawn_detached(async move {
        if !answer
            .await
            .is_ok_and(|answer| answer.action.as_deref() == Some("remove"))
        {
            return;
        }
        shared().update(|state| state.busy = true);
        let result: Result<(), String> = async {
            let Some((server, username)) = current_account() else {
                return Err("No account selected".to_string());
            };
            let client = api_client(&server, &username)?;
            client
                .revoke_share(share_id)
                .await
                .map_err(|error| error.to_string())
        }
        .await;
        shared().update(|state| state.busy = false);
        match result {
            Ok(()) => {
                set_notice(format!("Removed {name}"), false);
                refresh_shared();
            }
            Err(error) => set_notice(error, true),
        }
    });
}

pub fn revoke_owned(share_id: i64, name: String, link: bool) {
    if shared().get_untracked().busy {
        return;
    }
    let title = if link {
        format!("Revoke the public link for “{name}”?")
    } else {
        format!("Revoke the share for “{name}”?")
    };
    let answer = alert_dialog()
        .title(title)
        .description("The recipient or anyone with the link will lose access immediately.")
        .cancel("cancel", "Cancel")
        .destructive("revoke", "Revoke")
        .show();
    spawn_detached(async move {
        if !answer
            .await
            .is_ok_and(|answer| answer.action.as_deref() == Some("revoke"))
        {
            return;
        }
        shared().update(|state| state.busy = true);
        let result: Result<(), String> = async {
            let Some((server, username)) = current_account() else {
                return Err("No account selected".to_string());
            };
            let client = api_client(&server, &username)?;
            client
                .revoke_share(share_id)
                .await
                .map_err(|error| error.to_string())
        }
        .await;
        shared().update(|state| state.busy = false);
        match result {
            Ok(()) => {
                set_notice(format!("Revoked {name}"), false);
                refresh_shared();
            }
            Err(error) => set_notice(error, true),
        }
    });
}

pub fn toggle_share_permission(share_id: i64, permission: String, name: String) {
    if shared().get_untracked().busy {
        return;
    }
    let next = if permission == "write" {
        "read"
    } else {
        "write"
    };
    shared().update(|state| state.busy = true);
    spawn_detached(async move {
        let result: Result<(), String> = async {
            let Some((server, username)) = current_account() else {
                return Err("No account selected".to_string());
            };
            let client = api_client(&server, &username)?;
            client
                .update_share_permission(share_id, next)
                .await
                .map_err(|error| error.to_string())
        }
        .await;
        shared().update(|state| state.busy = false);
        match result {
            Ok(()) => {
                set_notice(
                    if next == "write" {
                        format!("{name} can now edit")
                    } else {
                        format!("{name} is now read-only")
                    },
                    false,
                );
                refresh_shared();
            }
            Err(error) => set_notice(error, true),
        }
    });
}

pub fn full_share_url(server: &str, share: &ShareEntry) -> Option<String> {
    let url = share
        .url
        .clone()
        .or_else(|| share.token.clone().map(|token| format!("/s/{token}")))?;
    if url.starts_with("http://") || url.starts_with("https://") {
        Some(url)
    } else {
        Some(format!(
            "{}/{}",
            server.trim_end_matches('/'),
            url.trim_start_matches('/')
        ))
    }
}

/// Copies a share link to the clipboard, rebuilding the client-side key
/// fragment for encrypted files when needed.
pub fn copy_public_link(share: ShareEntry) {
    let Some((server, username)) = current_account() else {
        set_notice("Sign in to copy share links", true);
        return;
    };
    let Some(base) = full_share_url(&server, &share) else {
        set_notice("This link has no URL", true);
        return;
    };
    if !share.encrypted || base.contains("#k=") {
        copy_to_clipboard(base, "Link copied to clipboard");
        return;
    }
    if share.is_dir {
        set_notice("Encrypted folder links are not supported yet", true);
        return;
    }
    spawn_detached(async move {
        match super::e2ee::encrypted_link_fragment(&server, &username, share.path, share.name).await
        {
            Ok(fragment) => {
                copy_to_clipboard(format!("{base}{fragment}"), "Link copied to clipboard")
            }
            Err(error) => set_notice(format!("Could not build encrypted link: {error}"), true),
        }
    });
}

fn copy_to_clipboard(text: String, message: &'static str) {
    spawn_detached(async move {
        let _ = set_clipboard_text(text).await;
        set_notice(message, false);
    });
}

// --- Share creation draft / page ---

#[derive(Debug, Clone, PartialEq)]
pub struct ShareDraft {
    pub path: String,
    pub name: String,
    pub is_dir: bool,
    pub encrypted: bool,
    pub kind: String,
    pub recipient: String,
    pub permission: String,
    pub expiry: String,
    pub password_protect: bool,
    pub password: String,
    pub busy: bool,
    pub error: String,
    pub result: Option<ShareEntry>,
}

impl Default for ShareDraft {
    fn default() -> Self {
        Self {
            path: String::new(),
            name: String::new(),
            is_dir: false,
            encrypted: false,
            kind: "link".to_string(),
            recipient: String::new(),
            permission: "read".to_string(),
            expiry: "30d".to_string(),
            password_protect: true,
            password: String::new(),
            busy: false,
            error: String::new(),
            result: None,
        }
    }
}

pub fn share_draft() -> Signal<ShareDraft> {
    global::<ShareDraft>()
}

pub fn open_share(entry: BrowseEntry) {
    let folder_encrypted = files::files_state().with(|state| state.encrypted);
    let is_dir = entry.is_dir();
    let encrypted = entry.encrypted || folder_encrypted;
    let path = entry.path;
    let name = entry.name;
    share_draft().set(ShareDraft {
        path,
        name,
        is_dir,
        encrypted,
        ..Default::default()
    });
    files::open_page().set(OpenPage::Share);
}

pub fn close_share() {
    share_draft().set(ShareDraft::default());
    files::open_page().set(OpenPage::None);
}

pub fn set_kind(kind: &'static str) {
    share_draft().update(|draft| draft.kind = kind.to_string());
}

pub fn set_permission(permission: &'static str) {
    share_draft().update(|draft| draft.permission = permission.to_string());
}

pub fn set_recipient(recipient: String) {
    share_draft().update(|draft| draft.recipient = recipient);
}

pub fn set_password(password: String) {
    share_draft().update(|draft| draft.password = password);
}

pub fn toggle_password_protect() {
    share_draft().update(|draft| draft.password_protect = !draft.password_protect);
}

pub fn set_expiry(expiry: &'static str) {
    share_draft().update(|draft| draft.expiry = expiry.to_string());
}

fn expiry_seconds(expiry: &str) -> i64 {
    match expiry {
        "1d" => 86_400,
        "7d" => 604_800,
        "30d" => 2_592_000,
        _ => 0,
    }
}

pub fn submit_share() {
    let state = share_draft().get_untracked();
    if state.busy || state.result.is_some() {
        return;
    }
    if state.path.is_empty() {
        return;
    }
    let kind = state.kind.clone();
    let recipient = state.recipient.trim().to_string();
    if kind != "link" && recipient.is_empty() {
        share_draft().update(|draft| {
            draft.error = match kind.as_str() {
                "group" => "Enter a group name".to_string(),
                _ => "Enter a username".to_string(),
            };
        });
        return;
    }
    if kind == "link" && state.permission == "write" && !state.is_dir {
        share_draft().update(|draft| {
            draft.error = "Upload-only links can only target a folder".to_string();
        });
        return;
    }
    if kind == "link" && state.password_protect {
        let password = state.password.trim();
        if !password.is_empty() && password.chars().count() < 10 {
            share_draft().update(|draft| {
                draft.error = "Link password must be at least 10 characters".to_string();
            });
            return;
        }
    }
    if kind == "link" && state.encrypted && state.is_dir {
        share_draft().update(|draft| {
            draft.error = "Encrypted folder public links are not supported yet".to_string();
        });
        return;
    }
    let password = if kind == "link" {
        if state.password_protect {
            if state.password.trim().is_empty() {
                None
            } else {
                Some(state.password.clone())
            }
        } else {
            Some(String::new())
        }
    } else {
        None
    };
    let request = NewShare {
        path: state.path.clone(),
        kind: kind.clone(),
        recipient: if kind == "link" {
            None
        } else {
            Some(recipient.clone())
        },
        permission: Some(state.permission.clone()),
        password,
        expires_in_secs: (kind == "link").then(|| expiry_seconds(&state.expiry)),
    };
    let share_name = state.name.clone();
    let share_path = state.path.clone();
    let share_is_dir = state.is_dir;
    let share_encrypted = state.encrypted;
    let kind_for_keys = kind.clone();
    let recipient_for_keys = if kind == "link" {
        String::new()
    } else {
        recipient
    };
    share_draft().update(|draft| {
        draft.busy = true;
        draft.error.clear();
    });
    spawn_detached(async move {
        let is_link = kind_for_keys == "link";
        let result: Result<ShareEntry, String> = async {
            let Some((server, username)) = current_account() else {
                return Err("No account selected".to_string());
            };
            let mut fragment: Option<String> = None;
            if share_encrypted && !is_link {
                super::e2ee::prepare_encrypted_share(
                    &server,
                    &username,
                    share_path.clone(),
                    share_is_dir,
                    kind_for_keys.clone(),
                    recipient_for_keys,
                )
                .await?;
            } else if share_encrypted && is_link {
                if share_is_dir {
                    return Err("Encrypted folder public links are not supported yet".to_string());
                }
                fragment = Some(
                    super::e2ee::encrypted_link_fragment(
                        &server,
                        &username,
                        share_path.clone(),
                        share_name.clone(),
                    )
                    .await?,
                );
            }
            let client = api_client(&server, &username)?;
            let mut share = client
                .create_share(&request)
                .await
                .map_err(|error| error.to_string())?;
            if let Some(fragment) = fragment {
                let base = share
                    .url
                    .clone()
                    .or_else(|| share.token.as_ref().map(|token| format!("/s/{token}")))
                    .unwrap_or_default();
                share.url = Some(format!("{base}{fragment}"));
            }
            Ok(share)
        }
        .await;
        match result {
            Ok(share) => {
                share_draft().update(|draft| {
                    draft.busy = false;
                    draft.result = Some(share);
                    draft.error.clear();
                });
                set_notice(
                    if is_link {
                        "Public link created"
                    } else {
                        "Share created"
                    },
                    false,
                );
                refresh_shared();
            }
            Err(error) => {
                share_draft().update(|draft| {
                    draft.busy = false;
                    draft.error = error.clone();
                });
                set_notice(error, true);
            }
        }
    });
}
