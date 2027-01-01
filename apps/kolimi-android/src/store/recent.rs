//! Locally recorded recent files/folders (persisted in app-private storage).

use nsh_core::prelude::*;
use serde::{Deserialize, Serialize};

use crate::storage;

use super::current_account;

const MAX_RECENT: usize = 40;
const RECENT_FILE: &str = "recent.json";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecentEntry {
    pub server: String,
    pub username: String,
    pub path: String,
    pub name: String,
    pub kind: String,
    pub opened_at: i64,
}

impl RecentEntry {
    pub fn is_dir(&self) -> bool {
        self.kind == "dir"
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct RecentState(pub Vec<RecentEntry>);

pub fn recent() -> Signal<RecentState> {
    global::<RecentState>()
}

/// Loads the persisted recent list once at startup.
pub fn init() {
    static INIT: std::sync::Once = std::sync::Once::new();
    INIT.call_once(|| {
        let entries = storage::read_aux::<Vec<RecentEntry>>(RECENT_FILE).unwrap_or_default();
        recent().set(RecentState(entries));
    });
}

fn save() {
    let entries = recent().get_untracked().0;
    if let Err(error) = storage::write_aux(RECENT_FILE, &entries) {
        log::warn!("could not save recent activity: {error}");
    }
}

/// Records opening/using an item for the active account.
pub fn record_entry(entry: &kolimi_client::api::BrowseEntry, is_dir: bool) {
    record_meta(&entry.path, &entry.name, is_dir);
}

/// Records an item by path and display name for the active account.
pub fn record_meta(path: &str, name: &str, is_dir: bool) {
    let Some((server, username)) = current_account() else {
        return;
    };
    let entry = RecentEntry {
        server,
        username,
        path: path.to_string(),
        name: name.to_string(),
        kind: if is_dir { "dir" } else { "file" }.to_string(),
        opened_at: kolimi_client::config::now_ms(),
    };
    recent().update(|state| {
        state.0.retain(|item| {
            !(item.server == entry.server
                && item.username == entry.username
                && item.path == entry.path)
        });
        state.0.insert(0, entry);
        state.0.truncate(MAX_RECENT);
    });
    save();
}

/// Entries for the active account, newest first.
pub fn visible() -> Vec<RecentEntry> {
    let Some((server, username)) = current_account() else {
        return Vec::new();
    };
    recent()
        .with(|state| state.0.clone())
        .into_iter()
        .filter(|entry| entry.server == server && entry.username == username)
        .collect()
}

/// Clears all locally recorded recent items.
pub fn clear() {
    recent().set(RecentState::default());
    save();
}

/// Drops recent entries for a removed/signed-out account.
pub fn remove_account(server: &str, username: &str) {
    recent().update(|state| {
        state
            .0
            .retain(|entry| !(entry.server == server && entry.username == username));
    });
    save();
}
