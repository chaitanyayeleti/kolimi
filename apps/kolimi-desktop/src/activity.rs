//! Local recent-activity log for the native Recent workspace.
//!
//! Entries are UI history kept beside `desktop.json` on this device. They are
//! capped, newest first, and never contain file contents or secrets.

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

/// Most recent activity entries kept in memory and on disk.
pub const MAX_ENTRIES: usize = 200;

/// The kind of user-visible file activity.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ActivityKind {
    Uploaded,
    Downloaded,
    FolderCreated,
    Renamed,
    Moved,
    Copied,
    Trashed,
    Restored,
    Deleted,
    Shared,
    LinkCreated,
    LinkUpdated,
    VersionRestored,
}

impl ActivityKind {
    /// Short action label shown beside the item.
    pub const fn label(self) -> &'static str {
        match self {
            ActivityKind::Uploaded => "Uploaded",
            ActivityKind::Downloaded => "Downloaded",
            ActivityKind::FolderCreated => "Created folder",
            ActivityKind::Renamed => "Renamed",
            ActivityKind::Moved => "Moved",
            ActivityKind::Copied => "Copied",
            ActivityKind::Trashed => "Moved to trash",
            ActivityKind::Restored => "Restored",
            ActivityKind::Deleted => "Deleted forever",
            ActivityKind::Shared => "Shared",
            ActivityKind::LinkCreated => "Created link",
            ActivityKind::LinkUpdated => "Updated link",
            ActivityKind::VersionRestored => "Restored version",
        }
    }

    /// Whether the recorded path no longer exists, so opening it should show
    /// the containing folder instead of selecting a missing item.
    pub const fn opens_parent(self) -> bool {
        matches!(self, ActivityKind::Trashed | ActivityKind::Deleted)
    }
}

/// One locally recorded activity event.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ActivityEntry {
    /// Stable per-log id used as the UI list key.
    pub id: u64,
    pub kind: ActivityKind,
    /// File or folder name at the time of the action.
    pub name: String,
    /// Remote path of the item (or its original path after deletion).
    #[serde(default)]
    pub path: String,
    /// Optional human-readable extra context (destination, saved location).
    #[serde(default)]
    pub detail: String,
    #[serde(default)]
    pub server: String,
    #[serde(default)]
    pub username: String,
    /// Whether the item is a folder, so opening it descends into it.
    #[serde(default)]
    pub is_dir: bool,
    /// Unix milliseconds.
    pub at: i64,
}

/// The capped newest-first activity log.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct ActivityLog {
    #[serde(default)]
    pub entries: Vec<ActivityEntry>,
}

impl ActivityLog {
    /// Next unused id (max existing id + 1).
    pub fn next_id(&self) -> u64 {
        self.entries
            .iter()
            .map(|entry| entry.id)
            .max()
            .unwrap_or(0)
            .saturating_add(1)
    }

    /// Inserts a new newest entry and trims the oldest past the cap.
    pub fn push(&mut self, entry: ActivityEntry) {
        self.entries.insert(0, entry);
        self.entries.truncate(MAX_ENTRIES);
    }
}

/// Path of `activity.json`, beside `desktop.json` unless overridden.
pub fn activity_path() -> PathBuf {
    if let Ok(path) = std::env::var("KOLIMI_DESKTOP_ACTIVITY")
        && !path.trim().is_empty()
    {
        return PathBuf::from(path);
    }
    crate::config::config_path().with_file_name("activity.json")
}

/// Loads the activity log, returning an empty log when the file is absent.
pub fn load() -> ActivityLog {
    match load_from(&activity_path()) {
        Ok(log) => log,
        Err(error) => {
            log::warn!("could not read activity log: {error}");
            ActivityLog::default()
        }
    }
}

/// Loads a log from an explicit path.
pub fn load_from(path: &Path) -> Result<ActivityLog, String> {
    let raw = match std::fs::read_to_string(path) {
        Ok(raw) => raw,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return Ok(ActivityLog::default());
        }
        Err(error) => return Err(format!("cannot read {}: {error}", path.display())),
    };
    let mut log: ActivityLog =
        serde_json::from_str(&raw).map_err(|error| format!("{}: {error}", path.display()))?;
    log.entries.truncate(MAX_ENTRIES);
    Ok(log)
}

/// Saves the log atomically with `0600` permissions on Unix, best-effort.
pub fn save(log: &ActivityLog) -> Result<(), String> {
    save_to(&activity_path(), log)
}

/// Saves a log to an explicit path.
pub fn save_to(path: &Path, log: &ActivityLog) -> Result<(), String> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent)
            .map_err(|error| format!("cannot create {}: {error}", parent.display()))?;
    }
    let json = serde_json::to_vec_pretty(log).map_err(|error| error.to_string())?;
    let tmp = path.with_extension("json.tmp");
    std::fs::write(&tmp, json)
        .map_err(|error| format!("cannot write {}: {error}", tmp.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600));
    }
    std::fs::rename(&tmp, path)
        .map_err(|error| format!("cannot replace {}: {error}", path.display()))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(id: u64, name: &str) -> ActivityEntry {
        ActivityEntry {
            id,
            kind: ActivityKind::Uploaded,
            name: name.to_string(),
            path: format!("/{name}"),
            detail: String::new(),
            server: "https://cloud.example".to_string(),
            username: "alice".to_string(),
            is_dir: false,
            at: id as i64,
        }
    }

    #[test]
    fn push_is_newest_first_and_capped() {
        let mut log = ActivityLog::default();
        for id in 1..=(MAX_ENTRIES as u64 + 5) {
            log.push(entry(id, &format!("file-{id}")));
        }
        assert_eq!(log.entries.len(), MAX_ENTRIES);
        assert_eq!(log.entries[0].id, MAX_ENTRIES as u64 + 5);
        assert_eq!(log.entries.last().map(|entry| entry.id), Some(6));
        assert_eq!(log.next_id(), MAX_ENTRIES as u64 + 6);
    }

    #[test]
    fn round_trips_and_caps_loaded_entries() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("nested").join("activity.json");
        let mut log = ActivityLog::default();
        log.push(entry(2, "notes.md"));
        log.push(entry(1, "old.txt"));
        save_to(&path, &log).unwrap();
        let loaded = load_from(&path).unwrap();
        assert_eq!(loaded, log);
        assert_eq!(loaded.entries[0].name, "old.txt");

        let missing = load_from(&dir.path().join("missing.json")).unwrap();
        assert!(missing.entries.is_empty());
    }
}
