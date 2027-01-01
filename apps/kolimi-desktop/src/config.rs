//! Desktop config paths, settings file I/O and sync status helpers.
//!
//! The portable account/settings models and normalizers are re-exported from
//! `kolimi_client::config`; platform paths, autostart and tray status stay
//! desktop-specific.

use std::path::{Path, PathBuf};

use serde::Serialize;

pub use kolimi_client::config::*;

/// The config directory root (`~/.config` on Linux, Application Support on
/// macOS, `%APPDATA%` on Windows).
pub fn config_base() -> PathBuf {
    if let Ok(base) = std::env::var("XDG_CONFIG_HOME")
        && !base.trim().is_empty()
    {
        return PathBuf::from(base);
    }
    #[cfg(target_os = "windows")]
    {
        std::env::var_os("APPDATA")
            .map(PathBuf::from)
            .or_else(|| {
                std::env::var_os("USERPROFILE")
                    .map(|home| PathBuf::from(home).join("AppData").join("Roaming"))
            })
            .unwrap_or_else(|| PathBuf::from("."))
    }
    #[cfg(target_os = "macos")]
    {
        std::env::var("HOME")
            .map(|home| {
                PathBuf::from(home)
                    .join("Library")
                    .join("Application Support")
            })
            .unwrap_or_else(|_| PathBuf::from("."))
    }
    #[cfg(not(any(target_os = "windows", target_os = "macos")))]
    {
        let home = std::env::var("HOME").unwrap_or_else(|_| ".".to_string());
        PathBuf::from(home).join(".config")
    }
}

/// The settings file (`KOLIMI_DESKTOP_CONFIG` overrides).
pub fn config_path() -> PathBuf {
    if let Ok(path) = std::env::var("KOLIMI_DESKTOP_CONFIG") {
        return PathBuf::from(path);
    }
    config_base().join("kolimi").join("desktop.json")
}

/// The home directory as a string.
pub fn home_dir() -> String {
    std::env::var("HOME")
        .or_else(|_| std::env::var("USERPROFILE"))
        .unwrap_or_else(|_| ".".into())
}

/// Expands a leading `~/`.
pub fn expand_home(path: &str) -> String {
    let trimmed = path.trim();
    if let Some(rest) = trimmed.strip_prefix("~/") {
        return format!("{}/{rest}", home_dir());
    }
    trimmed.to_string()
}

/// Escapes an executable path into an XDG desktop entry `Exec=` line.
pub fn desktop_entry_exec(exe: &Path) -> Result<String, String> {
    let raw = exe
        .to_str()
        .ok_or_else(|| "executable path contains non-UTF-8 characters".to_string())?;
    if raw.chars().any(|c| c == '\0' || c.is_control()) {
        return Err("executable path contains control characters".to_string());
    }
    let escaped = raw
        .replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('`', "\\`")
        .replace('$', "\\$")
        .replace('%', "%%");
    Ok(format!("\"{escaped}\" --hidden"))
}

/// Loads `desktop.json`, migrating a v1 file and its secrets.
pub fn load_settings_file() -> Result<Settings, String> {
    let path = config_path();
    let raw = std::fs::read_to_string(&path)
        .map_err(|error| format!("cannot read {}: {error}", path.display()))?;
    let value: serde_json::Value =
        serde_json::from_str(&raw).map_err(|error| format!("{}: {error}", path.display()))?;
    if value.get("accounts").is_some() {
        let mut settings: Settings = serde_json::from_value(value)
            .map_err(|error| format!("{}: {error}", path.display()))?;
        settings.version = 2;
        return Ok(settings);
    }
    let v1: V1Config =
        serde_json::from_value(value).map_err(|error| format!("{}: {error}", path.display()))?;
    let settings = migrated_settings(&v1);
    crate::secrets::migrate_v1(&v1);
    Ok(settings)
}

/// Writes `desktop.json` atomically with `0600` permissions on Unix.
pub fn save_settings_file(settings: &Settings) -> Result<(), String> {
    let path = config_path();
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)
            .map_err(|error| format!("cannot create {}: {error}", parent.display()))?;
    }
    let json = serde_json::to_vec_pretty(settings).map_err(|error| error.to_string())?;
    let tmp = path.with_extension("json.tmp");
    std::fs::write(&tmp, json)
        .map_err(|error| format!("cannot write {}: {error}", tmp.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600));
    }
    std::fs::rename(&tmp, &path)
        .map_err(|error| format!("cannot replace {}: {error}", path.display()))?;
    Ok(())
}

/// Path of the Linux XDG autostart entry.
#[cfg(target_os = "linux")]
pub fn autostart_path() -> PathBuf {
    config_base()
        .join("autostart")
        .join("kolimi-desktop.desktop")
}

/// Enables or disables the Linux XDG autostart entry (starting hidden).
#[cfg(target_os = "linux")]
pub fn set_autostart(enabled: bool) -> Result<(), String> {
    let path = autostart_path();
    if enabled {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)
                .map_err(|error| format!("cannot create {}: {error}", parent.display()))?;
        }
        let exe = std::env::current_exe().map_err(|error| error.to_string())?;
        let exec_line = desktop_entry_exec(&exe)?;
        let contents = format!(
            "[Desktop Entry]\n\
             Type=Application\n\
             Name=Kolimi\n\
             Comment=Kolimi desktop client (background sync)\n\
             Exec={exec_line}\n\
             X-GNOME-Autostart-enabled=true\n\
             Terminal=false\n",
        );
        let tmp = path.with_extension("desktop.tmp");
        std::fs::write(&tmp, contents)
            .map_err(|error| format!("cannot write {}: {error}", tmp.display()))?;
        std::fs::rename(&tmp, &path)
            .map_err(|error| format!("cannot replace {}: {error}", path.display()))
    } else if path.exists() {
        std::fs::remove_file(&path)
            .map_err(|error| format!("cannot remove {}: {error}", path.display()))
    } else {
        Ok(())
    }
}

/// Autostart is wired on Linux only.
#[cfg(not(target_os = "linux"))]
pub fn set_autostart(enabled: bool) -> Result<(), String> {
    if enabled {
        eprintln!(
            "kolimi-desktop: autostart is not wired on this platform yet; launch Kolimi at login manually"
        );
    }
    Ok(())
}

/// Opens a local folder in the desktop's file manager.
pub fn open_folder(path: &str) {
    let opener = if cfg!(target_os = "macos") {
        "open"
    } else if cfg!(target_os = "windows") {
        "explorer"
    } else {
        "xdg-open"
    };
    if let Err(error) = std::process::Command::new(opener).arg(path).spawn() {
        eprintln!("kolimi-desktop: failed to open folder {path}: {error}");
    }
}

/// The hostname used to label app passwords created by this client.
pub fn device_label() -> String {
    std::env::var("HOSTNAME")
        .or_else(|_| std::env::var("COMPUTERNAME"))
        .ok()
        .filter(|name| !name.trim().is_empty())
        .unwrap_or_else(|| "this device".to_string())
}

/// Per-folder sync state shown in Accounts & Sync and the desktop status bar.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct PairSyncInfo {
    pub server: String,
    pub username: String,
    pub local_dir: String,
    pub remote: String,
    pub last_synced_at: Option<i64>,
}

/// Current sync state, shared by the tray, the Accounts & Sync window and the
/// status shown by the desktop shell and tray.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct SyncStatus {
    pub state: String,
    pub detail: String,
    pub synced_at: Option<i64>,
    pub conflicts: u64,
    pub errors: Vec<String>,
    pub offline: bool,
    pub paused: bool,
    pub pairs: Vec<PairSyncInfo>,
}

impl Default for SyncStatus {
    fn default() -> Self {
        Self {
            state: "idle".to_string(),
            detail: "No sync has run yet.".to_string(),
            synced_at: None,
            conflicts: 0,
            errors: Vec::new(),
            offline: false,
            paused: false,
            pairs: Vec::new(),
        }
    }
}

impl SyncStatus {
    pub fn tray_text(&self) -> String {
        match self.state.as_str() {
            "syncing" => {
                if self.detail.is_empty() {
                    "Syncing…".to_string()
                } else {
                    self.detail.clone()
                }
            }
            "paused" => "Paused".to_string(),
            "locked" => "Encryption locked — open Accounts & Sync to unlock".to_string(),
            "error" => format!("Sync failed: {}", self.detail),
            "conflict" => self.detail.clone(),
            "no_account" => "No account configured".to_string(),
            _ => {
                if self.detail.is_empty() {
                    "Idle".to_string()
                } else {
                    self.detail.clone()
                }
            }
        }
    }

    pub fn icon_state(&self) -> &'static str {
        match self.state.as_str() {
            "syncing" => "syncing",
            "error" | "conflict" => "error",
            "locked" => "locked",
            "paused" => "paused",
            _ => "idle",
        }
    }

    /// Tray tooltip for the current sync state.
    pub fn tray_tooltip(&self) -> &'static str {
        match self.state.as_str() {
            "syncing" => "Kolimi — syncing…",
            "error" | "conflict" => "Kolimi — sync problem",
            "paused" => "Kolimi — paused",
            "locked" => "Kolimi — locked (unlock encryption)",
            _ => "Kolimi",
        }
    }

    pub fn title(&self) -> String {
        match self.state.as_str() {
            "syncing" => "Syncing…".to_string(),
            "paused" => "Sync paused".to_string(),
            "locked" => "Encryption locked".to_string(),
            "error" => {
                if self.offline {
                    "Server unreachable".to_string()
                } else {
                    "Sync problem".to_string()
                }
            }
            "conflict" => "Sync conflicts".to_string(),
            "no_account" => "No account configured".to_string(),
            _ => "Sync idle".to_string(),
        }
    }

    pub fn icon_color(&self) -> &'static str {
        match self.state.as_str() {
            "idle" => "ok",
            "syncing" | "paused" | "locked" | "conflict" => "warn",
            "error" => "danger",
            _ => "muted",
        }
    }
}

/// Whether any of the errors looks like a network reachability failure.
pub fn looks_offline(errors: &[String]) -> bool {
    errors.iter().any(|error| {
        let error = error.to_ascii_lowercase();
        [
            "cannot reach server",
            "error sending request",
            "connection refused",
            "dns error",
            "network is unreachable",
            "timed out",
            "connection reset",
        ]
        .iter()
        .any(|needle| error.contains(needle))
    })
}

/// Whether any of the errors looks like an expired or revoked login.
pub fn looks_unauthorized(errors: &[String]) -> bool {
    errors.iter().any(|error| {
        error.contains("server error: 401")
            || error.contains("HTTP 401")
            || error.contains("401 for")
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn status_maps_to_tray_and_chip_states() {
        let idle = SyncStatus {
            state: "idle".to_string(),
            detail: "Synced 2 folders: ↑3 ↓1".to_string(),
            synced_at: Some(1),
            ..Default::default()
        };
        assert_eq!(idle.tray_text(), "Synced 2 folders: ↑3 ↓1");
        assert_eq!(idle.icon_state(), "idle");
        assert_eq!(idle.tray_tooltip(), "Kolimi");

        let failed = SyncStatus {
            state: "error".to_string(),
            detail: "cannot reach server".to_string(),
            offline: true,
            ..Default::default()
        };
        assert!(failed.tray_text().contains("Sync failed"));
        assert_eq!(failed.icon_state(), "error");
        assert_eq!(failed.tray_tooltip(), "Kolimi — sync problem");

        let paused = SyncStatus {
            state: "paused".to_string(),
            ..Default::default()
        };
        assert_eq!(paused.icon_state(), "paused");
        assert_eq!(paused.tray_tooltip(), "Kolimi — paused");

        let locked = SyncStatus {
            state: "locked".to_string(),
            ..Default::default()
        };
        assert_eq!(locked.icon_state(), "locked");
        assert_eq!(locked.tray_tooltip(), "Kolimi — locked (unlock encryption)");

        let conflict = SyncStatus {
            state: "conflict".to_string(),
            ..Default::default()
        };
        assert_eq!(conflict.icon_state(), "error");
        assert_eq!(conflict.tray_tooltip(), "Kolimi — sync problem");

        let syncing = SyncStatus {
            state: "syncing".to_string(),
            ..Default::default()
        };
        assert_eq!(syncing.tray_tooltip(), "Kolimi — syncing…");
        assert!(looks_offline(&[
            "alice@example: cannot reach server".to_string()
        ]));
        assert!(!looks_offline(&[
            "alice@example: invalid password".to_string()
        ]));
        assert!(looks_unauthorized(&[
            "alice@example: server error: 401 for /api/sync/manifest".to_string()
        ]));
        assert!(!looks_unauthorized(&[
            "alice@example: server error: 500 for /api/sync/manifest".to_string()
        ]));
    }

    #[test]
    fn autostart_quoting() {
        assert_eq!(
            desktop_entry_exec(Path::new("/opt/My Kolimi/bin")).unwrap(),
            "\"/opt/My Kolimi/bin\" --hidden"
        );
        assert_eq!(
            desktop_entry_exec(Path::new("/opt/100%f/bin")).unwrap(),
            "\"/opt/100%%f/bin\" --hidden"
        );
        assert!(desktop_entry_exec(Path::new("/bad\nexec")).is_err());
    }
}
