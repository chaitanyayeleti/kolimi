//! Android account/settings persistence.
//!
//! Settings are stored as JSON in the app-private data directory; account
//! secrets are JSON-encoded and sealed through the platform `SecretStore`
//! (Android Keystore on devices, an in-memory stub in host tests).

use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use kolimi_client::config::Settings;
use kolimi_client::secrets::Secrets;
use serde::Serialize;
use serde::de::DeserializeOwned;

pub(crate) fn root() -> PathBuf {
    static ROOT: OnceLock<PathBuf> = OnceLock::new();
    ROOT.get_or_init(|| {
        nsh_core::data_dir()
            .or_else(|| std::env::var_os("KOLIMI_ANDROID_DATA").map(PathBuf::from))
            .unwrap_or_else(|| std::env::temp_dir().join("kolimi-android"))
    })
    .clone()
}

fn settings_path() -> PathBuf {
    root().join("settings.json")
}

fn ensure_private_dir(path: &Path) -> Result<(), String> {
    std::fs::create_dir_all(path).map_err(|error| format!("create {}: {error}", path.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700));
    }
    Ok(())
}

fn set_private_file(path: &Path) -> Result<(), String> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))
            .map_err(|error| format!("protect {}: {error}", path.display()))?;
    }
    Ok(())
}

/// App-private temp directory for staged uploads (created with 0700).
pub(crate) fn temp_dir() -> Result<PathBuf, String> {
    let dir = root().join("tmp");
    ensure_private_dir(&dir)?;
    Ok(dir)
}

/// App-private Downloads directory for downloaded files (created with 0700).
pub(crate) fn downloads_dir() -> Result<PathBuf, String> {
    let dir = root().join("downloads");
    ensure_private_dir(&dir)?;
    Ok(dir)
}

/// Tightens permissions on a file downloaded into app-private storage.
pub(crate) fn protect_file(path: &Path) -> Result<(), String> {
    set_private_file(path)
}

/// App-private per-account state directory (E2EE keyring epoch/device data).
pub(crate) fn account_dir(key: &str) -> Result<PathBuf, String> {
    let safe: String = key
        .chars()
        .map(|ch| {
            if ch.is_ascii_alphanumeric() || matches!(ch, '.' | '-' | '_') {
                ch
            } else {
                '_'
            }
        })
        .collect();
    let dir = root().join("accounts").join(safe);
    ensure_private_dir(&dir)?;
    Ok(dir)
}

/// Removes an account's private local state on sign-out.
pub(crate) fn remove_account_dir(key: &str) -> Result<(), String> {
    let safe: String = key
        .chars()
        .map(|ch| {
            if ch.is_ascii_alphanumeric() || matches!(ch, '.' | '-' | '_') {
                ch
            } else {
                '_'
            }
        })
        .collect();
    let dir = root().join("accounts").join(safe);
    match std::fs::remove_dir_all(&dir) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(format!("remove account state: {error}")),
    }
}

/// Loads a small auxiliary JSON document from the data directory.
pub(crate) fn read_aux<T: DeserializeOwned>(name: &str) -> Option<T> {
    let bytes = std::fs::read(root().join(name)).ok()?;
    serde_json::from_slice(&bytes).ok()
}

/// Saves a small auxiliary JSON document atomically with `0600` permissions.
pub(crate) fn write_aux<T: Serialize>(name: &str, value: &T) -> Result<(), String> {
    let dir = root();
    ensure_private_dir(&dir)?;
    let json = serde_json::to_vec_pretty(value).map_err(|error| error.to_string())?;
    let tmp = dir.join(format!("{name}.tmp"));
    std::fs::write(&tmp, json).map_err(|error| format!("write {name}: {error}"))?;
    set_private_file(&tmp)?;
    std::fs::rename(&tmp, dir.join(name)).map_err(|error| format!("replace {name}: {error}"))
}

/// Loads `settings.json` from the app data directory (empty settings if
/// missing or unreadable).
pub fn load_settings() -> Settings {
    let bytes = match std::fs::read(settings_path()) {
        Ok(bytes) => bytes,
        Err(_) => return Settings::default(),
    };
    serde_json::from_slice(&bytes).unwrap_or_default()
}

/// Writes `settings.json` atomically with `0600` permissions on Unix.
pub fn save_settings(settings: &Settings) -> Result<(), String> {
    let dir = root();
    std::fs::create_dir_all(&dir).map_err(|error| format!("create data dir: {error}"))?;
    let json = serde_json::to_vec_pretty(settings).map_err(|error| error.to_string())?;
    let path = settings_path();
    let tmp = dir.join("settings.json.tmp");
    std::fs::write(&tmp, json).map_err(|error| format!("write settings: {error}"))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600));
    }
    std::fs::rename(&tmp, &path).map_err(|error| format!("replace settings: {error}"))
}

/// Loads account secrets for `alias` (`user@server`) from the platform store.
pub fn load_secrets(alias: &str) -> Option<Secrets> {
    let bytes = crate::platform::secret_store().get(alias).ok()??;
    serde_json::from_slice(&bytes).ok()
}

/// Stores account secrets for `alias` through the platform store.
pub fn save_secrets(alias: &str, secrets: &Secrets) -> Result<(), String> {
    let bytes = serde_json::to_vec(secrets).map_err(|error| error.to_string())?;
    crate::platform::secret_store().put(alias, &bytes)
}

/// Removes account secrets for `alias` from the platform store.
pub fn remove_secrets(alias: &str) -> Result<(), String> {
    crate::platform::secret_store().remove(alias)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
    use super::*;

    #[test]
    fn settings_and_secrets_round_trip() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("settings.json");
        let previous = std::env::var_os("KOLIMI_ANDROID_DATA");
        #[allow(unsafe_code)]
        unsafe {
            std::env::set_var("KOLIMI_ANDROID_DATA", dir.path());
        }
        let settings = Settings::default();
        save_settings(&settings).unwrap();
        assert_eq!(load_settings(), settings);
        assert!(path.exists());

        let secrets = Secrets {
            password: String::new(),
            e2ee_passphrase: None,
            app_password: Some("app-token".to_string()),
            updated_at_ms: 1,
        };
        save_secrets("alice@example", &secrets).unwrap();
        assert_eq!(
            load_secrets("alice@example")
                .unwrap()
                .app_password
                .as_deref(),
            Some("app-token")
        );
        remove_secrets("alice@example").unwrap();
        assert!(load_secrets("alice@example").is_none());
        #[allow(unsafe_code)]
        unsafe {
            match previous {
                Some(value) => std::env::set_var("KOLIMI_ANDROID_DATA", value),
                None => std::env::remove_var("KOLIMI_ANDROID_DATA"),
            }
        }
    }
}
