#![cfg(target_os = "linux")]

//! Headless regression test: opening folder rows must load the clicked folder.
//!
//! A folder press changes `files_ui`, which rebuilds the file list. The async
//! browse task used to be owned by the clicked row, so that rebuild cancelled
//! it and the list stayed on the previous directory forever.

use std::io::{Read, Write};
use std::net::TcpListener;
use std::time::Duration;

use nsh_engine::{EngineConfig, Points, Root, Size};
use nsh_testing::Headless;

use kolimi_desktop::App;
use kolimi_desktop::secrets::{Secrets, delete_secrets, keyring_get, store_secrets};

struct MockServer {
    base: String,
}

impl MockServer {
    fn start() -> Result<Self, String> {
        let listener = TcpListener::bind("127.0.0.1:0").map_err(|error| error.to_string())?;
        let address = listener.local_addr().map_err(|error| error.to_string())?;
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut stream) = stream else { continue };
                let mut buffer = [0_u8; 4096];
                let Ok(read) = stream.read(&mut buffer) else {
                    continue;
                };
                let request = String::from_utf8_lossy(&buffer[..read]);
                let path = request
                    .lines()
                    .next()
                    .and_then(|line| line.split_whitespace().nth(1))
                    .unwrap_or("/");
                let (status, body) = if let Some(query) = path.strip_prefix("/api/browse?") {
                    let params = url::form_urlencoded::parse(query.as_bytes());
                    let folder = params
                        .into_iter()
                        .find(|(key, _)| key == "path")
                        .map(|(_, value)| value.into_owned())
                        .unwrap_or_default();
                    match folder.as_str() {
                        "/" => (
                            "200 OK",
                            serde_json::json!({
                                "path": "/",
                                "encrypted": false,
                                "parent": null,
                                "entries": [
                                    {"name":"Images","path":"/Images","kind":"dir","size":0,"modified_at":1700000000,"etag":"","shared":false,"encrypted":false},
                                    {"name":"Videos","path":"/Videos","kind":"dir","size":0,"modified_at":1700000000,"etag":"","shared":false,"encrypted":false},
                                    {"name":"Vault","path":"/Vault","kind":"dir","size":0,"modified_at":1700000000,"etag":"","shared":false,"encrypted":false}
                                ],
                                "has_more": false
                            })
                            .to_string(),
                        ),
                        "/Images" | "/Videos" => (
                            "200 OK",
                            serde_json::json!({
                                "path": folder,
                                "encrypted": false,
                                "parent": "/",
                                "entries": [],
                                "has_more": false
                            })
                            .to_string(),
                        ),
                        "/Vault" => (
                            "200 OK",
                            serde_json::json!({
                                "path": "/Vault",
                                "encrypted": false,
                                "parent": "/",
                                "entries": [
                                    {"name":"Vault note.txt","path":"/Vault/Vault note.txt","kind":"file","size":123,"modified_at":1700000001,"etag":"e1","shared":false,"encrypted":false}
                                ],
                                "has_more": false
                            })
                            .to_string(),
                        ),
                        _ => (
                            "200 OK",
                            serde_json::json!({
                                "path": folder,
                                "encrypted": false,
                                "parent": "/",
                                "entries": [],
                                "has_more": false
                            })
                            .to_string(),
                        ),
                    }
                } else {
                    ("404 Not Found", r#"{"error":"not found"}"#.to_string())
                };
                let response = format!(
                    "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = stream.write_all(response.as_bytes());
            }
        });
        Ok(Self {
            base: format!("http://{address}"),
        })
    }
}

struct SecretGuard(String);

impl Drop for SecretGuard {
    fn drop(&mut self) {
        delete_secrets(&self.0);
    }
}

#[test]
fn clicking_folder_rows_navigates_and_loads_the_folder() -> Result<(), String> {
    let server = MockServer::start()?;
    let username = "alice";
    let account_key = format!("{username}@{}", server.base);
    store_secrets(
        &account_key,
        &Secrets {
            password: String::new(),
            e2ee_passphrase: None,
            app_password: Some("test-app-password".to_string()),
            updated_at_ms: 0,
        },
    );
    if keyring_get(&account_key).is_none() {
        return Err("secrets could not be stored in any backend".to_string());
    }
    let _guard = SecretGuard(account_key);

    let dir = tempfile::tempdir().map_err(|error| error.to_string())?;
    let config_path = dir.path().join("desktop.json");
    let config = serde_json::json!({
        "version": 2,
        "accounts": [{
            "server": server.base,
            "username": username,
            "pairs": [],
            "auto_approve_devices": true
        }],
        "autostart": false
    });
    std::fs::write(
        &config_path,
        serde_json::to_vec_pretty(&config).map_err(|error| error.to_string())?,
    )
    .map_err(|error| error.to_string())?;

    #[allow(unsafe_code)]
    unsafe {
        std::env::set_var("KOLIMI_DESKTOP_CONFIG", &config_path);
        std::env::set_var("XDG_CONFIG_HOME", dir.path());
        std::env::remove_var("KOLIMI_OPEN_SETTINGS");
        std::env::remove_var("KOLIMI_START_HIDDEN");
    }

    let config = EngineConfig {
        viewport: Size::new(Points(1240.0), Points(800.0)),
        ..EngineConfig::new(Root::of::<App>())
    };
    let mut app = Headless::start(config).map_err(|error| error.to_string())?;
    app.wait_for("Images")?;
    app.wait_for("Vault")?;

    // Opening an empty folder must leave the root list and show its empty state.
    app.press("Images")?;
    let timeout = Duration::from_secs(5);
    app.wait_until("Images folder opens", timeout, |screen| {
        screen
            .texts()
            .iter()
            .any(|text| text.contains("This folder is empty"))
    })?;

    // Return to the root and open the encrypted folder.
    app.press("label:Up one folder")?;
    app.wait_for("Vault")?;
    app.press("Vault")?;
    app.wait_until("Vault opens", timeout, |screen| {
        screen
            .texts()
            .iter()
            .any(|text| text.contains("Vault note.txt"))
    })?;
    Ok(())
}
