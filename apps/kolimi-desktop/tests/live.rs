//! Full live integration test against a running Kolimi server.
//!
//! Ignored by default. Run with the server URL and an account's credentials:
//!
//! ```sh
//! KOLIMI_LIVE_SERVER=http://localhost:18092 \
//! KOLIMI_LIVE_USER=live-admin KOLIMI_LIVE_PASSWORD=live-admin-pass-123 \
//! cargo test --manifest-path apps/kolimi-desktop/Cargo.toml --test live -- --ignored --nocapture
//! ```
//!
//! `scripts/desktop-live.sh` builds/starts a throwaway server, creates the
//! admin and second accounts (including the second account's E2EE identity),
//! runs this test and removes all temporary state. Use a throwaway server data
//! directory and an isolated config/home directory either way.

use std::path::Path;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use hmac::{Hmac, Mac};
use nsh_core::platform::{Idiom, Os};
use nsh_engine::{EngineConfig, Points, Root, Size};
use nsh_testing::{DialogAnswer, Headless};
use serde_json::{Value, json};
use sha1::Sha1;

use kolimi_desktop::api_session::SessionClient;
use kolimi_desktop::{App, auth, config, secrets};

const LONG: Duration = Duration::from_secs(45);

struct SecretCleanup {
    keys: Vec<String>,
}

impl Drop for SecretCleanup {
    fn drop(&mut self) {
        for key in &self.keys {
            secrets::delete_secrets(key);
        }
    }
}

fn env(name: &str) -> Result<String, String> {
    std::env::var(name).map_err(|_| format!("missing required environment variable {name}"))
}

fn wait_text(app: &mut Headless, needle: &str, what: &str) -> Result<(), String> {
    app.wait_until(what, LONG, |screen| {
        screen.texts().iter().any(|text| text.contains(needle))
    })
}

fn wait_text_within(
    app: &mut Headless,
    needle: &str,
    what: &str,
    timeout: Duration,
) -> Result<(), String> {
    app.wait_until(what, timeout, |screen| {
        screen.texts().iter().any(|text| text.contains(needle))
    })
}

fn wait_shows(app: &mut Headless, exact: &str, what: &str) -> Result<(), String> {
    app.wait_until(what, LONG, |screen| screen.shows(exact))
}

fn wait_text_gone(app: &mut Headless, needle: &str, what: &str) -> Result<(), String> {
    app.wait_until(what, LONG, |screen| {
        !screen.texts().iter().any(|text| text.contains(needle))
    })
}

fn settle(app: &mut Headless) -> Result<(), String> {
    // Give in-flight local API responses (e.g. a folder reload triggered by
    // the previous action) time to land and apply before resolving the next
    // target, so a press cannot race a re-render that replaces the node.
    app.wait(Duration::from_millis(30))
        .map_err(|error| format!("settle: {error}"))
}

fn press(app: &mut Headless, selector: &str) -> Result<(), String> {
    settle(app)?;
    app.press(selector)
        .map_err(|error| format!("press `{selector}`: {error}"))
}

fn submit(app: &mut Headless, selector: &str) -> Result<(), String> {
    settle(app)?;
    app.submit(selector)
        .map_err(|error| format!("submit `{selector}`: {error}"))
}

/// Selects a file row and waits until the inspector shows file actions. If an
/// in-flight folder reload replaces the row nodes and swallows the press, the
/// press is retried after the reload lands.
fn select_file(app: &mut Headless, name: &str) -> Result<(), String> {
    let mut last = format!("could not select {name}");
    for _ in 0..20 {
        match press(app, name) {
            Ok(()) => {}
            Err(error) => {
                last = error;
                app.wait(Duration::from_millis(100))
                    .map_err(|error| error.to_string())?;
                continue;
            }
        }
        if app
            .wait_until("file selection", Duration::from_millis(250), |screen| {
                screen.shows("Move…")
            })
            .is_ok()
        {
            app.wait(Duration::from_millis(100))
                .map_err(|error| error.to_string())?;
            if app.screen().shows("Move…") {
                return Ok(());
            }
        }
    }
    Err(last)
}

fn clear_transfers(app: &mut Headless) -> Result<(), String> {
    if app.screen().matches("text:Clear")? {
        press(app, "Clear")?;
    }
    Ok(())
}

fn fill(app: &mut Headless, selector: &str, text: &str) -> Result<(), String> {
    settle(app)?;
    app.type_text(selector, text)
        .map_err(|error| format!("type into `{selector}`: {error}"))
}

fn wait_for_dialog(app: &mut Headless, timeout: Duration) -> Result<(), String> {
    let start = Instant::now();
    loop {
        if app.pending_dialog().is_some() {
            return Ok(());
        }
        if start.elapsed() >= timeout {
            return Err("expected a native confirmation dialog".to_string());
        }
        app.wait(Duration::from_millis(10))?;
    }
}

fn answer_dialog(
    app: &mut Headless,
    expected_title: Option<&str>,
    button: &str,
) -> Result<(), String> {
    wait_for_dialog(app, LONG)?;
    let (title, buttons) = {
        let dialog = app
            .pending_dialog()
            .ok_or_else(|| "native dialog disappeared".to_string())?;
        (
            dialog.title.clone().unwrap_or_default(),
            dialog
                .buttons
                .iter()
                .map(|button| button.text.clone())
                .collect::<Vec<_>>(),
        )
    };
    if let Some(expected) = expected_title
        && !title.contains(expected)
    {
        return Err(format!(
            "unexpected dialog title `{title}` (wanted `{expected}`)"
        ));
    }
    if !buttons.iter().any(|label| label == button) {
        return Err(format!(
            "dialog `{title}` has no button `{button}` (buttons: {buttons:?})"
        ));
    }
    app.answer_dialog(DialogAnswer::Press(button.to_string()))
}

async fn api_request(
    client: &reqwest::Client,
    server: &str,
    method: reqwest::Method,
    path: &str,
    basic: Option<(&str, &str)>,
    bearer: Option<&str>,
    body: Option<Value>,
) -> Result<(u16, Value), String> {
    let url = format!("{}{}", server.trim_end_matches('/'), path);
    let mut request = client.request(method, url);
    if let Some((user, password)) = basic {
        request = request.basic_auth(user, Some(password));
    }
    if let Some(token) = bearer {
        request = request.bearer_auth(token);
    }
    if let Some(body) = body {
        request = request.json(&body);
    }
    let response = request.send().await.map_err(|error| error.to_string())?;
    let status = response.status().as_u16();
    let text = response.text().await.map_err(|error| error.to_string())?;
    let value = serde_json::from_str(&text).unwrap_or(Value::Null);
    Ok((status, value))
}

async fn api_basic_ok(
    client: &reqwest::Client,
    server: &str,
    user: &str,
    password: &str,
) -> Result<bool, String> {
    let (status, _) = api_request(
        client,
        server,
        reqwest::Method::GET,
        "/api/me/usage",
        Some((user, password)),
        None,
        None,
    )
    .await?;
    Ok((200..300).contains(&status))
}

async fn upload_file(app: &mut Headless, path: &Path, name: &str) -> Result<(), String> {
    app.on_open_dialog(vec![path.to_path_buf()])?;
    press(app, "Upload")?;
    wait_text(
        app,
        &format!("Uploaded {name}"),
        &format!("uploaded {name}"),
    )?;
    wait_shows(app, name, &format!("{name} row after upload"))
}

fn base32_decode(input: &str) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    let mut buffer: u32 = 0;
    let mut bits = 0u32;
    for ch in input
        .chars()
        .filter(|ch| !ch.is_whitespace() && *ch != '-' && *ch != '=')
    {
        let upper = ch.to_ascii_uppercase();
        let value = match upper {
            'A'..='Z' => u32::from(upper as u8 - b'A'),
            '2'..='7' => u32::from(upper as u8 - b'2' + 26),
            _ => return Err(format!("invalid base32 character `{ch}`")),
        };
        buffer = (buffer << 5) | value;
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push(((buffer >> bits) & 0xff) as u8);
        }
    }
    Ok(out)
}

fn totp_code(secret_b32: &str, step_offset: i64) -> Result<String, String> {
    let secret = base32_decode(secret_b32)?;
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|error| error.to_string())?
        .as_secs();
    let step = (now / 30) as i64 + step_offset;
    let step = u64::try_from(step).map_err(|_| "invalid TOTP time step".to_string())?;
    let mut mac = Hmac::<Sha1>::new_from_slice(&secret)
        .map_err(|_| "could not initialise HMAC".to_string())?;
    mac.update(&step.to_be_bytes());
    let digest = mac.finalize().into_bytes();
    let offset = usize::from(digest[19] & 0x0f);
    let value = ((u32::from(digest[offset]) & 0x7f) << 24)
        | (u32::from(digest[offset + 1]) << 16)
        | (u32::from(digest[offset + 2]) << 8)
        | u32::from(digest[offset + 3]);
    Ok(format!("{:06}", value % 1_000_000))
}

fn find_base32_secret(app: &Headless) -> Option<String> {
    for text in app.screen().texts() {
        let trimmed = text.trim();
        if trimmed.len() == 32
            && trimmed
                .chars()
                .all(|ch| ch.is_ascii_uppercase() || ('2'..='7').contains(&ch))
        {
            return Some(trimmed.to_string());
        }
    }
    None
}

fn find_hex_token(app: &Headless, min_len: usize) -> Option<String> {
    for text in app.screen().texts() {
        let trimmed = text.trim();
        if trimmed.len() >= min_len && trimmed.chars().all(|ch| ch.is_ascii_hexdigit()) {
            return Some(trimmed.to_string());
        }
    }
    None
}

fn screen_has_code(app: &Headless) -> Option<String> {
    for text in app.screen().texts() {
        if let Some((_, code)) = text.split_once("Code: ") {
            let code = code.trim();
            if code.len() == 9 && code.as_bytes().get(4) == Some(&b'-') {
                return Some(code.to_string());
            }
        }
    }
    None
}

fn find_share_url(app: &Headless, server: &str) -> Option<String> {
    for text in app.screen().texts() {
        let trimmed = text.trim();
        if trimmed.starts_with(server) && trimmed.contains("/s/") {
            return Some(trimmed.to_string());
        }
    }
    None
}

#[tokio::test]
#[ignore = "requires a running Kolimi server and KOLIMI_LIVE_* env vars"]
async fn live_desktop_end_to_end() -> Result<(), String> {
    let server = env("KOLIMI_LIVE_SERVER")?;
    let admin_user = env("KOLIMI_LIVE_USER")?;
    let admin_password = env("KOLIMI_LIVE_PASSWORD")?;
    let second_user =
        std::env::var("KOLIMI_LIVE_SECOND_USER").unwrap_or_else(|_| "live-bob".to_string());
    let second_password = std::env::var("KOLIMI_LIVE_SECOND_PASSWORD")
        .unwrap_or_else(|_| "live-bob-pass-123".to_string());
    let second_e2ee = std::env::var("KOLIMI_LIVE_SECOND_E2EE_PASSWORD")
        .unwrap_or_else(|_| "live-bob-e2ee-pass-123".to_string());

    let dir = tempfile::tempdir().map_err(|error| error.to_string())?;
    let home = dir.path().join("home");
    let local = dir.path().join("Kolimi");
    std::fs::create_dir_all(&home).map_err(|error| error.to_string())?;
    std::fs::create_dir_all(&local).map_err(|error| error.to_string())?;
    let config_path = dir.path().join("desktop.json");
    let local_text = local.to_string_lossy().into_owned();
    std::fs::write(local.join("hello.txt"), b"hello from the Kolimi desktop\n")
        .map_err(|error| error.to_string())?;

    let chunk_path = dir.path().join("chunked.bin");
    let chunk_bytes: Vec<u8> = (0..(5 * 1024 * 1024))
        .map(|index| (index * 31 % 251) as u8)
        .collect();
    std::fs::write(&chunk_path, &chunk_bytes).map_err(|error| error.to_string())?;

    let version_path = dir.path().join("version.txt");
    std::fs::write(&version_path, b"version one\n").map_err(|error| error.to_string())?;
    let ops_path = dir.path().join("ops.txt");
    std::fs::write(&ops_path, b"rename and move me\n").map_err(|error| error.to_string())?;
    let tone_path = dir.path().join("tone.wav");
    let mut tone_wav = Vec::with_capacity(44 + 800);
    tone_wav.extend_from_slice(b"RIFF");
    tone_wav.extend_from_slice(&(36u32 + 800).to_le_bytes());
    tone_wav.extend_from_slice(b"WAVEfmt ");
    tone_wav.extend_from_slice(&16u32.to_le_bytes());
    tone_wav.extend_from_slice(&1u16.to_le_bytes());
    tone_wav.extend_from_slice(&1u16.to_le_bytes());
    tone_wav.extend_from_slice(&8000u32.to_le_bytes());
    tone_wav.extend_from_slice(&8000u32.to_le_bytes());
    tone_wav.extend_from_slice(&1u16.to_le_bytes());
    tone_wav.extend_from_slice(&8u16.to_le_bytes());
    tone_wav.extend_from_slice(b"data");
    tone_wav.extend_from_slice(&800u32.to_le_bytes());
    tone_wav.extend(std::iter::repeat_n(128u8, 800));
    std::fs::write(&tone_path, &tone_wav).map_err(|error| error.to_string())?;
    let inside_path = dir.path().join("inside.txt");
    std::fs::write(&inside_path, b"inside folder share\n").map_err(|error| error.to_string())?;
    let share_user_path = dir.path().join("share-user.txt");
    std::fs::write(&share_user_path, b"user share body\n").map_err(|error| error.to_string())?;
    let share_group_path = dir.path().join("share-group.txt");
    std::fs::write(&share_group_path, b"group share body\n").map_err(|error| error.to_string())?;
    let share_link_path = dir.path().join("share-link.txt");
    std::fs::write(&share_link_path, b"link share body\n").map_err(|error| error.to_string())?;
    let encrypted_note_path = dir.path().join("encrypted-note.txt");
    std::fs::write(&encrypted_note_path, b"encrypted preview marker 9f3c\n")
        .map_err(|error| error.to_string())?;

    let normalized_server = config::normalize_server(&server);
    let _secret_cleanup = SecretCleanup {
        keys: vec![
            config::account_key(&normalized_server, &admin_user),
            config::account_key(&normalized_server, &second_user),
        ],
    };

    #[allow(unsafe_code)]
    unsafe {
        std::env::set_var("KOLIMI_DESKTOP_CONFIG", &config_path);
        std::env::set_var("XDG_CONFIG_HOME", dir.path());
        std::env::set_var("HOME", &home);
        std::env::set_var("KOLIMI_OPEN_SETTINGS", "1");
        std::env::remove_var("KOLIMI_START_HIDDEN");
        std::env::set_var(
            "DBUS_SESSION_BUS_ADDRESS",
            format!("unix:path={}", dir.path().join("no-session-bus").display()),
        );
    }

    let mut engine_config = EngineConfig {
        viewport: Size::new(Points(1240.0), Points(900.0)),
        ..EngineConfig::new(Root::of::<App>())
    };
    engine_config.environment.os = Os::Linux;
    engine_config.environment.idiom = Idiom::Desktop;
    let mut app = Headless::start(engine_config).map_err(|error| error.to_string())?;
    app.answer_dialogs_myself();
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(60))
        .build()
        .map_err(|error| error.to_string())?;

    // --- sign in and add a synced folder ---------------------------------
    app.wait_for("Accounts & Sync")?;
    app.wait_for("Add account")?;
    fill(&mut app, "text:https://cloud.example.com >> nth=0", &server)?;
    fill(&mut app, "text:alice >> nth=0", &admin_user)?;
    fill(&mut app, "text:Password or app password", &admin_password)?;
    press(&mut app, "Sign in")?;
    wait_text(&mut app, "Signed in", "signed in")?;
    wait_text(&mut app, "E2EE not set up", "encryption status")?;

    fill(&mut app, "text:~/Kolimi", &local_text)?;
    press(&mut app, "Add folder")?;
    wait_text(&mut app, "Synced 1 folder", "first sync")?;
    let state = local.join(".kolimi/state.json");
    app.wait_until("sync state written", LONG, |_| state.is_file())?;

    // --- E2EE setup, recovery phrase, forget/unlock ----------------------
    fill(&mut app, "text:New passphrase", "pilot-passphrase-123")?;
    fill(&mut app, "text:Repeat passphrase", "pilot-passphrase-123")?;
    press(&mut app, "Set up encryption")?;
    wait_text(&mut app, "Recovery phrase", "recovery phrase")?;
    press(&mut app, "I saved it")?;
    wait_text(&mut app, "E2EE unlocked", "E2EE unlocked")?;
    app.wait_for("role:switch[Automatically approve new devices]")?;
    // Disable default auto-approval so the sync loop cannot race the manual
    // approval exercised below (it would approve first and the UI request
    // would fail with `enrollment is not pending`).
    press(&mut app, "role:switch[Automatically approve new devices]")?;
    wait_text(
        &mut app,
        "New devices need manual approval",
        "manual device approval enabled",
    )?;
    // A sync pass started before the toggle still holds the old account
    // snapshot and could auto-approve the pending enrollment while we test
    // manual approval. Wait until it finishes; later passes see manual mode.
    wait_text(&mut app, "Sync idle", "sync idle after manual approval")?;
    wait_text_gone(&mut app, "Syncing…", "no sync pass in flight")?;

    press(&mut app, "Forget passphrase")?;
    wait_text(&mut app, "E2EE locked", "E2EE locked")?;
    fill(
        &mut app,
        "text:Encryption passphrase",
        "pilot-passphrase-123",
    )?;
    press(&mut app, "Unlock")?;
    wait_text(&mut app, "E2EE unlocked", "E2EE unlocked")?;

    // --- device enrollment ----------------------------------------------
    fill(&mut app, "text:e.g. this laptop", "nsh-live-test")?;
    press(&mut app, "Start enrollment")?;
    wait_text(&mut app, "compare this code", "enrollment code")?;
    press(&mut app, "Refresh")?;
    wait_text(&mut app, "Approve", "pending approval")?;
    press(&mut app, "Approve")?;
    wait_text(&mut app, "Approved", "enrollment approval")?;
    press(&mut app, "Finish (wait for approval)")?;
    let device_key = local.join(".kolimi/device.json");
    app.wait_until("device key saved", LONG, |_| device_key.is_file())?;

    // --- browser-assisted pairing for the second account -----------------
    app.wait_for("Pair with browser")?;
    let pair_server_selector = if app.screen().count("text:https://cloud.example.com")? > 1 {
        "text:https://cloud.example.com >> nth=1"
    } else {
        "text:https://cloud.example.com"
    };
    fill(&mut app, pair_server_selector, &server)?;
    fill(&mut app, "text:alice", &second_user)?;
    press(&mut app, "Start browser pairing")?;
    wait_text(&mut app, "APPROVAL CODE", "pairing code panel")?;
    let pair_code = screen_has_code(&app).ok_or("pairing code did not appear")?;
    app.wait_until("pairing URL opened", LONG, |screen| {
        screen
            .opened_urls()
            .iter()
            .any(|url| url.contains("/pair#code="))
    })?;
    let login = auth::session_login(&server, &second_user, &second_password, "").await?;
    let pair_token = match login {
        auth::SessionLogin::Success { token, .. } => token,
        auth::SessionLogin::TotpRequired => {
            return Err("second live account unexpectedly requires TOTP".to_string());
        }
        auth::SessionLogin::MfaSetupRequired => {
            return Err("second live account requires MFA setup".to_string());
        }
    };
    let (lookup_status, lookup_body) = api_request(
        &client,
        &server,
        reqwest::Method::POST,
        "/api/pair/lookup",
        None,
        Some(&pair_token),
        Some(json!({ "code": pair_code })),
    )
    .await?;
    if lookup_status != 200
        || !lookup_body["device_name"]
            .as_str()
            .is_some_and(|name| !name.is_empty())
    {
        return Err(format!(
            "pairing lookup failed: HTTP {lookup_status} {lookup_body}"
        ));
    }
    let (approve_status, approve_body) = api_request(
        &client,
        &server,
        reqwest::Method::POST,
        "/api/pair/approve",
        None,
        Some(&pair_token),
        Some(json!({ "code": pair_code })),
    )
    .await?;
    auth::revoke_session(&server, &pair_token).await;
    if approve_status != 204 {
        return Err(format!(
            "pairing approval failed: HTTP {approve_status} {approve_body}"
        ));
    }
    wait_text_within(
        &mut app,
        &format!("Paired {second_user}"),
        "paired account",
        LONG,
    )?;
    let saved_config = std::fs::read_to_string(&config_path).map_err(|error| error.to_string())?;
    if !saved_config.contains(&second_user) {
        return Err(format!("paired account was not saved: {saved_config}"));
    }

    // Open the main window on the admin account and close Accounts & Sync.
    app.wait_for("Open")?;
    press(&mut app, "Open >> nth=0")?;
    app.wait_for("Files")?;
    app.wait_for("Search or run a command…")?;
    settle(&mut app)?;
    app.press_window_close("settings")?;
    app.wait_for("My files")?;
    wait_text(&mut app, "hello.txt", "synced hello.txt")?;
    wait_text(&mut app, "Vault", "Vault folder")?;

    // --- chunked upload/download and files workspace ---------------------
    upload_file(&mut app, &chunk_path, "chunked.bin").await?;
    let encoded_chunk = url::form_urlencoded::byte_serialize(b"/chunked.bin").collect::<String>();
    let (manifest_status, manifest) = api_request(
        &client,
        &server,
        reqwest::Method::GET,
        &format!("/api/files/manifest?path={encoded_chunk}"),
        Some((&admin_user, &admin_password)),
        None,
        None,
    )
    .await?;
    if manifest_status != 200 {
        return Err(format!("manifest request failed: HTTP {manifest_status}"));
    }
    let chunk_count = manifest["chunks"].as_array().map_or(0, Vec::len);
    if chunk_count < 2 {
        return Err(format!(
            "chunked upload expected multiple chunks, got {chunk_count}"
        ));
    }
    select_file(&mut app, "chunked.bin")?;
    press(&mut app, "Download")?;
    let downloaded_chunk = home.join("Downloads/chunked.bin");
    app.wait_until("chunked download saved", LONG, |_| {
        std::fs::metadata(&downloaded_chunk)
            .map(|meta| meta.len() == chunk_bytes.len() as u64)
            .unwrap_or(false)
    })?;
    let downloaded_bytes = std::fs::read(&downloaded_chunk).map_err(|error| error.to_string())?;
    if downloaded_bytes != chunk_bytes {
        return Err("downloaded chunked file did not match the upload".to_string());
    }
    clear_transfers(&mut app)?;

    // Native audio preview uses the NSH 0.12 media player with a local data
    // URI; the headless fake speaker covers load/play/pause without devices.
    upload_file(&mut app, &tone_path, "tone.wav").await?;
    select_file(&mut app, "tone.wav")?;
    wait_text(&mut app, "Play audio", "audio preview controls")?;
    wait_text(&mut app, "0:00 / 1:00", "audio preview duration")?;
    press(&mut app, "Play audio")?;
    wait_text(&mut app, "Pause audio", "audio playing")?;
    press(&mut app, "Pause audio")?;
    wait_text(&mut app, "Play audio", "audio paused")?;
    press(&mut app, "label:Refresh folder")?;
    wait_text(&mut app, "tone.wav", "root after audio preview")?;

    // Create folders, upload a small file, rename, copy, move, trash/restore.
    press(&mut app, "label:New folder")?;
    wait_text(
        &mut app,
        "Create a folder in the current location.",
        "new folder prompt",
    )?;
    fill(&mut app, "text:Folder name", "LiveA")?;
    submit(&mut app, "text:LiveA")?;
    wait_text_gone(
        &mut app,
        "Create a folder in the current location.",
        "new folder prompt closed",
    )?;
    wait_shows(&mut app, "LiveA", "LiveA row")?;

    press(&mut app, "label:New folder")?;
    fill(&mut app, "text:Folder name", "LiveB")?;
    submit(&mut app, "text:LiveB")?;
    wait_text_gone(
        &mut app,
        "Create a folder in the current location.",
        "new folder prompt closed",
    )?;
    wait_shows(&mut app, "LiveB", "LiveB row")?;

    upload_file(&mut app, &ops_path, "ops.txt").await?;
    select_file(&mut app, "ops.txt")?;
    press(&mut app, "Rename")?;
    wait_text(&mut app, "Rename item", "rename prompt")?;
    fill(&mut app, "text:ops.txt", "renamed.txt")?;
    submit(&mut app, "text:renamed.txt")?;
    wait_text_gone(&mut app, "Rename item", "rename prompt closed")?;
    wait_shows(&mut app, "renamed.txt", "renamed file")?;

    select_file(&mut app, "renamed.txt")?;
    press(&mut app, "Copy…")?;
    wait_text(&mut app, "Copy “renamed.txt”", "copy picker")?;
    wait_text(&mut app, "Destination: /renamed.txt", "copy picker loaded")?;
    press(&mut app, "LiveA >> nth=1")?;
    wait_text(
        &mut app,
        "Destination: /LiveA/renamed.txt",
        "copy destination",
    )?;
    press(&mut app, "Copy here")?;
    wait_text(&mut app, "Copied renamed.txt to /LiveA", "copy toast")?;
    wait_text_gone(
        &mut app,
        "Choose a destination folder.",
        "copy picker closed",
    )?;
    let (copy_status, copy_body) = api_request(
        &client,
        &server,
        reqwest::Method::GET,
        "/api/browse?path=%2FLiveA",
        Some((&admin_user, &admin_password)),
        None,
        None,
    )
    .await?;
    if copy_status != 200
        || !copy_body["entries"]
            .as_array()
            .is_some_and(|entries| entries.iter().any(|entry| entry["name"] == "renamed.txt"))
    {
        return Err(format!(
            "copied file missing on server: HTTP {copy_status} {copy_body}"
        ));
    }

    select_file(&mut app, "renamed.txt")?;
    press(&mut app, "Move…")?;
    wait_text(&mut app, "Move “renamed.txt”", "move picker")?;
    wait_text(&mut app, "Destination: /renamed.txt", "move picker loaded")?;
    press(&mut app, "LiveB >> nth=1")?;
    wait_text(
        &mut app,
        "Destination: /LiveB/renamed.txt",
        "move destination",
    )?;
    press(&mut app, "Move here")?;
    wait_text(&mut app, "Moved renamed.txt to /LiveB", "move toast")?;
    wait_text_gone(
        &mut app,
        "Choose a destination folder.",
        "move picker closed",
    )?;
    app.wait_until("moved file removed from root listing", LONG, |screen| {
        !screen.shows("renamed.txt")
    })?;
    press(&mut app, "LiveB")?;
    wait_shows(&mut app, "renamed.txt", "moved file inside LiveB")?;

    select_file(&mut app, "renamed.txt")?;
    press(&mut app, "Move to trash")?;
    answer_dialog(
        &mut app,
        Some("Move “renamed.txt” to trash?"),
        "Move to trash",
    )?;
    wait_text(&mut app, "Moved renamed.txt to trash", "trash toast")?;
    press(&mut app, "label:Trash")?;
    wait_text(&mut app, "Deleted items", "trash screen")?;
    wait_shows(&mut app, "renamed.txt", "trash entry")?;
    press(&mut app, "Restore")?;
    wait_text(&mut app, "Restored renamed.txt", "restore toast")?;
    press(&mut app, "label:Files")?;
    wait_shows(&mut app, "renamed.txt", "restored file in folder")?;
    press(&mut app, "label:Up one folder")?;
    wait_text(&mut app, "Vault", "root after restore")?;

    // Versions: upload v1, overwrite it through WebDAV (the server keeps the
    // previous content as a version), restore v1 in the desktop dialog, and
    // download the restored bytes.
    upload_file(&mut app, &version_path, "version.txt").await?;
    let put_response = client
        .put(format!("{server}/dav/version.txt"))
        .basic_auth(&admin_user, Some(&admin_password))
        .header(reqwest::header::CONTENT_TYPE, "text/plain")
        .body("version two\n")
        .send()
        .await
        .map_err(|error| error.to_string())?;
    if !put_response.status().is_success() {
        return Err(format!(
            "WebDAV overwrite for version history failed: HTTP {}",
            put_response.status()
        ));
    }
    select_file(&mut app, "version.txt")?;
    press(&mut app, "Versions")?;
    wait_text(&mut app, "Versions of “version.txt”", "versions dialog")?;
    app.wait_until("versions loaded", LONG, |screen| {
        !screen
            .texts()
            .iter()
            .any(|text| text.contains("Loading versions…"))
    })?;
    if app
        .screen()
        .texts()
        .iter()
        .any(|text| text.contains("No older versions yet"))
    {
        return Err("version history did not record the WebDAV overwrite".to_string());
    }
    press(&mut app, "role:button[Restore]")?;
    answer_dialog(
        &mut app,
        Some("Restore an older version of “version.txt”?"),
        "Restore",
    )?;
    wait_text(
        &mut app,
        "Restored an older version of version.txt",
        "version restore",
    )?;
    press(&mut app, "Close")?;
    wait_text_gone(
        &mut app,
        "Versions of “version.txt”",
        "versions dialog closed",
    )?;
    select_file(&mut app, "version.txt")?;
    press(&mut app, "Download")?;
    let downloaded_version = home.join("Downloads/version.txt");
    app.wait_until("version download saved", LONG, |_| {
        std::fs::read_to_string(&downloaded_version).is_ok_and(|text| text == "version one\n")
    })?;
    let restored =
        std::fs::read_to_string(&downloaded_version).map_err(|error| error.to_string())?;
    if restored != "version one\n" {
        return Err(format!("restored version content mismatch: {restored:?}"));
    }
    clear_transfers(&mut app)?;
    wait_text(&mut app, "used", "storage usage label")?;

    // --- encrypted upload, preview, download, link, move, share ---------
    press(&mut app, "Vault")?;
    wait_text(&mut app, "This folder is empty", "empty Vault")?;
    upload_file(&mut app, &encrypted_note_path, "encrypted-note.txt").await?;
    // The server must only hold ciphertext under an opaque path.
    let (browse_status, browse) = api_request(
        &client,
        &server,
        reqwest::Method::GET,
        "/api/browse?path=%2FVault",
        Some((&admin_user, &admin_password)),
        None,
        None,
    )
    .await?;
    if browse_status != 200 {
        return Err(format!("browse Vault failed: HTTP {browse_status}"));
    }
    let entries = browse["entries"].as_array().cloned().unwrap_or_default();
    if entries
        .iter()
        .any(|entry| entry["name"].as_str() == Some("encrypted-note.txt"))
    {
        return Err("encrypted filename leaked in raw server browse".to_string());
    }
    let encrypted_entry = entries
        .iter()
        .find(|entry| {
            entry["kind"].as_str() == Some("file") && entry["encrypted"].as_bool() == Some(true)
        })
        .ok_or("encrypted upload missing from server")?;
    let encrypted_path = encrypted_entry["path"]
        .as_str()
        .ok_or("encrypted entry has no path")?
        .to_string();
    let encoded_encrypted =
        url::form_urlencoded::byte_serialize(encrypted_path.as_bytes()).collect::<String>();
    let (manifest_status, encrypted_manifest) = api_request(
        &client,
        &server,
        reqwest::Method::GET,
        &format!("/api/files/manifest?path={encoded_encrypted}"),
        Some((&admin_user, &admin_password)),
        None,
        None,
    )
    .await?;
    if manifest_status != 200 {
        return Err(format!("encrypted manifest failed: HTTP {manifest_status}"));
    }
    let mut ciphertext = Vec::new();
    for chunk in encrypted_manifest["chunks"]
        .as_array()
        .cloned()
        .unwrap_or_default()
    {
        let hash = chunk["hash"].as_str().unwrap_or_default();
        let (status, body) = api_request(
            &client,
            &server,
            reqwest::Method::GET,
            &format!("/api/chunks/{hash}?path={encoded_encrypted}"),
            Some((&admin_user, &admin_password)),
            None,
            None,
        )
        .await?;
        if status != 200 {
            return Err(format!("encrypted chunk failed: HTTP {status}"));
        }
        ciphertext.extend(serde_json::to_vec(&body).unwrap_or_default());
    }
    let marker = b"encrypted preview marker 9f3c";
    if ciphertext
        .windows(marker.len())
        .any(|window| window == marker)
    {
        return Err("plaintext marker was stored on the server".to_string());
    }
    select_file(&mut app, "encrypted-note.txt")?;
    wait_text(
        &mut app,
        "encrypted preview marker 9f3c",
        "decrypted preview",
    )?;

    press(&mut app, "Download")?;
    let downloaded_note = home.join("Downloads/encrypted-note.txt");
    app.wait_until("encrypted download saved", LONG, |_| {
        std::fs::read_to_string(&downloaded_note)
            .is_ok_and(|text| text == "encrypted preview marker 9f3c\n")
    })?;
    let note_plain =
        std::fs::read_to_string(&downloaded_note).map_err(|error| error.to_string())?;
    if note_plain != "encrypted preview marker 9f3c\n" {
        return Err(format!("encrypted download mismatch: {note_plain:?}"));
    }
    clear_transfers(&mut app)?;

    // Encrypted public link (fragment built locally).
    press(&mut app, "Share")?;
    wait_text(&mut app, "Share “encrypted-note.txt”", "share dialog")?;
    press(&mut app, "label:Require a password")?;
    press(&mut app, "Create link")?;
    wait_text(&mut app, "Anyone with this link can access", "link created")?;
    let encrypted_link = find_share_url(&app, &server).ok_or("encrypted link URL missing")?;
    if !encrypted_link.contains("#k=")
        || !encrypted_link.contains("&l=")
        || !encrypted_link.contains("&n=")
    {
        return Err(format!("encrypted link missing fragment: {encrypted_link}"));
    }
    press(&mut app, "Copy link")?;
    app.wait_until("encrypted link copied", LONG, |screen| {
        screen
            .clipboard()
            .is_some_and(|text| text == encrypted_link && text.contains("#k="))
    })?;
    press(&mut app, "Done")?;
    wait_text_gone(
        &mut app,
        "Anyone with this link can access",
        "share dialog closed",
    )?;

    // Encrypted user share (wraps the file key for the recipient).
    select_file(&mut app, "encrypted-note.txt")?;
    press(&mut app, "Share")?;
    wait_text(
        &mut app,
        "Share “encrypted-note.txt”",
        "encrypted share dialog",
    )?;
    press(&mut app, "label:Person")?;
    fill(&mut app, "text:Username or group name", &second_user)?;
    submit(&mut app, &format!("text:{second_user}"))?;
    wait_text_within(
        &mut app,
        &format!("is now shared with {second_user}"),
        "encrypted share result",
        LONG,
    )?;
    press(&mut app, "Done")?;
    wait_text_gone(
        &mut app,
        &format!("is now shared with {second_user}"),
        "encrypted share dialog closed",
    )?;

    // Create an encrypted subfolder, verify encrypted copy is refused, then
    // move the encrypted note into it (metadata move keeps the key).
    press(&mut app, "label:New folder")?;
    fill(&mut app, "text:Folder name", "Archive")?;
    submit(&mut app, "text:Archive")?;
    wait_text_gone(
        &mut app,
        "Create a folder in the current location.",
        "new folder prompt closed",
    )?;
    wait_shows(&mut app, "Archive", "encrypted Archive folder")?;
    select_file(&mut app, "encrypted-note.txt")?;
    press(&mut app, "Copy…")?;
    wait_text(
        &mut app,
        "Copy “encrypted-note.txt”",
        "encrypted copy picker",
    )?;
    wait_text(
        &mut app,
        "Destination: /Vault/encrypted-note.txt",
        "encrypted copy picker loaded",
    )?;
    press(&mut app, "Archive >> nth=1")?;
    wait_text(
        &mut app,
        "No subfolders here. Choose this folder or go up.",
        "encrypted copy destination",
    )?;
    press(&mut app, "Copy here")?;
    wait_text(
        &mut app,
        "Copying encrypted files is not supported yet. Download and upload instead.",
        "encrypted copy refused",
    )?;
    press(&mut app, "Cancel")?;
    wait_text_gone(
        &mut app,
        "Choose a destination folder.",
        "encrypted copy picker closed",
    )?;
    select_file(&mut app, "encrypted-note.txt")?;
    press(&mut app, "Move…")?;
    wait_text(
        &mut app,
        "Move “encrypted-note.txt”",
        "encrypted move picker",
    )?;
    wait_text(
        &mut app,
        "Destination: /Vault/encrypted-note.txt",
        "encrypted move picker loaded",
    )?;
    press(&mut app, "Archive >> nth=1")?;
    wait_text(
        &mut app,
        "No subfolders here. Choose this folder or go up.",
        "encrypted move destination",
    )?;
    press(&mut app, "Move here")?;
    wait_text(
        &mut app,
        "Moved encrypted-note.txt to",
        "encrypted move toast",
    )?;
    wait_text_gone(
        &mut app,
        "Choose a destination folder.",
        "encrypted move picker closed",
    )?;
    app.wait_until(
        "encrypted note removed from Vault listing",
        LONG,
        |screen| !screen.shows("encrypted-note.txt"),
    )?;
    press(&mut app, "Archive")?;
    wait_shows(&mut app, "encrypted-note.txt", "moved encrypted note")?;
    press(&mut app, "label:Up one folder")?;
    wait_text(&mut app, "Archive", "Vault root after move")?;
    press(&mut app, "label:Up one folder")?;
    wait_text(&mut app, "Vault", "root before admin console")?;

    // --- admin console: users, invites, groups, quota and audit ----------
    press(&mut app, "label:Admin")?;
    wait_text(&mut app, "Server administration", "admin screen")?;
    wait_text(&mut app, "Unlock administration", "admin unlock")?;
    fill(&mut app, "text:Account password", &admin_password)?;
    press(&mut app, "Unlock admin")?;
    wait_text(&mut app, "Create user", "admin users tab")?;

    fill(&mut app, "text:username", "live-created")?;
    fill(
        &mut app,
        "text:At least 10 characters",
        "live-created-pass-123",
    )?;
    fill(&mut app, "text:default >> nth=0", "1")?;
    press(&mut app, "role:button[Create user]")?;
    wait_text(&mut app, "Confirm it's you", "admin reauth prompt")?;
    fill(&mut app, "text:Account password", &admin_password)?;
    press(&mut app, "role:button[Confirm]")?;
    wait_text(&mut app, "Created user live-created", "created admin user")?;
    wait_text_within(&mut app, "of 1.0 GB", "new user quota", LONG)
        .or_else(|_| wait_text(&mut app, "live-created", "created user row"))?;

    press(&mut app, "role:tab[Invites]")?;
    wait_text(&mut app, "Create invite", "invites tab")?;
    fill(&mut app, "text:username", "live-invite")?;
    fill(&mut app, "text:Display name", "Live Invite")?;
    fill(&mut app, "text:name@example.com", "invite@example.com")?;
    press(&mut app, "role:button[Create invite]")?;
    wait_text(&mut app, "Confirm it's you", "invite reauth")?;
    fill(&mut app, "text:Account password", &admin_password)?;
    press(&mut app, "role:button[Confirm]")?;
    wait_text(&mut app, "Invite created for live-invite", "invite created")?;
    wait_text(&mut app, "INVITE LINK · SHOWN ONCE", "invite link panel")?;
    if !app
        .screen()
        .texts()
        .iter()
        .any(|text| text.trim().starts_with(&server) && text.contains("/invite#token="))
    {
        return Err("invite link URL missing".to_string());
    }
    press(&mut app, "Copy link")?;
    app.wait_until("invite link copied", LONG, |screen| {
        screen
            .clipboard()
            .is_some_and(|text| text.contains("/invite#token="))
    })?;
    press(&mut app, "Dismiss")?;
    press(&mut app, "role:button[Revoke]")?;
    answer_dialog(&mut app, Some("Revoke invite for live-invite?"), "Revoke")?;
    wait_text(&mut app, "Confirm it's you", "revoke invite reauth")?;
    fill(&mut app, "text:Account password", &admin_password)?;
    press(&mut app, "role:button[Confirm]")?;
    wait_text(&mut app, "Revoked invite for live-invite", "invite revoked")?;

    press(&mut app, "role:tab[Groups]")?;
    wait_text(&mut app, "Create group", "groups tab")?;
    fill(&mut app, "text:e.g. design", "live-group")?;
    press(&mut app, "role:button[Create group]")?;
    wait_text(&mut app, "Confirm it's you", "group reauth")?;
    fill(&mut app, "text:Account password", &admin_password)?;
    press(&mut app, "role:button[Confirm]")?;
    wait_text(&mut app, "Created group live-group", "created group")?;
    wait_text(&mut app, "0 members", "empty group")?;
    fill(&mut app, "text:username", &second_user)?;
    press(&mut app, "role:button[Add member]")?;
    wait_text(&mut app, "Confirm it's you", "member reauth")?;
    fill(&mut app, "text:Account password", &admin_password)?;
    press(&mut app, "role:button[Confirm]")?;
    wait_text_within(
        &mut app,
        &format!("Added {second_user} to live-group"),
        "member added",
        LONG,
    )?;
    wait_text(&mut app, "1 member", "group member count")?;

    press(&mut app, "role:tab[Audit]")?;
    wait_text(&mut app, "Audit log", "audit tab")?;
    press(&mut app, "Verify chain")?;
    wait_text(&mut app, "Audit chain verified", "audit verify")?;
    fill(&mut app, "text:e.g. user.add", "user.add")?;
    press(&mut app, "Apply filters")?;
    wait_text(&mut app, "subject: live-created", "audit user.add entry")?;

    // --- sharing: folder/file uploads and user/group/link shares ----------
    press(&mut app, "label:Files")?;
    wait_text(&mut app, "Vault", "files root")?;
    press(&mut app, "label:New folder")?;
    fill(&mut app, "text:Folder name", "ShareFolder")?;
    submit(&mut app, "text:ShareFolder")?;
    wait_text_gone(
        &mut app,
        "Create a folder in the current location.",
        "new folder prompt closed",
    )?;
    wait_shows(&mut app, "ShareFolder", "ShareFolder row")?;
    press(&mut app, "ShareFolder")?;
    wait_text(&mut app, "This folder is empty", "ShareFolder loaded")?;
    upload_file(&mut app, &inside_path, "inside.txt").await?;
    press(&mut app, "label:Up one folder")?;
    wait_text(&mut app, "Vault", "root after ShareFolder")?;

    upload_file(&mut app, &share_user_path, "share-user.txt").await?;
    upload_file(&mut app, &share_group_path, "share-group.txt").await?;
    upload_file(&mut app, &share_link_path, "share-link.txt").await?;

    select_file(&mut app, "share-user.txt")?;
    press(&mut app, "Share")?;
    wait_text(&mut app, "Share “share-user.txt”", "user share dialog")?;
    press(&mut app, "label:Person")?;
    fill(&mut app, "text:Username or group name", &second_user)?;
    submit(&mut app, &format!("text:{second_user}"))?;
    wait_text_within(
        &mut app,
        &format!("is now shared with {second_user}"),
        "user share result",
        LONG,
    )?;
    press(&mut app, "Done")?;
    wait_text_gone(
        &mut app,
        &format!("is now shared with {second_user}"),
        "user share dialog closed",
    )?;

    select_file(&mut app, "share-group.txt")?;
    press(&mut app, "Share")?;
    wait_text(&mut app, "Share “share-group.txt”", "group share dialog")?;
    press(&mut app, "label:Group")?;
    fill(&mut app, "text:Username or group name", "live-group")?;
    submit(&mut app, "text:live-group")?;
    wait_text(
        &mut app,
        "is now shared with live-group",
        "group share result",
    )?;
    press(&mut app, "Done")?;
    wait_text_gone(
        &mut app,
        "is now shared with live-group",
        "group share dialog closed",
    )?;

    app.right_click("ShareFolder")?;
    wait_text(&mut app, "Share…", "folder context menu")?;
    press(&mut app, "Share…")?;
    wait_text(&mut app, "Share “ShareFolder”", "folder share dialog")?;
    press(&mut app, "label:Group")?;
    fill(&mut app, "text:Username or group name", "live-group")?;
    submit(&mut app, "text:live-group")?;
    wait_text(
        &mut app,
        "is now shared with live-group",
        "folder share result",
    )?;
    press(&mut app, "Done")?;
    wait_text_gone(
        &mut app,
        "is now shared with live-group",
        "folder share dialog closed",
    )?;

    select_file(&mut app, "share-link.txt")?;
    press(&mut app, "Share")?;
    wait_text(&mut app, "Share “share-link.txt”", "link share dialog")?;
    press(&mut app, "Create link")?;
    wait_text(&mut app, "Anyone with this link can access", "link created")?;
    let link_url = find_share_url(&app, &server).ok_or_else(|| {
        format!(
            "plaintext link URL missing; screen: {:?}",
            app.screen().texts()
        )
    })?;
    if link_url.contains("#k=") {
        return Err("plaintext link unexpectedly carried an encryption fragment".to_string());
    }
    wait_text(&mut app, "PASSWORD", "generated link password")?;
    press(&mut app, "Copy link")?;
    app.wait_until("plaintext link copied", LONG, |screen| {
        screen.clipboard().is_some_and(|text| text == link_url)
    })?;
    press(&mut app, "Done")?;
    wait_text_gone(
        &mut app,
        "Anyone with this link can access",
        "link dialog closed",
    )?;

    // --- switch to the paired second account and use the shared workspace -
    press(&mut app, "label:Settings")?;
    wait_text(&mut app, "Accounts & Sync", "settings accounts")?;
    press(&mut app, "Open >> nth=1")?;
    wait_text(
        &mut app,
        &format!("{second_user} @"),
        "active second account",
    )?;
    press(&mut app, "label:Files")?;
    wait_text(&mut app, "My files", "second account files")?;

    // Unlock the second account's E2EE keyring via its CLI-created keyring.
    press(&mut app, "label:Settings")?;
    fill(&mut app, "text:Encryption passphrase", &second_e2ee)?;
    press(&mut app, "Unlock")?;
    app.wait_until("second E2EE unlocked", LONG, |screen| {
        screen
            .texts()
            .iter()
            .filter(|text| text.contains("E2EE unlocked"))
            .count()
            >= 2
    })?;

    press(&mut app, "label:Shared")?;
    wait_text(&mut app, "Received", "received shares tab")?;
    wait_text(&mut app, "share-user.txt", "received user share")?;
    wait_text(&mut app, "ShareFolder", "received group folder")?;
    wait_text(&mut app, "Encrypted share", "received encrypted share")?;
    wait_text(&mut app, "4 received", "received count")?;
    // Open the folder share (fourth received mount) and download its file.
    press(&mut app, "Open >> nth=3")?;
    wait_shows(&mut app, "inside.txt", "inside shared folder")?;
    select_file(&mut app, "inside.txt")?;
    press(&mut app, "Download")?;
    let shared_download = home.join("Downloads/inside.txt");
    app.wait_until("shared download saved", LONG, |_| {
        std::fs::read_to_string(&shared_download).is_ok_and(|text| text == "inside folder share\n")
    })?;
    let shared_text =
        std::fs::read_to_string(&shared_download).map_err(|error| error.to_string())?;
    if shared_text != "inside folder share\n" {
        return Err(format!("shared download mismatch: {shared_text:?}"));
    }
    clear_transfers(&mut app)?;

    // --- switch back to admin, revoke shares, clean up admin objects -----
    press(&mut app, "label:Settings")?;
    wait_text(&mut app, "Accounts & Sync", "settings accounts again")?;
    press(&mut app, "Open >> nth=0")?;
    wait_text(&mut app, &format!("{admin_user} @"), "active admin account")?;
    press(&mut app, "label:Shared")?;
    wait_text(&mut app, "Received", "admin shared page")?;
    press(&mut app, "label:Shared by me")?;
    wait_text(&mut app, "share-user.txt", "owned user share")?;
    wait_text(&mut app, "share-group.txt", "owned group share")?;
    wait_text(&mut app, "ShareFolder", "owned folder share")?;
    for remaining in (1..=3).rev() {
        press(&mut app, "Revoke >> nth=0")?;
        answer_dialog(&mut app, Some("Revoke the share for"), "Revoke")?;
        wait_text(&mut app, "Share revoked", "user/group share revoked")?;
        wait_text(
            &mut app,
            &format!("{remaining} shared"),
            "shared count updated",
        )?;
    }
    press(&mut app, "Revoke >> nth=0")?;
    answer_dialog(&mut app, Some("Revoke the share for"), "Revoke")?;
    wait_text(&mut app, "Share revoked", "last shared share revoked")?;
    wait_text(&mut app, "0 shared", "no shared shares left")?;
    press(&mut app, "label:Public links")?;
    wait_text(
        &mut app,
        "Encrypted link key fragments",
        "encrypted link row",
    )?;
    for remaining in [1, 0] {
        press(&mut app, "Revoke >> nth=0")?;
        answer_dialog(&mut app, Some("Revoke the public link for"), "Revoke")?;
        wait_text(&mut app, "Public link revoked", "public link revoked")?;
        let count = if remaining == 1 { "1 link" } else { "0 links" };
        wait_text(&mut app, count, "link count updated")?;
    }

    let (owned_status, owned_body) = api_request(
        &client,
        &server,
        reqwest::Method::GET,
        "/api/shares/owned",
        Some((&admin_user, &admin_password)),
        None,
        None,
    )
    .await?;
    if owned_status != 200 || owned_body["shares"].as_array().map_or(1, Vec::len) != 0 {
        return Err(format!(
            "shares were not fully revoked: HTTP {owned_status} {owned_body}"
        ));
    }

    // Clean up the created admin user and group (re-auth each mutation).
    press(&mut app, "label:Admin")?;
    wait_text(
        &mut app,
        "Server administration",
        "admin screen for cleanup",
    )?;
    wait_text(
        &mut app,
        "Unlock administration",
        "admin unlock for cleanup",
    )?;
    fill(&mut app, "text:Account password", &admin_password)?;
    press(&mut app, "Unlock admin")?;
    wait_text(&mut app, "Create user", "admin users tab for cleanup")?;
    wait_text(&mut app, "live-created", "created user row")?;
    press(&mut app, "Delete >> nth=2")?;
    answer_dialog(&mut app, Some("Delete user live-created?"), "Delete user")?;
    wait_text(&mut app, "Confirm it's you", "delete user reauth")?;
    fill(&mut app, "text:Account password", &admin_password)?;
    press(&mut app, "role:button[Confirm]")?;
    wait_text(
        &mut app,
        "Deleted user live-created",
        "created user deleted",
    )?;
    let (users_status, users_body) = api_request(
        &client,
        &server,
        reqwest::Method::GET,
        "/api/users?limit=100",
        Some((&admin_user, &admin_password)),
        None,
        None,
    )
    .await?;
    if users_status != 200
        || users_body["users"]
            .as_array()
            .is_some_and(|users| users.iter().any(|user| user["username"] == "live-created"))
    {
        return Err(format!(
            "created user was not deleted: HTTP {users_status} {users_body}"
        ));
    }
    press(&mut app, "role:tab[Groups]")?;
    wait_text(&mut app, "Create group", "groups tab for cleanup")?;
    wait_text(&mut app, "live-group", "group row")?;
    press(&mut app, "Delete group")?;
    answer_dialog(&mut app, Some("Delete group live-group?"), "Delete group")?;
    wait_text(&mut app, "Confirm it's you", "delete group reauth")?;
    fill(&mut app, "text:Account password", &admin_password)?;
    press(&mut app, "role:button[Confirm]")?;
    wait_text(&mut app, "Deleted group live-group", "group deleted")?;

    // --- account security: profile, sessions, app passwords, TOTP, password
    // Create an extra session first so the security window can revoke it.
    let extra_login = auth::session_login(&server, &admin_user, &admin_password, "").await?;
    let extra_token = match extra_login {
        auth::SessionLogin::Success { token, .. } => token,
        _ => return Err("could not create extra session".to_string()),
    };
    let extra_client = SessionClient::new(&server, &extra_token).map_err(|e| e.to_string())?;
    let sessions = extra_client.sessions().await.map_err(|e| e.to_string())?;
    if let Some(current) = sessions.iter().find(|session| session.current) {
        let response = client
            .patch(format!("{server}/api/me/sessions/{}", current.id))
            .bearer_auth(&extra_token)
            .json(&json!({ "label": "Live extra session" }))
            .send()
            .await
            .map_err(|e| e.to_string())?;
        if !response.status().is_success() {
            return Err(format!(
                "session label update failed: {}",
                response.status()
            ));
        }
    }

    press(&mut app, "label:Settings")?;
    wait_text(&mut app, "Accounts & Sync", "settings for security")?;
    press(&mut app, "Security >> nth=0")?;
    wait_text(&mut app, "Unlock account security", "security window")?;
    fill(&mut app, "text:Account password", &admin_password)?;
    press(&mut app, "Unlock security")?;
    wait_text(&mut app, "Profile", "security unlocked")?;
    wait_text(&mut app, "Live extra session", "extra session listed")?;

    // Profile update.
    fill(&mut app, "text:Your name", "Live Admin")?;
    fill(&mut app, "text:name@example.com", "live-admin@example.com")?;
    press(&mut app, "Save profile")?;
    wait_text(&mut app, "Profile updated", "profile toast")?;
    let extra_client = SessionClient::new(&server, &extra_token).map_err(|e| e.to_string())?;
    let me = extra_client.me().await.map_err(|e| e.to_string())?;
    if me.display_name.as_deref() != Some("Live Admin")
        || me.email.as_deref() != Some("live-admin@example.com")
    {
        return Err(format!("profile update did not persist: {me:?}"));
    }

    // Revoke the extra session through the security UI.
    press(&mut app, "Revoke >> nth=0")?;
    answer_dialog(&mut app, Some("Revoke this session?"), "Revoke")?;
    wait_text(&mut app, "Session revoked", "session revoked")?;
    if api_basic_ok(&client, &server, &admin_user, &extra_token).await? {
        return Err("revoked session still authenticates".to_string());
    }

    // Create an app password, verify it, then revoke it through the UI.
    fill(&mut app, "text:e.g. Laptop sync", "live-test-token")?;
    press(&mut app, "Create app password")?;
    wait_text(&mut app, "Confirm it's you", "app password reauth")?;
    fill(&mut app, "text:Current password", &admin_password)?;
    press(&mut app, "role:button[Confirm]")?;
    wait_text(
        &mut app,
        "NEW APP PASSWORD · SHOWN ONCE",
        "created app password",
    )?;
    let app_token = find_hex_token(&app, 32).ok_or("new app password token missing")?;
    if !api_basic_ok(&client, &server, &admin_user, &app_token).await? {
        return Err("new app password did not authenticate".to_string());
    }
    press(&mut app, "Dismiss")?;
    wait_text_gone(
        &mut app,
        "NEW APP PASSWORD · SHOWN ONCE",
        "app password panel dismissed",
    )?;
    press(&mut app, "Revoke >> nth=0")?;
    answer_dialog(&mut app, Some("Revoke app password"), "Revoke")?;
    wait_text(&mut app, "Confirm it's you", "revoke app password reauth")?;
    fill(&mut app, "text:Current password", &admin_password)?;
    press(&mut app, "role:button[Confirm]")?;
    wait_text(&mut app, "App password revoked", "app password revoked")?;
    if api_basic_ok(&client, &server, &admin_user, &app_token).await? {
        return Err("revoked app password still authenticates".to_string());
    }

    // TOTP enable and disable.
    press(&mut app, "Set up two-factor")?;
    wait_text(
        &mut app,
        "1 · Add this secret to your authenticator",
        "TOTP setup",
    )?;
    let totp_secret = find_base32_secret(&app).ok_or("TOTP secret missing")?;
    let code = totp_code(&totp_secret, 0)?;
    fill(&mut app, "text:123456", &code)?;
    press(&mut app, "Enable two-factor")?;
    wait_text(
        &mut app,
        "RECOVERY CODES · SHOWN ONCE",
        "TOTP recovery codes",
    )?;
    press(&mut app, "Dismiss")?;
    let fresh_code = totp_code(&totp_secret, 1)?;
    fill(&mut app, "text:6-digit or recovery code", &fresh_code)?;
    press(&mut app, "Disable two-factor")?;
    answer_dialog(
        &mut app,
        Some("Disable two-factor authentication?"),
        "Disable",
    )?;
    wait_text(
        &mut app,
        "Two-factor authentication disabled",
        "TOTP disabled",
    )?;

    // Password change with re-auth.
    let new_password = "live-admin-pass-456";
    fill(
        &mut app,
        "text:At least 10 characters >> nth=0",
        new_password,
    )?;
    fill(&mut app, "text:Repeat new password", new_password)?;
    press(&mut app, "Change password…")?;
    wait_text(&mut app, "Confirm it's you", "password change reauth")?;
    fill(&mut app, "text:Current password", &admin_password)?;
    press(&mut app, "Confirm and change")?;
    wait_text(&mut app, "Password changed", "password changed")?;
    if api_basic_ok(&client, &server, &admin_user, &admin_password).await? {
        return Err("old password still authenticates".to_string());
    }
    if !api_basic_ok(&client, &server, &admin_user, new_password).await? {
        return Err("new password did not authenticate".to_string());
    }
    settle(&mut app)?;
    app.press_window_close("security")?;

    // --- recent activity and cleanup ------------------------------------
    press(&mut app, "label:Recent")?;
    wait_text(&mut app, "events", "recent events")?;
    wait_text(&mut app, "chunked.bin", "recent download event")?;
    wait_text(&mut app, "share-user.txt", "recent share event")?;
    press(&mut app, "Clear activity")?;
    answer_dialog(&mut app, Some("Clear recent activity?"), "Clear")?;
    wait_text(&mut app, "No recent activity yet", "activity cleared")?;

    // Remove both local accounts (also deletes local secrets) and verify.
    press(&mut app, "label:Settings")?;
    wait_text(&mut app, "Accounts & Sync", "settings for removal")?;
    press(&mut app, "Remove account >> nth=0")?;
    answer_dialog(&mut app, Some("Remove "), "Remove")?;
    wait_text_gone(
        &mut app,
        &format!("{admin_user} @"),
        "admin account removed",
    )?;
    press(&mut app, "Remove account >> nth=0")?;
    answer_dialog(&mut app, Some("Remove "), "Remove")?;
    wait_text(&mut app, "No accounts yet", "accounts removed")?;

    let saved = std::fs::read_to_string(&config_path).unwrap_or_default();
    if !saved.contains("\"accounts\": []") {
        return Err(format!("accounts were not removed from settings: {saved}"));
    }
    let saved: Value = serde_json::from_str(&saved).unwrap_or(Value::Null);
    if saved["accounts"].as_array().map_or(1, Vec::len) != 0 {
        return Err(format!("saved settings still contain accounts: {saved}"));
    }
    for key in [
        config::account_key(&normalized_server, &admin_user),
        config::account_key(&normalized_server, &second_user),
    ] {
        if secrets::keyring_get(&key).is_some() {
            return Err(format!("account secret was not cleaned up for {key}"));
        }
    }

    // Server-side file cleanup on the throwaway account: trash and purge
    // everything the test created (the script also removes the server data
    // directory).
    let cleanup = kolimi_desktop::api::ApiClient::new(&server, &admin_user, new_password)
        .map_err(|error| error.to_string())?;
    let mut cleanup_paths = vec![
        "/chunked.bin",
        "/tone.wav",
        "/LiveA",
        "/LiveB",
        "/version.txt",
        "/ShareFolder",
        "/share-user.txt",
        "/share-group.txt",
        "/share-link.txt",
        "/hello.txt",
    ]
    .into_iter()
    .map(str::to_string)
    .collect::<Vec<_>>();
    if let Ok(vault) = cleanup.browse("/Vault").await {
        for entry in vault.entries {
            if entry.is_dir() {
                cleanup_paths.push(entry.path);
            }
        }
    }
    for path in cleanup_paths {
        let _ = cleanup.trash_path(&path).await;
    }
    if let Ok(trash) = cleanup.list_trash().await {
        for entry in trash.entries {
            let _ = cleanup.purge_trash(entry.id).await;
        }
    }
    Ok(())
}
