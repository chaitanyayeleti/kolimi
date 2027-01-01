//! Headless A4 acceptance: E2EE setup/unlock/recovery, encrypted folder
//! browsing/upload/preview/download/rename, encrypted link and user shares,
//! Shared tab operations and lock errors.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use common::*;
use nsh_testing::Headless;

fn press(app: &mut Headless, selector: &str) -> Result<(), String> {
    app.press(selector)
        .map_err(|error| format!("press `{selector}`: {error}"))
}

fn screen_texts(app: &Headless) -> Vec<String> {
    app.screen()
        .texts()
        .into_iter()
        .map(str::to_string)
        .collect()
}

#[test]
fn e2ee_and_sharing_flows_pass_headless() -> Result<(), String> {
    let data = tempfile::tempdir().map_err(|error| error.to_string())?;
    let sources = tempfile::tempdir().map_err(|error| error.to_string())?;
    let server = TestServer::start();
    preload_account(data.path(), &server.url);
    let mut app = start_app();
    let dialogs = Dialogs::install(&mut app);

    wait_text(&mut app, "hello.txt", "root listing")?;

    // --- E2EE setup in Settings ---
    press(&mut app, "label:Settings")?;
    wait_text(
        &mut app,
        "Encryption is not set up for this account yet.",
        "e2ee not configured",
    )?;
    app.type_text("text:Choose a passphrase", "vault-passphrase-123")?;
    app.type_text("text:Type it again", "vault-passphrase-123")?;
    press(&mut app, "Set up encryption")?;
    wait_text(&mut app, "Recovery phrase", "recovery phrase shown")?;
    app.wait_for("I saved it")?;
    let recovery_code = screen_texts(&app)
        .into_iter()
        .find(|text| {
            let words = text.split_whitespace().count();
            words >= 12 && text.chars().all(|ch| ch.is_ascii_alphabetic() || ch == ' ')
        })
        .ok_or_else(|| format!("recovery code not found: {:?}", screen_texts(&app)))?;
    if !server
        .requests()
        .iter()
        .any(|request| request == "PUT /api/e2ee/keyring")
        || !server
            .requests()
            .iter()
            .any(|request| request == "PUT /api/e2ee/identity")
    {
        return Err(format!(
            "keyring/identity upload missing: {:?}",
            server.requests()
        ));
    }
    press(&mut app, "I saved it")?;
    wait_text(&mut app, "Encryption is unlocked", "unlocked after setup")?;

    // --- Encrypted Vault: browse, new folder, upload, preview, download, rename ---
    press(&mut app, "label:Files")?;
    wait_text(&mut app, "hello.txt", "files root")?;
    press(&mut app, "text:Vault")?;
    wait_text(&mut app, "This folder is empty.", "empty Vault")?;

    dialogs.push(type_and_press("Archive", "Create"));
    press(&mut app, "New folder")?;
    wait_text(
        &mut app,
        "Created folder Archive",
        "encrypted folder notice",
    )?;
    app.wait_for("text:Archive")?;
    {
        let state = server.state.lock().unwrap();
        let archive = state
            .nodes
            .iter()
            .find(|node| node.path.starts_with("/Vault/") && node.kind == "dir")
            .ok_or_else(|| "encrypted Archive folder missing on server".to_string())?;
        if archive.name == "Archive" || archive.path.contains("Archive") {
            return Err(format!(
                "folder name leaked in ciphertext path: {}",
                archive.path
            ));
        }
    }

    let secret_path = sources.path().join("secret-note.txt");
    std::fs::write(&secret_path, b"encrypted preview marker a4\n")
        .map_err(|error| error.to_string())?;
    app.on_open_dialog(vec![secret_path.clone()])
        .map_err(|error| error.to_string())?;
    press(&mut app, "Upload")?;
    wait_text(
        &mut app,
        "Uploaded secret-note.txt",
        "encrypted upload notice",
    )?;
    app.wait_for("text:secret-note.txt")?;
    let mut encrypted_remote = {
        let state = server.state.lock().unwrap();
        let node = state
            .nodes
            .iter()
            .find(|node| node.path.starts_with("/Vault/") && node.kind == "file")
            .ok_or_else(|| "encrypted file missing on server".to_string())?;
        if node.name == "secret-note.txt" || node.path.contains("secret-note") {
            return Err(format!(
                "file name leaked in ciphertext path: {}",
                node.path
            ));
        }
        if !node.encrypted {
            return Err("uploaded Vault node not marked encrypted".to_string());
        }
        let (manifest, wrapped) = state
            .manifests
            .get(&node.path)
            .cloned()
            .ok_or_else(|| "encrypted manifest missing".to_string())?;
        if wrapped.is_none() {
            return Err("encrypted manifest has no wrapped file key".to_string());
        }
        let mut ciphertext = Vec::new();
        for chunk in manifest["chunks"].as_array().cloned().unwrap_or_default() {
            let hash = chunk["hash"].as_str().unwrap_or_default();
            if let Some(bytes) = state.chunks.get(hash) {
                ciphertext.extend_from_slice(bytes);
            }
        }
        let marker = b"encrypted preview marker a4";
        if ciphertext
            .windows(marker.len())
            .any(|window| window == marker)
        {
            return Err("plaintext marker was stored on the server".to_string());
        }
        node.path.clone()
    };

    // Encrypted preview and decrypted download.
    press(&mut app, "text:secret-note.txt")?;
    wait_text(&mut app, "encrypted preview marker a4", "decrypted preview")?;
    press(&mut app, "Download")?;
    wait_text(
        &mut app,
        "Downloaded secret-note.txt",
        "decrypted download notice",
    )?;
    let downloaded = data.path().join("downloads").join("secret-note.txt");
    let downloaded_bytes = std::fs::read(&downloaded).map_err(|error| error.to_string())?;
    if downloaded_bytes != b"encrypted preview marker a4\n" {
        return Err(format!("decrypted download mismatch: {downloaded_bytes:?}"));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&downloaded)
            .map_err(|error| error.to_string())?
            .permissions()
            .mode()
            & 0o777;
        if mode != 0o600 {
            return Err(format!("decrypted download mode {mode:o}, want 600"));
        }
    }

    // Rename encrypted file while preview is open.
    dialogs.push(type_and_press("renamed-secret.txt", "Rename"));
    press(&mut app, "Rename")?;
    wait_text(
        &mut app,
        "Renamed to renamed-secret.txt",
        "encrypted rename notice",
    )?;
    {
        let state = server.state.lock().unwrap();
        encrypted_remote = state
            .nodes
            .iter()
            .find(|node| node.path.starts_with("/Vault/") && node.kind == "file")
            .map(|node| node.path.clone())
            .ok_or_else(|| "renamed encrypted node missing".to_string())?;
    }

    // Encrypted public link share with password; link includes key fragment.
    press(&mut app, "Share")?;
    wait_text(
        &mut app,
        "Share “renamed-secret.txt”",
        "encrypted link share page",
    )?;
    app.type_text("text:Link password", "link-password-1234")?;
    press(&mut app, "Create link")?;
    wait_text(
        &mut app,
        "Anyone with this link can access",
        "encrypted link created",
    )?;
    let texts = screen_texts(&app);
    let link = texts
        .iter()
        .find(|text| text.starts_with(&server.url) && text.contains("#k="))
        .cloned()
        .ok_or_else(|| format!("encrypted link missing: {texts:?}"))?;
    if !link.contains("&l=") || !link.contains("&n=") {
        return Err(format!("encrypted link fragment incomplete: {link}"));
    }
    if !texts.iter().any(|text| text == "link-password-1234") {
        return Err("link password was not shown in result".to_string());
    }
    press(&mut app, "Copy link")?;
    wait_text(&mut app, "Link copied to clipboard", "link copied notice")?;
    if !app
        .screen()
        .clipboard()
        .is_some_and(|clipboard| clipboard == link)
    {
        return Err(format!(
            "clipboard mismatch: {:?}",
            app.screen().clipboard()
        ));
    }
    press(&mut app, "Done")?;
    wait_gone_text(
        &mut app,
        "Anyone with this link can access",
        "share result closed",
    )?;
    app.wait_for("text:renamed-secret.txt")?;

    // Encrypted user share wraps the name and file key for the recipient.
    press(&mut app, "text:renamed-secret.txt")?;
    wait_text(
        &mut app,
        "encrypted preview marker a4",
        "renamed encrypted preview",
    )?;
    press(&mut app, "Share")?;
    wait_text(
        &mut app,
        "Share “renamed-secret.txt”",
        "encrypted user share page",
    )?;
    press(&mut app, "Person")?;
    app.type_text("text:Username", "bob")?;
    press(&mut app, "Share")?;
    wait_text(&mut app, "is now shared with bob", "user share created")?;
    {
        let state = server.state.lock().unwrap();
        if state.shared_key_wraps == 0 || state.shared_name_wraps == 0 {
            return Err(format!(
                "encrypted share wrapping missing: keys={} names={}",
                state.shared_key_wraps, state.shared_name_wraps
            ));
        }
        let encrypted_share = state
            .shares
            .iter()
            .find(|share| share.kind == "user" && share.recipient.as_deref() == Some("bob"))
            .ok_or_else(|| "user share missing on server".to_string())?;
        if !encrypted_share.encrypted || encrypted_share.path != encrypted_remote {
            return Err("user share did not reference the encrypted node".to_string());
        }
    }
    press(&mut app, "View shared")?;

    // --- Shared tab: received mount, permission toggle, revoke, link copy/revoke ---
    wait_text(&mut app, "Shared by me", "shared tab")?;
    wait_text(&mut app, "TeamDocs", "received mount row")?;
    wait_text(&mut app, "renamed-secret.txt", "owned share row")?;
    press(&mut app, "Open")?;
    wait_text(&mut app, "shared team plan", "received mount opened")?;
    press(&mut app, "label:Shared")?;
    wait_text(&mut app, "Shared by me", "shared tab again")?;
    wait_text(&mut app, "Allow edit", "user share permission button")?;
    press(&mut app, "Allow edit")?;
    wait_text(&mut app, "bob can now edit", "permission updated notice")?;
    wait_text(&mut app, "Make read-only", "permission toggled")?;
    {
        let state = server.state.lock().unwrap();
        if !state
            .shares
            .iter()
            .any(|share| share.kind == "user" && share.permission == "write")
        {
            return Err("share permission was not updated on server".to_string());
        }
    }
    dialogs.push(press_label("Revoke"));
    press(&mut app, "text:Revoke >> nth=0")?;
    wait_text(
        &mut app,
        "Revoked renamed-secret.txt",
        "user share revoked notice",
    )?;
    {
        let state = server.state.lock().unwrap();
        if state.shares.iter().any(|share| share.kind == "user") {
            return Err("user share still on server after revoke".to_string());
        }
        if state.shares.len() != 1 || state.shares[0].kind != "link" {
            return Err(format!(
                "unexpected shares after revoke: {}",
                state.shares.len()
            ));
        }
    }
    press(&mut app, "Copy link")?;
    wait_text(&mut app, "Link copied to clipboard", "shared link copied")?;
    if !app
        .screen()
        .clipboard()
        .is_some_and(|clipboard| clipboard.contains("#k="))
    {
        return Err(format!(
            "shared tab link clipboard mismatch: {:?}",
            app.screen().clipboard()
        ));
    }
    dialogs.push(press_label("Revoke"));
    press(&mut app, "text:Revoke")?;
    wait_text(
        &mut app,
        "Revoked renamed-secret.txt",
        "link revoked notice",
    )?;
    {
        let state = server.state.lock().unwrap();
        if !state.shares.is_empty() {
            return Err("link share still on server after revoke".to_string());
        }
    }
    dialogs.push(press_label("Remove"));
    press(&mut app, "Remove")?;
    wait_text(
        &mut app,
        "Removed TeamDocs",
        "received share removed notice",
    )?;
    wait_text(
        &mut app,
        "Nothing shared with you yet.",
        "received list empty",
    )?;

    // --- Locked state, wrong passphrase, passphrase unlock, recovery unlock ---
    press(&mut app, "label:Settings")?;
    wait_text(&mut app, "Encryption is unlocked", "settings unlocked")?;
    press(&mut app, "Forget passphrase")?;
    wait_text(
        &mut app,
        "Encryption is locked. Enter your passphrase",
        "e2ee locked in settings",
    )?;
    press(&mut app, "label:Files")?;
    press(&mut app, "Up")?;
    press(&mut app, "Up")?;
    wait_text(&mut app, "hello.txt", "root after mount")?;
    press(&mut app, "text:Vault")?;
    wait_text(&mut app, "E2EE is locked", "locked encrypted folder error")?;
    press(&mut app, "label:Settings")?;
    wait_text(&mut app, "Encryption is locked.", "settings locked again")?;
    app.type_text("text:Enter passphrase", "wrong-passphrase")?;
    press(&mut app, "Unlock")?;
    wait_text(
        &mut app,
        "wrong encryption passphrase",
        "wrong passphrase error",
    )?;
    app.type_text("text:Enter passphrase", "vault-passphrase-123")?;
    press(&mut app, "Unlock")?;
    wait_text(&mut app, "Encryption unlocked", "passphrase unlock notice")?;
    wait_text(&mut app, "Encryption is unlocked", "unlocked again")?;
    press(&mut app, "Forget passphrase")?;
    wait_text(&mut app, "Encryption is locked.", "locked before recovery")?;
    app.type_text("text:Enter recovery code", &recovery_code)?;
    press(&mut app, "Unlock with recovery code")?;
    wait_text(
        &mut app,
        "Encryption unlocked with recovery code",
        "recovery unlock notice",
    )?;
    wait_text(&mut app, "Encryption is unlocked", "unlocked with recovery")?;

    let titles = dialogs.titles();
    if !titles.iter().any(|title| title == "Rename") {
        return Err(format!("expected rename dialog: {titles:?}"));
    }
    Ok(())
}
