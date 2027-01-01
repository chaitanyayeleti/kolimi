//! Shared E2EE unlock, name coding, preview/download/upload and share-key
//! helpers. Callers own platform credential lookup and task spawning; this
//! module only talks to `ApiClient`/`kolimi-crypto`/`kolimi-sync`.

use std::path::{Path, PathBuf};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use kolimi_crypto::MasterKey;
use tokio_util::sync::CancellationToken;

use crate::api::{ApiClient, BrowseResponse, join_remote_path};
use crate::secrets::Secrets;

/// Resolved account credentials and local E2EE state directory.
#[derive(Clone)]
pub struct E2eeAccount {
    pub server: String,
    pub username: String,
    pub secrets: Secrets,
    pub local_dir: PathBuf,
    /// Session-only recovery code used when no passphrase is stored.
    pub recovery_code: Option<String>,
}

impl E2eeAccount {
    pub fn new(server: String, username: String, secrets: Secrets, local_dir: PathBuf) -> Self {
        Self {
            server,
            username,
            secrets,
            local_dir,
            recovery_code: None,
        }
    }

    /// Uses a recovery code for this account's unlock path instead of a
    /// stored passphrase (for a session-only recovery unlock).
    pub fn with_recovery_code(mut self, recovery_code: String) -> Self {
        self.recovery_code = Some(recovery_code);
        self
    }

    fn api_client(&self) -> Result<ApiClient, String> {
        ApiClient::new(&self.server, &self.username, self.secrets.sync_password())
            .map_err(|error| format!("account credentials task failed: {error}"))
    }

    /// Unlocks the account master key through the sync crate's shared E2EE
    /// path (passphrase, recovery code, PRF or enrolled device key).
    pub async fn unlock_context(&self) -> Result<E2eeContext, String> {
        let config = kolimi_sync::SyncConfig {
            server: self.server.clone(),
            username: self.username.clone(),
            password: self.secrets.sync_password().to_string(),
            token: None,
            local_dir: self.local_dir.clone(),
            e2ee: Some(kolimi_sync::E2eeOptions {
                passphrase: self
                    .secrets
                    .e2ee_passphrase
                    .clone()
                    .filter(|pass| !pass.trim().is_empty()),
                recovery_code: self.recovery_code.clone(),
                prf_secret: None,
                encrypted_roots: Vec::new(),
                mls: false,
            }),
        };
        let master = kolimi_sync::unlock_master_key(&config)
            .await
            .map_err(|error| match error {
                kolimi_sync::SyncError::Locked(message) => format!("E2EE is locked: {message}"),
                other => format!("could not unlock E2EE: {other}"),
            })?
            .ok_or_else(|| "E2EE is not configured for this account".to_string())?;
        Ok(E2eeContext {
            secrets: self.secrets.clone(),
            master,
            local_dir: self.local_dir.clone(),
        })
    }

    /// Decodes stored E2EE names in a browse response and the breadcrumb path.
    pub fn decode_browse_response(
        master: &MasterKey,
        mut response: BrowseResponse,
    ) -> (BrowseResponse, String) {
        let decoded_path = kolimi_crypto::decode_name_path(master, &response.path);
        for entry in &mut response.entries {
            let decoded = kolimi_crypto::decode_name_path(master, &entry.path);
            entry.display_path = decoded.clone();
            if let Some(name) = decoded.rsplit('/').next().filter(|name| !name.is_empty()) {
                entry.name = name.to_string();
            }
        }
        (response, decoded_path)
    }
}

/// Unlocked account key material.
pub struct E2eeContext {
    pub secrets: Secrets,
    pub master: MasterKey,
    pub local_dir: PathBuf,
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
    account: &E2eeAccount,
    folder_stored_path: String,
    names: Vec<String>,
) -> Result<Vec<String>, String> {
    let ctx = account.unlock_context().await?;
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
}

/// Wraps encrypted share metadata and file keys for a user or every member
/// of a group before the share row is created.
pub async fn prepare_encrypted_share(
    account: &E2eeAccount,
    path: String,
    is_dir: bool,
    kind: String,
    recipient: String,
) -> Result<usize, String> {
    let ctx = account.unlock_context().await?;
    let client = account.api_client()?;
    let recipients: Vec<String> = if kind == "group" {
        let encoded: String = url::form_urlencoded::byte_serialize(recipient.as_bytes()).collect();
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
            .filter(|member| member != &account.username)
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
}

/// Builds the `#k=…&l=…&n=…` fragment for an encrypted file link.
pub async fn encrypted_link_fragment(
    account: &E2eeAccount,
    path: String,
    name: String,
) -> Result<String, String> {
    let ctx = account.unlock_context().await?;
    let client = account.api_client()?;
    let query = query_path(&path, None);
    let key_response: serde_json::Value = client
        .get_json(&format!("/api/files/key?{query}"))
        .await
        .map_err(|error| format!("could not load file key: {error}"))?;
    let wrapped = STANDARD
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
    let encoded_key = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(file_key.as_bytes());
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
}

/// Downloads and decrypts an own encrypted file to `destination`; returns the
/// decoded display file name. Progress is delivered on the caller's task.
pub async fn download_encrypted_file<F>(
    account: &E2eeAccount,
    path: String,
    destination: PathBuf,
    cancel: CancellationToken,
    on_progress: F,
) -> Result<String, String>
where
    F: Fn(u64, Option<u64>),
{
    let account = account.clone();
    let (progress_tx, mut progress_rx) =
        tokio::sync::mpsc::unbounded_channel::<(u64, Option<u64>)>();
    let mut task = tokio::spawn(async move {
        if cancel.is_cancelled() {
            return Err("download cancelled".to_string());
        }
        let ctx = account.unlock_context().await?;
        let client = account.api_client()?;
        let master = &ctx.master;
        let query = url::form_urlencoded::Serializer::new(String::new())
            .append_pair("path", &path)
            .finish();
        let key_response: serde_json::Value = client
            .get_json(&format!("/api/files/key?{query}"))
            .await
            .map_err(|error| format!("could not load wrapped file key: {error}"))?;
        let wrapped = STANDARD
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
    account: &E2eeAccount,
    path: String,
) -> Result<(String, Vec<u8>), String> {
    const MAX_ENCRYPTED_PREVIEW_BYTES: u64 = 32 * 1024 * 1024;
    let ctx = account.unlock_context().await?;
    let client = account.api_client()?;
    let master = &ctx.master;
    let query = url::form_urlencoded::Serializer::new(String::new())
        .append_pair("path", &path)
        .finish();
    let key_response: serde_json::Value = client
        .get_json(&format!("/api/files/key?{query}"))
        .await
        .map_err(|error| format!("could not load wrapped file key: {error}"))?;
    let wrapped = STANDARD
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
}

/// Decodes stored E2EE names in a browse response and breadcrumb path.
pub async fn decode_browse_response(
    account: &E2eeAccount,
    response: BrowseResponse,
) -> Result<(BrowseResponse, String), String> {
    let ctx = account.unlock_context().await?;
    Ok(E2eeAccount::decode_browse_response(&ctx.master, response))
}
/// Decodes one stored path using the unlocked account master key.
pub async fn decode_path(account: &E2eeAccount, path: &str) -> Result<String, String> {
    let ctx = account.unlock_context().await?;
    Ok(kolimi_crypto::decode_name_path(&ctx.master, path))
}

/// Encrypts and uploads a local file into one of the account's own encrypted
/// folders. Progress is delivered on the caller's task.
pub async fn upload_encrypted_file<F>(
    account: &E2eeAccount,
    folder_stored_path: String,
    name: String,
    local: PathBuf,
    cancel: CancellationToken,
    on_progress: F,
) -> Result<(), String>
where
    F: Fn(u64, u64),
{
    let account = account.clone();
    let (progress_tx, mut progress_rx) = tokio::sync::mpsc::unbounded_channel::<(u64, u64)>();
    let mut task = tokio::spawn(async move {
        if cancel.is_cancelled() {
            return Err("upload cancelled".to_string());
        }
        let ctx = account.unlock_context().await?;
        let client = account.api_client()?;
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
        let target_path = join_remote_path(&folder_stored_path, &encoded_name);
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
        let wrapped_b64 = STANDARD.encode(wrapped);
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
