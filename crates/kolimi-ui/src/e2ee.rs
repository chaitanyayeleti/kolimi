//! Browser E2EE (RFC 0007): unlock the keyring and decrypt files client-side.
//!
//! The server only ever serves ciphertext chunks and wrapped keys; all
//! decryption happens here with `kolimi-crypto` compiled to wasm.

use crate::app::encode;
use base64::{
    Engine,
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
};
use kolimi_crypto::{CryptoError, FileKey, Keyring, MasterKey};
use serde_json::Value;
use wasm_bindgen::JsCast;

use crate::api;

/// Triggers a browser download of `bytes` as `name`.
pub fn save_bytes(name: &str, bytes: &[u8]) {
    let Some(document) = web_sys::window().and_then(|window| window.document()) else {
        return;
    };
    let array = js_sys::Uint8Array::from(bytes);
    let parts = js_sys::Array::new();
    parts.push(array.as_ref());
    let bag = web_sys::BlobPropertyBag::new();
    bag.set_type("application/octet-stream");
    let Ok(blob) = web_sys::Blob::new_with_u8_array_sequence_and_options(parts.as_ref(), &bag)
    else {
        return;
    };
    let Ok(url) = web_sys::Url::create_object_url_with_blob(&blob) else {
        return;
    };
    let Ok(element) = document.create_element("a") else {
        return;
    };
    let Ok(anchor) = element.dyn_into::<web_sys::HtmlAnchorElement>() else {
        return;
    };
    anchor.set_href(&url);
    anchor.set_download(name);
    if let Some(body) = document.body() {
        let _ = body.append_child(&anchor);
        anchor.click();
        let _ = body.remove_child(&anchor);
    }
    let _ = web_sys::Url::revoke_object_url(&url);
}

/// Unlocks the account's master key with a passphrase.
///
/// Argon2id runs in a Web Worker ([`derive_kek_off_thread`]) so the tab keeps
/// painting; if workers are unavailable it falls back to deriving on the
/// main thread rather than failing to unlock.
pub async fn unlock(passphrase: &str) -> Result<MasterKey, String> {
    let keyring = load_keyring().await?;
    check_keyring(&keyring)?;
    let (salt, params) = keyring
        .passphrase_params()
        .ok_or_else(|| "This keyring has no passphrase wrap".to_string())?;
    let kek = derive_kek(passphrase, &salt, &params).await?;
    let master = keyring
        .unlock_with_kek(&kek)
        .map_err(|error| unlock_error(error, "Wrong passphrase"))?;
    record_epoch(&keyring);
    Ok(master)
}

/// Derives the passphrase KEK in the KDF worker, falling back to the main
/// thread only if workers are unavailable. Both setup and rotation use this
/// so they no longer freeze the tab.
async fn derive_kek(
    passphrase: &str,
    salt: &[u8],
    params: &kolimi_crypto::Argon2Params,
) -> Result<[u8; 32], String> {
    match derive_kek_off_thread(passphrase, salt, params).await {
        Ok(kek) => Ok(kek),
        Err(_) => kolimi_crypto::kek_from_passphrase(passphrase, salt, params)
            .map_err(|_| "could not derive the key".to_string()),
    }
}

/// Derives the passphrase KEK in a module Web Worker.
///
/// The worker loads a dedicated wasm build (`kdf.js` / `kdf_bg.wasm`), so the
/// main UI's wasm instance never spends its time inside Argon2. The worker is
/// terminated after one derivation; unlocks are rare and a fresh worker
/// avoids keeping the passphrase or the 64 MiB Argon2 arena alive.
async fn derive_kek_off_thread(
    passphrase: &str,
    salt: &[u8],
    params: &kolimi_crypto::Argon2Params,
) -> Result<[u8; 32], String> {
    use wasm_bindgen::prelude::*;
    use wasm_bindgen_futures::JsFuture;

    let options = web_sys::WorkerOptions::new();
    options.set_type(web_sys::WorkerType::Module);
    let worker = web_sys::Worker::new_with_options("/app/kdf-worker.js", &options)
        .map_err(|_| "workers unavailable".to_string())?;

    let request = js_sys::Object::new();
    let set = |key: &str, value: JsValue| {
        let _ = js_sys::Reflect::set(&request, &JsValue::from_str(key), &value);
    };
    set("passphrase", JsValue::from_str(passphrase));
    set("salt", JsValue::from_str(&URL_SAFE_NO_PAD.encode(salt)));
    set("m_cost", JsValue::from_f64(f64::from(params.m_cost)));
    set("t_cost", JsValue::from_f64(f64::from(params.t_cost)));
    set("p_cost", JsValue::from_f64(f64::from(params.p_cost)));
    let request: JsValue = request.into();

    let promise = js_sys::Promise::new(&mut |resolve, reject| {
        let reject_message = reject.clone();
        let onmessage = Closure::once_into_js(move |event: web_sys::MessageEvent| {
            let data = event.data();
            match js_sys::Reflect::get(&data, &JsValue::from_str("kek")) {
                Ok(kek) if !kek.is_undefined() => {
                    let _ = resolve.call1(&JsValue::NULL, &kek);
                }
                _ => {
                    let message = js_sys::Reflect::get(&data, &JsValue::from_str("error"))
                        .ok()
                        .and_then(|value| value.as_string())
                        .unwrap_or_else(|| "key derivation failed".to_string());
                    let _ = reject_message.call1(&JsValue::NULL, &JsValue::from_str(&message));
                }
            }
        });
        worker.set_onmessage(Some(onmessage.unchecked_ref()));
        let onerror = Closure::once_into_js(move |event: web_sys::ErrorEvent| {
            let _ = reject.call1(&JsValue::NULL, &JsValue::from_str(&event.message()));
        });
        worker.set_onerror(Some(onerror.unchecked_ref()));
        let _ = worker.post_message(&request);
    });

    let value = JsFuture::from(promise)
        .await
        .map_err(|_| "key derivation failed".to_string())?;
    worker.terminate();
    let array = js_sys::Uint8Array::new(&value);
    if array.length() != 32 {
        return Err("worker returned a bad key".to_string());
    }
    let mut kek = [0u8; 32];
    array.copy_to(&mut kek);
    Ok(kek)
}

/// Unlocks the account's master key with a passkey PRF evaluation.
///
/// The keyring stores the PRF salt and credential ID (non-secret metadata
/// inside the MAC-protected wrap), so the same passkey can unlock from any
/// browser after signing in, and no plaintext key is needed at rest.
pub async fn unlock_with_passkey() -> Result<MasterKey, String> {
    let keyring = load_keyring().await?;
    check_keyring(&keyring)?;
    let (salt, credential_id) = keyring.prf_params().ok_or_else(|| {
        "Passkey unlock is not set up for this keyring. Unlock with your passphrase and enable it first."
            .to_string()
    })?;
    let ids: Vec<String> = credential_id.into_iter().collect();
    let assertion = crate::passkey::prf_assertion(&salt, &ids).await?;
    let master = keyring
        .unlock_with_prf(&assertion.output)
        .map_err(|error| unlock_error(error, "That passkey could not unlock the keyring"))?;
    record_epoch(&keyring);
    Ok(master)
}

/// Whether the account's keyring has a browser-usable passkey PRF wrap.
pub async fn passkey_unlock_available() -> Result<bool, String> {
    let response = api::get("/api/e2ee/keyring").await?;
    match response.status {
        200 => {
            let keyring_json = response.body["keyring"].as_str().unwrap_or_default();
            let keyring =
                Keyring::from_json(keyring_json).map_err(|_| "Malformed keyring".to_string())?;
            Ok(keyring.prf_params().is_some())
        }
        404 => Ok(false),
        _ => Err(response
            .error()
            .unwrap_or("Could not load the keyring")
            .to_string()),
    }
}

/// Adds a passkey-PRF wrap of the unlocked master key to the keyring.
///
/// Requires a fresh account re-authentication because changing the keyring is
/// a credential-management action. The browser evaluates the PRF extension
/// for a fresh random salt on a passkey, and only the wrapped master key and
/// public metadata (salt + credential ID) are uploaded.
pub async fn enable_passkey_unlock(
    master: &MasterKey,
    account_password: &str,
    account_code: &str,
) -> Result<(), String> {
    let reauth = api::reauth(account_password, account_code).await?;
    enable_passkey_unlock_with_token(master, &reauth).await
}

/// Adds a passkey-PRF wrap after confirming presence with another passkey
/// assertion (for passwordless accounts).
pub async fn enable_passkey_unlock_with_passkey(master: &MasterKey) -> Result<(), String> {
    let reauth = crate::passkey::reauth().await?;
    enable_passkey_unlock_with_token(master, &reauth).await
}

async fn enable_passkey_unlock_with_token(
    master: &MasterKey,
    reauth_token: &str,
) -> Result<(), String> {
    let keyring = load_keyring().await?;
    keyring
        .verify(master)
        .map_err(|_| "The keyring on the server does not match this unlocked key".to_string())?;
    let passkeys = api::get("/api/passkeys").await?;
    if passkeys.status != 200 {
        return Err(passkeys
            .error()
            .unwrap_or("could not load your passkeys")
            .to_string());
    }
    let credential_ids: Vec<String> = passkeys
        .body
        .as_array()
        .cloned()
        .unwrap_or_default()
        .iter()
        .filter_map(|passkey| passkey["credential_id"].as_str().map(str::to_string))
        .filter(|id| !id.is_empty())
        .collect();
    if credential_ids.is_empty() {
        return Err("Add a passkey before enabling passkey unlock".to_string());
    }
    let mut salt = [0u8; 32];
    getrandom::getrandom(&mut salt).map_err(|_| "could not generate a passkey salt".to_string())?;
    let assertion = crate::passkey::prf_assertion(&salt, &credential_ids).await?;
    let mut updated = keyring;
    updated
        .add_prf_with_metadata(
            master,
            &assertion.output,
            &salt,
            Some(&assertion.credential_id),
        )
        .map_err(|_| "could not wrap the key with the passkey".to_string())?;
    upload_keyring(&updated, Some(reauth_token)).await
}

/// Unlocks the account's master key with the recovery code.
pub async fn unlock_recovery(code: &str) -> Result<MasterKey, String> {
    let keyring = load_keyring().await?;
    check_keyring(&keyring)?;
    let parsed = kolimi_crypto::recovery_code_parse(code)
        .map_err(|_| "Malformed recovery code".to_string())?;
    let master = keyring
        .unlock_with_recovery(&parsed)
        .map_err(|error| unlock_error(error, "Wrong recovery code"))?;
    record_epoch(&keyring);
    Ok(master)
}

/// Maps a keyring unlock failure: an integrity failure means tampering, not a
/// wrong secret, so it must not be reported as one.
fn unlock_error(error: CryptoError, wrong: &str) -> String {
    match error {
        CryptoError::Keyring(_) => {
            "Keyring integrity check failed — refusing to unlock (tampered or spliced keyring)"
                .to_string()
        }
        _ => wrong.to_string(),
    }
}

/// localStorage key holding the highest keyring epoch this browser accepted.
const EPOCH_KEY: &str = "kolimi.keyring.epoch";

fn stored_epoch() -> u64 {
    web_sys::window()
        .and_then(|window| window.local_storage().ok().flatten())
        .and_then(|storage| storage.get_item(EPOCH_KEY).ok().flatten())
        .and_then(|value| value.parse().ok())
        .unwrap_or(0)
}

/// Refuses a keyring the server downgraded (integrity tag stripped) or rolled
/// back (older than one this browser has already accepted).
fn check_keyring(keyring: &Keyring) -> Result<(), String> {
    let seen = stored_epoch();
    if seen > 0 && keyring.mac.is_none() {
        return Err(
            "Keyring downgrade detected — the server offered a keyring without its integrity tag"
                .to_string(),
        );
    }
    if keyring.epoch < seen {
        return Err(format!(
            "Keyring rollback detected (server offered epoch {}, this browser has seen {seen})",
            keyring.epoch
        ));
    }
    Ok(())
}

/// Remembers the accepted epoch, after a successful unlock.
fn record_epoch(keyring: &Keyring) {
    if keyring.epoch <= stored_epoch() {
        return;
    }
    if let Some(storage) =
        web_sys::window().and_then(|window| window.local_storage().ok().flatten())
    {
        let _ = storage.set_item(EPOCH_KEY, &keyring.epoch.to_string());
    }
}

/// Whether the account has a keyring on the server yet (E2EE set up).
pub async fn keyring_exists() -> Result<bool, String> {
    let response = api::get("/api/e2ee/keyring").await?;
    Ok(response.status == 200)
}

/// First-time E2EE setup: generates the master key and a recovery code,
/// uploads the keyring, and publishes this user's identity. Returns the
/// recovery code to show once.
pub async fn setup(passphrase: &str) -> Result<String, String> {
    if passphrase.is_empty() {
        return Err("Enter a passphrase".to_string());
    }
    // Never replace an existing keyring: a second setup would re-wrap a
    // brand-new master key and orphan every file already encrypted.
    if keyring_exists().await? {
        return Err(
            "Encryption is already set up for this account — unlock it instead of creating a new one"
                .to_string(),
        );
    }
    let master = MasterKey::generate().map_err(|_| "could not generate the key".to_string())?;
    let recovery = kolimi_crypto::generate_recovery_code()
        .map_err(|_| "could not generate the recovery code".to_string())?;
    let params = kolimi_crypto::Argon2Params::default();
    let salt = Keyring::generate_salt().map_err(|_| "could not generate a salt".to_string())?;
    let kek = derive_kek(passphrase, &salt, &params).await?;
    let keyring = Keyring::create_with_kek(&master, &kek, &salt, &params, &recovery)
        .map_err(|_| "could not create the keyring".to_string())?;
    upload_keyring(&keyring, None).await?;
    let identity = kolimi_crypto::Identity::generate()
        .map_err(|_| "could not generate the identity".to_string())?;
    let wrapped = master
        .wrap_identity(&identity)
        .map_err(|_| "could not wrap the identity".to_string())?;
    let response = api::send_json(
        "PUT",
        "/api/e2ee/identity",
        &serde_json::json!({
            "public_key": STANDARD.encode(identity.public_key()),
            "wrapped_private": STANDARD.encode(&wrapped),
        }),
    )
    .await?;
    if response.status != 204 {
        return Err(format!(
            "could not publish the identity (HTTP {})",
            response.status
        ));
    }
    Ok(kolimi_crypto::recovery_code_display(&recovery))
}

/// The keyring epoch currently on the server (`None` = no keyring yet).
async fn current_keyring_epoch() -> Result<Option<u64>, String> {
    let response = api::get("/api/e2ee/keyring").await?;
    match response.status {
        200 => Ok(Some(response.body["epoch"].as_u64().unwrap_or(0))),
        404 => Ok(None),
        _ => Err(response
            .error()
            .unwrap_or("could not read the keyring epoch")
            .to_string()),
    }
}

/// Stores a new or updated keyring on the server.
///
/// A replacement needs a re-authentication token; the first setup does not,
/// because there is nothing to overwrite yet.
async fn upload_keyring(keyring: &Keyring, reauth_token: Option<&str>) -> Result<(), String> {
    let current = current_keyring_epoch().await?;
    if current.is_some() && reauth_token.is_none() {
        return Err("Confirm your account password before changing encryption".to_string());
    }
    let json = keyring
        .to_json()
        .map_err(|_| "could not serialize the keyring".to_string())?;
    let mut headers = vec![("Content-Type", "application/json")];
    if let Some(token) = reauth_token {
        headers.push(("x-reauth-token", token));
    }
    // No `if_epoch` on create: the server rejects a create over an existing
    // keyring, so two first-time setups cannot overwrite each other.
    let url = match current {
        Some(epoch) => format!("/api/e2ee/keyring?if_epoch={epoch}"),
        None => "/api/e2ee/keyring".to_string(),
    };
    let response = api::dav("PUT", &url, Some(json.into_bytes()), &headers).await?;
    if response.status != 204 {
        return Err(format!(
            "could not upload the keyring (HTTP {})",
            response.status
        ));
    }
    record_epoch(keyring);
    Ok(())
}

/// Re-wraps the unlocked master key under a new passphrase.
///
/// Only the passphrase wrap changes: the master key, every file key, the
/// recovery phrase and device wraps are untouched, so nothing is re-uploaded
/// and other devices keep working. We verify the keyring's integrity tag
/// against the unlocked key first, so a server cannot feed us a spliced
/// keyring to re-wrap.
pub async fn change_passphrase(
    master: &MasterKey,
    new_passphrase: &str,
    account_password: &str,
    account_code: &str,
) -> Result<(), String> {
    if new_passphrase.is_empty() {
        return Err("Enter a new passphrase".to_string());
    }
    let reauth_token = api::reauth(account_password, account_code).await?;
    let mut keyring = load_keyring().await?;
    keyring
        .verify(master)
        .map_err(|_| "The keyring on the server does not match this unlocked key".to_string())?;
    let params = kolimi_crypto::Argon2Params::default();
    let salt = Keyring::generate_salt().map_err(|_| "could not generate a salt".to_string())?;
    let kek = derive_kek(new_passphrase, &salt, &params).await?;
    keyring
        .add_passphrase_with_kek(master, &kek, &salt, &params)
        .map_err(|_| "could not wrap the key with the new passphrase".to_string())?;
    upload_keyring(&keyring, Some(&reauth_token)).await
}

/// A plaintext file that still needs encrypting before its folder can be
/// declared encrypted.
pub struct ReencryptFile {
    pub path: String,
    /// Content id at listing time, used as an optimistic-concurrency guard so
    /// a file edited mid-run is not silently overwritten.
    pub content_id: Option<String>,
}

/// Renames items inside encrypted folders whose names are still readable.
///
/// Files keep their content; only the server-side names change. Plaintext
/// files (no wrapped key) are skipped: renaming them would hide the name
/// without encrypting the bytes, so encrypt those first. The walk renames
/// parents before children and tracks the new paths as it goes, making an
/// interrupted run safe to repeat.
pub async fn migrate_names(master: &MasterKey) -> Result<usize, String> {
    let mut entries = Vec::new();
    let mut after = 0i64;
    loop {
        let response = api::get(&format!("/api/sync/tree?after_id={after}&limit=1000")).await?;
        if response.status != 200 {
            return Err(response
                .error()
                .unwrap_or("could not list the tree")
                .to_string());
        }
        entries.extend(
            response.body["entries"]
                .as_array()
                .cloned()
                .unwrap_or_default(),
        );
        if !response.body["has_more"].as_bool().unwrap_or(false) {
            break;
        }
        let last = response.body["last_id"].as_i64().unwrap_or(after);
        if last <= after {
            break;
        }
        after = last;
    }

    let flagged: Vec<String> = entries
        .iter()
        .filter(|entry| {
            entry["kind"].as_str() == Some("dir") && entry["encrypted"].as_bool() == Some(true)
        })
        .filter_map(|entry| entry["path"].as_str().map(str::to_string))
        .collect();
    // The outermost flagged folders are the visible roots; their own names
    // stay readable (e.g. "Vault"). Everything below them is migrated.
    let roots: Vec<&String> = flagged
        .iter()
        .filter(|path| {
            !flagged
                .iter()
                .any(|other| other != *path && is_under(path, other))
        })
        .collect();
    if roots.is_empty() {
        return Ok(0);
    }

    let mut nodes: Vec<(String, bool, bool)> = entries
        .iter()
        .filter_map(|entry| {
            let path = entry["path"].as_str()?;
            if !roots.iter().any(|root| is_under(path, root)) {
                return None;
            }
            Some((
                path.to_string(),
                entry["kind"].as_str() == Some("dir"),
                entry["encrypted"].as_bool().unwrap_or(false),
            ))
        })
        .collect();
    nodes.sort_by_key(|(path, _, _)| path.split('/').filter(|part| !part.is_empty()).count());

    let mut renamed = 0usize;
    let mut mapping = std::collections::HashMap::<String, String>::new();
    for (old_path, is_dir, has_key) in nodes {
        let (old_parent, name) = old_path
            .rsplit_once('/')
            .map(|(parent, name)| (parent.to_string(), name.to_string()))
            .unwrap_or_else(|| (String::new(), old_path.clone()));
        let parent = mapping.get(&old_parent).cloned().unwrap_or(old_parent);
        if kolimi_crypto::is_encoded_name(&name) {
            mapping.insert(old_path, format!("{parent}/{name}"));
            continue;
        }
        if !is_dir && !has_key {
            // Content is still plaintext; encrypt it before hiding its name.
            continue;
        }
        let parent_plaintext = decode_display_path(Some(master), &parent);
        let encoded = encode_component(master, &parent_plaintext, &name)?;
        let new_path = format!("{parent}/{encoded}");
        move_file(&format!("{parent}/{name}"), &new_path).await?;
        mapping.insert(old_path, new_path);
        renamed += 1;
    }
    Ok(renamed)
}

/// Every plaintext file below `path`, from the server's tree snapshot.
///
/// `encrypted` in the tree is true when a file has a wrapped key (or lives
/// in an encrypted folder), so this is exactly the set that still needs
/// client-side encryption before a folder can be declared encrypted.
pub async fn plaintext_files_under(path: &str) -> Result<Vec<ReencryptFile>, String> {
    let mut files = Vec::new();
    let mut after = 0i64;
    loop {
        let response = api::get(&format!("/api/sync/tree?after_id={after}&limit=1000")).await?;
        if response.status != 200 {
            return Err(response
                .error()
                .unwrap_or("could not list the folder")
                .to_string());
        }
        let entries = response.body["entries"]
            .as_array()
            .cloned()
            .unwrap_or_default();
        for entry in &entries {
            let entry_path = entry["path"].as_str().unwrap_or_default();
            let is_file = entry["kind"].as_str() == Some("file");
            // Missing `encrypted` means "unknown": treat it as encrypted so
            // we never upload plaintext over ciphertext.
            let encrypted = entry["encrypted"].as_bool().unwrap_or(true);
            if is_file && !encrypted && is_under(entry_path, path) {
                files.push(ReencryptFile {
                    path: entry_path.to_string(),
                    content_id: entry["content_id"].as_str().map(str::to_string),
                });
            }
        }
        if !response.body["has_more"].as_bool().unwrap_or(false) {
            break;
        }
        let last = response.body["last_id"].as_i64().unwrap_or(after);
        if last <= after {
            break;
        }
        after = last;
    }
    files.sort_by(|a, b| a.path.cmp(&b.path));
    Ok(files)
}

/// Whether `child` is inside the folder `parent` (not the folder itself).
fn is_under(child: &str, parent: &str) -> bool {
    if parent == "/" {
        return child.starts_with('/') && child != "/";
    }
    child
        .strip_prefix(parent)
        .is_some_and(|rest| rest.starts_with('/'))
}

/// Loads the account's keyring from the server.
async fn load_keyring() -> Result<Keyring, String> {
    let response = api::get("/api/e2ee/keyring").await?;
    match response.status {
        200 => {}
        404 => {
            return Err(
                "No E2EE keyring on the server — set up E2EE with the sync client first."
                    .to_string(),
            );
        }
        _ => {
            return Err(response
                .error()
                .unwrap_or("Could not load the keyring")
                .to_string());
        }
    }
    let keyring_json = response.body["keyring"].as_str().unwrap_or_default();
    Keyring::from_json(keyring_json).map_err(|_| "Malformed keyring".to_string())
}

/// The raw file key and the ciphertext chunk lengths of an encrypted file.
/// Used to build a public-link fragment (`#k=…&l=…`).
pub async fn file_key_and_lengths(
    master: &MasterKey,
    path: &str,
) -> Result<([u8; 32], Vec<u32>), String> {
    let (file_key, manifest) = load_file(master, path).await?;
    let lengths = manifest["chunks"]
        .as_array()
        .map(|chunks| {
            chunks
                .iter()
                .map(|chunk| chunk["len"].as_u64().unwrap_or(0) as u32)
                .collect()
        })
        .unwrap_or_default();
    Ok((*file_key.as_bytes(), lengths))
}

/// One received encrypted share: its stored mount prefix, wrapped display
/// name, and (for folders) the key that decodes its children.
#[derive(Clone, PartialEq)]
pub struct ShareDisplay {
    /// `/Shared with me/<stored mount name>`
    pub prefix: String,
    /// The owner's plaintext name for the mount.
    pub name: String,
    /// Key for the mount's children; `None` for a shared file.
    pub key: Option<[u8; 32]>,
}

/// A bare name with no path context (legacy fallback). Prefer
/// [`display_name_of`] when a path is available.
pub fn decode_display_name(master: Option<&MasterKey>, name: &str) -> String {
    if let Some(master) = master {
        if let Some(decoded) = kolimi_crypto::NameKey::root(master).decode(name) {
            return decoded;
        }
        if let Some(decoded) = kolimi_crypto::decode_name_path(master, name)
            .rsplit('/')
            .next()
            .filter(|decoded| !decoded.is_empty())
            && decoded != name
        {
            return decoded.to_string();
        }
        return name.to_string();
    }
    if kolimi_crypto::is_encoded_name(name) {
        "Encrypted item".to_string()
    } else {
        name.to_string()
    }
}

/// Decodes a stored path for display. Navigation must keep using the stored,
/// encoded path.
pub fn decode_display_path(master: Option<&MasterKey>, path: &str) -> String {
    match master {
        Some(master) => kolimi_crypto::decode_name_path(master, path),
        None => path
            .split('/')
            .map(|segment| {
                if kolimi_crypto::is_encoded_name(segment) {
                    "Encrypted item"
                } else {
                    segment
                }
            })
            .collect::<Vec<_>>()
            .join("/"),
    }
}

/// The display name of a node, using its full stored path for key context.
pub fn display_name_of(master: Option<&MasterKey>, path: &str) -> String {
    decode_display_path(master, path)
        .rsplit('/')
        .next()
        .unwrap_or_default()
        .to_string()
}

/// Decodes a path that may live below a received encrypted share.
///
/// The mount segment itself uses the name wrapped for this recipient; the
/// rest is decoded with the folder key from the same envelope. Plaintext
/// mounts pass through the normal per-folder decoder.
pub fn decode_display_path_with_shares(
    master: Option<&MasterKey>,
    path: &str,
    shares: &[ShareDisplay],
) -> String {
    let Some(master) = master else {
        return decode_display_path(None, path);
    };
    for share in shares {
        let Some(rest) = path.strip_prefix(&share.prefix) else {
            continue;
        };
        if !rest.is_empty() && !rest.starts_with('/') {
            continue;
        }
        // Keep the "Shared with me" segment so breadcrumb labels stay
        // aligned with the stored path's segment count.
        let parent = share
            .prefix
            .rsplit_once('/')
            .map(|(parent, _)| parent.trim_start_matches('/').to_string())
            .unwrap_or_default();
        let mut out = vec![parent, share.name.clone()];
        let mut key = share.key.map(kolimi_crypto::NameKey::from_bytes);
        for segment in rest.split('/').filter(|segment| !segment.is_empty()) {
            let decoded = key.as_ref().and_then(|key| key.decode(segment));
            match decoded {
                Some(name) => {
                    if let Some(current) = key.as_ref() {
                        key = current.child(&name).ok();
                    }
                    out.push(name);
                }
                None => {
                    out.push(segment.to_string());
                    if let Some(current) = key.as_ref() {
                        key = current.child(segment).ok();
                    }
                }
            }
        }
        let decoded = out.join("/");
        return if path.starts_with('/') {
            format!("/{decoded}")
        } else {
            decoded
        };
    }
    // Legacy root-level encrypted names still carry the root-key fallback.
    decode_display_path(Some(master), path)
}

/// The display name of a node, honouring received-share name keys.
pub fn display_name_with_shares(
    master: Option<&MasterKey>,
    path: &str,
    shares: &[ShareDisplay],
) -> String {
    decode_display_path_with_shares(master, path, shares)
        .rsplit('/')
        .next()
        .unwrap_or_default()
        .to_string()
}

/// Encodes one name under the plaintext path of its parent folder.
pub fn encode_component(
    master: &MasterKey,
    parent_plaintext: &str,
    name: &str,
) -> Result<String, String> {
    let key = kolimi_crypto::name_key_for_path(master, parent_plaintext)
        .map_err(|_| "could not derive the folder name key".to_string())?;
    key.encode(name)
        .map_err(|_| "could not encrypt the file name".to_string())
}

/// Decrypts an encrypted file, returning its name and plaintext bytes.
pub async fn decrypt_file(master: &MasterKey, path: &str) -> Result<(String, Vec<u8>), String> {
    let (file_key, manifest) = load_file(master, path).await?;
    let name = display_name_of(Some(master), path);
    let Some(chunks) = manifest["chunks"].as_array() else {
        return Ok((name, Vec::new()));
    };
    let mut out = Vec::new();
    for chunk in chunks {
        let hash = chunk["hash"].as_str().unwrap_or_default();
        let ciphertext =
            api::get_bytes(&format!("/api/chunks/{hash}?path={}", encode(path))).await?;
        let plaintext = file_key
            .decrypt_chunk(&ciphertext)
            .map_err(|_| "Decryption failed (wrong key or corrupt data)".to_string())?;
        out.extend_from_slice(plaintext.as_slice());
    }
    let out = kolimi_crypto::unpad_file(&out)
        .map_err(|_| "Decryption failed (corrupt padding)".to_string())?;
    Ok((name, out))
}

/// Decrypts a public-link ciphertext blob given the raw file key and the
/// chunk lengths from the URL fragment (`#k=…&l=…`).
pub fn decrypt_public(
    key: &[u8; 32],
    lengths: &[u32],
    ciphertext: &[u8],
) -> Result<Vec<u8>, String> {
    let file_key = FileKey::from_bytes(*key);
    let mut out = Vec::new();
    let mut offset = 0usize;
    for &length in lengths {
        let end = offset + length as usize;
        if end > ciphertext.len() {
            return Err("Truncated ciphertext".to_string());
        }
        let plaintext = file_key
            .decrypt_chunk(&ciphertext[offset..end])
            .map_err(|_| "Decryption failed (wrong key or corrupt data)".to_string())?;
        out.extend_from_slice(plaintext.as_slice());
        offset = end;
    }
    kolimi_crypto::unpad_file(&out).map_err(|_| "Decryption failed (corrupt padding)".to_string())
}

/// Fetches an encrypted file's wrapped key (unwrapped) and its manifest.
async fn load_file(master: &MasterKey, path: &str) -> Result<(FileKey, Value), String> {
    let key_response = api::get(&format!("/api/files/key?path={}", encode(path))).await?;
    if key_response.status != 200 {
        return Err(key_response
            .error()
            .unwrap_or("This file has no key")
            .to_string());
    }
    let wrapped = STANDARD
        .decode(
            key_response.body["wrapped_key"]
                .as_str()
                .unwrap_or_default(),
        )
        .map_err(|_| "Malformed wrapped key".to_string())?;
    let file_key = match master.unwrap_file_key(&wrapped) {
        Ok(key) => key,
        Err(_) => {
            // A write recipient created this file; their node key is not
            // wrapped for us, but the MLS keyring is.
            let Some(key) = crate::mls::owned_file_key(master, path).await? else {
                return Err("Could not unwrap the file key".to_string());
            };
            FileKey::from_bytes(key)
        }
    };

    let manifest = api::get(&format!("/api/files/manifest?path={}", encode(path))).await?;
    if manifest.status != 200 {
        return Err("Could not load the file manifest".to_string());
    }
    Ok((file_key, manifest.body))
}

/// The account's pending device enrollments (RFC 0008).
pub async fn pending_enrollments() -> Result<Vec<Value>, String> {
    let response = api::get("/api/e2ee/enrollments").await?;
    if response.status != 200 {
        return Err(response
            .error()
            .unwrap_or("could not load enrollments")
            .to_string());
    }
    Ok(response.body["enrollments"]
        .as_array()
        .cloned()
        .unwrap_or_default())
}

/// The account's registered devices.
pub async fn devices() -> Result<Vec<Value>, String> {
    let response = api::get("/api/e2ee/devices").await?;
    if response.status != 200 {
        return Err(response
            .error()
            .unwrap_or("could not load devices")
            .to_string());
    }
    Ok(response.body["devices"]
        .as_array()
        .cloned()
        .unwrap_or_default())
}

/// Revokes a device record.
pub async fn revoke_device(id: i64) -> Result<(), String> {
    let response = api::delete(&format!("/api/e2ee/devices/{id}")).await?;
    if response.status == 204 {
        Ok(())
    } else {
        Err(response
            .error()
            .unwrap_or("could not revoke the device")
            .to_string())
    }
}

/// Approves a pending enrollment by wrapping the master key for its device.
///
/// `expected_code` is the code shown on the new device when the approver
/// wants verification: it commits to the device's public key, so a server
/// that substituted the key produces a mismatch and the approval is refused.
/// `None` skips the comparison (one-click, trust-on-first-use): convenient
/// on a server you operate yourself, weaker against a malicious server.
pub async fn approve_enrollment(
    id: i64,
    device_public_key_b64: &str,
    expected_code: Option<&str>,
    master: &MasterKey,
) -> Result<(), String> {
    let public = decode_public(device_public_key_b64)?;
    if let Some(expected) = expected_code {
        let code = kolimi_crypto::enrollment_code(&public, id);
        if kolimi_crypto::normalize_code(&code) != kolimi_crypto::normalize_code(expected) {
            return Err(format!(
                "Code mismatch: the server offered key {}, which does not match the code shown on the \
                 new device. Refusing to approve.",
                kolimi_crypto::fingerprint(&public)
            ));
        }
    }
    let wrapped = kolimi_crypto::wrap_secret_for(&public, master.as_bytes())
        .map_err(|_| "could not wrap the master key".to_string())?;
    let response = api::send_json(
        "POST",
        &format!("/api/e2ee/enrollments/{id}/approve"),
        &serde_json::json!({ "wrapped_master_key": STANDARD.encode(&wrapped) }),
    )
    .await?;
    if response.status == 204 {
        Ok(())
    } else {
        Err(response
            .error()
            .unwrap_or("could not approve the enrollment")
            .to_string())
    }
}

/// Starts enrolling this browser as a new device: generates a device key,
/// creates the enrollment, and returns its id, the device secret to poll with
/// (kept in memory only), and the approval code to show for comparison.
pub async fn start_enrollment(name: &str) -> Result<(i64, [u8; 32], String), String> {
    let device = kolimi_crypto::Identity::generate()
        .map_err(|_| "could not generate a device key".to_string())?;
    let public = device.public_key();
    let response = api::send_json(
        "POST",
        "/api/e2ee/enrollments",
        &serde_json::json!({
            "device_name": name,
            "device_public_key": STANDARD.encode(public),
        }),
    )
    .await?;
    if response.status != 200 {
        return Err(response
            .error()
            .unwrap_or("could not start the enrollment")
            .to_string());
    }
    let id = response.body["id"]
        .as_i64()
        .ok_or("malformed enrollment response")?;
    Ok((
        id,
        device.private_bytes(),
        kolimi_crypto::enrollment_code(&public, id),
    ))
}

/// The approval code for a pending enrollment (shown on both devices).
pub fn device_code(device_public_key_b64: &str, id: i64) -> String {
    decode_public(device_public_key_b64)
        .map(|key| kolimi_crypto::enrollment_code(&key, id))
        .unwrap_or_default()
}

/// The fingerprint of a device or recipient public key.
pub fn key_fingerprint(public_key_b64: &str) -> String {
    decode_public(public_key_b64)
        .map(|key| kolimi_crypto::fingerprint(&key))
        .unwrap_or_default()
}

fn decode_public(public_key_b64: &str) -> Result<[u8; 32], String> {
    STANDARD
        .decode(public_key_b64)
        .map_err(|_| "malformed device key".to_string())?
        .try_into()
        .map_err(|_| "device key must be 32 bytes".to_string())
}

/// Polls an enrollment once; returns the unlocked master key once approved.
pub async fn poll_enrollment(id: i64, secret: &[u8; 32]) -> Result<Option<MasterKey>, String> {
    let response = api::get(&format!("/api/e2ee/enrollments/{id}")).await?;
    if response.status != 200 {
        return Err(response
            .error()
            .unwrap_or("could not poll the enrollment")
            .to_string());
    }
    if response.body["approved"].as_bool() != Some(true) {
        return Ok(None);
    }
    let wrapped = STANDARD
        .decode(
            response.body["wrapped_master_key"]
                .as_str()
                .unwrap_or_default(),
        )
        .map_err(|_| "malformed wrapped key".to_string())?;
    let umk = kolimi_crypto::unwrap_secret(secret, &wrapped)
        .map_err(|_| "could not unwrap the master key".to_string())?;
    Ok(Some(MasterKey::from_bytes(umk)))
}

/// sessionStorage key holding the unlocked master key (base64) for the
/// lifetime of the tab. This is what "remember me" means in the browser:
/// a reload keeps you unlocked, closing the tab (or Lock / sign out)
/// forgets the key. sessionStorage is origin-scoped and never leaves the
/// browser, so the server still never sees key material.
const SESSION_MASTER_KEY: &str = "kolimi.session.master";

/// Remembers an unlocked master key for this tab session.
pub fn remember_master(master: &MasterKey) {
    if let Some(storage) =
        web_sys::window().and_then(|window| window.session_storage().ok().flatten())
    {
        let _ = storage.set_item(SESSION_MASTER_KEY, &STANDARD.encode(master.as_bytes()));
    }
}

/// Forgets the tab-session master key (Lock, sign out, expired session).
pub fn forget_master() {
    if let Some(storage) =
        web_sys::window().and_then(|window| window.session_storage().ok().flatten())
    {
        let _ = storage.remove_item(SESSION_MASTER_KEY);
    }
}

/// Restores the tab-session master key after a reload, if the tab is still
/// the one that unlocked.
pub fn recalled_master() -> Option<MasterKey> {
    let bytes = web_sys::window()?
        .session_storage()
        .ok()??
        .get_item(SESSION_MASTER_KEY)
        .ok()??;
    let raw: [u8; 32] = STANDARD.decode(&bytes).ok()?.try_into().ok()?;
    Some(MasterKey::from_bytes(raw))
}

/// Renders `data` as an inline SVG QR code (empty string on failure).
pub fn qr_svg(data: &str) -> String {
    match qrcode::QrCode::new(data.as_bytes()) {
        Ok(code) => code.render::<qrcode::render::svg::Color>().build(),
        Err(_) => String::new(),
    }
}

/// Metadata for one node: kind and encryption state.
pub async fn file_info(path: &str) -> Result<Value, String> {
    let response = api::get(&format!("/api/files/info?path={}", encode(path))).await?;
    if response.status == 200 {
        Ok(response.body)
    } else {
        Err(response
            .error()
            .unwrap_or("Could not load file info")
            .to_string())
    }
}

/// Metadata-only rename/move. Works for encrypted files too (moving
/// ciphertext pointers never exposes plaintext to the server).
pub async fn move_file(from: &str, to: &str) -> Result<(), String> {
    let response = api::send_json(
        "POST",
        "/api/files/move",
        &serde_json::json!({ "from": from, "to": to }),
    )
    .await?;
    match response.status {
        200 => Ok(()),
        404 => Err("That file no longer exists.".to_string()),
        409 => Err("A file with that name already exists.".to_string()),
        _ => Err(response
            .error()
            .unwrap_or("Could not move the file")
            .to_string()),
    }
}

/// Uploads `data` as a new encrypted file at `path` (parent must exist):
/// chunks are encrypted client-side, uploaded, committed, and the wrapped
/// file key is stored — mirroring the sync client.
pub async fn upload_encrypted(master: &MasterKey, path: &str, data: &[u8]) -> Result<(), String> {
    upload_encrypted_versioned(master, path, data, None).await
}

/// Like [`upload_encrypted`], but refuses to overwrite a file whose
/// `content_id` changed since the caller read it (`if_content_id` guard).
pub async fn upload_encrypted_versioned(
    master: &MasterKey,
    path: &str,
    data: &[u8],
    if_content_id: Option<&str>,
) -> Result<(), String> {
    let existing = crate::mls::owned_file_key(master, path).await?;
    let file_key = match existing {
        Some(key) => FileKey::from_bytes(key),
        None => FileKey::generate().map_err(|_| "could not generate the file key".to_string())?,
    };
    // Hide the exact length: header + zero padding up to a coarse bucket
    // before encryption. The server only learns the bucket.
    let padded = kolimi_crypto::pad_file(data);
    let mut chunks = Vec::new();
    let mut total = 0u64;
    for chunk in kolimi_chunk::chunker::split(&padded) {
        let ciphertext = file_key
            .encrypt_chunk(chunk.data)
            .map_err(|_| "could not encrypt the file".to_string())?;
        total += ciphertext.len() as u64;
        let hash = kolimi_chunk::Hash::of(&ciphertext);
        chunks.push(kolimi_chunk::ChunkRef {
            hash,
            len: ciphertext.len() as u32,
        });
        let url = format!("/api/chunks/{}", hash.to_hex());
        let response = api::put_bytes(&url, &ciphertext).await?;
        if response.status != 201 && response.status != 204 {
            return Err(response
                .error()
                .unwrap_or("could not upload the file")
                .to_string());
        }
    }
    let wrapped = master
        .wrap_file_key(&file_key)
        .map_err(|_| "could not wrap the file key".to_string())?;
    // One request: manifest + wrapped key. The server refuses ciphertext
    // into an encrypted folder without the key, and a crash can't leave a
    // half-written file behind.
    let mut manifest = serde_json::to_value(&kolimi_chunk::Manifest {
        version: kolimi_chunk::Manifest::VERSION,
        size: total,
        chunks,
    })
    .map_err(|_| "could not build the file manifest".to_string())?;
    manifest["wrapped_key"] = serde_json::json!(STANDARD.encode(&wrapped));
    let mut url = format!("/api/files?path={}", encode(path));
    if let Some(content_id) = if_content_id {
        url.push_str(&format!("&if_content_id={}", encode(content_id)));
    }
    let response = api::send_json("PUT", &url, &manifest).await?;
    match response.status {
        200 => {
            crate::mls::record_owned_file_key(master, path, file_key.as_bytes()).await?;
            Ok(())
        }
        409 => Err(
            "the file changed on the server since it was read — refresh and try again".to_string(),
        ),
        _ => Err(response
            .error()
            .unwrap_or("could not save the file")
            .to_string()),
    }
}

/// The caller's X25519 identity, unwrapped with the master key.
pub(crate) async fn own_identity(master: &MasterKey) -> Result<kolimi_crypto::Identity, String> {
    let response = api::get("/api/e2ee/identity").await?;
    if response.status != 200 {
        return Err("No E2EE identity on this account yet.".to_string());
    }
    let wrapped = STANDARD
        .decode(
            response.body["wrapped_private"]
                .as_str()
                .unwrap_or_default(),
        )
        .map_err(|_| "Malformed identity".to_string())?;
    master
        .unwrap_identity(&wrapped)
        .map_err(|_| "Could not unwrap the identity".to_string())
}

/// Decrypts a file shared with the caller (`/Shared with me/...`): unwraps
/// the recipient share key with the caller's identity instead of the master
/// key, then decrypts the chunks.
pub async fn decrypt_shared_file(
    master: &MasterKey,
    server_path: &str,
    display_name: &str,
) -> Result<(String, Vec<u8>), String> {
    let identity = own_identity(master).await?;
    let response = api::get(&format!("/api/e2ee/share-key?path={}", encode(server_path))).await?;
    if response.status != 200 {
        return Err(response
            .error()
            .unwrap_or("No share key for this file — ask the owner to re-share it")
            .to_string());
    }
    let wrapped = STANDARD
        .decode(response.body["wrapped_key"].as_str().unwrap_or_default())
        .map_err(|_| "Malformed share key".to_string())?;
    // Share keys are file-key wraps (SHARE_AAD), not device-enrollment
    // wraps; unwrap with the identity's file-key method.
    let file_key = identity
        .unwrap_file_key(&wrapped)
        .map_err(|_| "Could not unwrap the share key".to_string())?;
    let name = display_name.to_string();
    let manifest = api::get(&format!("/api/files/manifest?path={}", encode(server_path))).await?;
    if manifest.status != 200 {
        return Err("Could not load the file manifest".to_string());
    }
    decrypt_manifest(&file_key, server_path, &manifest.body, &name).await
}

/// Shared chunk-decryption core for owned and shared files.
pub(crate) async fn decrypt_manifest(
    file_key: &FileKey,
    path: &str,
    manifest: &Value,
    name: &str,
) -> Result<(String, Vec<u8>), String> {
    let Some(chunks) = manifest["chunks"].as_array() else {
        return Ok((name.to_string(), Vec::new()));
    };
    let mut out = Vec::new();
    for chunk in chunks {
        let hash = chunk["hash"].as_str().unwrap_or_default();
        let ciphertext =
            api::get_bytes(&format!("/api/chunks/{hash}?path={}", encode(path))).await?;
        let plaintext = file_key
            .decrypt_chunk(&ciphertext)
            .map_err(|_| "Decryption failed (wrong key or corrupt data)".to_string())?;
        out.extend_from_slice(plaintext.as_slice());
    }
    let out = kolimi_crypto::unpad_file(&out)
        .map_err(|_| "Decryption failed (corrupt padding)".to_string())?;
    Ok((name.to_string(), out))
}

/// Decrypts a file to an in-memory blob URL for image preview (lightbox).
/// The caller should revoke the URL when done.
pub fn blob_url(name: &str, bytes: &[u8]) -> String {
    let array = js_sys::Uint8Array::from(bytes);
    let parts = js_sys::Array::new();
    parts.push(array.as_ref());
    let lower = name.to_ascii_lowercase();
    let mime = if lower.ends_with(".png") {
        "image/png"
    } else if lower.ends_with(".gif") {
        "image/gif"
    } else if lower.ends_with(".bmp") {
        "image/bmp"
    } else {
        "image/jpeg"
    };
    let bag = web_sys::BlobPropertyBag::new();
    bag.set_type(mime);
    let Ok(blob) = web_sys::Blob::new_with_u8_array_sequence_and_options(parts.as_ref(), &bag)
    else {
        return String::new();
    };
    web_sys::Url::create_object_url_with_blob(&blob).unwrap_or_default()
}

/// A recipient's published X25519 public key.
async fn recipient_public(username: &str) -> Result<[u8; 32], String> {
    let response = api::get(&format!("/api/e2ee/identity/{}", encode(username))).await?;
    if response.status != 200 {
        return Err(format!("{username} has not set up encryption yet."));
    }
    STANDARD
        .decode(response.body["public_key"].as_str().unwrap_or_default())
        .map_err(|_| "Malformed public key".to_string())?
        .try_into()
        .map_err(|_| "Malformed public key".to_string())
}

/// Wraps the file key of an encrypted file (or every encrypted file under
/// an encrypted directory) for one recipient and stores it. Plaintext
/// paths are a no-op. Returns the number of keys wrapped.
pub async fn share_encrypted_with(
    master: &MasterKey,
    path: &str,
    username: &str,
) -> Result<usize, String> {
    let info = file_info(path).await?;
    let is_dir = info["kind"].as_str() == Some("dir");
    let encrypted = info["encrypted"].as_bool() == Some(true);
    // The recipient needs the plaintext mount name (and, for a folder, the
    // per-folder name key) before file keys are useful. This is the piece
    // that used to leave `Shared with me` showing `k1_…`.
    if encrypted {
        share_name_with(master, path, is_dir, username).await?;
    }
    if is_dir {
        share_encrypted_dir(master, path, username).await
    } else if encrypted {
        let wrapped = wrap_share_key(master, path, username).await?;
        put_share_key(path, username, &wrapped).await?;
        Ok(1)
    } else {
        Ok(0)
    }
}

/// The opaque payload wrapped for one recipient of an encrypted share.
#[derive(serde::Serialize, serde::Deserialize)]
struct ShareNamePayload {
    v: u8,
    name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    key: Option<String>,
}

/// Wraps a share's display name (and a folder's name key) for one recipient.
pub async fn share_name_with(
    master: &MasterKey,
    path: &str,
    is_dir: bool,
    username: &str,
) -> Result<(), String> {
    let plaintext = decode_display_path(Some(master), path);
    let name = plaintext
        .rsplit('/')
        .next()
        .filter(|name| !name.is_empty())
        .ok_or_else(|| "could not determine the share name".to_string())?
        .to_string();
    let key = if is_dir {
        Some(
            STANDARD.encode(
                kolimi_crypto::name_key_for_path(master, &plaintext)
                    .map_err(|_| "could not derive the folder name key".to_string())?
                    .to_bytes(),
            ),
        )
    } else {
        None
    };
    let payload = serde_json::to_vec(&ShareNamePayload { v: 1, name, key })
        .map_err(|_| "could not encode the share name".to_string())?;
    let public = recipient_public(username).await?;
    let wrapped = kolimi_crypto::wrap_share_metadata_for(&public, &payload)
        .map_err(|_| format!("could not wrap the name for {username}"))?;
    let response = api::put_bytes(
        &format!(
            "/api/e2ee/share-name?path={}&recipient={}",
            encode(path),
            encode(username)
        ),
        &wrapped,
    )
    .await?;
    if response.status == 204 {
        Ok(())
    } else {
        Err(response
            .error()
            .unwrap_or("could not store the share name")
            .to_string())
    }
}

/// Unwraps a received share name and, for a folder, its name key.
pub async fn unwrap_share_name(
    master: &MasterKey,
    wrapped_b64: &str,
) -> Result<(String, Option<[u8; 32]>), String> {
    let identity = own_identity(master).await?;
    let wrapped = STANDARD
        .decode(wrapped_b64)
        .map_err(|_| "Malformed share name".to_string())?;
    let bytes = kolimi_crypto::unwrap_share_metadata(&identity.private_bytes(), &wrapped)
        .map_err(|_| "Could not unwrap the share name".to_string())?;
    let payload: ShareNamePayload =
        serde_json::from_slice(&bytes).map_err(|_| "Malformed share name payload".to_string())?;
    if payload.v != 1 {
        return Err("Unsupported share name version".to_string());
    }
    let key = match payload.key {
        Some(encoded) => Some(
            STANDARD
                .decode(encoded)
                .map_err(|_| "Malformed folder key".to_string())?
                .try_into()
                .map_err(|_| "Folder key must be 32 bytes".to_string())?,
        ),
        None => None,
    };
    Ok((payload.name, key))
}

/// Recursive directory half of [`share_encrypted_with`] (iterative, so no
/// async boxing is needed).
async fn share_encrypted_dir(
    master: &MasterKey,
    dir: &str,
    username: &str,
) -> Result<usize, String> {
    let mut wrapped = 0usize;
    let mut stack = vec![dir.to_string()];
    while let Some(current) = stack.pop() {
        let response = api::get(&format!("/api/browse?path={}", encode(&current))).await?;
        if response.status != 200 {
            return Err(response
                .error()
                .unwrap_or("Could not list the shared folder")
                .to_string());
        }
        let entries = response.body["entries"]
            .as_array()
            .cloned()
            .unwrap_or_default();
        for entry in &entries {
            let Some(path) = entry["path"].as_str() else {
                continue;
            };
            if entry["kind"].as_str() == Some("dir") {
                stack.push(path.to_string());
            } else if entry["encrypted"].as_bool() == Some(true) {
                let key = wrap_share_key(master, path, username).await?;
                put_share_key(path, username, &key).await?;
                wrapped += 1;
            }
        }
    }
    Ok(wrapped)
}

/// Wraps the file key of an owned encrypted file for one recipient.
pub async fn wrap_share_key(
    master: &MasterKey,
    file_path: &str,
    username: &str,
) -> Result<Vec<u8>, String> {
    let key_response = api::get(&format!("/api/files/key?path={}", encode(file_path))).await?;
    if key_response.status != 200 {
        return Err("This file has no key to share.".to_string());
    }
    let wrapped = STANDARD
        .decode(
            key_response.body["wrapped_key"]
                .as_str()
                .unwrap_or_default(),
        )
        .map_err(|_| "Malformed wrapped key".to_string())?;
    let file_key = master
        .unwrap_file_key(&wrapped)
        .map_err(|_| "Could not unwrap the file key".to_string())?;
    let public = recipient_public(username).await?;
    let identity = kolimi_crypto::Identity::generate()
        .map_err(|_| "could not generate a wrapping key".to_string())?;
    identity
        .wrap_file_key_for(&public, &file_key)
        .map_err(|_| format!("Could not wrap the key for {username}"))
}

/// Stores a wrapped file key for one recipient on the server.
pub async fn put_share_key(file_path: &str, username: &str, wrapped: &[u8]) -> Result<(), String> {
    let response = api::put_bytes(
        &format!(
            "/api/e2ee/share-key?path={}&recipient={}",
            encode(file_path),
            encode(username)
        ),
        wrapped,
    )
    .await?;
    if response.status == 204 {
        Ok(())
    } else {
        Err(response
            .error()
            .unwrap_or("Could not share the key")
            .to_string())
    }
}

/// Usernames of a group's members (for per-member key wrapping).
pub async fn group_members(group: &str) -> Result<Vec<String>, String> {
    let response = api::get(&format!("/api/groups/{}/members", encode(group))).await?;
    if response.status != 200 {
        return Err("Could not load group members".to_string());
    }
    Ok(response.body["members"]
        .as_array()
        .cloned()
        .unwrap_or_default()
        .iter()
        .filter_map(|m| m.as_str().map(str::to_string))
        .collect())
}
