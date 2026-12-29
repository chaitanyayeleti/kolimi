//! WebAuthn ceremonies for the browser UI (register + sign-in).
//!
//! The server speaks `webauthn-rs`'s wire format: base64url strings for
//! every binary field. The browser needs `ArrayBuffer`s, so this module
//! converts options on the way in and credentials on the way out.

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use serde_json::{Value, json};
use wasm_bindgen::{JsCast, JsValue};
use wasm_bindgen_futures::JsFuture;

use crate::api;

fn decode(value: &str) -> Result<Vec<u8>, String> {
    URL_SAFE_NO_PAD
        .decode(value)
        .map_err(|error| format!("bad base64url: {error}"))
}

fn encode(bytes: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}

fn to_js(value: &Value) -> Result<JsValue, String> {
    let text = serde_json::to_string(value).map_err(|error| error.to_string())?;
    js_sys::JSON::parse(&text).map_err(|error| format!("{error:?}"))
}

fn set_buffer(object: &JsValue, field: &str, encoded: &str) -> Result<(), String> {
    let bytes = decode(encoded)?;
    let array = js_sys::Uint8Array::from(bytes.as_slice());
    js_sys::Reflect::set(object, &JsValue::from_str(field), &array)
        .map_err(|error| format!("{error:?}"))?;
    Ok(())
}

fn array_item(array: &JsValue, index: usize) -> Result<JsValue, String> {
    js_sys::Array::from(array)
        .get(index as u32)
        .dyn_into::<JsValue>()
        .map_err(|error| format!("{error:?}"))
}

/// Converts base64url option fields (`challenge`, `user.id`,
/// `excludeCredentials[].id`, `allowCredentials[].id`) into buffers.
fn prepare_options(options: &Value, descriptor_field: &str) -> Result<JsValue, String> {
    let public_key = options.get("publicKey").ok_or("missing publicKey")?;
    let js = to_js(public_key)?;
    let challenge = public_key["challenge"]
        .as_str()
        .ok_or("missing challenge")?;
    set_buffer(&js, "challenge", challenge)?;

    if let Some(user) = public_key.get("user") {
        let user_js =
            js_sys::Reflect::get(&js, &JsValue::from_str("user")).map_err(|e| format!("{e:?}"))?;
        let id = user["id"].as_str().ok_or("missing user id")?;
        set_buffer(&user_js, "id", id)?;
    }

    if let Some(list) = public_key.get(descriptor_field).and_then(Value::as_array) {
        let list_js = js_sys::Reflect::get(&js, &JsValue::from_str(descriptor_field))
            .map_err(|e| format!("{e:?}"))?;
        for (index, descriptor) in list.iter().enumerate() {
            let Some(id) = descriptor["id"].as_str() else {
                continue;
            };
            let item = array_item(&list_js, index)?;
            set_buffer(&item, "id", id)?;
        }
    }
    Ok(js)
}

/// Adds the WebAuthn PRF extension (optionally with an evaluation salt) to a
/// `PublicKeyCredentialCreationOptions` / `RequestOptions` object, preserving
/// any other extension inputs the server supplied.
fn add_prf_extension(options: &JsValue, salt: Option<&[u8]>) -> Result<(), String> {
    let key = JsValue::from_str("extensions");
    let existing = js_sys::Reflect::get(options, &key).map_err(|error| format!("{error:?}"))?;
    let extensions = if existing.is_object() && !existing.is_null() {
        existing
    } else {
        let object = js_sys::Object::new();
        js_sys::Reflect::set(options, &key, &object).map_err(|error| format!("{error:?}"))?;
        object.into()
    };
    let prf = js_sys::Object::new();
    if let Some(salt) = salt {
        let eval = js_sys::Object::new();
        let first = js_sys::Uint8Array::from(salt);
        js_sys::Reflect::set(&eval, &JsValue::from_str("first"), &first)
            .map_err(|error| format!("{error:?}"))?;
        js_sys::Reflect::set(&prf, &JsValue::from_str("eval"), &eval)
            .map_err(|error| format!("{error:?}"))?;
    }
    js_sys::Reflect::set(&extensions, &JsValue::from_str("prf"), &prf)
        .map_err(|error| format!("{error:?}"))?;
    Ok(())
}

async fn ceremony(method: &str, public_key: JsValue) -> Result<JsValue, String> {
    let window = web_sys::window().ok_or("no window")?;
    let navigator = window.navigator();
    let credentials = js_sys::Reflect::get(&navigator, &JsValue::from_str("credentials"))
        .map_err(|error| format!("{error:?}"))?;
    if credentials.is_undefined() || credentials.is_null() {
        return Err("this browser does not support WebAuthn".to_string());
    }
    let function = js_sys::Reflect::get(&credentials, &JsValue::from_str(method))
        .map_err(|error| format!("{error:?}"))?;
    let function: js_sys::Function = function
        .dyn_into()
        .map_err(|_| "credentials method missing".to_string())?;
    let argument = js_sys::Object::new();
    js_sys::Reflect::set(&argument, &JsValue::from_str("publicKey"), &public_key)
        .map_err(|error| format!("{error:?}"))?;
    let promise = function
        .call1(&credentials, &argument)
        .map_err(|error| format!("{error:?}"))?;
    JsFuture::from(js_sys::Promise::from(promise))
        .await
        .map_err(|error| {
            error
                .dyn_ref::<js_sys::Error>()
                .and_then(|error| error.message().as_string())
                .unwrap_or_else(|| "the passkey ceremony was cancelled".to_string())
        })
}

fn buffer_of(object: &JsValue, field: &str) -> Result<Vec<u8>, String> {
    let value = js_sys::Reflect::get(object, &JsValue::from_str(field))
        .map_err(|error| format!("{error:?}"))?;
    let buffer: js_sys::ArrayBuffer = value
        .dyn_into()
        .map_err(|_| format!("{field} is not an ArrayBuffer"))?;
    Ok(js_sys::Uint8Array::new(&buffer).to_vec())
}

fn serialize_attestation(credential: &JsValue) -> Result<Value, String> {
    let raw_id = buffer_of(credential, "rawId")?;
    let response = js_sys::Reflect::get(credential, &JsValue::from_str("response"))
        .map_err(|error| format!("{error:?}"))?;
    Ok(json!({
        "id": encode(&raw_id),
        "rawId": encode(&raw_id),
        "type": "public-key",
        "response": {
            "attestationObject": encode(&buffer_of(&response, "attestationObject")?),
            "clientDataJSON": encode(&buffer_of(&response, "clientDataJSON")?),
        },
        "clientExtensionResults": {},
    }))
}

fn serialize_assertion(credential: &JsValue) -> Result<Value, String> {
    let raw_id = buffer_of(credential, "rawId")?;
    let response = js_sys::Reflect::get(credential, &JsValue::from_str("response"))
        .map_err(|error| format!("{error:?}"))?;
    let mut value = json!({
        "id": encode(&raw_id),
        "rawId": encode(&raw_id),
        "type": "public-key",
        "response": {
            "authenticatorData": encode(&buffer_of(&response, "authenticatorData")?),
            "clientDataJSON": encode(&buffer_of(&response, "clientDataJSON")?),
            "signature": encode(&buffer_of(&response, "signature")?),
        },
        "clientExtensionResults": {},
    });
    let handle = js_sys::Reflect::get(&response, &JsValue::from_str("userHandle"))
        .map_err(|error| format!("{error:?}"))?;
    if !handle.is_null() && !handle.is_undefined() {
        value["response"]["userHandle"] = json!(encode(&buffer_of(&response, "userHandle")?));
    }
    Ok(value)
}

/// Registers a new passkey for the signed-in user.
///
/// `reauth_token` comes from [`crate::api::reauth`]; the server refuses to
/// store a credential without a fresh proof of presence.
pub async fn register(name: &str, reauth_token: &str) -> Result<(), String> {
    let begin = api::send_json("POST", "/api/passkeys/register/begin", &json!({})).await?;
    if begin.status != 200 {
        return Err(begin
            .error()
            .unwrap_or("could not start passkey registration")
            .to_string());
    }
    let challenge_id = begin.body["challenge_id"]
        .as_str()
        .ok_or("missing challenge id")?
        .to_string();
    let options = prepare_options(&begin.body["options"], "excludeCredentials")?;
    // Ask the authenticator to enable PRF at creation so this passkey can
    // later wrap the E2EE keyring (issue #16). Authenticators without PRF
    // ignore the extension; registration still succeeds.
    add_prf_extension(&options, None)?;
    let credential = ceremony("create", options).await?;
    let serialized = serialize_attestation(&credential)?;
    let finish = api::send_json_with(
        "POST",
        "/api/passkeys/register/finish",
        &json!({ "challenge_id": challenge_id, "name": name, "credential": serialized }),
        Some(("x-reauth-token", reauth_token)),
    )
    .await?;
    if finish.status != 201 {
        return Err(finish
            .error()
            .unwrap_or("passkey registration failed")
            .to_string());
    }
    Ok(())
}

/// Performs a fresh passkey assertion for an already-signed-in user and
/// returns the single-use re-authentication token.
///
/// This is how passkey-only accounts confirm credential changes: they have
/// no password to re-enter, so the authenticator itself proves presence.
pub async fn reauth() -> Result<String, String> {
    let begin = api::send_json("POST", "/api/reauth/passkey/begin", &json!({})).await?;
    if begin.status != 200 {
        return Err(begin
            .error()
            .unwrap_or("could not start passkey confirmation")
            .to_string());
    }
    let challenge_id = begin.body["challenge_id"]
        .as_str()
        .ok_or("missing challenge id")?
        .to_string();
    let options = prepare_options(&begin.body["options"], "allowCredentials")?;
    let credential = ceremony("get", options).await?;
    let serialized = serialize_assertion(&credential)?;
    let finish = api::send_json(
        "POST",
        "/api/reauth/passkey/finish",
        &json!({ "challenge_id": challenge_id, "credential": serialized }),
    )
    .await?;
    if finish.status != 200 {
        return Err(finish
            .error()
            .unwrap_or("passkey confirmation failed")
            .to_string());
    }
    finish.body["token"]
        .as_str()
        .map(str::to_string)
        .ok_or_else(|| "confirmation response has no token".to_string())
}

/// Signs in with a passkey (the username must be filled in).
pub async fn login(username: &str) -> Result<(), String> {
    let begin = api::send_json(
        "POST",
        "/api/passkeys/login/begin",
        &json!({ "username": username }),
    )
    .await?;
    if begin.status != 200 {
        return Err(begin
            .error()
            .unwrap_or("no passkey is registered for this account")
            .to_string());
    }
    let challenge_id = begin.body["challenge_id"]
        .as_str()
        .ok_or("missing challenge id")?
        .to_string();
    let options = prepare_options(&begin.body["options"], "allowCredentials")?;
    let credential = ceremony("get", options).await?;
    let serialized = serialize_assertion(&credential)?;
    let finish = api::send_json(
        "POST",
        "/api/passkeys/login/finish",
        &json!({ "challenge_id": challenge_id, "username": username, "credential": serialized }),
    )
    .await?;
    if finish.status != 200 {
        return Err(finish
            .error()
            .unwrap_or("passkey sign-in failed")
            .to_string());
    }
    Ok(())
}

/// A passkey PRF evaluation: the credential that answered and its 32-byte
/// PRF output. The output is key material and must never leave the browser
/// or be sent to the server.
pub struct PrfAssertion {
    pub credential_id: String,
    pub output: [u8; 32],
}

fn extension_results(credential: &JsValue) -> Result<JsValue, String> {
    let method = js_sys::Reflect::get(credential, &JsValue::from_str("getClientExtensionResults"))
        .ok()
        .and_then(|value| value.dyn_into::<js_sys::Function>().ok());
    if let Some(method) = method {
        return method
            .call0(credential)
            .map_err(|error| format!("{error:?}"));
    }
    js_sys::Reflect::get(credential, &JsValue::from_str("clientExtensionResults"))
        .map_err(|error| format!("{error:?}"))
}

fn bytes_from_js(value: &JsValue) -> Option<Vec<u8>> {
    if value.is_null() || value.is_undefined() {
        return None;
    }
    let view = js_sys::Uint8Array::new(value);
    let len = view.length() as usize;
    let mut out = vec![0u8; len];
    if len > 0 {
        view.copy_to(&mut out);
    }
    Some(out)
}

/// Evaluates a passkey's PRF extension locally and returns the 32-byte output.
///
/// The ceremony uses a fresh random challenge and asks for user verification,
/// but the signed assertion is not sent anywhere: only the PRF output (which
/// is deterministic for a credential and `salt`) is used, to wrap or unlock
/// the E2EE keyring. When `credential_id` is known it is offered as the only
/// allowed credential, so a discoverable credential on the authenticator is
/// selected without ambiguity.
pub async fn prf_assertion(salt: &[u8], credential_ids: &[String]) -> Result<PrfAssertion, String> {
    if salt.len() < 32 {
        return Err("PRF salt must be at least 32 bytes".to_string());
    }
    let mut challenge = [0u8; 32];
    getrandom::getrandom(&mut challenge)
        .map_err(|_| "could not generate a WebAuthn challenge".to_string())?;
    let options = js_sys::Object::new();
    let challenge_bytes = js_sys::Uint8Array::from(challenge.as_slice());
    js_sys::Reflect::set(&options, &JsValue::from_str("challenge"), &challenge_bytes)
        .map_err(|error| format!("{error:?}"))?;
    js_sys::Reflect::set(
        &options,
        &JsValue::from_str("userVerification"),
        &JsValue::from_str("required"),
    )
    .map_err(|error| format!("{error:?}"))?;
    js_sys::Reflect::set(
        &options,
        &JsValue::from_str("timeout"),
        &JsValue::from_f64(60_000.0),
    )
    .map_err(|error| format!("{error:?}"))?;
    let ids: Vec<&str> = credential_ids
        .iter()
        .map(|id| id.trim())
        .filter(|id| !id.is_empty())
        .collect();
    if !ids.is_empty() {
        let allow = js_sys::Array::new();
        for id in ids {
            let id_bytes = decode(id)?;
            let descriptor = js_sys::Object::new();
            js_sys::Reflect::set(
                &descriptor,
                &JsValue::from_str("type"),
                &JsValue::from_str("public-key"),
            )
            .map_err(|error| format!("{error:?}"))?;
            let id_array = js_sys::Uint8Array::from(id_bytes.as_slice());
            js_sys::Reflect::set(&descriptor, &JsValue::from_str("id"), &id_array)
                .map_err(|error| format!("{error:?}"))?;
            allow.push(&descriptor);
        }
        js_sys::Reflect::set(&options, &JsValue::from_str("allowCredentials"), &allow)
            .map_err(|error| format!("{error:?}"))?;
    }
    add_prf_extension(&options, Some(salt))?;
    let credential = ceremony("get", options.into()).await?;
    let raw_id = buffer_of(&credential, "rawId")?;
    if raw_id.is_empty() {
        return Err("the authenticator returned no credential ID".to_string());
    }
    let extensions = extension_results(&credential)?;
    let prf = js_sys::Reflect::get(&extensions, &JsValue::from_str("prf"))
        .map_err(|error| format!("{error:?}"))?;
    if prf.is_null() || prf.is_undefined() {
        return Err(
            "This passkey or browser does not support WebAuthn PRF; keep using your passphrase or recovery phrase."
                .to_string(),
        );
    }
    let enabled = js_sys::Reflect::get(&prf, &JsValue::from_str("enabled"))
        .ok()
        .and_then(|value| value.as_bool());
    if enabled == Some(false) {
        return Err(
            "This passkey does not have PRF enabled. Add a new passkey and try again, or keep using your passphrase or recovery phrase."
                .to_string(),
        );
    }
    let results = js_sys::Reflect::get(&prf, &JsValue::from_str("results"))
        .map_err(|error| format!("{error:?}"))?;
    if results.is_null() || results.is_undefined() {
        return Err(
            "This authenticator did not return a PRF result. Try another passkey or browser, or keep using your passphrase or recovery phrase."
                .to_string(),
        );
    }
    let first = js_sys::Reflect::get(&results, &JsValue::from_str("first"))
        .map_err(|error| format!("{error:?}"))?;
    let bytes = bytes_from_js(&first).ok_or_else(|| {
        "This authenticator did not return a PRF result. Try another passkey or browser, or keep using your passphrase or recovery phrase."
            .to_string()
    })?;
    let output: [u8; 32] = bytes.try_into().map_err(|_| {
        "The authenticator returned a PRF output of the wrong size (expected 32 bytes)".to_string()
    })?;
    Ok(PrfAssertion {
        credential_id: encode(&raw_id),
        output,
    })
}
