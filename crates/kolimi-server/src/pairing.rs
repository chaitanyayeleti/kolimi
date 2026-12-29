//! Browser-assisted device pairing for native clients (including
//! passkey-only accounts): the native app receives a short device code and
//! shows a user code; an already signed-in browser approves that code and the
//! native app polls once for a fresh scoped app password.

#![allow(clippy::result_large_err)]

use std::collections::HashMap;
use std::sync::{LazyLock, Mutex};

use axum::{
    Extension, Json,
    extract::State,
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
};
use kolimi_auth::{CurrentUser, token};
use serde::Deserialize;
use serde_json::json;

use crate::{AppState, api, audit};

const PAIR_TTL_MS: i64 = 5 * 60 * 1000;
const MAX_ENTRIES: usize = 4096;

struct Entry {
    user_code: String,
    username: String,
    device_name: String,
    expires_at: i64,
    approved: Option<String>,
}

static PAIRS: LazyLock<Mutex<HashMap<[u8; 32], Entry>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

fn with_pairs<T>(f: impl FnOnce(&mut HashMap<[u8; 32], Entry>) -> T) -> T {
    let mut pairs = PAIRS.lock().unwrap_or_else(|poison| poison.into_inner());
    let now = kolimi_db::now_millis();
    pairs.retain(|_, entry| entry.expires_at > now);
    f(&mut pairs)
}

fn make_user_code() -> Option<String> {
    let raw = token::new_session_token().ok()?;
    let code = raw.chars().take(8).collect::<String>().to_ascii_uppercase();
    Some(format!("{}-{}", &code[..4], &code[4..]))
}

fn normalize_code(input: &str) -> String {
    input
        .chars()
        .filter(|ch| ch.is_ascii_alphanumeric())
        .collect::<String>()
        .to_ascii_uppercase()
}

fn comparable(code: &str) -> String {
    normalize_code(code)
}

fn require_browser_session(user: &CurrentUser) -> Option<Response> {
    if user.session_hash.is_some() {
        None
    } else {
        Some(api::forbidden(
            "approve device pairing from a signed-in browser",
        ))
    }
}

#[derive(Deserialize)]
pub struct StartRequest {
    username: String,
    #[serde(default)]
    device_name: Option<String>,
}

/// `POST /api/pair/start` — create a short-lived pairing request.
pub async fn start(Json(req): Json<StartRequest>) -> Response {
    let username = req.username.trim().to_string();
    if username.is_empty() || username.chars().count() > 128 {
        return api::bad_request("username is required");
    }
    let device_name = req
        .device_name
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .unwrap_or("Kolimi Desktop")
        .chars()
        .take(80)
        .collect::<String>();
    let (Ok(device_code), Some(user_code)) = (token::new_session_token(), make_user_code()) else {
        return api::internal_error();
    };
    let hash = token::hash_token(&device_code);
    let expires_at = kolimi_db::now_millis() + PAIR_TTL_MS;
    let inserted = with_pairs(|pairs| {
        if pairs.len() >= MAX_ENTRIES {
            return false;
        }
        pairs.insert(
            hash,
            Entry {
                user_code: comparable(&user_code),
                username,
                device_name,
                expires_at,
                approved: None,
            },
        );
        true
    });
    if !inserted {
        return api::internal_error();
    }
    Json(json!({
        "device_code": device_code,
        "user_code": user_code,
        "verification_uri": format!("/pair#code={user_code}"),
        "expires_in_secs": PAIR_TTL_MS / 1000,
        "interval_secs": 2,
    }))
    .into_response()
}

#[derive(Deserialize)]
pub struct CodeRequest {
    code: String,
}

/// `POST /api/pair/lookup` — browser shows the pending device before approval.
pub async fn lookup(
    Extension(user): Extension<CurrentUser>,
    Json(req): Json<CodeRequest>,
) -> Response {
    if let Some(response) = require_browser_session(&user) {
        return response;
    }
    let code = comparable(&req.code);
    let found = with_pairs(|pairs| {
        pairs
            .iter()
            .find(|(_, entry)| {
                entry.user_code == code && entry.username.eq_ignore_ascii_case(&user.username)
            })
            .map(|(_, entry)| (entry.device_name.clone(), entry.expires_at))
    });
    match found {
        Some((device_name, expires_at)) => Json(json!({
            "username": user.username,
            "device_name": device_name,
            "expires_at": expires_at,
        }))
        .into_response(),
        None => api::not_found(),
    }
}

/// `POST /api/pair/approve` — signed-in browser creates a scoped app password
/// for the waiting device.
pub async fn approve(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    headers: HeaderMap,
    Json(req): Json<CodeRequest>,
) -> Response {
    if let Some(response) = require_browser_session(&user) {
        return response;
    }
    let code = comparable(&req.code);
    let device_name = with_pairs(|pairs| {
        pairs
            .iter_mut()
            .find(|(_, entry)| {
                entry.user_code == code && entry.username.eq_ignore_ascii_case(&user.username)
            })
            .map(|(_, entry)| {
                if entry.approved.is_some() {
                    return Err("this pairing request was already approved".to_string());
                }
                Ok(entry.device_name.clone())
            })
            .unwrap_or_else(|| Err("no matching pairing request".to_string()))
    });
    let device_name = match device_name {
        Ok(name) => name,
        Err(message) => {
            return (StatusCode::CONFLICT, Json(json!({ "error": message }))).into_response();
        }
    };
    let _ = headers;
    let password =
        match crate::api_app_passwords::issue_device_password(&state, &user, &device_name).await {
            Ok(password) => password,
            Err(response) => return response,
        };
    let mut accepted = false;
    with_pairs(|pairs| {
        if let Some((_, entry)) = pairs.iter_mut().find(|(_, entry)| {
            entry.user_code == code && entry.username.eq_ignore_ascii_case(&user.username)
        }) {
            entry.approved = Some(password);
            accepted = true;
        }
    });
    if !accepted {
        return api::not_found();
    }
    audit(
        &state,
        Some(user.user_id),
        Some(&user.username),
        "pair.device_approved",
        &device_name,
        json!({}),
    )
    .await;
    StatusCode::NO_CONTENT.into_response()
}

#[derive(Deserialize)]
pub struct PollRequest {
    device_code: String,
}

/// `POST /api/pair/poll` — native client picks up the approved app password.
pub async fn poll(Json(req): Json<PollRequest>) -> Response {
    let hash = token::hash_token(req.device_code.trim());
    let outcome = with_pairs(|pairs| match pairs.get(&hash) {
        None => ("expired", None, None),
        Some(entry) if entry.approved.is_none() => ("pending", None, None),
        Some(_) => match pairs.remove(&hash) {
            Some(entry) => ("approved", entry.approved, Some(entry.username)),
            None => ("expired", None, None),
        },
    });
    match outcome {
        ("approved", Some(token), Some(username)) => Json(json!({
            "status": "approved",
            "token": token,
            "username": username,
        }))
        .into_response(),
        ("pending", _, _) => Json(json!({ "status": "pending" })).into_response(),
        _ => (StatusCode::GONE, Json(json!({ "status": "expired" }))).into_response(),
    }
}
