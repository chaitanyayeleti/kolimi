//! HTTP authentication helpers: session login (with TOTP), Basic validation,
//! app-password creation and revocation.

use std::time::Duration;

use reqwest::header::{HeaderMap, SET_COOKIE};

/// Outcome of a session login attempt.
#[derive(Debug)]
pub struct SignInResult {
    pub totp_required: bool,
}

/// Session login outcome.
pub enum SessionLogin {
    Success { token: String, is_admin: bool },
    TotpRequired,
    MfaSetupRequired,
}

fn user_agent() -> String {
    format!("Kolimi Desktop/{}", env!("CARGO_PKG_VERSION"))
}

/// Extract the `kolimi_session` token from login response cookies.
pub fn session_token(headers: &HeaderMap) -> Option<String> {
    for value in headers.get_all(SET_COOKIE) {
        let Ok(cookie) = value.to_str() else {
            continue;
        };
        let Some((name, rest)) = cookie.split_once('=') else {
            continue;
        };
        if name.trim() != "kolimi_session" {
            continue;
        }
        let token = rest.split(';').next().unwrap_or("").trim();
        if !token.is_empty() {
            return Some(token.to_string());
        }
    }
    None
}

/// Authenticate against `/api/session` (supports TOTP and recovery codes).
pub async fn session_login(
    server: &str,
    username: &str,
    password: &str,
    code: &str,
) -> Result<SessionLogin, String> {
    let url = format!("{}/api/session", server.trim_end_matches('/'));
    let client = crate::http::client_builder()?
        .user_agent(user_agent())
        .connect_timeout(Duration::from_secs(10))
        .timeout(Duration::from_secs(30))
        .build()
        .map_err(|error| error.to_string())?;
    let mut payload = serde_json::json!({
        "username": username,
        "password": password,
    });
    if !code.is_empty() {
        payload["code"] = serde_json::Value::String(code.to_string());
    }
    let response = client
        .post(&url)
        .json(&payload)
        .send()
        .await
        .map_err(|error| format!("cannot reach server: {error}"))?;
    let status = response.status().as_u16();
    let headers = response.headers().clone();
    let body: serde_json::Value = response.json().await.unwrap_or(serde_json::Value::Null);
    match status {
        200..=299 => {
            if body["must_setup_mfa"].as_bool() == Some(true) {
                return Ok(SessionLogin::MfaSetupRequired);
            }
            let token = session_token(&headers)
                .ok_or_else(|| "server did not return a session token".to_string())?;
            Ok(SessionLogin::Success {
                token,
                is_admin: body["is_admin"].as_bool().unwrap_or(false),
            })
        }
        401 if body["totp_required"].as_bool() == Some(true) => Ok(SessionLogin::TotpRequired),
        401 | 403 => Err("invalid username, password, or two-factor code".to_string()),
        429 => Err("too many attempts — wait a minute, then try again.".to_string()),
        code => Err(format!("server returned HTTP {code}")),
    }
}

/// Revoke a session token best-effort.
pub async fn revoke_session(server: &str, token: &str) {
    let url = format!("{}/api/session", server.trim_end_matches('/'));
    let client = match crate::http::client_builder() {
        Ok(builder) => {
            match builder
                .user_agent(user_agent())
                .connect_timeout(Duration::from_secs(10))
                .timeout(Duration::from_secs(30))
                .build()
            {
                Ok(client) => client,
                Err(error) => {
                    log::warn!("could not build session client: {error}");
                    return;
                }
            }
        }
        Err(error) => {
            log::warn!("could not build session client: {error}");
            return;
        }
    };
    if let Err(error) = client.delete(&url).bearer_auth(token).send().await {
        log::warn!("could not revoke sync session: {error}");
    }
}

/// Check whether a password/app password is a valid Basic credential.
pub async fn validate_basic_login(
    server: &str,
    username: &str,
    password: &str,
) -> Result<bool, String> {
    let url = format!("{}/api/me/usage", server.trim_end_matches('/'));
    let client = crate::http::client_builder()?
        .user_agent(user_agent())
        .connect_timeout(Duration::from_secs(10))
        .timeout(Duration::from_secs(30))
        .build()
        .map_err(|error| error.to_string())?;
    let response = client
        .get(&url)
        .basic_auth(username, Some(password))
        .send()
        .await
        .map_err(|error| format!("cannot reach server: {error}"))?;
    match response.status().as_u16() {
        200..=299 => Ok(true),
        401 | 403 => Ok(false),
        code => Err(format!("server returned HTTP {code}")),
    }
}

/// Exchange a fresh login session for a long-lived revocable app password.
pub async fn create_app_password(
    server: &str,
    session_token: &str,
    name: &str,
) -> Result<String, String> {
    let url = format!("{}/api/me/app-passwords", server.trim_end_matches('/'));
    let client = crate::http::client_builder()?
        .user_agent(user_agent())
        .connect_timeout(Duration::from_secs(10))
        .timeout(Duration::from_secs(30))
        .build()
        .map_err(|error| error.to_string())?;
    let response = client
        .post(&url)
        .bearer_auth(session_token)
        .json(&serde_json::json!({ "name": name }))
        .send()
        .await
        .map_err(|error| format!("cannot reach server: {error}"))?;
    let status = response.status().as_u16();
    let body: serde_json::Value = response.json().await.unwrap_or(serde_json::Value::Null);
    if status != 201 {
        return Err(body["error"]
            .as_str()
            .unwrap_or("could not create a sync app password")
            .to_string());
    }
    let token = body["token"]
        .as_str()
        .ok_or_else(|| "server returned no app password".to_string())?;
    Ok(token.to_string())
}

/// A pairing request started by a native client for browser approval.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PairStart {
    pub device_code: String,
    pub user_code: String,
    pub verification_uri: String,
    pub expires_in_secs: u64,
}

/// Poll outcome for a browser-assisted pairing request.
pub enum PairPoll {
    Pending,
    Approved { token: String, username: String },
    Expired,
}

/// Starts a short-lived browser-assisted pairing request.
pub async fn start_pairing(
    server: &str,
    username: &str,
    device_name: &str,
) -> Result<PairStart, String> {
    let url = format!("{}/api/pair/start", server.trim_end_matches('/'));
    let client = crate::http::client_builder()?
        .user_agent(user_agent())
        .connect_timeout(Duration::from_secs(10))
        .timeout(Duration::from_secs(30))
        .build()
        .map_err(|error| error.to_string())?;
    let response = client
        .post(&url)
        .json(&serde_json::json!({
            "username": username,
            "device_name": device_name,
        }))
        .send()
        .await
        .map_err(|error| format!("cannot reach server: {error}"))?;
    let status = response.status().as_u16();
    let body: serde_json::Value = response.json().await.unwrap_or(serde_json::Value::Null);
    if !(200..300).contains(&status) {
        return Err(body["error"]
            .as_str()
            .unwrap_or("could not start browser pairing")
            .to_string());
    }
    Ok(PairStart {
        device_code: body["device_code"]
            .as_str()
            .ok_or_else(|| "server returned no device code".to_string())?
            .to_string(),
        user_code: body["user_code"]
            .as_str()
            .ok_or_else(|| "server returned no user code".to_string())?
            .to_string(),
        verification_uri: body["verification_uri"]
            .as_str()
            .unwrap_or("/pair")
            .to_string(),
        expires_in_secs: body["expires_in_secs"].as_u64().unwrap_or(300),
    })
}

/// Polls a pairing request once.
pub async fn poll_pairing(server: &str, device_code: &str) -> Result<PairPoll, String> {
    let url = format!("{}/api/pair/poll", server.trim_end_matches('/'));
    let client = crate::http::client_builder()?
        .user_agent(user_agent())
        .connect_timeout(Duration::from_secs(10))
        .timeout(Duration::from_secs(30))
        .build()
        .map_err(|error| error.to_string())?;
    let response = client
        .post(&url)
        .json(&serde_json::json!({ "device_code": device_code }))
        .send()
        .await
        .map_err(|error| format!("cannot reach server: {error}"))?;
    let status = response.status().as_u16();
    let body: serde_json::Value = response.json().await.unwrap_or(serde_json::Value::Null);
    match status {
        200 if body["status"].as_str() == Some("approved") => {
            let token = body["token"]
                .as_str()
                .filter(|value| !value.is_empty())
                .ok_or_else(|| "server returned no device token".to_string())?;
            let username = body["username"].as_str().unwrap_or_default().to_string();
            Ok(PairPoll::Approved {
                token: token.to_string(),
                username,
            })
        }
        200 => Ok(PairPoll::Pending),
        410 => Ok(PairPoll::Expired),
        429 => Err("too many pairing attempts — wait a minute and try again".to_string()),
        other => Err(body["error"]
            .as_str()
            .map(str::to_string)
            .unwrap_or_else(|| format!("server returned HTTP {other}"))),
    }
}

/// Result of accepting a one-time invite link.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AcceptedInvite {
    pub username: String,
    pub display_name: Option<String>,
}

/// Extracts a 64-hex invite token from a plain token or an invite URL
/// (`/invite#token=…` or a full browser URL).
pub fn invite_token(input: &str) -> Option<String> {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return None;
    }
    let token = if let Some((_, fragment)) = trimmed.split_once("#token=") {
        fragment.split('&').next().unwrap_or("")
    } else if let Some(rest) = trimmed.strip_prefix("token=") {
        rest.split('&').next().unwrap_or("")
    } else {
        trimmed
    };
    let token = token.trim();
    (token.len() == 64 && token.bytes().all(|byte| byte.is_ascii_hexdigit()))
        .then(|| token.to_string())
}

/// Accepts an invite link/token and sets the new account's password.
pub async fn accept_invite(
    server: &str,
    invite: &str,
    password: &str,
) -> Result<AcceptedInvite, String> {
    let token = invite_token(invite)
        .ok_or_else(|| "Paste a valid invite link or 64-character invite token".to_string())?;
    if password.chars().count() < 10 {
        return Err("Password must be at least 10 characters".to_string());
    }
    let url = format!("{}/api/invites/accept", server.trim_end_matches('/'));
    let client = crate::http::client_builder()?
        .user_agent(user_agent())
        .connect_timeout(Duration::from_secs(10))
        .timeout(Duration::from_secs(30))
        .build()
        .map_err(|error| error.to_string())?;
    let response = client
        .post(&url)
        .json(&serde_json::json!({ "token": token, "password": password }))
        .send()
        .await
        .map_err(|error| format!("cannot reach server: {error}"))?;
    let status = response.status().as_u16();
    let body: serde_json::Value = response.json().await.unwrap_or(serde_json::Value::Null);
    if (200..300).contains(&status) {
        let username = body["username"]
            .as_str()
            .filter(|value| !value.is_empty())
            .ok_or_else(|| "server returned no username for the invite".to_string())?;
        return Ok(AcceptedInvite {
            username: username.to_string(),
            display_name: body["display_name"].as_str().map(str::to_string),
        });
    }
    let message = body["error"]
        .as_str()
        .filter(|value| !value.trim().is_empty())
        .unwrap_or("could not accept invite");
    Err(match status {
        400 => message.to_string(),
        404 => "That invite link is invalid, expired, or already used".to_string(),
        409 => "That username is already taken".to_string(),
        429 => "Too many attempts — wait a minute, then try again.".to_string(),
        _ => format!("server returned HTTP {status}: {message}"),
    })
}

/// Revoke the app password this device authenticated with.
pub async fn revoke_app_password(server: &str, username: &str, password: &str) {
    let url = format!(
        "{}/api/me/app-passwords/current",
        server.trim_end_matches('/')
    );
    let client = match crate::http::client_builder() {
        Ok(builder) => {
            match builder
                .user_agent(user_agent())
                .connect_timeout(Duration::from_secs(10))
                .timeout(Duration::from_secs(30))
                .build()
            {
                Ok(client) => client,
                Err(error) => {
                    log::warn!("could not build app-password client: {error}");
                    return;
                }
            }
        }
        Err(error) => {
            log::warn!("could not build app-password client: {error}");
            return;
        }
    };
    if let Err(error) = client
        .delete(&url)
        .basic_auth(username, Some(password))
        .send()
        .await
    {
        log::warn!("could not revoke app password: {error}");
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
    use super::*;
    use reqwest::header::HeaderValue;

    #[test]
    fn session_token_reads_the_login_cookie() {
        let mut headers = HeaderMap::new();
        headers.append(
            SET_COOKIE,
            HeaderValue::from_static("kolimi_csrf=csrf-value; Path=/; HttpOnly"),
        );
        headers.append(
            SET_COOKIE,
            HeaderValue::from_static("kolimi_session=deadbeef; Path=/; HttpOnly"),
        );
        assert_eq!(session_token(&headers).as_deref(), Some("deadbeef"));

        let empty = HeaderMap::new();
        assert_eq!(session_token(&empty), None);
    }

    fn login_server(
        status: &'static str,
        body: &'static str,
        cookie: Option<&'static str>,
    ) -> String {
        use std::io::{Read, Write};
        use std::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut buffer = [0u8; 4096];
            let _ = stream.read(&mut buffer);
            let mut response = format!(
                "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n",
                body.len()
            );
            if let Some(cookie) = cookie {
                response.push_str(&format!("Set-Cookie: {cookie}\r\n"));
            }
            response.push_str("\r\n");
            response.push_str(body);
            stream.write_all(response.as_bytes()).unwrap();
        });
        format!("http://{address}")
    }

    #[tokio::test]
    async fn session_login_supports_totp_and_returns_the_cookie_token() {
        let server = login_server(
            "200 OK",
            r#"{"expires_at": 4102444800000}"#,
            Some("kolimi_session=feedface; Path=/; HttpOnly"),
        );
        match session_login(&server, "alice", "pw", "123456")
            .await
            .unwrap()
        {
            SessionLogin::Success { token, is_admin } => {
                assert_eq!(token, "feedface");
                assert!(!is_admin);
            }
            SessionLogin::TotpRequired => panic!("expected a session"),
            SessionLogin::MfaSetupRequired => panic!("expected a session"),
        }

        let server = login_server(
            "401 Unauthorized",
            r#"{"error":"two-factor code required","totp_required":true}"#,
            None,
        );
        assert!(matches!(
            session_login(&server, "alice", "pw", "").await.unwrap(),
            SessionLogin::TotpRequired
        ));
    }

    #[tokio::test]
    async fn app_password_creation_reads_the_one_time_token() {
        let server = login_server(
            "201 Created",
            r#"{"id":7,"name":"Kolimi Desktop","token":"one-time-token"}"#,
            None,
        );
        let token = create_app_password(&server, "session-token", "Kolimi Desktop")
            .await
            .unwrap();
        assert_eq!(token, "one-time-token");
    }
}

#[cfg(test)]
mod invite_tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
    use super::*;

    #[test]
    fn invite_token_accepts_plain_and_url_forms() {
        let hex = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        assert_eq!(invite_token(hex).as_deref(), Some(hex));
        assert_eq!(
            invite_token(&format!("https://cloud.example/invite#token={hex}")).as_deref(),
            Some(hex)
        );
        assert_eq!(
            invite_token(&format!("token={hex}&extra=1")).as_deref(),
            Some(hex)
        );
        assert!(invite_token("too-short").is_none());
        assert!(invite_token("").is_none());
    }
}
