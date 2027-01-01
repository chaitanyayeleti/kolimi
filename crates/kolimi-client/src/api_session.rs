//! Session-scoped JSON client for account security and admin APIs.
//!
//! Normal desktop calls use a least-privilege app password. Account security
//! (sessions, app passwords, TOTP, password change) and admin endpoints
//! require a real login session, so these screens exchange the account
//! password and TOTP code for a short-lived session and revoke it when the
//! screen closes. Re-auth tokens are single-use and never persisted.

use std::time::Duration;

use reqwest::{Method, StatusCode};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::api::ApiError;

const REQUEST_TIMEOUT: Duration = Duration::from_secs(30);

fn encode_segment(value: &str) -> String {
    let encoded: String = url::form_urlencoded::byte_serialize(value.as_bytes()).collect();
    encoded.replace('+', "%20")
}

fn error_message(status: StatusCode, body: &str) -> String {
    serde_json::from_str::<Value>(body)
        .ok()
        .and_then(|value| {
            value["error"]
                .as_str()
                .or_else(|| value["message"].as_str())
                .map(str::to_owned)
        })
        .filter(|message| !message.trim().is_empty())
        .unwrap_or_else(|| {
            let trimmed = body.trim();
            if trimmed.is_empty() {
                status
                    .canonical_reason()
                    .unwrap_or("request failed")
                    .to_string()
            } else {
                trimmed.chars().take(240).collect()
            }
        })
}

/// A bearer-authenticated client for `/api/me`, `/api/totp` and `/api/admin`
/// style endpoints that a scoped app password cannot call.
#[derive(Clone)]
pub struct SessionClient {
    http: reqwest::Client,
    base: String,
    token: String,
    reauth_token: Option<String>,
}

impl SessionClient {
    /// Creates a client for `server` with a session token from `/api/session`.
    pub fn new(server: &str, token: &str) -> Result<Self, ApiError> {
        let http = crate::http::client_builder()
            .map_err(ApiError::Network)?
            .user_agent(format!("Kolimi Desktop/{}", env!("CARGO_PKG_VERSION")))
            .connect_timeout(Duration::from_secs(15))
            .timeout(REQUEST_TIMEOUT)
            .build()
            .map_err(|error| ApiError::Network(error.to_string()))?;
        Ok(Self {
            http,
            base: server.trim_end_matches('/').to_string(),
            token: token.to_string(),
            reauth_token: None,
        })
    }

    /// Base server URL without a trailing slash.
    pub fn base_url(&self) -> &str {
        &self.base
    }

    /// Returns a clone carrying a single-use re-auth token header.
    pub fn with_reauth(&self, token: &str) -> Self {
        let mut next = self.clone();
        next.reauth_token = Some(token.to_string());
        next
    }

    fn url(&self, path: &str) -> String {
        format!("{}/{}", self.base, path.trim_start_matches('/'))
    }

    async fn request(
        &self,
        method: Method,
        path: &str,
        body: Option<Value>,
    ) -> Result<Option<String>, ApiError> {
        let mut request = self
            .http
            .request(method, self.url(path))
            .bearer_auth(&self.token)
            .header(reqwest::header::ACCEPT, "application/json");
        if let Some(token) = self.reauth_token.as_deref() {
            request = request.header("x-reauth-token", token);
        }
        if let Some(body) = body {
            request = request.json(&body);
        }
        let response = request
            .send()
            .await
            .map_err(|error| ApiError::Network(error.to_string()))?;
        let status = response.status();
        let text = response
            .text()
            .await
            .map_err(|error| ApiError::Network(error.to_string()))?;
        if status.is_success() {
            return Ok((!text.trim().is_empty()).then_some(text));
        }
        let message = error_message(status, &text);
        if status == StatusCode::UNAUTHORIZED && path.starts_with("/api/reauth") {
            return Err(ApiError::Rejected(
                "Invalid password or two-factor code".to_string(),
            ));
        }
        if status == StatusCode::FORBIDDEN {
            if message
                .to_ascii_lowercase()
                .contains("re-authentication required")
            {
                return Err(ApiError::ReauthRequired);
            }
            return Err(ApiError::Rejected(message));
        }
        if status == StatusCode::BAD_REQUEST {
            return Err(ApiError::Rejected(message));
        }
        if status == StatusCode::CONFLICT {
            return Err(ApiError::Rejected(message));
        }
        Err(ApiError::from_response(status, &text))
    }

    async fn get<T: DeserializeOwned>(&self, path: &str) -> Result<T, ApiError> {
        let text = self
            .request(Method::GET, path, None)
            .await?
            .unwrap_or_else(|| "null".to_string());
        serde_json::from_str(&text).map_err(|error| ApiError::Decode(error.to_string()))
    }

    async fn post<T: DeserializeOwned, B: Serialize>(
        &self,
        path: &str,
        body: &B,
    ) -> Result<T, ApiError> {
        let body =
            serde_json::to_value(body).map_err(|error| ApiError::Decode(error.to_string()))?;
        let text = self
            .request(Method::POST, path, Some(body))
            .await?
            .unwrap_or_else(|| "null".to_string());
        serde_json::from_str(&text).map_err(|error| ApiError::Decode(error.to_string()))
    }

    async fn post_no_body<T: DeserializeOwned>(&self, path: &str) -> Result<T, ApiError> {
        let text = self
            .request(Method::POST, path, None)
            .await?
            .unwrap_or_else(|| "null".to_string());
        serde_json::from_str(&text).map_err(|error| ApiError::Decode(error.to_string()))
    }

    async fn post_empty<B: Serialize>(&self, path: &str, body: &B) -> Result<(), ApiError> {
        let body =
            serde_json::to_value(body).map_err(|error| ApiError::Decode(error.to_string()))?;
        self.request(Method::POST, path, Some(body)).await?;
        Ok(())
    }

    async fn patch<T: DeserializeOwned, B: Serialize>(
        &self,
        path: &str,
        body: &B,
    ) -> Result<T, ApiError> {
        let body =
            serde_json::to_value(body).map_err(|error| ApiError::Decode(error.to_string()))?;
        let text = self
            .request(Method::PATCH, path, Some(body))
            .await?
            .unwrap_or_else(|| "null".to_string());
        serde_json::from_str(&text).map_err(|error| ApiError::Decode(error.to_string()))
    }

    async fn delete(&self, path: &str) -> Result<(), ApiError> {
        self.request(Method::DELETE, path, None).await?;
        Ok(())
    }

    // -- account security -------------------------------------------------

    /// Lists the caller's registered passkeys.
    pub async fn passkeys(&self) -> Result<Vec<PasskeyInfo>, ApiError> {
        self.get("/api/passkeys").await
    }

    /// Removes one passkey (requires a re-auth token).
    pub async fn delete_passkey(&self, id: i64) -> Result<(), ApiError> {
        self.delete(&format!("/api/passkeys/{id}")).await
    }

    /// Current account profile and admin flag.
    pub async fn me(&self) -> Result<MeInfo, ApiError> {
        self.get("/api/me").await
    }

    /// Updates display name/email; empty values clear that field.
    pub async fn update_me(
        &self,
        display_name: Option<&str>,
        email: Option<&str>,
    ) -> Result<ProfileUpdate, ApiError> {
        // The server treats `null` as "keep" and an empty string as "clear";
        // send trimmed strings so clearing a field actually clears it.
        let clean = |value: Option<&str>| value.map(|value| value.trim().to_string());
        self.patch(
            "/api/me",
            &json!({
                "display_name": clean(display_name),
                "email": clean(email),
            }),
        )
        .await
    }

    /// Proves presence and returns a single-use re-auth token.
    pub async fn reauth(&self, password: &str, code: &str) -> Result<String, ApiError> {
        let mut body = json!({ "password": password });
        let code = code.trim();
        if !code.is_empty() {
            body["code"] = json!(code);
        }
        #[derive(Deserialize)]
        struct ReauthResponse {
            #[serde(default)]
            token: String,
        }
        let response: ReauthResponse = self.post("/api/reauth", &body).await?;
        if response.token.is_empty() {
            return Err(ApiError::Decode("server returned no re-auth token".into()));
        }
        Ok(response.token)
    }

    pub async fn sessions(&self) -> Result<Vec<SessionInfo>, ApiError> {
        let response: SessionsResponse = self.get("/api/me/sessions").await?;
        Ok(response.sessions)
    }

    pub async fn revoke_session(&self, id: i64) -> Result<(), ApiError> {
        self.delete(&format!("/api/me/sessions/{id}")).await
    }

    pub async fn revoke_other_sessions(&self) -> Result<(), ApiError> {
        self.delete("/api/me/sessions?keep_current=true").await
    }

    pub async fn app_passwords(&self) -> Result<Vec<AppPasswordInfo>, ApiError> {
        let response: AppPasswordsResponse = self.get("/api/me/app-passwords").await?;
        Ok(response.app_passwords)
    }

    pub async fn create_app_password(
        &self,
        name: &str,
        expires_in_secs: Option<i64>,
    ) -> Result<CreatedAppPassword, ApiError> {
        let mut body = json!({ "name": name });
        if let Some(secs) = expires_in_secs {
            body["expires_in_secs"] = json!(secs);
        }
        self.post("/api/me/app-passwords", &body).await
    }

    pub async fn revoke_app_password(&self, id: i64) -> Result<(), ApiError> {
        self.delete(&format!("/api/me/app-passwords/{id}")).await
    }

    pub async fn totp_status(&self) -> Result<TotpStatus, ApiError> {
        self.get("/api/totp").await
    }

    pub async fn totp_begin(&self) -> Result<TotpBegin, ApiError> {
        self.post_no_body("/api/totp/begin").await
    }

    pub async fn totp_enable(
        &self,
        secret: &str,
        code: &str,
    ) -> Result<TotpEnableResult, ApiError> {
        self.post(
            "/api/totp/enable",
            &json!({ "secret": secret, "code": code }),
        )
        .await
    }

    pub async fn totp_disable(&self, code: &str) -> Result<(), ApiError> {
        self.post_empty("/api/totp/disable", &json!({ "code": code }))
            .await
    }

    pub async fn change_password(&self, new_password: &str) -> Result<(), ApiError> {
        self.post_empty("/api/me/password", &json!({ "new_password": new_password }))
            .await
    }

    // -- admin ------------------------------------------------------------

    pub async fn list_users(&self, limit: u32) -> Result<UsersPage, ApiError> {
        let page_limit = limit.clamp(1, 1000);
        let make_query = |cursor: Option<i64>| {
            let mut query = url::form_urlencoded::Serializer::new(String::new());
            query.append_pair("limit", &page_limit.to_string());
            if let Some(cursor) = cursor {
                query.append_pair("cursor", &cursor.to_string());
            }
            query.finish()
        };
        let first: UsersPage = self
            .get(&format!("/api/users?{}", make_query(None)))
            .await?;
        let mut users = first.users;
        let mut cursor = first.next_cursor;
        let mut has_more = first.has_more;
        let mut pages = 0_usize;
        while has_more {
            let Some(next_cursor) = cursor else {
                break;
            };
            pages += 1;
            if pages > 1000 {
                break;
            }
            let page: UsersPage = self
                .get(&format!("/api/users?{}", make_query(Some(next_cursor))))
                .await?;
            let moved = !page.users.is_empty();
            users.extend(page.users);
            cursor = page.next_cursor;
            has_more = page.has_more;
            if !moved && !has_more {
                break;
            }
        }
        Ok(UsersPage {
            users,
            next_cursor: None,
            has_more: false,
        })
    }

    pub async fn create_user(&self, new_user: &NewAdminUser) -> Result<AdminUser, ApiError> {
        self.post("/api/users", new_user).await
    }

    pub async fn set_user_disabled(
        &self,
        username: &str,
        disabled: bool,
    ) -> Result<AdminUser, ApiError> {
        self.patch(
            &format!("/api/users/{}", encode_segment(username)),
            &json!({ "disabled": disabled }),
        )
        .await
    }

    pub async fn set_user_admin(&self, username: &str, admin: bool) -> Result<AdminUser, ApiError> {
        self.patch(
            &format!("/api/users/{}", encode_segment(username)),
            &json!({ "admin": admin }),
        )
        .await
    }

    pub async fn set_user_quota(
        &self,
        username: &str,
        quota_bytes: Option<i64>,
    ) -> Result<AdminUser, ApiError> {
        self.patch(
            &format!("/api/users/{}", encode_segment(username)),
            &json!({ "quota_bytes": quota_bytes }),
        )
        .await
    }

    pub async fn delete_user(&self, username: &str) -> Result<(), ApiError> {
        self.delete(&format!("/api/users/{}", encode_segment(username)))
            .await
    }

    pub async fn recover_user(
        &self,
        username: &str,
        password: Option<&str>,
        keep_totp: bool,
        keep_passkeys: bool,
    ) -> Result<RecoveryResult, ApiError> {
        let mut body = json!({
            "keep_totp": keep_totp,
            "keep_passkeys": keep_passkeys,
        });
        if let Some(password) = password.filter(|value| !value.is_empty()) {
            body["password"] = json!(password);
        }
        self.post(
            &format!("/api/users/{}/recover", encode_segment(username)),
            &body,
        )
        .await
    }

    pub async fn logout_user(&self, username: &str) -> Result<LogoutUserResult, ApiError> {
        self.post_no_body(&format!("/api/users/{}/logout", encode_segment(username)))
            .await
    }

    pub async fn list_invites(&self) -> Result<Vec<InviteInfo>, ApiError> {
        let response: InvitesResponse = self.get("/api/invites").await?;
        Ok(response.invites)
    }

    pub async fn create_invite(
        &self,
        username: &str,
        display_name: Option<&str>,
        email: Option<&str>,
        expires_in_secs: Option<i64>,
    ) -> Result<CreatedInvite, ApiError> {
        let mut body = json!({ "username": username });
        if let Some(display_name) = display_name.filter(|value| !value.trim().is_empty()) {
            body["display_name"] = json!(display_name.trim());
        }
        if let Some(email) = email.filter(|value| !value.trim().is_empty()) {
            body["email"] = json!(email.trim());
        }
        if let Some(secs) = expires_in_secs {
            body["expires_in_secs"] = json!(secs);
        }
        self.post("/api/invites", &body).await
    }

    pub async fn revoke_invite(&self, id: i64) -> Result<(), ApiError> {
        self.delete(&format!("/api/invites/{id}")).await
    }

    pub async fn list_groups(&self) -> Result<Vec<GroupInfo>, ApiError> {
        let response: GroupsResponse = self.get("/api/groups").await?;
        Ok(response.groups)
    }

    pub async fn create_group(&self, name: &str) -> Result<GroupInfo, ApiError> {
        self.post("/api/groups", &json!({ "name": name })).await
    }

    pub async fn delete_group(&self, name: &str) -> Result<(), ApiError> {
        self.delete(&format!("/api/groups/{}", encode_segment(name)))
            .await
    }

    pub async fn add_group_member(&self, group: &str, username: &str) -> Result<(), ApiError> {
        self.post_no_body::<Value>(&format!(
            "/api/groups/{}/members/{}",
            encode_segment(group),
            encode_segment(username)
        ))
        .await?;
        Ok(())
    }

    pub async fn remove_group_member(&self, group: &str, username: &str) -> Result<(), ApiError> {
        self.delete(&format!(
            "/api/groups/{}/members/{}",
            encode_segment(group),
            encode_segment(username)
        ))
        .await
    }

    pub async fn list_audit(
        &self,
        limit: u32,
        action: Option<&str>,
        subject: Option<&str>,
        before: Option<i64>,
    ) -> Result<AuditPage, ApiError> {
        let mut query = url::form_urlencoded::Serializer::new(String::new());
        query.append_pair("limit", &limit.to_string());
        if let Some(action) = action.map(str::trim).filter(|value| !value.is_empty()) {
            query.append_pair("action", action);
        }
        if let Some(subject) = subject.map(str::trim).filter(|value| !value.is_empty()) {
            query.append_pair("subject", subject);
        }
        if let Some(before) = before {
            query.append_pair("before", &before.to_string());
        }
        self.get(&format!("/api/audit?{}", query.finish())).await
    }

    pub async fn verify_audit(&self) -> Result<AuditVerifyResult, ApiError> {
        self.get("/api/audit/verify").await
    }
}

#[derive(Debug, Clone, Default, PartialEq, Deserialize)]
pub struct MeInfo {
    #[serde(default)]
    pub username: String,
    #[serde(default)]
    pub display_name: Option<String>,
    #[serde(default)]
    pub email: Option<String>,
    #[serde(default)]
    pub is_admin: bool,
    #[serde(default)]
    pub password_login: bool,
    #[serde(default)]
    pub must_change_password: bool,
    #[serde(default)]
    pub must_setup_mfa: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Deserialize)]
pub struct PasskeyInfo {
    #[serde(default)]
    pub id: i64,
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub created_at: i64,
    #[serde(default)]
    pub last_used_at: Option<i64>,
}

#[derive(Debug, Clone, Default, PartialEq, Deserialize)]
pub struct ProfileUpdate {
    #[serde(default)]
    pub display_name: Option<String>,
    #[serde(default)]
    pub email: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Deserialize)]
pub struct SessionInfo {
    #[serde(default)]
    pub id: i64,
    #[serde(default)]
    pub current: bool,
    #[serde(default)]
    pub created_at: i64,
    #[serde(default)]
    pub last_seen_at: i64,
    #[serde(default)]
    pub expires_at: i64,
    #[serde(default)]
    pub ip: Option<String>,
    #[serde(default)]
    pub user_agent: Option<String>,
    #[serde(default)]
    pub label: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Deserialize)]
struct SessionsResponse {
    #[serde(default)]
    sessions: Vec<SessionInfo>,
}

#[derive(Debug, Clone, Default, PartialEq, Deserialize)]
pub struct AppPasswordInfo {
    #[serde(default)]
    pub id: i64,
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub scopes: Vec<String>,
    #[serde(default)]
    pub expires_at: Option<i64>,
    #[serde(default)]
    pub created_at: i64,
    #[serde(default)]
    pub last_used_at: Option<i64>,
}

#[derive(Debug, Clone, Default, PartialEq, Deserialize)]
struct AppPasswordsResponse {
    #[serde(default)]
    app_passwords: Vec<AppPasswordInfo>,
}

#[derive(Debug, Clone, Default, PartialEq, Deserialize)]
pub struct CreatedAppPassword {
    #[serde(flatten)]
    pub info: AppPasswordInfo,
    #[serde(default)]
    pub token: String,
}

#[derive(Debug, Clone, Default, PartialEq, Deserialize)]
pub struct TotpStatus {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub recovery_codes_remaining: i64,
}

#[derive(Debug, Clone, Default, PartialEq, Deserialize)]
pub struct TotpBegin {
    #[serde(default)]
    pub secret: String,
    #[serde(default)]
    pub otpauth_url: String,
    #[serde(default)]
    pub qr_svg: String,
}

#[derive(Debug, Clone, Default, PartialEq, Deserialize)]
pub struct TotpEnableResult {
    #[serde(default)]
    pub recovery_codes: Vec<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Deserialize)]
pub struct AdminUser {
    #[serde(default)]
    pub id: i64,
    #[serde(default)]
    pub username: String,
    #[serde(default)]
    pub display_name: Option<String>,
    #[serde(default)]
    pub email: Option<String>,
    #[serde(default)]
    pub is_admin: bool,
    #[serde(default)]
    pub disabled: bool,
    #[serde(default)]
    pub must_change_password: bool,
    #[serde(default)]
    pub must_setup_mfa: bool,
    #[serde(default)]
    pub created_at: i64,
    #[serde(default)]
    pub last_login_at: Option<i64>,
    #[serde(default)]
    pub quota_bytes: Option<i64>,
    #[serde(default)]
    pub used_bytes: i64,
}

#[derive(Debug, Clone, Default, PartialEq, Deserialize)]
pub struct UsersPage {
    #[serde(default)]
    pub users: Vec<AdminUser>,
    #[serde(default)]
    pub next_cursor: Option<i64>,
    #[serde(default)]
    pub has_more: bool,
}

/// One loaded admin tab payload.
pub enum TabData {
    Users(UsersPage),
    Invites(Vec<InviteInfo>),
    Groups(Vec<GroupInfo>),
    Audit(AuditPage),
}

#[derive(Debug, Clone, Default, PartialEq, Serialize)]
pub struct NewAdminUser {
    pub username: String,
    pub password: String,
    pub admin: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub quota_bytes: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub display_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub email: Option<String>,
    pub must_change_password: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Deserialize)]
pub struct RecoveryResult {
    #[serde(default)]
    pub username: String,
    #[serde(default)]
    pub password: Option<String>,
    #[serde(default)]
    pub sessions_dropped: i64,
    #[serde(default)]
    pub passkeys_removed: i64,
    #[serde(default)]
    pub app_passwords_revoked: i64,
    #[serde(default)]
    pub totp_disabled: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Deserialize)]
pub struct LogoutUserResult {
    #[serde(default)]
    pub sessions_revoked: i64,
}

#[derive(Debug, Clone, Default, PartialEq, Deserialize)]
pub struct InviteInfo {
    #[serde(default)]
    pub id: i64,
    #[serde(default)]
    pub username: String,
    #[serde(default)]
    pub display_name: Option<String>,
    #[serde(default)]
    pub email: Option<String>,
    #[serde(default)]
    pub created_at: i64,
    #[serde(default)]
    pub expires_at: i64,
    #[serde(default)]
    pub expired: bool,
    #[serde(default)]
    pub used: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Deserialize)]
struct InvitesResponse {
    #[serde(default)]
    invites: Vec<InviteInfo>,
}

#[derive(Debug, Clone, Default, PartialEq, Deserialize)]
pub struct CreatedInvite {
    #[serde(default)]
    pub id: i64,
    #[serde(default)]
    pub username: String,
    #[serde(default)]
    pub display_name: Option<String>,
    #[serde(default)]
    pub email: Option<String>,
    #[serde(default)]
    pub created_at: i64,
    #[serde(default)]
    pub expires_at: i64,
    #[serde(default)]
    pub url: String,
}

#[derive(Debug, Clone, Default, PartialEq, Deserialize)]
pub struct GroupInfo {
    #[serde(default)]
    pub id: i64,
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub created_at: i64,
    #[serde(default)]
    pub members: Vec<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Deserialize)]
struct GroupsResponse {
    #[serde(default)]
    groups: Vec<GroupInfo>,
}

#[derive(Debug, Clone, Default, PartialEq, Deserialize)]
pub struct AuditEntryView {
    #[serde(default)]
    pub id: i64,
    #[serde(default)]
    pub ts: i64,
    #[serde(default)]
    pub actor_id: Option<i64>,
    #[serde(default)]
    pub actor: Option<String>,
    #[serde(default)]
    pub action: String,
    #[serde(default)]
    pub subject: String,
    #[serde(default)]
    pub details: Value,
}

#[derive(Debug, Clone, Default, PartialEq, Deserialize)]
pub struct AuditPage {
    #[serde(default)]
    pub entries: Vec<AuditEntryView>,
    #[serde(default)]
    pub has_more: bool,
    #[serde(default)]
    pub next_before: Option<i64>,
}

#[derive(Debug, Clone, Default, PartialEq, Deserialize)]
pub struct AuditVerifyResult {
    #[serde(default)]
    pub ok: bool,
    #[serde(default)]
    pub entries: i64,
    #[serde(default)]
    pub checkpoints: i64,
    #[serde(default)]
    pub pruned_checkpoints: i64,
    #[serde(default)]
    pub signed_checkpoints: i64,
    #[serde(default)]
    pub verified_signatures: i64,
    #[serde(default)]
    pub unsigned_checkpoints: i64,
    #[serde(default)]
    pub signature_errors: i64,
    #[serde(default)]
    pub anchors_checked: i64,
    #[serde(default)]
    pub rollback_detected: bool,
    #[serde(default)]
    pub trust_source: String,
    #[serde(default)]
    pub first_bad: Option<i64>,
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
    use super::*;
    use std::io::{Read, Write};
    use std::net::TcpListener;

    fn stub_server(
        request_log: impl FnOnce(String) + Send + 'static,
        status: &'static str,
        body: &'static str,
    ) -> String {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut buffer = [0u8; 8192];
            let read = stream.read(&mut buffer).unwrap_or(0);
            let request = String::from_utf8_lossy(&buffer[..read]).to_string();
            request_log(request);
            let response = format!(
                "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = stream.write_all(response.as_bytes());
        });
        format!("http://{address}")
    }

    #[tokio::test]
    async fn session_client_sends_bearer_and_decodes_security_lists() {
        let (tx, rx) = std::sync::mpsc::channel();
        let server = stub_server(
            move |request| {
                let _ = tx.send(request);
            },
            "200 OK",
            r#"{"sessions":[{"id":3,"current":true,"created_at":1,"last_seen_at":2,"expires_at":9,"user_agent":"UA","label":"Laptop"}]}"#,
        );
        let client = SessionClient::new(&server, "session-token").unwrap();
        let sessions = client.sessions().await.unwrap();
        assert_eq!(sessions.len(), 1);
        assert_eq!(sessions[0].id, 3);
        let request = rx.recv().unwrap().to_ascii_lowercase();
        assert!(request.contains("authorization: bearer session-token"));
        assert!(request.starts_with("get /api/me/sessions "));
    }

    #[tokio::test]
    async fn reauth_header_and_forbidden_errors_are_classified() {
        let (tx, rx) = std::sync::mpsc::channel();
        let server = stub_server(
            move |request| {
                let _ = tx.send(request);
            },
            "204 No Content",
            "",
        );
        let client = SessionClient::new(&server, "session-token")
            .unwrap()
            .with_reauth("reauth-token");
        client.change_password("a-long-new-password").await.unwrap();
        let request = rx.recv().unwrap();
        assert!(request.contains("x-reauth-token: reauth-token"));
        assert!(request.contains("a-long-new-password"));

        let server = stub_server(
            |_| {},
            "403 Forbidden",
            r#"{"error":"re-authentication required; confirm your password"}"#,
        );
        let client = SessionClient::new(&server, "session-token").unwrap();
        assert_eq!(
            client.reauth("pw", "123456").await.unwrap_err(),
            ApiError::ReauthRequired
        );
    }

    #[test]
    fn path_segments_and_admin_types_decode() {
        assert_eq!(encode_segment("alice smith"), "alice%20smith");
        let page: UsersPage = serde_json::from_str(
            r#"{"users":[{"id":2,"username":"bob","is_admin":true,"disabled":false,"used_bytes":10,"quota_bytes":null}],"has_more":false}"#,
        )
        .unwrap();
        assert_eq!(page.users[0].username, "bob");
        let verify: AuditVerifyResult =
            serde_json::from_str(r#"{"ok":true,"entries":4,"trust_source":"none"}"#).unwrap();
        assert!(verify.ok);
        assert_eq!(verify.entries, 4);
    }
}
