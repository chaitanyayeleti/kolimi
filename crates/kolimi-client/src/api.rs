//! Typed HTTP client foundation for the native Kolimi JSON APIs.
//!
//! Uses the scoped app password with HTTP Basic auth, keeps server authz and
//! CSRF rules intact, and maps HTTP failures into stable app errors for the
//! native screens.

use std::collections::HashSet;
use std::fmt;
use std::path::{Path, PathBuf};
use std::time::Duration;

use fastcdc::v2020::StreamCDC;
use futures_util::StreamExt;
use kolimi_chunk::{AVG_CHUNK_SIZE, ChunkRef, Hash, MAX_CHUNK_SIZE, MIN_CHUNK_SIZE, Manifest};
use reqwest::{Method, StatusCode};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use tokio::io::AsyncWriteExt;
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

/// A stable error surface for native API calls.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ApiError {
    Unauthorized,
    Forbidden,
    NotFound,
    Unsupported,
    Conflict,
    RateLimited,
    ReauthRequired,
    Rejected(String),
    Http { status: u16, message: String },
    Network(String),
    Io(String),
    Cancelled,
    Decode(String),
}

impl ApiError {
    pub fn from_response(status: StatusCode, body: &str) -> Self {
        let message = serde_json::from_str::<serde_json::Value>(body)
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
            });
        match status {
            StatusCode::UNAUTHORIZED => ApiError::Unauthorized,
            StatusCode::FORBIDDEN
                if message
                    .to_ascii_lowercase()
                    .contains("re-authentication required") =>
            {
                ApiError::ReauthRequired
            }
            StatusCode::FORBIDDEN => ApiError::Forbidden,
            StatusCode::NOT_FOUND => ApiError::NotFound,
            StatusCode::CONFLICT => ApiError::Conflict,
            StatusCode::TOO_MANY_REQUESTS => ApiError::RateLimited,
            other => ApiError::Http {
                status: other.as_u16(),
                message,
            },
        }
    }

    pub const fn is_unauthorized(&self) -> bool {
        matches!(self, ApiError::Unauthorized)
    }
}

impl fmt::Display for ApiError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ApiError::Unauthorized => f.write_str("sign in again — credentials were rejected"),
            ApiError::Forbidden => f.write_str("you do not have permission for this action"),
            ApiError::NotFound => f.write_str("not found"),
            ApiError::Unsupported => f.write_str("no preview is available for this file"),
            ApiError::Conflict => f.write_str("that item already exists"),
            ApiError::RateLimited => f.write_str("too many attempts — wait a minute and try again"),
            ApiError::ReauthRequired => {
                f.write_str("confirm your password and two-factor code to continue")
            }
            ApiError::Rejected(message) => f.write_str(message),
            ApiError::Http { status, message } => {
                write!(f, "server returned HTTP {status}: {message}")
            }
            ApiError::Network(message) => write!(f, "cannot reach server: {message}"),
            ApiError::Io(message) => write!(f, "{message}"),
            ApiError::Cancelled => f.write_str("transfer cancelled"),
            ApiError::Decode(message) => write!(f, "unexpected server response: {message}"),
        }
    }
}

impl std::error::Error for ApiError {}

/// One directory listing page from `GET /api/browse`.
#[derive(Debug, Clone, Default, PartialEq, Deserialize)]
pub struct BrowseResponse {
    #[serde(default)]
    pub path: String,
    #[serde(default)]
    pub encrypted: bool,
    #[serde(default)]
    pub parent: Option<String>,
    #[serde(default)]
    pub entries: Vec<BrowseEntry>,
    #[serde(default)]
    pub has_more: bool,
    #[serde(default)]
    pub next_cursor: Option<String>,
}

/// One entry in a directory listing.
#[derive(Debug, Clone, Default, PartialEq, Deserialize)]
pub struct BrowseEntry {
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub path: String,
    #[serde(default)]
    pub kind: String,
    #[serde(default)]
    pub size: u64,
    #[serde(default)]
    pub modified_at: i64,
    #[serde(default)]
    pub etag: String,
    #[serde(default)]
    pub shared: bool,
    #[serde(default)]
    pub owner: Option<String>,
    #[serde(default)]
    pub permission: Option<String>,
    #[serde(default)]
    pub encrypted: bool,
    /// Decoded client-side display path (filled in after decrypting names).
    #[serde(default)]
    pub display_path: String,
}

impl BrowseEntry {
    pub fn is_dir(&self) -> bool {
        self.kind == "dir"
    }
}

/// One page from `GET /api/trash`.
#[derive(Debug, Clone, Default, PartialEq, Deserialize)]
pub struct TrashResponse {
    #[serde(default)]
    pub entries: Vec<TrashEntry>,
    #[serde(default)]
    pub has_more: bool,
    #[serde(default)]
    pub next_cursor: Option<String>,
}

/// One recoverable deleted item.
#[derive(Debug, Clone, Default, PartialEq, Deserialize)]
pub struct TrashEntry {
    #[serde(default)]
    pub id: i64,
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub original_path: Option<String>,
    #[serde(default)]
    pub kind: String,
    #[serde(default)]
    pub size: u64,
}

impl TrashEntry {
    pub fn is_dir(&self) -> bool {
        self.kind == "dir"
    }
}

/// Request body for `POST /api/shares`.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct NewShare {
    pub path: String,
    pub kind: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub recipient: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub permission: Option<String>,
    /// `None` lets the server generate a link password; `Some("")` disables it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub password: Option<String>,
    /// Seconds; `Some(0)` means never expires.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expires_in_secs: Option<i64>,
}

/// One historical version of a file.
#[derive(Debug, Clone, Default, PartialEq, Deserialize)]
pub struct VersionEntry {
    #[serde(default)]
    pub id: i64,
    #[serde(default)]
    pub size: u64,
    #[serde(default)]
    pub created_at: i64,
    #[serde(default)]
    pub content_id: String,
}

/// Storage usage from `GET /api/me/usage`.
#[derive(Debug, Clone, Default, PartialEq, Deserialize)]
pub struct UsageInfo {
    #[serde(default)]
    pub used_bytes: u64,
    #[serde(default)]
    pub quota_bytes: Option<i64>,
    #[serde(default)]
    pub effective_quota_bytes: u64,
    #[serde(default)]
    pub used_percent: u64,
}

/// Request body for `PATCH /api/shares/{id}`. Omitted fields stay unchanged;
/// for links `password: ""` clears a password and `expires_in_secs: 0`
/// removes expiry.
#[derive(Debug, Clone, Default, PartialEq, Serialize)]
pub struct UpdateShare {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub permission: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub password: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expires_in_secs: Option<i64>,
}

/// Response from `GET /api/shares/owned`.
#[derive(Debug, Clone, Default, PartialEq, Deserialize)]
pub struct OwnedSharesResponse {
    #[serde(default)]
    pub shares: Vec<ShareEntry>,
}

/// Response from `GET /api/shares/received`.
#[derive(Debug, Clone, Default, PartialEq, Deserialize)]
pub struct ReceivedSharesResponse {
    #[serde(default)]
    pub mounts: Vec<ReceivedMount>,
}

/// One share created by the signed-in user.
#[derive(Debug, Clone, Default, PartialEq, Deserialize)]
pub struct ShareEntry {
    #[serde(default)]
    pub id: i64,
    #[serde(default)]
    pub kind: String,
    #[serde(default)]
    pub permission: String,
    #[serde(default)]
    pub recipient: Option<String>,
    #[serde(default)]
    pub path: String,
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub is_dir: bool,
    #[serde(default)]
    pub encrypted: bool,
    #[serde(default)]
    pub upload_only: bool,
    #[serde(default)]
    pub token: Option<String>,
    #[serde(default)]
    pub url: Option<String>,
    #[serde(default)]
    pub password: Option<String>,
    #[serde(default)]
    pub expires_at: Option<i64>,
    #[serde(default)]
    pub max_files: Option<i64>,
    #[serde(default)]
    pub max_bytes: Option<i64>,
    #[serde(default)]
    pub uploaded_files: i64,
    #[serde(default)]
    pub uploaded_bytes: i64,
    #[serde(default)]
    pub created_at: i64,
    #[serde(default)]
    pub missing: bool,
    /// Decoded display path (filled client-side for encrypted shares).
    #[serde(default)]
    pub display_path: String,
}

impl ShareEntry {
    pub fn is_link(&self) -> bool {
        self.kind == "link"
    }
}

/// One share mounted into the signed-in user's tree.
#[derive(Debug, Clone, Default, PartialEq, Deserialize)]
pub struct ReceivedMount {
    #[serde(default)]
    pub share_id: i64,
    #[serde(default)]
    pub owner: String,
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub mount: String,
    #[serde(default)]
    pub kind: String,
    #[serde(default)]
    pub permission: String,
    #[serde(default)]
    pub size: u64,
    #[serde(default)]
    pub modified_at: i64,
    #[serde(default)]
    pub encrypted: bool,
    #[serde(default)]
    pub wrapped_name: Option<String>,
}

impl ReceivedMount {
    pub fn is_dir(&self) -> bool {
        self.kind == "dir"
    }
}

/// Response from `GET /api/search`.
#[derive(Debug, Clone, Default, PartialEq, Deserialize)]
pub struct SearchResponse {
    #[serde(default)]
    pub query: String,
    #[serde(default)]
    pub results: Vec<SearchHit>,
}

/// One search result across the caller's files.
#[derive(Debug, Clone, Default, PartialEq, Deserialize)]
pub struct SearchHit {
    #[serde(default)]
    pub path: String,
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub is_dir: bool,
    #[serde(default)]
    pub size: u64,
    #[serde(default)]
    pub modified_at: i64,
    #[serde(default)]
    pub score: f32,
    #[serde(default)]
    pub snippet: String,
}

/// A native preview returned by `GET /api/preview`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PreviewData {
    /// A server-rendered PNG thumbnail.
    Image(Vec<u8>),
    /// A plain-text head of the file.
    Text(String),
}

/// An authenticated native API client for one account.
#[derive(Clone)]
pub struct ApiClient {
    base: String,
    username: String,
    token: String,
    http: reqwest::Client,
}

impl fmt::Debug for ApiClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ApiClient")
            .field("base", &self.base)
            .field("username", &self.username)
            .finish_non_exhaustive()
    }
}

impl ApiClient {
    /// Creates a client for `server` using an app-password `token`.
    pub fn new(server: &str, username: &str, token: &str) -> Result<Self, String> {
        let http = crate::http::client_builder()?
            .user_agent(format!("Kolimi Desktop/{}", env!("CARGO_PKG_VERSION")))
            .connect_timeout(Duration::from_secs(15))
            .timeout(Duration::from_secs(60))
            .build()
            .map_err(|error| format!("could not initialize HTTP client: {error}"))?;
        Ok(Self {
            base: server.trim_end_matches('/').to_string(),
            username: username.to_string(),
            token: token.to_string(),
            http,
        })
    }

    pub fn base_url(&self) -> &str {
        &self.base
    }

    /// Absolute URL for `path` (`/api/...` or `api/...`), resolved under the
    /// configured server origin.
    pub fn url(&self, path: &str) -> String {
        let trimmed = path.trim_start_matches('/');
        format!("{}/{trimmed}", self.base)
    }

    async fn send<T: DeserializeOwned>(
        &self,
        method: Method,
        path: &str,
        body: Option<String>,
    ) -> Result<T, ApiError> {
        let mut request = self
            .http
            .request(method, self.url(path))
            .basic_auth(&self.username, Some(&self.token))
            .header(reqwest::header::ACCEPT, "application/json");
        if let Some(body) = body {
            request = request
                .header(reqwest::header::CONTENT_TYPE, "application/json")
                .body(body);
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
        if !status.is_success() {
            return Err(ApiError::from_response(status, &text));
        }
        if text.trim().is_empty() {
            return serde_json::from_str("null")
                .map_err(|error| ApiError::Decode(error.to_string()));
        }
        serde_json::from_str(&text).map_err(|error| ApiError::Decode(error.to_string()))
    }

    pub async fn get_json<T: DeserializeOwned>(&self, path: &str) -> Result<T, ApiError> {
        self.send(Method::GET, path, None).await
    }
    /// Fetches raw bytes (chunk downloads) with the app-password credential.
    pub async fn get_bytes(&self, path: &str) -> Result<Vec<u8>, ApiError> {
        let response = self
            .http
            .get(self.url(path))
            .basic_auth(&self.username, Some(&self.token))
            .send()
            .await
            .map_err(|error| ApiError::Network(error.to_string()))?;
        let status = response.status();
        if !status.is_success() {
            let text = response.text().await.unwrap_or_default();
            return Err(ApiError::from_response(status, &text));
        }
        response
            .bytes()
            .await
            .map(|bytes| bytes.to_vec())
            .map_err(|error| ApiError::Network(error.to_string()))
    }

    /// PUTs raw bytes (share metadata/key blobs) with the app-password credential.
    pub async fn put_bytes(&self, path: &str, data: &[u8]) -> Result<(), ApiError> {
        let response = self
            .http
            .put(self.url(path))
            .basic_auth(&self.username, Some(&self.token))
            .header(reqwest::header::CONTENT_TYPE, "application/octet-stream")
            .body(data.to_vec())
            .send()
            .await
            .map_err(|error| ApiError::Network(error.to_string()))?;
        let status = response.status();
        if status.is_success() {
            return Ok(());
        }
        let text = response.text().await.unwrap_or_default();
        Err(ApiError::from_response(status, &text))
    }

    pub async fn post_json<B: Serialize, T: DeserializeOwned>(
        &self,
        path: &str,
        body: &B,
    ) -> Result<T, ApiError> {
        let encoded =
            serde_json::to_string(body).map_err(|error| ApiError::Decode(error.to_string()))?;
        self.send(Method::POST, path, Some(encoded)).await
    }

    pub async fn patch_json<B: Serialize, T: DeserializeOwned>(
        &self,
        path: &str,
        body: &B,
    ) -> Result<T, ApiError> {
        let encoded =
            serde_json::to_string(body).map_err(|error| ApiError::Decode(error.to_string()))?;
        self.send(Method::PATCH, path, Some(encoded)).await
    }

    pub async fn put_empty(&self, path: &str) -> Result<(), ApiError> {
        let _: serde_json::Value = self.send(Method::PUT, path, None).await?;
        Ok(())
    }

    pub async fn delete(&self, path: &str) -> Result<(), ApiError> {
        let _: serde_json::Value = self.send(Method::DELETE, path, None).await?;
        Ok(())
    }

    /// Lists one directory of the account tree through `GET /api/browse`,
    /// following pagination until every entry is loaded.
    pub async fn browse(&self, path: &str) -> Result<BrowseResponse, ApiError> {
        let make_query = |cursor: Option<&str>| {
            let mut query = url::form_urlencoded::Serializer::new(String::new());
            query.append_pair("path", path);
            query.append_pair("limit", "5000");
            if let Some(cursor) = cursor {
                query.append_pair("cursor", cursor);
            }
            query.finish()
        };
        let mut response: BrowseResponse = self
            .get_json(&format!("/api/browse?{}", make_query(None)))
            .await?;
        let mut pages = 0_usize;
        while response.has_more {
            let Some(cursor) = response.next_cursor.clone().filter(|c| !c.is_empty()) else {
                break;
            };
            pages += 1;
            if pages > 1000 {
                break;
            }
            let page: BrowseResponse = self
                .get_json(&format!("/api/browse?{}", make_query(Some(&cursor))))
                .await?;
            let moved = !page.entries.is_empty();
            response.entries.extend(page.entries);
            response.has_more = page.has_more;
            response.next_cursor = page.next_cursor;
            if !moved && !response.has_more {
                break;
            }
        }
        Ok(response)
    }

    fn dav_url(&self, path: &str) -> String {
        let mut out = format!("{}/dav", self.base);
        for segment in path
            .trim_matches('/')
            .split('/')
            .filter(|segment| !segment.is_empty())
        {
            let encoded: String =
                url::form_urlencoded::byte_serialize(segment.as_bytes()).collect();
            out.push('/');
            out.push_str(&encoded.replace('+', "%20"));
        }
        if path.is_empty() || path == "/" {
            out.push('/');
        }
        out
    }

    async fn dav_request(&self, method: Method, path: &str) -> Result<reqwest::Response, ApiError> {
        let response = self
            .http
            .request(method, self.dav_url(path))
            .basic_auth(&self.username, Some(&self.token))
            .send()
            .await
            .map_err(|error| ApiError::Network(error.to_string()))?;
        let status = response.status();
        if status.is_success() {
            return Ok(response);
        }
        let text = response.text().await.unwrap_or_default();
        if status == StatusCode::METHOD_NOT_ALLOWED && text.trim().is_empty() {
            return Err(ApiError::Conflict);
        }
        Err(ApiError::from_response(status, &text))
    }

    /// Creates one folder under `parent` through WebDAV MKCOL.
    pub async fn create_folder(&self, parent: &str, name: &str) -> Result<(), ApiError> {
        let target = join_remote_path(parent, name);
        let method =
            Method::from_bytes(b"MKCOL").map_err(|error| ApiError::Decode(error.to_string()))?;
        self.dav_request(method, &target).await?;
        Ok(())
    }

    /// Renames or moves one node (metadata-only, works for encrypted nodes).
    pub async fn move_node(&self, from: &str, to: &str) -> Result<(), ApiError> {
        let body = serde_json::json!({ "from": from, "to": to });
        let _: serde_json::Value = self.post_json("/api/files/move", &body).await?;
        Ok(())
    }

    /// Moves one node to the server trash through WebDAV DELETE.
    pub async fn trash_path(&self, path: &str) -> Result<(), ApiError> {
        self.dav_request(Method::DELETE, path).await?;
        Ok(())
    }

    /// Copies one plaintext node through WebDAV COPY without overwriting.
    pub async fn copy_node(&self, from: &str, to: &str) -> Result<(), ApiError> {
        let method =
            Method::from_bytes(b"COPY").map_err(|error| ApiError::Decode(error.to_string()))?;
        let response = self
            .http
            .request(method, self.dav_url(from))
            .basic_auth(&self.username, Some(&self.token))
            .header(
                reqwest::header::HeaderName::from_static("destination"),
                self.dav_url(to),
            )
            .header(reqwest::header::HeaderName::from_static("overwrite"), "F")
            .send()
            .await
            .map_err(|error| ApiError::Network(error.to_string()))?;
        let status = response.status();
        if status.is_success() {
            return Ok(());
        }
        if status == StatusCode::PRECONDITION_FAILED || status == StatusCode::CONFLICT {
            return Err(ApiError::Conflict);
        }
        let text = response.text().await.unwrap_or_default();
        Err(ApiError::from_response(status, &text))
    }

    /// Downloads a plaintext file through WebDAV GET, streaming chunks to
    /// `destination` with progress callbacks. Cancelling `cancel` aborts the
    /// transfer and removes the partial file; failed transfers remove it too.
    pub async fn download_file_stream<F>(
        &self,
        path: &str,
        destination: &Path,
        cancel: CancellationToken,
        on_progress: F,
    ) -> Result<(), ApiError>
    where
        F: Fn(u64, Option<u64>) + Send + Sync + 'static,
    {
        if cancel.is_cancelled() {
            return Err(ApiError::Cancelled);
        }
        let request = self
            .http
            .get(self.dav_url(path))
            .basic_auth(&self.username, Some(&self.token))
            .timeout(Duration::from_secs(60 * 60));
        let response = tokio::select! {
            biased;
            _ = cancel.cancelled() => return Err(ApiError::Cancelled),
            result = request.send() => result.map_err(|error| {
                if cancel.is_cancelled() {
                    ApiError::Cancelled
                } else {
                    ApiError::Network(error.to_string())
                }
            })?,
        };
        let status = response.status();
        if !status.is_success() {
            let text = response.text().await.unwrap_or_default();
            return Err(ApiError::from_response(status, &text));
        }
        let total = response.content_length();
        let parent = destination
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        let file_name = destination
            .file_name()
            .map(|name| name.to_string_lossy().into_owned())
            .unwrap_or_else(|| "download".to_string());
        static NEXT_TEMP: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
        let temp = parent.join(format!(
            ".{file_name}.part-{}-{}",
            std::process::id(),
            NEXT_TEMP.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        ));
        let mut file = tokio::fs::File::create(&temp).await.map_err(|error| {
            ApiError::Io(format!(
                "could not create local file {}: {error}",
                destination.display()
            ))
        })?;
        on_progress(0, total);
        let result: Result<(), ApiError> = async {
            let mut stream = response.bytes_stream();
            let mut written = 0_u64;
            loop {
                let next = tokio::select! {
                    biased;
                    _ = cancel.cancelled() => return Err(ApiError::Cancelled),
                    next = stream.next() => next,
                };
                match next {
                    Some(Ok(chunk)) => {
                        file.write_all(&chunk).await.map_err(|error| {
                            ApiError::Io(format!("could not write local file: {error}"))
                        })?;
                        written += chunk.len() as u64;
                        on_progress(written, total);
                    }
                    Some(Err(error)) => return Err(ApiError::Network(error.to_string())),
                    None => break,
                }
            }
            file.flush()
                .await
                .map_err(|error| ApiError::Io(format!("could not save local file: {error}")))?;
            if cancel.is_cancelled() {
                return Err(ApiError::Cancelled);
            }
            Ok(())
        }
        .await;
        drop(file);
        if result.is_err() {
            let _ = tokio::fs::remove_file(&temp).await;
            return result;
        }
        tokio::fs::rename(&temp, destination)
            .await
            .map_err(|error| {
                let _ = std::fs::remove_file(&temp);
                ApiError::Io(format!("could not save local file: {error}"))
            })
    }

    /// Downloads a small file into memory through WebDAV GET, refusing
    /// files larger than `max_bytes` without buffering them (`Ok(None)`).
    pub async fn download_file_bytes(
        &self,
        path: &str,
        max_bytes: u64,
    ) -> Result<Option<Vec<u8>>, ApiError> {
        let response = self
            .http
            .get(self.dav_url(path))
            .basic_auth(&self.username, Some(&self.token))
            .timeout(Duration::from_secs(60))
            .send()
            .await
            .map_err(|error| ApiError::Network(error.to_string()))?;
        let status = response.status();
        if !status.is_success() {
            let text = response.text().await.unwrap_or_default();
            return Err(ApiError::from_response(status, &text));
        }
        if response
            .content_length()
            .is_some_and(|length| length > max_bytes)
        {
            return Ok(None);
        }
        let mut out = Vec::new();
        let mut stream = response.bytes_stream();
        while let Some(chunk) = stream.next().await {
            let chunk = chunk.map_err(|error| ApiError::Network(error.to_string()))?;
            if out.len() as u64 + chunk.len() as u64 > max_bytes {
                return Ok(None);
            }
            out.extend_from_slice(&chunk);
        }
        Ok(Some(out))
    }

    /// Uploads a local file to `path` through WebDAV PUT, streaming chunks
    /// from disk instead of loading the whole file into memory.
    ///
    /// `on_progress(sent, total)` is called as chunks are read. Cancelling
    /// `cancel` aborts an in-flight transfer and returns [`ApiError::Cancelled`].
    pub async fn upload_file_stream<F>(
        &self,
        path: &str,
        local: &Path,
        cancel: CancellationToken,
        on_progress: F,
    ) -> Result<(), ApiError>
    where
        F: Fn(u64, u64) + Send + Sync + 'static,
    {
        if cancel.is_cancelled() {
            return Err(ApiError::Cancelled);
        }
        let total = tokio::fs::metadata(local)
            .await
            .map_err(|error| {
                ApiError::Io(format!(
                    "could not read local file {}: {error}",
                    local.display()
                ))
            })?
            .len();
        let file = tokio::fs::File::open(local).await.map_err(|error| {
            ApiError::Io(format!(
                "could not open local file {}: {error}",
                local.display()
            ))
        })?;
        on_progress(0, total);
        const CHUNK_SIZE: usize = 64 * 1024;
        let stream = futures_util::stream::unfold(
            (file, 0_u64, cancel.clone(), on_progress),
            move |(mut file, sent, cancel, on_progress)| async move {
                if cancel.is_cancelled() {
                    return Some((
                        Err(std::io::Error::new(
                            std::io::ErrorKind::Interrupted,
                            "upload cancelled",
                        )),
                        (file, sent, cancel, on_progress),
                    ));
                }
                let mut buffer = vec![0_u8; CHUNK_SIZE];
                match tokio::io::AsyncReadExt::read(&mut file, &mut buffer).await {
                    Ok(0) => None,
                    Ok(read) => {
                        buffer.truncate(read);
                        let sent = sent + read as u64;
                        on_progress(sent, total);
                        Some((Ok(buffer), (file, sent, cancel, on_progress)))
                    }
                    Err(error) => Some((Err(error), (file, sent, cancel, on_progress))),
                }
            },
        );
        let request = self
            .http
            .put(self.dav_url(path))
            .basic_auth(&self.username, Some(&self.token))
            .timeout(Duration::from_secs(60 * 60))
            .header(reqwest::header::CONTENT_LENGTH, total)
            .body(reqwest::Body::wrap_stream(stream));
        let response = tokio::select! {
            biased;
            _ = cancel.cancelled() => return Err(ApiError::Cancelled),
            result = request.send() => result.map_err(|error| {
                if cancel.is_cancelled() {
                    ApiError::Cancelled
                } else {
                    ApiError::Network(error.to_string())
                }
            })?,
        };
        let status = response.status();
        if status.is_success() {
            return Ok(());
        }
        let text = response.text().await.unwrap_or_default();
        Err(ApiError::from_response(status, &text))
    }

    /// Uploads a local file through the content-addressed chunk API:
    /// FastCDC chunk scan, `/api/chunks/exist` preflight, missing chunk PUTs
    /// and an atomic manifest commit at `path`. Re-uploading/retrying reuses
    /// chunks the server already has.
    pub async fn upload_file_chunked<F>(
        &self,
        path: &str,
        local: &Path,
        cancel: CancellationToken,
        on_progress: F,
    ) -> Result<(), ApiError>
    where
        F: Fn(u64, u64) + Send + Sync + 'static,
    {
        if cancel.is_cancelled() {
            return Err(ApiError::Cancelled);
        }
        let metadata = tokio::fs::metadata(local).await.map_err(|error| {
            ApiError::Io(format!(
                "could not read local file {}: {error}",
                local.display()
            ))
        })?;
        let initial_total = metadata.len();
        on_progress(0, initial_total);

        let manifest = scan_manifest(local.to_path_buf(), cancel.clone()).await?;
        let total = manifest.size;
        on_progress(0, total);

        let hashes: Vec<String> = manifest
            .chunks
            .iter()
            .map(|chunk| chunk.hash.to_hex())
            .collect();
        let mut exist_body = serde_json::json!({ "hashes": hashes });
        if !path.is_empty() {
            exist_body["path"] = serde_json::json!(path);
        }
        let exist: ChunkExistResponse = tokio::select! {
            biased;
            _ = cancel.cancelled() => return Err(ApiError::Cancelled),
            result = self.post_json("/api/chunks/exist", &exist_body) => result?,
        };
        let mut missing: HashSet<Hash> = exist
            .missing
            .iter()
            .filter_map(|hex| hex.parse::<Hash>().ok())
            .collect();

        if !missing.is_empty() {
            // Bound the in-flight chunks so scanning a large file at disk
            // speed cannot queue gigabytes of chunk buffers in memory.
            let (tx, mut rx) = mpsc::channel::<(Hash, Vec<u8>)>(4);
            let scan_local = local.to_path_buf();
            let scan_cancel = cancel.clone();
            let scan_handle = tokio::task::spawn_blocking(move || -> Result<(), ApiError> {
                let file = std::fs::File::open(&scan_local).map_err(|error| {
                    ApiError::Io(format!(
                        "could not open local file {}: {error}",
                        scan_local.display()
                    ))
                })?;
                let stream = StreamCDC::new(file, MIN_CHUNK_SIZE, AVG_CHUNK_SIZE, MAX_CHUNK_SIZE);
                for result in stream {
                    if scan_cancel.is_cancelled() {
                        return Err(ApiError::Cancelled);
                    }
                    let chunk = result.map_err(|error| {
                        ApiError::Io(format!(
                            "could not read local file {}: {error}",
                            scan_local.display()
                        ))
                    })?;
                    let hash = Hash::of(&chunk.data);
                    if tx.blocking_send((hash, chunk.data)).is_err() {
                        break;
                    }
                }
                Ok(())
            });
            let mut completed = 0_u64;
            loop {
                let next = tokio::select! {
                    biased;
                    _ = cancel.cancelled() => return Err(ApiError::Cancelled),
                    next = rx.recv() => next,
                };
                let Some((hash, data)) = next else {
                    break;
                };
                let len = data.len() as u64;
                if missing.contains(&hash) {
                    let chunk_path = chunk_url(path, &hash);
                    let upload = self
                        .http
                        .put(self.url(&chunk_path))
                        .basic_auth(&self.username, Some(&self.token))
                        .header(reqwest::header::CONTENT_TYPE, "application/octet-stream")
                        .body(data);
                    let response = tokio::select! {
                        biased;
                        _ = cancel.cancelled() => return Err(ApiError::Cancelled),
                        result = upload.send() => result.map_err(|error| {
                            if cancel.is_cancelled() {
                                ApiError::Cancelled
                            } else {
                                ApiError::Network(error.to_string())
                            }
                        })?,
                    };
                    let status = response.status();
                    if !status.is_success() {
                        let text = response.text().await.unwrap_or_default();
                        return Err(ApiError::from_response(status, &text));
                    }
                    missing.remove(&hash);
                }
                completed = completed.saturating_add(len);
                on_progress(completed.min(total), total);
            }
            let scan_result = scan_handle
                .await
                .map_err(|error| ApiError::Io(format!("chunking task failed: {error}")))?;
            scan_result?;
        }

        let query = url::form_urlencoded::Serializer::new(String::new())
            .append_pair("path", path)
            .finish();
        let body =
            serde_json::to_vec(&manifest).map_err(|error| ApiError::Decode(error.to_string()))?;
        let commit = self
            .http
            .put(self.url(&format!("/api/files?{query}")))
            .basic_auth(&self.username, Some(&self.token))
            .header(reqwest::header::CONTENT_TYPE, "application/json")
            .timeout(Duration::from_secs(60 * 60))
            .body(body);
        let response = tokio::select! {
            biased;
            _ = cancel.cancelled() => return Err(ApiError::Cancelled),
            result = commit.send() => result.map_err(|error| {
                if cancel.is_cancelled() {
                    ApiError::Cancelled
                } else {
                    ApiError::Network(error.to_string())
                }
            })?,
        };
        let status = response.status();
        if !status.is_success() {
            let text = response.text().await.unwrap_or_default();
            return Err(ApiError::from_response(status, &text));
        }
        on_progress(total, total);
        Ok(())
    }

    /// Uploads one raw blob chunk (idempotent on the server).
    pub async fn put_chunk_bytes(
        &self,
        path: &str,
        hash: &Hash,
        data: &[u8],
    ) -> Result<(), ApiError> {
        let url = chunk_url(path, hash);
        let response = self
            .http
            .put(self.url(&url))
            .basic_auth(&self.username, Some(&self.token))
            .header(reqwest::header::CONTENT_TYPE, "application/octet-stream")
            .body(data.to_vec())
            .send()
            .await
            .map_err(|error| ApiError::Network(error.to_string()))?;
        let status = response.status();
        if status.is_success() {
            return Ok(());
        }
        let text = response.text().await.unwrap_or_default();
        Err(ApiError::from_response(status, &text))
    }

    /// Commits a manifest, optionally with a base64-wrapped file key.
    pub async fn commit_manifest(
        &self,
        path: &str,
        manifest: &Manifest,
        wrapped_key_b64: Option<&str>,
    ) -> Result<(), ApiError> {
        let mut value =
            serde_json::to_value(manifest).map_err(|error| ApiError::Decode(error.to_string()))?;
        if let Some(wrapped) = wrapped_key_b64 {
            value["wrapped_key"] = serde_json::json!(wrapped);
        }
        let query = url::form_urlencoded::Serializer::new(String::new())
            .append_pair("path", path)
            .finish();
        let body =
            serde_json::to_vec(&value).map_err(|error| ApiError::Decode(error.to_string()))?;
        let response = self
            .http
            .put(self.url(&format!("/api/files?{query}")))
            .basic_auth(&self.username, Some(&self.token))
            .header(reqwest::header::CONTENT_TYPE, "application/json")
            .body(body)
            .send()
            .await
            .map_err(|error| ApiError::Network(error.to_string()))?;
        let status = response.status();
        if status.is_success() {
            return Ok(());
        }
        let text = response.text().await.unwrap_or_default();
        Err(ApiError::from_response(status, &text))
    }

    /// Creates a user, group, or public link share through `POST /api/shares`.
    pub async fn create_share(&self, request: &NewShare) -> Result<ShareEntry, ApiError> {
        self.post_json("/api/shares", request).await
    }

    /// Lists historical versions of a file through `GET /api/versions?path=`.
    pub async fn list_versions(&self, path: &str) -> Result<Vec<VersionEntry>, ApiError> {
        let query = url::form_urlencoded::Serializer::new(String::new())
            .append_pair("path", path)
            .finish();
        self.get_json(&format!("/api/versions?{query}")).await
    }

    /// Restores a file version through `POST /api/versions/{id}/restore`.
    pub async fn restore_version(&self, version_id: i64, path: &str) -> Result<(), ApiError> {
        let _: serde_json::Value = self
            .post_json(
                &format!("/api/versions/{version_id}/restore"),
                &serde_json::json!({ "path": path }),
            )
            .await?;
        Ok(())
    }

    /// Reads the caller's storage usage through `GET /api/me/usage`.
    pub async fn usage(&self) -> Result<UsageInfo, ApiError> {
        self.get_json("/api/me/usage").await
    }

    /// Lists shares the caller created through `GET /api/shares/owned`.
    pub async fn owned_shares(&self) -> Result<Vec<ShareEntry>, ApiError> {
        let response: OwnedSharesResponse = self.get_json("/api/shares/owned").await?;
        Ok(response.shares)
    }

    /// Lists shares mounted for the caller through `GET /api/shares/received`.
    pub async fn received_shares(&self) -> Result<Vec<ReceivedMount>, ApiError> {
        let response: ReceivedSharesResponse = self.get_json("/api/shares/received").await?;
        Ok(response.mounts)
    }

    /// Revokes a share or removes one received by the caller.
    pub async fn revoke_share(&self, id: i64) -> Result<(), ApiError> {
        self.delete(&format!("/api/shares/{id}")).await
    }

    /// Updates a share through `PATCH /api/shares/{id}`.
    pub async fn update_share(&self, id: i64, update: &UpdateShare) -> Result<(), ApiError> {
        let _: serde_json::Value = self
            .patch_json(&format!("/api/shares/{id}"), update)
            .await?;
        Ok(())
    }

    /// Updates a user/group share permission through `PATCH /api/shares/{id}`.
    pub async fn update_share_permission(&self, id: i64, permission: &str) -> Result<(), ApiError> {
        self.update_share(
            id,
            &UpdateShare {
                permission: Some(permission.to_string()),
                ..Default::default()
            },
        )
        .await
    }

    /// Searches the caller's indexed filenames and file contents through
    /// `GET /api/search`.
    pub async fn search(&self, query: &str, limit: u32) -> Result<SearchResponse, ApiError> {
        let params = url::form_urlencoded::Serializer::new(String::new())
            .append_pair("q", query)
            .append_pair("limit", &limit.to_string())
            .finish();
        self.get_json(&format!("/api/search?{params}")).await
    }

    /// Fetches a native preview (thumbnail or text head) for one plaintext
    /// file through `GET /api/preview`.
    pub async fn preview(&self, path: &str, size: u32) -> Result<PreviewData, ApiError> {
        let query = url::form_urlencoded::Serializer::new(String::new())
            .append_pair("path", path)
            .append_pair("size", &size.to_string())
            .finish();
        let response = self
            .http
            .get(self.url(&format!("/api/preview?{query}")))
            .basic_auth(&self.username, Some(&self.token))
            .send()
            .await
            .map_err(|error| ApiError::Network(error.to_string()))?;
        let status = response.status();
        if matches!(
            status,
            StatusCode::UNSUPPORTED_MEDIA_TYPE
                | StatusCode::PAYLOAD_TOO_LARGE
                | StatusCode::UNPROCESSABLE_ENTITY
        ) {
            return Err(ApiError::Unsupported);
        }
        if !status.is_success() {
            let text = response.text().await.unwrap_or_default();
            return Err(ApiError::from_response(status, &text));
        }
        let content_type = response
            .headers()
            .get(reqwest::header::CONTENT_TYPE)
            .and_then(|value| value.to_str().ok())
            .unwrap_or_default()
            .to_ascii_lowercase();
        let bytes = response
            .bytes()
            .await
            .map_err(|error| ApiError::Network(error.to_string()))?;
        if content_type.starts_with("image/") {
            Ok(PreviewData::Image(bytes.to_vec()))
        } else if content_type.starts_with("text/") {
            Ok(PreviewData::Text(
                String::from_utf8_lossy(&bytes).into_owned(),
            ))
        } else {
            Err(ApiError::Decode(format!(
                "unexpected preview content type: {content_type}"
            )))
        }
    }

    /// Lists recoverable deleted items from `GET /api/trash`, following
    /// pagination until every page is loaded.
    pub async fn list_trash(&self) -> Result<TrashResponse, ApiError> {
        let make_query = |cursor: Option<&str>| {
            let mut query = url::form_urlencoded::Serializer::new(String::new());
            query.append_pair("limit", "5000");
            if let Some(cursor) = cursor {
                query.append_pair("cursor", cursor);
            }
            query.finish()
        };
        let mut response: TrashResponse = self
            .get_json(&format!("/api/trash?{}", make_query(None)))
            .await?;
        let mut pages = 0_usize;
        while response.has_more {
            let Some(cursor) = response.next_cursor.clone().filter(|c| !c.is_empty()) else {
                break;
            };
            pages += 1;
            if pages > 1000 {
                break;
            }
            let page: TrashResponse = self
                .get_json(&format!("/api/trash?{}", make_query(Some(&cursor))))
                .await?;
            let moved = !page.entries.is_empty();
            response.entries.extend(page.entries);
            response.has_more = page.has_more;
            response.next_cursor = page.next_cursor;
            if !moved && !response.has_more {
                break;
            }
        }
        Ok(response)
    }

    /// Restores one trashed item.
    pub async fn restore_trash(&self, id: i64) -> Result<(), ApiError> {
        let _: serde_json::Value = self
            .post_json(&format!("/api/trash/{id}/restore"), &serde_json::json!({}))
            .await?;
        Ok(())
    }

    /// Permanently deletes one trashed item.
    pub async fn purge_trash(&self, id: i64) -> Result<(), ApiError> {
        self.delete(&format!("/api/trash/{id}")).await
    }
}

#[derive(Debug, Default, Deserialize)]
struct ChunkExistResponse {
    #[serde(default)]
    missing: Vec<String>,
}

fn chunk_url(path: &str, hash: &Hash) -> String {
    if path.is_empty() {
        return format!("/api/chunks/{}", hash.to_hex());
    }
    let query = url::form_urlencoded::Serializer::new(String::new())
        .append_pair("path", path)
        .finish();
    format!("/api/chunks/{}?{query}", hash.to_hex())
}

async fn scan_manifest(local: PathBuf, cancel: CancellationToken) -> Result<Manifest, ApiError> {
    let scan_cancel = cancel.clone();
    let handle = tokio::task::spawn_blocking(move || -> Result<Manifest, ApiError> {
        let file = std::fs::File::open(&local).map_err(|error| {
            ApiError::Io(format!(
                "could not open local file {}: {error}",
                local.display()
            ))
        })?;
        let stream = StreamCDC::new(file, MIN_CHUNK_SIZE, AVG_CHUNK_SIZE, MAX_CHUNK_SIZE);
        let mut chunks = Vec::new();
        let mut size = 0_u64;
        for result in stream {
            if scan_cancel.is_cancelled() {
                return Err(ApiError::Cancelled);
            }
            let chunk = result.map_err(|error| {
                ApiError::Io(format!(
                    "could not read local file {}: {error}",
                    local.display()
                ))
            })?;
            let len = u32::try_from(chunk.data.len())
                .map_err(|_| ApiError::Io("chunk is too large".to_string()))?;
            chunks.push(ChunkRef {
                hash: Hash::of(&chunk.data),
                len,
            });
            size = size.saturating_add(u64::from(len));
        }
        Ok(Manifest {
            version: Manifest::VERSION,
            size,
            chunks,
        })
    });
    tokio::select! {
        biased;
        _ = cancel.cancelled() => Err(ApiError::Cancelled),
        joined = handle => joined
            .map_err(|error| ApiError::Io(format!("chunking task failed: {error}")))?,
    }
}

/// Joins a server folder path and one file/folder name.
pub fn join_remote_path(parent: &str, name: &str) -> String {
    let parent = parent.trim_end_matches('/');
    if parent.is_empty() {
        format!("/{name}")
    } else {
        format!("{parent}/{name}")
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
    use super::*;
    use std::io::{Read, Write};
    use std::net::TcpListener;

    fn stub_server(status: &'static str, body: impl Into<String>) -> String {
        stub_server_bytes(status, "application/json", body.into().into_bytes())
    }

    fn stub_server_bytes(
        status: &'static str,
        content_type: &'static str,
        body: Vec<u8>,
    ) -> String {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut buffer = [0u8; 4096];
            let _ = stream.read(&mut buffer);
            let headers = format!(
                "HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            stream.write_all(headers.as_bytes()).unwrap();
            stream.write_all(&body).unwrap();
        });
        format!("http://{address}")
    }

    #[test]
    fn url_joins_server_and_path() {
        let client = ApiClient::new("https://cloud.example.com/", "alice", "token").unwrap();
        assert_eq!(
            client.url("/api/me/usage"),
            "https://cloud.example.com/api/me/usage"
        );
        assert_eq!(client.url("api/tree"), "https://cloud.example.com/api/tree");
    }

    #[test]
    fn response_errors_are_classified() {
        assert_eq!(
            ApiError::from_response(StatusCode::UNAUTHORIZED, r#"{"error":"nope"}"#),
            ApiError::Unauthorized
        );
        assert_eq!(
            ApiError::from_response(StatusCode::FORBIDDEN, ""),
            ApiError::Forbidden
        );
        assert_eq!(
            ApiError::from_response(StatusCode::CONFLICT, r#"{"error":"exists"}"#),
            ApiError::Conflict
        );
        assert_eq!(
            ApiError::from_response(StatusCode::INTERNAL_SERVER_ERROR, r#"{"error":"boom"}"#),
            ApiError::Http {
                status: 500,
                message: "boom".to_string()
            }
        );
        assert_eq!(
            ApiError::from_response(StatusCode::BAD_REQUEST, r#"{"message":"bad input"}"#),
            ApiError::Http {
                status: 400,
                message: "bad input".to_string()
            }
        );
    }

    #[tokio::test]
    async fn get_json_decodes_a_typed_response() {
        let server = stub_server("200 OK", r#"{"ok":true,"name":"alice"}"#);
        let client = ApiClient::new(&server, "alice", "app-password").unwrap();
        let value: serde_json::Value = client.get_json("/api/me").await.unwrap();
        assert_eq!(value["name"], "alice");
    }

    #[tokio::test]
    async fn get_json_maps_http_errors() {
        let server = stub_server("404 Not Found", r#"{"error":"missing file"}"#);
        let client = ApiClient::new(&server, "alice", "app-password").unwrap();
        let error = client
            .get_json::<serde_json::Value>("/api/tree/missing")
            .await
            .unwrap_err();
        assert_eq!(error, ApiError::NotFound);
    }

    #[test]
    fn join_remote_path_normalizes_root() {
        assert_eq!(join_remote_path("/", "Docs"), "/Docs");
        assert_eq!(join_remote_path("/Docs", "Notes.md"), "/Docs/Notes.md");
        assert_eq!(join_remote_path("/Docs/", "Sub"), "/Docs/Sub");
    }

    #[tokio::test]
    async fn shares_decode_owned_and_received_entries() {
        let owned = stub_server(
            "200 OK",
            r#"{"shares":[{"id":3,"kind":"link","permission":"read","recipient":null,"path":"/Docs/plan.pdf","name":"plan.pdf","is_dir":false,"encrypted":false,"upload_only":false,"token":"tok123","url":"/s/tok123","expires_at":1700000000000,"created_at":1700000000000,"missing":false},{"id":4,"kind":"user","permission":"write","recipient":"bob","path":"/Docs","name":"Docs","is_dir":true,"encrypted":true,"created_at":1700000000001,"missing":false}]}"#,
        );
        let client = ApiClient::new(&owned, "alice", "app-password").unwrap();
        let shares = client.owned_shares().await.unwrap();
        assert_eq!(shares.len(), 2);
        assert!(shares[0].is_link());
        assert_eq!(shares[0].url.as_deref(), Some("/s/tok123"));
        assert!(!shares[1].is_link());
        assert_eq!(shares[1].recipient.as_deref(), Some("bob"));
        assert!(shares[1].encrypted);

        let received = stub_server(
            "200 OK",
            r#"{"mounts":[{"share_id":9,"owner":"carol","name":"Photos","mount":"/Shared/Photos","kind":"dir","permission":"read","size":0,"modified_at":1700000000002,"encrypted":false}]}"#,
        );
        let client = ApiClient::new(&received, "alice", "app-password").unwrap();
        let mounts = client.received_shares().await.unwrap();
        assert_eq!(mounts.len(), 1);
        assert_eq!(mounts[0].share_id, 9);
        assert_eq!(mounts[0].owner, "carol");
        assert_eq!(mounts[0].mount, "/Shared/Photos");
        assert!(mounts[0].is_dir());
    }

    #[tokio::test]
    async fn create_share_decodes_generated_link_password() {
        let server = stub_server(
            "201 Created",
            r#"{"id":12,"kind":"link","permission":"read","path":"/Docs/plan.pdf","name":"plan.pdf","is_dir":false,"encrypted":false,"upload_only":false,"token":"tok12","url":"/s/tok12","password":"gen-pass-123","expires_at":1700000003600,"created_at":1700000000000,"missing":false}"#,
        );
        let client = ApiClient::new(&server, "alice", "app-password").unwrap();
        let request = NewShare {
            path: "/Docs/plan.pdf".to_string(),
            kind: "link".to_string(),
            recipient: None,
            permission: Some("read".to_string()),
            password: None,
            expires_in_secs: Some(3600),
        };
        let share = client.create_share(&request).await.unwrap();
        assert_eq!(share.id, 12);
        assert_eq!(share.url.as_deref(), Some("/s/tok12"));
        assert_eq!(share.password.as_deref(), Some("gen-pass-123"));
    }

    #[tokio::test]
    async fn copy_node_sends_webdav_copy_without_overwrite() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let handle = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut request = Vec::new();
            let mut buffer = [0_u8; 4096];
            loop {
                let read = stream.read(&mut buffer).unwrap();
                request.extend_from_slice(&buffer[..read]);
                if request.windows(4).any(|window| window == b"\r\n\r\n") {
                    break;
                }
            }
            stream
                .write_all(
                    b"HTTP/1.1 201 Created\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                )
                .unwrap();
            String::from_utf8_lossy(&request).to_ascii_lowercase()
        });
        let server = format!("http://{address}");
        let client = ApiClient::new(&server, "alice", "app-password").unwrap();
        client
            .copy_node("/Docs/a.txt", "/Docs/Sub/a.txt")
            .await
            .unwrap();
        let request = handle.join().unwrap();
        assert!(request.starts_with("copy /dav/docs/a.txt http/1.1\r\n"));
        assert!(request.contains("overwrite: f\r\n"));
        assert!(request.contains(&format!(
            "destination: http://{address}/dav/docs/sub/a.txt\r\n"
        )));

        let exists = stub_server("412 Precondition Failed", "");
        let client = ApiClient::new(&exists, "alice", "app-password").unwrap();
        assert_eq!(
            client
                .copy_node("/Docs/a.txt", "/Docs/Sub/a.txt")
                .await
                .unwrap_err(),
            ApiError::Conflict
        );
    }

    #[tokio::test]
    async fn versions_usage_and_restore_decode_responses() {
        let versions = stub_server(
            "200 OK",
            r#"[{"id":5,"size":120,"created_at":1700000000000,"content_id":"abc"},{"id":6,"size":240,"created_at":1700000001000,"content_id":"def"}]"#,
        );
        let client = ApiClient::new(&versions, "alice", "app-password").unwrap();
        let list = client.list_versions("/Docs/Notes.md").await.unwrap();
        assert_eq!(list.len(), 2);
        assert_eq!(list[0].id, 5);
        assert_eq!(list[1].size, 240);
        assert_eq!(list[1].content_id, "def");

        let restore = stub_server("200 OK", r#"{"content_id":"abc","size":120}"#);
        let client = ApiClient::new(&restore, "alice", "app-password").unwrap();
        client.restore_version(5, "/Docs/Notes.md").await.unwrap();

        let usage = stub_server(
            "200 OK",
            r#"{"used_bytes":1048576,"quota_bytes":null,"effective_quota_bytes":10737418240,"used_percent":1}"#,
        );
        let client = ApiClient::new(&usage, "alice", "app-password").unwrap();
        let info = client.usage().await.unwrap();
        assert_eq!(info.used_bytes, 1_048_576);
        assert_eq!(info.effective_quota_bytes, 10_737_418_240);
        assert_eq!(info.used_percent, 1);
    }

    #[tokio::test]
    async fn update_share_sends_only_changed_link_fields() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let handle = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut request = Vec::new();
            let mut buffer = [0_u8; 4096];
            let header_end = loop {
                let read = stream.read(&mut buffer).unwrap();
                request.extend_from_slice(&buffer[..read]);
                if let Some(index) = request.windows(4).position(|window| window == b"\r\n\r\n") {
                    break index + 4;
                }
            };
            let headers = String::from_utf8_lossy(&request[..header_end]).to_ascii_lowercase();
            let length = headers
                .lines()
                .find_map(|line| {
                    line.strip_prefix("content-length:")
                        .and_then(|value| value.trim().parse::<usize>().ok())
                })
                .unwrap_or(0);
            while request.len() < header_end + length {
                let read = stream.read(&mut buffer).unwrap();
                if read == 0 {
                    break;
                }
                request.extend_from_slice(&buffer[..read]);
            }
            let body = request[header_end..].to_vec();
            let response = b"{\"id\":12,\"x\":1}";
            let headers = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                response.len()
            );
            stream.write_all(headers.as_bytes()).unwrap();
            stream.write_all(response).unwrap();
            body
        });
        let client = ApiClient::new(&format!("http://{address}"), "alice", "app-password").unwrap();
        client
            .update_share(
                12,
                &UpdateShare {
                    permission: None,
                    password: Some(String::new()),
                    expires_in_secs: Some(0),
                },
            )
            .await
            .unwrap();
        let body: serde_json::Value = serde_json::from_slice(&handle.join().unwrap()).unwrap();
        assert!(body.get("permission").is_none());
        assert_eq!(body["password"], "");
        assert_eq!(body["expires_in_secs"], 0);
    }

    #[tokio::test]
    async fn share_mutations_map_responses() {
        let revoked = stub_server("204 No Content", "");
        let client = ApiClient::new(&revoked, "alice", "app-password").unwrap();
        client.revoke_share(3).await.unwrap();

        let updated = stub_server("200 OK", r#"{"id":4,"kind":"user","permission":"read"}"#);
        let client = ApiClient::new(&updated, "alice", "app-password").unwrap();
        client.update_share_permission(4, "read").await.unwrap();

        let forbidden = stub_server("403 Forbidden", r#"{"error":"only the owner"}"#);
        let client = ApiClient::new(&forbidden, "alice", "app-password").unwrap();
        assert_eq!(
            client.revoke_share(1).await.unwrap_err(),
            ApiError::Forbidden
        );
    }

    #[tokio::test]
    async fn search_decodes_hits_and_snippets() {
        let body = r#"{"query":"notes","results":[{"path":"/Docs/Notes.md","name":"Notes.md","is_dir":false,"size":120,"modified_at":1700000000000,"score":1.5,"snippet":"…weekly notes…"},{"path":"/Docs/Notes","name":"Notes","is_dir":true,"size":0,"modified_at":1700000000001,"score":0.8,"snippet":""}]}"#;
        let server = stub_server("200 OK", body);
        let client = ApiClient::new(&server, "alice", "app-password").unwrap();
        let response = client.search("notes", 50).await.unwrap();
        assert_eq!(response.query, "notes");
        assert_eq!(response.results.len(), 2);
        assert_eq!(response.results[0].name, "Notes.md");
        assert_eq!(response.results[0].path, "/Docs/Notes.md");
        assert_eq!(response.results[0].snippet, "…weekly notes…");
        assert!(!response.results[0].is_dir);
        assert!(response.results[1].is_dir);
    }

    #[tokio::test]
    async fn search_maps_invalid_query_errors() {
        let server = stub_server("400 Bad Request", r#"{"error":"invalid query: bad ("}"#);
        let client = ApiClient::new(&server, "alice", "app-password").unwrap();
        let error = client.search("bad (", 50).await.unwrap_err();
        assert!(error.to_string().contains("invalid query"));
    }

    #[tokio::test]
    async fn preview_decodes_text_and_images() {
        let text_server = stub_server_bytes(
            "200 OK",
            "text/plain; charset=utf-8",
            b"# Notes\nhello".to_vec(),
        );
        let client = ApiClient::new(&text_server, "alice", "app-password").unwrap();
        assert_eq!(
            client.preview("/Docs/Notes.md", 512).await.unwrap(),
            PreviewData::Text("# Notes\nhello".to_string())
        );

        let png = vec![0x89, b'P', b'N', b'G', 0x0d, 0x0a, 0x1a, 0x0a];
        let image_server = stub_server_bytes("200 OK", "image/png", png.clone());
        let client = ApiClient::new(&image_server, "alice", "app-password").unwrap();
        assert_eq!(
            client.preview("/Photos/cat.png", 512).await.unwrap(),
            PreviewData::Image(png)
        );
    }

    #[tokio::test]
    async fn preview_maps_unsupported_and_http_errors() {
        let unsupported = stub_server_bytes("415 Unsupported Media Type", "text/plain", Vec::new());
        let client = ApiClient::new(&unsupported, "alice", "app-password").unwrap();
        assert_eq!(
            client.preview("/Docs/data.bin", 512).await.unwrap_err(),
            ApiError::Unsupported
        );

        let forbidden = stub_server("403 Forbidden", r#"{"error":"no access"}"#);
        let client = ApiClient::new(&forbidden, "alice", "app-password").unwrap();
        assert_eq!(
            client.preview("/Other/secret.txt", 512).await.unwrap_err(),
            ApiError::Forbidden
        );
    }

    #[tokio::test]
    async fn trash_response_decodes_entries() {
        let server = stub_server(
            "200 OK",
            r#"{"entries":[{"id":7,"name":"old.txt","original_path":"/Docs/old.txt","kind":"file","size":42}],"has_more":false,"next_cursor":null}"#,
        );
        let client = ApiClient::new(&server, "alice", "app-password").unwrap();
        let page = client.list_trash().await.unwrap();
        assert_eq!(page.entries.len(), 1);
        assert_eq!(page.entries[0].id, 7);
        assert_eq!(
            page.entries[0].original_path.as_deref(),
            Some("/Docs/old.txt")
        );
        assert!(!page.entries[0].is_dir());
    }

    #[tokio::test]
    async fn browse_deserializes_entries_and_query_paths() {
        let body = r#"{"path":"/Docs","encrypted":false,"parent":"/","entries":[{"name":"Notes.md","path":"/Docs/Notes.md","kind":"file","size":12,"modified_at":1700000000000,"etag":"\"f1\"","shared":false,"owner":null,"permission":null,"encrypted":false},{"name":"Sub","path":"/Docs/Sub","kind":"dir","size":0,"modified_at":1700000000001,"etag":"\"d2\"","shared":false,"owner":null,"permission":null,"encrypted":true}],"has_more":false,"next_cursor":null}"#;
        let server = stub_server("200 OK", body);
        let client = ApiClient::new(&server, "alice", "app-password").unwrap();
        let page = client.browse("/Docs").await.unwrap();
        assert_eq!(page.path, "/Docs");
        assert_eq!(page.parent.as_deref(), Some("/"));
        assert_eq!(page.entries.len(), 2);
        assert_eq!(page.entries[0].name, "Notes.md");
        assert!(!page.entries[0].is_dir());
        assert!(page.entries[1].is_dir());
        assert!(page.entries[1].encrypted);
    }

    fn upload_stub_server() -> (String, std::thread::JoinHandle<Vec<u8>>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let handle = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut request = Vec::new();
            let mut buffer = [0_u8; 8192];
            let header_end = loop {
                let read = stream.read(&mut buffer).unwrap();
                if read == 0 {
                    break request.len();
                }
                request.extend_from_slice(&buffer[..read]);
                if let Some(index) = request.windows(4).position(|window| window == b"\r\n\r\n") {
                    break index + 4;
                }
            };
            let headers = String::from_utf8_lossy(&request[..header_end]).to_ascii_lowercase();
            let content_length = headers
                .lines()
                .find_map(|line| {
                    line.strip_prefix("content-length:")
                        .and_then(|value| value.trim().parse::<usize>().ok())
                })
                .unwrap_or(0);
            let mut body = request[header_end..].to_vec();
            while body.len() < content_length {
                let read = stream.read(&mut buffer).unwrap();
                if read == 0 {
                    break;
                }
                body.extend_from_slice(&buffer[..read]);
            }
            stream
                .write_all(
                    b"HTTP/1.1 201 Created\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                )
                .unwrap();
            body
        });
        (format!("http://{address}"), handle)
    }

    #[tokio::test]
    async fn streaming_download_writes_file_and_reports_progress() {
        let body: Vec<u8> = (0..200_000_u32).map(|index| (index % 251) as u8).collect();
        let server = stub_server_bytes("200 OK", "application/octet-stream", body.clone());
        let client = ApiClient::new(&server, "alice", "app-password").unwrap();
        let dir = tempfile::tempdir().unwrap();
        let destination = dir.path().join("download.bin");
        let reports = std::sync::Arc::new(std::sync::Mutex::new(Vec::<(u64, Option<u64>)>::new()));
        let sink = reports.clone();
        client
            .download_file_stream(
                "/Docs/report.bin",
                &destination,
                CancellationToken::new(),
                move |sent, total| {
                    sink.lock().unwrap().push((sent, total));
                },
            )
            .await
            .unwrap();
        assert_eq!(std::fs::read(&destination).unwrap(), body);
        let reports = reports.lock().unwrap().clone();
        assert_eq!(reports.first(), Some(&(0, Some(body.len() as u64))));
        assert_eq!(
            reports.last(),
            Some(&(body.len() as u64, Some(body.len() as u64)))
        );
    }

    #[tokio::test]
    async fn streaming_download_cancels_and_removes_partial_file() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut buffer = [0_u8; 4096];
            let _ = stream.read(&mut buffer);
            stream
                .write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: 100000\r\nConnection: close\r\n\r\n",
                )
                .unwrap();
            stream.write_all(&vec![7_u8; 4096]).unwrap();
            let _ = stream.flush();
            let _ = release_rx.recv_timeout(Duration::from_secs(5));
        });
        let client = ApiClient::new(&format!("http://{address}"), "alice", "app-password").unwrap();
        let dir = tempfile::tempdir().unwrap();
        let destination = dir.path().join("partial.bin");
        let cancel = CancellationToken::new();
        let token = cancel.clone();
        let (progress_tx, mut progress_rx) = tokio::sync::mpsc::unbounded_channel::<u64>();
        let destination_path = destination.clone();
        let task = tokio::spawn(async move {
            client
                .download_file_stream("/Docs/big.bin", &destination_path, token, move |sent, _| {
                    let _ = progress_tx.send(sent);
                })
                .await
        });
        loop {
            let sent = tokio::time::timeout(Duration::from_secs(5), progress_rx.recv())
                .await
                .unwrap()
                .unwrap();
            if sent > 0 {
                break;
            }
        }
        cancel.cancel();
        let result = tokio::time::timeout(Duration::from_secs(5), task)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(result, Err(ApiError::Cancelled));
        assert!(!destination.exists());
        let _ = release_tx.send(());
        server.join().unwrap();
    }

    #[tokio::test]
    async fn streaming_download_maps_http_errors_without_creating_file() {
        let server = stub_server("404 Not Found", r#"{"error":"missing"}"#);
        let client = ApiClient::new(&server, "alice", "app-password").unwrap();
        let dir = tempfile::tempdir().unwrap();
        let destination = dir.path().join("missing.bin");
        let error = client
            .download_file_stream(
                "/Docs/missing.bin",
                &destination,
                CancellationToken::new(),
                |_, _| {},
            )
            .await
            .unwrap_err();
        assert_eq!(error, ApiError::NotFound);
        assert!(!destination.exists());
    }

    #[tokio::test]
    async fn streaming_upload_sends_file_and_reports_progress() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("data.bin");
        let data: Vec<u8> = (0..200_000_u32).map(|index| (index % 251) as u8).collect();
        std::fs::write(&path, &data).unwrap();
        let (server, received) = upload_stub_server();
        let client = ApiClient::new(&server, "alice", "app-password").unwrap();
        let reports = std::sync::Arc::new(std::sync::Mutex::new(Vec::<(u64, u64)>::new()));
        let sink = reports.clone();
        client
            .upload_file_stream(
                "/Docs/data.bin",
                &path,
                CancellationToken::new(),
                move |sent, total| {
                    sink.lock().unwrap().push((sent, total));
                },
            )
            .await
            .unwrap();
        assert_eq!(received.join().unwrap(), data);
        let reports = reports.lock().unwrap().clone();
        assert!(!reports.is_empty());
        assert_eq!(reports.first(), Some(&(0, data.len() as u64)));
        assert_eq!(
            reports.last(),
            Some(&(data.len() as u64, data.len() as u64))
        );
        assert!(reports.iter().all(|(_, total)| *total == data.len() as u64));
    }

    #[tokio::test]
    async fn streaming_upload_cancels_in_flight_requests() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("stalled.bin");
        std::fs::write(&path, vec![9_u8; 4096]).unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let address = listener.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            let deadline = std::time::Instant::now() + Duration::from_secs(2);
            loop {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        let mut buffer = [0_u8; 1024];
                        let _ = stream.read(&mut buffer);
                        std::thread::sleep(Duration::from_millis(300));
                        break;
                    }
                    Err(error)
                        if error.kind() == std::io::ErrorKind::WouldBlock
                            && std::time::Instant::now() < deadline =>
                    {
                        std::thread::sleep(Duration::from_millis(5));
                    }
                    Err(_) => break,
                }
            }
        });
        let client = ApiClient::new(&format!("http://{address}"), "alice", "app-password").unwrap();
        let cancel = CancellationToken::new();
        let token = cancel.clone();
        let upload_path = path.clone();
        let task = tokio::spawn(async move {
            client
                .upload_file_stream("/Docs/stalled.bin", &upload_path, token, |_, _| {})
                .await
        });
        tokio::time::sleep(Duration::from_millis(50)).await;
        cancel.cancel();
        let result = tokio::time::timeout(Duration::from_secs(5), task)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(result, Err(ApiError::Cancelled));
        server.join().unwrap();
    }

    type ChunkedStubResult = (
        std::collections::HashMap<String, Vec<u8>>,
        serde_json::Value,
        String,
    );

    fn chunked_upload_stub_server() -> (String, std::thread::JoinHandle<ChunkedStubResult>) {
        use std::collections::HashMap;
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let handle = std::thread::spawn(move || {
            let mut chunks: HashMap<String, Vec<u8>> = HashMap::new();
            let mut manifest = serde_json::Value::Null;
            let mut commit_target = String::new();
            loop {
                let (mut stream, _) = listener.accept().unwrap();
                let mut buffer = [0u8; 8192];
                let mut request = Vec::new();
                let header_end;
                loop {
                    let read = stream.read(&mut buffer).unwrap();
                    if read == 0 {
                        return (chunks, manifest, commit_target);
                    }
                    request.extend_from_slice(&buffer[..read]);
                    if let Some(pos) = request.windows(4).position(|w| w == b"\r\n\r\n") {
                        header_end = pos;
                        break;
                    }
                }
                let headers = String::from_utf8_lossy(&request[..header_end]).to_string();
                let content_length = headers
                    .lines()
                    .find_map(|line| {
                        let lower = line.to_ascii_lowercase();
                        lower
                            .strip_prefix("content-length:")
                            .and_then(|value| value.trim().parse::<usize>().ok())
                    })
                    .unwrap_or(0);
                let mut body = request[header_end + 4..].to_vec();
                while body.len() < content_length {
                    let read = stream.read(&mut buffer).unwrap();
                    if read == 0 {
                        break;
                    }
                    body.extend_from_slice(&buffer[..read]);
                }
                let first_line = headers.lines().next().unwrap_or("");
                let mut parts = first_line.split_whitespace();
                let method = parts.next().unwrap_or("");
                let target = parts.next().unwrap_or("");
                let path_only = target.split('?').next().unwrap_or("");
                let (status, content_type, response_body) =
                    if method == "POST" && path_only == "/api/chunks/exist" {
                        let value: serde_json::Value = serde_json::from_slice(&body).unwrap();
                        (
                            "200 OK",
                            "application/json",
                            serde_json::json!({ "missing": value["hashes"] }).to_string(),
                        )
                    } else if method == "PUT" && path_only.starts_with("/api/chunks/") {
                        let hash = path_only.trim_start_matches("/api/chunks/").to_string();
                        chunks.insert(hash, body);
                        ("201 Created", "application/json", String::new())
                    } else if method == "PUT" && path_only == "/api/files" {
                        manifest = serde_json::from_slice(&body).unwrap();
                        commit_target = target.to_string();
                        (
                            "200 OK",
                            "application/json",
                            r#"{"content_id":"abc","size":1,"etag":"\"x\""}"#.to_string(),
                        )
                    } else {
                        (
                            "404 Not Found",
                            "application/json",
                            r#"{"error":"unexpected"}"#.to_string(),
                        )
                    };
                let response = format!(
                    "HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{response_body}",
                    response_body.len()
                );
                stream.write_all(response.as_bytes()).unwrap();
                if method == "PUT" && path_only == "/api/files" {
                    break;
                }
            }
            (chunks, manifest, commit_target)
        });
        (format!("http://{address}"), handle)
    }

    #[tokio::test]
    async fn chunked_upload_uses_manifest_chunks_and_commits_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("chunked.bin");
        let mut state = 0x1234_5678_u64;
        let data: Vec<u8> = (0..1_200_000)
            .map(|_| {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                (state >> 24) as u8
            })
            .collect();
        std::fs::write(&path, &data).unwrap();
        let (server, handle) = chunked_upload_stub_server();
        let client = ApiClient::new(&server, "alice", "app-password").unwrap();
        let reports = std::sync::Arc::new(std::sync::Mutex::new(Vec::<(u64, u64)>::new()));
        let sink = reports.clone();
        client
            .upload_file_chunked(
                "/Docs/chunked.bin",
                &path,
                CancellationToken::new(),
                move |sent, total| sink.lock().unwrap().push((sent, total)),
            )
            .await
            .unwrap();
        let (chunks, manifest, target) = handle.join().unwrap();
        assert_eq!(manifest["size"], serde_json::json!(data.len() as u64));
        let manifest_chunks = manifest["chunks"].as_array().unwrap();
        assert!(!manifest_chunks.is_empty());
        assert_eq!(chunks.len(), manifest_chunks.len());
        for chunk in manifest_chunks {
            let hash = chunk["hash"].as_str().unwrap();
            let bytes = chunks.get(hash).unwrap();
            assert_eq!(Hash::of(bytes).to_hex(), hash);
            assert_eq!(chunk["len"], serde_json::json!(bytes.len() as u32));
        }
        assert!(target.contains("path=%2FDocs%2Fchunked.bin"));
        let reports = reports.lock().unwrap().clone();
        assert_eq!(
            reports.last(),
            Some(&(data.len() as u64, data.len() as u64))
        );
    }

    #[tokio::test]
    async fn chunked_upload_returns_cancelled_before_scanning() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("data.bin");
        std::fs::write(&path, b"hello").unwrap();
        let client = ApiClient::new("http://127.0.0.1:9", "alice", "app-password").unwrap();
        let cancel = CancellationToken::new();
        cancel.cancel();
        let result = client
            .upload_file_chunked("/Docs/data.bin", &path, cancel, |_, _| {})
            .await;
        assert_eq!(result, Err(ApiError::Cancelled));
    }
}
