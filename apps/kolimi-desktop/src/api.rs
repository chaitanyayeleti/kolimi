//! Typed HTTP client foundation for the native Kolimi JSON APIs.
//!
//! Uses the scoped app password with HTTP Basic auth, keeps server authz and
//! CSRF rules intact, and maps HTTP failures into stable app errors for the
//! native screens.

use std::fmt;
use std::time::Duration;

use reqwest::{Method, StatusCode};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};

/// A stable error surface for native API calls.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ApiError {
    Unauthorized,
    Forbidden,
    NotFound,
    Conflict,
    RateLimited,
    Http { status: u16, message: String },
    Network(String),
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
            ApiError::Conflict => f.write_str("that item already exists"),
            ApiError::RateLimited => f.write_str("too many attempts — wait a minute and try again"),
            ApiError::Http { status, message } => {
                write!(f, "server returned HTTP {status}: {message}")
            }
            ApiError::Network(message) => write!(f, "cannot reach server: {message}"),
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
        let http = reqwest::Client::builder()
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

    /// Lists one directory of the account tree through `GET /api/browse`.
    pub async fn browse(&self, path: &str) -> Result<BrowseResponse, ApiError> {
        let query = url::form_urlencoded::Serializer::new(String::new())
            .append_pair("path", path)
            .finish();
        self.get_json(&format!("/api/browse?{query}")).await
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

    /// Downloads the raw bytes of a plaintext file through WebDAV GET.
    pub async fn download(&self, path: &str) -> Result<Vec<u8>, ApiError> {
        let response = self.dav_request(Method::GET, path).await?;
        response
            .bytes()
            .await
            .map(|bytes| bytes.to_vec())
            .map_err(|error| ApiError::Network(error.to_string()))
    }

    /// Uploads plaintext bytes to `path` through WebDAV PUT.
    pub async fn upload_file(&self, path: &str, bytes: Vec<u8>) -> Result<(), ApiError> {
        let response = self
            .http
            .put(self.dav_url(path))
            .basic_auth(&self.username, Some(&self.token))
            .body(bytes)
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

    /// Lists recoverable deleted items from `GET /api/trash`.
    pub async fn list_trash(&self) -> Result<TrashResponse, ApiError> {
        self.get_json("/api/trash").await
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
    use super::*;
    use std::io::{Read, Write};
    use std::net::TcpListener;

    fn stub_server(status: &'static str, body: impl Into<String>) -> String {
        let body = body.into();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut buffer = [0u8; 4096];
            let _ = stream.read(&mut buffer);
            let response = format!(
                "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            stream.write_all(response.as_bytes()).unwrap();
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
}
