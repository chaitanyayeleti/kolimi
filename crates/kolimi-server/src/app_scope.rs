//! Protocol-level scopes for app passwords.
//!
//! Scopes are deliberately coarse: a token is for a class of client (files,
//! calendars, contacts, or sync), not for an individual folder. The matrix is
//! deny-by-default, so a route added later requires an explicit decision.
//!
//! Full access remains `*` for backward compatibility with tokens created
//! before scopes existed and for clients that genuinely need account
//! management.

use std::collections::BTreeSet;

use axum::http::Method;
use percent_encoding::percent_decode_str;

/// Scopes accepted by the API.
pub const VALID_SCOPES: &[&str] = &[
    "*",
    "files:read",
    "files:write",
    "caldav:read",
    "caldav:write",
    "carddav:read",
    "carddav:write",
    "sync",
];

/// A parsed, normalized scope set.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ScopeSet {
    full: bool,
    scopes: BTreeSet<&'static str>,
}

impl ScopeSet {
    /// Full account access (`*`).
    pub fn full() -> Self {
        Self {
            full: true,
            scopes: BTreeSet::new(),
        }
    }

    /// Parses a stored value: `*`, a comma-separated list, or a JSON array.
    pub fn parse(raw: &str) -> Result<Self, String> {
        let raw = raw.trim();
        if raw.is_empty() {
            return Err("scopes must not be empty".to_string());
        }
        let values: Vec<String> = if raw.starts_with('[') {
            serde_json::from_str::<Vec<String>>(raw)
                .map_err(|_| "scopes must be a JSON array of strings".to_string())?
        } else {
            raw.split(',')
                .map(|value| value.trim().to_string())
                .filter(|value| !value.is_empty())
                .collect()
        };
        Self::from_values(values)
    }

    /// Builds a set from user/API-provided values.
    pub fn from_values(values: impl IntoIterator<Item = String>) -> Result<Self, String> {
        let mut set = Self::default();
        for value in values {
            let value = value.trim();
            if value.is_empty() {
                continue;
            }
            let canonical = VALID_SCOPES
                .iter()
                .copied()
                .find(|known| *known == value)
                .ok_or_else(|| format!("unknown scope: {value}"))?;
            if canonical == "*" {
                return Ok(Self::full());
            }
            set.scopes.insert(canonical);
        }
        if set.scopes.is_empty() {
            return Err("scopes must include at least one scope".to_string());
        }
        Ok(set)
    }

    /// The storage representation (`*` or a comma-separated list).
    pub fn to_storage(&self) -> String {
        if self.full {
            "*".to_string()
        } else {
            self.scopes.iter().copied().collect::<Vec<_>>().join(",")
        }
    }

    /// Whether this token has unrestricted account access.
    pub fn is_full(&self) -> bool {
        self.full
    }

    /// Whether the set contains a scope, with write implying read.
    pub fn allows(&self, scope: &str) -> bool {
        if self.full {
            return true;
        }
        if self.scopes.contains(scope) {
            return true;
        }
        match scope {
            "files:read" => self.scopes.contains("files:write"),
            "caldav:read" => self.scopes.contains("caldav:write"),
            "carddav:read" => self.scopes.contains("carddav:write"),
            _ => false,
        }
    }

    fn any_dav_read(&self) -> bool {
        self.allows("files:read") || self.allows("caldav:read") || self.allows("carddav:read")
    }

    fn files(&self, write: bool) -> bool {
        if write {
            self.allows("files:write")
        } else {
            self.allows("files:read")
        }
    }

    fn calendar(&self, write: bool) -> bool {
        if write {
            self.allows("caldav:write")
        } else {
            self.allows("caldav:read")
        }
    }

    fn contacts(&self, write: bool) -> bool {
        if write {
            self.allows("carddav:write")
        } else {
            self.allows("carddav:read")
        }
    }

    fn sync(&self) -> bool {
        self.allows("sync")
    }
}

/// Authentication proof attached to a request made with an app password.
///
/// Session and account-password requests do not carry this extension and keep
/// full access. Handlers that need to know which token was used can read it.
#[derive(Clone, Debug)]
pub struct AppPasswordAuth {
    /// App-password row id.
    pub id: i64,
    /// Parsed scopes.
    pub scopes: ScopeSet,
}

/// Whether `method` is a read/safe method for scope purposes.
fn safe_method(method: &Method) -> bool {
    matches!(
        method.as_str(),
        "GET" | "HEAD" | "OPTIONS" | "PROPFIND" | "REPORT"
    )
}

/// Canonicalizes an HTTP request path for security checks.
///
/// Decodes each slash-separated segment once and rejects malformed UTF-8,
/// encoded path separators (`%2F`, `%5C`), backslashes, NUL/control bytes,
/// and dot segments (`.`, `..`). Collapses repeated slashes and trims trailing
/// slashes (preserving `"/"`). Returns `None` on malformed input so callers
/// fail closed.
pub(crate) fn normalize_path(raw: &str) -> Option<String> {
    if !raw.starts_with('/')
        || raw.contains('\\')
        || raw.bytes().any(|b| b == 0 || b.is_ascii_control())
    {
        return None;
    }
    let mut segments = Vec::new();
    for seg in raw.split('/') {
        if seg.is_empty() {
            continue;
        }
        let decoded = percent_decode_str(seg).decode_utf8().ok()?;
        if decoded.is_empty()
            || decoded == "."
            || decoded == ".."
            || decoded.contains('/')
            || decoded.contains('\\')
            || decoded.bytes().any(|b| b == 0 || b.is_ascii_control())
        {
            return None;
        }
        segments.push(decoded.into_owned());
    }
    if segments.is_empty() {
        Some("/".to_string())
    } else {
        Some(format!("/{}", segments.join("/")))
    }
}

fn has_path_prefix(path: &str, prefix: &str) -> bool {
    path == prefix || (path.starts_with(prefix) && path.as_bytes().get(prefix.len()) == Some(&b'/'))
}

/// Whether a scoped token may call `path` with `method`.
///
/// Deny-by-default: anything not listed needs `*`.
pub fn authorize_scope(method: &Method, path: &str, scopes: &ScopeSet) -> bool {
    let Some(path) = normalize_path(path) else {
        return false;
    };
    let path = path.as_str();
    if scopes.is_full() {
        return true;
    }
    let write = !safe_method(method);
    if write
        && !matches!(
            method.as_str(),
            "PUT"
                | "POST"
                | "PATCH"
                | "DELETE"
                | "MKCOL"
                | "MKCALENDAR"
                | "MOVE"
                | "COPY"
                | "PROPPATCH"
                | "LOCK"
                | "UNLOCK"
        )
    {
        return false;
    }

    // WebDAV. Calendar/address-book trees get their own scope; principal and
    // well-known discovery is shared by every DAV client.
    if path == "/dav" {
        return !write && scopes.any_dav_read();
    }
    if has_path_prefix(path, "/dav/calendars") {
        return scopes.calendar(write);
    }
    if has_path_prefix(path, "/dav/addressbooks") {
        return scopes.contacts(write);
    }
    if has_path_prefix(path, "/dav/principals") {
        return !write && scopes.any_dav_read();
    }
    if path.starts_with("/dav/") {
        return scopes.files(write);
    }
    if path == "/.well-known/caldav" {
        return !write && scopes.calendar(false);
    }
    if path == "/.well-known/carddav" {
        return !write && scopes.contacts(false);
    }

    // Identity probes and version are harmless read-only calls used by
    // clients to confirm credentials.
    if matches!(
        path,
        "/api/me" | "/api/me/usage" | "/api/version" | "/version"
    ) {
        return !write;
    }
    // A device must always be able to revoke the token it authenticated with.
    if method == Method::DELETE && path == "/api/me/app-passwords/current" {
        return true;
    }

    if path == "/api/files/key" {
        if !write {
            return scopes.files(false) || scopes.sync();
        }
        return method == Method::PUT && (scopes.files(true) || scopes.sync());
    }

    if path == "/api/browse"
        || path == "/api/search"
        || path == "/api/preview"
        || path == "/api/files/info"
        || path == "/api/files/manifest"
        || has_path_prefix(path, "/api/files/share-key")
    {
        return !write && (scopes.files(false) || scopes.sync());
    }
    if path == "/api/files/encrypt" || path == "/api/files/move" {
        return write && (scopes.files(true) || scopes.sync());
    }
    if path == "/api/files" {
        return write && (scopes.files(true) || scopes.sync());
    }

    if has_path_prefix(path, "/api/chunks") {
        return if write {
            scopes.files(true) || scopes.sync()
        } else {
            scopes.files(false) || scopes.sync()
        };
    }
    if has_path_prefix(path, "/api/sync") {
        return !write && (scopes.files(false) || scopes.sync());
    }
    if has_path_prefix(path, "/api/trash") || has_path_prefix(path, "/api/versions") {
        return if write {
            scopes.files(true) || scopes.sync()
        } else {
            scopes.files(false) || scopes.sync()
        };
    }

    // Encryption/keyring/MLS and share metadata are all part of the sync
    // transport. Sharing itself is allowed so a sync client can maintain the
    // MLS groups that govern encrypted shared folders.
    if has_path_prefix(path, "/api/e2ee") || has_path_prefix(path, "/api/mls") {
        return scopes.sync();
    }
    if has_path_prefix(path, "/api/shares") || has_path_prefix(path, "/api/groups") {
        return scopes.sync();
    }

    // Account administration, credentials, and token management need full
    // access.
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    fn set(values: &[&str]) -> ScopeSet {
        ScopeSet::from_values(values.iter().map(|value| value.to_string())).unwrap()
    }

    #[test]
    fn parses_storage_forms_and_rejects_unknown() {
        assert!(ScopeSet::parse("*").unwrap().is_full());
        assert_eq!(
            ScopeSet::parse("files:read,sync").unwrap().to_storage(),
            "files:read,sync"
        );
        assert_eq!(
            ScopeSet::parse(r#"["caldav:write"]"#).unwrap().to_storage(),
            "caldav:write"
        );
        assert!(ScopeSet::parse("files:nope").is_err());
        assert!(ScopeSet::parse("").is_err());
    }

    #[test]
    fn write_implies_read() {
        let files = set(&["files:write"]);
        assert!(files.allows("files:read"));
        assert!(files.allows("files:write"));
        assert!(!files.allows("sync"));
        let calendars = set(&["caldav:write"]);
        assert!(calendars.allows("caldav:read"));
        assert!(!calendars.allows("carddav:read"));
    }

    #[test]
    fn file_scope_cannot_reach_accounts_or_shares() {
        let files = set(&["files:read"]);
        assert!(authorize_scope(&Method::GET, "/api/browse", &files));
        assert!(authorize_scope(&Method::GET, "/dav/docs/a.txt", &files));
        assert!(!authorize_scope(&Method::GET, "/api/users", &files));
        assert!(!authorize_scope(&Method::DELETE, "/api/shares/1", &files));
        assert!(!authorize_scope(&Method::PUT, "/api/files/encrypt", &files));
        assert!(authorize_scope(
            &Method::PUT,
            "/api/files/encrypt",
            &set(&["files:write"])
        ));
    }

    #[test]
    fn calendar_scope_is_limited_to_calendars() {
        let calendars = set(&["caldav:read"]);
        assert!(authorize_scope(
            &Method::from_bytes(b"PROPFIND").unwrap(),
            "/dav/calendars/alice/",
            &calendars
        ));
        assert!(!authorize_scope(
            &Method::GET,
            "/dav/addressbooks/alice/",
            &calendars
        ));
        assert!(!authorize_scope(
            &Method::PUT,
            "/dav/calendars/alice/event.ics",
            &calendars
        ));
        assert!(authorize_scope(
            &Method::PUT,
            "/dav/calendars/alice/event.ics",
            &set(&["caldav:write"])
        ));
    }

    #[test]
    fn sync_scope_covers_transport_and_share_metadata() {
        let sync = set(&["sync"]);
        assert!(authorize_scope(&Method::GET, "/api/e2ee/keyring", &sync));
        assert!(authorize_scope(
            &Method::POST,
            "/api/mls/key-packages",
            &sync
        ));
        assert!(authorize_scope(&Method::GET, "/api/shares/owned", &sync));
        assert!(authorize_scope(&Method::PUT, "/api/files", &sync));
        assert!(!authorize_scope(&Method::GET, "/api/users", &sync));
        assert!(!authorize_scope(&Method::PUT, "/dav/docs/a.txt", &sync));
    }

    #[test]
    fn deny_by_default_and_unknown_methods() {
        let files = set(&["files:write"]);
        assert!(!authorize_scope(&Method::GET, "/api/unknown", &files));
        assert!(!authorize_scope(
            &Method::from_bytes(b"BREW").unwrap(),
            "/api/browse",
            &files
        ));
        assert!(authorize_scope(
            &Method::from_bytes(b"BREW").unwrap(),
            "/api/browse",
            &ScopeSet::full()
        ));
    }

    #[test]
    fn device_can_always_revoke_itself() {
        let calendar = set(&["caldav:read"]);
        assert!(authorize_scope(
            &Method::DELETE,
            "/api/me/app-passwords/current",
            &calendar
        ));
        assert!(!authorize_scope(
            &Method::DELETE,
            "/api/me/app-passwords/3",
            &calendar
        ));
    }

    #[test]
    fn encoded_paths_and_file_key_writes_respect_scopes() {
        let files_read = set(&["files:read"]);
        let files_write = set(&["files:write"]);
        let sync = set(&["sync"]);

        // Percent-encoded WebDAV routes must not bypass calendar/addressbook checks.
        assert!(!authorize_scope(
            &Method::from_bytes(b"PROPFIND").unwrap(),
            "/dav/%63alendars/alice/",
            &files_write
        ));
        assert!(!authorize_scope(
            &Method::GET,
            "/dav/%61ddressbooks/alice/",
            &files_write
        ));
        assert!(!authorize_scope(
            &Method::GET,
            "/dav/calendars%2falice/",
            &files_write
        ));
        assert!(!authorize_scope(&Method::GET, "/%61pi/users", &sync));
        assert!(!authorize_scope(
            &Method::GET,
            "/api/../api/browse",
            &files_read
        ));

        // PUT /api/files/key is allowed for files:write and sync, denied for read-only.
        assert!(authorize_scope(&Method::GET, "/api/files/key", &files_read));
        assert!(!authorize_scope(
            &Method::PUT,
            "/api/files/key",
            &files_read
        ));
        assert!(authorize_scope(
            &Method::PUT,
            "/api/files/key",
            &files_write
        ));
        assert!(authorize_scope(&Method::PUT, "/api/files/key", &sync));
        assert!(!authorize_scope(&Method::DELETE, "/api/files/key", &sync));
    }
}
