//! Upload/download transfers with progress, cancel, retry and temp cleanup.
//!
//! Plaintext uploads use the chunked API, encrypted uploads use the shared
//! client E2EE path. Picked bytes are staged in the app-private temp
//! directory (`0600`) and removed on completion, cancellation or dismissal of
//! a failed transfer. Downloads stream into the app-private Downloads
//! directory (decrypting when the source file is encrypted).

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};

use nsh_core::prelude::*;
use tokio_util::sync::CancellationToken;

use kolimi_client::api::ApiError;

use crate::storage;

use super::{api_client, current_account, set_notice, spawn_detached};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum TransferKind {
    #[default]
    Upload,
    Download,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum TransferStatus {
    #[default]
    Running,
    Done,
    Failed,
    Cancelled,
}

#[derive(Debug, Clone, PartialEq, Default)]
pub struct TransferEntry {
    pub id: u64,
    pub kind: TransferKind,
    pub name: String,
    pub remote_path: String,
    /// Staging file for an upload, or destination path for a download.
    pub local_path: String,
    pub server: String,
    pub username: String,
    pub status: TransferStatus,
    pub sent: u64,
    pub total: u64,
    pub error: String,
    pub open_after: bool,
    pub encrypted: bool,
    /// Stored folder path for encrypted uploads.
    pub folder_path: String,
}

impl TransferEntry {
    pub fn is_active(&self) -> bool {
        self.status == TransferStatus::Running
    }

    pub fn percent(&self) -> f32 {
        if self.status == TransferStatus::Done {
            return 100.0;
        }
        if self.total == 0 {
            return 0.0;
        }
        ((self.sent.min(self.total) as f32 / self.total as f32) * 100.0).clamp(0.0, 100.0)
    }

    pub fn can_retry(&self) -> bool {
        self.status == TransferStatus::Failed
    }
}

#[derive(Debug, Clone, PartialEq, Default)]
pub struct TransfersState(pub Vec<TransferEntry>);

pub fn transfers() -> Signal<TransfersState> {
    global::<TransfersState>()
}

fn next_id() -> u64 {
    static NEXT: AtomicU64 = AtomicU64::new(1);
    NEXT.fetch_add(1, Ordering::Relaxed)
}

fn cancels() -> &'static Mutex<HashMap<u64, CancellationToken>> {
    static MAP: OnceLock<Mutex<HashMap<u64, CancellationToken>>> = OnceLock::new();
    MAP.get_or_init(|| Mutex::new(HashMap::new()))
}

fn register_cancel(id: u64, token: CancellationToken) {
    if let Ok(mut map) = cancels().lock() {
        map.insert(id, token);
    }
}

fn cancel_token_for(id: u64) -> Option<CancellationToken> {
    cancels().lock().ok().and_then(|map| map.get(&id).cloned())
}

fn finish_cancel(id: u64) {
    if let Ok(mut map) = cancels().lock() {
        map.remove(&id);
    }
}

fn update_entry(id: u64, f: impl FnOnce(&mut TransferEntry)) {
    transfers().update(|state| {
        if let Some(entry) = state.0.iter_mut().find(|entry| entry.id == id) {
            f(entry);
        }
    });
}

fn push_entry(entry: TransferEntry) {
    transfers().update(|state| state.0.insert(0, entry));
}

fn remove_entry(id: u64) {
    transfers().update(|state| state.0.retain(|entry| entry.id != id));
}

fn entry_snapshot(id: u64) -> Option<TransferEntry> {
    transfers()
        .get_untracked()
        .0
        .into_iter()
        .find(|entry| entry.id == id)
}

/// Keeps only filesystem-safe characters for locally stored file names.
pub fn safe_filename(name: &str) -> String {
    let base = name.rsplit(['/', '\\']).next().unwrap_or_default().trim();
    let cleaned: String = base
        .chars()
        .map(|c| {
            if c.is_control() || c == '/' || c == '\\' || c == ':' || c == '\0' {
                '_'
            } else {
                c
            }
        })
        .collect();
    if cleaned.is_empty() {
        "download".to_string()
    } else if cleaned == "." || cleaned == ".." {
        format!("file-{cleaned}")
    } else {
        cleaned
    }
}

enum JobError {
    Cancelled,
    Failed(String),
}

impl JobError {
    fn from_api(error: ApiError) -> Self {
        match error {
            ApiError::Cancelled => JobError::Cancelled,
            other => JobError::Failed(other.to_string()),
        }
    }
}

/// Queues one picked file for upload. The caller has already written the
/// bytes to `staging_path` with owner-only permissions.
pub fn enqueue_upload(
    name: String,
    remote_path: String,
    staging_path: PathBuf,
    encrypted: bool,
    folder_path: String,
) {
    let Some((server, username)) = current_account() else {
        let _ = std::fs::remove_file(&staging_path);
        set_notice("Sign in before uploading files", true);
        return;
    };
    let total = std::fs::metadata(&staging_path)
        .map(|m| m.len())
        .unwrap_or(0);
    let id = next_id();
    let entry = TransferEntry {
        id,
        kind: TransferKind::Upload,
        name: name.clone(),
        remote_path: remote_path.clone(),
        local_path: staging_path.to_string_lossy().into_owned(),
        server: server.clone(),
        username: username.clone(),
        status: TransferStatus::Running,
        sent: 0,
        total,
        error: String::new(),
        open_after: false,
        encrypted,
        folder_path: folder_path.clone(),
    };
    push_entry(entry);
    start_upload(
        id,
        server,
        username,
        remote_path,
        staging_path,
        name,
        encrypted,
        folder_path,
    );
}

#[allow(clippy::too_many_arguments)]
fn start_upload(
    id: u64,
    server: String,
    username: String,
    remote_path: String,
    staging_path: PathBuf,
    name: String,
    encrypted: bool,
    folder_path: String,
) {
    let token = CancellationToken::new();
    register_cancel(id, token.clone());
    spawn_detached(async move {
        let result = upload_job(
            id,
            server.clone(),
            username.clone(),
            remote_path,
            staging_path.clone(),
            name.clone(),
            encrypted,
            folder_path,
            token,
        )
        .await;
        finish_cancel(id);
        match result {
            Ok(()) => {
                let _ = std::fs::remove_file(&staging_path);
                update_entry(id, |entry| {
                    entry.status = TransferStatus::Done;
                    entry.sent = entry.total;
                    entry.error.clear();
                });
                set_notice(format!("Uploaded {name}"), false);
                super::files::refresh_if_current(&server, &username);
            }
            Err(JobError::Cancelled) => {
                let _ = std::fs::remove_file(&staging_path);
                update_entry(id, |entry| {
                    entry.status = TransferStatus::Cancelled;
                    entry.sent = 0;
                    entry.error.clear();
                });
                set_notice(format!("Upload cancelled: {name}"), false);
            }
            Err(JobError::Failed(message)) => {
                // Keep the staging file so Retry can reuse it; Dismiss removes it.
                update_entry(id, |entry| {
                    entry.status = TransferStatus::Failed;
                    entry.error = message.clone();
                });
                set_notice(format!("Upload failed: {message}"), true);
            }
        }
    });
}

#[allow(clippy::too_many_arguments)]
async fn upload_job(
    id: u64,
    server: String,
    username: String,
    remote_path: String,
    staging_path: PathBuf,
    name: String,
    encrypted: bool,
    folder_path: String,
    token: CancellationToken,
) -> Result<(), JobError> {
    let (progress_tx, mut progress_rx) = tokio::sync::mpsc::unbounded_channel::<(u64, u64)>();
    let last_percent = Arc::new(AtomicU64::new(u64::MAX));
    let on_progress = move |sent: u64, total: u64| {
        let percent = sent.saturating_mul(100).checked_div(total).unwrap_or(0);
        if last_percent.swap(percent, Ordering::Relaxed) != percent {
            let _ = progress_tx.send((sent, total));
        }
    };
    let cancel_check = token.clone();
    let mut upload = std::pin::pin!(async {
        if encrypted {
            let account = super::e2ee::account_for(&server, &username).map_err(JobError::Failed)?;
            kolimi_client::e2ee::upload_encrypted_file(
                &account,
                folder_path,
                name,
                staging_path,
                token,
                on_progress,
            )
            .await
            .map_err(|error| {
                if cancel_check.is_cancelled() {
                    JobError::Cancelled
                } else {
                    JobError::Failed(error)
                }
            })
        } else {
            let client = api_client(&server, &username).map_err(JobError::Failed)?;
            client
                .upload_file_chunked(&remote_path, &staging_path, token, on_progress)
                .await
                .map_err(JobError::from_api)
        }
    });
    loop {
        tokio::select! {
            biased;
            result = upload.as_mut() => return result,
            Some((sent, total)) = progress_rx.recv() => {
                update_entry(id, |entry| {
                    entry.sent = sent;
                    entry.total = total;
                });
            }
        }
    }
}

/// Starts downloading a remote file into the app-private Downloads folder.
pub fn queue_download(name: &str, remote_path: &str, open_after: bool, encrypted: bool) {
    let Some((server, username)) = current_account() else {
        set_notice("Sign in before downloading files", true);
        return;
    };
    let dir = match storage::downloads_dir() {
        Ok(dir) => dir,
        Err(error) => {
            set_notice(error, true);
            return;
        }
    };
    let destination = dir.join(safe_filename(name));
    let id = next_id();
    let entry = TransferEntry {
        id,
        kind: TransferKind::Download,
        name: name.to_string(),
        remote_path: remote_path.to_string(),
        local_path: destination.to_string_lossy().into_owned(),
        server: server.clone(),
        username: username.clone(),
        status: TransferStatus::Running,
        sent: 0,
        total: 0,
        error: String::new(),
        open_after,
        encrypted,
        folder_path: String::new(),
    };
    push_entry(entry);
    start_download(
        id,
        server,
        username,
        remote_path.to_string(),
        destination,
        name.to_string(),
        open_after,
        encrypted,
    );
}

#[allow(clippy::too_many_arguments)]
fn start_download(
    id: u64,
    server: String,
    username: String,
    remote_path: String,
    destination: PathBuf,
    name: String,
    open_after: bool,
    encrypted: bool,
) {
    let token = CancellationToken::new();
    register_cancel(id, token.clone());
    spawn_detached(async move {
        let result = download_job(
            id,
            server.clone(),
            username.clone(),
            remote_path,
            destination.clone(),
            token,
            encrypted,
        )
        .await;
        finish_cancel(id);
        match result {
            Ok(()) => {
                let _ = storage::protect_file(&destination);
                update_entry(id, |entry| {
                    entry.status = TransferStatus::Done;
                    entry.error.clear();
                });
                set_notice(format!("Downloaded {name}"), false);
                if open_after {
                    match open_path(destination).await {
                        Ok(()) => set_notice(format!("Opened {name}"), false),
                        Err(error) => {
                            set_notice(format!("Downloaded, but could not open: {error}"), true)
                        }
                    }
                }
            }
            Err(JobError::Cancelled) => {
                update_entry(id, |entry| {
                    entry.status = TransferStatus::Cancelled;
                    entry.sent = 0;
                    entry.error.clear();
                });
                set_notice(format!("Download cancelled: {name}"), false);
            }
            Err(JobError::Failed(message)) => {
                update_entry(id, |entry| {
                    entry.status = TransferStatus::Failed;
                    entry.error = message.clone();
                });
                set_notice(format!("Download failed: {message}"), true);
            }
        }
    });
}

#[allow(clippy::too_many_arguments)]
async fn download_job(
    id: u64,
    server: String,
    username: String,
    remote_path: String,
    destination: PathBuf,
    token: CancellationToken,
    encrypted: bool,
) -> Result<(), JobError> {
    let (progress_tx, mut progress_rx) = tokio::sync::mpsc::unbounded_channel::<(u64, u64)>();
    let last_key = Arc::new(AtomicU64::new(u64::MAX));
    let on_progress = move |sent: u64, total: Option<u64>| {
        let total = total.unwrap_or(0);
        let key = sent
            .saturating_mul(100)
            .checked_div(total)
            .map(|value| value.min(u64::MAX - 2))
            .unwrap_or(u64::MAX - 1);
        if last_key.swap(key, Ordering::Relaxed) != key {
            let _ = progress_tx.send((sent, total));
        }
    };
    let cancel_check = token.clone();
    let mut download = std::pin::pin!(async {
        if encrypted {
            let account = super::e2ee::account_for(&server, &username).map_err(JobError::Failed)?;
            kolimi_client::e2ee::download_encrypted_file(
                &account,
                remote_path,
                destination,
                token,
                on_progress,
            )
            .await
            .map_err(|error| {
                if cancel_check.is_cancelled() {
                    JobError::Cancelled
                } else {
                    JobError::Failed(error)
                }
            })?;
            Ok::<(), JobError>(())
        } else {
            let client = api_client(&server, &username).map_err(JobError::Failed)?;
            client
                .download_file_stream(&remote_path, &destination, token, on_progress)
                .await
                .map_err(JobError::from_api)
        }
    });
    loop {
        tokio::select! {
            biased;
            result = download.as_mut() => return result,
            Some((sent, total)) = progress_rx.recv() => {
                update_entry(id, |entry| {
                    entry.sent = sent;
                    if total > 0 {
                        entry.total = total;
                    }
                });
            }
        }
    }
}

/// Cancels a running transfer.
pub fn cancel(id: u64) {
    if let Some(token) = cancel_token_for(id) {
        token.cancel();
    }
}

/// Retries a failed transfer, reusing its staging upload or destination path.
pub fn retry(id: u64) {
    let Some(entry) = entry_snapshot(id) else {
        return;
    };
    if !entry.can_retry() {
        return;
    }
    match entry.kind {
        TransferKind::Upload => {
            let staging = PathBuf::from(&entry.local_path);
            if !staging.is_file() {
                update_entry(id, |entry| {
                    entry.status = TransferStatus::Failed;
                    entry.error = "the picked file is no longer available".to_string();
                });
                return;
            }
            update_entry(id, |entry| {
                entry.status = TransferStatus::Running;
                entry.error.clear();
                entry.sent = 0;
            });
            start_upload(
                id,
                entry.server,
                entry.username,
                entry.remote_path,
                staging,
                entry.name,
                entry.encrypted,
                entry.folder_path,
            );
        }
        TransferKind::Download => {
            update_entry(id, |entry| {
                entry.status = TransferStatus::Running;
                entry.error.clear();
                entry.sent = 0;
                entry.total = 0;
            });
            start_download(
                id,
                entry.server,
                entry.username,
                entry.remote_path,
                PathBuf::from(entry.local_path),
                entry.name,
                entry.open_after,
                entry.encrypted,
            );
        }
    }
}

/// Dismisses a finished/failed/cancelled transfer and cleans staged uploads.
pub fn dismiss(id: u64) {
    let Some(entry) = entry_snapshot(id) else {
        return;
    };
    if entry.status == TransferStatus::Running {
        return;
    }
    if entry.kind == TransferKind::Upload && entry.status != TransferStatus::Done {
        let _ = std::fs::remove_file(Path::new(&entry.local_path));
    }
    remove_entry(id);
}

/// Opens a completed download in the system app for its type.
pub fn open_download(id: u64) {
    let Some(entry) = entry_snapshot(id) else {
        return;
    };
    if entry.kind != TransferKind::Download || entry.status != TransferStatus::Done {
        return;
    }
    let path = PathBuf::from(&entry.local_path);
    let name = entry.name;
    spawn_detached(async move {
        match open_path(path).await {
            Ok(()) => set_notice(format!("Opened {name}"), false),
            Err(error) => set_notice(format!("Could not open {name}: {error}"), true),
        }
    });
}

/// Cancels and drops transfers plus staged files for a signed-out account.
pub fn forget_account(server: &str, username: &str) {
    let matching: Vec<TransferEntry> = transfers()
        .get_untracked()
        .0
        .into_iter()
        .filter(|entry| entry.server == server && entry.username == username)
        .collect();
    for entry in &matching {
        if let Some(token) = cancel_token_for(entry.id) {
            token.cancel();
        }
        if entry.kind == TransferKind::Upload {
            let _ = std::fs::remove_file(Path::new(&entry.local_path));
        }
    }
    transfers().update(|state| {
        state
            .0
            .retain(|entry| !(entry.server == server && entry.username == username));
    });
}
