//! The main native Kolimi shell: sidebar navigation, header, screen
//! placeholders, inspector, command palette, transfer tray and status bar.

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use nsh_base::{alert_dialog, button as base_button, input as base_input};
use nsh_core::audio::{AudioEvent, PlayerSettings};
use nsh_core::element::ImageSrc;
use nsh_core::element::desktop::{Window, window as app_window};
use nsh_core::element::on_key_with_handle;
use nsh_core::prelude::*;
use tokio_util::sync::CancellationToken;

use crate::activity::{ActivityEntry, ActivityKind};
use crate::api::{
    self, BrowseEntry, BrowseResponse, PreviewData, ReceivedMount, SearchHit, ShareEntry,
    TrashEntry, UsageInfo, VersionEntry,
};
use crate::config::{self, relative_time};
use crate::store;
use crate::ui::kit::file::{
    download_item, file_row, file_tile, inspector_action, inspector_field, transfer_item,
};
use crate::ui::kit::overlay::{CommandAction, command_palette, matching_actions};
use crate::ui::kit::prelude::*;
use crate::ui::toast;
use crate::ui::{accounts, admin, gallery, spawn_detached};

/// Main navigation sections.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Section {
    #[default]
    Files,
    Search,
    Shared,
    Recent,
    Trash,
    Settings,
    Admin,
    Gallery,
}

impl Section {
    pub const fn title(self) -> &'static str {
        match self {
            Section::Files => "Files",
            Section::Search => "Search",
            Section::Shared => "Shared",
            Section::Recent => "Recent",
            Section::Trash => "Trash",
            Section::Settings => "Settings",
            Section::Admin => "Admin",
            Section::Gallery => "Component gallery",
        }
    }

    pub const fn subtitle(self) -> &'static str {
        match self {
            Section::Files => "Browse your server files and synced folders",
            Section::Search => "Search filenames and file contents across your server",
            Section::Shared => "Received shares, owned shares and public links",
            Section::Recent => "Recent activity across your accounts",
            Section::Trash => "Restore or permanently delete files",
            Section::Settings => "Accounts, sync, appearance and app details",
            Section::Admin => "Users, groups, invites and audit",
            Section::Gallery => "Native Rust design system and components",
        }
    }

    pub const fn icon(self) -> Icon {
        match self {
            Section::Files => Icon::Files,
            Section::Search => Icon::Search,
            Section::Shared => Icon::Shared,
            Section::Recent => Icon::Recent,
            Section::Trash => Icon::Trash,
            Section::Settings => Icon::Settings,
            Section::Admin => Icon::Admin,
            Section::Gallery => Icon::Gallery,
        }
    }
}

#[derive(Clone, Copy, Default, PartialEq, Eq)]
struct ActiveSection(Section);

#[derive(Clone, Default, PartialEq, Eq)]
struct PaletteQuery(String);

#[derive(Clone, Copy, Default, PartialEq, Eq)]
struct PaletteHighlight(usize);

#[derive(Clone, Copy, Default, PartialEq, Eq)]
struct PaletteOpen(bool);

#[derive(Clone, Copy, PartialEq, Eq)]
struct InspectorOpen(bool);

impl Default for InspectorOpen {
    fn default() -> Self {
        Self(true)
    }
}

#[derive(Clone, Copy, Default, PartialEq, Eq)]
struct DragOver(bool);

#[derive(Clone, Default, PartialEq)]
struct TransferState(Vec<TransferEntry>);

#[derive(Clone, Copy, Default, PartialEq, Eq)]
enum TransferStatus {
    #[default]
    Queued,
    Uploading,
    Done,
    Failed,
    Cancelled,
}

impl TransferStatus {
    const fn is_active(self) -> bool {
        matches!(self, TransferStatus::Queued | TransferStatus::Uploading)
    }

    const fn can_retry(self) -> bool {
        matches!(self, TransferStatus::Failed | TransferStatus::Cancelled)
    }
}

#[derive(Clone, Copy, Default, PartialEq, Eq)]
enum TransferDirection {
    #[default]
    Upload,
    Download,
}

impl TransferDirection {
    const fn icon(self) -> Icon {
        match self {
            TransferDirection::Upload => Icon::Upload,
            TransferDirection::Download => Icon::Download,
        }
    }
}

#[derive(Clone, PartialEq)]
struct TransferTarget {
    server: String,
    username: String,
    path: String,
    encrypted: bool,
}

#[derive(Clone, PartialEq)]
struct TransferEntry {
    id: u64,
    name: String,
    detail: String,
    progress: f32,
    path: Option<PathBuf>,
    direction: TransferDirection,
    size_hint: u64,
    status: TransferStatus,
    target: Option<TransferTarget>,
}

static TRANSFER_CANCELS: OnceLock<Mutex<HashMap<u64, CancellationToken>>> = OnceLock::new();

fn transfer_cancels() -> &'static Mutex<HashMap<u64, CancellationToken>> {
    TRANSFER_CANCELS.get_or_init(|| Mutex::new(HashMap::new()))
}

fn register_transfer_cancel(id: u64, token: CancellationToken) {
    if let Ok(mut map) = transfer_cancels().lock() {
        map.insert(id, token);
    }
}

fn finish_transfer_cancel(id: u64) {
    if let Ok(mut map) = transfer_cancels().lock() {
        map.remove(&id);
    }
}

fn cancel_transfer(id: u64) {
    let token = transfer_cancels()
        .lock()
        .ok()
        .and_then(|map| map.get(&id).cloned());
    if let Some(token) = token {
        token.cancel();
        update_transfer(id, |entry| {
            if entry.status == TransferStatus::Uploading {
                entry.detail = "Cancelling…".to_string();
            }
        });
    }
}

fn transfer_percent(sent: u64, total: u64) -> u32 {
    if total == 0 {
        return 100;
    }
    ((u128::from(sent.min(total)) * 100 / u128::from(total)) as u32).min(100)
}

fn transfer_badge_text(entries: &[TransferEntry]) -> String {
    let active = entries
        .iter()
        .filter(|entry| entry.status.is_active())
        .count();
    let failed = entries
        .iter()
        .filter(|entry| entry.status == TransferStatus::Failed)
        .count();
    if active > 0 {
        format!("{active} active")
    } else if failed > 0 {
        format!("{failed} failed")
    } else {
        format!(
            "{} item{}",
            entries.len(),
            if entries.len() == 1 { "" } else { "s" }
        )
    }
}

#[derive(Clone, Default, PartialEq)]
struct FilesUiState {
    server: String,
    username: String,
    path: String,
    display_path: String,
    loading: bool,
    error: Option<String>,
    response: Option<BrowseResponse>,
    history: Vec<String>,
    history_index: usize,
    selected: Option<String>,
}

#[derive(Clone, Copy, Default, PartialEq, Eq)]
struct FilesJob(u64);

#[derive(Clone, PartialEq, Eq)]
struct PreviewKey {
    server: String,
    username: String,
    path: String,
    etag: String,
    size: u64,
    modified_at: i64,
    encrypted: bool,
}

#[derive(Clone, PartialEq)]
enum PreviewOutcome {
    Text(String),
    Image(String),
    Audio { uri: String, name: String },
    Video { uri: String, name: String },
    Unavailable(String),
    Error(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum MediaPreviewKind {
    Audio,
    Video,
}

const MAX_MEDIA_PREVIEW_BYTES: u64 = 20 * 1024 * 1024;

#[derive(Clone, Default, PartialEq)]
struct AudioPreviewState {
    job: u64,
    playing: bool,
    loading: bool,
    position_ms: u64,
    duration_ms: Option<u64>,
    error: Option<String>,
}

enum AudioPreviewCommand {
    Play,
    Pause,
    Close,
}

type AudioPreviewSender = tokio::sync::mpsc::UnboundedSender<AudioPreviewCommand>;

static AUDIO_PREVIEW_CONTROL: OnceLock<Mutex<Option<(u64, AudioPreviewSender)>>> = OnceLock::new();

#[derive(Clone, Default, PartialEq)]
struct PreviewUiState {
    key: Option<PreviewKey>,
    loading: bool,
    outcome: Option<PreviewOutcome>,
}

#[derive(Clone, Copy, Default, PartialEq, Eq)]
struct PreviewJob(u64);

#[derive(Clone, Default, PartialEq)]
struct SearchUiState {
    server: String,
    username: String,
    query: String,
    submitted: Option<String>,
    loading: bool,
    error: Option<String>,
    results: Option<Vec<SearchHit>>,
}

#[derive(Clone, Copy, Default, PartialEq, Eq)]
struct SearchJob(u64);

#[derive(Clone, Default, PartialEq, Eq)]
struct PendingSelection(Option<String>);

#[derive(Clone, Default, PartialEq)]
struct SharedUiState {
    server: String,
    username: String,
    loading: bool,
    error: Option<String>,
    owned: Option<Vec<ShareEntry>>,
    received: Option<Vec<ReceivedMount>>,
    busy: bool,
}

#[derive(Clone, Copy, Default, PartialEq, Eq)]
struct SharedJob(u64);

#[derive(Clone, Default, PartialEq)]
struct UsageUiState {
    server: String,
    username: String,
    loading: bool,
    info: Option<UsageInfo>,
}

#[derive(Clone, Copy, Default, PartialEq, Eq)]
struct UsageJob(u64);

#[derive(Clone, Default, PartialEq)]
struct VersionsDialogState {
    open: bool,
    server: String,
    username: String,
    path: String,
    name: String,
    loading: bool,
    busy_id: Option<i64>,
    error: Option<String>,
    versions: Option<Vec<VersionEntry>>,
}

#[derive(Clone, Copy, Default, PartialEq, Eq)]
struct VersionsJob(u64);

#[derive(Clone, Copy, Default, PartialEq, Eq)]
enum MoveCopyOp {
    #[default]
    Move,
    Copy,
}

impl MoveCopyOp {
    const fn verb(self) -> &'static str {
        match self {
            MoveCopyOp::Move => "Move",
            MoveCopyOp::Copy => "Copy",
        }
    }

    const fn past_verb(self) -> &'static str {
        match self {
            MoveCopyOp::Move => "Moved",
            MoveCopyOp::Copy => "Copied",
        }
    }
}

#[derive(Clone, Default, PartialEq)]
struct DestinationPickerState {
    open: bool,
    server: String,
    username: String,
    operation: MoveCopyOp,
    sources: Vec<DestinationSource>,
    current_path: String,
    encrypted: bool,
    loading: bool,
    busy: bool,
    error: Option<String>,
    entries: Option<Vec<BrowseEntry>>,
}

#[derive(Clone, Copy, Default, PartialEq, Eq)]
struct DestinationJob(u64);

#[derive(Clone, Default, PartialEq)]
struct DestinationSource {
    path: String,
    name: String,
    is_dir: bool,
    encrypted: bool,
}

#[derive(Clone, Copy, Default, PartialEq, Eq)]
struct FilesSelecting(bool);

#[derive(Clone, Default, PartialEq)]
struct FilesChecked(HashSet<String>);

#[derive(Clone, Default, PartialEq)]
struct FileContextMenu {
    open: bool,
    x: f32,
    y: f32,
    entry: Option<BrowseEntry>,
}

#[derive(Clone)]
struct DragFile {
    path: String,
    name: String,
    is_dir: bool,
    encrypted: bool,
}

fn file_context_menu() -> Signal<FileContextMenu> {
    global::<FileContextMenu>()
}

fn close_file_context_menu() {
    file_context_menu().update(|menu| menu.open = false);
}

fn open_file_context_menu(entry: BrowseEntry, x: f32, y: f32) {
    files_ui().update(|state| state.selected = Some(entry.path.clone()));
    file_context_menu().set(FileContextMenu {
        open: true,
        x,
        y,
        entry: Some(entry),
    });
}

#[derive(Clone, Default, PartialEq)]
struct ShareDialogState {
    open: bool,
    server: String,
    username: String,
    path: String,
    name: String,
    is_dir: bool,
    encrypted: bool,
    kind: String,
    recipient: String,
    permission: String,
    expiry: String,
    password_protect: bool,
    password: String,
    busy: bool,
    error: Option<String>,
    result: Option<ShareEntry>,
}

#[derive(Clone, Default, PartialEq)]
struct LinkDialogState {
    open: bool,
    server: String,
    username: String,
    link_id: i64,
    name: String,
    path: String,
    is_dir: bool,
    expiry: String,
    password: String,
    remove_password: bool,
    busy: bool,
    error: Option<String>,
}

enum PreviewFailure {
    Unavailable(String),
    Error(String),
}

#[derive(Clone, Default, PartialEq)]
struct TrashUiState {
    server: String,
    username: String,
    loading: bool,
    error: Option<String>,
    entries: Option<Vec<TrashEntry>>,
    busy_id: Option<i64>,
}

#[derive(Clone, Copy, Default, PartialEq, Eq)]
struct TrashJob(u64);

#[derive(Clone, PartialEq)]
enum PromptAction {
    NewFolder,
    Rename {
        path: String,
        name: String,
        is_dir: bool,
        encrypted: bool,
    },
}

#[derive(Clone, Default, PartialEq)]
struct PromptState {
    action: Option<PromptAction>,
    title: String,
    description: String,
    placeholder: String,
    value: String,
    confirm: String,
    busy: bool,
    error: Option<String>,
}

/// The active main-window section.
pub fn section() -> Section {
    global::<ActiveSection>().get().0
}

/// Switches the main window to `next`.
pub fn navigate(next: Section) {
    let current = global::<ActiveSection>().get_untracked().0;
    if current == Section::Admin && next != Section::Admin {
        admin::lock_session();
    }
    if next != Section::Files {
        clear_file_selection();
    }
    global::<ActiveSection>().set(ActiveSection(next));
    close_palette();
}

fn set_inspector_open(open: bool) {
    global::<InspectorOpen>().set(InspectorOpen(open));
    if !open {
        clear_preview();
    }
}

/// Whether the command palette is currently shown.
pub fn palette_is_open() -> bool {
    global::<PaletteOpen>().get().0
}

/// Opens the command palette with a fresh query.
pub fn open_palette() {
    global::<PaletteQuery>().set(PaletteQuery(String::new()));
    global::<PaletteHighlight>().set(PaletteHighlight(0));
    global::<PaletteOpen>().set(PaletteOpen(true));
}

/// Closes the command palette.
pub fn close_palette() {
    global::<PaletteOpen>().set(PaletteOpen(false));
    global::<PaletteQuery>().set(PaletteQuery(String::new()));
    global::<PaletteHighlight>().set(PaletteHighlight(0));
}

fn palette_query_get() -> String {
    global::<PaletteQuery>().get().0
}

fn palette_query_set(text: String) {
    global::<PaletteQuery>().set(PaletteQuery(text));
    global::<PaletteHighlight>().set(PaletteHighlight(0));
}

fn palette_highlight_get() -> usize {
    global::<PaletteHighlight>().get().0
}

fn palette_move(delta: isize) {
    let actions = palette_actions();
    let count = matching_actions(&actions, &palette_query_get()).len();
    if count == 0 {
        return;
    }
    let current = global::<PaletteHighlight>().get_untracked().0 as isize;
    let next = (current + delta).rem_euclid(count as isize) as usize;
    global::<PaletteHighlight>().set(PaletteHighlight(next));
}

fn palette_activate() {
    let actions = palette_actions();
    let matches = matching_actions(&actions, &palette_query_get());
    let index = global::<PaletteHighlight>().get_untracked().0;
    let Some(action) = matches.get(index).or_else(|| matches.first()) else {
        return;
    };
    let run = action.run.clone();
    close_palette();
    (run)();
}

fn transfers() -> Signal<TransferState> {
    global::<TransferState>()
}

fn next_transfer_id() -> u64 {
    static NEXT: AtomicU64 = AtomicU64::new(1);
    NEXT.fetch_add(1, Ordering::Relaxed)
}

fn add_upload_transfer(path: PathBuf) -> u64 {
    let name = path
        .file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_else(|| "file".to_string());
    let id = next_transfer_id();
    let entry = TransferEntry {
        id,
        name,
        detail: "Queued".to_string(),
        progress: 0.0,
        path: Some(path),
        direction: TransferDirection::Upload,
        size_hint: 0,
        status: TransferStatus::Queued,
        target: None,
    };
    transfers().update(|state| state.0.push(entry));
    id
}

fn add_download_transfer(entry: &BrowseEntry, target: TransferTarget) -> u64 {
    let id = next_transfer_id();
    let item = TransferEntry {
        id,
        name: entry.name.clone(),
        detail: "Queued".to_string(),
        progress: 0.0,
        path: None,
        direction: TransferDirection::Download,
        size_hint: entry.size,
        status: TransferStatus::Queued,
        target: Some(target),
    };
    transfers().update(|state| state.0.push(item));
    id
}

fn remove_transfer(id: u64) {
    finish_transfer_cancel(id);
    transfers().update(|state| state.0.retain(|entry| entry.id != id));
}

fn update_transfer(id: u64, f: impl FnOnce(&mut TransferEntry)) {
    transfers().update(|state| {
        if let Some(entry) = state.0.iter_mut().find(|entry| entry.id == id) {
            f(entry);
        }
    });
}

fn close_transfer(id: u64) {
    let uploading = transfers().with(|state| {
        state
            .0
            .iter()
            .find(|entry| entry.id == id)
            .is_some_and(|entry| entry.status == TransferStatus::Uploading)
    });
    if uploading {
        cancel_transfer(id);
    } else {
        remove_transfer(id);
    }
}

fn retry_transfer(id: u64) {
    let direction = transfers().with(|state| {
        state
            .0
            .iter()
            .find(|entry| entry.id == id)
            .and_then(|entry| entry.status.can_retry().then_some(entry.direction))
    });
    let Some(direction) = direction else {
        return;
    };
    update_transfer(id, |entry| {
        entry.status = TransferStatus::Queued;
        entry.progress = 0.0;
        entry.detail = "Retrying…".to_string();
    });
    match direction {
        TransferDirection::Upload => start_upload_transfer(id),
        TransferDirection::Download => start_download_transfer(id),
    }
}

fn clear_transfers() {
    let ids: Vec<u64> = transfers().with(|state| state.0.iter().map(|entry| entry.id).collect());
    for id in ids {
        cancel_transfer(id);
        finish_transfer_cancel(id);
    }
    transfers().set(TransferState::default());
}

fn start_upload_transfer(id: u64) {
    let Some(entry) =
        transfers().with(|state| state.0.iter().find(|entry| entry.id == id).cloned())
    else {
        return;
    };
    if entry.status == TransferStatus::Uploading {
        return;
    }
    let Some(path) = entry.path.clone() else {
        update_transfer(id, |entry| {
            entry.status = TransferStatus::Failed;
            entry.detail = "Failed · no local file".to_string();
        });
        store::error("Could not upload: the dropped item had no local path");
        return;
    };
    let target = if let Some(target) = entry.target.clone() {
        target
    } else {
        let files = files_ui().get_untracked();
        if files.server.is_empty() || files.username.is_empty() {
            update_transfer(id, |entry| {
                entry.status = TransferStatus::Failed;
                entry.detail = "Failed · no account selected".to_string();
            });
            store::error("Sign in to an account before uploading");
            return;
        }
        if files.loading || files.response.is_none() {
            update_transfer(id, |entry| {
                entry.status = TransferStatus::Failed;
                entry.detail = "Failed · folder still loading".to_string();
            });
            store::error("Wait for the current folder to finish loading before uploading");
            return;
        }
        let encrypted = files
            .response
            .as_ref()
            .is_some_and(|response| response.encrypted);
        let folder = if files.path.is_empty() {
            "/".to_string()
        } else {
            files.path.clone()
        };
        let target = TransferTarget {
            server: files.server.clone(),
            username: files.username.clone(),
            path: api::join_remote_path(&folder, &entry.name),
            encrypted,
        };
        update_transfer(id, |entry| entry.target = Some(target.clone()));
        target
    };
    let name = entry.name.clone();
    let cancel = CancellationToken::new();
    register_transfer_cancel(id, cancel.clone());
    update_transfer(id, |entry| {
        entry.status = TransferStatus::Uploading;
        entry.progress = 0.0;
        entry.detail = "Preparing…".to_string();
    });
    spawn_detached(async move {
        enum UploadFailure {
            Cancelled,
            Message(String),
        }
        let (progress_tx, mut progress_rx) = tokio::sync::mpsc::unbounded_channel::<(u64, u64)>();
        let last_percent = Arc::new(AtomicU64::new(u64::MAX));
        let on_progress = move |sent: u64, total: u64| {
            let percent = transfer_percent(sent, total);
            if last_percent.swap(u64::from(percent), Ordering::Relaxed) != u64::from(percent) {
                let _ = progress_tx.send((sent, total));
            }
        };
        let mut upload = std::pin::pin!(async {
            if target.encrypted {
                let folder = parent_path(&target.path);
                store::upload_encrypted_file(
                    target.server.clone(),
                    target.username.clone(),
                    folder,
                    name.clone(),
                    path.clone(),
                    cancel.clone(),
                    on_progress,
                )
                .await
                .map_err(|error| {
                    if cancel.is_cancelled() {
                        UploadFailure::Cancelled
                    } else {
                        UploadFailure::Message(error)
                    }
                })
            } else {
                let client = store::api_client_for(target.server.clone(), target.username.clone())
                    .await
                    .map_err(UploadFailure::Message)?;
                client
                    .upload_file_chunked(&target.path, &path, cancel, on_progress)
                    .await
                    .map_err(|error| match error {
                        api::ApiError::Cancelled => UploadFailure::Cancelled,
                        other => UploadFailure::Message(other.to_string()),
                    })
            }
        });
        let result: Result<(), UploadFailure> = loop {
            tokio::select! {
                biased;
                result = upload.as_mut() => break result,
                Some((sent, total)) = progress_rx.recv() => {
                    let percent = transfer_percent(sent, total);
                    update_transfer(id, |entry| {
                        entry.progress = percent as f32;
                        entry.detail = format!(
                            "{} of {} · {percent}%",
                            format_size(sent),
                            format_size(total)
                        );
                    });
                }
            }
        };
        finish_transfer_cancel(id);
        match result {
            Ok(()) => {
                remove_transfer(id);
                store::record_activity(
                    ActivityKind::Uploaded,
                    &name,
                    &target.path,
                    format!("to {}", parent_path(&target.path)),
                    false,
                    &target.server,
                    &target.username,
                );
                store::okay(format!("Uploaded {name}"));
                files_reload();
                refresh_usage();
            }
            Err(UploadFailure::Cancelled) => {
                update_transfer(id, |entry| {
                    entry.status = TransferStatus::Cancelled;
                    entry.progress = 0.0;
                    entry.detail = "Cancelled".to_string();
                });
            }
            Err(UploadFailure::Message(error)) => {
                update_transfer(id, |entry| {
                    entry.status = TransferStatus::Failed;
                    entry.progress = 0.0;
                    entry.detail = format!("Failed · {error}");
                });
                store::error(format!("Upload failed: {error}"));
            }
        }
    });
}

/// Registers app-wide shortcuts for the main shell.
pub fn install_shortcuts() {
    on_key("mod+k", |_| open_palette());
    on_key("mod+,", |_| navigate(Section::Settings));

    let always = KeyOptions {
        when: nsh_core::keymap::When::Always,
        over_focused: nsh_core::keymap::OverFocused::Always,
        pass_through: true,
        ..Default::default()
    };
    let escape = on_key_with_handle("escape", always, |_| {
        if palette_is_open() {
            close_palette();
        } else if admin::prompt_is_open() {
            admin::cancel_prompt();
        } else if prompt_is_open() {
            close_prompt();
        } else if share_dialog_is_open() {
            close_share_dialog();
        } else if link_dialog_is_open() {
            close_link_dialog();
        } else if versions_dialog_is_open() {
            close_versions_dialog();
        } else if destination_picker_is_open() {
            close_destination_picker();
        } else if file_context_menu().get_untracked().open {
            close_file_context_menu();
        }
    });
    let down = on_key_with_handle(
        "down",
        KeyOptions {
            repeat: true,
            ..always
        },
        |_| {
            if palette_is_open() {
                palette_move(1);
            }
        },
    );
    let up = on_key_with_handle(
        "up",
        KeyOptions {
            repeat: true,
            ..always
        },
        |_| {
            if palette_is_open() {
                palette_move(-1);
            }
        },
    );
    let enter = on_key_with_handle("enter", always, |_| {
        if palette_is_open() {
            palette_activate();
        }
    });
    effect(move || {
        let palette_open = palette_is_open();
        let pass_through = !palette_open;
        escape.set_pass_through(
            !(palette_open
                || prompt_is_open()
                || admin::prompt_is_open()
                || file_context_menu().get_untracked().open),
        );
        down.set_pass_through(pass_through);
        up.set_pass_through(pass_through);
        enter.set_pass_through(pass_through);
    });
}

/// The main native Kolimi window.
pub fn window() -> Window {
    let mut attributes = nsh_core::desktop::WindowAttributes::default();
    attributes.min_size = Some(Some(size(px(960.0), px(600.0))));
    attributes.smooth_wheel = Some(true);
    app_window()
        .id("main")
        .title("Kolimi")
        .default_size(size(px(1240.0), px(800.0)))
        .attributes(attributes)
        .open(store::main_open())
        .on_open_change(|change| {
            if !change.open {
                admin::lock_session();
                stop_audio_preview();
                store::main_open().set(false);
                store::clear_main_window();
                store::note_main_closed();
            }
        })
        .content(|| {
            store::register_main_window();
            screen()
        })
}

/// The root of the main shell.
pub fn screen() -> impl IntoElement {
    view()
        .relative()
        .flex_1()
        .flex_row()
        .h_full()
        .bg(BACKGROUND)
        .text_color(FG)
        .on_file_drag_enter(|_: &FileDragEvent| {
            global::<DragOver>().set(DragOver(true));
        })
        .on_file_drag_leave(|_: &()| {
            global::<DragOver>().set(DragOver(false));
        })
        .on_file_drop(|event: &FileDropEvent| {
            global::<DragOver>().set(DragOver(false));
            handle_file_drop(event);
        })
        .child(sidebar())
        .child(
            view()
                .flex_col()
                .flex_1()
                .min_w(px(0.0))
                .h_full()
                .child(header())
                .child(
                    view()
                        .flex_1()
                        .min_h(px(0.0))
                        .child(dynamic(move || section_screen(section()))),
                )
                .child(upload_tray())
                .child(status_bar()),
        )
        .child(when(palette_is_open, palette_overlay))
        .child(when(prompt_is_open, prompt_overlay))
        .child(when(share_dialog_is_open, share_dialog_overlay))
        .child(when(link_dialog_is_open, link_dialog_overlay))
        .child(when(versions_dialog_is_open, versions_dialog_overlay))
        .child(when(destination_picker_is_open, destination_picker_overlay))
        .child(when(
            move || file_context_menu().get().open,
            file_context_menu_overlay,
        ))
        .child(when(
            move || global::<DragOver>().get().0,
            || {
                view()
                    .absolute()
                    .top(px(space::LG))
                    .left(px(0.0))
                    .right(px(0.0))
                    .pointer_events(PointerEvents::None)
                    .flex_row()
                    .justify_center()
                    .child(
                        view()
                            .px(px(space::LG))
                            .py(px(space::SM))
                            .rounded(px(radius::PILL))
                            .bg(ACCENT)
                            .shadow_lg()
                            .child(
                                text("Drop files to add them to the transfer tray")
                                    .text_size(px(type_size::SMALL))
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .text_color(ACCENT_FG),
                            ),
                    )
            },
        ))
        .child(toast::overlay())
}

fn usage_ui() -> Signal<UsageUiState> {
    global::<UsageUiState>()
}

fn next_usage_job() -> u64 {
    static NEXT: AtomicU64 = AtomicU64::new(1);
    NEXT.fetch_add(1, Ordering::Relaxed)
}

fn fetch_usage() {
    let state = usage_ui();
    let current = state.get_untracked();
    if current.server.is_empty() || current.username.is_empty() {
        return;
    }
    let job = next_usage_job();
    global::<UsageJob>().set(UsageJob(job));
    let server = current.server.clone();
    let username = current.username.clone();
    spawn_detached(async move {
        let result = async {
            let client = store::api_client_for(server, username).await?;
            client.usage().await.map_err(|error| error.to_string())
        }
        .await;
        if global::<UsageJob>().get_untracked().0 != job {
            return;
        }
        let mut next = state.get_untracked();
        next.loading = false;
        if let Ok(info) = result {
            next.info = Some(info);
        }
        state.set(next);
    });
}

fn refresh_usage() {
    let state = usage_ui();
    let current = state.get_untracked();
    if current.server.is_empty() || current.username.is_empty() {
        return;
    }
    state.update(|state| state.loading = true);
    fetch_usage();
}

fn usage_label(state: &UsageUiState) -> String {
    if state.loading {
        return "Loading…".to_string();
    }
    let Some(info) = &state.info else {
        return "Unavailable".to_string();
    };
    if info.effective_quota_bytes == 0 {
        format!("{} used", format_size(info.used_bytes))
    } else {
        format!(
            "{} of {}",
            format_size(info.used_bytes),
            format_size(info.effective_quota_bytes)
        )
    }
}

fn usage_bar_value(info: &UsageInfo) -> Option<f32> {
    (info.effective_quota_bytes > 0).then(|| info.used_percent.min(100) as f32)
}

fn usage_is_high(state: &UsageUiState) -> bool {
    state
        .info
        .as_ref()
        .is_some_and(|info| info.effective_quota_bytes > 0 && info.used_percent >= 90)
}

fn usage_section() -> impl IntoElement {
    let state = usage_ui();
    view().flex_col().gap(px(space::SM)).child(divider()).child(
        view()
            .flex_col()
            .gap(px(5.0))
            .child(
                view()
                    .flex_row()
                    .items_center()
                    .justify_between()
                    .child(
                        text("STORAGE")
                            .text_size(px(type_size::MICRO))
                            .font_weight(FontWeight::SEMIBOLD)
                            .text_color(FAINT),
                    )
                    .child(
                        text(move || usage_label(&state.get()))
                            .text_size(px(type_size::MICRO))
                            .text_color(move || {
                                if usage_is_high(&state.get()) {
                                    WARN
                                } else {
                                    MUTED
                                }
                            })
                            .number_of_lines(1),
                    ),
            )
            .child(when(
                move || {
                    state
                        .with(|usage| usage.info.as_ref().and_then(usage_bar_value))
                        .is_some()
                },
                move || {
                    progress_bar(move || {
                        state.with(|usage| {
                            usage.info.as_ref().and_then(usage_bar_value).unwrap_or(0.0)
                        })
                    })
                },
            )),
    )
}

fn sidebar() -> impl IntoElement {
    let usage_state = usage_ui();
    effect(move || match current_files_account() {
        Some((server, username)) => {
            let snapshot = usage_state.get_untracked();
            if snapshot.server != server || snapshot.username != username {
                usage_state.set(UsageUiState {
                    server,
                    username,
                    loading: true,
                    info: None,
                });
                fetch_usage();
            }
        }
        None => {
            if usage_state.get_untracked() != UsageUiState::default() {
                usage_state.set(UsageUiState::default());
            }
        }
    });
    view()
        .w(px(SIDEBAR_WIDTH))
        .flex_none()
        .h_full()
        .flex_col()
        .border_r_1()
        .border_r_color(BORDER)
        .bg(SIDEBAR)
        .child(
            view()
                .flex_row()
                .items_center()
                .gap(px(10.0))
                .px(px(14.0))
                .h(px(TOOLBAR_HEIGHT))
                .child(brand_mark(30.0))
                .child(
                    view()
                        .flex_col()
                        .child(
                            text("Kolimi")
                                .text_size(px(15.0))
                                .font_weight(FontWeight::BOLD)
                                .text_color(FG),
                        )
                        .child(
                            text("Desktop · native")
                                .text_size(px(type_size::MICRO))
                                .text_color(MUTED),
                        ),
                ),
        )
        .child(divider())
        .child(
            view().p(px(10.0)).child(
                view()
                    .flex_col()
                    .gap(px(space::SM))
                    .p(px(10.0))
                    .rounded(px(radius::INSET))
                    .border_1()
                    .border_color(BORDER)
                    .bg(SURFACE)
                    .child(
                        text("ACTIVE SERVER")
                            .text_size(px(type_size::MICRO))
                            .font_weight(FontWeight::SEMIBOLD)
                            .text_color(FAINT),
                    )
                    .child(
                        text(current_account_label)
                            .text_size(px(type_size::SMALL))
                            .font_weight(FontWeight::MEDIUM)
                            .text_color(FG)
                            .number_of_lines(1),
                    )
                    .child(
                        view()
                            .flex_row()
                            .items_center()
                            .gap(px(6.0))
                            .child(dot(move || status_tone(&store::current_status()), 7.0))
                            .child(
                                text(move || store::current_status().title())
                                    .text_size(px(type_size::MICRO))
                                    .text_color(MUTED)
                                    .number_of_lines(1),
                            ),
                    )
                    .child(when(
                        move || !store::settings().with(|settings| settings.accounts.is_empty()),
                        usage_section,
                    )),
            ),
        )
        .child(
            scroll().flex_1().child(
                view()
                    .flex_col()
                    .gap(px(2.0))
                    .px(px(10.0))
                    .pb(px(10.0))
                    .child(sidebar_heading("Workspace"))
                    .child(nav_item(Section::Files))
                    .child(nav_item(Section::Search))
                    .child(nav_item(Section::Shared))
                    .child(nav_item(Section::Recent))
                    .child(nav_item(Section::Trash))
                    .child(sidebar_heading("Configure"))
                    .child(nav_item(Section::Settings))
                    .child(nav_item(Section::Admin))
                    .child(sidebar_heading("Developer"))
                    .child(nav_item(Section::Gallery)),
            ),
        )
        .child(divider())
        .child(
            view()
                .p(px(10.0))
                .flex_col()
                .gap(px(space::SM))
                .child(button_icon(
                    Icon::Lock,
                    "Settings & Sync",
                    ButtonKind::Secondary,
                    false,
                    || navigate(Section::Settings),
                ))
                .child(
                    view()
                        .flex_row()
                        .items_center()
                        .justify_between()
                        .px(px(4.0))
                        .child(
                            text(move || {
                                let n = store::settings().with(|s| s.accounts.len());
                                format!("{n} account{}", if n == 1 { "" } else { "s" })
                            })
                            .text_size(px(type_size::MICRO))
                            .text_color(MUTED),
                        )
                        .child(text_button("Sync now", || {
                            store::run_sync();
                            store::okay("Sync started — see status");
                        })),
                ),
        )
}

fn nav_item(target: Section) -> impl IntoElement {
    sidebar_item(
        target.icon(),
        target.title(),
        move || section() == target,
        move || navigate(target),
    )
}

fn current_account_label() -> String {
    match store::current_account() {
        Some((server, username)) => format!("{username} @ {server}"),
        None => "No server connected".to_string(),
    }
}

fn header() -> impl IntoElement {
    let shortcut = if apple_keys() { "⌘K" } else { "Ctrl K" };
    toolbar()
        .child(
            view()
                .flex_row()
                .flex_1()
                .items_center()
                .gap(px(space::MD))
                .min_w(px(0.0))
                .child(
                    view()
                        .size(px(32.0))
                        .flex_none()
                        .items_center()
                        .justify_center()
                        .rounded(px(radius::CONTROL))
                        .bg(ACCENT_SOFT)
                        .child(dynamic(move || {
                            icon(section().icon(), 17.0)
                                .text_color(ACCENT)
                                .into_element()
                        })),
                )
                .child(
                    view()
                        .flex_col()
                        .gap(px(1.0))
                        .min_w(px(0.0))
                        .child(
                            text(move || section().title())
                                .text_size(px(type_size::HEADING))
                                .font_weight(FontWeight::SEMIBOLD)
                                .text_color(FG)
                                .number_of_lines(1),
                        )
                        .child(
                            text(move || section().subtitle())
                                .text_size(px(type_size::SMALL))
                                .text_color(MUTED)
                                .number_of_lines(1),
                        ),
                ),
        )
        .child(
            view()
                .flex_row()
                .flex_none()
                .items_center()
                .gap(px(space::SM))
                .child(
                    base_button()
                        .accessibility_label("Search or run a command")
                        .tooltip(text("Search or run a command"))
                        .on_press(open_palette)
                        .h(px(34.0))
                        .w(px(210.0))
                        .px(px(10.0))
                        .flex_row()
                        .items_center()
                        .gap(px(space::SM))
                        .rounded(px(radius::CONTROL))
                        .border_1()
                        .border_color(BORDER)
                        .bg(SURFACE)
                        .hover(|s| s.bg(SURFACE_2))
                        .focus_visible(|s| {
                            s.outline(px(2.0))
                                .outline_color(ACCENT)
                                .outline_offset(px(1.0))
                        })
                        .child(icon(Icon::Search, 15.0).text_color(FAINT))
                        .child(
                            text("Search or run a command…")
                                .flex_1()
                                .text_size(px(type_size::SMALL))
                                .text_color(FAINT)
                                .number_of_lines(1),
                        )
                        .child(key_hint(shortcut)),
                )
                .child(when(
                    move || section() == Section::Files,
                    || {
                        button_icon(
                            Icon::Upload,
                            "Upload",
                            ButtonKind::Primary,
                            false,
                            choose_files,
                        )
                    },
                ))
                .child(icon_button(
                    Icon::Refresh,
                    "Sync now",
                    ButtonKind::Ghost,
                    false,
                    || {
                        store::run_sync();
                        store::okay("Sync started — see status");
                    },
                ))
                .child(icon_button(
                    Icon::Sidebar,
                    "Toggle inspector",
                    ButtonKind::Ghost,
                    false,
                    || {
                        let open = global::<InspectorOpen>().get_untracked().0;
                        set_inspector_open(!open);
                    },
                )),
        )
}

fn section_screen(current: Section) -> AnyElement {
    match current {
        Section::Files => files_screen(),
        Section::Search => search_screen(),
        Section::Shared => shared_screen(),
        Section::Recent => recent_screen(),
        Section::Trash => trash_screen(),
        Section::Settings => settings_screen(),
        Section::Admin => admin::screen(),
        Section::Gallery => gallery::screen().into_element(),
    }
}

fn files_ui() -> Signal<FilesUiState> {
    global::<FilesUiState>()
}

fn prompt() -> Signal<PromptState> {
    global::<PromptState>()
}

fn prompt_is_open() -> bool {
    prompt().with(|state| state.action.is_some())
}

fn close_prompt() {
    prompt().set(PromptState::default());
}

fn open_prompt(
    action: PromptAction,
    title: impl Into<String>,
    description: impl Into<String>,
    placeholder: impl Into<String>,
    value: impl Into<String>,
    confirm: impl Into<String>,
) {
    prompt().set(PromptState {
        action: Some(action),
        title: title.into(),
        description: description.into(),
        placeholder: placeholder.into(),
        value: value.into(),
        confirm: confirm.into(),
        busy: false,
        error: None,
    });
}

fn open_new_folder_prompt() {
    open_prompt(
        PromptAction::NewFolder,
        "New folder",
        "Create a folder in the current location.",
        "Folder name",
        "",
        "Create",
    );
}

fn open_rename_prompt(entry: &BrowseEntry) {
    open_prompt(
        PromptAction::Rename {
            path: entry.path.clone(),
            name: entry.name.clone(),
            is_dir: entry.is_dir(),
            encrypted: entry.encrypted,
        },
        "Rename item",
        format!("Rename “{}”.", entry.name),
        "New name",
        entry.name.clone(),
        "Rename",
    );
}

fn valid_entry_name(raw: &str) -> Result<String, String> {
    let name = raw.trim();
    if name.is_empty() {
        return Err("enter a name".to_string());
    }
    if name == "." || name == ".." {
        return Err("that name is not allowed".to_string());
    }
    if name.chars().count() > 255 {
        return Err("name is too long".to_string());
    }
    if name
        .chars()
        .any(|ch| ch == '/' || ch == '\\' || ch.is_control())
    {
        return Err("name cannot contain slashes or control characters".to_string());
    }
    Ok(name.to_string())
}

fn submit_prompt() {
    let state = prompt().get_untracked();
    let Some(action) = state.action.clone() else {
        return;
    };
    if state.busy {
        return;
    }
    let name = match valid_entry_name(&state.value) {
        Ok(name) => name,
        Err(error) => {
            prompt().update(|state| state.error = Some(error));
            return;
        }
    };
    let files = files_ui().get_untracked();
    if files.server.is_empty() || files.username.is_empty() {
        prompt().update(|state| state.error = Some("no account selected".to_string()));
        return;
    }
    let server = files.server.clone();
    let username = files.username.clone();
    let folder = files.path.clone();
    let folder_encrypted = files
        .response
        .as_ref()
        .is_some_and(|response| response.encrypted);
    prompt().update(|state| {
        state.busy = true;
        state.error = None;
    });
    spawn_detached(async move {
        let result: Result<(String, ActivityKind, String, String, bool), String> = async {
            let client = store::api_client_for(server.clone(), username.clone()).await?;
            match &action {
                PromptAction::NewFolder => {
                    let stored_name = if folder_encrypted {
                        store::encrypt_name_batch(
                            server.clone(),
                            username.clone(),
                            folder.clone(),
                            vec![name.clone()],
                        )
                        .await?
                        .into_iter()
                        .next()
                        .ok_or_else(|| "could not encrypt folder name".to_string())?
                    } else {
                        name.clone()
                    };
                    client
                        .create_folder(&folder, &stored_name)
                        .await
                        .map_err(|error| error.to_string())?;
                    Ok((
                        format!("Created {name}"),
                        ActivityKind::FolderCreated,
                        api::join_remote_path(&folder, &stored_name),
                        format!("in {folder}"),
                        true,
                    ))
                }
                PromptAction::Rename {
                    path,
                    name: old_name,
                    is_dir,
                    encrypted,
                } => {
                    if *is_dir && *encrypted {
                        return Err("Renaming encrypted folders is not supported yet".to_string());
                    }
                    let parent = parent_path(path);
                    let stored_name = if folder_encrypted {
                        store::encrypt_name_batch(
                            server.clone(),
                            username.clone(),
                            parent.clone(),
                            vec![name.clone()],
                        )
                        .await?
                        .into_iter()
                        .next()
                        .ok_or_else(|| "could not encrypt the new name".to_string())?
                    } else {
                        name.clone()
                    };
                    let target = api::join_remote_path(&parent, &stored_name);
                    client
                        .move_node(path, &target)
                        .await
                        .map_err(|error| error.to_string())?;
                    Ok((
                        format!("Renamed to {name}"),
                        ActivityKind::Renamed,
                        target,
                        format!("from {old_name}"),
                        *is_dir,
                    ))
                }
            }
        }
        .await;
        match result {
            Ok((message, kind, activity_path, detail, is_dir)) => {
                close_prompt();
                files_ui().update(|state| state.selected = None);
                store::record_activity(
                    kind,
                    &name,
                    activity_path,
                    detail,
                    is_dir,
                    &server,
                    &username,
                );
                store::okay(message);
                files_reload();
            }
            Err(error) => {
                prompt().update(|state| {
                    state.busy = false;
                    state.error = Some(error);
                });
            }
        }
    });
}

fn next_files_job() -> u64 {
    static NEXT: AtomicU64 = AtomicU64::new(1);
    NEXT.fetch_add(1, Ordering::Relaxed)
}

fn current_files_account() -> Option<(String, String)> {
    store::current_account()
}

fn fetch_files() {
    let state = files_ui();
    let current = state.get_untracked();
    if current.server.is_empty() || current.username.is_empty() {
        return;
    }
    let job = next_files_job();
    global::<FilesJob>().set(FilesJob(job));
    let server = current.server.clone();
    let username = current.username.clone();
    let path = current.path.clone();
    spawn_detached(async move {
        let result: Result<(BrowseResponse, String), String> = async {
            let client = store::api_client_for(server.clone(), username.clone()).await?;
            let response = client
                .browse(&path)
                .await
                .map_err(|error| error.to_string())?;
            if response.encrypted {
                store::decode_browse_response(server, username, response).await
            } else {
                let display = response.path.clone();
                Ok((response, display))
            }
        }
        .await;
        if global::<FilesJob>().get_untracked().0 != job {
            return;
        }
        let mut next = state.get_untracked();
        next.loading = false;
        match result {
            Ok((response, display_path)) => {
                next.path = response.path.clone();
                next.display_path = display_path;
                let pending = global::<PendingSelection>().with(|pending| pending.0.clone());
                if let Some(pending) = pending
                    && response.entries.iter().any(|entry| entry.path == pending)
                {
                    next.selected = Some(pending);
                }
                global::<PendingSelection>().set(PendingSelection(None));
                next.response = Some(response);
                next.error = None;
            }
            Err(error) => {
                next.response = None;
                next.display_path = String::new();
                next.error = Some(error);
            }
        }
        state.set(next);
    });
}

fn sanitize_download_name(name: &str) -> String {
    let cleaned: String = name
        .chars()
        .map(|ch| match ch {
            '/' | '\\' | '\0' => '_',
            ch if ch.is_control() => '_',
            ch => ch,
        })
        .collect();
    let trimmed = cleaned.trim().trim_matches('.').trim();
    if trimmed.is_empty() {
        "download".to_string()
    } else {
        trimmed.chars().take(180).collect()
    }
}

/// Reserves a fresh destination name atomically so concurrent downloads of the
/// same filename cannot overwrite each other.
fn reserve_download_path(dir: &Path, filename: &str) -> Result<PathBuf, String> {
    let base = sanitize_download_name(filename);
    let (stem, ext) = match base.rsplit_once('.') {
        Some((stem, ext)) if !stem.is_empty() => (stem.to_string(), format!(".{ext}")),
        _ => (base.clone(), String::new()),
    };
    for index in 0..1000 {
        let name = if index == 0 {
            base.clone()
        } else {
            format!("{stem} ({index}){ext}")
        };
        let path = dir.join(name);
        match std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&path)
        {
            Ok(_) => return Ok(path),
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(error) => return Err(format!("could not reserve download name: {error}")),
        }
    }
    Err("too many files with that name in Downloads".to_string())
}

fn move_entry_to_trash(entry: BrowseEntry) {
    let name = entry.name.clone();
    let path = entry.path.clone();
    let is_dir = entry.is_dir();
    let answer = alert_dialog()
        .title(format!("Move “{name}” to trash?"))
        .description("You can restore it from Trash later.")
        .cancel("cancel", "Cancel")
        .destructive("trash", "Move to trash")
        .show();
    spawn_detached(async move {
        if !answer
            .await
            .is_ok_and(|answer| answer.action.as_deref() == Some("trash"))
        {
            return;
        }
        let files = files_ui().get_untracked();
        let server = files.server.clone();
        let username = files.username.clone();
        let result = async {
            let client = store::api_client_for(server.clone(), username.clone()).await?;
            client
                .trash_path(&path)
                .await
                .map_err(|error| error.to_string())
        }
        .await;
        match result {
            Ok(()) => {
                files_ui().update(|state| state.selected = None);
                store::record_activity(
                    ActivityKind::Trashed,
                    &name,
                    &path,
                    "",
                    is_dir,
                    &server,
                    &username,
                );
                store::okay(format!("Moved {name} to trash"));
                files_reload();
            }
            Err(error) => store::error(error),
        }
    });
}

fn download_entry(entry: BrowseEntry) {
    let files = files_ui().get_untracked();
    if files.server.is_empty() || files.username.is_empty() {
        store::error("Sign in to an account before downloading");
        return;
    }
    let encrypted = entry.encrypted
        || files
            .response
            .as_ref()
            .is_some_and(|response| response.encrypted);
    let target = TransferTarget {
        server: files.server,
        username: files.username,
        path: entry.path.clone(),
        encrypted,
    };
    let id = add_download_transfer(&entry, target);
    start_download_transfer(id);
    store::okay(format!(
        "Downloading {}{}",
        entry.name,
        if encrypted { " (decrypting)" } else { "" }
    ));
}

fn total_to_unit(total: u64, percent: u32, sent: u64) -> u64 {
    if total > 0 {
        u64::from(percent)
    } else {
        sent / (64 * 1024)
    }
}

fn start_download_transfer(id: u64) {
    let Some(entry) =
        transfers().with(|state| state.0.iter().find(|entry| entry.id == id).cloned())
    else {
        return;
    };
    if entry.status == TransferStatus::Uploading {
        return;
    }
    let Some(target) = entry.target.clone() else {
        update_transfer(id, |entry| {
            entry.status = TransferStatus::Failed;
            entry.progress = 0.0;
            entry.detail = "Failed · no download target".to_string();
        });
        return;
    };
    let name = entry.name.clone();
    let size_hint = entry.size_hint;
    let dir = PathBuf::from(config::home_dir()).join("Downloads");
    let temp = dir.join(format!(".kolimi-download-{id}.part"));
    let cancel = CancellationToken::new();
    register_transfer_cancel(id, cancel.clone());
    update_transfer(id, |entry| {
        entry.status = TransferStatus::Uploading;
        entry.progress = 0.0;
        entry.detail = "Preparing…".to_string();
    });
    spawn_detached(async move {
        enum DownloadFailure {
            Cancelled,
            Message(String),
        }
        let result: Result<(String, PathBuf), DownloadFailure> = async {
            background({
                let dir = dir.clone();
                let temp = temp.clone();
                async move {
                    std::fs::create_dir_all(&dir)
                        .map_err(|error| format!("could not create Downloads: {error}"))?;
                    let _ = std::fs::remove_file(&temp);
                    Ok::<(), String>(())
                }
            })
            .await
            .map_err(|error| DownloadFailure::Message(format!("download task failed: {error}")))?
            .map_err(DownloadFailure::Message)?;
            let last_percent = Arc::new(AtomicU64::new(u64::MAX));
            let progress_id = id;
            let on_progress = move |sent: u64, total: Option<u64>| {
                let total = total.filter(|total| *total > 0).unwrap_or(size_hint);
                let percent = if total > 0 {
                    transfer_percent(sent, total)
                } else {
                    0
                };
                let unit = total_to_unit(total, percent, sent);
                if last_percent.swap(unit, Ordering::Relaxed) == unit {
                    return;
                }
                update_transfer(progress_id, |entry| {
                    if total > 0 {
                        entry.progress = percent as f32;
                        entry.detail = format!(
                            "{} of {} · {percent}%",
                            format_size(sent.min(total)),
                            format_size(total)
                        );
                    } else {
                        entry.detail = format!("{} downloaded", format_size(sent));
                    }
                });
            };
            let download_name = if target.encrypted {
                store::download_encrypted_file(
                    target.server.clone(),
                    target.username.clone(),
                    target.path.clone(),
                    temp.clone(),
                    cancel.clone(),
                    on_progress,
                )
                .await
                .map_err(|error| {
                    if cancel.is_cancelled() {
                        DownloadFailure::Cancelled
                    } else {
                        DownloadFailure::Message(error)
                    }
                })?
            } else {
                let client = store::api_client_for(target.server.clone(), target.username.clone())
                    .await
                    .map_err(DownloadFailure::Message)?;
                client
                    .download_file_stream(&target.path, &temp, cancel.clone(), on_progress)
                    .await
                    .map_err(|error| match error {
                        api::ApiError::Cancelled => DownloadFailure::Cancelled,
                        other => DownloadFailure::Message(other.to_string()),
                    })?;
                name.clone()
            };
            let saved_name = background({
                let dir = dir.clone();
                let temp = temp.clone();
                let name = download_name;
                async move {
                    let destination = reserve_download_path(&dir, &name)?;
                    if let Err(error) = std::fs::rename(&temp, &destination) {
                        let _ = std::fs::remove_file(&temp);
                        let _ = std::fs::remove_file(&destination);
                        return Err(format!("could not save file: {error}"));
                    }
                    let file_name = destination
                        .file_name()
                        .map(|name| name.to_string_lossy().into_owned())
                        .unwrap_or(name);
                    Ok((file_name, destination))
                }
            })
            .await
            .map_err(|error| DownloadFailure::Message(format!("download task failed: {error}")))?
            .map_err(DownloadFailure::Message)?;
            Ok(saved_name)
        }
        .await;
        finish_transfer_cancel(id);
        match result {
            Ok((file_name, saved_path)) => {
                let detail = format!("Saved to Downloads/{file_name}");
                update_transfer(id, move |entry| {
                    entry.status = TransferStatus::Done;
                    entry.progress = 100.0;
                    entry.detail = detail;
                    entry.path = Some(saved_path);
                });
                store::record_activity(
                    ActivityKind::Downloaded,
                    &file_name,
                    &target.path,
                    format!("Saved to Downloads/{file_name}"),
                    false,
                    &target.server,
                    &target.username,
                );
                store::okay(format!("Downloaded {file_name}"));
            }
            Err(DownloadFailure::Cancelled) => {
                update_transfer(id, |entry| {
                    entry.status = TransferStatus::Cancelled;
                    entry.progress = 0.0;
                    entry.detail = "Cancelled".to_string();
                });
            }
            Err(DownloadFailure::Message(error)) => {
                update_transfer(id, |entry| {
                    entry.status = TransferStatus::Failed;
                    entry.progress = 0.0;
                    entry.detail = format!("Failed · {error}");
                });
                store::error(format!("Download failed: {error}"));
            }
        }
    });
}

fn files_reload() {
    let state = files_ui();
    let mut current = state.get_untracked();
    if current.server.is_empty() || current.username.is_empty() {
        return;
    }
    current.loading = true;
    current.error = None;
    state.set(current);
    fetch_files();
}

fn open_files_account(server: String, username: String) {
    clear_file_selection();
    let state = files_ui();
    state.set(FilesUiState {
        server,
        username,
        path: "/".to_string(),
        display_path: "/".to_string(),
        loading: true,
        history: vec!["/".to_string()],
        history_index: 0,
        ..Default::default()
    });
    fetch_files();
}

fn load_files_path(path: String, record_history: bool) {
    clear_file_selection();
    let state = files_ui();
    let mut current = state.get_untracked();
    if current.server.is_empty() || current.username.is_empty() {
        return;
    }
    if record_history {
        current.history.truncate(current.history_index + 1);
        if current.history.last().map(String::as_str) != Some(path.as_str()) {
            current.history.push(path.clone());
            current.history_index = current.history.len() - 1;
        }
    }
    current.path = path.clone();
    current.display_path = path;
    current.response = None;
    current.selected = None;
    current.loading = true;
    current.error = None;
    state.set(current);
    fetch_files();
}

fn resume_files_history(index: usize) {
    clear_file_selection();
    let state = files_ui();
    let mut current = state.get_untracked();
    let Some(path) = current.history.get(index).cloned() else {
        return;
    };
    current.history_index = index;
    current.path = path.clone();
    current.display_path = path;
    current.response = None;
    current.selected = None;
    current.loading = true;
    current.error = None;
    state.set(current);
    fetch_files();
}

fn files_back() {
    let current = files_ui().get_untracked();
    if current.history_index > 0 {
        resume_files_history(current.history_index - 1);
    }
}

fn files_forward() {
    let current = files_ui().get_untracked();
    if current.history_index + 1 < current.history.len() {
        resume_files_history(current.history_index + 1);
    }
}

fn parent_path(path: &str) -> String {
    let trimmed = path.trim_matches('/');
    if trimmed.is_empty() {
        return "/".to_string();
    }
    match trimmed.rsplit_once('/') {
        Some((parent, _)) if !parent.is_empty() => format!("/{parent}"),
        _ => "/".to_string(),
    }
}

fn files_up() {
    let current = files_ui().get_untracked();
    if current.path == "/" || current.path.is_empty() {
        return;
    }
    load_files_path(parent_path(&current.path), true);
}

fn files_crumbs(path: &str) -> Vec<String> {
    let mut parts = vec!["My files".to_string()];
    if path != "/" && !path.is_empty() {
        for segment in path.trim_matches('/').split('/') {
            if !segment.is_empty() {
                parts.push(segment.to_string());
            }
        }
    }
    parts
}

fn format_size(bytes: u64) -> String {
    const KB: f64 = 1024.0;
    const MB: f64 = KB * 1024.0;
    const GB: f64 = MB * 1024.0;
    let size = bytes as f64;
    if size < KB {
        format!("{bytes} B")
    } else if size < MB {
        format!("{:.1} KB", size / KB)
    } else if size < GB {
        format!("{:.1} MB", size / MB)
    } else {
        format!("{:.1} GB", size / GB)
    }
}

fn entry_meta(entry: &BrowseEntry) -> String {
    let mut parts = Vec::new();
    if entry.is_dir() {
        parts.push("Folder".to_string());
    } else {
        parts.push(format_size(entry.size));
    }
    if entry.shared {
        parts.push("Shared".to_string());
    }
    if entry.encrypted {
        parts.push("Encrypted".to_string());
    }
    if entry.modified_at > 0 {
        parts.push(relative_time(Some(entry.modified_at)));
    }
    parts.join(" · ")
}

fn clear_file_selection() {
    global::<FilesChecked>().set(FilesChecked::default());
    global::<FilesSelecting>().set(FilesSelecting(false));
}

fn toggle_file_select_mode() {
    let next = !global::<FilesSelecting>().get_untracked().0;
    global::<FilesSelecting>().set(FilesSelecting(next));
    if !next {
        global::<FilesChecked>().set(FilesChecked::default());
    }
}

fn toggle_file_checked(path: String) {
    global::<FilesChecked>().update(|checked| {
        if !checked.0.remove(&path) {
            checked.0.insert(path);
        }
    });
}

fn checked_file_count() -> usize {
    global::<FilesChecked>().with(|checked| checked.0.len())
}

fn checked_file_entries() -> Vec<BrowseEntry> {
    let checked = global::<FilesChecked>().with(|checked| checked.0.clone());
    if checked.is_empty() {
        return Vec::new();
    }
    files_ui().with(|state| {
        state
            .response
            .as_ref()
            .map(|response| {
                response
                    .entries
                    .iter()
                    .filter(|entry| checked.contains(&entry.path))
                    .cloned()
                    .collect()
            })
            .unwrap_or_default()
    })
}

fn bulk_move_copy_selected(operation: MoveCopyOp) {
    let entries = checked_file_entries();
    if entries.is_empty() {
        return;
    }
    let sources: Vec<DestinationSource> = entries
        .into_iter()
        .map(|entry| {
            let is_dir = entry.is_dir();
            DestinationSource {
                path: entry.path,
                name: entry.name,
                is_dir,
                encrypted: entry.encrypted,
            }
        })
        .collect();
    open_destination_picker_for(sources, operation);
}

fn bulk_trash_selected() {
    let entries = checked_file_entries();
    if entries.is_empty() {
        return;
    }
    let files = files_ui().get_untracked();
    let server = files.server.clone();
    let username = files.username.clone();
    let count = entries.len();
    let answer = alert_dialog()
        .title(format!(
            "Move {count} selected item{} to trash?",
            if count == 1 { "" } else { "s" }
        ))
        .description("You can restore them from Trash later.")
        .cancel("cancel", "Cancel")
        .destructive("trash", "Move to trash")
        .show();
    spawn_detached(async move {
        if !answer
            .await
            .is_ok_and(|answer| answer.action.as_deref() == Some("trash"))
        {
            return;
        }
        let result: Result<(), String> = async {
            let client = store::api_client_for(server.clone(), username.clone()).await?;
            let mut failures = Vec::new();
            for entry in &entries {
                match client.trash_path(&entry.path).await {
                    Ok(()) => store::record_activity(
                        ActivityKind::Trashed,
                        &entry.name,
                        &entry.path,
                        "",
                        entry.is_dir(),
                        &server,
                        &username,
                    ),
                    Err(error) => failures.push(format!("{}: {error}", entry.name)),
                }
            }
            if failures.is_empty() {
                Ok(())
            } else {
                Err(failures.join("; "))
            }
        }
        .await;
        clear_file_selection();
        files_ui().update(|state| state.selected = None);
        match result {
            Ok(()) => {
                store::okay(format!(
                    "Moved {count} item{} to trash",
                    if count == 1 { "" } else { "s" }
                ));
                files_reload();
            }
            Err(error) => {
                store::error(format!("Some items were not moved: {error}"));
                files_reload();
            }
        }
    });
}

fn folder_encrypted_now() -> bool {
    files_ui().with(|state| {
        state
            .response
            .as_ref()
            .is_some_and(|response| response.encrypted)
    })
}

fn move_dragged_entry(source: DragFile, folder: String, folder_encrypted: bool) {
    if source.encrypted && source.is_dir {
        store::error("Moving encrypted folders is not supported yet");
        return;
    }
    if folder == parent_path(&source.path) {
        return;
    }
    if source.path == folder || (source.is_dir && folder.starts_with(&format!("{}/", source.path)))
    {
        return;
    }
    if source.encrypted != folder_encrypted {
        store::error("Drag items only between folders with the same encryption setting");
        return;
    }
    let files = files_ui().get_untracked();
    if files.server.is_empty() || files.username.is_empty() {
        return;
    }
    let server = files.server.clone();
    let username = files.username.clone();
    spawn_detached(async move {
        let result: Result<String, String> = async {
            let target_name = if folder_encrypted {
                store::encrypt_name_batch(
                    server.clone(),
                    username.clone(),
                    folder.clone(),
                    vec![source.name.clone()],
                )
                .await?
                .into_iter()
                .next()
                .unwrap_or_else(|| source.name.clone())
            } else {
                source.name.clone()
            };
            let target = api::join_remote_path(&folder, &target_name);
            let client = store::api_client_for(server.clone(), username.clone()).await?;
            client
                .move_node(&source.path, &target)
                .await
                .map_err(|error| error.to_string())?;
            Ok(target)
        }
        .await;
        match result {
            Ok(target) => {
                store::record_activity(
                    ActivityKind::Moved,
                    &source.name,
                    target,
                    format!("to {folder}"),
                    source.is_dir,
                    &server,
                    &username,
                );
                store::okay(format!("Moved {} to {folder}", source.name));
                files_reload();
            }
            Err(error) => store::error(format!("Move failed: {error}")),
        }
    });
}

fn decorate_entry_element(
    element: AnyElement,
    entry: &BrowseEntry,
    folder_encrypted: bool,
) -> AnyElement {
    let drag = DragFile {
        path: entry.path.clone(),
        name: entry.name.clone(),
        is_dir: entry.is_dir(),
        encrypted: entry.encrypted || folder_encrypted,
    };
    let context_entry = entry.clone();
    let drop_target = entry.path.clone();
    let drop_encrypted = entry.encrypted || folder_encrypted;
    let drop_is_dir = entry.is_dir();
    let mut decorated =
        view()
            .drag_value(DragValue::new(drag))
            .on_context_menu(move |event: &ContextMenuEvent| {
                open_file_context_menu(
                    context_entry.clone(),
                    event.page_position.x.0,
                    event.page_position.y.0,
                );
            });
    if drop_is_dir {
        decorated = decorated
            .can_drop(|value: &DragValue| value.downcast_ref::<DragFile>().is_some())
            .on_drop(move |event: &DragEvent| {
                if let Some(source) = event.value.downcast_ref::<DragFile>() {
                    move_dragged_entry(source.clone(), drop_target.clone(), drop_encrypted);
                }
            });
    }
    decorated.child(element).into_element()
}

fn files_entry_row(entry: ReadSignal<BrowseEntry>) -> AnyElement {
    let initial = entry.get_untracked();
    let folder_encrypted = folder_encrypted_now();
    let path = initial.path.clone();
    let is_dir = initial.is_dir();
    let glyph = if is_dir { Icon::Folder } else { Icon::File };
    let selected_path = path.clone();
    let check_path = path.clone();
    let press_path = path;
    let element = file_row(
        glyph,
        move || entry.get().name,
        move || entry_meta(&entry.get()),
        move || {
            if global::<FilesSelecting>().get().0 {
                global::<FilesChecked>().with(|checked| checked.0.contains(&selected_path))
            } else {
                files_ui().with(|state| state.selected.as_deref() == Some(selected_path.as_str()))
            }
        },
        move || global::<FilesSelecting>().get().0,
        move || global::<FilesChecked>().with(|checked| checked.0.contains(&check_path)),
        move || {
            if global::<FilesSelecting>().get_untracked().0 {
                toggle_file_checked(press_path.clone());
            } else if is_dir {
                load_files_path(press_path.clone(), true);
            } else {
                files_ui().update(|state| state.selected = Some(press_path.clone()));
            }
        },
    )
    .into_element();
    decorate_entry_element(element, &initial, folder_encrypted)
}

fn files_entry_tile(entry: ReadSignal<BrowseEntry>) -> AnyElement {
    let initial = entry.get_untracked();
    let folder_encrypted = folder_encrypted_now();
    let path = initial.path.clone();
    let is_dir = initial.is_dir();
    let glyph = if is_dir { Icon::Folder } else { Icon::File };
    let selected_path = path.clone();
    let check_path = path.clone();
    let press_path = path;
    let element = file_tile(
        glyph,
        move || entry.get().name,
        move || entry_meta(&entry.get()),
        move || {
            if global::<FilesSelecting>().get().0 {
                global::<FilesChecked>().with(|checked| checked.0.contains(&selected_path))
            } else {
                files_ui().with(|state| state.selected.as_deref() == Some(selected_path.as_str()))
            }
        },
        move || global::<FilesSelecting>().get().0,
        move || global::<FilesChecked>().with(|checked| checked.0.contains(&check_path)),
        move || {
            if global::<FilesSelecting>().get_untracked().0 {
                toggle_file_checked(press_path.clone());
            } else if is_dir {
                load_files_path(press_path.clone(), true);
            } else {
                files_ui().update(|state| state.selected = Some(press_path.clone()));
            }
        },
    )
    .into_element();
    decorate_entry_element(element, &initial, folder_encrypted)
}

fn context_menu_item(label: &'static str, action: impl Fn() + 'static) -> AnyElement {
    base_button()
        .on_press(move || {
            close_file_context_menu();
            action();
        })
        .w_full()
        .h(px(32.0))
        .px(px(space::SM))
        .flex_row()
        .items_center()
        .rounded(px(radius::SMALL))
        .hover(|style| style.bg(SURFACE_2))
        .child(text(label).text_size(px(type_size::SMALL)).text_color(FG))
        .into_element()
}

fn file_context_menu_overlay() -> AnyElement {
    let menu = file_context_menu().get();
    let Some(entry) = menu.entry.clone() else {
        return view().into_element();
    };
    let open_entry = entry.clone();
    let download_entry_value = entry.clone();
    let share_entry = entry.clone();
    let rename_entry = entry.clone();
    let move_entry = entry.clone();
    let copy_entry = entry.clone();
    let versions_entry = entry.clone();
    let trash_entry = entry.clone();
    let is_dir = entry.is_dir();
    view()
        .absolute()
        .inset(px(0.0))
        .z_index(1180)
        .child(
            base_button()
                .on_press(close_file_context_menu)
                .absolute()
                .inset(px(0.0))
                .bg(rgb_a(0x000000, 0.04)),
        )
        .child(
            view()
                .absolute()
                .left(px(menu.x.min(980.0)))
                .top(px(menu.y.min(640.0)))
                .w(px(216.0))
                .flex_col()
                .gap(px(2.0))
                .p(px(space::XS))
                .rounded(px(radius::CONTROL))
                .border_1()
                .border_color(BORDER_STRONG)
                .bg(OVERLAY)
                .shadow_lg()
                .child(context_menu_item("Open", move || {
                    files_ui().update(|state| state.selected = Some(open_entry.path.clone()));
                }))
                .when(!is_dir, |menu_view| {
                    menu_view
                        .child(context_menu_item("Download", move || {
                            download_entry(download_entry_value.clone())
                        }))
                        .child(context_menu_item("Versions", move || {
                            open_versions_dialog(&versions_entry)
                        }))
                })
                .child(context_menu_item("Share…", move || {
                    open_share_dialog(&share_entry)
                }))
                .child(context_menu_item("Rename…", move || {
                    open_rename_prompt(&rename_entry)
                }))
                .child(context_menu_item("Move…", move || {
                    open_destination_picker(&move_entry, MoveCopyOp::Move)
                }))
                .child(context_menu_item("Copy…", move || {
                    open_destination_picker(&copy_entry, MoveCopyOp::Copy)
                }))
                .child(context_menu_item("Move to trash", move || {
                    move_entry_to_trash(trash_entry.clone())
                })),
        )
        .into_element()
}

fn file_filter_matches(entry: &BrowseEntry, needle: &str) -> bool {
    needle.is_empty() || entry.name.to_lowercase().contains(needle)
}

fn filtered_sorted_entries(
    entries: &[BrowseEntry],
    filter: &str,
    sort: &str,
    descending: bool,
) -> Vec<BrowseEntry> {
    let needle = filter.trim().to_lowercase();
    let mut visible: Vec<BrowseEntry> = entries
        .iter()
        .filter(|entry| file_filter_matches(entry, &needle))
        .cloned()
        .collect();
    visible.sort_by(|a, b| {
        if a.is_dir() != b.is_dir() {
            return if a.is_dir() {
                std::cmp::Ordering::Less
            } else {
                std::cmp::Ordering::Greater
            };
        }
        let ordering = match sort {
            "modified" => a.modified_at.cmp(&b.modified_at),
            "size" => a.size.cmp(&b.size),
            _ => a.name.to_lowercase().cmp(&b.name.to_lowercase()),
        };
        let ordering = if descending {
            ordering.reverse()
        } else {
            ordering
        };
        ordering.then_with(|| a.path.cmp(&b.path))
    });
    visible
}

fn visible_entries(
    filter: Signal<String>,
    sort: Signal<&'static str>,
    descending: Signal<bool>,
) -> Vec<BrowseEntry> {
    let filter_value = filter.get();
    let sort_value = sort.get();
    let desc = descending.get();
    files_ui().with(|state| {
        let entries = state
            .response
            .as_ref()
            .map(|response| response.entries.as_slice())
            .unwrap_or(&[]);
        filtered_sorted_entries(entries, &filter_value, sort_value, desc)
    })
}

fn folder_filter_label(filter: &str, shown: usize, total: usize) -> String {
    if filter.trim().is_empty() {
        format!("{total} item{}", if total == 1 { "" } else { "s" })
    } else {
        format!("{shown} of {total}")
    }
}

fn files_no_filter_matches(filter: &str) -> AnyElement {
    view()
        .w_full()
        .items_center()
        .justify_center()
        .p(px(space::XXL))
        .child(empty_state(
            Icon::Search,
            "No matching files",
            format!("Nothing in this folder matches “{}”.", filter.trim()),
            None::<AnyElement>,
        ))
        .into_element()
}

fn files_list(
    filter: Signal<String>,
    sort: Signal<&'static str>,
    descending: Signal<bool>,
) -> AnyElement {
    scroll()
        .flex_1()
        .child(dynamic(move || {
            if visible_entries(filter, sort, descending).is_empty() {
                return files_no_filter_matches(&filter.get());
            }
            view()
                .flex_col()
                .gap(px(2.0))
                .p(px(space::SM))
                .child(each(
                    move || visible_entries(filter, sort, descending),
                    |entry| entry.path.clone(),
                    |entry, _| files_entry_row(entry),
                ))
                .into_element()
        }))
        .into_element()
}

fn files_grid(
    filter: Signal<String>,
    sort: Signal<&'static str>,
    descending: Signal<bool>,
) -> AnyElement {
    scroll()
        .flex_1()
        .child(dynamic(move || {
            if visible_entries(filter, sort, descending).is_empty() {
                return files_no_filter_matches(&filter.get());
            }
            view()
                .flex_row()
                .flex_wrap()
                .gap(px(space::SM))
                .p(px(space::MD))
                .child(each(
                    move || visible_entries(filter, sort, descending),
                    |entry| entry.path.clone(),
                    |entry, _| files_entry_tile(entry),
                ))
                .into_element()
        }))
        .into_element()
}

fn files_loading() -> AnyElement {
    view()
        .flex_1()
        .h_full()
        .items_center()
        .justify_center()
        .p(px(space::XXL))
        .child(
            view()
                .flex_col()
                .items_center()
                .gap(px(space::SM))
                .child(skeleton(240.0, 14.0))
                .child(skeleton(320.0, 12.0))
                .child(skeleton(200.0, 12.0))
                .child(
                    text("Loading folder…")
                        .text_size(px(type_size::SMALL))
                        .text_color(MUTED),
                ),
        )
        .into_element()
}

fn files_content(
    mode: Signal<&'static str>,
    filter: Signal<String>,
    sort: Signal<&'static str>,
    descending: Signal<bool>,
) -> AnyElement {
    let state = files_ui();
    let snapshot = state.get();
    if snapshot.loading && snapshot.response.is_none() {
        return files_loading();
    }
    if let Some(error) = snapshot.error.clone() {
        return view()
            .flex_1()
            .h_full()
            .items_center()
            .justify_center()
            .p(px(space::XXL))
            .child(view().w_full().max_w(px(620.0)).child(empty_state(
                Icon::Alert,
                "Could not load this folder",
                error,
                Some(button_icon(
                    Icon::Refresh,
                    "Try again",
                    ButtonKind::Primary,
                    false,
                    files_reload,
                )),
            )))
            .into_element();
    }
    let Some(response) = snapshot.response else {
        return files_loading();
    };
    if response.entries.is_empty() {
        return view()
            .flex_1()
            .h_full()
            .items_center()
            .justify_center()
            .p(px(space::XXL))
            .child(view().w_full().max_w(px(620.0)).child(empty_state(
                Icon::Folder,
                "This folder is empty",
                "Files and folders from your server will appear here.",
                None::<AnyElement>,
            )))
            .into_element();
    }
    dynamic(move || {
        if mode.get() == "list" {
            files_list(filter, sort, descending)
        } else {
            files_grid(filter, sort, descending)
        }
    })
}

fn files_screen() -> AnyElement {
    effect(move || {
        if store::settings().with(|s| s.accounts.is_empty())
            && files_ui().get_untracked() != FilesUiState::default()
        {
            clear_file_selection();
            clear_preview();
            files_ui().set(FilesUiState::default());
        }
    });
    view()
        .flex_col()
        .flex_1()
        .h_full()
        .min_h(px(0.0))
        .child(when(
            move || store::settings().with(|s| s.accounts.is_empty()),
            || {
                view()
                    .flex_1()
                    .h_full()
                    .items_center()
                    .justify_center()
                    .p(px(space::XXL))
                    .child(view().w_full().max_w(px(560.0)).child(empty_state(
                        Icon::Files,
                        "Connect your Kolimi server",
                        "Add an account in Accounts & Sync to browse files natively.",
                        Some(button_icon(
                            Icon::Key,
                            "Open Accounts & Sync",
                            ButtonKind::Primary,
                            false,
                            || navigate(Section::Settings),
                        )),
                    )))
            },
        ))
        .child(when(
            move || !store::settings().with(|s| s.accounts.is_empty()),
            files_workspace,
        ))
        .into_element()
}

fn files_workspace() -> impl IntoElement {
    let mode = signal("list");
    let filter = signal(String::new());
    let sort = signal("name");
    let descending = signal(false);
    let state = files_ui();
    effect(move || match current_files_account() {
        Some((server, username)) => {
            let snapshot = state.get_untracked();
            if snapshot.server != server || snapshot.username != username {
                open_files_account(server, username);
            } else if !snapshot.loading && snapshot.response.is_none() && snapshot.error.is_none() {
                files_reload();
            }
        }
        None => {
            if state.get_untracked() != FilesUiState::default() {
                state.set(FilesUiState::default());
            }
        }
    });
    view()
        .flex_row()
        .flex_1()
        .h_full()
        .min_h(px(0.0))
        .child(
            view()
                .flex_col()
                .flex_1()
                .min_w(px(0.0))
                .h_full()
                .child(
                    view()
                        .h(px(46.0))
                        .px(px(space::LG))
                        .flex_row()
                        .items_center()
                        .gap(px(space::SM))
                        .border_b_1()
                        .border_b_color(BORDER)
                        .bg(BACKGROUND)
                        .child(icon_button(
                            Icon::ArrowLeft,
                            "Back",
                            ButtonKind::Ghost,
                            move || {
                                let state = files_ui().get();
                                state.history.is_empty() || state.history_index == 0
                            },
                            files_back,
                        ))
                        .child(icon_button(
                            Icon::ArrowRight,
                            "Forward",
                            ButtonKind::Ghost,
                            move || {
                                let state = files_ui().get();
                                state.history_index + 1 >= state.history.len()
                            },
                            files_forward,
                        ))
                        .child(icon_button(
                            Icon::Sync,
                            "Up one folder",
                            ButtonKind::Ghost,
                            move || {
                                let state = files_ui().get();
                                state.path.is_empty() || state.path == "/"
                            },
                            files_up,
                        ))
                        .child(dynamic(move || {
                            let path = files_ui().with(|state| {
                                if state.display_path.is_empty() {
                                    state.path.clone()
                                } else {
                                    state.display_path.clone()
                                }
                            });
                            breadcrumb_owned(files_crumbs(&path)).into_element()
                        }))
                        .child(view().flex_1())
                        .child(segmented(&[("list", "List"), ("grid", "Grid")], mode))
                        .child(icon_button(
                            Icon::Refresh,
                            "Refresh folder",
                            ButtonKind::Ghost,
                            false,
                            files_reload,
                        ))
                        .child(icon_button(
                            Icon::Plus,
                            "New folder",
                            ButtonKind::Secondary,
                            move || {
                                let state = files_ui().get();
                                state.loading || state.response.is_none() || state.server.is_empty()
                            },
                            open_new_folder_prompt,
                        )),
                )
                .child(
                    view()
                        .h(px(40.0))
                        .px(px(space::LG))
                        .flex_row()
                        .items_center()
                        .gap(px(space::SM))
                        .border_b_1()
                        .border_b_color(BORDER)
                        .bg(BG_SOFT)
                        .child(
                            view()
                                .w(px(200.0))
                                .child(search_input(filter, "Filter this folder…")),
                        )
                        .child(view().flex_1())
                        .child(
                            text(move || {
                                let filter_value = filter.get();
                                files_ui().with(|state| {
                                    let entries = state
                                        .response
                                        .as_ref()
                                        .map(|response| response.entries.as_slice())
                                        .unwrap_or(&[]);
                                    let shown = entries
                                        .iter()
                                        .filter(|entry| {
                                            file_filter_matches(
                                                entry,
                                                &filter_value.trim().to_lowercase(),
                                            )
                                        })
                                        .count();
                                    folder_filter_label(&filter_value, shown, entries.len())
                                })
                            })
                            .text_size(px(type_size::MICRO))
                            .text_color(MUTED)
                            .number_of_lines(1),
                        )
                        .child(segmented(
                            &[("name", "Name"), ("modified", "Modified"), ("size", "Size")],
                            sort,
                        ))
                        .child(text_button(
                            move || {
                                if descending.get() {
                                    "Descending"
                                } else {
                                    "Ascending"
                                }
                            },
                            move || descending.update(|value| *value = !*value),
                        ))
                        .child(text_button(
                            move || {
                                if global::<FilesSelecting>().get().0 {
                                    "Cancel selection"
                                } else {
                                    "Select"
                                }
                            },
                            toggle_file_select_mode,
                        )),
                )
                .child(when(
                    move || global::<FilesSelecting>().get().0,
                    || {
                        view()
                            .h(px(44.0))
                            .px(px(space::LG))
                            .flex_row()
                            .items_center()
                            .gap(px(space::SM))
                            .border_b_1()
                            .border_b_color(BORDER)
                            .bg(ACCENT_SOFT)
                            .child(
                                text(move || format!("{} selected", checked_file_count()))
                                    .text_size(px(type_size::SMALL))
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .text_color(FG),
                            )
                            .child(view().flex_1())
                            .child(button_icon(
                                Icon::Move,
                                "Move",
                                ButtonKind::Secondary,
                                move || checked_file_count() == 0,
                                || bulk_move_copy_selected(MoveCopyOp::Move),
                            ))
                            .child(button_icon(
                                Icon::Copy,
                                "Copy",
                                ButtonKind::Secondary,
                                move || checked_file_count() == 0,
                                || bulk_move_copy_selected(MoveCopyOp::Copy),
                            ))
                            .child(button_icon(
                                Icon::Trash,
                                "Trash",
                                ButtonKind::Danger,
                                move || checked_file_count() == 0,
                                bulk_trash_selected,
                            ))
                    },
                ))
                .child(
                    view()
                        .flex_col()
                        .flex_1()
                        .min_h(px(0.0))
                        .child(dynamic(move || {
                            files_content(mode, filter, sort, descending)
                        })),
                ),
        )
        .child(when(
            move || global::<InspectorOpen>().get().0,
            inspector_pane,
        ))
}

fn inspector_selection() -> Option<BrowseEntry> {
    files_ui().with(|state| {
        let selected = state.selected.as_deref()?;
        state
            .response
            .as_ref()?
            .entries
            .iter()
            .find(|entry| entry.path == selected)
            .cloned()
    })
}

fn preview_ui() -> Signal<PreviewUiState> {
    global::<PreviewUiState>()
}

fn next_preview_job() -> u64 {
    static NEXT: AtomicU64 = AtomicU64::new(1);
    NEXT.fetch_add(1, Ordering::Relaxed)
}

fn preview_key_for_selection() -> Option<PreviewKey> {
    files_ui().with(|state| {
        if state.server.is_empty() || state.username.is_empty() {
            return None;
        }
        let selected = state.selected.as_deref()?;
        let response = state.response.as_ref()?;
        let entry = response
            .entries
            .iter()
            .find(|entry| entry.path == selected)?;
        if entry.is_dir() {
            return None;
        }
        Some(PreviewKey {
            server: state.server.clone(),
            username: state.username.clone(),
            path: entry.path.clone(),
            etag: entry.etag.clone(),
            size: entry.size,
            modified_at: entry.modified_at,
            encrypted: entry.encrypted || response.encrypted,
        })
    })
}

fn audio_preview_ui() -> Signal<AudioPreviewState> {
    global::<AudioPreviewState>()
}

fn stop_audio_preview() {
    if let Some(slot) = AUDIO_PREVIEW_CONTROL.get()
        && let Ok(mut guard) = slot.lock()
        && let Some((_, sender)) = guard.take()
    {
        let _ = sender.send(AudioPreviewCommand::Close);
    }
    let state = audio_preview_ui();
    if state.get_untracked() != AudioPreviewState::default() {
        state.set(AudioPreviewState::default());
    }
}

fn send_audio_preview_command(job: u64, command: AudioPreviewCommand) {
    let Some(slot) = AUDIO_PREVIEW_CONTROL.get() else {
        return;
    };
    let Ok(guard) = slot.lock() else {
        return;
    };
    if let Some((active, sender)) = guard.as_ref()
        && *active == job
    {
        let _ = sender.send(command);
    }
}

fn update_audio_preview(job: u64, f: impl FnOnce(&mut AudioPreviewState)) {
    let state = audio_preview_ui();
    state.update(|current| {
        if current.job == job {
            f(current);
        }
    });
}

fn duration_millis(duration: std::time::Duration) -> u64 {
    u64::try_from(duration.as_millis()).unwrap_or(u64::MAX)
}

fn start_audio_preview(uri: String, job: u64) {
    stop_audio_preview();
    let (sender, mut receiver) = tokio::sync::mpsc::unbounded_channel();
    if let Ok(mut guard) = AUDIO_PREVIEW_CONTROL
        .get_or_init(|| Mutex::new(None))
        .lock()
    {
        *guard = Some((job, sender));
    }
    audio_preview_ui().set(AudioPreviewState {
        job,
        loading: true,
        ..Default::default()
    });
    spawn_detached(async move {
        let mut player = audio_player(&uri, PlayerSettings::default());
        player.preload();
        loop {
            enum Next {
                Command(Option<AudioPreviewCommand>),
                Event(Option<AudioEvent>),
            }
            let next = tokio::select! {
                command = receiver.recv() => Next::Command(command),
                event = player.next() => Next::Event(event),
            };
            match next {
                Next::Command(Some(AudioPreviewCommand::Play)) => player.play(),
                Next::Command(Some(AudioPreviewCommand::Pause)) => player.pause(),
                Next::Command(Some(AudioPreviewCommand::Close)) | Next::Command(None) => {
                    player.close();
                    break;
                }
                Next::Event(Some(event)) => update_audio_preview(job, |state| match event {
                    AudioEvent::Load { duration } => {
                        state.duration_ms = duration.map(duration_millis);
                        state.loading = false;
                    }
                    AudioEvent::Playing => {
                        state.playing = true;
                        state.loading = false;
                        state.error = None;
                    }
                    AudioEvent::Paused => {
                        state.playing = false;
                    }
                    AudioEvent::Progress { position, duration } => {
                        state.position_ms = duration_millis(position);
                        if let Some(duration) = duration {
                            state.duration_ms = Some(duration_millis(duration));
                        }
                    }
                    AudioEvent::Buffer { buffering } => {
                        state.loading = buffering;
                    }
                    AudioEvent::Ended => {
                        state.playing = false;
                        state.position_ms = state.duration_ms.unwrap_or(0);
                    }
                    AudioEvent::Failed { message, .. } => {
                        state.playing = false;
                        state.loading = false;
                        state.error = Some(message);
                    }
                    _ => {}
                }),
                Next::Event(None) => break,
            }
        }
    });
}

fn media_preview_type(name: &str) -> Option<(&'static str, MediaPreviewKind)> {
    let extension = name
        .rsplit_once('.')
        .map(|(_, extension)| extension.to_ascii_lowercase())
        .unwrap_or_default();
    match extension.as_str() {
        "mp3" => Some(("audio/mpeg", MediaPreviewKind::Audio)),
        "wav" => Some(("audio/wav", MediaPreviewKind::Audio)),
        "ogg" | "oga" | "opus" => Some(("audio/ogg", MediaPreviewKind::Audio)),
        "flac" => Some(("audio/flac", MediaPreviewKind::Audio)),
        "m4a" => Some(("audio/mp4", MediaPreviewKind::Audio)),
        "aac" => Some(("audio/aac", MediaPreviewKind::Audio)),
        "mp4" | "m4v" => Some(("video/mp4", MediaPreviewKind::Video)),
        "webm" => Some(("video/webm", MediaPreviewKind::Video)),
        "mov" => Some(("video/quicktime", MediaPreviewKind::Video)),
        "mkv" => Some(("video/x-matroska", MediaPreviewKind::Video)),
        _ => None,
    }
}

fn media_preview_outcome(
    bytes: Vec<u8>,
    name: &str,
    mime: &str,
    kind: MediaPreviewKind,
) -> PreviewOutcome {
    let uri = format!("data:{mime};base64,{}", BASE64.encode(&bytes));
    let name = name.to_string();
    match kind {
        MediaPreviewKind::Audio => PreviewOutcome::Audio { uri, name },
        MediaPreviewKind::Video => PreviewOutcome::Video { uri, name },
    }
}

fn format_preview_time(ms: u64) -> String {
    let seconds = ms / 1000;
    format!("{}:{:02}", seconds / 60, seconds % 60)
}

fn audio_preview_percent(state: &AudioPreviewState) -> f32 {
    state
        .duration_ms
        .filter(|duration| *duration > 0)
        .map(|duration| {
            ((state.position_ms.min(duration) as f32 / duration as f32) * 100.0).clamp(0.0, 100.0)
        })
        .unwrap_or(0.0)
}

fn preview_image_uri(bytes: &[u8]) -> String {
    format!("data:image/png;base64,{}", BASE64.encode(bytes))
}

fn preview_excerpt(text: &str) -> String {
    const MAX_LINES: usize = 80;
    const MAX_BYTES: usize = 6000;
    let mut excerpt = String::new();
    let mut truncated = false;
    for (index, line) in text.lines().enumerate() {
        if index >= MAX_LINES || excerpt.len() >= MAX_BYTES {
            truncated = true;
            break;
        }
        if index > 0 {
            excerpt.push('\n');
        }
        let remaining = MAX_BYTES - excerpt.len();
        if line.len() > remaining {
            let mut cut = remaining;
            while cut > 0 && !line.is_char_boundary(cut) {
                cut -= 1;
            }
            excerpt.push_str(&line[..cut]);
            truncated = true;
            break;
        }
        excerpt.push_str(line);
    }
    if truncated {
        excerpt.push_str("\n…");
    }
    excerpt
}

fn clear_preview() {
    stop_audio_preview();
    global::<PreviewJob>().set(PreviewJob(next_preview_job()));
    let state = preview_ui();
    if state.get_untracked() != PreviewUiState::default() {
        state.set(PreviewUiState::default());
    }
}

fn preview_image_data_uri(bytes: &[u8], name: &str) -> Option<String> {
    let mime = if bytes.starts_with(b"\x89PNG\r\n\x1a\n") {
        "image/png"
    } else if bytes.starts_with(&[0xFF, 0xD8]) {
        "image/jpeg"
    } else if bytes.starts_with(b"GIF8") {
        "image/gif"
    } else if bytes.len() > 12 && &bytes[..4] == b"RIFF" && &bytes[8..12] == b"WEBP" {
        "image/webp"
    } else {
        return None;
    };
    let _ = name;
    Some(format!("data:{mime};base64,{}", BASE64.encode(bytes)))
}

fn start_preview_fetch(key: PreviewKey) {
    stop_audio_preview();
    let job = next_preview_job();
    global::<PreviewJob>().set(PreviewJob(job));
    preview_ui().set(PreviewUiState {
        key: Some(key.clone()),
        loading: true,
        outcome: None,
    });
    spawn_detached(async move {
        let result: Result<PreviewOutcome, PreviewFailure> = async {
            if key.encrypted {
                let (name, bytes) = store::decrypt_encrypted_file_bytes(
                    key.server.clone(),
                    key.username.clone(),
                    key.path.clone(),
                )
                .await
                .map_err(PreviewFailure::Error)?;
                if let Some(uri) = preview_image_data_uri(&bytes, &name) {
                    return Ok(PreviewOutcome::Image(uri));
                }
                if let Some((mime, kind)) = media_preview_type(&name) {
                    if bytes.len() as u64 > MAX_MEDIA_PREVIEW_BYTES {
                        return Err(PreviewFailure::Unavailable(
                            "This media file is too large to preview. Use Download to open."
                                .to_string(),
                        ));
                    }
                    return Ok(media_preview_outcome(bytes, &name, mime, kind));
                }
                if !bytes.iter().take(8192).any(|byte| *byte == 0) {
                    let text = String::from_utf8_lossy(&bytes);
                    return Ok(PreviewOutcome::Text(preview_excerpt(&text)));
                }
                return Err(PreviewFailure::Unavailable(
                    "No preview is available for this encrypted file type. Use Download to open."
                        .to_string(),
                ));
            }
            let file_name = key.path.rsplit('/').next().unwrap_or_default().to_string();
            if let Some((mime, kind)) = media_preview_type(&file_name) {
                if key.size > MAX_MEDIA_PREVIEW_BYTES {
                    return Err(PreviewFailure::Unavailable(
                        "This media file is too large to preview. Use Download to open."
                            .to_string(),
                    ));
                }
                let client = store::api_client_for(key.server.clone(), key.username.clone())
                    .await
                    .map_err(PreviewFailure::Error)?;
                let Some(bytes) = client
                    .download_file_bytes(&key.path, MAX_MEDIA_PREVIEW_BYTES)
                    .await
                    .map_err(|error| PreviewFailure::Error(error.to_string()))?
                else {
                    return Err(PreviewFailure::Unavailable(
                        "This media file is too large to preview. Use Download to open."
                            .to_string(),
                    ));
                };
                return Ok(media_preview_outcome(bytes, &file_name, mime, kind));
            }
            let client = store::api_client_for(key.server.clone(), key.username.clone())
                .await
                .map_err(PreviewFailure::Error)?;
            match client.preview(&key.path, 512).await {
                Ok(PreviewData::Text(text)) => Ok(PreviewOutcome::Text(preview_excerpt(&text))),
                Ok(PreviewData::Image(bytes)) => {
                    Ok(PreviewOutcome::Image(preview_image_uri(&bytes)))
                }
                Err(api::ApiError::Unsupported) => Err(PreviewFailure::Unavailable(
                    "No preview is available for this file type.".to_string(),
                )),
                Err(other) => Err(PreviewFailure::Error(other.to_string())),
            }
        }
        .await;
        if global::<PreviewJob>().get_untracked().0 != job {
            return;
        }
        let outcome = match result {
            Ok(outcome) => outcome,
            Err(PreviewFailure::Unavailable(message)) => PreviewOutcome::Unavailable(message),
            Err(PreviewFailure::Error(error)) => PreviewOutcome::Error(error),
        };
        if let PreviewOutcome::Audio { uri, .. } = &outcome {
            start_audio_preview(uri.clone(), job);
        }
        preview_ui().set(PreviewUiState {
            key: Some(key),
            loading: false,
            outcome: Some(outcome),
        });
    });
}

fn retry_preview() {
    let Some(key) = preview_ui().with(|state| state.key.clone()) else {
        return;
    };
    start_preview_fetch(key);
}

fn sync_preview() {
    let Some(key) = preview_key_for_selection() else {
        if preview_ui().get_untracked() != PreviewUiState::default() {
            clear_preview();
        }
        return;
    };
    let current = preview_ui().get_untracked();
    if current.key.as_ref() == Some(&key) {
        return;
    }
    start_preview_fetch(key);
}

fn preview_body(snapshot: PreviewUiState) -> AnyElement {
    if snapshot.loading {
        return view()
            .w_full()
            .h(px(112.0))
            .items_center()
            .justify_center()
            .rounded(px(radius::INSET))
            .bg(SURFACE_2)
            .child(
                text("Loading preview…")
                    .text_size(px(type_size::MICRO))
                    .text_color(MUTED),
            )
            .into_element();
    }
    match snapshot.outcome {
        Some(PreviewOutcome::Text(preview_text)) if preview_text.trim().is_empty() => view()
            .w_full()
            .p(px(space::MD))
            .rounded(px(radius::INSET))
            .border_1()
            .border_color(BORDER)
            .bg(BG_SOFT)
            .child(
                text("Empty file")
                    .text_size(px(type_size::MICRO))
                    .text_color(MUTED),
            )
            .into_element(),
        Some(PreviewOutcome::Text(preview_text)) => view()
            .w_full()
            .max_h(px(220.0))
            .rounded(px(radius::INSET))
            .border_1()
            .border_color(BORDER)
            .bg(BG_SOFT)
            .child(
                scroll().max_h(px(220.0)).child(
                    view().p(px(space::SM)).selectable(true).child(
                        text(preview_text)
                            .text_size(px(type_size::MICRO))
                            .text_color(FG),
                    ),
                ),
            )
            .into_element(),
        Some(PreviewOutcome::Image(uri)) => view()
            .w_full()
            .h(px(160.0))
            .items_center()
            .justify_center()
            .rounded(px(radius::INSET))
            .border_1()
            .border_color(BORDER)
            .bg(SURFACE_2)
            .overflow_hidden()
            .child(
                image(ImageSrc::from(uri))
                    .w_full()
                    .h_full()
                    .object_fit(ResizeMode::Contain),
            )
            .into_element(),
        Some(PreviewOutcome::Video { uri, name }) => {
            let job = global::<PreviewJob>().get_untracked().0;
            view()
                .w_full()
                .flex_col()
                .gap(px(space::SM))
                .child(
                    text(name)
                        .text_size(px(type_size::MICRO))
                        .font_weight(FontWeight::MEDIUM)
                        .text_color(FG)
                        .number_of_lines(1),
                )
                .child(
                    view()
                        .w_full()
                        .h(px(200.0))
                        .items_center()
                        .justify_center()
                        .rounded(px(radius::INSET))
                        .border_1()
                        .border_color(BORDER)
                        .bg(black())
                        .overflow_hidden()
                        .child(
                            video(uri)
                                .controls(true)
                                .w_full()
                                .h_full()
                                .on_error(move |message: &str| {
                                    if global::<PreviewJob>().get_untracked().0 != job {
                                        return;
                                    }
                                    preview_ui().update(|state| {
                                        state.outcome = Some(PreviewOutcome::Unavailable(format!(
                                            "This video could not be played: {message}. Use Download to open."
                                        )));
                                    });
                                }),
                        ),
                )
                .into_element()
        }
        Some(PreviewOutcome::Audio { name, .. }) => audio_preview_body(name),
        Some(PreviewOutcome::Unavailable(message)) => unavailable_preview_body(message),
        Some(PreviewOutcome::Error(error)) => text(format!("Preview failed: {error}"))
            .text_size(px(type_size::MICRO))
            .text_color(DANGER)
            .into_element(),
        None => view().into_element(),
    }
}

fn unavailable_preview_body(message: String) -> AnyElement {
    let mut body = view().flex_col().gap(px(space::SM)).child(
        text(message)
            .text_size(px(type_size::MICRO))
            .text_color(MUTED),
    );
    if let Some(entry) = inspector_selection().filter(|entry| !entry.is_dir()) {
        body = body.child(button_icon(
            Icon::Download,
            "Download to open",
            ButtonKind::Secondary,
            false,
            move || download_entry(entry.clone()),
        ));
    }
    body.into_element()
}

fn audio_preview_body(name: String) -> AnyElement {
    let state = audio_preview_ui().get();
    if let Some(error) = state.error {
        return view()
            .w_full()
            .flex_col()
            .gap(px(space::SM))
            .child(
                text(name)
                    .text_size(px(type_size::MICRO))
                    .font_weight(FontWeight::MEDIUM)
                    .text_color(FG)
                    .number_of_lines(1),
            )
            .child(unavailable_preview_body(format!(
                "This audio could not be played: {error}. Use Download to open."
            )))
            .into_element();
    }
    let job = state.job;
    let percent = audio_preview_percent(&state);
    view()
        .w_full()
        .flex_col()
        .gap(px(space::SM))
        .rounded(px(radius::INSET))
        .border_1()
        .border_color(BORDER)
        .bg(BG_SOFT)
        .p(px(space::MD))
        .child(
            text(name)
                .text_size(px(type_size::SMALL))
                .font_weight(FontWeight::MEDIUM)
                .text_color(FG)
                .number_of_lines(2),
        )
        .child(progress_bar(percent))
        .child(
            view()
                .flex_row()
                .items_center()
                .justify_between()
                .gap(px(space::SM))
                .child(button(
                    move || {
                        if audio_preview_ui().with(|state| state.playing) {
                            "Pause audio"
                        } else {
                            "Play audio"
                        }
                    },
                    ButtonKind::Secondary,
                    false,
                    move || {
                        let playing = audio_preview_ui().with(|state| state.playing);
                        send_audio_preview_command(
                            job,
                            if playing {
                                AudioPreviewCommand::Pause
                            } else {
                                AudioPreviewCommand::Play
                            },
                        );
                    },
                ))
                .child(
                    text(format!(
                        "{} / {}",
                        format_preview_time(state.position_ms),
                        format_preview_time(state.duration_ms.unwrap_or(0))
                    ))
                    .text_size(px(type_size::MICRO))
                    .text_color(MUTED),
                ),
        )
        .when(state.loading, |view| {
            view.child(
                text("Loading audio…")
                    .text_size(px(type_size::MICRO))
                    .text_color(MUTED),
            )
        })
        .into_element()
}

fn preview_card() -> impl IntoElement {
    let state = preview_ui();
    card().p(px(space::MD)).child(
        view()
            .flex_col()
            .gap(px(space::SM))
            .child(
                view()
                    .flex_row()
                    .items_center()
                    .justify_between()
                    .child(
                        text("PREVIEW")
                            .text_size(px(type_size::MICRO))
                            .font_weight(FontWeight::SEMIBOLD)
                            .text_color(FAINT),
                    )
                    .child(when(
                        move || {
                            matches!(
                                state.with(|snapshot| snapshot.outcome.clone()),
                                Some(PreviewOutcome::Error(_))
                            )
                        },
                        move || text_button("Retry", retry_preview),
                    )),
            )
            .child(dynamic(move || preview_body(state.get()))),
    )
}

fn inspector_pane() -> impl IntoElement {
    effect(move || {
        let _ = files_ui().get();
        sync_preview();
    });
    view()
        .w(px(INSPECTOR_WIDTH))
        .flex_none()
        .h_full()
        .flex_col()
        .gap(px(space::MD))
        .p(px(space::LG))
        .border_l_1()
        .border_l_color(BORDER)
        .bg(BG_SOFT)
        .child(
            text("INSPECTOR")
                .text_size(px(type_size::MICRO))
                .font_weight(FontWeight::SEMIBOLD)
                .text_color(FAINT),
        )
        .child(
            scroll().flex_1().min_h(px(0.0)).child(
                view()
                    .flex_col()
                    .gap(px(space::MD))
                    .child(card().p(px(space::MD)).child(dynamic(move || {
                        let _ = files_ui().get();
                        match inspector_selection() {
                            Some(entry) => view()
                                .flex_col()
                                .gap(px(space::SM))
                                .child(
                                    text(entry.name.clone())
                                        .text_size(px(type_size::SMALL))
                                        .font_weight(FontWeight::SEMIBOLD)
                                        .text_color(FG)
                                        .number_of_lines(2),
                                )
                                .child(inspector_field(
                                    "Kind",
                                    if entry.is_dir() { "Folder" } else { "File" },
                                ))
                                .child(inspector_field(
                                    "Size",
                                    if entry.is_dir() {
                                        "—".to_string()
                                    } else {
                                        format_size(entry.size)
                                    },
                                ))
                                .child(inspector_field(
                                    "Modified",
                                    relative_time(Some(entry.modified_at)),
                                ))
                                .child(inspector_field(
                                    "Path",
                                    if entry.display_path.is_empty() {
                                        entry.path.clone()
                                    } else {
                                        entry.display_path.clone()
                                    },
                                ))
                                .child(
                                    view()
                                        .flex_row()
                                        .gap(px(space::XS))
                                        .flex_wrap()
                                        .when(entry.encrypted, |v| {
                                            v.child(badge("Encrypted", Tone::Accent))
                                        })
                                        .when(entry.shared, |v| {
                                            v.child(badge("Shared", Tone::Warn))
                                        }),
                                )
                                .into_element(),
                            None => view()
                                .flex_col()
                                .gap(px(space::SM))
                                .child(
                                    text("Workspace")
                                        .text_size(px(type_size::SMALL))
                                        .font_weight(FontWeight::SEMIBOLD)
                                        .text_color(FG),
                                )
                                .child(inspector_field("Server", move || {
                                    let server = store::main_server().get();
                                    if server.is_empty() {
                                        "No server selected".to_string()
                                    } else {
                                        server
                                    }
                                }))
                                .child(inspector_field("Sync", move || {
                                    store::current_status().title()
                                }))
                                .child(inspector_field("Accounts", move || {
                                    let n = store::settings().with(|s| s.accounts.len());
                                    format!("{n} configured")
                                }))
                                .child(
                                    text("Select a file or folder to inspect its details.")
                                        .text_size(px(type_size::MICRO))
                                        .text_color(FAINT),
                                )
                                .into_element(),
                        }
                    })))
                    .child(when(
                        move || {
                            let _ = files_ui().get();
                            inspector_selection().is_some_and(|entry| !entry.is_dir())
                        },
                        preview_card,
                    )),
            ),
        )
        .child(dynamic(move || {
            let _ = files_ui().get();
            match inspector_selection() {
                Some(entry) => {
                    let rename_entry = entry.clone();
                    let trash_entry = entry.clone();
                    let download_entry_value = entry.clone();
                    let share_entry = entry.clone();
                    let versions_entry = entry.clone();
                    let move_entry = entry.clone();
                    let copy_entry = entry.clone();
                    view()
                        .flex_col()
                        .gap(px(2.0))
                        .when(!entry.is_dir(), |actions| {
                            actions
                                .child(inspector_action(Icon::Download, "Download", move || {
                                    download_entry(download_entry_value.clone())
                                }))
                                .child(inspector_action(Icon::Recent, "Versions", move || {
                                    open_versions_dialog(&versions_entry)
                                }))
                        })
                        .child(inspector_action(Icon::Share, "Share", move || {
                            open_share_dialog(&share_entry)
                        }))
                        .child(inspector_action(Icon::Move, "Move…", move || {
                            open_destination_picker(&move_entry, MoveCopyOp::Move)
                        }))
                        .child(inspector_action(Icon::Copy, "Copy…", move || {
                            open_destination_picker(&copy_entry, MoveCopyOp::Copy)
                        }))
                        .child(inspector_action(Icon::Plus, "Rename", move || {
                            open_rename_prompt(&rename_entry)
                        }))
                        .child(inspector_action(Icon::Trash, "Move to trash", move || {
                            move_entry_to_trash(trash_entry.clone())
                        }))
                        .into_element()
                }
                None => view()
                    .flex_col()
                    .gap(px(2.0))
                    .child(inspector_action(Icon::Lock, "Accounts & Sync", || {
                        navigate(Section::Settings)
                    }))
                    .child(inspector_action(Icon::Refresh, "Sync now", || {
                        store::run_sync();
                        store::okay("Sync started — see status");
                    }))
                    .child(inspector_action(
                        Icon::Folder,
                        "Open synced folder",
                        store::open_first_folder,
                    ))
                    .child(inspector_action(Icon::Gallery, "Component gallery", || {
                        navigate(Section::Gallery)
                    }))
                    .into_element(),
            }
        }))
        .child(
            text("Select a file or folder for quick actions.")
                .text_size(px(type_size::MICRO))
                .text_color(FAINT),
        )
}

fn trash_ui() -> Signal<TrashUiState> {
    global::<TrashUiState>()
}

fn next_trash_job() -> u64 {
    static NEXT: AtomicU64 = AtomicU64::new(1);
    NEXT.fetch_add(1, Ordering::Relaxed)
}

fn fetch_trash() {
    let state = trash_ui();
    let current = state.get_untracked();
    if current.server.is_empty() || current.username.is_empty() {
        return;
    }
    let job = next_trash_job();
    global::<TrashJob>().set(TrashJob(job));
    let server = current.server.clone();
    let username = current.username.clone();
    spawn_detached(async move {
        let result = match store::api_client_for(server, username).await {
            Ok(client) => client
                .list_trash()
                .await
                .map(|page| page.entries)
                .map_err(|error| error.to_string()),
            Err(error) => Err(error),
        };
        if global::<TrashJob>().get_untracked().0 != job {
            return;
        }
        let mut next = state.get_untracked();
        next.loading = false;
        match result {
            Ok(entries) => {
                next.entries = Some(entries);
                next.error = None;
            }
            Err(error) => {
                next.entries = None;
                next.error = Some(error);
            }
        }
        state.set(next);
    });
}

fn trash_reload() {
    let state = trash_ui();
    let mut current = state.get_untracked();
    if current.server.is_empty() || current.username.is_empty() {
        return;
    }
    current.loading = true;
    current.error = None;
    state.set(current);
    fetch_trash();
}

fn open_trash_account(server: String, username: String) {
    let state = trash_ui();
    state.set(TrashUiState {
        server,
        username,
        loading: true,
        ..Default::default()
    });
    fetch_trash();
}

fn restore_trash_entry(id: i64, name: String, original_path: String, is_dir: bool) {
    let state = trash_ui();
    let current = state.get_untracked();
    if current.server.is_empty() || current.username.is_empty() || current.busy_id.is_some() {
        return;
    }
    state.update(|state| state.busy_id = Some(id));
    let server = current.server.clone();
    let username = current.username.clone();
    spawn_detached(async move {
        let result = async {
            let client = store::api_client_for(server.clone(), username.clone()).await?;
            client
                .restore_trash(id)
                .await
                .map_err(|error| error.to_string())
        }
        .await;
        trash_ui().update(|state| state.busy_id = None);
        match result {
            Ok(()) => {
                store::record_activity(
                    ActivityKind::Restored,
                    &name,
                    &original_path,
                    "from trash",
                    is_dir,
                    &server,
                    &username,
                );
                store::okay(format!("Restored {name}"));
                trash_reload();
                files_reload();
            }
            Err(error) => store::error(error),
        }
    });
}

fn purge_trash_entry(id: i64, name: String, original_path: String, is_dir: bool) {
    let state = trash_ui();
    let current = state.get_untracked();
    if current.server.is_empty() || current.username.is_empty() || current.busy_id.is_some() {
        return;
    }
    let server = current.server.clone();
    let username = current.username.clone();
    let answer = alert_dialog()
        .title(format!("Delete “{name}” forever?"))
        .description("This cannot be undone.")
        .cancel("cancel", "Cancel")
        .destructive("delete", "Delete forever")
        .show();
    spawn_detached(async move {
        if !answer
            .await
            .is_ok_and(|answer| answer.action.as_deref() == Some("delete"))
        {
            return;
        }
        trash_ui().update(|state| state.busy_id = Some(id));
        let result = async {
            let client = store::api_client_for(server.clone(), username.clone()).await?;
            client
                .purge_trash(id)
                .await
                .map_err(|error| error.to_string())
        }
        .await;
        trash_ui().update(|state| state.busy_id = None);
        match result {
            Ok(()) => {
                store::record_activity(
                    ActivityKind::Deleted,
                    &name,
                    &original_path,
                    "",
                    is_dir,
                    &server,
                    &username,
                );
                store::okay(format!("Deleted {name} forever"));
                trash_reload();
                refresh_usage();
                files_reload();
            }
            Err(error) => store::error(error),
        }
    });
}

fn trash_row(entry: ReadSignal<TrashEntry>) -> AnyElement {
    let item = entry.get_untracked();
    let id = item.id;
    let name = item.name.clone();
    let restore_name = name.clone();
    let purge_name = name.clone();
    let original_path = item.original_path.clone().unwrap_or_default();
    let restore_path = original_path.clone();
    let purge_path = original_path;
    let is_dir = item.is_dir();
    let glyph = if is_dir { Icon::Folder } else { Icon::File };
    let meta = if is_dir {
        format!(
            "Folder · {}",
            item.original_path.as_deref().unwrap_or("unknown location")
        )
    } else {
        format!(
            "{} · {}",
            format_size(item.size),
            item.original_path.as_deref().unwrap_or("unknown location")
        )
    };
    let busy = move || trash_ui().with(|state| state.busy_id == Some(id));
    card()
        .p(px(space::MD))
        .child(
            view()
                .flex_row()
                .items_center()
                .gap(px(space::MD))
                .child(icon(glyph, 18.0).text_color(MUTED))
                .child(
                    view()
                        .flex_col()
                        .flex_1()
                        .min_w(px(0.0))
                        .gap(px(2.0))
                        .child(
                            text(name)
                                .text_size(px(type_size::BODY))
                                .font_weight(FontWeight::MEDIUM)
                                .text_color(FG)
                                .number_of_lines(1),
                        )
                        .child(
                            text(meta)
                                .text_size(px(type_size::SMALL))
                                .text_color(MUTED)
                                .number_of_lines(1),
                        ),
                )
                .child(button_icon(
                    Icon::Refresh,
                    "Restore",
                    ButtonKind::Secondary,
                    busy,
                    move || {
                        restore_trash_entry(id, restore_name.clone(), restore_path.clone(), is_dir)
                    },
                ))
                .child(button_icon(
                    Icon::Trash,
                    "Delete forever",
                    ButtonKind::Danger,
                    busy,
                    move || purge_trash_entry(id, purge_name.clone(), purge_path.clone(), is_dir),
                )),
        )
        .into_element()
}

fn trash_content() -> AnyElement {
    let state = trash_ui();
    let snapshot = state.get();
    if snapshot.loading && snapshot.entries.is_none() {
        return view()
            .flex_1()
            .h_full()
            .items_center()
            .justify_center()
            .p(px(space::XXL))
            .child(
                view()
                    .flex_col()
                    .items_center()
                    .gap(px(space::SM))
                    .child(skeleton(240.0, 14.0))
                    .child(skeleton(320.0, 12.0))
                    .child(
                        text("Loading trash…")
                            .text_size(px(type_size::SMALL))
                            .text_color(MUTED),
                    ),
            )
            .into_element();
    }
    if let Some(error) = snapshot.error.clone() {
        return view()
            .flex_1()
            .h_full()
            .items_center()
            .justify_center()
            .p(px(space::XXL))
            .child(view().w_full().max_w(px(620.0)).child(empty_state(
                Icon::Alert,
                "Could not load trash",
                error,
                Some(button_icon(
                    Icon::Refresh,
                    "Try again",
                    ButtonKind::Primary,
                    false,
                    trash_reload,
                )),
            )))
            .into_element();
    }
    let entries = snapshot.entries.unwrap_or_default();
    if entries.is_empty() {
        return view()
            .flex_1()
            .h_full()
            .items_center()
            .justify_center()
            .p(px(space::XXL))
            .child(view().w_full().max_w(px(620.0)).child(empty_state(
                Icon::Trash,
                "Trash is empty",
                "Deleted files and folders will appear here, ready to restore.",
                None::<AnyElement>,
            )))
            .into_element();
    }
    scroll()
        .flex_1()
        .child(
            view()
                .w_full()
                .max_w(px(860.0))
                .self_center()
                .px(px(space::XXL))
                .py(px(space::XL))
                .flex_col()
                .gap(px(space::SM))
                .child(each(
                    move || trash_ui().with(|state| state.entries.clone().unwrap_or_default()),
                    |entry| entry.id,
                    |entry, _| trash_row(entry),
                )),
        )
        .into_element()
}

fn trash_screen() -> AnyElement {
    let state = trash_ui();
    effect(move || match current_files_account() {
        Some((server, username)) => {
            let snapshot = state.get_untracked();
            if snapshot.server != server || snapshot.username != username {
                open_trash_account(server, username);
            } else if !snapshot.loading && snapshot.entries.is_none() && snapshot.error.is_none() {
                trash_reload();
            }
        }
        None => {
            if state.get_untracked() != TrashUiState::default() {
                state.set(TrashUiState::default());
            }
        }
    });
    view()
        .flex_col()
        .flex_1()
        .h_full()
        .min_h(px(0.0))
        .child(
            view()
                .h(px(46.0))
                .px(px(space::LG))
                .flex_row()
                .items_center()
                .gap(px(space::SM))
                .border_b_1()
                .border_b_color(BORDER)
                .bg(BACKGROUND)
                .child(icon(Icon::Trash, 16.0).text_color(MUTED))
                .child(
                    text("Deleted items")
                        .text_size(px(type_size::SMALL))
                        .font_weight(FontWeight::SEMIBOLD)
                        .text_color(FG),
                )
                .child(
                    text("Items here can be restored or permanently deleted.")
                        .text_size(px(type_size::SMALL))
                        .text_color(MUTED),
                )
                .child(view().flex_1())
                .child(icon_button(
                    Icon::Refresh,
                    "Refresh trash",
                    ButtonKind::Ghost,
                    false,
                    trash_reload,
                )),
        )
        .child(
            view()
                .flex_col()
                .flex_1()
                .min_h(px(0.0))
                .child(dynamic(trash_content)),
        )
        .into_element()
}

fn shared_ui() -> Signal<SharedUiState> {
    global::<SharedUiState>()
}

fn next_shared_job() -> u64 {
    static NEXT: AtomicU64 = AtomicU64::new(1);
    NEXT.fetch_add(1, Ordering::Relaxed)
}

fn fetch_shared() {
    let state = shared_ui();
    let current = state.get_untracked();
    if current.server.is_empty() || current.username.is_empty() {
        return;
    }
    let job = next_shared_job();
    global::<SharedJob>().set(SharedJob(job));
    let server = current.server.clone();
    let username = current.username.clone();
    spawn_detached(async move {
        let result = async {
            let client = store::api_client_for(server, username).await?;
            let owned = client
                .owned_shares()
                .await
                .map_err(|error| error.to_string())?;
            let received = client
                .received_shares()
                .await
                .map_err(|error| error.to_string())?;
            Ok::<(Vec<ShareEntry>, Vec<ReceivedMount>), String>((owned, received))
        }
        .await;
        if global::<SharedJob>().get_untracked().0 != job {
            return;
        }
        let mut next = state.get_untracked();
        next.loading = false;
        match result {
            Ok((owned, received)) => {
                next.owned = Some(owned);
                next.received = Some(received);
                next.error = None;
            }
            Err(error) => {
                next.error = Some(error);
            }
        }
        state.set(next);
    });
}

fn shared_reload() {
    let state = shared_ui();
    let mut current = state.get_untracked();
    if current.server.is_empty() || current.username.is_empty() {
        return;
    }
    current.loading = true;
    current.error = None;
    state.set(current);
    fetch_shared();
}

fn open_shared_account(server: String, username: String) {
    shared_ui().set(SharedUiState {
        server,
        username,
        loading: true,
        ..Default::default()
    });
    fetch_shared();
}

fn shared_invalidate() {
    global::<SharedJob>().set(SharedJob(next_shared_job()));
    shared_ui().update(|state| {
        state.owned = None;
        state.received = None;
        state.error = None;
        state.loading = false;
    });
    if shared_ui().with(|state| !state.server.is_empty() && !state.username.is_empty()) {
        shared_reload();
    }
}

fn share_permission_label(permission: &str, upload_only: bool) -> &'static str {
    match (permission, upload_only) {
        ("write", true) => "Upload only",
        ("write", false) => "Can edit",
        _ => "Can view",
    }
}

fn share_is_expired(expires_at: Option<i64>) -> bool {
    expires_at.is_some_and(|at| at <= config::now_ms())
}

fn share_expiry_label(expires_at: Option<i64>) -> String {
    let Some(at) = expires_at else {
        return "Never expires".to_string();
    };
    let remaining = at - config::now_ms();
    if remaining <= 0 {
        return "Expired".to_string();
    }
    let minutes = remaining / 60_000;
    if minutes < 60 {
        format!("Expires in {minutes}m")
    } else if minutes < 24 * 60 {
        format!("Expires in {}h", minutes / 60)
    } else {
        format!("Expires in {}d", minutes / (24 * 60))
    }
}

fn share_counts_text(state: &SharedUiState) -> String {
    let owned = state.owned.as_deref().unwrap_or(&[]);
    let links = owned.iter().filter(|share| share.is_link()).count();
    let shared = owned.len().saturating_sub(links);
    let received = state.received.as_deref().map_or(0, <[ReceivedMount]>::len);
    format!(
        "{shared} shared · {links} link{} · {received} received",
        if links == 1 { "" } else { "s" }
    )
}

fn open_shared_mount(path: String) {
    let shared = shared_ui().get_untracked();
    if shared.server.is_empty() || shared.username.is_empty() {
        return;
    }
    let same_account =
        files_ui().with(|files| files.server == shared.server && files.username == shared.username);
    navigate(Section::Files);
    if !same_account {
        open_files_account(shared.server.clone(), shared.username.clone());
    }
    global::<PendingSelection>().set(PendingSelection(None));
    load_files_path(path, true);
}

fn remove_received_share(share_id: i64, name: String) {
    if shared_ui().with(|state| state.busy) {
        return;
    }
    let answer = alert_dialog()
        .title(format!("Remove “{name}” from your shares?"))
        .description("For a group share this leaves the whole group, not just this item. Shared items can only be accessed again if the owner shares them with you again.")
        .cancel("cancel", "Cancel")
        .destructive("remove", "Remove")
        .show();
    spawn_detached(async move {
        if !answer
            .await
            .is_ok_and(|answer| answer.action.as_deref() == Some("remove"))
        {
            return;
        }
        shared_ui().update(|state| state.busy = true);
        let shared = shared_ui().get_untracked();
        let result = async {
            let client = store::api_client_for(shared.server, shared.username).await?;
            client
                .revoke_share(share_id)
                .await
                .map_err(|error| error.to_string())
        }
        .await;
        shared_ui().update(|state| state.busy = false);
        match result {
            Ok(()) => {
                store::okay(format!("Removed {name}"));
                shared_reload();
            }
            Err(error) => store::error(error),
        }
    });
}

fn revoke_owned_share(share_id: i64, name: String, is_link: bool) {
    if shared_ui().with(|state| state.busy) {
        return;
    }
    let (title, description) = if is_link {
        (
            format!("Revoke the public link for “{name}”?"),
            "The link will stop working immediately.",
        )
    } else {
        (
            format!("Revoke the share for “{name}”?"),
            "The recipient will lose access immediately.",
        )
    };
    let answer = alert_dialog()
        .title(title)
        .description(description)
        .cancel("cancel", "Cancel")
        .destructive("revoke", "Revoke")
        .show();
    spawn_detached(async move {
        if !answer
            .await
            .is_ok_and(|answer| answer.action.as_deref() == Some("revoke"))
        {
            return;
        }
        shared_ui().update(|state| state.busy = true);
        let shared = shared_ui().get_untracked();
        let result = async {
            let client = store::api_client_for(shared.server, shared.username).await?;
            client
                .revoke_share(share_id)
                .await
                .map_err(|error| error.to_string())
        }
        .await;
        shared_ui().update(|state| state.busy = false);
        match result {
            Ok(()) => {
                store::okay(if is_link {
                    "Public link revoked"
                } else {
                    "Share revoked"
                });
                shared_reload();
            }
            Err(error) => store::error(error),
        }
    });
}

fn update_share_permission(share_id: i64, permission: String, name: String) {
    if shared_ui().with(|state| state.busy) {
        return;
    }
    shared_ui().update(|state| state.busy = true);
    let shared = shared_ui().get_untracked();
    let next = permission.clone();
    spawn_detached(async move {
        let result = async {
            let client = store::api_client_for(shared.server, shared.username).await?;
            client
                .update_share_permission(share_id, &next)
                .await
                .map_err(|error| error.to_string())
        }
        .await;
        shared_ui().update(|state| state.busy = false);
        match result {
            Ok(()) => {
                store::okay(if permission == "write" {
                    format!("{name} can now edit")
                } else {
                    format!("{name} is now read-only")
                });
                shared_reload();
            }
            Err(error) => store::error(error),
        }
    });
}

fn share_full_url(server: &str, share: &ShareEntry) -> Option<String> {
    let url = share
        .url
        .clone()
        .or_else(|| share.token.clone().map(|token| format!("/s/{token}")))?;
    if url.starts_with("http://") || url.starts_with("https://") {
        Some(url)
    } else {
        Some(format!(
            "{}/{}",
            server.trim_end_matches('/'),
            url.trim_start_matches('/')
        ))
    }
}

fn copy_text_to_clipboard(text: String, message: &'static str) {
    spawn_detached(async move {
        match set_clipboard_text(text).await {
            ClipboardWrite::Failed => store::error("The system clipboard refused the text"),
            _ => store::okay(message),
        }
    });
}

fn copy_public_link(share_id: i64) {
    let shared = shared_ui().get_untracked();
    let Some(share) = shared
        .owned
        .as_ref()
        .and_then(|owned| owned.iter().find(|share| share.id == share_id))
        .cloned()
    else {
        return;
    };
    let Some(full) = share_full_url(&shared.server, &share) else {
        store::error("This link has no URL");
        return;
    };
    if !share.encrypted {
        copy_text_to_clipboard(full, "Link copied to clipboard");
        return;
    }
    if share.is_dir {
        store::error("Encrypted folder links are not supported yet");
        return;
    }
    spawn_detached(async move {
        match store::encrypted_link_fragment(shared.server, shared.username, share.path, share.name)
            .await
        {
            Ok(fragment) => {
                copy_text_to_clipboard(format!("{full}{fragment}"), "Link copied to clipboard")
            }
            Err(error) => store::error(format!("Could not build encrypted link: {error}")),
        }
    });
}

fn received_mount_row(entry: ReadSignal<ReceivedMount>) -> AnyElement {
    let mount = entry.get_untracked();
    let share_id = mount.share_id;
    let encrypted = mount.encrypted;
    let display = if encrypted {
        "Encrypted share".to_string()
    } else if mount.name.trim().is_empty() {
        "Shared item".to_string()
    } else {
        mount.name.clone()
    };
    let mount_path = mount.mount.clone();
    let remove_name = display.clone();
    let glyph = if mount.is_dir() {
        Icon::Folder
    } else {
        Icon::File
    };
    let meta = format!(
        "from {} · {} · {}",
        mount.owner,
        share_permission_label(&mount.permission, false),
        if mount.is_dir() {
            "Folder".to_string()
        } else if mount.modified_at > 0 {
            format!(
                "{} · {}",
                format_size(mount.size),
                relative_time(Some(mount.modified_at))
            )
        } else {
            format_size(mount.size)
        }
    );
    let busy = move || shared_ui().with(|state| state.busy);
    card()
        .p(px(space::MD))
        .child(
            view()
                .flex_row()
                .items_center()
                .gap(px(space::MD))
                .child(icon(glyph, 18.0).text_color(MUTED))
                .child(
                    view()
                        .flex_col()
                        .flex_1()
                        .min_w(px(0.0))
                        .gap(px(2.0))
                        .child(
                            view()
                                .flex_row()
                                .items_center()
                                .gap(px(space::SM))
                                .child(
                                    text(display)
                                        .text_size(px(type_size::BODY))
                                        .font_weight(FontWeight::MEDIUM)
                                        .text_color(FG)
                                        .number_of_lines(1),
                                )
                                .when(encrypted, |v| v.child(badge("Encrypted", Tone::Accent))),
                        )
                        .child(
                            text(meta)
                                .text_size(px(type_size::SMALL))
                                .text_color(MUTED)
                                .number_of_lines(1),
                        ),
                )
                .child(button_icon(
                    Icon::Folder,
                    "Open",
                    ButtonKind::Secondary,
                    busy,
                    move || open_shared_mount(mount_path.clone()),
                ))
                .child(button_icon(
                    Icon::Trash,
                    "Remove",
                    ButtonKind::Danger,
                    busy,
                    move || remove_received_share(share_id, remove_name.clone()),
                )),
        )
        .into_element()
}

fn owned_share_row(entry: ReadSignal<ShareEntry>) -> AnyElement {
    let share = entry.get_untracked();
    let share_id = share.id;
    let name = if share.name.is_empty() {
        share.path.clone()
    } else {
        share.name.clone()
    };
    let recipient = share
        .recipient
        .clone()
        .unwrap_or_else(|| "Unknown recipient".to_string());
    let kind_label = if share.kind == "group" {
        "Group"
    } else {
        "User"
    };
    let permission = share.permission.clone();
    let next_permission = if permission == "write" {
        "read"
    } else {
        "write"
    };
    let toggle_label = if permission == "write" {
        "Make read-only"
    } else {
        "Allow edit"
    };
    let meta = format!(
        "{recipient} · {kind_label} · {} · shared {}",
        share_permission_label(&permission, false),
        relative_time(Some(share.created_at))
    );
    let name_for_permission = name.clone();
    let name_for_revoke = name.clone();
    let missing = share.missing;
    let encrypted = share.encrypted;
    let disabled = move || shared_ui().with(|state| state.busy) || missing;
    card()
        .p(px(space::MD))
        .child(
            view()
                .flex_row()
                .items_center()
                .gap(px(space::MD))
                .child(icon(Icon::Users, 18.0).text_color(MUTED))
                .child(
                    view()
                        .flex_col()
                        .flex_1()
                        .min_w(px(0.0))
                        .gap(px(2.0))
                        .child(
                            view()
                                .flex_row()
                                .items_center()
                                .gap(px(space::SM))
                                .child(
                                    text(name)
                                        .text_size(px(type_size::BODY))
                                        .font_weight(FontWeight::MEDIUM)
                                        .text_color(FG)
                                        .number_of_lines(1),
                                )
                                .when(missing, |v| v.child(badge("Missing", Tone::Danger)))
                                .when(encrypted, |v| v.child(badge("Encrypted", Tone::Accent))),
                        )
                        .child(
                            text(format!("{} · {}", share.path, meta))
                                .text_size(px(type_size::SMALL))
                                .text_color(MUTED)
                                .number_of_lines(1),
                        ),
                )
                .child(button(
                    toggle_label,
                    ButtonKind::Secondary,
                    disabled,
                    move || {
                        update_share_permission(
                            share_id,
                            next_permission.to_string(),
                            name_for_permission.clone(),
                        )
                    },
                ))
                .child(button_icon(
                    Icon::Trash,
                    "Revoke",
                    ButtonKind::Danger,
                    disabled,
                    move || revoke_owned_share(share_id, name_for_revoke.clone(), false),
                )),
        )
        .into_element()
}

fn link_share_row(entry: ReadSignal<ShareEntry>) -> AnyElement {
    let share = entry.get_untracked();
    let share_id = share.id;
    let name = if share.name.is_empty() {
        share.path.clone()
    } else {
        share.name.clone()
    };
    let upload_only = share.upload_only;
    let encrypted = share.encrypted;
    let missing = share.missing;
    let expired = share_is_expired(share.expires_at);
    let mut meta_parts = vec![
        share_permission_label(&share.permission, upload_only).to_string(),
        share_expiry_label(share.expires_at),
    ];
    if upload_only {
        meta_parts.push(format!(
            "{} of {} files",
            share.uploaded_files,
            share.max_files.unwrap_or(20)
        ));
        if let Some(max_bytes) = share.max_bytes {
            meta_parts.push(format!(
                "{} of {}",
                format_size(share.uploaded_bytes.max(0) as u64),
                format_size(max_bytes.max(0) as u64)
            ));
        }
    }
    meta_parts.push(format!("created {}", relative_time(Some(share.created_at))));
    let meta = meta_parts.join(" · ");
    let name_for_revoke = name.clone();
    let busy = move || shared_ui().with(|state| state.busy);
    let copy_disabled = move || busy() || missing || expired;
    let revoke_disabled = move || busy();
    card()
        .p(px(space::MD))
        .child(
            view()
                .flex_row()
                .items_center()
                .gap(px(space::MD))
                .child(icon(Icon::Share, 18.0).text_color(MUTED))
                .child(
                    view()
                        .flex_col()
                        .flex_1()
                        .min_w(px(0.0))
                        .gap(px(2.0))
                        .child(
                            view()
                                .flex_row()
                                .items_center()
                                .gap(px(space::SM))
                                .child(
                                    text(name)
                                        .text_size(px(type_size::BODY))
                                        .font_weight(FontWeight::MEDIUM)
                                        .text_color(FG)
                                        .number_of_lines(1),
                                )
                                .when(missing, |v| v.child(badge("Missing", Tone::Danger)))
                                .when(expired, |v| v.child(badge("Expired", Tone::Danger)))
                                .when(encrypted, |v| v.child(badge("Encrypted", Tone::Accent)))
                                .when(upload_only, |v| v.child(badge("File request", Tone::Warn))),
                        )
                        .child(
                            text(format!("{} · {}", share.path, meta))
                                .text_size(px(type_size::SMALL))
                                .text_color(MUTED)
                                .number_of_lines(1),
                        )
                        .when(encrypted, |v| {
                            v.child(
                                text("Encrypted link key fragments are rebuilt locally when you copy the link.")
                                    .text_size(px(type_size::MICRO))
                                    .text_color(FAINT),
                            )
                        }),
                )
                .child(button_icon(
                    Icon::Share,
                    "Copy link",
                    ButtonKind::Secondary,
                    copy_disabled,
                    move || copy_public_link(share_id),
                ))
                .child(button_icon(
                    Icon::Settings,
                    "Link settings",
                    ButtonKind::Secondary,
                    revoke_disabled,
                    move || open_link_settings(share_id),
                ))
                .child(button_icon(
                    Icon::Trash,
                    "Revoke",
                    ButtonKind::Danger,
                    revoke_disabled,
                    move || revoke_owned_share(share_id, name_for_revoke.clone(), true),
                )),
        )
        .into_element()
}

fn shared_list(
    tab: &'static str,
    owned: Vec<ShareEntry>,
    received: Vec<ReceivedMount>,
) -> AnyElement {
    match tab {
        "received" => {
            if received.is_empty() {
                return view()
                    .flex_1()
                    .items_center()
                    .justify_center()
                    .p(px(space::XXL))
                    .child(view().w_full().max_w(px(620.0)).child(empty_state(
                        Icon::Shared,
                        "Nothing shared with you",
                        "Shares others send to you will appear here, ready to open.",
                        None::<AnyElement>,
                    )))
                    .into_element();
            }
            scroll()
                .flex_1()
                .child(
                    view()
                        .w_full()
                        .max_w(px(880.0))
                        .self_center()
                        .px(px(space::XXL))
                        .py(px(space::LG))
                        .flex_col()
                        .gap(px(space::SM))
                        .child(each(
                            move || {
                                shared_ui().with(|state| state.received.clone().unwrap_or_default())
                            },
                            |mount| {
                                (
                                    mount.share_id,
                                    mount.owner.clone(),
                                    mount.name.clone(),
                                    mount.permission.clone(),
                                    mount.kind.clone(),
                                    mount.encrypted,
                                    mount.size,
                                    mount.modified_at,
                                )
                            },
                            |mount, _| received_mount_row(mount),
                        )),
                )
                .into_element()
        }
        "shared" => {
            let shared: Vec<ShareEntry> =
                owned.into_iter().filter(|share| !share.is_link()).collect();
            if shared.is_empty() {
                return view()
                    .flex_1()
                    .items_center()
                    .justify_center()
                    .p(px(space::XXL))
                    .child(view().w_full().max_w(px(620.0)).child(empty_state(
                        Icon::Shared,
                        "No shared files or folders yet",
                        "Share a file or folder with a person or group to see it here.",
                        None::<AnyElement>,
                    )))
                    .into_element();
            }
            scroll()
                .flex_1()
                .child(
                    view()
                        .w_full()
                        .max_w(px(880.0))
                        .self_center()
                        .px(px(space::XXL))
                        .py(px(space::LG))
                        .flex_col()
                        .gap(px(space::SM))
                        .child(each(
                            move || {
                                shared_ui().with(|state| {
                                    state
                                        .owned
                                        .clone()
                                        .unwrap_or_default()
                                        .into_iter()
                                        .filter(|share| !share.is_link())
                                        .collect::<Vec<ShareEntry>>()
                                })
                            },
                            |share| {
                                (
                                    share.id,
                                    share.kind.clone(),
                                    share.permission.clone(),
                                    share.recipient.clone(),
                                    share.name.clone(),
                                    share.path.clone(),
                                    share.missing,
                                    share.encrypted,
                                )
                            },
                            |share, _| owned_share_row(share),
                        )),
                )
                .into_element()
        }
        _ => {
            let links: Vec<ShareEntry> = owned.into_iter().filter(ShareEntry::is_link).collect();
            if links.is_empty() {
                return view()
                    .flex_1()
                    .items_center()
                    .justify_center()
                    .p(px(space::XXL))
                    .child(view().w_full().max_w(px(620.0)).child(empty_state(
                        Icon::Share,
                        "No public links yet",
                        "Create a link from a file or folder to share it outside your account.",
                        None::<AnyElement>,
                    )))
                    .into_element();
            }
            scroll()
                .flex_1()
                .child(
                    view()
                        .w_full()
                        .max_w(px(880.0))
                        .self_center()
                        .px(px(space::XXL))
                        .py(px(space::LG))
                        .flex_col()
                        .gap(px(space::SM))
                        .child(each(
                            move || {
                                shared_ui().with(|state| {
                                    state
                                        .owned
                                        .clone()
                                        .unwrap_or_default()
                                        .into_iter()
                                        .filter(ShareEntry::is_link)
                                        .collect::<Vec<ShareEntry>>()
                                })
                            },
                            |share| {
                                (
                                    share.id,
                                    share.permission.clone(),
                                    share.name.clone(),
                                    share.path.clone(),
                                    share.missing,
                                    share.encrypted,
                                    share.upload_only,
                                    share.uploaded_files,
                                    share.uploaded_bytes,
                                    share.expires_at,
                                )
                            },
                            |share, _| link_share_row(share),
                        )),
                )
                .into_element()
        }
    }
}

fn shared_body(tab: Signal<&'static str>) -> AnyElement {
    let snapshot = shared_ui().get();
    if snapshot.loading && snapshot.owned.is_none() && snapshot.received.is_none() {
        return view()
            .flex_1()
            .items_center()
            .justify_center()
            .p(px(space::XXL))
            .child(
                view()
                    .flex_col()
                    .items_center()
                    .gap(px(space::SM))
                    .child(skeleton(240.0, 14.0))
                    .child(skeleton(320.0, 12.0))
                    .child(
                        text("Loading shares…")
                            .text_size(px(type_size::SMALL))
                            .text_color(MUTED),
                    ),
            )
            .into_element();
    }
    if let Some(error) = snapshot.error.clone() {
        return view()
            .flex_1()
            .items_center()
            .justify_center()
            .p(px(space::XXL))
            .child(view().w_full().max_w(px(620.0)).child(empty_state(
                Icon::Alert,
                "Could not load shares",
                error,
                Some(button_icon(
                    Icon::Refresh,
                    "Try again",
                    ButtonKind::Primary,
                    false,
                    shared_reload,
                )),
            )))
            .into_element();
    }
    let owned = snapshot.owned.unwrap_or_default();
    let received = snapshot.received.unwrap_or_default();
    shared_list(tab.get(), owned, received)
}

fn shared_workspace() -> impl IntoElement {
    let tab = signal("received");
    view()
        .flex_col()
        .flex_1()
        .h_full()
        .min_h(px(0.0))
        .child(
            view()
                .h(px(46.0))
                .px(px(space::LG))
                .flex_row()
                .items_center()
                .gap(px(space::SM))
                .border_b_1()
                .border_b_color(BORDER)
                .bg(BACKGROUND)
                .child(icon(Icon::Shared, 16.0).text_color(MUTED))
                .child(segmented(
                    &[
                        ("received", "Received"),
                        ("shared", "Shared by me"),
                        ("links", "Public links"),
                    ],
                    tab,
                ))
                .child(view().flex_1())
                .child(
                    text(move || share_counts_text(&shared_ui().get()))
                        .text_size(px(type_size::SMALL))
                        .text_color(MUTED)
                        .number_of_lines(1),
                )
                .child(icon_button(
                    Icon::Refresh,
                    "Refresh shares",
                    ButtonKind::Ghost,
                    move || shared_ui().with(|state| state.loading),
                    shared_reload,
                )),
        )
        .child(
            view()
                .flex_col()
                .flex_1()
                .min_h(px(0.0))
                .child(dynamic(move || shared_body(tab))),
        )
}

fn shared_screen() -> AnyElement {
    let state = shared_ui();
    effect(move || match current_files_account() {
        Some((server, username)) => {
            let snapshot = state.get_untracked();
            if snapshot.server != server || snapshot.username != username {
                open_shared_account(server, username);
            } else if !snapshot.loading
                && snapshot.owned.is_none()
                && snapshot.received.is_none()
                && snapshot.error.is_none()
            {
                shared_reload();
            }
        }
        None => {
            if state.get_untracked() != SharedUiState::default() {
                state.set(SharedUiState::default());
            }
        }
    });
    view()
        .flex_col()
        .flex_1()
        .h_full()
        .min_h(px(0.0))
        .child(when(
            move || store::settings().with(|settings| settings.accounts.is_empty()),
            || {
                view()
                    .flex_1()
                    .h_full()
                    .items_center()
                    .justify_center()
                    .p(px(space::XXL))
                    .child(view().w_full().max_w(px(560.0)).child(empty_state(
                        Icon::Shared,
                        "Connect your Kolimi server",
                        "Add an account in Accounts & Sync to view shares natively.",
                        Some(button_icon(
                            Icon::Key,
                            "Open Accounts & Sync",
                            ButtonKind::Primary,
                            false,
                            || navigate(Section::Settings),
                        )),
                    )))
            },
        ))
        .child(when(
            move || !store::settings().with(|settings| settings.accounts.is_empty()),
            shared_workspace,
        ))
        .into_element()
}

fn search_ui() -> Signal<SearchUiState> {
    global::<SearchUiState>()
}

fn next_search_job() -> u64 {
    static NEXT: AtomicU64 = AtomicU64::new(1);
    NEXT.fetch_add(1, Ordering::Relaxed)
}

fn clear_search() {
    global::<SearchJob>().set(SearchJob(next_search_job()));
    search_ui().update(|state| {
        state.query.clear();
        state.submitted = None;
        state.loading = false;
        state.error = None;
        state.results = None;
    });
}

fn submit_search() {
    let state = search_ui();
    let current = state.get_untracked();
    if current.server.is_empty() || current.username.is_empty() {
        return;
    }
    let query = current.query.trim().to_string();
    if query.is_empty() {
        clear_search();
        return;
    }
    let job = next_search_job();
    global::<SearchJob>().set(SearchJob(job));
    state.update(|state| {
        state.submitted = Some(query.clone());
        state.loading = true;
        state.error = None;
    });
    let server = current.server.clone();
    let username = current.username.clone();
    spawn_detached(async move {
        let result = async {
            let client = store::api_client_for(server, username).await?;
            client
                .search(&query, 50)
                .await
                .map(|response| response.results)
                .map_err(|error| error.to_string())
        }
        .await;
        if global::<SearchJob>().get_untracked().0 != job {
            return;
        }
        search_ui().update(|state| {
            state.loading = false;
            match result {
                Ok(hits) => {
                    state.results = Some(hits);
                    state.error = None;
                }
                Err(error) => {
                    state.results = None;
                    state.error = Some(error);
                }
            }
        });
    });
}

fn open_search_hit(hit: &SearchHit) {
    let search = search_ui().get_untracked();
    if search.server.is_empty() || search.username.is_empty() {
        return;
    }
    let same_account =
        files_ui().with(|files| files.server == search.server && files.username == search.username);
    navigate(Section::Files);
    if !same_account {
        open_files_account(search.server.clone(), search.username.clone());
    }
    if hit.is_dir {
        global::<PendingSelection>().set(PendingSelection(None));
        load_files_path(hit.path.clone(), true);
    } else {
        global::<PendingSelection>().set(PendingSelection(Some(hit.path.clone())));
        load_files_path(parent_path(&hit.path), true);
    }
}

fn highlight_ranges(content: &str, query: &str) -> Vec<(usize, usize)> {
    let terms: Vec<Vec<char>> = query
        .split_whitespace()
        .map(|term| term.to_lowercase().chars().collect::<Vec<char>>())
        .filter(|term| !term.is_empty())
        .collect();
    if terms.is_empty() || content.is_empty() {
        return Vec::new();
    }
    let chars: Vec<(usize, char)> = content
        .char_indices()
        .map(|(index, ch)| (index, ch.to_lowercase().next().unwrap_or(ch)))
        .collect();
    let mut ranges: Vec<(usize, usize)> = Vec::new();
    for term in &terms {
        if term.len() > chars.len() {
            continue;
        }
        for start in 0..=(chars.len() - term.len()) {
            let matched = term
                .iter()
                .enumerate()
                .all(|(offset, ch)| chars[start + offset].1 == *ch);
            if matched {
                let byte_start = chars[start].0;
                let byte_end = chars
                    .get(start + term.len())
                    .map_or(content.len(), |(index, _)| *index);
                ranges.push((byte_start, byte_end));
            }
        }
    }
    ranges.sort_unstable();
    let mut merged: Vec<(usize, usize)> = Vec::new();
    for (start, end) in ranges {
        if let Some(last) = merged.last_mut()
            && start <= last.1
        {
            last.1 = last.1.max(end);
        } else {
            merged.push((start, end));
        }
    }
    merged
}

fn highlight_span(
    part: &str,
    size: f32,
    color: AdaptiveColor,
    weight: FontWeight,
    highlighted: bool,
) -> AnyElement {
    let span = text(part.to_string()).text_size(px(size)).text_color(color);
    if highlighted {
        span.font_weight(FontWeight::BOLD)
            .text_color(ACCENT)
            .into_element()
    } else {
        span.font_weight(weight).into_element()
    }
}

fn highlighted_spans(
    content: &str,
    query: &str,
    size: f32,
    color: AdaptiveColor,
    weight: FontWeight,
) -> Vec<AnyElement> {
    let ranges = highlight_ranges(content, query);
    if ranges.is_empty() {
        return vec![highlight_span(content, size, color, weight, false)];
    }
    let mut spans = Vec::new();
    let mut cursor = 0;
    for (start, end) in ranges {
        if start > cursor {
            spans.push(highlight_span(
                &content[cursor..start],
                size,
                color,
                weight,
                false,
            ));
        }
        if end > start {
            spans.push(highlight_span(
                &content[start..end],
                size,
                color,
                weight,
                true,
            ));
        }
        cursor = end;
    }
    if cursor < content.len() {
        spans.push(highlight_span(
            &content[cursor..],
            size,
            color,
            weight,
            false,
        ));
    }
    spans
}

fn search_hit_row(entry: ReadSignal<SearchHit>) -> AnyElement {
    let initial = entry.get_untracked();
    let is_dir = initial.is_dir;
    let glyph = if is_dir { Icon::Folder } else { Icon::File };
    let meta = if is_dir {
        "Folder".to_string()
    } else {
        format!(
            "{} · {}",
            format_size(initial.size),
            relative_time(Some(initial.modified_at))
        )
    };
    let open_hit = initial;
    base_button()
        .on_press(move || open_search_hit(&open_hit))
        .w_full()
        .px(px(space::MD))
        .py(px(space::MD))
        .flex_row()
        .items_center()
        .gap(px(space::MD))
        .rounded(px(radius::CONTROL))
        .border_1()
        .border_color(BORDER)
        .bg(SURFACE)
        .hover(|s| s.bg(SURFACE_2))
        .focus_visible(|s| {
            s.outline(px(2.0))
                .outline_color(ACCENT)
                .outline_offset(px(-2.0))
        })
        .child(
            view()
                .size(px(30.0))
                .flex_none()
                .items_center()
                .justify_center()
                .rounded(px(radius::SMALL))
                .bg(SURFACE_2)
                .child(icon(glyph, 16.0).text_color(if is_dir { ACCENT } else { MUTED })),
        )
        .child(
            view()
                .flex_col()
                .flex_1()
                .min_w(px(0.0))
                .gap(px(3.0))
                .child(dynamic(move || {
                    let hit = entry.get();
                    let query =
                        search_ui().with(|state| state.submitted.clone().unwrap_or_default());
                    text("")
                        .number_of_lines(2)
                        .children(highlighted_spans(
                            &hit.name,
                            &query,
                            type_size::BODY,
                            FG,
                            FontWeight::MEDIUM,
                        ))
                        .into_element()
                }))
                .child(
                    text(move || entry.get().path)
                        .text_size(px(type_size::MICRO))
                        .text_color(MUTED)
                        .number_of_lines(1),
                )
                .child(when(
                    move || !entry.get().snippet.trim().is_empty(),
                    move || {
                        dynamic(move || {
                            let hit = entry.get();
                            let query = search_ui()
                                .with(|state| state.submitted.clone().unwrap_or_default());
                            text("")
                                .number_of_lines(2)
                                .children(highlighted_spans(
                                    &hit.snippet,
                                    &query,
                                    type_size::SMALL,
                                    MUTED,
                                    FontWeight::NORMAL,
                                ))
                                .into_element()
                        })
                    },
                )),
        )
        .child(
            text(meta)
                .flex_none()
                .text_size(px(type_size::MICRO))
                .text_color(MUTED),
        )
        .child(icon(Icon::ChevronRight, 14.0).text_color(FAINT))
        .into_element()
}

fn search_content() -> AnyElement {
    let state = search_ui();
    let snapshot = state.get();
    if snapshot.loading {
        return view()
            .flex_1()
            .h_full()
            .items_center()
            .justify_center()
            .p(px(space::XXL))
            .child(
                view()
                    .flex_col()
                    .items_center()
                    .gap(px(space::SM))
                    .child(skeleton(220.0, 14.0))
                    .child(skeleton(300.0, 12.0))
                    .child(
                        text("Searching…")
                            .text_size(px(type_size::SMALL))
                            .text_color(MUTED),
                    ),
            )
            .into_element();
    }
    if let Some(error) = snapshot.error.clone() {
        return view()
            .flex_1()
            .h_full()
            .items_center()
            .justify_center()
            .p(px(space::XXL))
            .child(view().w_full().max_w(px(620.0)).child(empty_state(
                Icon::Alert,
                "Search failed",
                error,
                Some(button_icon(
                    Icon::Refresh,
                    "Try again",
                    ButtonKind::Primary,
                    false,
                    submit_search,
                )),
            )))
            .into_element();
    }
    let Some(results) = snapshot.results else {
        return view()
            .flex_1()
            .h_full()
            .items_center()
            .justify_center()
            .p(px(space::XXL))
            .child(view().w_full().max_w(px(620.0)).child(empty_state(
                Icon::Search,
                "Search your files",
                "Find files by name or content. Type a query and press Enter.",
                None::<AnyElement>,
            )))
            .into_element();
    };
    if results.is_empty() {
        let submitted = snapshot.submitted.unwrap_or_default();
        return view()
            .flex_1()
            .h_full()
            .items_center()
            .justify_center()
            .p(px(space::XXL))
            .child(view().w_full().max_w(px(620.0)).child(empty_state(
                Icon::Search,
                "No matches",
                format!("No files matched “{submitted}”. Try different words or a shorter query."),
                None::<AnyElement>,
            )))
            .into_element();
    }
    let submitted = snapshot.submitted.unwrap_or_default();
    let count = results.len();
    scroll()
        .flex_1()
        .child(
            view()
                .w_full()
                .max_w(px(860.0))
                .self_center()
                .px(px(space::XXL))
                .py(px(space::XL))
                .flex_col()
                .gap(px(space::SM))
                .child(
                    text(format!(
                        "{count} result{} for “{submitted}”",
                        if count == 1 { "" } else { "s" }
                    ))
                    .text_size(px(type_size::SMALL))
                    .text_color(MUTED),
                )
                .child(each(
                    move || search_ui().with(|state| state.results.clone().unwrap_or_default()),
                    |hit| hit.path.clone(),
                    |hit, _| search_hit_row(hit),
                )),
        )
        .into_element()
}

fn search_workspace() -> impl IntoElement {
    view()
        .flex_col()
        .flex_1()
        .h_full()
        .min_h(px(0.0))
        .child(
            view()
                .h(px(46.0))
                .px(px(space::LG))
                .flex_row()
                .items_center()
                .gap(px(space::SM))
                .border_b_1()
                .border_b_color(BORDER)
                .bg(BACKGROUND)
                .child(
                    view()
                        .flex_1()
                        .max_w(px(640.0))
                        .h(px(34.0))
                        .px(px(10.0))
                        .flex_row()
                        .items_center()
                        .gap(px(space::SM))
                        .rounded(px(radius::CONTROL))
                        .border_1()
                        .border_color(BORDER_STRONG)
                        .bg(SURFACE)
                        .child(icon(Icon::Search, 15.0).text_color(FAINT))
                        .child(
                            base_input()
                                .value(move || search_ui().with(|state| state.query.clone()))
                                .on_change(move |text: &str| {
                                    search_ui().update(|state| state.query = text.to_owned());
                                })
                                .spell_check(false)
                                .auto_correct(false)
                                .on_submit(move |_: &str| submit_search())
                                .placeholder("Search filenames and file contents…")
                                .placeholder_color(move || color(FAINT))
                                .caret_color(move || color(ACCENT))
                                .selection_color(move || color(ACCENT).opacity(0.28))
                                .auto_focus(true)
                                .flex_1()
                                .text_size(px(type_size::BODY))
                                .text_color(FG)
                                .bg(transparent_black())
                                .border_none(),
                        ),
                )
                .child(button_icon(
                    Icon::Search,
                    "Search",
                    ButtonKind::Primary,
                    move || {
                        search_ui().with(|state| state.loading || state.query.trim().is_empty())
                    },
                    submit_search,
                ))
                .child(icon_button(
                    Icon::Close,
                    "Clear search",
                    ButtonKind::Ghost,
                    move || {
                        search_ui().with(|state| {
                            state.query.is_empty()
                                && state.results.is_none()
                                && state.error.is_none()
                        })
                    },
                    clear_search,
                )),
        )
        .child(dynamic(search_content))
}

fn search_screen() -> AnyElement {
    let state = search_ui();
    effect(move || match current_files_account() {
        Some((server, username)) => {
            let snapshot = state.get_untracked();
            if snapshot.server != server || snapshot.username != username {
                global::<SearchJob>().set(SearchJob(next_search_job()));
                state.set(SearchUiState {
                    server,
                    username,
                    ..Default::default()
                });
            }
        }
        None => {
            if state.get_untracked() != SearchUiState::default() {
                global::<SearchJob>().set(SearchJob(next_search_job()));
                state.set(SearchUiState::default());
            }
        }
    });
    view()
        .flex_col()
        .flex_1()
        .h_full()
        .min_h(px(0.0))
        .child(when(
            move || store::settings().with(|settings| settings.accounts.is_empty()),
            || {
                view()
                    .flex_1()
                    .h_full()
                    .items_center()
                    .justify_center()
                    .p(px(space::XXL))
                    .child(view().w_full().max_w(px(560.0)).child(empty_state(
                        Icon::Search,
                        "Connect your Kolimi server",
                        "Add an account in Accounts & Sync to search files natively.",
                        Some(button_icon(
                            Icon::Key,
                            "Open Accounts & Sync",
                            ButtonKind::Primary,
                            false,
                            || navigate(Section::Settings),
                        )),
                    )))
            },
        ))
        .child(when(
            move || !store::settings().with(|settings| settings.accounts.is_empty()),
            search_workspace,
        ))
        .into_element()
}

fn recent_screen() -> AnyElement {
    view()
        .flex_col()
        .flex_1()
        .h_full()
        .min_h(px(0.0))
        .child(when(
            move || store::settings().with(|settings| settings.accounts.is_empty()),
            || {
                view()
                    .flex_1()
                    .h_full()
                    .items_center()
                    .justify_center()
                    .p(px(space::XXL))
                    .child(view().w_full().max_w(px(560.0)).child(empty_state(
                        Icon::Recent,
                        "Connect your Kolimi server",
                        "Add an account in Accounts & Sync to track uploads, downloads and file changes here.",
                        Some(button_icon(
                            Icon::Key,
                            "Open Accounts & Sync",
                            ButtonKind::Primary,
                            false,
                            || navigate(Section::Settings),
                        )),
                    )))
            },
        ))
        .child(when(
            move || !store::settings().with(|settings| settings.accounts.is_empty()),
            recent_workspace,
        ))
        .into_element()
}

fn recent_workspace() -> impl IntoElement {
    view()
        .flex_col()
        .flex_1()
        .h_full()
        .min_h(px(0.0))
        .child(
            view()
                .h(px(46.0))
                .px(px(space::LG))
                .flex_row()
                .items_center()
                .gap(px(space::SM))
                .border_b_1()
                .border_b_color(BORDER)
                .bg(BACKGROUND)
                .child(icon(Icon::Recent, 16.0).text_color(MUTED))
                .child(
                    text(move || {
                        let count = store::activity_log().with(|log| log.entries.len());
                        format!("{count} event{}", if count == 1 { "" } else { "s" })
                    })
                    .text_size(px(type_size::SMALL))
                    .font_weight(FontWeight::SEMIBOLD)
                    .text_color(FG),
                )
                .child(
                    text("Stored locally on this device")
                        .text_size(px(type_size::SMALL))
                        .text_color(MUTED),
                )
                .child(view().flex_1())
                .child(button_icon(
                    Icon::Trash,
                    "Clear activity",
                    ButtonKind::Ghost,
                    move || store::activity_log().with(|log| log.entries.is_empty()),
                    clear_recent_activity,
                )),
        )
        .child(dynamic(recent_content))
        .into_element()
}

fn clear_recent_activity() {
    if store::activity_log().with(|log| log.entries.is_empty()) {
        return;
    }
    let answer = alert_dialog()
        .title("Clear recent activity?")
        .description(
            "This only clears the local history on this device. Your files and shares are unchanged.",
        )
        .cancel("cancel", "Cancel")
        .destructive("clear", "Clear")
        .show();
    spawn_detached(async move {
        if answer
            .await
            .is_ok_and(|answer| answer.action.as_deref() == Some("clear"))
        {
            store::clear_activity();
            store::okay("Activity cleared");
        }
    });
}

fn activity_glyph(kind: ActivityKind) -> Icon {
    match kind {
        ActivityKind::Uploaded => Icon::Upload,
        ActivityKind::Downloaded => Icon::Download,
        ActivityKind::FolderCreated => Icon::Folder,
        ActivityKind::Renamed => Icon::File,
        ActivityKind::Moved => Icon::Move,
        ActivityKind::Copied => Icon::Copy,
        ActivityKind::Trashed | ActivityKind::Deleted => Icon::Trash,
        ActivityKind::Restored => Icon::Refresh,
        ActivityKind::Shared | ActivityKind::LinkCreated | ActivityKind::LinkUpdated => Icon::Share,
        ActivityKind::VersionRestored => Icon::Recent,
    }
}

fn activity_tone(kind: ActivityKind) -> Tone {
    match kind {
        ActivityKind::Uploaded
        | ActivityKind::Downloaded
        | ActivityKind::FolderCreated
        | ActivityKind::Renamed
        | ActivityKind::Moved
        | ActivityKind::Copied => Tone::Accent,
        ActivityKind::Trashed | ActivityKind::Deleted => Tone::Danger,
        ActivityKind::Restored
        | ActivityKind::Shared
        | ActivityKind::LinkCreated
        | ActivityKind::LinkUpdated => Tone::Ok,
        ActivityKind::VersionRestored => Tone::Warn,
    }
}

fn activity_detail_line(entry: &ActivityEntry) -> String {
    let mut parts = vec![entry.kind.label().to_string()];
    if !entry.detail.is_empty() {
        parts.push(entry.detail.clone());
    }
    if !entry.path.is_empty() {
        parts.push(entry.path.clone());
    }
    parts.join(" · ")
}

fn open_activity_entry(entry: &ActivityEntry) {
    let account_exists = store::settings().with(|settings| {
        settings
            .accounts
            .iter()
            .any(|account| account.server == entry.server && account.username == entry.username)
    });
    if !account_exists {
        store::error("This account is no longer connected");
        return;
    }
    if entry.path.is_empty() {
        store::error("No file path was recorded for this activity");
        return;
    }
    let same_account =
        files_ui().with(|files| files.server == entry.server && files.username == entry.username);
    navigate(Section::Files);
    if !same_account {
        open_files_account(entry.server.clone(), entry.username.clone());
    }
    if entry.kind.opens_parent() {
        global::<PendingSelection>().set(PendingSelection(None));
        load_files_path(parent_path(&entry.path), true);
    } else if entry.is_dir {
        global::<PendingSelection>().set(PendingSelection(None));
        load_files_path(entry.path.clone(), true);
    } else {
        global::<PendingSelection>().set(PendingSelection(Some(entry.path.clone())));
        load_files_path(parent_path(&entry.path), true);
    }
}

fn activity_row(entry: ReadSignal<ActivityEntry>) -> AnyElement {
    let initial = entry.get_untracked();
    let open_entry = initial.clone();
    let glyph = activity_glyph(initial.kind);
    let tone = activity_tone(initial.kind);
    let account = if initial.username.is_empty() {
        initial.server.clone()
    } else if initial.server.is_empty() {
        initial.username.clone()
    } else {
        format!("{} @ {}", initial.username, initial.server)
    };
    base_button()
        .on_press(move || open_activity_entry(&open_entry))
        .w_full()
        .px(px(space::MD))
        .py(px(space::MD))
        .flex_row()
        .items_center()
        .gap(px(space::MD))
        .rounded(px(radius::CONTROL))
        .border_1()
        .border_color(BORDER)
        .bg(SURFACE)
        .hover(|s| s.bg(SURFACE_2))
        .focus_visible(|s| {
            s.outline(px(2.0))
                .outline_color(ACCENT)
                .outline_offset(px(-2.0))
        })
        .child(
            view()
                .size(px(32.0))
                .flex_none()
                .items_center()
                .justify_center()
                .rounded(px(radius::SMALL))
                .bg(tone.tint())
                .child(icon(glyph, 16.0).text_color(tone.color())),
        )
        .child(
            view()
                .flex_col()
                .flex_1()
                .min_w(px(0.0))
                .gap(px(2.0))
                .child(
                    text(move || entry.get().name)
                        .text_size(px(type_size::BODY))
                        .font_weight(FontWeight::MEDIUM)
                        .text_color(FG)
                        .number_of_lines(1),
                )
                .child(
                    text(activity_detail_line(&initial))
                        .text_size(px(type_size::SMALL))
                        .text_color(MUTED)
                        .number_of_lines(1),
                )
                .child(
                    text(account)
                        .text_size(px(type_size::MICRO))
                        .text_color(FAINT)
                        .number_of_lines(1),
                ),
        )
        .child(
            view()
                .flex_none()
                .items_end()
                .gap(px(2.0))
                .child(
                    text(relative_time(Some(initial.at)))
                        .text_size(px(type_size::MICRO))
                        .text_color(MUTED),
                )
                .child(icon(Icon::ChevronRight, 14.0).text_color(FAINT)),
        )
        .into_element()
}

fn recent_content() -> AnyElement {
    let entries = store::activity_log().with(|log| log.entries.clone());
    if entries.is_empty() {
        return view()
            .flex_1()
            .h_full()
            .items_center()
            .justify_center()
            .p(px(space::XXL))
            .child(view().w_full().max_w(px(620.0)).child(empty_state(
                Icon::Recent,
                "No recent activity yet",
                "Uploads, downloads, shares and file changes will appear here as you work. Activity stays on this device.",
                Some(button_icon(
                    Icon::Files,
                    "Open Files",
                    ButtonKind::Primary,
                    false,
                    || navigate(Section::Files),
                )),
            )))
            .into_element();
    }
    scroll()
        .flex_1()
        .child(
            view()
                .w_full()
                .max_w(px(860.0))
                .self_center()
                .px(px(space::XXL))
                .py(px(space::XL))
                .flex_col()
                .gap(px(space::SM))
                .child(each(
                    move || store::activity_log().with(|log| log.entries.clone()),
                    |entry| entry.id,
                    |entry, _| activity_row(entry),
                )),
        )
        .into_element()
}

fn settings_screen() -> AnyElement {
    view()
        .flex_col()
        .flex_1()
        .h_full()
        .min_h(px(0.0))
        .child(accounts::body())
        .into_element()
}

fn upload_tray() -> AnyElement {
    when(
        move || !transfers().get().0.is_empty(),
        || {
            view()
                .flex_col()
                .gap(px(space::SM))
                .px(px(space::LG))
                .py(px(space::MD))
                .border_t_1()
                .border_t_color(BORDER)
                .bg(SURFACE)
                .child(
                    view()
                        .flex_row()
                        .items_center()
                        .justify_between()
                        .child(
                            view()
                                .flex_row()
                                .items_center()
                                .gap(px(space::SM))
                                .child(
                                    text("Transfers")
                                        .text_size(px(type_size::SMALL))
                                        .font_weight(FontWeight::SEMIBOLD)
                                        .text_color(FG),
                                )
                                .child(badge(
                                    move || transfer_badge_text(&transfers().get().0),
                                    Tone::Accent,
                                )),
                        )
                        .child(text_button("Clear", clear_transfers)),
                )
                .child(view().flex_col().gap(px(space::SM)).child(each(
                    move || transfers().get().0,
                    |entry| entry.id,
                    |entry, _| {
                        let item = entry.get_untracked();
                        let id = item.id;
                        let glyph = item.direction.icon();
                        when(
                            move || {
                                let item = entry.get();
                                item.status == TransferStatus::Done
                                    && item.direction == TransferDirection::Download
                            },
                            move || {
                                download_item(
                                    move || entry.get().name,
                                    move || entry.get().detail,
                                    move || {
                                        let Some(path) = entry.get().path else {
                                            return;
                                        };
                                        spawn_detached(async move {
                                            if let Err(error) = open_path(path).await {
                                                store::error(format!(
                                                    "Could not open file: {error}"
                                                ));
                                            }
                                        });
                                    },
                                    move || {
                                        let Some(path) = entry.get().path else {
                                            return;
                                        };
                                        spawn_detached(async move {
                                            if let Err(error) = reveal_path(path).await {
                                                store::error(format!(
                                                    "Could not show the file: {error}"
                                                ));
                                            }
                                        });
                                    },
                                    move || close_transfer(id),
                                )
                            },
                        )
                        .otherwise(move || {
                            transfer_item(
                                glyph,
                                move || entry.get().name,
                                move || entry.get().detail,
                                move || entry.get().progress,
                                move || entry.get().status.can_retry(),
                                "Retry transfer",
                                move || retry_transfer(id),
                                move || close_transfer(id),
                            )
                        })
                    },
                )))
        },
    )
    .into_element()
}

fn status_bar() -> impl IntoElement {
    view()
        .h(px(30.0))
        .flex_none()
        .px(px(space::MD))
        .flex_row()
        .items_center()
        .gap(px(space::SM))
        .border_t_1()
        .border_t_color(BORDER)
        .bg(BG_SOFT)
        .child(dot(move || status_tone(&store::current_status()), 8.0))
        .child(
            text(move || {
                let status = store::current_status();
                if status.detail.is_empty() {
                    status.title()
                } else {
                    format!("{} — {}", status.title(), status.detail)
                }
            })
            .text_size(px(type_size::MICRO))
            .text_color(MUTED)
            .number_of_lines(1),
        )
        .child(view().flex_1())
        .child(text_button(
            move || {
                if store::paused().get() {
                    "Resume"
                } else {
                    "Pause"
                }
            },
            || {
                let next = !store::paused().get_untracked();
                store::apply_pause(next);
                store::okay(if next {
                    "Syncing paused"
                } else {
                    "Syncing resumed"
                });
            },
        ))
        .child(text_button("Sync now", || {
            store::run_sync();
            store::okay("Sync started — see status");
        }))
}

fn status_tone(status: &crate::config::SyncStatus) -> Tone {
    match status.state.as_str() {
        "idle" => Tone::Ok,
        "syncing" | "paused" | "locked" | "conflict" => Tone::Warn,
        "error" => Tone::Danger,
        _ => Tone::Neutral,
    }
}

fn share_dialog() -> Signal<ShareDialogState> {
    global::<ShareDialogState>()
}

fn share_dialog_is_open() -> bool {
    share_dialog().get().open
}

fn close_share_dialog() {
    share_dialog().set(ShareDialogState::default());
}

fn open_share_dialog(entry: &BrowseEntry) {
    let files = files_ui().get_untracked();
    if files.server.is_empty() || files.username.is_empty() {
        store::error("Sign in to an account before sharing");
        return;
    }
    let encrypted = entry.encrypted
        || files
            .response
            .as_ref()
            .is_some_and(|response| response.encrypted);
    share_dialog().set(ShareDialogState {
        open: true,
        server: files.server,
        username: files.username,
        path: entry.path.clone(),
        name: entry.name.clone(),
        is_dir: entry.is_dir(),
        encrypted,
        kind: "link".to_string(),
        recipient: String::new(),
        permission: "read".to_string(),
        expiry: "30d".to_string(),
        password_protect: true,
        password: String::new(),
        busy: false,
        error: None,
        result: None,
    });
}

fn share_expiry_seconds(expiry: &str) -> i64 {
    match expiry {
        "1d" => 86_400,
        "7d" => 604_800,
        "30d" => 2_592_000,
        _ => 0,
    }
}

fn submit_share_dialog() {
    let state = share_dialog().get_untracked();
    if !state.open || state.busy || state.result.is_some() {
        return;
    }
    let kind = state.kind.clone();
    let recipient = state.recipient.trim().to_string();
    if kind != "link" && recipient.is_empty() {
        share_dialog().update(|dialog| {
            dialog.error = Some(match kind.as_str() {
                "group" => "Enter a group name".to_string(),
                _ => "Enter a username".to_string(),
            })
        });
        return;
    }
    if kind == "link" && state.permission == "write" && !state.is_dir {
        share_dialog().update(|dialog| {
            dialog.error = Some("Upload-only links can only target a folder".to_string())
        });
        return;
    }
    if kind == "link" && state.password_protect {
        let password = state.password.trim();
        if !password.is_empty() && password.chars().count() < 10 {
            share_dialog().update(|dialog| {
                dialog.error = Some("Link password must be at least 10 characters".to_string())
            });
            return;
        }
    }
    if kind == "link" && state.encrypted && state.is_dir {
        share_dialog().update(|dialog| {
            dialog.error = Some("Encrypted folder public links are not supported yet".to_string())
        });
        return;
    }
    let password = if kind == "link" {
        if state.password_protect {
            if state.password.trim().is_empty() {
                None
            } else {
                Some(state.password.clone())
            }
        } else {
            Some(String::new())
        }
    } else {
        None
    };
    let share_name = state.name.clone();
    let share_path = state.path.clone();
    let share_is_dir = state.is_dir;
    let share_detail = if kind == "link" {
        String::new()
    } else {
        format!("with {}", recipient.trim())
    };
    let recipient_for_keys = if kind == "link" {
        String::new()
    } else {
        recipient.clone()
    };
    let request = api::NewShare {
        path: state.path.clone(),
        kind: kind.clone(),
        recipient: if kind == "link" {
            None
        } else {
            Some(recipient)
        },
        permission: Some(state.permission.clone()),
        password,
        expires_in_secs: (kind == "link").then(|| share_expiry_seconds(&state.expiry)),
    };
    let share_encrypted = state.encrypted;
    let kind_for_keys = kind.clone();
    share_dialog().update(|dialog| {
        dialog.busy = true;
        dialog.error = None;
    });
    let server = state.server.clone();
    let username = state.username.clone();
    let is_link = kind == "link";
    spawn_detached(async move {
        let result: Result<ShareEntry, String> = async {
            let mut fragment: Option<String> = None;
            if share_encrypted && kind_for_keys != "link" {
                store::prepare_encrypted_share(
                    server.clone(),
                    username.clone(),
                    share_path.clone(),
                    share_is_dir,
                    kind_for_keys.clone(),
                    recipient_for_keys,
                )
                .await?;
            } else if share_encrypted && kind_for_keys == "link" {
                if share_is_dir {
                    return Err("Encrypted folder public links are not supported yet".to_string());
                }
                fragment = Some(
                    store::encrypted_link_fragment(
                        server.clone(),
                        username.clone(),
                        share_path.clone(),
                        share_name.clone(),
                    )
                    .await?,
                );
            }
            let client = store::api_client_for(server.clone(), username.clone()).await?;
            let mut share = client
                .create_share(&request)
                .await
                .map_err(|error| error.to_string())?;
            if let Some(fragment) = fragment {
                let base = share
                    .url
                    .clone()
                    .or_else(|| share.token.as_ref().map(|token| format!("/s/{token}")))
                    .unwrap_or_default();
                share.url = Some(format!("{base}{fragment}"));
            }
            Ok(share)
        }
        .await;
        match result {
            Ok(share) => {
                share_dialog().update(|dialog| {
                    dialog.busy = false;
                    dialog.result = Some(share);
                });
                store::record_activity(
                    if is_link {
                        ActivityKind::LinkCreated
                    } else {
                        ActivityKind::Shared
                    },
                    &share_name,
                    &share_path,
                    share_detail,
                    share_is_dir,
                    &server,
                    &username,
                );
                shared_invalidate();
                if is_link {
                    store::okay("Public link created");
                } else {
                    store::okay("Share created");
                }
            }
            Err(error) => {
                share_dialog().update(|dialog| {
                    dialog.busy = false;
                    dialog.error = Some(error);
                });
            }
        }
    });
}

fn share_segment(
    label: &'static str,
    active: impl Fn() -> bool + 'static,
    disabled: bool,
    on_press: impl Fn() + 'static,
) -> impl IntoElement {
    let active = std::rc::Rc::new(active);
    let active_bg = active.clone();
    let active_text = active;
    base_button()
        .role(AccessibilityRole::Tab)
        .accessibility_label(label)
        .disabled(move || disabled)
        .on_press(on_press)
        .h(px(28.0))
        .px(px(10.0))
        .items_center()
        .justify_center()
        .rounded(px(radius::SMALL))
        .bg(move || if active_bg() { SURFACE } else { BG_SOFT })
        .disabled_style(|s| s.opacity(0.45))
        .focus_visible(|s| {
            s.outline(px(2.0))
                .outline_color(ACCENT)
                .outline_offset(px(1.0))
        })
        .child(
            text(label)
                .text_size(px(type_size::SMALL))
                .font_weight(FontWeight::MEDIUM)
                .text_color(move || if active_text() { FG } else { MUTED }),
        )
}

fn share_segment_group(children: Vec<AnyElement>) -> impl IntoElement {
    view()
        .flex_row()
        .items_center()
        .gap(px(2.0))
        .p(px(2.0))
        .rounded(px(radius::CONTROL))
        .border_1()
        .border_color(BORDER)
        .bg(BG_SOFT)
        .children(children)
}

fn share_kind_choices() -> impl IntoElement {
    let choices = ["link", "user", "group"]
        .into_iter()
        .map(|value| {
            let label = match value {
                "link" => "Public link",
                "user" => "Person",
                _ => "Group",
            };
            share_segment(
                label,
                move || share_dialog().with(|dialog| dialog.kind == value),
                false,
                move || {
                    share_dialog().update(|dialog| {
                        dialog.kind = value.to_string();
                        dialog.permission = "read".to_string();
                        dialog.error = None;
                    });
                },
            )
            .into_element()
        })
        .collect();
    share_segment_group(choices)
}

fn share_permission_choices() -> impl IntoElement {
    let choices = ["read", "write"]
        .into_iter()
        .map(|value| {
            let label = if value == "write" {
                "Can edit"
            } else {
                "Can view"
            };
            share_segment(
                label,
                move || share_dialog().with(|dialog| dialog.permission == value),
                false,
                move || {
                    share_dialog().update(|dialog| {
                        dialog.permission = value.to_string();
                        dialog.error = None;
                    });
                },
            )
            .into_element()
        })
        .collect();
    share_segment_group(choices)
}

fn link_permission_choices() -> impl IntoElement {
    let is_dir = share_dialog().with(|dialog| dialog.is_dir);
    let choices = ["read", "write"]
        .into_iter()
        .map(|value| {
            let label = if value == "write" {
                "Upload only"
            } else {
                "Can view"
            };
            share_segment(
                label,
                move || share_dialog().with(|dialog| dialog.permission == value),
                value == "write" && !is_dir,
                move || {
                    share_dialog().update(|dialog| {
                        dialog.permission = value.to_string();
                        dialog.error = None;
                    });
                },
            )
            .into_element()
        })
        .collect();
    share_segment_group(choices)
}

fn share_expiry_choices() -> impl IntoElement {
    let choices = ["1d", "7d", "30d", "never"]
        .into_iter()
        .map(|value| {
            let label = match value {
                "1d" => "1 day",
                "7d" => "7 days",
                "30d" => "30 days",
                _ => "Never",
            };
            share_segment(
                label,
                move || share_dialog().with(|dialog| dialog.expiry == value),
                false,
                move || {
                    share_dialog().update(|dialog| {
                        dialog.expiry = value.to_string();
                        dialog.error = None;
                    });
                },
            )
            .into_element()
        })
        .collect();
    share_segment_group(choices)
}

fn share_input(input: nsh_base::Input) -> nsh_base::Input {
    input
        .spell_check(false)
        .auto_correct(false)
        .placeholder_color(move || color(FAINT))
        .caret_color(move || color(ACCENT))
        .selection_color(move || color(ACCENT).opacity(0.28))
        .h(px(36.0))
        .px(px(11.0))
        .text_size(px(type_size::BODY))
        .text_color(FG)
        .bg(SURFACE)
        .rounded(px(radius::CONTROL))
        .border_1()
        .border_color(BORDER_STRONG)
        .focus(|s| {
            s.border_color(ACCENT)
                .outline(px(2.0))
                .outline_color(ACCENT.opacity(0.35))
                .outline_offset(px(1.0))
        })
}

fn share_recipient_input() -> nsh_base::Input {
    share_input(
        base_input()
            .value(move || share_dialog().with(|dialog| dialog.recipient.clone()))
            .on_change(move |text: &str| {
                share_dialog().update(|dialog| {
                    dialog.recipient = text.to_owned();
                    dialog.error = None;
                });
            })
            .on_submit(move |_: &str| submit_share_dialog()),
    )
    .placeholder("Username or group name")
}

fn share_link_password_input() -> nsh_base::Input {
    share_input(
        base_input()
            .value(move || share_dialog().with(|dialog| dialog.password.clone()))
            .on_change(move |text: &str| {
                share_dialog().update(|dialog| {
                    dialog.password = text.to_owned();
                    dialog.error = None;
                });
            })
            .on_submit(move |_: &str| submit_share_dialog()),
    )
    .placeholder("Leave blank to generate a password")
}

fn share_password_checkbox() -> impl IntoElement {
    base_button()
        .role(AccessibilityRole::Checkbox)
        .accessibility_label("Require a password")
        .on_press(move || {
            share_dialog().update(|dialog| {
                dialog.password_protect = !dialog.password_protect;
            });
        })
        .flex_row()
        .items_center()
        .gap(px(space::SM))
        .py(px(2.0))
        .focus_visible(|s| {
            s.outline(px(2.0))
                .outline_color(ACCENT)
                .outline_offset(px(2.0))
        })
        .child(
            view()
                .size(px(18.0))
                .flex_none()
                .items_center()
                .justify_center()
                .rounded(px(4.0))
                .border_1()
                .border_color(move || {
                    if share_dialog().with(|dialog| dialog.password_protect) {
                        ACCENT
                    } else {
                        BORDER_STRONG
                    }
                })
                .bg(move || {
                    if share_dialog().with(|dialog| dialog.password_protect) {
                        ACCENT
                    } else {
                        SURFACE
                    }
                })
                .child(
                    text(move || {
                        if share_dialog().with(|dialog| dialog.password_protect) {
                            "✓"
                        } else {
                            ""
                        }
                    })
                    .text_size(px(12.0))
                    .font_weight(FontWeight::BOLD)
                    .text_color(ACCENT_FG),
                ),
        )
        .child(
            text("Require a password")
                .text_size(px(type_size::BODY))
                .text_color(FG),
        )
}

fn share_dialog_form() -> AnyElement {
    let is_dir = share_dialog().with(|dialog| dialog.is_dir);
    view()
        .flex_col()
        .gap(px(space::MD))
        .child(
            view()
                .flex_col()
                .gap(px(5.0))
                .child(
                    text("SHARE WITH")
                        .text_size(px(type_size::MICRO))
                        .font_weight(FontWeight::SEMIBOLD)
                        .text_color(FAINT),
                )
                .child(share_kind_choices()),
        )
        .child(when(
            move || share_dialog().with(|dialog| dialog.kind != "link"),
            move || {
                view()
                    .flex_col()
                    .gap(px(5.0))
                    .child(
                        text(move || {
                            if share_dialog().with(|dialog| dialog.kind == "group") {
                                "GROUP NAME"
                            } else {
                                "USERNAME"
                            }
                        })
                        .text_size(px(type_size::MICRO))
                        .font_weight(FontWeight::SEMIBOLD)
                        .text_color(FAINT),
                    )
                    .child(share_recipient_input())
            },
        ))
        .child(
            view()
                .flex_col()
                .gap(px(5.0))
                .child(
                    text("ACCESS")
                        .text_size(px(type_size::MICRO))
                        .font_weight(FontWeight::SEMIBOLD)
                        .text_color(FAINT),
                )
                .child(
                    when(
                        move || share_dialog().with(|dialog| dialog.kind == "link"),
                        link_permission_choices,
                    )
                    .otherwise(share_permission_choices),
                ),
        )
        .child(when(
            move || share_dialog().with(|dialog| dialog.kind == "link"),
            move || {
                view()
                    .flex_col()
                    .gap(px(space::MD))
                    .child(
                        view()
                            .flex_col()
                            .gap(px(5.0))
                            .child(
                                text("EXPIRES")
                                    .text_size(px(type_size::MICRO))
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .text_color(FAINT),
                            )
                            .child(share_expiry_choices()),
                    )
                    .child(
                        view()
                            .flex_col()
                            .gap(px(space::SM))
                            .child(share_password_checkbox())
                            .child(when(
                                move || share_dialog().with(|dialog| dialog.password_protect),
                                share_link_password_input,
                            )),
                    )
                    .when(!is_dir, |section| {
                        section.child(
                            text("Upload-only links can only target folders.")
                                .text_size(px(type_size::MICRO))
                                .text_color(FAINT),
                        )
                    })
            },
        ))
        .child(when(
            move || share_dialog().with(|dialog| dialog.error.is_some()),
            move || {
                notice(Tone::Danger, move || {
                    share_dialog().with(|dialog| dialog.error.clone().unwrap_or_default())
                })
            },
        ))
        .child(
            view()
                .flex_row()
                .justify_end()
                .gap(px(space::SM))
                .child(button(
                    "Cancel",
                    ButtonKind::Ghost,
                    false,
                    close_share_dialog,
                ))
                .child(button(
                    move || {
                        if share_dialog().with(|dialog| dialog.kind == "link") {
                            "Create link"
                        } else {
                            "Share"
                        }
                    },
                    ButtonKind::Primary,
                    move || share_dialog().with(|dialog| dialog.busy),
                    submit_share_dialog,
                )),
        )
        .into_element()
}

fn share_dialog_result() -> AnyElement {
    let state = share_dialog().get();
    let Some(share) = state.result.clone() else {
        return view().into_element();
    };
    let mut body = view().flex_col().gap(px(space::MD));
    if share.is_link() {
        let full_url = share_full_url(&state.server, &share);
        let password = share.password.clone();
        body = body
            .child(
                text(format!(
                    "Anyone with this link can access “{}”.",
                    state.name
                ))
                .text_size(px(type_size::SMALL))
                .text_color(MUTED),
            )
            .child(
                view()
                    .flex_col()
                    .gap(px(5.0))
                    .child(
                        text("LINK")
                            .text_size(px(type_size::MICRO))
                            .font_weight(FontWeight::SEMIBOLD)
                            .text_color(FAINT),
                    )
                    .child(
                        view()
                            .p(px(space::SM))
                            .rounded(px(radius::CONTROL))
                            .border_1()
                            .border_color(BORDER)
                            .bg(BG_SOFT)
                            .selectable(true)
                            .child(
                                text(
                                    full_url
                                        .clone()
                                        .unwrap_or_else(|| "Unavailable".to_string()),
                                )
                                .text_size(px(type_size::SMALL))
                                .text_color(FG),
                            ),
                    ),
            );
        if let Some(password) = password {
            body = body.child(
                view()
                    .flex_col()
                    .gap(px(5.0))
                    .child(
                        text("PASSWORD")
                            .text_size(px(type_size::MICRO))
                            .font_weight(FontWeight::SEMIBOLD)
                            .text_color(FAINT),
                    )
                    .child(
                        view()
                            .p(px(space::SM))
                            .rounded(px(radius::CONTROL))
                            .border_1()
                            .border_color(BORDER)
                            .bg(BG_SOFT)
                            .selectable(true)
                            .child(
                                text(password.clone())
                                    .text_size(px(type_size::SMALL))
                                    .text_color(FG),
                            ),
                    ),
            );
        }
        let mut actions = view().flex_row().items_center().gap(px(space::SM));
        if let Some(url) = full_url {
            actions = actions.child(button_icon(
                Icon::Share,
                "Copy link",
                ButtonKind::Primary,
                false,
                move || copy_text_to_clipboard(url.clone(), "Link copied to clipboard"),
            ));
        }
        if let Some(password) = share.password.clone() {
            actions = actions.child(button_icon(
                Icon::Key,
                "Copy password",
                ButtonKind::Secondary,
                false,
                move || copy_text_to_clipboard(password.clone(), "Password copied to clipboard"),
            ));
        }
        actions = actions
            .child(view().flex_1())
            .child(button("View shared", ButtonKind::Secondary, false, || {
                close_share_dialog();
                navigate(Section::Shared);
            }))
            .child(button("Done", ButtonKind::Ghost, false, close_share_dialog));
        body = body.child(actions);
    } else {
        let recipient = share
            .recipient
            .clone()
            .unwrap_or_else(|| "recipient".to_string());
        body = body
            .child(
                text(format!(
                    "“{}” is now shared with {} ({}).",
                    state.name,
                    recipient,
                    share_permission_label(&share.permission, false)
                ))
                .text_size(px(type_size::SMALL))
                .text_color(MUTED),
            )
            .child(
                view()
                    .flex_row()
                    .justify_end()
                    .gap(px(space::SM))
                    .child(button("View shared", ButtonKind::Secondary, false, || {
                        close_share_dialog();
                        navigate(Section::Shared);
                    }))
                    .child(button(
                        "Done",
                        ButtonKind::Primary,
                        false,
                        close_share_dialog,
                    )),
            );
    }
    body.into_element()
}

fn share_dialog_overlay() -> impl IntoElement {
    let state = share_dialog();
    view()
        .absolute()
        .inset(px(0.0))
        .z_index(1150)
        .bg(BACKDROP)
        .items_center()
        .justify_center()
        .child(
            view()
                .w(px(470.0))
                .max_w(relative(0.92))
                .flex_col()
                .gap(px(space::MD))
                .p(px(space::LG))
                .rounded(px(radius::CARD))
                .border_1()
                .border_color(BORDER_STRONG)
                .bg(OVERLAY)
                .shadow_lg()
                .child(
                    text(move || {
                        state.with(|dialog| {
                            if dialog.result.is_some() {
                                "Share created".to_string()
                            } else {
                                format!("Share “{}”", dialog.name)
                            }
                        })
                    })
                    .text_size(px(type_size::HEADING))
                    .font_weight(FontWeight::SEMIBOLD)
                    .text_color(FG)
                    .number_of_lines(2),
                )
                .child(
                    text(move || {
                        state.with(|dialog| {
                            format!(
                                "{} · {}",
                                if dialog.is_dir { "Folder" } else { "File" },
                                dialog.path
                            )
                        })
                    })
                    .text_size(px(type_size::SMALL))
                    .text_color(MUTED)
                    .number_of_lines(1),
                )
                .child(
                    when(
                        move || state.with(|dialog| dialog.result.is_some()),
                        share_dialog_result,
                    )
                    .otherwise(share_dialog_form),
                ),
        )
}

fn link_dialog() -> Signal<LinkDialogState> {
    global::<LinkDialogState>()
}

fn link_dialog_is_open() -> bool {
    link_dialog().get().open
}

fn close_link_dialog() {
    link_dialog().set(LinkDialogState::default());
}

fn open_link_settings(share_id: i64) {
    let shared = shared_ui().get_untracked();
    let Some(share) = shared
        .owned
        .as_ref()
        .and_then(|owned| owned.iter().find(|share| share.id == share_id))
        .cloned()
    else {
        return;
    };
    link_dialog().set(LinkDialogState {
        open: true,
        server: shared.server,
        username: shared.username,
        link_id: share.id,
        name: if share.name.is_empty() {
            share.path.clone()
        } else {
            share.name
        },
        path: share.path,
        is_dir: share.is_dir,
        expiry: "keep".to_string(),
        password: String::new(),
        remove_password: false,
        busy: false,
        error: None,
    });
}

fn submit_link_settings() {
    let state = link_dialog().get_untracked();
    if !state.open || state.busy {
        return;
    }
    if !state.remove_password
        && !state.password.trim().is_empty()
        && state.password.chars().count() < 10
    {
        link_dialog().update(|dialog| {
            dialog.error = Some("Password must be at least 10 characters".to_string())
        });
        return;
    }
    let update = api::UpdateShare {
        permission: None,
        password: if state.remove_password {
            Some(String::new())
        } else if state.password.trim().is_empty() {
            None
        } else {
            Some(state.password.clone())
        },
        expires_in_secs: if state.expiry == "keep" {
            None
        } else {
            Some(share_expiry_seconds(&state.expiry))
        },
    };
    let link_name = state.name.clone();
    let link_path = state.path.clone();
    let link_is_dir = state.is_dir;
    let server = state.server.clone();
    let username = state.username.clone();
    link_dialog().update(|dialog| {
        dialog.busy = true;
        dialog.error = None;
    });
    spawn_detached(async move {
        let result = async {
            let client = store::api_client_for(server.clone(), username.clone()).await?;
            client
                .update_share(state.link_id, &update)
                .await
                .map_err(|error| error.to_string())
        }
        .await;
        match result {
            Ok(()) => {
                link_dialog().set(LinkDialogState::default());
                store::record_activity(
                    ActivityKind::LinkUpdated,
                    &link_name,
                    &link_path,
                    "Link settings",
                    link_is_dir,
                    &server,
                    &username,
                );
                store::okay("Link settings updated");
                shared_reload();
            }
            Err(error) => {
                link_dialog().update(|dialog| {
                    dialog.busy = false;
                    dialog.error = Some(error);
                });
            }
        }
    });
}

fn link_expiry_choices() -> impl IntoElement {
    let choices = ["keep", "1d", "7d", "30d", "never"]
        .into_iter()
        .map(|value| {
            let label = match value {
                "keep" => "Keep current",
                "1d" => "1 day",
                "7d" => "7 days",
                "30d" => "30 days",
                _ => "Never",
            };
            share_segment(
                label,
                move || link_dialog().with(|dialog| dialog.expiry == value),
                false,
                move || {
                    link_dialog().update(|dialog| {
                        dialog.expiry = value.to_string();
                        dialog.error = None;
                    });
                },
            )
            .into_element()
        })
        .collect();
    share_segment_group(choices)
}

fn link_password_input() -> nsh_base::Input {
    share_input(
        base_input()
            .value(move || link_dialog().with(|dialog| dialog.password.clone()))
            .on_change(move |text: &str| {
                link_dialog().update(|dialog| {
                    dialog.password = text.to_owned();
                    dialog.error = None;
                });
            })
            .on_submit(move |_: &str| submit_link_settings()),
    )
    .placeholder("New password (blank = keep current)")
}

fn link_remove_password_checkbox() -> impl IntoElement {
    base_button()
        .role(AccessibilityRole::Checkbox)
        .accessibility_label("Remove password protection")
        .on_press(move || {
            link_dialog().update(|dialog| {
                dialog.remove_password = !dialog.remove_password;
                dialog.error = None;
            });
        })
        .flex_row()
        .items_center()
        .gap(px(space::SM))
        .py(px(2.0))
        .focus_visible(|s| {
            s.outline(px(2.0))
                .outline_color(ACCENT)
                .outline_offset(px(2.0))
        })
        .child(
            view()
                .size(px(18.0))
                .flex_none()
                .items_center()
                .justify_center()
                .rounded(px(4.0))
                .border_1()
                .border_color(move || {
                    if link_dialog().with(|dialog| dialog.remove_password) {
                        ACCENT
                    } else {
                        BORDER_STRONG
                    }
                })
                .bg(move || {
                    if link_dialog().with(|dialog| dialog.remove_password) {
                        ACCENT
                    } else {
                        SURFACE
                    }
                })
                .child(
                    text(move || {
                        if link_dialog().with(|dialog| dialog.remove_password) {
                            "✓"
                        } else {
                            ""
                        }
                    })
                    .text_size(px(12.0))
                    .font_weight(FontWeight::BOLD)
                    .text_color(ACCENT_FG),
                ),
        )
        .child(
            text("Remove password protection")
                .text_size(px(type_size::BODY))
                .text_color(FG),
        )
}

fn link_dialog_overlay() -> impl IntoElement {
    let state = link_dialog();
    view()
        .absolute()
        .inset(px(0.0))
        .z_index(1160)
        .bg(BACKDROP)
        .items_center()
        .justify_center()
        .child(
            view()
                .w(px(450.0))
                .max_w(relative(0.92))
                .flex_col()
                .gap(px(space::MD))
                .p(px(space::LG))
                .rounded(px(radius::CARD))
                .border_1()
                .border_color(BORDER_STRONG)
                .bg(OVERLAY)
                .shadow_lg()
                .child(
                    text("Link settings")
                        .text_size(px(type_size::HEADING))
                        .font_weight(FontWeight::SEMIBOLD)
                        .text_color(FG),
                )
                .child(
                    text(move || state.with(|dialog| format!("{} · {}", dialog.name, dialog.path)))
                        .text_size(px(type_size::SMALL))
                        .text_color(MUTED)
                        .number_of_lines(1),
                )
                .child(
                    view()
                        .flex_col()
                        .gap(px(5.0))
                        .child(
                            text("EXPIRY")
                                .text_size(px(type_size::MICRO))
                                .font_weight(FontWeight::SEMIBOLD)
                                .text_color(FAINT),
                        )
                        .child(link_expiry_choices()),
                )
                .child(
                    view()
                        .flex_col()
                        .gap(px(space::SM))
                        .child(
                            text("PASSWORD")
                                .text_size(px(type_size::MICRO))
                                .font_weight(FontWeight::SEMIBOLD)
                                .text_color(FAINT),
                        )
                        .child(when(
                            move || !state.with(|dialog| dialog.remove_password),
                            link_password_input,
                        ))
                        .child(link_remove_password_checkbox()),
                )
                .child(when(
                    move || state.with(|dialog| dialog.error.is_some()),
                    move || {
                        notice(Tone::Danger, move || {
                            state.with(|dialog| dialog.error.clone().unwrap_or_default())
                        })
                    },
                ))
                .child(
                    view()
                        .flex_row()
                        .justify_end()
                        .gap(px(space::SM))
                        .child(button(
                            "Cancel",
                            ButtonKind::Ghost,
                            false,
                            close_link_dialog,
                        ))
                        .child(button(
                            "Save",
                            ButtonKind::Primary,
                            move || state.with(|dialog| dialog.busy),
                            submit_link_settings,
                        )),
                ),
        )
}

fn versions_dialog() -> Signal<VersionsDialogState> {
    global::<VersionsDialogState>()
}

fn versions_dialog_is_open() -> bool {
    versions_dialog().get().open
}

fn next_versions_job() -> u64 {
    static NEXT: AtomicU64 = AtomicU64::new(1);
    NEXT.fetch_add(1, Ordering::Relaxed)
}

fn close_versions_dialog() {
    global::<VersionsJob>().set(VersionsJob(next_versions_job()));
    versions_dialog().set(VersionsDialogState::default());
}

fn open_versions_dialog(entry: &BrowseEntry) {
    if entry.is_dir() {
        return;
    }
    let files = files_ui().get_untracked();
    if files.server.is_empty() || files.username.is_empty() {
        store::error("Sign in to an account before viewing versions");
        return;
    }
    versions_dialog().set(VersionsDialogState {
        open: true,
        server: files.server,
        username: files.username,
        path: entry.path.clone(),
        name: entry.name.clone(),
        loading: true,
        busy_id: None,
        error: None,
        versions: None,
    });
    fetch_versions();
}

fn fetch_versions() {
    let state = versions_dialog();
    let current = state.get_untracked();
    if !current.open || current.server.is_empty() || current.username.is_empty() {
        return;
    }
    let job = next_versions_job();
    global::<VersionsJob>().set(VersionsJob(job));
    let server = current.server.clone();
    let username = current.username.clone();
    let path = current.path.clone();
    spawn_detached(async move {
        let result: Result<Vec<VersionEntry>, String> = async {
            let client = store::api_client_for(server, username).await?;
            client
                .list_versions(&path)
                .await
                .map_err(|error| error.to_string())
        }
        .await;
        if global::<VersionsJob>().get_untracked().0 != job {
            return;
        }
        let mut next = state.get_untracked();
        if !next.open {
            return;
        }
        next.loading = false;
        match result {
            Ok(versions) => {
                next.versions = Some(versions);
                next.error = None;
            }
            Err(error) => {
                next.error = Some(error);
            }
        }
        state.set(next);
    });
}

fn retry_versions() {
    versions_dialog().update(|dialog| {
        dialog.loading = true;
        dialog.error = None;
    });
    fetch_versions();
}

fn restore_version_entry(version_id: i64) {
    let current = versions_dialog().get_untracked();
    if !current.open || current.busy_id.is_some() {
        return;
    }
    let name = current.name.clone();
    let answer = alert_dialog()
        .title(format!("Restore an older version of “{name}”?"))
        .description(
            "It will become the current file again; the current content is kept as a version.",
        )
        .cancel("cancel", "Cancel")
        .action("restore", "Restore")
        .show();
    spawn_detached(async move {
        if !answer
            .await
            .is_ok_and(|answer| answer.action.as_deref() == Some("restore"))
        {
            return;
        }
        let snapshot = versions_dialog().get_untracked();
        if !snapshot.open {
            return;
        }
        versions_dialog().update(|dialog| {
            dialog.busy_id = Some(version_id);
            dialog.error = None;
        });
        let server = snapshot.server.clone();
        let username = snapshot.username.clone();
        let path = snapshot.path.clone();
        let result = async {
            let client = store::api_client_for(server.clone(), username.clone()).await?;
            client
                .restore_version(version_id, &path)
                .await
                .map_err(|error| error.to_string())
        }
        .await;
        versions_dialog().update(|dialog| dialog.busy_id = None);
        match result {
            Ok(()) => {
                store::record_activity(
                    ActivityKind::VersionRestored,
                    &name,
                    &path,
                    "from version history",
                    false,
                    &server,
                    &username,
                );
                store::okay(format!("Restored an older version of {name}"));
                files_reload();
                fetch_versions();
            }
            Err(error) => {
                versions_dialog().update(|dialog| dialog.error = Some(error));
            }
        }
    });
}

fn version_row(entry: ReadSignal<VersionEntry>) -> AnyElement {
    let version = entry.get_untracked();
    let version_id = version.id;
    let meta = format!(
        "{} · {}",
        format_size(version.size),
        relative_time(Some(version.created_at))
    );
    let busy = move || versions_dialog().with(|dialog| dialog.busy_id.is_some());
    view()
        .flex_row()
        .items_center()
        .gap(px(space::MD))
        .p(px(space::MD))
        .rounded(px(radius::CONTROL))
        .border_1()
        .border_color(BORDER)
        .bg(SURFACE)
        .child(icon(Icon::Recent, 16.0).text_color(MUTED))
        .child(
            text(meta)
                .flex_1()
                .text_size(px(type_size::SMALL))
                .font_weight(FontWeight::MEDIUM)
                .text_color(FG),
        )
        .child(button_icon(
            Icon::Refresh,
            "Restore",
            ButtonKind::Secondary,
            busy,
            move || restore_version_entry(version_id),
        ))
        .into_element()
}

fn versions_dialog_body(snapshot: VersionsDialogState) -> AnyElement {
    if snapshot.loading && snapshot.versions.is_none() {
        return view()
            .flex_col()
            .items_center()
            .gap(px(space::SM))
            .p(px(space::XL))
            .child(skeleton(220.0, 14.0))
            .child(
                text("Loading versions…")
                    .text_size(px(type_size::SMALL))
                    .text_color(MUTED),
            )
            .into_element();
    }
    if let Some(error) = snapshot.error.clone()
        && snapshot.versions.is_none()
    {
        return view()
            .flex_col()
            .gap(px(space::SM))
            .child(notice(Tone::Danger, error))
            .child(button(
                "Try again",
                ButtonKind::Secondary,
                false,
                retry_versions,
            ))
            .into_element();
    }
    let Some(versions) = snapshot.versions else {
        return view().into_element();
    };
    let mut body = view().flex_col().gap(px(space::SM));
    if let Some(error) = snapshot.error {
        body = body.child(notice(Tone::Danger, error));
    }
    if versions.is_empty() {
        body = body.child(
            text(
                "No older versions yet. Saving the file again will keep the previous content here.",
            )
            .text_size(px(type_size::SMALL))
            .text_color(MUTED),
        );
    } else {
        body = body.child(
            text("Restoring a version makes it current; the replaced content is kept as a version too.")
                .text_size(px(type_size::MICRO))
                .text_color(FAINT),
        );
        body = body.child(scroll().max_h(px(320.0)).child(
            view().flex_col().gap(px(space::SM)).child(each(
                move || {
                    versions_dialog().with(|dialog| dialog.versions.clone().unwrap_or_default())
                },
                |version| version.id,
                |version, _| version_row(version),
            )),
        ));
    }
    body.into_element()
}

fn versions_dialog_overlay() -> impl IntoElement {
    let state = versions_dialog();
    view()
        .absolute()
        .inset(px(0.0))
        .z_index(1155)
        .bg(BACKDROP)
        .items_center()
        .justify_center()
        .child(
            view()
                .w(px(470.0))
                .max_w(relative(0.92))
                .flex_col()
                .gap(px(space::MD))
                .p(px(space::LG))
                .rounded(px(radius::CARD))
                .border_1()
                .border_color(BORDER_STRONG)
                .bg(OVERLAY)
                .shadow_lg()
                .child(
                    text(move || state.with(|dialog| format!("Versions of “{}”", dialog.name)))
                        .text_size(px(type_size::HEADING))
                        .font_weight(FontWeight::SEMIBOLD)
                        .text_color(FG)
                        .number_of_lines(2),
                )
                .child(
                    text(move || state.with(|dialog| dialog.path.clone()))
                        .text_size(px(type_size::SMALL))
                        .text_color(MUTED)
                        .number_of_lines(1),
                )
                .child(dynamic(move || versions_dialog_body(state.get())))
                .child(view().flex_row().justify_end().child(button(
                    "Close",
                    ButtonKind::Secondary,
                    false,
                    close_versions_dialog,
                ))),
        )
}

fn destination_picker() -> Signal<DestinationPickerState> {
    global::<DestinationPickerState>()
}

fn destination_picker_is_open() -> bool {
    destination_picker().get().open
}

fn next_destination_job() -> u64 {
    static NEXT: AtomicU64 = AtomicU64::new(1);
    NEXT.fetch_add(1, Ordering::Relaxed)
}

fn close_destination_picker() {
    global::<DestinationJob>().set(DestinationJob(next_destination_job()));
    destination_picker().set(DestinationPickerState::default());
}

fn destination_valid(state: &DestinationPickerState) -> bool {
    if !state.open
        || state.loading
        || state.busy
        || state.entries.is_none()
        || state.sources.is_empty()
    {
        return false;
    }
    for source in &state.sources {
        if source.encrypted && state.current_path == parent_path(&source.path) {
            return false;
        }
        let target = api::join_remote_path(&state.current_path, &source.name);
        if target == source.path {
            return false;
        }
        if source.is_dir
            && (state.current_path == source.path
                || state.current_path.starts_with(&format!("{}/", source.path)))
        {
            return false;
        }
    }
    true
}

fn destination_preview(state: &DestinationPickerState) -> String {
    if state.sources.len() == 1
        && let Some(source) = state.sources.first()
    {
        return format!(
            "Destination: {}",
            api::join_remote_path(&state.current_path, &source.name)
        );
    }
    format!(
        "Destination: {} · {} items",
        state.current_path,
        state.sources.len()
    )
}

fn open_destination_picker_for(sources: Vec<DestinationSource>, operation: MoveCopyOp) {
    if sources.is_empty() {
        return;
    }
    let files = files_ui().get_untracked();
    if files.server.is_empty() || files.username.is_empty() {
        store::error("Sign in to an account first");
        return;
    }
    let start = if files.path.is_empty() {
        "/".to_string()
    } else {
        files.path.clone()
    };
    destination_picker().set(DestinationPickerState {
        open: true,
        server: files.server,
        username: files.username,
        operation,
        sources,
        current_path: start,
        encrypted: false,
        loading: true,
        busy: false,
        error: None,
        entries: None,
    });
    fetch_destination_entries();
}

fn open_destination_picker(entry: &BrowseEntry, operation: MoveCopyOp) {
    open_destination_picker_for(
        vec![DestinationSource {
            path: entry.path.clone(),
            name: entry.name.clone(),
            is_dir: entry.is_dir(),
            encrypted: entry.encrypted,
        }],
        operation,
    );
}

fn fetch_destination_entries() {
    let state = destination_picker();
    let current = state.get_untracked();
    if !current.open || current.server.is_empty() || current.username.is_empty() {
        return;
    }
    let job = next_destination_job();
    global::<DestinationJob>().set(DestinationJob(job));
    let server = current.server.clone();
    let username = current.username.clone();
    let path = current.current_path.clone();
    let excluded: HashSet<String> = current
        .sources
        .iter()
        .filter(|source| source.is_dir)
        .map(|source| source.path.clone())
        .collect();
    spawn_detached(async move {
        let result: Result<(Vec<BrowseEntry>, bool), String> = async {
            let client = store::api_client_for(server.clone(), username.clone()).await?;
            let response = client
                .browse(&path)
                .await
                .map_err(|error| error.to_string())?;
            let response = if response.encrypted {
                store::decode_browse_response(server, username, response)
                    .await?
                    .0
            } else {
                response
            };
            let encrypted = response.encrypted;
            Ok((
                response
                    .entries
                    .into_iter()
                    .filter(|entry| entry.is_dir())
                    .filter(|entry| !excluded.contains(&entry.path))
                    .collect(),
                encrypted,
            ))
        }
        .await;
        if global::<DestinationJob>().get_untracked().0 != job {
            return;
        }
        let mut next = state.get_untracked();
        if !next.open {
            return;
        }
        next.loading = false;
        match result {
            Ok((entries, encrypted)) => {
                next.encrypted = encrypted;
                next.entries = Some(entries);
                next.error = None;
            }
            Err(error) => {
                next.entries = None;
                next.error = Some(error);
            }
        }
        state.set(next);
    });
}

fn load_destination_path(path: String) {
    let current = destination_picker().get_untracked();
    if !current.open || current.busy || current.current_path == path {
        return;
    }
    destination_picker().update(|picker| {
        picker.current_path = path;
        picker.loading = true;
        picker.entries = None;
        picker.error = None;
    });
    fetch_destination_entries();
}

fn destination_up() {
    let current = destination_picker().get_untracked();
    if !current.open || current.busy {
        return;
    }
    let path = parent_path(&current.current_path);
    load_destination_path(path);
}

fn destination_retry() {
    destination_picker().update(|picker| {
        picker.loading = true;
        picker.error = None;
    });
    fetch_destination_entries();
}

fn submit_destination_picker() {
    let snapshot = destination_picker().get_untracked();
    if !destination_valid(&snapshot) {
        return;
    }
    let operation = snapshot.operation;
    let sources = snapshot.sources.clone();
    let folder = snapshot.current_path.clone();
    let server = snapshot.server.clone();
    let username = snapshot.username.clone();
    let target_encrypted = snapshot.encrypted;
    if sources
        .iter()
        .any(|source| source.encrypted && source.is_dir)
    {
        destination_picker().update(|picker| {
            picker.error = Some("Encrypted folders cannot be moved or copied yet".to_string());
        });
        return;
    }
    if operation == MoveCopyOp::Copy && sources.iter().any(|source| source.encrypted) {
        destination_picker().update(|picker| {
            picker.error = Some(
                "Copying encrypted files is not supported yet. Download and upload instead."
                    .to_string(),
            );
        });
        return;
    }
    if target_encrypted && sources.iter().any(|source| !source.encrypted) {
        destination_picker().update(|picker| {
            picker.error = Some(
                "Only encrypted items can move into an encrypted folder. Upload plaintext files to encrypt them."
                    .to_string(),
            );
        });
        return;
    }
    if operation == MoveCopyOp::Move
        && !target_encrypted
        && sources.iter().any(|source| source.encrypted)
    {
        destination_picker().update(|picker| {
            picker.error =
                Some("Encrypted items can only move between encrypted folders".to_string());
        });
        return;
    }
    destination_picker().update(|picker| {
        picker.busy = true;
        picker.error = None;
    });
    spawn_detached(async move {
        let result: Result<Vec<String>, (usize, String)> = async {
            let encoded_names = if target_encrypted {
                store::encrypt_name_batch(
                    server.clone(),
                    username.clone(),
                    folder.clone(),
                    sources.iter().map(|source| source.name.clone()).collect(),
                )
                .await
                .map_err(|error| (0, error))?
            } else {
                Vec::new()
            };
            let client = store::api_client_for(server.clone(), username.clone())
                .await
                .map_err(|error| (0, error))?;
            let mut completed = 0_usize;
            let mut targets = Vec::new();
            for (index, source) in sources.iter().enumerate() {
                let target_name = encoded_names
                    .get(index)
                    .cloned()
                    .unwrap_or_else(|| source.name.clone());
                let target = api::join_remote_path(&folder, &target_name);
                let outcome = match operation {
                    MoveCopyOp::Move => client.move_node(&source.path, &target).await,
                    MoveCopyOp::Copy => client.copy_node(&source.path, &target).await,
                };
                match outcome {
                    Ok(()) => {
                        completed += 1;
                        targets.push(target);
                    }
                    Err(error) => {
                        return Err((completed, format!("{}: {error}", source.name)));
                    }
                }
            }
            Ok(targets)
        }
        .await;
        match result {
            Ok(targets) => {
                destination_picker().set(DestinationPickerState::default());
                clear_file_selection();
                files_ui().update(|state| state.selected = None);
                let kind = match operation {
                    MoveCopyOp::Move => ActivityKind::Moved,
                    MoveCopyOp::Copy => ActivityKind::Copied,
                };
                for (source, target_path) in sources.iter().zip(targets.iter()) {
                    store::record_activity(
                        kind,
                        &source.name,
                        target_path,
                        format!("to {folder}"),
                        source.is_dir,
                        &server,
                        &username,
                    );
                }
                if sources.len() == 1 {
                    store::okay(format!(
                        "{} {} to {folder}",
                        operation.past_verb(),
                        sources[0].name
                    ));
                } else {
                    store::okay(format!(
                        "{} {} items to {folder}",
                        operation.past_verb(),
                        sources.len()
                    ));
                }
                if operation == MoveCopyOp::Copy {
                    refresh_usage();
                }
                files_reload();
            }
            Err((completed, error)) => {
                destination_picker().set(DestinationPickerState::default());
                if completed > 0 {
                    clear_file_selection();
                    files_ui().update(|state| state.selected = None);
                    files_reload();
                }
                store::error(format!(
                    "{} {completed} of {} items, then failed: {error}",
                    operation.past_verb(),
                    sources.len()
                ));
            }
        }
    });
}

fn destination_folder_row(entry: ReadSignal<BrowseEntry>) -> AnyElement {
    let path = entry.get_untracked().path;
    base_button()
        .on_press(move || load_destination_path(path.clone()))
        .w_full()
        .h(px(38.0))
        .px(px(10.0))
        .flex_row()
        .items_center()
        .gap(px(space::SM))
        .rounded(px(radius::CONTROL))
        .bg(SURFACE)
        .hover(|s| s.bg(SURFACE_2))
        .focus_visible(|s| {
            s.outline(px(2.0))
                .outline_color(ACCENT)
                .outline_offset(px(-2.0))
        })
        .child(icon(Icon::Folder, 15.0).text_color(ACCENT))
        .child(
            text(move || entry.get().name)
                .flex_1()
                .text_size(px(type_size::SMALL))
                .font_weight(FontWeight::MEDIUM)
                .text_color(FG)
                .number_of_lines(1),
        )
        .child(icon(Icon::ChevronRight, 14.0).text_color(FAINT))
        .into_element()
}

fn destination_picker_body(snapshot: DestinationPickerState) -> AnyElement {
    if snapshot.loading {
        return view()
            .h(px(160.0))
            .items_center()
            .justify_center()
            .child(
                text("Loading folders…")
                    .text_size(px(type_size::SMALL))
                    .text_color(MUTED),
            )
            .into_element();
    }
    if let Some(error) = snapshot.error {
        return view()
            .flex_col()
            .gap(px(space::SM))
            .child(notice(Tone::Danger, error))
            .child(button(
                "Try again",
                ButtonKind::Secondary,
                false,
                destination_retry,
            ))
            .into_element();
    }
    let Some(entries) = snapshot.entries else {
        return view().into_element();
    };
    if entries.is_empty() {
        return view()
            .h(px(140.0))
            .items_center()
            .justify_center()
            .child(
                text("No subfolders here. Choose this folder or go up.")
                    .text_size(px(type_size::SMALL))
                    .text_color(MUTED),
            )
            .into_element();
    }
    scroll()
        .max_h(px(230.0))
        .child(view().flex_col().gap(px(2.0)).pr(px(4.0)).child(each(
            move || destination_picker().with(|picker| picker.entries.clone().unwrap_or_default()),
            |entry| entry.path.clone(),
            |entry, _| destination_folder_row(entry),
        )))
        .into_element()
}

fn destination_picker_title(state: &DestinationPickerState) -> String {
    if state.sources.len() == 1
        && let Some(source) = state.sources.first()
    {
        format!("{} “{}”", state.operation.verb(), source.name)
    } else {
        format!("{} {} items", state.operation.verb(), state.sources.len())
    }
}

fn destination_picker_overlay() -> impl IntoElement {
    let state = destination_picker();
    view()
        .absolute()
        .inset(px(0.0))
        .z_index(1160)
        .bg(BACKDROP)
        .items_center()
        .justify_center()
        .child(
            view()
                .w(px(480.0))
                .max_w(relative(0.92))
                .flex_col()
                .gap(px(space::MD))
                .p(px(space::LG))
                .rounded(px(radius::CARD))
                .border_1()
                .border_color(BORDER_STRONG)
                .bg(OVERLAY)
                .shadow_lg()
                .child(
                    text(move || state.with(destination_picker_title))
                        .text_size(px(type_size::HEADING))
                        .font_weight(FontWeight::SEMIBOLD)
                        .text_color(FG)
                        .number_of_lines(2),
                )
                .child(
                    text("Choose a destination folder.")
                        .text_size(px(type_size::SMALL))
                        .text_color(MUTED),
                )
                .child(
                    view()
                        .flex_row()
                        .items_center()
                        .gap(px(space::SM))
                        .child(icon_button(
                            Icon::ArrowLeft,
                            "Up one folder",
                            ButtonKind::Ghost,
                            move || {
                                state.with(|picker| {
                                    picker.loading
                                        || picker.busy
                                        || picker.current_path == "/"
                                        || picker.current_path.is_empty()
                                })
                            },
                            destination_up,
                        ))
                        .child(
                            view()
                                .flex_row()
                                .items_center()
                                .gap(px(6.0))
                                .flex_1()
                                .min_w(px(0.0))
                                .p(px(space::SM))
                                .rounded(px(radius::CONTROL))
                                .border_1()
                                .border_color(BORDER)
                                .bg(BG_SOFT)
                                .child(icon(Icon::Folder, 15.0).text_color(ACCENT))
                                .child(
                                    text(move || state.with(|picker| picker.current_path.clone()))
                                        .text_size(px(type_size::SMALL))
                                        .font_weight(FontWeight::MEDIUM)
                                        .text_color(FG)
                                        .number_of_lines(1),
                                ),
                        ),
                )
                .child(dynamic(move || destination_picker_body(state.get())))
                .child(
                    text(move || {
                        let picker = state.get();
                        if picker.entries.is_some() {
                            destination_preview(&picker)
                        } else {
                            String::new()
                        }
                    })
                    .text_size(px(type_size::MICRO))
                    .text_color(FAINT)
                    .number_of_lines(1),
                )
                .child(
                    view()
                        .flex_row()
                        .justify_end()
                        .gap(px(space::SM))
                        .child(button(
                            "Cancel",
                            ButtonKind::Ghost,
                            false,
                            close_destination_picker,
                        ))
                        .child(button(
                            move || {
                                if state.with(|picker| picker.operation == MoveCopyOp::Copy) {
                                    "Copy here"
                                } else {
                                    "Move here"
                                }
                            },
                            ButtonKind::Primary,
                            move || !state.with(destination_valid),
                            submit_destination_picker,
                        )),
                ),
        )
}

fn prompt_overlay() -> impl IntoElement {
    let state = prompt();
    view()
        .absolute()
        .inset(px(0.0))
        .z_index(1100)
        .bg(BACKDROP)
        .items_center()
        .justify_center()
        .child(
            view()
                .w(px(420.0))
                .max_w(relative(0.9))
                .flex_col()
                .gap(px(space::MD))
                .p(px(space::LG))
                .rounded(px(radius::CARD))
                .border_1()
                .border_color(BORDER_STRONG)
                .bg(OVERLAY)
                .shadow_lg()
                .child(
                    text(move || state.with(|prompt| prompt.title.clone()))
                        .text_size(px(type_size::HEADING))
                        .font_weight(FontWeight::SEMIBOLD)
                        .text_color(FG),
                )
                .child(
                    text(move || state.with(|prompt| prompt.description.clone()))
                        .text_size(px(type_size::SMALL))
                        .text_color(MUTED),
                )
                .child(
                    base_input()
                        .value(move || state.with(|prompt| prompt.value.clone()))
                        .on_change(move |text: &str| {
                            state.update(|prompt| prompt.value = text.to_owned());
                        })
                        .spell_check(false)
                        .auto_correct(false)
                        .on_submit(move |_: &str| submit_prompt())
                        .placeholder(move || state.with(|prompt| prompt.placeholder.clone()))
                        .placeholder_color(move || color(FAINT))
                        .caret_color(move || color(ACCENT))
                        .selection_color(move || color(ACCENT).opacity(0.28))
                        .auto_focus(true)
                        .select_text_on_focus(true)
                        .h(px(36.0))
                        .px(px(11.0))
                        .text_size(px(type_size::BODY))
                        .text_color(FG)
                        .bg(SURFACE)
                        .rounded(px(radius::CONTROL))
                        .border_1()
                        .border_color(BORDER_STRONG)
                        .focus(|s| {
                            s.border_color(ACCENT)
                                .outline(px(2.0))
                                .outline_color(ACCENT.opacity(0.35))
                                .outline_offset(px(1.0))
                        }),
                )
                .child(when(
                    move || state.with(|prompt| prompt.error.is_some()),
                    move || {
                        notice(Tone::Danger, move || {
                            state.with(|prompt| prompt.error.clone().unwrap_or_default())
                        })
                    },
                ))
                .child(
                    view()
                        .flex_row()
                        .justify_end()
                        .gap(px(space::SM))
                        .child(button("Cancel", ButtonKind::Ghost, false, close_prompt))
                        .child(button(
                            move || state.with(|prompt| prompt.confirm.clone()),
                            ButtonKind::Primary,
                            move || state.with(|prompt| prompt.busy),
                            submit_prompt,
                        )),
                ),
        )
}

fn palette_overlay() -> impl IntoElement {
    command_palette(
        palette_query_get,
        palette_query_set,
        palette_highlight_get,
        palette_actions(),
        close_palette,
    )
}

fn palette_actions() -> Vec<CommandAction> {
    vec![
        CommandAction::new("nav.files", "Go to Files", "Navigation", "", || {
            navigate(Section::Files)
        }),
        CommandAction::new("nav.search", "Search files…", "Navigation", "", || {
            navigate(Section::Search)
        }),
        CommandAction::new("nav.shared", "Go to Shared", "Navigation", "", || {
            navigate(Section::Shared)
        }),
        CommandAction::new("nav.recent", "Go to Recent", "Navigation", "", || {
            navigate(Section::Recent)
        }),
        CommandAction::new("nav.trash", "Go to Trash", "Navigation", "", || {
            navigate(Section::Trash)
        }),
        CommandAction::new("nav.settings", "Go to Settings", "Navigation", "", || {
            navigate(Section::Settings)
        }),
        CommandAction::new(
            "nav.admin",
            "Go to Administration",
            "Navigation",
            "",
            || navigate(Section::Admin),
        ),
        CommandAction::new(
            "nav.gallery",
            "Open component gallery",
            "Navigation",
            "",
            || navigate(Section::Gallery),
        ),
        CommandAction::new(
            "accounts.open",
            "Open Accounts & Sync",
            "Settings",
            "Ctrl ,",
            || navigate(Section::Settings),
        ),
        CommandAction::new("sync.now", "Sync now", "Sync", "", || {
            store::run_sync();
            store::okay("Sync started — see status");
        }),
        CommandAction::new("sync.pause", "Pause or resume syncing", "Sync", "", || {
            let next = !store::paused().get_untracked();
            store::apply_pause(next);
            store::okay(if next {
                "Syncing paused"
            } else {
                "Syncing resumed"
            });
        }),
        CommandAction::new("view.inspector", "Toggle inspector", "View", "", || {
            let open = global::<InspectorOpen>().get_untracked().0;
            set_inspector_open(!open);
        }),
        CommandAction::new("window.upload", "Upload files…", "Files", "", choose_files),
    ]
}

fn choose_files() {
    spawn_detached(async move {
        match file_dialog().open_files().await {
            Ok(paths) if !paths.is_empty() => {
                let count = paths.len();
                for path in paths {
                    let id = add_upload_transfer(path);
                    start_upload_transfer(id);
                }
                store::okay(format!(
                    "Uploading {count} file{}",
                    if count == 1 { "" } else { "s" }
                ));
            }
            Ok(_) => {}
            Err(error) => store::error(format!("file picker failed: {error}")),
        }
    });
}

fn handle_file_drop(event: &FileDropEvent) {
    let mut count = 0_usize;
    for uri in &event.uris {
        let Some(path) = url::Url::parse(uri)
            .ok()
            .and_then(|url| url.to_file_path().ok())
            .filter(|path| path.is_file())
        else {
            continue;
        };
        let id = add_upload_transfer(path);
        start_upload_transfer(id);
        count += 1;
    }
    if count > 0 {
        store::okay(format!(
            "Uploading {count} dropped file{}",
            if count == 1 { "" } else { "s" }
        ));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn entry_names_are_validated() {
        assert_eq!(valid_entry_name(" Docs ").unwrap(), "Docs");
        assert!(valid_entry_name("").is_err());
        assert!(valid_entry_name("..").is_err());
        assert!(valid_entry_name("a/b").is_err());
        assert!(valid_entry_name("a\\b").is_err());
    }

    #[test]
    fn download_names_are_sanitized() {
        assert_eq!(sanitize_download_name(""), "download");
        let escaped = sanitize_download_name("../../etc/passwd");
        assert!(!escaped.contains('/'));
        assert!(!escaped.contains('\\'));
        assert!(!escaped.starts_with('.'));
        assert_eq!(sanitize_download_name("report.pdf"), "report.pdf");
    }

    #[test]
    fn transfer_progress_percentages_are_clamped() {
        assert_eq!(transfer_percent(0, 0), 100);
        assert_eq!(transfer_percent(0, 200), 0);
        assert_eq!(transfer_percent(50, 200), 25);
        assert_eq!(transfer_percent(200, 200), 100);
        assert_eq!(transfer_percent(300, 200), 100);
    }

    #[test]
    fn preview_excerpt_is_bounded_and_marks_truncation() {
        assert_eq!(preview_excerpt("hello\nworld"), "hello\nworld");
        let long = "line\n".repeat(120);
        let excerpt = preview_excerpt(&long);
        assert!(excerpt.ends_with('…'));
        assert!(excerpt.lines().count() <= 81);
        let wide = "x".repeat(10_000);
        let excerpt = preview_excerpt(&wide);
        assert!(excerpt.ends_with('…'));
        assert!(excerpt.len() <= 6100);
    }

    #[test]
    fn preview_images_encode_as_data_uris() {
        assert_eq!(preview_image_uri(&[1, 2, 3]), "data:image/png;base64,AQID");
    }

    #[test]
    fn files_filter_and_sort_keep_folders_first() {
        let entry = |name: &str, path: &str, kind: &str, size: u64, modified_at: i64| BrowseEntry {
            name: name.to_string(),
            path: path.to_string(),
            kind: kind.to_string(),
            size,
            modified_at,
            ..Default::default()
        };
        let entries = vec![
            entry("zeta.txt", "/zeta.txt", "file", 300, 10),
            entry("Alpha", "/Alpha", "dir", 0, 5),
            entry("beta.txt", "/beta.txt", "file", 100, 30),
            entry("Gamma", "/Gamma", "dir", 0, 20),
        ];
        let names =
            |list: Vec<BrowseEntry>| list.into_iter().map(|entry| entry.name).collect::<Vec<_>>();
        assert_eq!(
            names(filtered_sorted_entries(&entries, "", "name", false)),
            vec!["Alpha", "Gamma", "beta.txt", "zeta.txt"]
        );
        assert_eq!(
            names(filtered_sorted_entries(&entries, "", "name", true)),
            vec!["Gamma", "Alpha", "zeta.txt", "beta.txt"]
        );
        assert_eq!(
            names(filtered_sorted_entries(&entries, "", "size", true)),
            vec!["Alpha", "Gamma", "zeta.txt", "beta.txt"]
        );
        assert_eq!(
            names(filtered_sorted_entries(&entries, "BETA", "name", false)),
            vec!["beta.txt"]
        );
        assert_eq!(folder_filter_label("", 4, 4), "4 items");
        assert_eq!(folder_filter_label("b", 1, 4), "1 of 4");
    }

    #[test]
    fn destination_picker_validates_source_and_folder() {
        let mut folder = DestinationPickerState {
            open: true,
            sources: vec![DestinationSource {
                path: "/Projects".to_string(),
                name: "Projects".to_string(),
                is_dir: true,
                encrypted: false,
            }],
            current_path: "/".to_string(),
            loading: false,
            busy: false,
            entries: Some(Vec::new()),
            ..Default::default()
        };
        assert!(!destination_valid(&folder));
        folder.current_path = "/Documents".to_string();
        assert!(destination_valid(&folder));
        assert_eq!(
            destination_preview(&folder),
            "Destination: /Documents/Projects"
        );
        folder.current_path = "/Projects/Sub".to_string();
        assert!(!destination_valid(&folder));

        let mut file = DestinationPickerState {
            open: true,
            sources: vec![DestinationSource {
                path: "/Design Notes.md".to_string(),
                name: "Design Notes.md".to_string(),
                is_dir: false,
                encrypted: false,
            }],
            current_path: "/".to_string(),
            loading: false,
            busy: false,
            entries: Some(Vec::new()),
            ..Default::default()
        };
        assert!(!destination_valid(&file));
        file.current_path = "/Documents".to_string();
        assert!(destination_valid(&file));
    }

    #[test]
    fn usage_labels_and_bar_values_handle_quotas() {
        let mut state = UsageUiState {
            server: "https://cloud.example.com".to_string(),
            username: "alice".to_string(),
            loading: true,
            info: None,
        };
        assert_eq!(usage_label(&state), "Loading…");
        state.loading = false;
        assert_eq!(usage_label(&state), "Unavailable");
        state.info = Some(UsageInfo {
            used_bytes: 1024,
            quota_bytes: Some(0),
            effective_quota_bytes: 0,
            used_percent: 0,
        });
        assert_eq!(usage_label(&state), "1.0 KB used");
        assert_eq!(state.info.as_ref().and_then(usage_bar_value), None);
        state.info = Some(UsageInfo {
            used_bytes: 1024,
            quota_bytes: None,
            effective_quota_bytes: 2048,
            used_percent: 50,
        });
        assert_eq!(usage_label(&state), "1.0 KB of 2.0 KB");
        assert_eq!(state.info.as_ref().and_then(usage_bar_value), Some(50.0));
        assert!(!usage_is_high(&state));
        state.info = Some(UsageInfo {
            used_bytes: 1900,
            quota_bytes: None,
            effective_quota_bytes: 2048,
            used_percent: 93,
        });
        assert!(usage_is_high(&state));
    }

    #[test]
    fn share_expiry_seconds_and_urls_are_normalized() {
        assert_eq!(share_expiry_seconds("1d"), 86_400);
        assert_eq!(share_expiry_seconds("7d"), 604_800);
        assert_eq!(share_expiry_seconds("30d"), 2_592_000);
        assert_eq!(share_expiry_seconds("never"), 0);
        let relative = ShareEntry {
            token: Some("tok".to_string()),
            ..Default::default()
        };
        assert_eq!(
            share_full_url("https://cloud.example.com/", &relative).as_deref(),
            Some("https://cloud.example.com/s/tok")
        );
        let absolute = ShareEntry {
            url: Some("https://other.example/s/x".to_string()),
            ..Default::default()
        };
        assert_eq!(
            share_full_url("https://cloud.example.com", &absolute).as_deref(),
            Some("https://other.example/s/x")
        );
    }

    #[test]
    fn share_labels_and_expiry_are_formatted() {
        assert_eq!(share_permission_label("read", false), "Can view");
        assert_eq!(share_permission_label("write", false), "Can edit");
        assert_eq!(share_permission_label("write", true), "Upload only");
        assert_eq!(share_expiry_label(None), "Never expires");
        assert_eq!(share_expiry_label(Some(0)), "Expired");
        assert!(share_is_expired(Some(0)));
        assert!(!share_is_expired(None));
        let future = config::now_ms() + 2 * 60 * 60 * 1000 + 30_000;
        assert_eq!(share_expiry_label(Some(future)), "Expires in 2h");
    }

    #[test]
    fn media_preview_type_maps_audio_and_video_extensions() {
        assert_eq!(
            media_preview_type("song.MP3"),
            Some(("audio/mpeg", MediaPreviewKind::Audio))
        );
        assert_eq!(
            media_preview_type("clip.webm"),
            Some(("video/webm", MediaPreviewKind::Video))
        );
        assert_eq!(
            media_preview_type("clip.mp4"),
            Some(("video/mp4", MediaPreviewKind::Video))
        );
        assert_eq!(media_preview_type("notes.txt"), None);
        assert_eq!(media_preview_type("README"), None);
    }

    #[test]
    fn audio_preview_time_and_progress_are_formatted() {
        assert_eq!(format_preview_time(0), "0:00");
        assert_eq!(format_preview_time(65_400), "1:05");
        let state = AudioPreviewState {
            position_ms: 30_000,
            duration_ms: Some(120_000),
            ..Default::default()
        };
        assert!((audio_preview_percent(&state) - 25.0).abs() < f32::EPSILON);
        let unknown = AudioPreviewState {
            position_ms: 30_000,
            duration_ms: None,
            ..Default::default()
        };
        assert_eq!(audio_preview_percent(&unknown), 0.0);
    }

    #[test]
    fn search_highlights_match_case_insensitively() {
        assert_eq!(
            highlight_ranges("Hello world hello", "hello"),
            vec![(0, 5), (12, 17)]
        );
        assert_eq!(highlight_ranges("abc", "zzz"), Vec::new());
        assert_eq!(highlight_ranges("aaaa", "aa"), vec![(0, 4)]);
        assert_eq!(highlight_ranges("one two", "two one"), vec![(0, 3), (4, 7)]);
        assert_eq!(highlight_ranges("café Café", "café"), vec![(0, 5), (6, 11)]);
    }
}
