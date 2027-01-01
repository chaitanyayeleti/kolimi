//! Files browser state and actions: navigation, filtering/sorting,
//! selection, folder/rename/move/copy/trash operations, uploads, downloads,
//! previews, versions, search and trash.

use std::sync::atomic::{AtomicU64, Ordering};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use nsh_base::{AlertDialogInput, alert_dialog};
use nsh_core::prelude::*;

pub use kolimi_client::api::BrowseEntry;
use kolimi_client::api::{
    ApiError, BrowseResponse, PreviewData, SearchHit, TrashEntry, VersionEntry, join_remote_path,
};
use kolimi_client::config;

use crate::storage;

use super::{
    api_client, current_account, format_size, recent, set_notice, spawn_detached, transfers,
};

#[derive(Debug, Clone, PartialEq, Default)]
pub struct FilesState {
    pub path: String,
    pub display_path: String,
    pub encrypted: bool,
    pub entries: Vec<BrowseEntry>,
    pub loaded: bool,
    pub loading: bool,
    pub error: String,
    pub selecting: bool,
    pub selected: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ViewMode {
    #[default]
    List,
    Grid,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SortKey {
    #[default]
    Name,
    Modified,
    Size,
}

impl SortKey {
    pub const fn label(self) -> &'static str {
        match self {
            SortKey::Name => "Name",
            SortKey::Modified => "Modified",
            SortKey::Size => "Size",
        }
    }

    const fn next(self) -> Self {
        match self {
            SortKey::Name => SortKey::Modified,
            SortKey::Modified => SortKey::Size,
            SortKey::Size => SortKey::Name,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct FilesPrefs {
    pub view: ViewMode,
    pub sort: SortKey,
    pub descending: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum OpenPage {
    #[default]
    None,
    Preview,
    Destination,
    Trash,
    Versions,
    Search,
    Share,
}

#[derive(Debug, Clone, PartialEq, Default)]
pub enum PreviewOutcome {
    #[default]
    Loading,
    Image(String),
    Text(String),
    Unsupported,
    Error(String),
}

#[derive(Debug, Clone, PartialEq, Default)]
pub struct PreviewState {
    pub path: String,
    pub display_path: String,
    pub name: String,
    pub size: u64,
    pub modified_at: i64,
    pub encrypted: bool,
    pub outcome: PreviewOutcome,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum MoveCopyOp {
    #[default]
    Move,
    Copy,
}

impl MoveCopyOp {
    pub const fn verb(self) -> &'static str {
        match self {
            MoveCopyOp::Move => "Move",
            MoveCopyOp::Copy => "Copy",
        }
    }

    pub const fn past_verb(self) -> &'static str {
        match self {
            MoveCopyOp::Move => "Moved",
            MoveCopyOp::Copy => "Copied",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Default)]
pub struct DestinationState {
    pub op: MoveCopyOp,
    pub sources: Vec<BrowseEntry>,
    pub path: String,
    pub display_path: String,
    pub encrypted: bool,
    pub entries: Vec<BrowseEntry>,
    pub loading: bool,
    pub error: String,
    pub busy: bool,
}

#[derive(Debug, Clone, PartialEq, Default)]
pub struct TrashState {
    pub entries: Vec<TrashEntry>,
    pub loading: bool,
    pub error: String,
    pub busy: bool,
}

#[derive(Debug, Clone, PartialEq, Default)]
pub struct VersionsState {
    pub path: String,
    pub name: String,
    pub entries: Vec<VersionEntry>,
    pub loading: bool,
    pub error: String,
    pub busy: bool,
}

#[derive(Debug, Clone, PartialEq, Default)]
pub struct SearchState {
    pub query: String,
    pub results: Option<Vec<SearchHit>>,
    pub loading: bool,
    pub error: String,
    pub searched: bool,
}

pub fn files_state() -> Signal<FilesState> {
    global::<FilesState>()
}

pub fn prefs() -> Signal<FilesPrefs> {
    global::<FilesPrefs>()
}

pub fn filter() -> Signal<String> {
    global::<String>()
}

pub fn open_page() -> Signal<OpenPage> {
    global::<OpenPage>()
}

pub fn preview_state() -> Signal<PreviewState> {
    global::<PreviewState>()
}

pub fn destination_state() -> Signal<DestinationState> {
    global::<DestinationState>()
}

pub fn trash_state() -> Signal<TrashState> {
    global::<TrashState>()
}

pub fn versions_state() -> Signal<VersionsState> {
    global::<VersionsState>()
}

pub fn search_state() -> Signal<SearchState> {
    global::<SearchState>()
}

static LOAD_GEN: AtomicU64 = AtomicU64::new(0);
static DEST_GEN: AtomicU64 = AtomicU64::new(0);
static PREVIEW_GEN: AtomicU64 = AtomicU64::new(0);
static VERSIONS_GEN: AtomicU64 = AtomicU64::new(0);
static TRASH_GEN: AtomicU64 = AtomicU64::new(0);
static SEARCH_GEN: AtomicU64 = AtomicU64::new(0);
static STAGING_NEXT: AtomicU64 = AtomicU64::new(1);

fn next_gen(counter: &AtomicU64) -> u64 {
    counter.fetch_add(1, Ordering::Relaxed) + 1
}

fn is_current(counter: &AtomicU64, generation: u64) -> bool {
    counter.load(Ordering::Relaxed) == generation
}

fn normalize_folder(path: &str) -> String {
    if path.trim().is_empty() {
        "/".to_string()
    } else {
        path.to_string()
    }
}

fn parent_of(path: &str) -> String {
    if path.is_empty() || path == "/" {
        return "/".to_string();
    }
    path.rsplit_once('/')
        .map(|(parent, _)| {
            if parent.is_empty() {
                "/".to_string()
            } else {
                parent.to_string()
            }
        })
        .unwrap_or_else(|| "/".to_string())
}

pub fn validate_entry_name(raw: &str) -> Result<String, String> {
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

/// Filters and sorts entries (folders first, then the selected key).
pub fn filtered_entries(
    entries: &[BrowseEntry],
    filter_text: &str,
    sort: SortKey,
    descending: bool,
) -> Vec<BrowseEntry> {
    let needle = filter_text.trim().to_lowercase();
    let mut visible: Vec<BrowseEntry> = entries
        .iter()
        .filter(|entry| needle.is_empty() || entry.name.to_lowercase().contains(&needle))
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
            SortKey::Modified => a.modified_at.cmp(&b.modified_at),
            SortKey::Size => a.size.cmp(&b.size),
            SortKey::Name => a.name.to_lowercase().cmp(&b.name.to_lowercase()),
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

/// Files to display for the current state/preferences.
pub fn visible_entries() -> Vec<BrowseEntry> {
    let entries = files_state().with(|state| state.entries.clone());
    let filter_text = filter().get();
    let prefs = prefs().get();
    filtered_entries(&entries, &filter_text, prefs.sort, prefs.descending)
}

pub fn entry_meta(entry: &BrowseEntry) -> String {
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
        parts.push(config::relative_time(Some(entry.modified_at)));
    }
    parts.join(" · ")
}

pub fn show_response(response: BrowseResponse) {
    let _ = next_gen(&LOAD_GEN);
    files_state().set(FilesState {
        display_path: response.path.clone(),
        encrypted: response.encrypted,
        path: response.path,
        entries: response.entries,
        loaded: true,
        loading: false,
        error: String::new(),
        selecting: false,
        selected: Vec::new(),
    });
}

pub fn reset_for_account() {
    let _ = next_gen(&LOAD_GEN);
    filter().set(String::new());
    open_page().set(OpenPage::None);
    files_state().set(FilesState::default());
}

/// Loads a remote folder into the Files tab.
pub fn load_files(path: String) {
    let path = normalize_folder(&path);
    let generation = next_gen(&LOAD_GEN);
    let same = files_state().with(|state| state.path == path && state.loaded);
    if !same {
        filter().set(String::new());
    }
    files_state().update(|state| {
        state.loading = true;
        state.error.clear();
        state.selecting = false;
        state.selected.clear();
        if !same {
            state.path = path.clone();
            state.display_path = path.clone();
            state.entries.clear();
            state.loaded = false;
        }
    });
    spawn_detached(async move {
        load_files_task(path, generation).await;
    });
}

async fn load_files_task(path: String, generation: u64) {
    let Some((server, username)) = current_account() else {
        if is_current(&LOAD_GEN, generation) {
            files_state().update(|state| {
                state.loading = false;
                state.error = "Add an account to browse files".to_string();
            });
        }
        return;
    };
    let client = match api_client(&server, &username) {
        Ok(client) => client,
        Err(error) => {
            if is_current(&LOAD_GEN, generation) {
                files_state().update(|state| {
                    state.loading = false;
                    state.error = error;
                });
            }
            return;
        }
    };
    let result: Result<(BrowseResponse, String), String> = async {
        let response = client
            .browse(&path)
            .await
            .map_err(|error| error.to_string())?;
        if response.encrypted {
            let account = super::e2ee::account_for(&server, &username)?;
            let (response, display) =
                kolimi_client::e2ee::decode_browse_response(&account, response).await?;
            Ok((response, display))
        } else {
            let display = response.path.clone();
            Ok((response, display))
        }
    }
    .await;
    match result {
        Ok((response, display_path)) => {
            if is_current(&LOAD_GEN, generation) {
                files_state().set(FilesState {
                    display_path,
                    encrypted: response.encrypted,
                    path: response.path,
                    entries: response.entries,
                    loaded: true,
                    loading: false,
                    error: String::new(),
                    selecting: false,
                    selected: Vec::new(),
                });
            }
        }
        Err(error) => {
            if is_current(&LOAD_GEN, generation) {
                files_state().update(|state| {
                    state.loading = false;
                    state.error = error.to_string();
                });
            }
        }
    }
}

/// Reloads the current folder, keeping the notice bar quiet.
pub fn refresh_files() {
    let path = normalize_folder(&files_state().get_untracked().path);
    load_files(path);
}

/// Reloads the current folder when an operation on `server`/`username` ends.
pub fn refresh_if_current(server: &str, username: &str) {
    if current_account()
        .as_ref()
        .map(|(s, u)| (s.as_str(), u.as_str()))
        == Some((server, username))
    {
        refresh_files();
    }
}

/// Navigates up one folder.
pub fn parent_folder() {
    let path = files_state().get_untracked().path;
    if path.is_empty() || path == "/" {
        return;
    }
    load_files(parent_of(&path));
}

pub fn set_view(view: ViewMode) {
    prefs().update(|prefs| prefs.view = view);
}

pub fn toggle_view() {
    prefs().update(|prefs| {
        prefs.view = match prefs.view {
            ViewMode::List => ViewMode::Grid,
            ViewMode::Grid => ViewMode::List,
        };
    });
}

pub fn cycle_sort() {
    prefs().update(|prefs| prefs.sort = prefs.sort.next());
}

pub fn toggle_sort_direction() {
    prefs().update(|prefs| prefs.descending = !prefs.descending);
}

pub fn set_filter(text: String) {
    filter().set(text);
}

pub fn toggle_selecting() {
    files_state().update(|state| {
        state.selecting = !state.selecting;
        if !state.selecting {
            state.selected.clear();
        }
    });
}

pub fn stop_selecting() {
    files_state().update(|state| {
        state.selecting = false;
        state.selected.clear();
    });
}

pub fn toggle_selected(path: String) {
    files_state().update(|state| {
        if let Some(index) = state.selected.iter().position(|item| item == &path) {
            state.selected.remove(index);
        } else {
            state.selected.push(path);
        }
    });
}

pub fn selected_entries() -> Vec<BrowseEntry> {
    let state = files_state().get_untracked();
    let FilesState {
        entries, selected, ..
    } = state;
    entries
        .into_iter()
        .filter(|entry| selected.contains(&entry.path))
        .collect()
}

/// Starts moving the selected items to another folder.
pub fn move_selected() {
    open_destination(MoveCopyOp::Move, selected_entries());
}

/// Starts copying the selected items to another folder.
pub fn copy_selected() {
    open_destination(MoveCopyOp::Copy, selected_entries());
}

/// Records recent activity then opens a folder or previews a file.
pub fn open_entry(entry: BrowseEntry) {
    if entry.is_dir() {
        recent::record_entry(&entry, true);
        load_files(entry.path);
    } else {
        open_preview(entry);
    }
}

pub fn open_recent(entry: recent::RecentEntry) {
    if entry.is_dir() {
        super::ui_state().update(|state| state.section = super::Section::Files);
        load_files(entry.path);
    } else {
        open_preview(BrowseEntry {
            name: entry.name,
            path: entry.path,
            kind: "file".to_string(),
            ..Default::default()
        });
    }
}

pub fn close_page() {
    open_page().set(OpenPage::None);
}

pub fn open_preview(entry: BrowseEntry) {
    recent::record_entry(&entry, false);
    let path = entry.path.clone();
    let encrypted = entry.encrypted || files_state().get_untracked().encrypted;
    preview_state().set(PreviewState {
        path: path.clone(),
        display_path: if entry.display_path.is_empty() {
            path.clone()
        } else {
            entry.display_path.clone()
        },
        name: entry.name,
        size: entry.size,
        modified_at: entry.modified_at,
        encrypted,
        outcome: PreviewOutcome::Loading,
    });
    open_page().set(OpenPage::Preview);
    load_preview(path);
}

pub fn retry_preview() {
    let path = preview_state().get_untracked().path;
    preview_state().update(|state| state.outcome = PreviewOutcome::Loading);
    load_preview(path);
}

fn load_preview(path: String) {
    let generation = next_gen(&PREVIEW_GEN);
    let encrypted = preview_state().get_untracked().encrypted;
    spawn_detached(async move {
        let Some((server, username)) = current_account() else {
            if is_current(&PREVIEW_GEN, generation) {
                preview_state().update(|state| {
                    state.outcome = PreviewOutcome::Error("No account selected".to_string());
                });
            }
            return;
        };
        let outcome: PreviewOutcome = if encrypted {
            let account = match super::e2ee::account_for(&server, &username) {
                Ok(account) => account,
                Err(error) => {
                    if is_current(&PREVIEW_GEN, generation)
                        && preview_state().get_untracked().path == path
                    {
                        preview_state()
                            .update(|state| state.outcome = PreviewOutcome::Error(error));
                    }
                    return;
                }
            };
            match kolimi_client::e2ee::decrypt_encrypted_file_bytes(&account, path.clone()).await {
                Ok((_name, bytes)) => {
                    if let Some(uri) = preview_image_uri(&bytes) {
                        PreviewOutcome::Image(uri)
                    } else if media_preview_type(&path) {
                        PreviewOutcome::Unsupported
                    } else if !bytes.iter().take(8192).any(|byte| *byte == 0) {
                        PreviewOutcome::Text(preview_excerpt(&String::from_utf8_lossy(&bytes)))
                    } else {
                        PreviewOutcome::Unsupported
                    }
                }
                Err(error) => PreviewOutcome::Error(error),
            }
        } else {
            let result: Result<PreviewData, ApiError> = async {
                let client = api_client(&server, &username).map_err(ApiError::Rejected)?;
                client.preview(&path, 512).await
            }
            .await;
            match result {
                Ok(PreviewData::Image(bytes)) => PreviewOutcome::Image(format!(
                    "data:image/png;base64,{}",
                    BASE64.encode(&bytes)
                )),
                Ok(PreviewData::Text(text)) => PreviewOutcome::Text(preview_excerpt(&text)),
                Err(ApiError::Unsupported) => PreviewOutcome::Unsupported,
                Err(error) => PreviewOutcome::Error(error.to_string()),
            }
        };
        if !is_current(&PREVIEW_GEN, generation) {
            return;
        }
        if preview_state().get_untracked().path != path {
            return;
        }
        preview_state().update(|state| state.outcome = outcome);
    });
}

fn preview_image_uri(bytes: &[u8]) -> Option<String> {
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
    Some(format!("data:{mime};base64,{}", BASE64.encode(bytes)))
}

fn media_preview_type(path: &str) -> bool {
    let extension = path
        .rsplit_once('.')
        .map(|(_, extension)| extension.to_ascii_lowercase())
        .unwrap_or_default();
    matches!(
        extension.as_str(),
        "mp3"
            | "wav"
            | "ogg"
            | "oga"
            | "opus"
            | "flac"
            | "m4a"
            | "aac"
            | "mp4"
            | "m4v"
            | "webm"
            | "mov"
            | "mkv"
    )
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

fn preview_entry() -> BrowseEntry {
    let state = preview_state().get_untracked();
    BrowseEntry {
        name: state.name,
        path: state.path,
        kind: "file".to_string(),
        size: state.size,
        modified_at: state.modified_at,
        encrypted: state.encrypted,
        ..Default::default()
    }
}

/// Opens the action sheet for one folder/file.
pub fn prompt_entry_actions(entry: BrowseEntry) {
    let is_dir = entry.is_dir();
    let name = entry.name.clone();
    let mut dialog = alert_dialog()
        .title(name)
        .description(entry.path.clone())
        .action_sheet()
        .cancel("cancel", "Cancel")
        .action("open", if is_dir { "Open" } else { "Preview" })
        .action("rename", "Rename")
        .action("move", "Move…")
        .action("copy", "Copy…")
        .action("share", "Share…")
        .action("trash", "Move to trash");
    if !is_dir {
        dialog = dialog
            .action("download", "Download")
            .action("open_system", "Open with system app")
            .action("versions", "Versions");
    }
    let answer = dialog.show();
    spawn_detached(async move {
        let Ok(result) = answer.await else {
            return;
        };
        match result.action.as_deref() {
            Some("open") => open_entry(entry),
            Some("rename") => prompt_rename(entry),
            Some("move") => open_destination(MoveCopyOp::Move, vec![entry]),
            Some("copy") => open_destination(MoveCopyOp::Copy, vec![entry]),
            Some("share") => super::sharing::open_share(entry),
            Some("trash") => prompt_trash_entries(vec![entry]),
            Some("download") => {
                transfers::queue_download(&entry.name, &entry.path, false, entry.encrypted)
            }
            Some("open_system") => {
                transfers::queue_download(&entry.name, &entry.path, true, entry.encrypted)
            }
            Some("versions") => open_versions(entry),
            _ => {}
        }
    });
}

/// Previews actions for the currently previewed file.
pub fn prompt_preview_actions() {
    prompt_entry_actions(preview_entry());
}

pub fn preview_download(open_after: bool) {
    let entry = preview_entry();
    transfers::queue_download(&entry.name, &entry.path, open_after, entry.encrypted);
}

pub fn preview_share() {
    let entry = preview_entry();
    super::sharing::open_share(entry);
}

pub fn preview_rename() {
    prompt_rename(preview_entry());
}

pub fn preview_move(op: MoveCopyOp) {
    open_destination(op, vec![preview_entry()]);
}

pub fn preview_trash() {
    prompt_trash_entries(vec![preview_entry()]);
}

pub fn preview_versions() {
    open_versions(preview_entry());
}

/// Lists folder names shown in the destination picker.
pub fn destination_folders() -> Vec<BrowseEntry> {
    destination_state()
        .with(|state| state.entries.clone())
        .into_iter()
        .filter(BrowseEntry::is_dir)
        .collect()
}

/// Opens the move/copy destination picker at the root.
pub fn open_destination(op: MoveCopyOp, sources: Vec<BrowseEntry>) {
    if sources.is_empty() {
        return;
    }
    destination_state().set(DestinationState {
        op,
        sources,
        path: "/".to_string(),
        display_path: "/".to_string(),
        encrypted: false,
        entries: Vec::new(),
        loading: true,
        error: String::new(),
        busy: false,
    });
    open_page().set(OpenPage::Destination);
    load_destination("/".to_string());
}

fn load_destination(path: String) {
    let path = normalize_folder(&path);
    let generation = next_gen(&DEST_GEN);
    destination_state().update(|state| {
        state.path = path.clone();
        state.display_path = path.clone();
        state.encrypted = false;
        state.loading = true;
        state.error.clear();
        state.entries.clear();
    });
    spawn_detached(async move {
        let result: Result<(BrowseResponse, String), String> = async {
            let Some((server, username)) = current_account() else {
                return Err("No account selected".to_string());
            };
            let client = api_client(&server, &username)?;
            let response = client
                .browse(&path)
                .await
                .map_err(|error| error.to_string())?;
            if response.encrypted {
                let account = super::e2ee::account_for(&server, &username)?;
                let (response, display) =
                    kolimi_client::e2ee::decode_browse_response(&account, response).await?;
                Ok((response, display))
            } else {
                let display = response.path.clone();
                Ok((response, display))
            }
        }
        .await;
        if !is_current(&DEST_GEN, generation) {
            return;
        }
        match result {
            Ok((response, display_path)) => {
                destination_state().update(|state| {
                    state.path = response.path;
                    state.display_path = display_path;
                    state.encrypted = response.encrypted;
                    state.entries = response.entries;
                    state.loading = false;
                    state.error.clear();
                });
            }
            Err(error) => {
                destination_state().update(|state| {
                    state.loading = false;
                    state.error = error;
                });
            }
        }
    });
}

pub fn destination_open_folder(path: String) {
    load_destination(path);
}

pub fn destination_up() {
    let path = destination_state().get_untracked().path;
    if path.is_empty() || path == "/" {
        return;
    }
    load_destination(parent_of(&path));
}

pub fn destination_cancel() {
    let _ = next_gen(&DEST_GEN);
    open_page().set(OpenPage::None);
}

/// Runs the move/copy operations into the picker's current folder.
pub fn choose_destination() {
    let state = destination_state().get_untracked();
    if state.busy || state.sources.is_empty() {
        return;
    }
    let target = normalize_folder(&state.path);
    let target_encrypted = state.encrypted;
    if state
        .sources
        .iter()
        .any(|source| source.encrypted && source.is_dir())
    {
        set_notice("Encrypted folders cannot be moved or copied yet", true);
        return;
    }
    if state.op == MoveCopyOp::Copy && state.sources.iter().any(|source| source.encrypted) {
        set_notice(
            "Copying encrypted files is not supported yet. Download and upload instead.",
            true,
        );
        return;
    }
    if target_encrypted && state.sources.iter().any(|source| !source.encrypted) {
        set_notice(
            "Only encrypted items can move into an encrypted folder. Upload plaintext files to encrypt them.",
            true,
        );
        return;
    }
    if state.op == MoveCopyOp::Move
        && !target_encrypted
        && state.sources.iter().any(|source| source.encrypted)
    {
        set_notice(
            "Encrypted items can only move between encrypted folders",
            true,
        );
        return;
    }
    let mut operations: Vec<(String, String, String)> = Vec::new();
    for source in &state.sources {
        let dest = join_remote_path(&target, &source.name);
        if source.is_dir()
            && (dest == source.path
                || target == source.path
                || target.starts_with(&format!("{}/", source.path.trim_end_matches('/'))))
        {
            if state.op == MoveCopyOp::Move && target == parent_of(&source.path) {
                continue;
            }
            set_notice(
                if state.op == MoveCopyOp::Move {
                    "Cannot move a folder into itself"
                } else {
                    "Cannot copy a folder into itself"
                },
                true,
            );
            return;
        }
        if dest == source.path {
            if state.op == MoveCopyOp::Move {
                continue;
            }
            set_notice("An item with that name already exists in this folder", true);
            return;
        }
        operations.push((source.path.clone(), source.name.clone(), dest));
    }
    if operations.is_empty() {
        destination_cancel();
        return;
    }
    let op = state.op;
    let target_notice = if operations.len() == 1 {
        String::new()
    } else {
        format!("{} {} items", op.past_verb(), operations.len())
    };
    destination_state().update(|state| {
        state.busy = true;
        state.error.clear();
    });
    spawn_detached(async move {
        let result: Result<(usize, Vec<String>), String> = async {
            let Some((server, username)) = current_account() else {
                return Err("No account selected".to_string());
            };
            let encoded_names: Vec<String> = if target_encrypted {
                super::e2ee::encrypt_names(
                    &server,
                    &username,
                    target.clone(),
                    operations.iter().map(|(_, name, _)| name.clone()).collect(),
                )
                .await?
            } else {
                Vec::new()
            };
            let client = api_client(&server, &username)?;
            let mut done = 0_usize;
            let mut failures = Vec::new();
            for (index, (from, name, _)) in operations.iter().enumerate() {
                let target_name = encoded_names
                    .get(index)
                    .cloned()
                    .unwrap_or_else(|| name.clone());
                let to = join_remote_path(&target, &target_name);
                let outcome = match op {
                    MoveCopyOp::Move => client.move_node(from, &to).await,
                    MoveCopyOp::Copy => client.copy_node(from, &to).await,
                };
                match outcome {
                    Ok(()) => done += 1,
                    Err(error) => failures.push(format!("{name}: {error}")),
                }
            }
            Ok((done, failures))
        }
        .await;
        match result {
            Ok((done, failures)) => {
                if failures.is_empty() {
                    set_notice(
                        if target_notice.is_empty() {
                            format!("{} item", op.past_verb())
                        } else {
                            target_notice
                        },
                        false,
                    );
                    let _ = next_gen(&DEST_GEN);
                    open_page().set(OpenPage::None);
                    refresh_files();
                    if done == 0 {
                        set_notice("Nothing was changed", false);
                    }
                } else {
                    destination_state().update(|state| {
                        state.busy = false;
                        state.error = failures.join("; ");
                    });
                    set_notice(format!("Failed: {}", failures.join("; ")), true);
                }
            }
            Err(error) => {
                destination_state().update(|state| {
                    state.busy = false;
                    state.error = error.clone();
                });
                set_notice(error, true);
            }
        }
    });
}

/// Prompts for a new folder name in the current folder and creates it.
pub fn prompt_new_folder() {
    let parent = normalize_folder(&files_state().get_untracked().path);
    let answer = alert_dialog()
        .title("New folder")
        .description(format!("Create a folder in {parent}"))
        .input(
            AlertDialogInput::new()
                .placeholder("Folder name")
                .required(true),
        )
        .cancel("cancel", "Cancel")
        .action("create", "Create")
        .show();
    spawn_detached(async move {
        let Ok(result) = answer.await else {
            return;
        };
        if result.action.as_deref() != Some("create") {
            return;
        }
        let raw = result.value.as_deref().unwrap_or_default();
        let name = match validate_entry_name(raw) {
            Ok(name) => name,
            Err(error) => {
                set_notice(error, true);
                return;
            }
        };
        let Some((server, username)) = current_account() else {
            set_notice("Add an account first", true);
            return;
        };
        let encrypted = files_state().get_untracked().encrypted;
        let outcome: Result<(), String> = async {
            let stored_name = if encrypted {
                super::e2ee::encrypt_names(&server, &username, parent.clone(), vec![name.clone()])
                    .await?
                    .into_iter()
                    .next()
                    .unwrap_or_else(|| name.clone())
            } else {
                name.clone()
            };
            let client = api_client(&server, &username)?;
            client
                .create_folder(&parent, &stored_name)
                .await
                .map_err(|error| error.to_string())
        }
        .await;
        match outcome {
            Ok(()) => {
                set_notice(format!("Created folder {name}"), false);
                refresh_if_current(&server, &username);
            }
            Err(error) => set_notice(error, true),
        }
    });
}

/// Prompts for a new name and renames/moves the item in place.
pub fn prompt_rename(entry: BrowseEntry) {
    let old_name = entry.name.clone();
    let answer = alert_dialog()
        .title("Rename")
        .description(format!("Rename “{old_name}”"))
        .input(
            AlertDialogInput::new()
                .default_value(old_name.clone())
                .select_text_on_focus(true)
                .required(true),
        )
        .cancel("cancel", "Cancel")
        .action("rename", "Rename")
        .show();
    spawn_detached(async move {
        let Ok(result) = answer.await else {
            return;
        };
        if result.action.as_deref() != Some("rename") {
            return;
        }
        let raw = result.value.as_deref().unwrap_or_default();
        let new_name = match validate_entry_name(raw) {
            Ok(name) => name,
            Err(error) => {
                set_notice(error, true);
                return;
            }
        };
        if new_name == old_name {
            return;
        }
        let Some((server, username)) = current_account() else {
            set_notice("Add an account first", true);
            return;
        };
        if files_state().get_untracked().encrypted && entry.is_dir() {
            set_notice("Renaming encrypted folders is not supported yet", true);
            return;
        }
        let parent = parent_of(&entry.path);
        let encrypted = files_state().get_untracked().encrypted;
        let outcome: Result<String, String> = async {
            let stored_name = if encrypted {
                super::e2ee::encrypt_names(
                    &server,
                    &username,
                    parent.clone(),
                    vec![new_name.clone()],
                )
                .await?
                .into_iter()
                .next()
                .unwrap_or_else(|| new_name.clone())
            } else {
                new_name.clone()
            };
            let new_path = join_remote_path(&parent, &stored_name);
            let client = api_client(&server, &username)?;
            client
                .move_node(&entry.path, &new_path)
                .await
                .map_err(|error| error.to_string())?;
            Ok(new_path)
        }
        .await;
        match outcome {
            Ok(new_path) => {
                if preview_state().get_untracked().path == entry.path {
                    preview_state().update(|state| {
                        state.path = new_path;
                        state.name = new_name.clone();
                        if let Some((parent, _)) = state.display_path.rsplit_once('/') {
                            state.display_path = format!("{parent}/{new_name}");
                        } else {
                            state.display_path = new_name.clone();
                        }
                    });
                }
                set_notice(format!("Renamed to {new_name}"), false);
                refresh_if_current(&server, &username);
            }
            Err(error) => set_notice(error, true),
        }
    });
}

fn prompt_trash_entries(entries: Vec<BrowseEntry>) {
    if entries.is_empty() {
        return;
    }
    let count = entries.len();
    let title = if count == 1 {
        format!("Move “{}” to trash?", entries[0].name)
    } else {
        format!("Move {count} selected items to trash?")
    };
    let answer = alert_dialog()
        .title(title)
        .description("You can restore items from Trash later.")
        .cancel("cancel", "Cancel")
        .destructive("trash", "Move to trash")
        .show();
    spawn_detached(async move {
        let Ok(result) = answer.await else {
            return;
        };
        if result.action.as_deref() != Some("trash") {
            return;
        }
        let Some((server, username)) = current_account() else {
            set_notice("Add an account first", true);
            return;
        };
        let outcome: Result<(usize, Vec<String>), String> = async {
            let client = api_client(&server, &username)?;
            let mut done = 0_usize;
            let mut failures = Vec::new();
            for entry in &entries {
                match client.trash_path(&entry.path).await {
                    Ok(()) => done += 1,
                    Err(error) => failures.push(format!("{}: {error}", entry.name)),
                }
            }
            Ok((done, failures))
        }
        .await;
        let preview_path = preview_state().get_untracked().path;
        if entries.iter().any(|entry| entry.path == preview_path) {
            open_page().set(OpenPage::None);
        }
        match outcome {
            Ok((done, failures)) if failures.is_empty() => {
                set_notice(
                    format!(
                        "Moved {done} item{} to trash",
                        if done == 1 { "" } else { "s" }
                    ),
                    false,
                );
                stop_selecting();
                refresh_if_current(&server, &username);
            }
            Ok((done, failures)) => {
                set_notice(
                    format!("Moved {done}; failed: {}", failures.join("; ")),
                    true,
                );
                stop_selecting();
                refresh_if_current(&server, &username);
            }
            Err(error) => set_notice(error, true),
        }
    });
}

pub fn trash_selected() {
    prompt_trash_entries(selected_entries());
}

pub fn prompt_trash_preview() {
    prompt_trash_entries(vec![preview_entry()]);
}

/// Opens an action sheet for the selected items (Move/Copy/Trash).
pub fn prompt_selected_actions() {
    let entries = selected_entries();
    if entries.is_empty() {
        return;
    }
    let title = format!(
        "{} selected item{}",
        entries.len(),
        if entries.len() == 1 { "" } else { "s" }
    );
    let answer = alert_dialog()
        .title(title)
        .action_sheet()
        .cancel("cancel", "Cancel")
        .action("move", "Move…")
        .action("copy", "Copy…")
        .action("trash", "Move to trash")
        .show();
    spawn_detached(async move {
        let Ok(result) = answer.await else {
            return;
        };
        match result.action.as_deref() {
            Some("move") => open_destination(MoveCopyOp::Move, entries),
            Some("copy") => open_destination(MoveCopyOp::Copy, entries),
            Some("trash") => prompt_trash_entries(entries),
            _ => {}
        }
    });
}

/// Opens the system file picker and queues chunked uploads into the current
/// folder, staging copies in app-private temp storage (`0600`).
pub fn pick_and_upload() {
    let files_snapshot = files_state().get_untracked();
    let folder = normalize_folder(&files_snapshot.path);
    let encrypted = files_snapshot.encrypted;
    spawn_detached(async move {
        match file_dialog().open_files().await {
            Ok(paths) if !paths.is_empty() => {
                if current_account().is_none() {
                    set_notice("Sign in before uploading files", true);
                    return;
                }
                let temp = match storage::temp_dir() {
                    Ok(dir) => dir,
                    Err(error) => {
                        set_notice(error, true);
                        return;
                    }
                };
                let mut queued = 0_usize;
                let mut rejected = 0_usize;
                for path in paths {
                    let Some(name) = path
                        .file_name()
                        .map(|name| name.to_string_lossy().into_owned())
                    else {
                        rejected += 1;
                        continue;
                    };
                    if validate_entry_name(&name).is_err() {
                        rejected += 1;
                        continue;
                    }
                    let id = STAGING_NEXT.fetch_add(1, Ordering::Relaxed);
                    let staging = temp.join(format!("upload-{}-{id}", config::now_ms()));
                    let copied = std::fs::copy(&path, &staging)
                        .map_err(|error| format!("could not read picked file: {error}"))
                        .and_then(|_| storage::protect_file(&staging));
                    if let Err(error) = copied {
                        let _ = std::fs::remove_file(&staging);
                        set_notice(error, true);
                        rejected += 1;
                        continue;
                    }
                    let remote = join_remote_path(&folder, &name);
                    transfers::enqueue_upload(name, remote, staging, encrypted, folder.clone());
                    queued += 1;
                }
                if queued > 0 {
                    set_notice(
                        format!(
                            "Uploading {queued} file{}",
                            if queued == 1 { "" } else { "s" }
                        ),
                        false,
                    );
                }
                if rejected > 0 {
                    set_notice(format!("{rejected} file(s) could not be uploaded"), true);
                }
            }
            Ok(_) => {}
            Err(error) => set_notice(format!("file picker failed: {error}"), true),
        }
    });
}

/// Opens the Trash page and loads deleted items.
pub fn open_trash() {
    trash_state().set(TrashState {
        entries: Vec::new(),
        loading: true,
        error: String::new(),
        busy: false,
    });
    open_page().set(OpenPage::Trash);
    load_trash();
}

fn load_trash() {
    let generation = next_gen(&TRASH_GEN);
    trash_state().update(|state| {
        state.loading = true;
        state.error.clear();
    });
    spawn_detached(async move {
        let result = async {
            let Some((server, username)) = current_account() else {
                return Err("No account selected".to_string());
            };
            let client = api_client(&server, &username)?;
            client
                .list_trash()
                .await
                .map(|response| response.entries)
                .map_err(|error| error.to_string())
        }
        .await;
        if !is_current(&TRASH_GEN, generation) {
            return;
        }
        match result {
            Ok(entries) => {
                trash_state().update(|state| {
                    state.entries = entries;
                    state.loading = false;
                    state.error.clear();
                });
            }
            Err(error) => {
                trash_state().update(|state| {
                    state.loading = false;
                    state.error = error;
                });
            }
        }
    });
}

pub fn refresh_trash() {
    load_trash();
}

pub fn restore_trash_item(entry: TrashEntry) {
    if trash_state().get_untracked().busy {
        return;
    }
    trash_state().update(|state| state.busy = true);
    spawn_detached(async move {
        let Some((server, username)) = current_account() else {
            trash_state().update(|state| state.busy = false);
            set_notice("Add an account first", true);
            return;
        };
        let outcome = async {
            let client = api_client(&server, &username)?;
            client
                .restore_trash(entry.id)
                .await
                .map_err(|error| error.to_string())
        }
        .await;
        trash_state().update(|state| state.busy = false);
        match outcome {
            Ok(()) => {
                set_notice(format!("Restored {}", entry.name), false);
                refresh_trash();
                refresh_if_current(&server, &username);
            }
            Err(error) => set_notice(error, true),
        }
    });
}

pub fn prompt_purge_trash(entry: TrashEntry) {
    let name = entry.name.clone();
    let answer = alert_dialog()
        .title(format!("Delete “{name}” permanently?"))
        .description("This cannot be undone.")
        .cancel("cancel", "Cancel")
        .destructive("purge", "Delete permanently")
        .show();
    spawn_detached(async move {
        let Ok(result) = answer.await else {
            return;
        };
        if result.action.as_deref() != Some("purge") {
            return;
        }
        let Some((server, username)) = current_account() else {
            set_notice("Add an account first", true);
            return;
        };
        let outcome = async {
            let client = api_client(&server, &username)?;
            client
                .purge_trash(entry.id)
                .await
                .map_err(|error| error.to_string())
        }
        .await;
        match outcome {
            Ok(()) => {
                set_notice(format!("Deleted {name} permanently"), false);
                refresh_trash();
            }
            Err(error) => set_notice(error, true),
        }
    });
}

/// Opens the versions page for a file.
pub fn open_versions(entry: BrowseEntry) {
    if entry.is_dir() {
        return;
    }
    versions_state().set(VersionsState {
        path: entry.path,
        name: entry.name,
        entries: Vec::new(),
        loading: true,
        error: String::new(),
        busy: false,
    });
    open_page().set(OpenPage::Versions);
    load_versions();
}

fn load_versions() {
    let snapshot = versions_state().get_untracked();
    let generation = next_gen(&VERSIONS_GEN);
    versions_state().update(|state| {
        state.loading = true;
        state.error.clear();
    });
    spawn_detached(async move {
        let result = async {
            let Some((server, username)) = current_account() else {
                return Err("No account selected".to_string());
            };
            let client = api_client(&server, &username)?;
            client
                .list_versions(&snapshot.path)
                .await
                .map_err(|error| error.to_string())
        }
        .await;
        if !is_current(&VERSIONS_GEN, generation) {
            return;
        }
        match result {
            Ok(entries) => {
                versions_state().update(|state| {
                    state.entries = entries;
                    state.loading = false;
                    state.error.clear();
                });
            }
            Err(error) => {
                versions_state().update(|state| {
                    state.loading = false;
                    state.error = error;
                });
            }
        }
    });
}

pub fn refresh_versions() {
    load_versions();
}

pub fn prompt_restore_version(version: VersionEntry) {
    let snapshot = versions_state().get_untracked();
    if snapshot.busy {
        return;
    }
    let name = snapshot.name.clone();
    let answer = alert_dialog()
        .title(format!("Restore an older version of “{name}”?"))
        .description("It becomes the current file again; the current content stays as a version.")
        .cancel("cancel", "Cancel")
        .action("restore", "Restore")
        .show();
    spawn_detached(async move {
        let Ok(result) = answer.await else {
            return;
        };
        if result.action.as_deref() != Some("restore") {
            return;
        }
        let snapshot = versions_state().get_untracked();
        if snapshot.busy || snapshot.path.is_empty() {
            return;
        }
        versions_state().update(|state| state.busy = true);
        let path = snapshot.path.clone();
        let outcome = async {
            let Some((server, username)) = current_account() else {
                return Err("No account selected".to_string());
            };
            let client = api_client(&server, &username)?;
            client
                .restore_version(version.id, &path)
                .await
                .map_err(|error| error.to_string())
        }
        .await;
        versions_state().update(|state| state.busy = false);
        match outcome {
            Ok(()) => {
                set_notice("Version restored", false);
                refresh_versions();
                refresh_files();
            }
            Err(error) => set_notice(error, true),
        }
    });
}

/// Opens the server search page.
pub fn open_search() {
    search_state().set(SearchState::default());
    open_page().set(OpenPage::Search);
}

pub fn run_search(query: String) {
    let query = query.trim().to_string();
    if query.is_empty() {
        search_state().set(SearchState {
            searched: true,
            ..Default::default()
        });
        return;
    }
    let generation = next_gen(&SEARCH_GEN);
    search_state().update(|state| {
        state.query = query.clone();
        state.loading = true;
        state.results = None;
        state.error.clear();
        state.searched = true;
    });
    spawn_detached(async move {
        let result = async {
            let Some((server, username)) = current_account() else {
                return Err("No account selected".to_string());
            };
            let client = api_client(&server, &username)?;
            client
                .search(&query, 50)
                .await
                .map(|response| response.results)
                .map_err(|error| error.to_string())
        }
        .await;
        if !is_current(&SEARCH_GEN, generation) {
            return;
        }
        match result {
            Ok(results) => {
                search_state().update(|state| {
                    state.results = Some(results);
                    state.loading = false;
                    state.error.clear();
                });
            }
            Err(error) => {
                search_state().update(|state| {
                    state.loading = false;
                    state.error = error;
                });
            }
        }
    });
}

pub fn open_search_hit(hit: SearchHit) {
    recent::record_meta(&hit.path, &hit.name, hit.is_dir);
    if hit.is_dir {
        close_page();
        super::ui_state().update(|state| state.section = super::Section::Files);
        load_files(hit.path);
    } else {
        open_preview(BrowseEntry {
            name: hit.name,
            path: hit.path,
            kind: "file".to_string(),
            size: hit.size,
            modified_at: hit.modified_at,
            ..Default::default()
        });
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
    use super::*;

    fn entry(name: &str, kind: &str, size: u64) -> BrowseEntry {
        BrowseEntry {
            name: name.to_string(),
            path: format!("/{name}"),
            kind: kind.to_string(),
            size,
            ..Default::default()
        }
    }

    #[test]
    fn entry_names_are_validated() {
        assert_eq!(validate_entry_name(" Docs ").unwrap(), "Docs");
        assert!(validate_entry_name("").is_err());
        assert!(validate_entry_name("..").is_err());
        assert!(validate_entry_name("a/b").is_err());
        assert!(validate_entry_name("a\\b").is_err());
    }

    #[test]
    fn filtering_and_sorting_keep_folders_first() {
        let entries = vec![
            entry("b.txt", "file", 30),
            entry("a", "dir", 0),
            entry("a.txt", "file", 10),
            entry("c", "dir", 0),
        ];
        let sorted = filtered_entries(&entries, "", SortKey::Name, false);
        let names: Vec<&str> = sorted.iter().map(|entry| entry.name.as_str()).collect();
        assert_eq!(names, vec!["a", "c", "a.txt", "b.txt"]);

        let filtered = filtered_entries(&entries, "A", SortKey::Size, true);
        let names: Vec<&str> = filtered.iter().map(|entry| entry.name.as_str()).collect();
        assert_eq!(names, vec!["a", "a.txt"]);
    }
}
