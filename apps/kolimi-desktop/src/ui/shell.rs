//! The main native Kolimi shell: sidebar navigation, header, screen
//! placeholders, inspector, command palette, transfer tray and status bar.

use std::sync::atomic::{AtomicU64, Ordering};

use nsh_base::button as base_button;
use nsh_core::element::desktop::{Window, window as app_window};
use nsh_core::element::on_key_with_handle;
use nsh_core::prelude::*;

use crate::api::{BrowseEntry, BrowseResponse};
use crate::config::relative_time;
use crate::store;
use crate::ui::kit::file::{file_row, file_tile, inspector_action, inspector_field, upload_item};
use crate::ui::kit::overlay::{CommandAction, command_palette, matching_actions};
use crate::ui::kit::prelude::*;
use crate::ui::toast;
use crate::ui::{accounts, gallery};

/// Main navigation sections.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Section {
    #[default]
    Files,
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
struct UploadState(Vec<UploadEntry>);

#[derive(Clone, PartialEq)]
struct UploadEntry {
    id: u64,
    name: String,
    detail: String,
    progress: f32,
}

#[derive(Clone, Default, PartialEq)]
struct FilesUiState {
    server: String,
    username: String,
    path: String,
    loading: bool,
    error: Option<String>,
    response: Option<BrowseResponse>,
    history: Vec<String>,
    history_index: usize,
    selected: Option<String>,
}

#[derive(Clone, Copy, Default, PartialEq, Eq)]
struct FilesJob(u64);

/// The active main-window section.
pub fn section() -> Section {
    global::<ActiveSection>().get().0
}

/// Switches the main window to `next`.
pub fn navigate(next: Section) {
    global::<ActiveSection>().set(ActiveSection(next));
    close_palette();
}

fn set_inspector_open(open: bool) {
    global::<InspectorOpen>().set(InspectorOpen(open));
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

fn uploads() -> Signal<UploadState> {
    global::<UploadState>()
}

fn next_upload_id() -> u64 {
    static NEXT: AtomicU64 = AtomicU64::new(1);
    NEXT.fetch_add(1, Ordering::Relaxed)
}

fn add_upload(name: String, detail: impl Into<String>) {
    let entry = UploadEntry {
        id: next_upload_id(),
        name,
        detail: detail.into(),
        progress: 0.0,
    };
    uploads().update(|state| state.0.push(entry));
}

fn remove_upload(id: u64) {
    uploads().update(|state| state.0.retain(|entry| entry.id != id));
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
        let pass_through = !palette_is_open();
        escape.set_pass_through(pass_through);
        down.set_pass_through(pass_through);
        up.set_pass_through(pass_through);
        enter.set_pass_through(pass_through);
    });
}

/// The main native Kolimi window.
pub fn window() -> Window {
    let mut attributes = nsh_core::desktop::WindowAttributes::default();
    attributes.min_size = Some(Some(size(px(960.0), px(600.0))));
    app_window()
        .id("main")
        .title("Kolimi")
        .default_size(size(px(1240.0), px(800.0)))
        .attributes(attributes)
        .open(store::main_open())
        .on_open_change(|change| {
            if !change.open {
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

fn sidebar() -> impl IntoElement {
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
                    ),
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
    store::settings().with(|settings| match settings.accounts.first() {
        Some(account) => format!("{} @ {}", account.username, account.server),
        None => "No server connected".to_string(),
    })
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
        Section::Shared => placeholder_screen(
            Icon::Shared,
            "Shared with you",
            "Received shares, owned shares, groups and public links will appear here in Phase 4.",
            "Share and link management is next after the native file workspace.",
        ),
        Section::Recent => placeholder_screen(
            Icon::Recent,
            "Recent activity",
            "A lightweight activity view for recent uploads, downloads, shares and sync events.",
            "This view will be filled from real server activity once file operations land.",
        ),
        Section::Trash => placeholder_screen(
            Icon::Trash,
            "Trash",
            "Restore deleted files or remove them permanently from your server.",
            "Trash actions arrive with the native file workspace in Phase 3.",
        ),
        Section::Settings => settings_screen(),
        Section::Admin => placeholder_screen(
            Icon::Admin,
            "Administration",
            "User, invite, group and audit tools for server administrators.",
            "Admin mutations keep re-auth requirements and arrive in Phase 5.",
        ),
        Section::Gallery => gallery::screen().into_element(),
    }
}

fn placeholder_screen(
    glyph: Icon,
    title: &'static str,
    body: &'static str,
    note: &'static str,
) -> AnyElement {
    view()
        .flex_col()
        .flex_1()
        .h_full()
        .items_center()
        .justify_center()
        .p(px(space::XXL))
        .child(
            view()
                .w_full()
                .max_w(px(620.0))
                .flex_col()
                .gap(px(space::MD))
                .child(empty_state(
                    glyph,
                    title,
                    body,
                    Some(button_icon(
                        Icon::Key,
                        "Open Accounts & Sync",
                        ButtonKind::Secondary,
                        false,
                        || navigate(Section::Settings),
                    )),
                ))
                .child(
                    text(note)
                        .text_size(px(type_size::SMALL))
                        .text_color(FAINT)
                        .text_center(),
                ),
        )
        .into_element()
}

fn files_ui() -> Signal<FilesUiState> {
    global::<FilesUiState>()
}

fn next_files_job() -> u64 {
    static NEXT: AtomicU64 = AtomicU64::new(1);
    NEXT.fetch_add(1, Ordering::Relaxed)
}

fn current_files_account() -> Option<(String, String)> {
    let server = store::main_server().get();
    store::settings().with(|settings| {
        settings
            .accounts
            .iter()
            .find(|account| account.server == server)
            .or_else(|| settings.accounts.first())
            .map(|account| (account.server.clone(), account.username.clone()))
    })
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
    spawn(async move {
        let result = match store::api_client_for(server, username).await {
            Ok(client) => client
                .browse(&path)
                .await
                .map_err(|error| error.to_string()),
            Err(error) => Err(error),
        };
        if global::<FilesJob>().get_untracked().0 != job {
            return;
        }
        let mut next = state.get_untracked();
        next.loading = false;
        match result {
            Ok(response) => {
                next.path = response.path.clone();
                next.response = Some(response);
                next.error = None;
            }
            Err(error) => {
                next.response = None;
                next.error = Some(error);
            }
        }
        state.set(next);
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
    let state = files_ui();
    state.set(FilesUiState {
        server,
        username,
        path: "/".to_string(),
        loading: true,
        history: vec!["/".to_string()],
        history_index: 0,
        ..Default::default()
    });
    fetch_files();
}

fn load_files_path(path: String, record_history: bool) {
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
    current.path = path;
    current.selected = None;
    current.loading = true;
    current.error = None;
    state.set(current);
    fetch_files();
}

fn resume_files_history(index: usize) {
    let state = files_ui();
    let mut current = state.get_untracked();
    let Some(path) = current.history.get(index).cloned() else {
        return;
    };
    current.history_index = index;
    current.path = path;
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

fn files_entry_row(entry: ReadSignal<BrowseEntry>) -> AnyElement {
    let initial = entry.get_untracked();
    let path = initial.path.clone();
    let is_dir = initial.is_dir();
    let glyph = if is_dir { Icon::Folder } else { Icon::File };
    let selected_path = path.clone();
    let press_path = path;
    file_row(
        glyph,
        move || entry.get().name,
        move || entry_meta(&entry.get()),
        move || files_ui().with(|state| state.selected.as_deref() == Some(selected_path.as_str())),
        move || {
            if is_dir {
                load_files_path(press_path.clone(), true);
            } else {
                files_ui().update(|state| state.selected = Some(press_path.clone()));
            }
        },
    )
    .into_element()
}

fn files_entry_tile(entry: ReadSignal<BrowseEntry>) -> AnyElement {
    let initial = entry.get_untracked();
    let path = initial.path.clone();
    let is_dir = initial.is_dir();
    let glyph = if is_dir { Icon::Folder } else { Icon::File };
    let selected_path = path.clone();
    let press_path = path;
    file_tile(
        glyph,
        move || entry.get().name,
        move || entry_meta(&entry.get()),
        move || files_ui().with(|state| state.selected.as_deref() == Some(selected_path.as_str())),
        move || {
            if is_dir {
                load_files_path(press_path.clone(), true);
            } else {
                files_ui().update(|state| state.selected = Some(press_path.clone()));
            }
        },
    )
    .into_element()
}

fn files_list() -> AnyElement {
    scroll()
        .flex_1()
        .child(view().flex_col().gap(px(2.0)).p(px(space::SM)).child(each(
            move || {
                files_ui().with(|state| {
                    state
                        .response
                        .as_ref()
                        .map(|response| response.entries.clone())
                        .unwrap_or_default()
                })
            },
            |entry| entry.path.clone(),
            |entry, _| files_entry_row(entry),
        )))
        .into_element()
}

fn files_grid() -> AnyElement {
    scroll()
        .flex_1()
        .child(
            view()
                .flex_row()
                .flex_wrap()
                .gap(px(space::SM))
                .p(px(space::MD))
                .child(each(
                    move || {
                        files_ui().with(|state| {
                            state
                                .response
                                .as_ref()
                                .map(|response| response.entries.clone())
                                .unwrap_or_default()
                        })
                    },
                    |entry| entry.path.clone(),
                    |entry, _| files_entry_tile(entry),
                )),
        )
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

fn files_content(mode: Signal<&'static str>) -> AnyElement {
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
            files_list()
        } else {
            files_grid()
        }
    })
}

fn files_screen() -> AnyElement {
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
    let state = files_ui();
    effect(move || match current_files_account() {
        Some((server, username)) => {
            let snapshot = state.get();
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
                            let path = files_ui().with(|state| state.path.clone());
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
                            true,
                            || {},
                        )),
                )
                .child(
                    view()
                        .flex_col()
                        .flex_1()
                        .min_h(px(0.0))
                        .child(dynamic(move || files_content(mode))),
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

fn inspector_pane() -> impl IntoElement {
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
                    .child(inspector_field("Path", entry.path.clone()))
                    .child(
                        view()
                            .flex_row()
                            .gap(px(space::XS))
                            .flex_wrap()
                            .when(entry.encrypted, |v| {
                                v.child(badge("Encrypted", Tone::Accent))
                            })
                            .when(entry.shared, |v| v.child(badge("Shared", Tone::Warn))),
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
        .child(
            view()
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
                })),
        )
        .child(
            text("Folder and file actions will be wired next.")
                .text_size(px(type_size::MICRO))
                .text_color(FAINT),
        )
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
        move || !uploads().get().0.is_empty(),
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
                                    move || format!("{} queued", uploads().get().0.len()),
                                    Tone::Accent,
                                )),
                        )
                        .child(text_button("Clear", || {
                            uploads().set(UploadState::default());
                        })),
                )
                .child(view().flex_col().gap(px(space::SM)).child(each(
                    move || uploads().get().0,
                    |entry| entry.id,
                    |entry, _| {
                        let item = entry.get_untracked();
                        let id = item.id;
                        upload_item(item.name, item.detail, item.progress, move || {
                            remove_upload(id)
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
    spawn(async move {
        match file_dialog().open_files().await {
            Ok(paths) if !paths.is_empty() => {
                let count = paths.len();
                for path in paths {
                    let name = path
                        .file_name()
                        .map(|name| name.to_string_lossy().into_owned())
                        .unwrap_or_else(|| "file".to_string());
                    add_upload(name, "Queued · native picker");
                }
                store::okay(format!(
                    "Queued {count} file{} in the transfer tray",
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
        let name = url::Url::parse(uri)
            .ok()
            .and_then(|url| {
                url.path_segments()
                    .and_then(|mut segments| segments.next_back().map(str::to_owned))
            })
            .map(|name| name.replace("%20", " "))
            .filter(|name| !name.is_empty());
        if let Some(name) = name {
            add_upload(name, "Queued · native drop");
            count += 1;
        }
    }
    if count > 0 {
        store::okay(format!(
            "Queued {count} dropped file{} in the transfer tray",
            if count == 1 { "" } else { "s" }
        ));
    }
}
