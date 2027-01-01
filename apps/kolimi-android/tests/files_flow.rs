//! Headless A3 acceptance: browse/sort/view/filter, folder/rename/move/copy,
//! selection, trash restore/purge, versions, previews and server search.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use common::*;
use nsh_testing::Headless;

fn press(app: &mut Headless, selector: &str) -> Result<(), String> {
    app.press(selector)
        .map_err(|error| format!("press `{selector}`: {error}"))
}

#[test]
fn files_workflows_pass_headless() -> Result<(), String> {
    let dir = tempfile::tempdir().map_err(|error| error.to_string())?;
    let server = TestServer::start();
    preload_account(dir.path(), &server.url);
    let mut app = start_app();
    let dialogs = Dialogs::install(&mut app);

    wait_text(&mut app, "hello.txt", "root listing")?;
    wait_text(&mut app, "movie.mp4", "root media file")?;

    // View toggle, sorting and filter.
    press(&mut app, "label:Switch to grid")?;
    app.wait_for("label:Switch to list")?;
    press(&mut app, "label:Switch to list")?;
    app.wait_for("label:Switch to grid")?;
    press(&mut app, "Sort: Name")?;
    wait_text(&mut app, "Sort: Modified", "sort key cycled")?;
    press(&mut app, "Ascending")?;
    wait_text(&mut app, "Descending", "sort direction toggled")?;
    press(&mut app, "Descending")?;
    wait_text(&mut app, "Ascending", "sort direction restored")?;

    // New folder.
    dialogs.push(type_and_press("Archive", "Create"));
    press(&mut app, "New folder")?;
    wait_text(&mut app, "Created folder Archive", "new folder notice")?;
    app.wait_for("text:Archive")?;
    if !server
        .requests()
        .iter()
        .any(|request| request == "MKCOL /dav/Archive")
    {
        return Err(format!(
            "MKCOL /dav/Archive not seen: {:?}",
            server.requests()
        ));
    }

    // Rename via the preview page action.
    press(&mut app, "text:hello.txt")?;
    wait_text(&mut app, "Preview text for hello.txt", "hello preview")?;
    dialogs.push(type_and_press("renamed.txt", "Rename"));
    press(&mut app, "Rename")?;
    wait_text(&mut app, "Renamed to renamed.txt", "rename notice")?;
    press(&mut app, "Back")?;
    app.wait_for("text:renamed.txt")?;

    // Move into /Docs.
    press(&mut app, "text:renamed.txt")?;
    wait_text(&mut app, "Preview text for renamed.txt", "renamed preview")?;
    press(&mut app, "Move")?;
    wait_text(&mut app, "Move to", "destination page")?;
    app.wait_until("destination folders", LONG, |screen| {
        screen.texts().iter().any(|text| text.trim() == "Docs")
            && !screen
                .texts()
                .iter()
                .any(|text| text.contains("Loading folders"))
    })?;
    press(&mut app, "text:Docs")?;
    app.wait_until("destination /Docs", LONG, |screen| {
        screen.texts().iter().any(|text| text.contains("/Docs"))
            && !screen
                .texts()
                .iter()
                .any(|text| text.contains("Loading folders"))
    })?;
    press(&mut app, "Move here")?;
    wait_text(&mut app, "Moved item", "move notice")?;
    wait_gone_text(&mut app, "Choose a destination folder.", "move page closed")?;
    wait_gone_text(&mut app, "renamed.txt", "root refreshed after move")?;

    // Verify the moved file in /Docs, then copy it back to root.
    press(&mut app, "text:Docs")?;
    wait_text(&mut app, "renamed.txt", "moved file in Docs")
        .map_err(|error| format!("{error}; requests={:?}", server.requests()))?;
    press(&mut app, "text:renamed.txt")?;
    wait_text(&mut app, "Preview text for renamed.txt", "moved preview")?;
    press(&mut app, "Copy")?;
    wait_text(&mut app, "Copy to", "copy destination page")?;
    app.wait_until("copy destination folders", LONG, |screen| {
        screen.texts().iter().any(|text| text.trim() == "Docs")
            && !screen
                .texts()
                .iter()
                .any(|text| text.contains("Loading folders"))
    })?;
    press(&mut app, "Copy here")?;
    wait_text(&mut app, "Copied item", "copy notice")?;
    wait_gone_text(&mut app, "Choose a destination folder.", "copy page closed")?;
    {
        let state = server.state.lock().unwrap();
        if state.node("/renamed.txt").is_none() || state.node("/Docs/renamed.txt").is_none() {
            return Err(format!(
                "copy/move did not leave both files: {:?}",
                state
                    .nodes
                    .iter()
                    .map(|node| &node.path)
                    .collect::<Vec<_>>()
            ));
        }
    }

    // Back to root and verify the copied file appears there.
    press(&mut app, "Up")?;
    wait_text(&mut app, "movie.mp4", "root after navigating up")?;

    // Multi-select a folder and move to trash, then restore from Trash.
    press(&mut app, "Select")?;
    wait_text(&mut app, "0 selected", "selection mode")?;
    press(&mut app, "text:Archive")?;
    wait_text(&mut app, "1 selected", "selection count")?;
    dialogs.push(press_label("Move to trash"));
    press(&mut app, "Move to trash")?;
    wait_text(&mut app, "Moved 1 item to trash", "trash notice")?;
    wait_gone_text(&mut app, "Archive", "row removed after trash")?;
    press(&mut app, "text:Trash")?;
    wait_text(
        &mut app,
        "Items here can be restored or permanently deleted.",
        "trash page",
    )?;
    wait_text(&mut app, "Archive", "trashed entry")?;
    press(&mut app, "Restore")?;
    wait_text(&mut app, "Restored Archive", "restore trash notice")?;
    wait_text(&mut app, "Trash is empty.", "trash empty after restore")?;
    press(&mut app, "Back")?;
    wait_text(&mut app, "Archive", "restored folder in root")?;

    // Trash again, then permanently delete from Trash.
    press(&mut app, "Select")?;
    press(&mut app, "text:Archive")?;
    wait_text(&mut app, "1 selected", "selection count again")?;
    dialogs.push(press_label("Move to trash"));
    press(&mut app, "Move to trash")?;
    wait_gone_text(&mut app, "Archive", "row removed after second trash")?;
    press(&mut app, "text:Trash")?;
    wait_text(&mut app, "Archive", "trashed entry again")?;
    dialogs.push(press_label("Delete permanently"));
    press(&mut app, "Delete permanently")?;
    wait_text(
        &mut app,
        "Deleted Archive permanently",
        "purge trash notice",
    )?;
    wait_text(&mut app, "Trash is empty.", "trash empty after purge")?;
    press(&mut app, "Back")?;
    wait_text(&mut app, "movie.mp4", "root after purge")?;

    // Text preview and versions of a file.
    press(&mut app, "text:Docs")?;
    wait_text(&mut app, "notes.txt", "Docs listing")?;
    press(&mut app, "text:notes.txt")?;
    wait_text(&mut app, "Preview text for notes.txt", "text preview")?;
    press(&mut app, "Versions")?;
    wait_text(&mut app, "Versions", "versions page")?;
    app.wait_until("version row", LONG, |screen| {
        screen.texts().iter().any(|text| text.contains("Restore"))
    })?;
    dialogs.push(press_label("Restore"));
    press(&mut app, "Restore")?;
    wait_text(&mut app, "Version restored", "restore version notice")?;
    press(&mut app, "Back")?;
    wait_text(&mut app, "notes.txt", "Docs after versions")?;

    press(&mut app, "text:notes.txt")?;
    wait_text(&mut app, "Preview text for notes.txt", "text preview again")?;
    press(&mut app, "Back")?;
    wait_text(&mut app, "notes.txt", "Docs after preview")?;

    // Unsupported preview and image preview from root.
    press(&mut app, "Up")?;
    wait_text(&mut app, "movie.mp4", "root listing for previews")?;
    press(&mut app, "text:movie.mp4")?;
    wait_text(&mut app, "No inline preview", "unsupported preview")?;
    press(&mut app, "Back")?;
    wait_text(&mut app, "movie.mp4", "root after unsupported preview")?;

    press(&mut app, "text:photo.png")?;
    wait_text(&mut app, "Image preview", "image preview loaded")?;
    press(&mut app, "Back")?;
    wait_text(&mut app, "movie.mp4", "root after image preview")?;

    // Server search and open result.
    press(&mut app, "Search files")?;
    wait_text(
        &mut app,
        "Search filenames and contents on the server.",
        "search page",
    )?;
    app.type_text("text:Search files and contents", "photo")?;
    press(&mut app, "Search server")?;
    wait_text(&mut app, "snippet for photo.png", "search result")?;
    press(&mut app, "text:photo.png")?;
    wait_text(&mut app, "Image preview", "search result preview")?;
    press(&mut app, "Back")?;
    wait_text(&mut app, "movie.mp4", "root after search preview")?;

    // Recent activity recorded the opened files.
    press(&mut app, "label:Recent")?;
    wait_text(&mut app, "Recent files", "recent screen")?;
    app.wait_until("recent file entry", LONG, |screen| {
        screen.texts().iter().any(|text| text.contains("notes.txt"))
    })?;
    press(&mut app, "label:Files")?;
    wait_text(&mut app, "movie.mp4", "files after recent")?;

    // Local folder filter at the end.
    app.type_text("text:Filter this folder", "zzz")?;
    wait_text(&mut app, "No files match this filter.", "filter empty")?;

    let titles = dialogs.titles();
    if !titles.iter().any(|title| title == "New folder")
        || !titles.iter().any(|title| title == "Rename")
    {
        return Err(format!("expected dialogs were not shown: {titles:?}"));
    }
    Ok(())
}
