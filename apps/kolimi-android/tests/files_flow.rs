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

fn wait_until_recent(app: &mut Headless) -> Result<(), String> {
    app.wait_until("recent file entry", LONG, |screen| {
        screen.texts().iter().any(|text| text.contains("notes.txt"))
    })
}

#[test]
fn files_workflows_pass_headless() -> Result<(), String> {
    let dir = tempfile::tempdir().map_err(|error| error.to_string())?;
    let server = TestServer::start();
    preload_account(dir.path(), &server.url);
    let mut app = start_app();
    let dialogs = Dialogs::install(&mut app);

    wait_text(&mut app, "hello.txt", "root listing")?;
    wait_text(&mut app, "Docs", "root folder")?;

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
    wait_text(&mut app, "Archive", "new folder row")?;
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

    // Rename.
    dialogs.push(press_label("Rename"));
    dialogs.push(type_and_press("renamed.txt", "Rename"));
    press(&mut app, "label:Actions for hello.txt")?;
    wait_text(&mut app, "Renamed to renamed.txt", "rename notice").map_err(|error| {
        format!(
            "{error}; dialogs={:?}; requests={:?}",
            dialogs.titles(),
            server.requests()
        )
    })?;
    app.wait_for("label:Actions for renamed.txt")?;

    // Move into /Docs.
    dialogs.push(press_label("Move…"));
    press(&mut app, "label:Actions for renamed.txt")?;
    wait_text(&mut app, "Move to", "destination page")?;
    app.wait_for("label:Open folder Docs")?;
    press(&mut app, "label:Open folder Docs")?;
    app.wait_until("destination /Docs", LONG, |screen| {
        screen.texts().iter().any(|text| text.contains("/Docs"))
    })?;
    press(&mut app, "Move here")?;
    wait_text(&mut app, "Moved item", "move notice")?;

    // Verify the moved file in /Docs, then copy it back to root.
    press(&mut app, "label:Open Docs")?;
    app.wait_for("label:Actions for renamed.txt")?;
    dialogs.push(press_label("Copy…"));
    press(&mut app, "label:Actions for renamed.txt")?;
    wait_text(&mut app, "Copy to", "copy destination page")?;
    press(&mut app, "Copy here")?;
    wait_text(&mut app, "Copied item", "copy notice")?;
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

    // Multi-select and move to trash, then restore from Trash.
    press(&mut app, "Select")?;
    wait_text(&mut app, "0 selected", "selection mode")?;
    press(&mut app, "label:Open renamed.txt")?;
    wait_text(&mut app, "1 selected", "selection count")?;
    dialogs.push(press_label("Move to trash"));
    press(&mut app, "Move to trash")?;
    wait_text(&mut app, "Moved 1 item to trash", "trash notice")?;
    app.wait_for_gone("label:Actions for renamed.txt", LONG)?;
    press(&mut app, "Trash")?;
    wait_text(
        &mut app,
        "Items here can be restored or permanently deleted.",
        "trash page",
    )?;
    wait_text(&mut app, "renamed.txt", "trashed entry")?;
    press(&mut app, "Restore")?;
    wait_text(&mut app, "Restored renamed.txt", "restore trash notice")?;
    wait_text(&mut app, "Trash is empty.", "trash empty after restore")?;
    press(&mut app, "Back")?;
    wait_text(&mut app, "renamed.txt", "restored file in root")?;

    // Trash again, then permanently delete from Trash.
    press(&mut app, "Select")?;
    press(&mut app, "label:Open renamed.txt")?;
    wait_text(&mut app, "1 selected", "selection count again")?;
    dialogs.push(press_label("Move to trash"));
    press(&mut app, "Move to trash")?;
    wait_gone_text(&mut app, "renamed.txt", "row removed after second trash")?;
    press(&mut app, "Trash")?;
    wait_text(&mut app, "renamed.txt", "trashed entry again")?;
    dialogs.push(press_label("Delete permanently"));
    press(&mut app, "Delete permanently")?;
    wait_text(
        &mut app,
        "Deleted renamed.txt permanently",
        "purge trash notice",
    )?;
    wait_text(&mut app, "Trash is empty.", "trash empty after purge")?;
    press(&mut app, "Back")?;
    wait_text(&mut app, "notes.txt", "root after purge")?;

    // Versions of a file.
    press(&mut app, "label:Open Docs")?;
    wait_text(&mut app, "notes.txt", "Docs listing")?;
    dialogs.push(press_label("Versions"));
    press(&mut app, "label:Actions for notes.txt")?;
    wait_text(&mut app, "Versions", "versions page")?;
    app.wait_until("version row", LONG, |screen| {
        screen.texts().iter().any(|text| text.contains("Restore"))
    })?;
    dialogs.push(press_label("Restore"));
    press(&mut app, "Restore")?;
    wait_text(&mut app, "Version restored", "restore version notice")?;
    press(&mut app, "Back")?;
    wait_text(&mut app, "notes.txt", "Docs after versions")?;

    // Text preview.
    dialogs.push(press_label("Preview"));
    press(&mut app, "label:Actions for notes.txt")?;
    wait_text(&mut app, "Preview text for notes.txt", "text preview")?;
    press(&mut app, "Back")?;
    wait_text(&mut app, "notes.txt", "Docs after preview")?;

    // Unsupported preview and image preview from root.
    press(&mut app, "Up")?;
    wait_text(&mut app, "movie.mp4", "root listing for previews")?;
    dialogs.push(press_label("Preview"));
    press(&mut app, "label:Actions for movie.mp4")?;
    wait_text(&mut app, "No inline preview", "unsupported preview")?;
    press(&mut app, "Back")?;
    wait_text(&mut app, "movie.mp4", "root after unsupported preview")?;

    dialogs.push(press_label("Preview"));
    press(&mut app, "label:Actions for photo.png")?;
    wait_text(&mut app, "Image preview", "image preview loaded")?;
    press(&mut app, "Back")?;
    wait_text(&mut app, "movie.mp4", "root after image preview")?;

    // Server search and open result.
    press(&mut app, "label:Search files")?;
    wait_text(
        &mut app,
        "Search filenames and contents on the server.",
        "search page",
    )?;
    app.type_text("text:Search files and contents", "photo")?;
    press(&mut app, "Search server")?;
    wait_text(&mut app, "snippet for photo.png", "search result")?;
    press(&mut app, "label:Open result photo.png")?;
    wait_text(&mut app, "Image preview", "search result preview")?;
    press(&mut app, "Back")?;
    wait_text(&mut app, "movie.mp4", "root after search preview")?;

    // Recent activity recorded the opened files.
    press(&mut app, "label:Recent")?;
    wait_text(&mut app, "Recent files", "recent screen")?;
    wait_until_recent(&mut app)?;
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
