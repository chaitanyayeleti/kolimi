//! Headless A3 transfer acceptance: chunked upload success/cleanup, upload
//! cancellation cleanup, download success/open/permissions, download cancel
//! cleanup and open-with-system-app.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use common::*;
use nsh_core::file_dialog::FileRequest;
use nsh_testing::Headless;

fn press(app: &mut Headless, selector: &str) -> Result<(), String> {
    app.press(selector)
        .map_err(|error| format!("press `{selector}`: {error}"))
}

fn download_names(dir: &std::path::Path) -> Vec<String> {
    let mut names = std::fs::read_dir(dir)
        .map(|entries| {
            entries
                .filter_map(|entry| entry.ok())
                .map(|entry| entry.file_name().to_string_lossy().into_owned())
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();
    names.sort();
    names
}

fn opened_path(app: &Headless, expected: &std::path::Path) -> bool {
    app.screen()
        .file_requests()
        .iter()
        .any(|request| matches!(request, FileRequest::OpenPath(path) if path == expected))
}

#[test]
fn transfers_upload_download_cancel_and_cleanup() -> Result<(), String> {
    let data = tempfile::tempdir().map_err(|error| error.to_string())?;
    let sources = tempfile::tempdir().map_err(|error| error.to_string())?;
    let server = TestServer::start();
    preload_account(data.path(), &server.url);
    let mut app = start_app(&server.url);
    let dialogs = Dialogs::install(&mut app);

    wait_text(&mut app, "hello.txt", "root listing")?;
    wait_text(&mut app, "slow.bin", "root listing slow file")?;

    // --- Upload success, chunked, staging cleaned ---
    let picked = sources.path().join("picked.txt");
    std::fs::write(&picked, b"hello from device\n").map_err(|error| error.to_string())?;
    app.on_open_dialog(vec![picked.clone()])
        .map_err(|error| error.to_string())?;
    press(&mut app, "Upload")?;
    wait_text(&mut app, "Uploaded picked.txt", "upload success notice")?;
    app.wait_for("label:Actions for picked.txt")?;
    if !server.uploads().iter().any(|path| path == "/picked.txt") {
        return Err(format!("manifest commit missing: {:?}", server.uploads()));
    }
    let temp_staging = data.path().join("tmp");
    if !directory_is_empty(&temp_staging) {
        return Err(format!(
            "staging temp not cleaned after upload: {:?}",
            std::fs::read_dir(&temp_staging)
                .map(|entries| entries
                    .filter_map(|entry| entry.ok())
                    .map(|entry| entry.file_name())
                    .collect::<Vec<_>>())
                .unwrap_or_default()
        ));
    }

    // --- Upload cancel removes staging temp file ---
    let big = sources.path().join("big.bin");
    std::fs::write(&big, vec![b'a'; 1_500_000]).map_err(|error| error.to_string())?;
    server.state.lock().unwrap().slow_put_ms = 1_500;
    app.on_open_dialog(vec![big.clone()])
        .map_err(|error| error.to_string())?;
    press(&mut app, "Upload")?;
    app.wait_until("upload running", LONG, |screen| {
        screen
            .texts()
            .iter()
            .any(|text| text.contains("Uploading ·") || text.contains("Uploading…"))
    })?;
    if directory_is_empty(&temp_staging) {
        return Err("staging file was not created for the upload".to_string());
    }
    press(&mut app, "Cancel")?;
    wait_text(
        &mut app,
        "Upload cancelled: big.bin",
        "upload cancel notice",
    )?;
    if !directory_is_empty(&temp_staging) {
        return Err("staging temp not cleaned after upload cancel".to_string());
    }
    server.state.lock().unwrap().slow_put_ms = 0;

    // --- Download success, permissions and Open ---
    press(&mut app, "label:Open Docs")?;
    app.wait_for("label:Actions for notes.txt")?;
    dialogs.push(press_label("Download"));
    press(&mut app, "label:Actions for notes.txt")?;
    wait_text(&mut app, "Downloaded notes.txt", "download success notice")?;
    let downloads = data.path().join("downloads");
    let notes_path = downloads.join("notes.txt");
    let notes_bytes = std::fs::read(&notes_path).map_err(|error| error.to_string())?;
    if notes_bytes != b"server notes body\n" {
        return Err(format!("downloaded bytes mismatch: {notes_bytes:?}"));
    }
    if download_names(&downloads) != vec!["notes.txt".to_string()] {
        return Err(format!(
            "unexpected downloads directory content: {:?}",
            download_names(&downloads)
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&notes_path)
            .map_err(|error| error.to_string())?
            .permissions()
            .mode()
            & 0o777;
        if mode != 0o600 {
            return Err(format!("downloaded file mode was {mode:o}, want 600"));
        }
    }
    press(&mut app, "label:Recent")?;
    wait_text(&mut app, "Transfers", "recent transfers")?;
    wait_text(&mut app, "Downloaded", "download transfer row")?;
    press(&mut app, "Open")?;
    wait_text(&mut app, "Opened notes.txt", "open download notice")?;
    if !opened_path(&app, &notes_path) {
        return Err(format!(
            "open_path request missing: {:?}",
            app.screen().file_requests()
        ));
    }

    // --- Download cancel removes partial .part file ---
    press(&mut app, "label:Files")?;
    wait_text(&mut app, "notes.txt", "Docs listing again")?;
    press(&mut app, "Up")?;
    wait_text(&mut app, "slow.bin", "root for slow download")?;
    server.state.lock().unwrap().slow_download_ms = 1_500;
    dialogs.push(press_label("Download"));
    press(&mut app, "label:Actions for slow.bin")?;
    app.wait_until("download running", LONG, |screen| {
        screen
            .texts()
            .iter()
            .any(|text| text.contains("Downloading…") || text.contains("Downloading ·"))
    })?;
    press(&mut app, "Cancel")?;
    wait_text(
        &mut app,
        "Download cancelled: slow.bin",
        "download cancel notice",
    )?;
    if download_names(&downloads) != vec!["notes.txt".to_string()] {
        return Err(format!(
            "partial download left behind: {:?}",
            download_names(&downloads)
        ));
    }
    server.state.lock().unwrap().slow_download_ms = 0;

    // --- Open with system app: media file downloads then opens externally ---
    dialogs.push(press_label("Preview"));
    press(&mut app, "label:Actions for movie.mp4")?;
    wait_text(&mut app, "No inline preview", "media unsupported preview")?;
    press(&mut app, "Open with system app")?;
    wait_text(&mut app, "Opened movie.mp4", "open with system app notice")?;
    let movie_path = downloads.join("movie.mp4");
    if !movie_path.is_file() {
        return Err("media download for external open was not saved".to_string());
    }
    if !opened_path(&app, &movie_path) {
        return Err(format!(
            "media open_path request missing: {:?}",
            app.screen().file_requests()
        ));
    }
    press(&mut app, "Back")?;
    wait_text(&mut app, "movie.mp4", "root after external open")?;

    // Transfer history keeps cancelled and completed items.
    press(&mut app, "label:Recent")?;
    wait_text(&mut app, "Transfers", "transfer history")?;
    wait_text(&mut app, "Cancelled", "cancelled transfer history")?;

    Ok(())
}
