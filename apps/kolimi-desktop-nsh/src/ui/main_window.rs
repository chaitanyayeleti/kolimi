//! The main Kolimi window: the server's `/app/` UI in an NSH WebView, with
//! the same injected Sync status/offline banner hook the Tauri client had.

use std::path::{Path, PathBuf};

use nsh_core::element::desktop::{Window, window as app_window};
use nsh_core::prelude::*;
use nsh_core::webview::{DownloadDestination, WebDownload, WebDownloadPending, WebDownloadState};

use crate::config;
use crate::store;
use crate::ui::controls::{ButtonKind, brand_mark, button};
use crate::ui::theme::*;

/// Script injected into the server webview. Adds a **Sync** status item to
/// the sidebar and an offline banner. The Rust sync loop publishes state via
/// `window.__kolimiDesktopSync`; this script never receives app capabilities.
/// Clicking the item posts a message to the app (falling back to the old
/// sentinel path), and web-session linking runs same-origin in the page.
pub const DESKTOP_INIT_JS: &str = r#"
(function () {
  if (window.__kolimiDesktop) return;
  window.__kolimiDesktop = true;

  var SENTINEL = '/__kolimi/open-settings';

  function post(data) {
    if (window.nsh && typeof window.nsh.postMessage === 'function') {
      window.nsh.postMessage(JSON.stringify(data));
    }
  }

  function statusData() {
    return window.__kolimiDesktopSync || null;
  }

  function badgeClass(state) {
    if (state === 'error') return 'badge danger';
    if (state === 'conflict' || state === 'locked' || state === 'paused' || state === 'syncing') {
      return 'badge warn';
    }
    if (state === 'no_account') return 'badge muted';
    return 'badge ok';
  }

  function relativeTime(ms) {
    if (!ms) return '';
    var seconds = Math.max(0, Math.round((Date.now() - ms) / 1000));
    if (seconds < 45) return 'just now';
    if (seconds < 3600) return Math.round(seconds / 60) + 'm ago';
    if (seconds < 86400) return Math.round(seconds / 3600) + 'h ago';
    return Math.round(seconds / 86400) + 'd ago';
  }

  function statusLabel(data) {
    if (!data) return 'idle';
    if (data.state === 'syncing') return 'syncing';
    if (data.state === 'paused') return 'paused';
    if (data.state === 'locked') return 'locked';
    if (data.state === 'error') return 'error';
    if (data.state === 'conflict') return 'conflicts';
    if (data.state === 'no_account') return 'set up';
    if (data.synced_at) return relativeTime(data.synced_at);
    return 'idle';
  }

  function makeStatus() {
    var button = document.createElement('button');
    button.id = 'kolimi-sync-status';
    button.type = 'button';
    button.className = 'nav-item kolimi-sync-status';
    button.title = 'Open Accounts & Sync';
    button.innerHTML =
      '<span class="icon" aria-hidden="true">' +
      '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7" ' +
      'stroke-linecap="round" stroke-linejoin="round">' +
      '<path d="M20 11a8 8 0 1 0-2.3 6.3"/><path d="M20 5v6h-6"/></svg></span>' +
      '<span>Sync</span><span class="kolimi-sync-state badge ok">idle</span>';
    button.addEventListener('click', function () {
      if (window.nsh && typeof window.nsh.postMessage === 'function') {
        post({ type: 'open-settings' });
      } else {
        window.location.href = SENTINEL;
      }
    });
    return button;
  }

  function ensureOfflineBanner() {
    var banner = document.getElementById('kolimi-offline-banner');
    if (banner) return banner;
    banner = document.createElement('div');
    banner.id = 'kolimi-offline-banner';
    banner.className = 'toast error';
    banner.setAttribute('role', 'alert');
    banner.style.position = 'fixed';
    banner.style.left = '1rem';
    banner.style.bottom = '1rem';
    banner.style.zIndex = '9999';
    banner.style.maxWidth = 'min(92vw, 28rem)';
    banner.innerHTML =
      '<span class="toast-msg">Server unreachable — changes will sync when it returns.</span>' +
      '<button type="button" class="icon-btn" aria-label="Retry">\u21BB</button>';
    banner.querySelector('button').addEventListener('click', function () {
      window.location.reload();
    });
    document.body.appendChild(banner);
    return banner;
  }

  function update() {
    if (!document.body) return;
    var data = statusData();
    var state = data && data.state ? data.state : 'idle';
    var button = document.getElementById('kolimi-sync-status');
    if (button) {
      var label = statusLabel(data);
      var badge = button.querySelector('.kolimi-sync-state');
      badge.textContent = label;
      badge.className = 'kolimi-sync-state ' + badgeClass(state);
      button.setAttribute(
        'aria-label',
        'Sync status: ' + label + '. Open Accounts & Sync.'
      );
      button.title = data && data.detail ? data.detail : 'Open Accounts & Sync';
    }
    var offline = (data && data.offline) || !navigator.onLine;
    if (offline) {
      ensureOfflineBanner();
    } else {
      var banner = document.getElementById('kolimi-offline-banner');
      if (banner) banner.remove();
    }
  }

  function place() {
    if (!document.body) return;
    var host = document.querySelector('.sidebar .nav');
    if (host && !document.getElementById('kolimi-sync-status')) {
      host.appendChild(makeStatus());
    }
    update();
  }

  window.addEventListener('message', async function (event) {
    var data = event.data;
    if (typeof data === 'string') {
      try { data = JSON.parse(data); } catch (e) { return; }
    }
    if (!data || data.type !== 'kolimi-link-session') return;
    try {
      var csrf = null;
      document.cookie.split(';').forEach(function (pair) {
        var p = pair.trim();
        if (p.indexOf('kolimi_csrf=') === 0) csrf = p.slice('kolimi_csrf='.length);
      });
      var meResp = await fetch('/api/me', { credentials: 'same-origin' });
      var me = await meResp.json().catch(function () { return {}; });
      if (!meResp.ok) throw new Error('sign in to the Kolimi window first');
      if (me.must_setup_mfa) {
        throw new Error('finish two-factor or passkey setup in the web app first');
      }
      var username = me.username;
      if (!username) throw new Error('server returned no username');
      var headers = { 'Content-Type': 'application/json' };
      if (csrf) headers['X-CSRF-Token'] = csrf;
      var appResp = await fetch('/api/me/app-passwords', {
        method: 'POST',
        credentials: 'same-origin',
        headers: headers,
        body: JSON.stringify({ name: 'Kolimi Desktop on ' + (data.device || 'this device') })
      });
      var appBody = await appResp.json().catch(function () { return {}; });
      if (!appResp.ok) {
        throw new Error(appBody.error || 'could not create a sync app password');
      }
      post({
        type: 'kolimi-link-session-result',
        ok: true,
        server: location.origin,
        username: username,
        token: appBody.token
      });
    } catch (err) {
      post({
        type: 'kolimi-link-session-result',
        ok: false,
        error: String((err && err.message) || err)
      });
    }
  });

  window.addEventListener('offline', update);
  window.addEventListener('online', update);
  window.addEventListener('hashchange', place);
  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', place);
  } else {
    place();
  }
  setInterval(place, 1000);
})();
"#;

/// The main window declaration. `web_ref` names the web view's element ref so
/// status pushes and web-session linking can reach it.
pub fn window(web_ref: ElementRef) -> Window {
    app_window()
        .id("main")
        .title("Kolimi")
        .default_size(size(px(1100.0), px(720.0)))
        .open(store::main_open())
        .on_open_change(move |change| {
            if !change.open {
                store::main_open().set(false);
                store::clear_main_window();
                store::note_main_closed();
            }
        })
        .content(move || {
            store::register_main_window();
            main_content(web_ref)
        })
}

fn main_content(web_ref: ElementRef) -> impl IntoElement {
    view().flex_1().bg(BACKGROUND).child(
        when(
            move || store::main_server().get().is_empty(),
            move || {
                view()
                    .flex_1()
                    .items_center()
                    .justify_center()
                    .p(px(24.0))
                    .child(
                        view()
                            .flex_col()
                            .items_center()
                            .gap(px(12.0))
                            .child(brand_mark(56.0))
                            .child(
                                text("No server selected")
                                    .text_size(px(20.0))
                                    .font_weight(FontWeight::BOLD)
                                    .text_color(FG),
                            )
                            .child(
                                text("Add an account in Accounts & Sync, then open it here.")
                                    .text_size(px(13.0))
                                    .text_color(MUTED)
                                    .text_center(),
                            )
                            .child(button(
                                "Open Accounts & Sync",
                                ButtonKind::Primary,
                                false,
                                store::open_settings_window,
                            )),
                    )
            },
        )
        .otherwise(move || {
            web_view(move || {
                let server = config::normalize_server(&store::main_server().get());
                format!("{server}/app/")
            })
            .flex_1()
            .element_ref(&web_ref)
            .allow_origin(move || {
                let server = config::normalize_server(&store::main_server().get());
                match config::validate_server_url(&server) {
                    Ok(url) => url.origin().ascii_serialization(),
                    Err(_) => String::new(),
                }
            })
            .injected_java_script(DESKTOP_INIT_JS)
            .on_load(move |_: &WebNavigation| {
                push_status(web_ref);
                store::run_sync();
            })
            .on_message(handle_web_message)
            .on_error(|error: &str| {
                log::warn!("main web view error: {error}");
            })
            .on_unavailable(|message: &str| {
                log::error!("no web engine available: {message}");
                store::error(format!("web view unavailable: {message}"));
            })
            .on_download_pending(handle_download_pending)
            .on_download(handle_download_finished)
        }),
    )
}

/// Pushes the current sync status (without local folder paths) into the remote
/// page as `window.__kolimiDesktopSync`.
pub fn push_status(web_ref: ElementRef) {
    let mut status = store::current_status();
    status.pairs.clear();
    if let Ok(json) = serde_json::to_string(&status) {
        web_ref.inject_java_script(format!("window.__kolimiDesktopSync = {json};"));
    }
}

fn handle_web_message(data: &str) {
    let Ok(value) = serde_json::from_str::<serde_json::Value>(data) else {
        return;
    };
    match value["type"].as_str() {
        Some("open-settings") => store::open_settings_window(),
        Some("kolimi-link-session-result") => {
            if value["ok"].as_bool() == Some(true) {
                let server = value["server"].as_str().unwrap_or_default().to_string();
                let username = value["username"].as_str().unwrap_or_default().to_string();
                let token = value["token"].as_str().unwrap_or_default().to_string();
                spawn(async move {
                    match store::complete_web_session(server, username.clone(), token).await {
                        Ok(()) => {
                            store::okay(format!("Linked {username}"));
                        }
                        Err(err) => store::error(err),
                    }
                });
            } else {
                store::error(
                    value["error"]
                        .as_str()
                        .unwrap_or("could not link the web session")
                        .to_string(),
                );
            }
        }
        _ => {}
    }
}

fn sanitize_filename(name: &str) -> String {
    let cleaned: String = name
        .chars()
        .map(|c| match c {
            '/' | '\\' | '\0' => '_',
            c if c.is_control() => '_',
            c => c,
        })
        .collect();
    let trimmed = cleaned.trim().trim_matches('.').trim();
    if trimmed.is_empty() {
        "download".to_string()
    } else {
        trimmed.chars().take(180).collect()
    }
}

fn unique_download_path(dir: &Path, filename: &str) -> PathBuf {
    let base = sanitize_filename(filename);
    let candidate = dir.join(&base);
    if !candidate.exists() {
        return candidate;
    }
    let (stem, ext) = match base.rsplit_once('.') {
        Some((stem, ext)) if !stem.is_empty() => (stem.to_string(), format!(".{ext}")),
        _ => (base.clone(), String::new()),
    };
    for n in 1..1000 {
        let path = dir.join(format!("{stem} ({n}){ext}"));
        if !path.exists() {
            return path;
        }
    }
    candidate
}

fn handle_download_pending(pending: &WebDownloadPending) {
    let pending = pending.clone();
    let dir = PathBuf::from(config::home_dir()).join("Downloads");
    let _ = std::fs::create_dir_all(&dir);
    let destination = unique_download_path(&dir, &pending.filename);
    spawn(async move {
        let dest = DownloadDestination::new(destination).overwrite(false);
        if let Err(err) = pending.accept(dest).await {
            log::warn!("download refused: {err}");
            store::error(format!("could not save download: {err}"));
        }
    });
}

fn handle_download_finished(event: &WebDownload) {
    match event.state {
        WebDownloadState::Finished => {
            let name = event
                .path
                .file_name()
                .map(|name| name.to_string_lossy().into_owned())
                .unwrap_or_else(|| event.filename.clone());
            store::okay(format!("Downloaded {name}"));
        }
        WebDownloadState::Failed => {
            let message = event
                .message
                .clone()
                .unwrap_or_else(|| "download failed".to_string());
            store::error(message.clone());
            store::notify_user("Kolimi", &format!("Download failed: {message}"));
        }
        _ => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn init_script_has_status_and_offline_hooks() {
        assert!(DESKTOP_INIT_JS.contains("kolimi-sync-status"));
        assert!(DESKTOP_INIT_JS.contains("kolimi-offline-banner"));
        assert!(DESKTOP_INIT_JS.contains("__kolimiDesktopSync"));
        assert!(DESKTOP_INIT_JS.contains("kolimi-link-session"));
    }

    #[test]
    fn download_filenames_are_sanitized() {
        assert_eq!(sanitize_filename(""), "download");
        let escaped = sanitize_filename("../../etc/passwd");
        assert!(!escaped.contains('/'));
        assert!(!escaped.contains('\\'));
        assert!(!escaped.starts_with('.'));
        assert_eq!(sanitize_filename("report.pdf"), "report.pdf");
    }
}
