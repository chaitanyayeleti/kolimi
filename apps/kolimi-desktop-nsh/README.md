# Kolimi desktop — NSH pilot

A pure-Rust [Native Shell](https://github.com/longbridge/nsh) pilot for the
Kolimi desktop client. It is a separate workspace and installed under its own
app id (`dev.kolimi.desktop.nsh`) so it can run beside the Tauri client.

- **No TSX, no QuickJS, no dynamic UI packages.** UI, state, sync, keychain and
  auth are Rust.
- Shares `~/.config/kolimi/desktop.json`, the `kolimi-desktop` keychain
  service and the `kolimi-sync` crate with the Tauri client, so existing
  accounts and synced folders work without re-entering anything.
- Main window: the server's `/app/` UI in an NSH `WebView` with the same
  injected Sync sidebar item/offline banner and a same-origin web-session
  linking flow (the page creates the app password via `/api/me/app-passwords`
  and posts it back over `window.nsh.postMessage`).
- Native **Accounts & Sync** window: accounts, sign-in/out, TOTP re-auth,
  web-session linking, sync folders (add/edit/remove, encrypted roots, MLS),
  E2EE setup/unlock/forget, auto-approve devices, device enrollment/approval,
  pinned recipient keys and MLS sharing actions.
- Tray: live sync status, Open Kolimi, Open folder, Sync now, Pause/Resume,
  Start on login (XDG autostart with `--hidden`), Accounts & Sync…, Quit.
  Tray actions and a second launch (`singleInstance`, `reopen`) focus an
  already-open window instead of opening a duplicate, and trigger a sync.
- Background sync loop uses `kolimi_sync::sync_once_rooted` and mirrors the
  Tauri client's auto-approve, account-state propagation, conflict/locked/
  offline handling and notifications. Downloads go to `~/Downloads`.
- E2EE passphrases and app passwords stay in the OS keychain (with the same
  session-keyring / `0600` fallback as the Tauri client). Startup does not
  block on the keychain: account status probes run in the background. The
  remote server origin never receives local folder paths: the injected status
  object strips `pairs`.
- `nsh.json` declares the minimum capabilities the app uses (`windows`,
  `notifications`, `application`) and restricts the main web view to the
  configured server's exact origin via `webview.runtimeOrigin` +
  `allowOrigin`, matching the Tauri client's origin check and blocking
  top-level navigation to any other origin.

## What is intentionally not here yet

- Only Linux has been exercised. `nsh package` produces the Linux tarball,
  `.deb` and AppImage; an AUR recipe and Windows/macOS packaging belong to the
  cutover from the Tauri app.
- Linux requires **GTK 4.14+** and, because the main window is a web view,
  **WebKitGTK 6.0** (the Tauri client uses GTK 3 + WebKitGTK 4.1). The
  AppImage also uses the system GTK 4/WebKitGTK rather than bundling them.
  GStreamer is only loaded if a page plays media.
- The UI is native Rust with Kolimi's palette/theme, but its screens do not
  yet pixel-match the Tauri Accounts & Sync HTML (for example, the Tauri
  fold-out `<details>` are rendered as always-visible sections, and sharing
  actions are in an inline panel rather than an overflow menu).
- A desktop auto-updater is not wired (the Tauri client did not enable one
  either).

## Requirements

- Rust stable and the `nsh` CLI at the same version as the `nsh-*` crates
  (`0.11.1` at the time of writing).
- Linux build/runtime: `libgtk-4-dev`, `clang`, and `libwebkitgtk-6.0-dev`
  (GTK 4.14+, WebKitGTK 6.0). On Arch these are `gtk4`, `clang` and
  `webkitgtk-6.0`; the installed app needs `gtk4` and `webkitgtk-6.0`.
- AppImage packaging needs
  [appimagetool](https://github.com/AppImage/appimagetool/releases) on
  `PATH` or in `NSH_APPIMAGETOOL`. The CI job pins 1.9.1 and verifies its
  SHA-256; `xvfb` is used there for a headless startup smoke test.

## Run and verify

```sh
# from this directory
nsh check
nsh test          # cargo tests (unit + headless UI; no TSX tests)
cargo clippy --all-targets -- -D warnings
nsh run           # native GTK window, tray and sync loop
nsh package --target linux --run
```

Use a throwaway config while developing so the pilot does not touch your real
accounts:

```sh
KOLIMI_DESKTOP_CONFIG=/tmp/kolimi-desktop-test/desktop.json \
XDG_CONFIG_HOME=/tmp/kolimi-desktop-test-config \
nsh run
```

`KOLIMI_START_HIDDEN=1` (or `--hidden`) starts in the tray without opening the
main window, matching the autostart entry. `--settings` opens Accounts & Sync
directly (useful for testing the account surface without a server).

An optional live test drives the real Accounts & Sync UI against a running
server (ignored by default; use a throwaway server data dir):

```sh
KOLIMI_LIVE_SERVER=http://localhost:18098 \
KOLIMI_LIVE_USER=pilot KOLIMI_LIVE_PASSWORD=... \
DBUS_SESSION_BUS_ADDRESS=unix:path=/tmp/no-bus \
cargo test --test live -- --ignored --nocapture
```

### Linux packaging

`nsh package` builds the release runner from the app's `nsh.json` metadata
(`store.linux` supplies the `.deb` maintainer, license, homepage and AppStream
description; `store.locales.en-US` supplies the summary and description):

```sh
nsh package --target linux --format deb
# needs appimagetool on PATH or NSH_APPIMAGETOOL pointing at it
nsh package --target linux --format appimage
```

Outputs under `.nsh/out/`:

- `Kolimi/` and `Kolimi.tar.gz` — self-contained app directory/archive,
  desktop entry, 256×256 icon and AppStream metainfo;
- `kolimi_<version>_amd64.deb` — installs under `/usr/lib/<app id>` with a
  `/usr/bin/Kolimi` link and depends on `libgtk-4-1` and
  `libwebkitgtk-6.0-4`;
- `Kolimi-x86_64.AppImage` — executable AppImage plus the intermediate
  `Kolimi.AppDir/`.

The `desktop (NSH)` CI job runs fmt, clippy, `nsh check`, `nsh test`, builds
the `.deb` and AppImage, validates the desktop/AppStream metadata,
smoke-tests both packaged artifacts under Xvfb, and checks that a second
launch under D-Bus forwards to the hidden instance and opens its window.

## Layout

```
src/
  main.rs           nsh_platform_* run_app entry (`cargo run` / runner)
  lib.rs            App root: windows, tray effect, status push
  config.rs         desktop.json, v1 migration, paths, autostart, status model
  secrets.rs        keychain / session keyring / fallback, v1 secret migration
  auth.rs           /api/session login, Basic validation, app passwords
  store.rs          reactive state + commands (sync, accounts, E2EE, MLS, devices)
  ui/
    theme.rs        Kolimi palette as adaptive colors
    controls.rs     styled buttons, buttons with states, fields, badges, switch
    accounts.rs     native Accounts & Sync window
    main_window.rs  main WebView window + injected script + downloads
tests/ui.rs         headless UI smoke test
tests/account.rs    headless Accounts & Sync tests
tests/reopen.rs     headless second-launch/reopen window tests
tests/live.rs       ignored real-server end-to-end test
theme.json          shadcn cssVars tokens for NSH components/dialogs
nsh.json            app metadata, capabilities and Linux store/package metadata
```
