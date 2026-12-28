# Kolimi desktop

The Kolimi desktop client, written in pure Rust with
[Native Shell](https://github.com/longbridge/nsh). It is a separate Cargo
workspace and keeps the application id `dev.kolimi.desktop`.

- **No TSX, no QuickJS, no dynamic UI packages.** UI, state, sync, keychain and
  auth are Rust.
- Shares `~/.config/kolimi/desktop.json`, the `kolimi-desktop` keychain
  service and the `kolimi-sync` crate with existing installations, so
  accounts and synced folders carry over without re-entering anything.
- Main window: the server's `/app/` UI in an NSH `WebView` with the injected
  Sync sidebar item/offline banner and a same-origin web-session linking flow
  (the page creates the app password via `/api/me/app-passwords` and posts it
  back over `window.nsh.postMessage`).
- Native **Accounts & Sync** window: accounts, sign-in/out, TOTP re-auth,
  web-session linking, sync folders (add/edit/remove, encrypted roots, MLS),
  E2EE setup/unlock/forget, auto-approve devices, device enrollment/approval,
  pinned recipient keys and MLS sharing actions.
- Tray: live sync status, Open Kolimi, Open folder, Sync now, Pause/Resume,
  Start on login (XDG autostart with `--hidden`), Accounts & Sync…, Quit.
  Tray actions and a second launch (`singleInstance`, `reopen`) focus an
  already-open window instead of opening a duplicate, and trigger a sync.
- Background sync uses `kolimi_sync::sync_once_rooted` and handles
  auto-approve, account-state propagation, conflicts, locked encryption,
  offline mode and notifications. Downloads go to `~/Downloads`.
- E2EE passphrases and app passwords stay in the OS keychain (with the
  session-keyring / `0600` fallback on Linux). Startup does not block on the
  keychain: account status probes run in the background. The remote server
  origin never receives local folder paths: the injected status object strips
  `pairs`.
- `nsh.json` declares the minimum capabilities the app uses (`windows`,
  `notifications`, `application`) and restricts the main web view to the
  configured server's exact origin via `webview.runtimeOrigin` +
  `allowOrigin`, blocking top-level navigation to any other origin.

## Platforms and requirements

- **Linux:** GTK 4.14+ and WebKitGTK 6.0 at runtime. Build/test needs
  `libgtk-4-dev`, `libwebkitgtk-6.0-dev`, `clang` and `pkgconf` (Debian/Ubuntu
  names). AppImage uses the system GTK/WebKitGTK rather than bundling them.
- **Windows:** Windows 10 1809+ with the WebView2 Runtime. Build needs Visual
  Studio Build Tools and LLVM/libclang.
- **macOS:** macOS 14+, built with Xcode Command Line Tools. NSH 0.11.1
  deploys the Mac app arm64 by default unless `--arch` is set.
- Packaging/development needs the `nsh` CLI matching the `nsh-*` crates
  (`0.11.1`). The release builds are unsigned on Windows and macOS until
  signing certificates are configured.
- Linux AppImage packaging needs
  [appimagetool](https://github.com/AppImage/appimagetool/releases) on
  `PATH` or in `NSH_APPIMAGETOOL`. CI pins 1.9.1 and verifies its SHA-256.

## Run and verify

```sh
# from apps/kolimi-desktop
nsh check
nsh test          # cargo tests (unit + headless UI; no TSX tests)
cargo clippy --all-targets -- -D warnings
nsh run           # native window, tray and sync loop
```

Use a throwaway config while developing so the app does not touch your real
accounts:

```sh
KOLIMI_DESKTOP_CONFIG=/tmp/kolimi-desktop-test/desktop.json \
XDG_CONFIG_HOME=/tmp/kolimi-desktop-test-config \
nsh run
```

`KOLIMI_START_HIDDEN=1` (or `--hidden`) starts in the tray without opening the
main window, matching the autostart entry. `--settings` opens Accounts & Sync
directly.

An optional live test drives the real Accounts & Sync UI against a running
server (ignored by default; use a throwaway server data dir):

```sh
KOLIMI_LIVE_SERVER=http://localhost:18098 \
KOLIMI_LIVE_USER=pilot KOLIMI_LIVE_PASSWORD=... \
DBUS_SESSION_BUS_ADDRESS=unix:path=/tmp/no-bus \
cargo test --test live -- --ignored --nocapture
```

## Packaging

`nsh package` builds the release runner from `nsh.json`
(`store.linux` supplies the `.deb` maintainer/license/homepage and AppStream
description; `store.locales.en-US` supplies the summary and description).

```sh
# Linux
nsh package --target linux --format deb
nsh package --target linux --format appimage   # needs appimagetool

# Windows (Inno Setup 6 builds the installer)
nsh package --target windows

# macOS (unsigned unless --sign <identity> is provided)
nsh package --target macos
```

Outputs under `.nsh/out/`:

- Linux: `Kolimi/`, `Kolimi.tar.gz`, `kolimi_<version>_amd64.deb`,
  `Kolimi-x86_64.AppImage`; the `.deb` installs under
  `/usr/lib/dev.kolimi.desktop` with `/usr/bin/Kolimi` and depends on
  `libgtk-4-1` and `libwebkitgtk-6.0-4`.
- Windows: `Kolimi\`, `Kolimi.zip`, `Kolimi.iss` and, with Inno Setup 6,
  `Kolimi-setup.exe` (per-user installer).
- macOS: `Kolimi.app`.

The `desktop` CI matrix runs fmt/clippy on Linux, `nsh check` and `nsh test`
on Linux/Windows/macOS, validates Linux package metadata, smoke-tests the
Linux binary/AppImage and a single-instance second launch under Xvfb + D-Bus,
and builds the Windows zip/installer and macOS app.

## Layout

```
src/
  main.rs           nsh_platform_* run_app entry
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
nsh.json            app metadata, capabilities and store/package metadata
```
