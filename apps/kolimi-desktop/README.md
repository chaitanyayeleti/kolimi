# Kolimi desktop

The Kolimi desktop client, written in pure Rust with
[Native Shell](https://github.com/longbridge/nsh). It is a separate Cargo
workspace and keeps the application id `dev.kolimi.desktop`.

- **No WebView, no TSX, no QuickJS, no dynamic UI packages.** The window,
  components, state, sync, keychain and auth are all native Rust.
- Shares `~/.config/kolimi/desktop.json`, the `kolimi-desktop` keychain
  service and the `kolimi-sync` crate with existing installations, so
  accounts and synced folders carry over without re-entering anything.
- **Native main window shell:** sidebar sections (Files, Shared, Recent,
  Trash, Settings, Admin and the component gallery), toolbar, command
  palette (`Ctrl/⌘ K`), inspector pane, file drop/picker transfer tray,
  status bar and adaptive light/dark design tokens.
- **Native component kit:** buttons, fields, search, toggles, badges,
  progress, notices, segmented controls, nav rows, breadcrumbs, file rows/
  tiles, upload items, inspector rows and a native vector icon set in the
  shared `apps/kolimi-nsh-ui` crate (also used by Android and the NSH web
  target).
- **Native Accounts & Sync window:** accounts, sign-in/out, TOTP re-auth,
  sync folders (add/edit/remove, encrypted roots, MLS), E2EE setup/unlock/
  forget, auto-approve devices, device enrollment/approval, pinned
  recipient keys and MLS sharing actions.
- **Tray:** live sync status, Open Kolimi, Open folder, Sync now, Pause/
  Resume, Start on login (XDG autostart with `--hidden`), Accounts & Sync…,
  Quit. Tray actions and a second launch (`singleInstance`, `reopen`) focus
  an already-open window instead of opening a duplicate, and trigger a sync.
- **Background sync:** uses `kolimi_sync::sync_once_rooted` and handles
  auto-approve, account-state propagation, conflicts, locked encryption,
  offline mode and notifications.
- **Credentials:** E2EE passphrases and app passwords stay in the OS keychain
  (with the session-keyring / `0600` fallback on Linux). Startup does not
  block on the keychain: account status probes run in the background.
- `nsh.json` declares the minimum capabilities (`windows`, `notifications`,
  `application`); there is no `webview` capability.

The current native shell is the Phase 1 foundation of the full-native rework
in [`docs/plans/native-desktop.md`](../../docs/plans/native-desktop.md).
File, sharing, preview and admin workflows from the server APIs are being
connected natively in the next phases; the browser Leptos UI remains the
browser client.

## Platforms and requirements

- **Linux:** GTK 4.14+ at runtime. Build/test needs `libgtk-4-dev`, `clang`
  and `pkgconf` (Debian/Ubuntu names). No WebKitGTK dependency.
- **Windows:** Windows 10+ build needs Visual Studio Build Tools and
  LLVM/libclang. No WebView2 Runtime requirement.
- **macOS:** macOS 14+, built with Xcode Command Line Tools. NSH 0.12.0
  deploys the Mac app arm64 by default unless `--arch` is set.
- Packaging/development needs the `nsh` CLI matching the `nsh-*` crates
  (`0.12.0`). The release builds are unsigned on Windows and macOS until
  signing certificates are configured.
- Linux AppImage packaging needs
  [appimagetool](https://github.com/AppImage/appimagetool/releases) on
  `PATH` or in `NSH_APPIMAGETOOL`. CI pins 1.9.1 and verifies its SHA-256.

## Run and verify

```sh
# from apps/kolimi-desktop
nsh check
cargo test --locked   # unit + headless UI tests (no TSX entry)
cargo clippy --locked --all-targets -- -D warnings
cargo fmt --all --check
nsh run               # native window, tray and sync loop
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

The full live E2E test is ignored by default. The easiest reliable way to
run it is the script, which starts a throwaway `kolimi-server`, creates the
fixture accounts, runs the native UI flows and removes all temporary data:

```sh
scripts/desktop-live.sh
```

To run the ignored test by hand against your own throwaway server (use a
fresh data directory and an isolated config dir; the second account needs an
E2EE keyring/identity, which `kolimi-sync --e2ee-setup` creates):

```sh
KOLIMI_LIVE_SERVER=http://localhost:18098 \
KOLIMI_LIVE_USER=pilot KOLIMI_LIVE_PASSWORD=... \
KOLIMI_LIVE_SECOND_USER=bob KOLIMI_LIVE_SECOND_PASSWORD=... \
KOLIMI_LIVE_SECOND_E2EE_PASSWORD=... \
DBUS_SESSION_BUS_ADDRESS=unix:path=/tmp/no-bus \
cargo test --test live -- --ignored --nocapture
```

It covers sign-in and sync, chunked upload/download, file create/rename/move/
copy/trash/restore, versions, quota/usage, encrypted upload/preview/download/
move/link/share (including the encrypted-copy refusal), user/group/link
shares and revocation, received-share browsing, browser-assisted pairing,
admin users/invites/groups/quota/audit with re-auth, profile/session/app
password/TOTP/password-change security flows, recent activity, and local
account/secret plus server-file cleanup. CI runs it in `desktop-live`.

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
  `/usr/lib/dev.kolimi.desktop` with `/usr/bin/Kolimi`.
- Windows: `Kolimi\`, `Kolimi.zip`, `Kolimi.iss` and, with Inno Setup 6,
  `Kolimi-setup.exe` (per-user installer).
- macOS: `Kolimi.app`.

The `desktop` CI matrix runs fmt/clippy/`nsh check` on Linux and
`cargo test --locked` on Linux/Windows/macOS. Packaging jobs (Linux
`.deb`/AppImage metadata and smokes, single-instance launch, Windows
zip/installer and macOS app) run on `main`, on `workflow_dispatch`, or on a
PR labelled `desktop-package`.

## Layout

```
src/
  main.rs           nsh_platform_* run_app entry
  lib.rs            App root: native windows, tray, shortcuts
  config.rs         desktop paths/settings I/O/status; portable models re-exported
  secrets.rs        keychain / session keyring / fallback implementing shared SecretStore
  store.rs          reactive state + commands (sync, accounts, E2EE, MLS, devices)
  ui/
    shell.rs        main native shell: sidebar, header, palette, tray, status
    gallery.rs      component gallery screen
    accounts.rs     native Accounts & Sync window
    toast.rs        shared toast overlay
tests/ui.rs         headless Accounts & Sync smoke test
tests/account.rs    headless account-card tests
tests/shell.rs      headless shell/navigation/gallery/palette tests
tests/reopen.rs     headless second-launch/reopen window tests
tests/live.rs       ignored real-server end-to-end test
theme.json          adaptive CSS tokens for NSH-native dialogs/components
nsh.json            app metadata, capabilities and store/package metadata
```

`apps/kolimi-nsh-ui` is a standalone NSH crate (its own workspace, excluded
from the server workspace) holding the adaptive design tokens and component
kit shared by the desktop, Android and web NSH clients.

The UI-free API/session/auth clients, portable account settings, `SecretStore`
contract and E2EE helpers live in the root workspace crate
`crates/kolimi-client`, shared with Android and future clients.
