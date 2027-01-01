# Full-native NSH desktop app — rework plan

Status: **in progress (Phase 1)** · Date: 2026-12-28 · Supersedes the
WebView main-window and UI portion of
[decision 0003](../decisions/0003-desktop-nsh.md)

## Goal

Rebuild the Kolimi desktop app as a **fully native, modern Native Shell
(NSH) application** in Rust: no WebView, no HTML/CSS/JS, no QuickJS, no
embedded browser UI.

This is a complete desktop rework, not a port of the old browser layout:

- Every desktop screen is designed fresh for native NSH: onboarding, account
  and sync setup, file browser, previews, sharing, search, trash, settings,
  encryption/MLS, and admin.
- The visual language and interaction model are modernized end to end:
  clean adaptive light/dark surfaces, clear hierarchy, generous spacing,
  responsive layouts, smooth restrained motion, command palette, keyboard
  navigation, context actions, drag-and-drop, and accessible native controls.
- The desktop talks directly to the existing Kolimi JSON/chunk APIs with its
  existing scoped app password. The server remains the single authorization
  boundary.
- Existing `desktop.json`, `kolimi-desktop` keychain service, accounts,
  synced folders, app id `dev.kolimi.desktop`, tray, background sync, and
  `kolimi-sync` behavior stay compatible.
- The browser UI (`crates/kolimi-ui`, Leptos/WASM) remains the browser client
  and is not shipped in the desktop app.

The NSH cutover was **Phase 0 foundation** (Tauri removal, NSH packaging/CI,
native tray/sync/keychain, and the first native Accounts & Sync logic).
**Phase 1** is now replacing its transitional WebView main window with the
modern native Rust shell and component kit; all WebView code, capability and
compile features are removed in Phase 1 rather than waiting for release.

## Feasibility in NSH 0.12.0

NSH provides the native primitives the rework needs; there is no functional
blocker that requires a WebView.

| Need | NSH / Rust support | Plan |
| --- | --- | --- |
| Modern layout, scroll, virtualized file lists/grids | Core views, flex/grid, scroll, virtualized `list` rows, recycling | Build the design system/components in Rust; paginate large folders and virtualize rows. |
| Dialogs, sheets, popovers, context menus, command palette | Native modal/dialog/popover/menu primitives; custom overlay for command palette | Build palette/search overlay from primitives; native menus for context actions. |
| Keyboard, focus, shortcuts | Key events, keymap, focus navigation, pointer/touch | Define shortcuts and focus rules per screen; test headlessly and on Linux. |
| File picker, save dialog, drag/drop, file drops | `file_dialog`/`pick_files`, internal drag/drop, `on_file_drop` from OS, `open_path`/`reveal_path`/`move_to_trash` | Use for uploads, downloads, drag move/copy, open-with/reveal. |
| Tray, notifications, login item, single instance | Desktop tray/notifications/menu bar, `set_launch_at_login`, `singleInstance`/reopen | Replace the Linux-only autostart stub with NSH login-item support on Windows/macOS. |
| Images, SVG, video/audio, text display | Image/SVG/video/audio views, text/attributed text | Native previews for images/text/media. |
| PDF/Office previews | No high-level document viewer in NSH | Use server `/api/preview` thumbnails/pages, native platform/PDF renderer as a later plugin, or OS open-with; WebView not required. |
| Network, chunk upload/download, JSON APIs | `reqwest`, Tokio, existing Kolimi JSON/chunk APIs | Typed Rust client with paging/cancellation/progress; reuse `kolimi-sync` helpers. |
| E2EE/MLS, keychain, sync | Existing `kolimi-crypto`, `kolimi-mls`, `kolimi-sync`, OS keyring | Reuse crates directly in Rust; native decrypt/preview paths in Phase 5. |
| Passkeys/WebAuthn | No high-level NSH WebAuthn ceremony API | Password/TOTP + app-password paste from day one; browser-assisted pairing device flow in Phase 5; native platform WebAuthn only where supported. |
| Accessibility/platform conventions | Accessibility roles/states, focus, menus, adaptive appearance, login item, dark/light | Treat per-platform/accessibility behavior as acceptance criteria; add Linux visual checks and CI on all three OSes. |

The main cost is **product/UI engineering in Rust** (design system, screens,
keyboard/accessibility polish), not a missing NSH capability. NSH is still
0.x, so pin 0.12.0, cover behavior with headless tests, and use NSH native
views or targeted platform glue if a specific widget is missing. A Phase 1
spike should validate the hardest interactions first (10k-row virtualized
list, file drop upload, context menu, preview pane, dark/light switch,
keyboard-only flow) before building all screens.

## Android and shared Rust scope

NSH also targets Android natively (ordinary Android views and `StaticLayout`
text, Android 8/API 26+, `arm64-v8a` / `armeabi-v7a` / `x86_64`,
`nsh package --target android` APK/AAB). The same direction applies:

- Share the Rust core (`kolimi-sync`, `kolimi-crypto`, `kolimi-mls`), the
  UI-free API/model layer, and as much of the Rust component kit as makes
  sense on a touch device.
- Android screens use mobile navigation (single-pane stacks, bottom tabs or
  sheets, edge-to-edge safe areas, touch targets), not a squeezed desktop
  sidebar. No WebView/HTML/JS there either.
- Android-specific glue required: Android Keystore for app passwords/E2EE
  secrets (the desktop `keyring` path does not cover it), background sync
  scheduling through WorkManager/Android services (small Kotlin/Java bridge is
  acceptable if NSH has no equivalent), SAF/file picker/share-sheet
  integration, and back/permission handling.
- F-Droid feasibility must be proven before committing: vendored Cargo
  crates, NDK/NSH runtime build inputs, no Google Play Services, and no
  passkey requirement in v1 (password/TOTP/app password, matching the
  existing Android plan). This is a separate mobile phase with its own
  real-device/emulator and F-Droid build checks; see
  [android.md](android.md), which is updated when the Android phase starts.

## Product and visual direction

### Design language

Design one native system for the whole desktop app rather than copying the
web UI:

- **Modern, calm, forged-paper identity:** warm light surfaces and deep
  ink/slate dark surfaces rooted in the existing Kolimi palette, but rebuilt
  as an adaptive native token set (background, layered surfaces, borders,
  accent, semantic ok/warn/danger, focus rings, shadows).
- **Typography and density:** clear type scale, strong section headers,
  compact metadata, consistent row heights, comfortable touch/pointer
  targets, and reduced motion support.
- **Depth and shape:** softly rounded cards and sheets, subtle borders,
  elevation only where it communicates layering, native dialogs/popovers
  instead of dense inline forms.
- **Feedback:** skeleton loading states, explicit empty states, inline
  errors with retry, toasts/snackbars for outcomes, progress for uploads and
  sync, and keyboard-visible focus everywhere.
- **Native conventions:** proper platform menus and shortcuts (Cmd/Ctrl),
  native file pickers, drag-and-drop, context menus, window sizing/placement,
  light/dark/system appearance, and OS keychain integration.

### Information architecture

- **One main shell** with a left sidebar:
  - account/server switcher and connection status;
  - **Files** (server tree plus synced-folder shortcuts);
  - **Shared** (received/owned shares and links);
  - **Recent/activity** (initial lightweight view; may grow later);
  - **Trash**;
  - **Settings** (including Accounts & Sync as a redesigned first-class
    section);
  - **Admin** (admins only).
- **Main content header:** breadcrumb navigation, back/forward/up, view
  switcher (list/grid), sort/filter, search, selection actions, quota/usage.
- **Inspector/preview pane:** selected file details, image/text/PDF preview
  where native support exists, quick actions (download, rename, share,
  versions, trash).
- **Command palette** (`Cmd/Ctrl+K`) for navigation and actions (new folder,
  upload, search, open settings, switch account, sync now).
- **Upload/activity tray** docked or in a bottom bar with per-item progress,
  cancel, retry, and completion links.
- **Accounts & Sync redesign:** move away from the old dense form. Present
  account cards, sync status, folder pairs, E2EE state, devices/MLS, and
  enrollment in a clean settings experience reachable from the tray and
  sidebar. Keep the separate settings window only if it improves the flow;
  otherwise route to the settings section in the main window.
- **Responsive native windows:** layouts adapt from narrow compact windows to
  wide desktop windows; sidebars and inspector panes collapse cleanly.

### Native Rust component kit

Modern components do **not** come from HTML/CSS/JS or a browser toolkit. We
build a desktop-native component kit in Rust on NSH primitives + `nsh-base`,
rendered by NSH's native backend on each OS (GTK 4 on Linux, Win32/Direct2D on
Windows, AppKit on macOS). One Rust implementation and one token set produce
the same modern design across all three platforms.

**Structure**

```
apps/kolimi-nsh-ui/src/
  design.rs             tokens: colors, typography, spacing, radii, elevation, motion
  kit/
    mod.rs              exports components + prelude
    button.rs           Button / IconButton / SplitButton
    field.rs            TextInput, TextArea, SearchField, PasswordInput, Field, KeyHint
    select.rs           Select / Combobox / SegmentedControl / Tabs
    toggle.rs           Checkbox / Switch / Radio
    overlay.rs          Tooltip, Popover, Menu, ContextMenu, CommandPalette
    dialog.rs           Modal, ConfirmDialog, Sheet, AlertDialog
    feedback.rs         ToastHost, Badge, Chip, ProgressBar, Spinner, Skeleton
    surface.rs          Card, Panel, Divider, ScrollArea, EmptyState
    navigation.rs       Sidebar, NavItem, Breadcrumb, Toolbar, StatusBar
    file.rs             FileRow, FileTile, FileGrid, SelectionBar, Inspector
    upload.rs           UploadTray, UploadItem, TransferProgress
    data.rs             DataTable, PermissionBadge, AccountCard, DeviceRow
    icons.rs            one vector icon set (SVG/asset-backed vector paths)

apps/kolimi-desktop/src/ui/
  shell.rs              main native shell and windows
  gallery.rs            component gallery screen
  accounts.rs           Accounts & Sync
```

`apps/kolimi-nsh-ui` is a standalone workspace shared by the desktop,
Android and web NSH apps. A library/gallery screen (`Settings → Developer → Component gallery` or a
debug-only route) exercises every component in light/dark, compact/wide,
loading/disabled/error states so visual review does not depend on individual
screens.

**Build order and ownership**

1. **Foundations:** adaptive color tokens, typography scale, spacing/radii,
   elevation, focus ring, motion/reduced-motion, density, icon set.
2. **Core controls:** buttons, fields, checkboxes/toggles, segmented tabs,
   tooltips, menus/context menu, dialogs/sheets, toasts, badges/progress/
   skeleton.
3. **Composite controls:** combobox/select, command palette, sidebar/nav,
   breadcrumbs/toolbar, virtualized file list/grid, inspector, upload tray,
   data table.
4. **Specialized:** share form, permission badges, account/device cards,
   encryption/keyring panels, admin tables.
5. **Hardening:** keyboard/focus rules, accessibility roles/states/labels,
   pointer/drag/drop, reduced motion, localization-ready strings, visual
   regression screenshots on Linux + build/smoke on Windows/macOS.

Rules:

- Components expose typed Rust props/events/signals and compose NSH
  primitives; screens never use raw one-off colors, spacing, or ad-hoc
  buttons where a kit component exists.
- Platform differences stay in `platform/` or token/theme hooks (menu bar,
  shortcuts, native picker/dialog behavior, title bar); the visual language
  and component API stay shared.
- If NSH lacks a needed primitive (for example a complex data grid or native
  document preview), implement it in the kit using NSH native views or a
  small platform-native component behind the same Rust API — never fall back
  to WebView or JS.
- Every component has headless NSH tests for states, focus/keyboard, and
  accessibility, plus a visual review entry in the gallery. Phase 1 is not
  complete until the core controls and file row/tile pass the gallery review.

## Architecture

```
┌───────────────────────── apps/kolimi-desktop (Rust, NSH) ──────────────────────────┐
│  ui/          design tokens, components, native screens, dialogs, command palette   │
│  screen/      per-screen reactive state; navigation/selection/upload/dialog state   │
│  api/         typed reqwest JSON + chunk/DAV client, timeouts, paging, errors       │
│  model/       serde types for browse/tree, shares, trash, versions, search, admin   │
│  platform/    file picker, drag-drop, downloads/open-with, clipboard, notifications │
│  existing     tray, sync loop, keychain/accounts, E2EE/MLS, device enrollment      │
└──────────────────────────────┬─────────────────────────────────────────────────────┘
                               │ HTTPS: JSON API, chunks, WebDAV
┌──────────────────────────────▼─────────────────────────────────────────────────────┐
│ kolimi-server (unchanged): auth/app-password scopes, vfs authz, files, shares,      │
│ sync, E2EE/MLS, admin, audit                                                       │
└────────────────────────────────────────────────────────────────────────────────────┘
```

### API, auth and data

- Use the **existing app password** created by account setup for all native
  API calls (HTTP Basic), stored in the OS keychain. Audit the endpoint auth
  matrix per phase: which routes accept app-password Basic auth and which
  require re-auth or session-only flows.
- Sensitive mutations (admin, password, passkey, app-password, TOTP) keep
  their re-auth requirement; obtain a short-lived re-auth token through
  `/api/reauth` and never persist it.
- Do not weaken CSRF or authorization checks. If a native flow needs a new
  server path or scope, add the narrowest endpoint/scope with server tests
  rather than minting browser session cookies.
- **Passkey-only accounts:** pure-native path is password/TOTP or pasting an
  app password. Add browser-assisted pairing (native shows a short-lived
  code, opens the system browser to approve, app receives an app password)
  in Phase 5 — no embedded WebView.
- Keep `api/` and `model/` UI-free so they can move to a shared client crate
  or `kolimi-ffi` for Android later.
- Reuse `kolimi-sync` chunk/manifest/path helpers instead of reimplementing
  upload chunking in the UI.
- Previews/downloads use private temp files or memory; clean partial files on
  cancel/failure; no plaintext file names/keys in logs.

## Phased delivery

| Phase | Deliverable | Exit criteria |
| --- | --- | --- |
| **0 — NSH foundation (done)** | Remove Tauri; NSH app in `apps/kolimi-desktop`; tray/sync/keychain; packaging/CI matrix; native Accounts & Sync logic; temporary WebView main window only as scaffolding. | Foundation builds/tests across Linux/Windows/macOS; no more work invested in the old WebView UI. |
| **1 — Design system + native shell (in progress)** | Design tokens, component library, main window shell (sidebar, header, content, inspector, status/upload tray), navigation/command palette, theme/appearance, responsive layouts, placeholder screen states; remove the WebView window, injected JS/bridge, capability and WebView compile features. | Native app opens with no WebView; design tokens/components used consistently; keyboard/accessibility smoke tests; visual review on Linux Xvfb; component headless tests; no WebView references or capability remain. |
| **2 — Onboarding, auth, accounts & sync** | Modern onboarding/server setup, password+TOTP sign-in with app-password creation, App Password paste flow, redesigned Accounts & Sync (account switcher, folder pairs, sync states, devices, E2EE status, enrollment), tray/window integration. | Sign-in and account lifecycle work against a real server without WebView; existing config/keychain/autostart works; live test covers sign-in through remove account. |
| **3 — Native file workspace** | Files root/folder navigation, breadcrumbs/back-forward, list/grid, sort/filter, selection, folder create, rename, move/copy, trash/restore/delete, uploads (picker/chunked/progress/cancel/retry), downloads/open, versions, quota, native previews/OS open-with. | Core file workflows pass headless and live-server tests; large transfer/temp cleanup tests; keyboard/multi-select/drag-drop reviewed. |
| **4 — Search, sharing and collaboration** | Global/folder search, search results with highlight, shared page, owned/received shares, user/group share dialog with permissions/expiry, public links (create/copy/revoke/password), shared-root browsing. | Share/search flows match server authorization outcomes including 403/404; link lifecycle tested; auth matrix documented. |
| **5 — Encryption, MLS, settings and admin** | Native E2EE/keyring setup/unlock/recovery/forget, remote encrypted folder browse/decrypt/preview/upload, MLS devices/groups/sharing/migration, Settings (account/password/sessions/app passwords/passkeys/TOTP/encryption/devices), Admin (users/invites/groups/audit) with re-auth, browser-assisted pairing, native passkeys where supported. | Locked/unlocked encrypted flows work natively; no plaintext/key leaks in temp/logs; admin mutations gated by re-auth; rework complete for all desktop features. |
| **6 — Polish and release** | Visual/accessibility/performance polish, final native previews, package smoke tests all OSes, docs/changelog. (WebView removal now lands in Phase 1.) | No WebView/JS bridge references remain in desktop source; `nsh.json` has no `webview` capability; Linux builds without WebKitGTK packages; Windows/macOS packages smoke-tested; CI matrix green. |

The work should be reviewed in small increments behind internal/native screens,
but there is no long-lived dual UI: the WebView path was scaffolding only and
is removed in Phase 1. Do not reintroduce a WebView or JS bridge.

## Testing and verification

- **Design and component tests:** headless NSH tests for component states,
  focus/keyboard behavior, empty/loading/error states, and dialogs.
- **API/model unit tests:** parsers, error mapping, URL/path encoding,
  filename sanitization, pagination, upload/download state machines.
- **Screen tests (`nsh test`):** navigation, selection, context menus,
  command palette, forms, validation, toasts, upload tray, settings/admin
  tabs; local stub HTTP listener for deterministic API responses.
- **Live E2E:** `tests/live.rs` (run by `scripts/desktop-live.sh` and the
  `desktop-live` CI job) drives the native flow against a throwaway local
  `kolimi-server`: onboarding/login, sync, chunked upload/download,
  create/rename/move/copy, trash/restore, versions, quota/usage, encrypted
  upload/preview/download/move/link/share, user/group/link shares and
  revocation, received-share browsing, browser-assisted pairing, admin
  users/invites/groups/quota/audit with re-auth, profile/sessions/app
  passwords/TOTP/password change, recent activity, and cleanup.
- **Visual checks:** Linux Xvfb screenshots for main light/dark layouts,
  narrow/wide windows, dialogs and file states; review spacing/hierarchy/
  contrast before each phase exit.
- **CI:** Linux/Windows/macOS `nsh check` + `nsh test` and package builds;
  Linux package metadata/startup/single-instance and live E2E; final Phase 6
  check fails if WebView code/capability returns.

## Risks and mitigations

| Risk | Mitigation |
| --- | --- |
| Scope: modern redesign can sprawl across every feature | Lock the component library and information architecture in Phase 1; build screens from one token/component set; phase exit criteria gate progress. |
| Native UI missing server permission/auth edge cases | Build an API/auth/feature matrix from `crates/kolimi-ui` and server routes; server contract tests; keep CSRF/vfs authz intact. |
| Passkey-only accounts cannot use native WebAuthn everywhere | Password/TOTP + pasted app password from day one; browser-assisted pairing in Phase 5. |
| E2EE plaintext spill in native previews/temp files | Memory/private temp only, lock clears keys, cleanup tests, no logging of sensitive names/bytes. |
| Upload/download duplication of sync logic | Reuse `kolimi-sync`/chunk helpers; extract shared client module if needed. |
| Cross-platform NSH UI/input differences | Shared Rust screens + NSH primitives; CI all OS; platform abstraction for pickers/drop/menus; Linux visual/keyboard tests. |
| Temptation to reintroduce a WebView for a complex screen | Keep the native component-kit rule; use NSH native views or small platform-native components behind Rust APIs; the Phase 6/CI check fails if WebView capability/code returns. |

## Success criteria

1. Linux, Windows and macOS packages are fully native NSH Rust with no
   embedded WebView, no WebKit/WebView2/WKWebView runtime requirement, and no
   `window.nsh` bridge.
2. The entire desktop experience — onboarding, files, upload/download,
   search, preview, sharing, trash, E2EE/MLS, settings, account and admin —
   is a cohesive modern native UI, not a copy of the old web layout.
3. Existing accounts/config/keychain and background sync continue working
   without migration; the browser UI stays available for browser users.
4. Full CI matrix, visual/keyboard review, and real-server live E2E pass
   before the native rework ships as the desktop client.
