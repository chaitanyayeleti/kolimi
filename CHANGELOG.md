# Changelog

All notable changes are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/), and the project aims to
follow [Semantic Versioning](https://semver.org/).

## [0.8.4] - 2026-12-29

### Fixed
- Browser-assisted pairing now opens the approval URL (added the NSH `openUrl` capability and shows a selectable fallback URL), and cancelling pairing ignores late poll/approval responses.
- Account Security and Admin unlock flows discard stale in-flight results after the window closes, the session locks, or the target account changes; password confirmation is rechecked after reauth, and a failed auto-approve toggle rolls back.
- Desktop E2EE now uses the sync engine's shared unlock path (passphrase, recovery code, PRF or enrolled device key, with keyring integrity and epoch rollback checks), decodes encrypted file/folder names for display/search/paths, encrypts names for new folders, renames and moves, rejects unsupported encrypted-folder moves/copies, fixes encrypted link filenames and copying, enables server-flagged encrypted folders for default pairs, pins recipient keys, sends `path` on encrypted shared-folder chunks, caps encrypted previews and verifies chunk hashes.
- Bounded chunked-upload buffering so large uploads cannot queue the whole file in memory; navigation clears stale listings and blocks uploads until the folder loads.
- Fixed clearing profile fields, disabling whole-folder encryption when editing a pair, duplicate local/remote pair validation, pair state cleanup after settings save succeeds, remove-account/pair device-key cleanup, monotonic keyring epoch propagation, account-keyed pending enrollments, and sync notification deduplication.
- Fixed stale file listings while navigating and cleared cached file state when accounts change.

## [0.8.5] - 2026-12-29

### Fixed
- App-password creation and revocation now use a fresh password + two-factor re-authentication panel, so they keep working after the session freshness window.
- Implemented the documented `0600` file fallback for stored secrets (with latest-write-wins resolution across keychain/session/file), fixed v1 migration so credentials are preserved and the passphrase migrates without a password, and send request timeouts on auth calls; sign-out and account removal clear local secrets first and revoke server tokens in the background.
- Re-read secrets after async E2EE work so concurrent sign-out/account removal cannot be undone by stale snapshots; account removal now forgets device keys.
- Active account selection now distinguishes multiple accounts on the same server across Files, Shared, Search and Admin, with each account card opening its own account.
- File browsing, Trash and Admin user lists now follow server pagination automatically instead of silently truncating at the first page.
- Fixed search result leakage across account switches, stale Shared invalidation/fetch races and stale row metadata keys, Files refresh after Trash restore/purge, stale Files state after removing accounts, no-clobber download filename reservation, and atomic temp-file downloads that no longer delete existing destinations on failure.
- Accessibility and kit fixes: checkbox checked state/labels, progressbar values, toast live region, non-interactive status pills, search focus outline, correct retry labels; fixed gallery tile selection/segmented demo and the flaky expiry test.

## [0.8.6] - 2027-01-01

### Added
- **Native desktop audio/video previews:** the inspector now previews audio (mp3, wav, ogg/opus, flac, m4a, aac) with play/pause, elapsed/duration progress and error fallback, and video (mp4/m4v, webm, mov, mkv) with native controls using NSH 0.12 media views. Plaintext files and decrypted encrypted files up to 20 MiB are loaded in memory as data URIs (no plaintext temp files or logs); larger files, unsupported codecs and player failures fall back to **Download to open**. The live E2E covers WAV audio preview playback/pause. Visual PDF/Office rendering remains future work in issue #55.
- **Fast prebuilt AUR package (`kolimi-desktop-bin`):** the release workflow now publishes a second AUR package that installs the prebuilt `Kolimi-linux-x86_64.tar.gz` release tarball in seconds (no Rust/NSH compile), while `kolimi-desktop` remains the source package for aarch64 and source builds. `docs/install.md` recommends the prebuilt package by default.
- **Full desktop live E2E (issue #57):** `apps/kolimi-desktop/tests/live.rs` now drives a throwaway server through chunked files, folder ops, versions, quota, encrypted upload/preview/download/move/link/share, user/group/link shares and revoke, received shares, browser-assisted pairing, admin users/invites/groups/quota/audit with re-auth, account security (sessions/app passwords/TOTP/password change), recent activity and cleanup. `scripts/desktop-live.sh` and a new `desktop-live` CI job build the server/sync fixtures, isolate config/secrets and remove all temp data.

### Fixed
- Desktop detached async work now enters the Tokio runtime for polling and drops (fixing reqwest/hyper connection panics), encrypted upload/download progress callbacks run on the UI task instead of a background thread, Accounts & Sync device refresh/E2EE unlock completions use disposed-safe signal writes, and the native UI E2E no longer leaks/panics when windows close or accounts change.

### Changed
- **Desktop upgraded to Native Shell 0.12.0:** updated all `nsh-*` crates and CI/release CLI pins, refreshed `apps/kolimi-desktop/Cargo.lock`, and raised the desktop app's MSRV to Rust 1.97 (the server workspace stays on 1.96). The app now uses NSH 0.12's smooth mouse-wheel scrolling on all windows and disables spellcheck/autocorrect on technical inputs (filenames, search, URLs, codes, share and prompt fields). NSH 0.12 also brings faster rendering/text/alert performance, smaller Linux and Android packages, Android 14+ font-scaling/Bold-text fixes, TalkBack/VoiceOver accessibility improvements, interruptible motion and reduce-motion coverage; the desktop manifest/packaging and Android plan reflect 0.12.0.

## [Unreleased]

### Added
- **Android Material 3 UI:** the Android client now uses an opt-in Material 3/Material You skin in `kolimi-nsh-ui::material` while the desktop kit stays unchanged — Material 3 colour roles seeded from Kolimi indigo with Android 12+ system dynamic accent (`accent_color()`) and tonal fallbacks, NSH press ripples, pill buttons, rounded cards/outlined fields, tonal badges/notices, wider touch slop, and a Material bottom navigation bar with active pill indicators.
- **Android signed release pipeline:** `.github/workflows/android-release.yml` builds and verifies signed `arm64`, `universal` and AAB release artifacts with native crash symbols and checksums, publishes them to GitHub Releases from `android-v*` tags, and supports a non-publishing `dry_run` dispatch with an ephemeral key. The shared `apps/kolimi-android/scripts/verify-apk.sh` check enforces package/version metadata, manifest hardening (`allowBackup=false`, no cleartext, non-debuggable), permissions, ABI/lib contents, Java glue, JNI callback symbols, no Google Play Services references, and release signing; CI runs the same verifier on the debug APK.
- **Browser passkey-PRF keyring wrap (issue #16):** browser passkey registration requests the WebAuthn PRF extension, and **Settings → Encryption** can add/replace a passkey PRF wrap (salt and credential ID stored in the MAC-protected keyring wrap) and unlock with the passkey later or from a fresh tab, without plaintext key storage. Authenticators/browsers without PRF show a clear fallback message, the PRF output is never sent to the server, and Playwright E2E covers enroll/lock/passkey unlock. `GET /api/passkeys` now includes public credential IDs so the browser can target the assertion.

### Changed
- Desktop client cut over from Tauri to a pure-Rust Native Shell (NSH) app
  (`apps/kolimi-desktop`), keeping the `dev.kolimi.desktop` id, `desktop.json`
  and `kolimi-desktop` keychain service so existing accounts and synced
  folders carry over. Accounts & Sync is native Rust, and the main window is
  now a modern fully native Rust shell (sidebar, command palette, inspector,
  native component kit and component gallery) with the WebView window,
  `webview` capability and WebView runtime dependencies removed. The XDG
  autostart entry is refreshed to `--hidden` on startup.
- Desktop builds no longer require WebKitGTK (Linux) or WebView2 (Windows)
  and the app ships with native light/dark design tokens and vector icons.
- Desktop releases now attach Linux `.deb`/AppImage/tarball, Windows
  `.zip`/Inno Setup installer, and macOS `.app` zip. CI builds and tests the
  app on Linux, Windows and macOS, and the AUR recipe builds the NSH package
  with the pinned NSH CLI.
- Updated locked Rust dependencies for current RustSec/yanked-crate checks
  (`serde_json`, `zbus`, `curve25519-dalek` 5.x, `serde`,
  `pin-project-lite`) and documented the AVX-512-only
  `RUSTSEC-2026-0620` advisory for the remaining `curve25519-dalek 4.1.3`.

## [0.8.3] - 2026-12-29

### Fixed
- AUR `kolimi-desktop` builds no longer enable NSH's fat-LTO/one-codegen-unit runner profile, which could consume >12 GiB in one `rustc` process and OOM-kill the host. The PKGBUILD now builds with `CARGO_BUILD_JOBS=1`, `CARGO_PROFILE_RUNNER_LTO=off`, and 16 codegen units.
- Folder navigation and other desktop actions no longer stall when the UI re-renders: async work started from file rows and Accounts & Sync controls now uses detached app-owned tasks, so opening `Images`, `Videos`, `Vault` and navigating folders loads the selected directory instead of staying on the previous listing.

## [0.8.2] - 2026-12-29

### Fixed
- AUR `kolimi-desktop` PKGBUILD now enters `kolimi-desktop-v$pkgver/apps/kolimi-desktop`, matching the directory name extracted from GitHub's `desktop-v*` tag archive.

## [0.8.1] - 2026-12-29

### Added
- **Encrypted previews and sharing**: decrypt encrypted text/image previews, wrap share names and file keys for encrypted user/group shares, copy re-encoded names for encrypted moves/copies, and include `#k=…&l=…&n=…` fragments on encrypted file links.
- **Browser-assisted pairing**: native desktop pairing flow with short-lived server codes, `/pair` browser approval page, polling, and scoped app-password storage for passkey-only accounts.
- **Document previews**: sandboxed PDF and Office/OpenDocument text extraction (PDF, DOCX, XLSX, PPTX, ODT, ODS, ODP).
- **File interactions**: native file context menu (Open, Download, Versions, Share, Rename, Move, Copy, Trash) and drag-to-folder move with encryption-boundary checks.

## [0.8.0] - 2026-12-29

### Added
- Native desktop file workspace: list/grid views, sort/filter, multi-select and
  bulk move/copy/trash, move/copy destination picker, previews, versions,
  storage usage, recent activity, and download Open/Show-in-folder actions.
- Native sharing, search, trash, account security (sessions, app passwords,
  TOTP, passkey listing/removal, password change with re-auth), admin console
  (users, invites, groups, audit), profile editing and invite acceptance.
- Chunked/resumable FastCDC uploads and encrypted-folder upload/download in
  the desktop client.
- Native component kit, adaptive design tokens, component gallery, command
  palette, tray and background sync.

### Changed
- Desktop client cut over from Tauri to a pure-Rust Native Shell (NSH) app
  (`apps/kolimi-desktop`), keeping the `dev.kolimi.desktop` id, `desktop.json`
  and `kolimi-desktop` keychain service so existing accounts and synced
  folders carry over.
- Desktop builds no longer require WebKitGTK (Linux) or WebView2 (Windows)
  and ship with native light/dark design tokens and vector icons.
- Desktop releases attach Linux `.deb`/AppImage/tarball, Windows `.zip`/Inno
  Setup installer, and macOS `.app` zip. CI builds and tests the app on Linux,
  Windows and macOS.

## [0.7.3] - 2026-11-29

### Security
- Sync path validation now rejects Windows drive/UNC paths, colon components,
  reserved device names, trailing dots/spaces, and case-insensitive `.kolimi`.
  A malicious or compromised server can no longer escape the local sync root
  on Windows or overwrite the client state directory on case-insensitive
  filesystems.
- QR codes are rendered as inert `<img>` data URLs instead of SVG inserted via
  `inner_html`; scripts, event handlers, and script URIs in server-provided
  SVG can no longer execute in the app origin.
- Public-link unlock sessions are inserted only while the link's password hash
  still matches the hash that was verified. Password changes therefore revoke
  in-flight unlock attempts as well as existing sessions.
- Browse mount encryption flags fail closed on database errors instead of
  reporting an encrypted mount as plaintext.
- Autostart `.desktop` entries escape `%` field codes in the executable path.
- Updated `url` to 2.5.9 for RUSTSEC-2026-0592 (stack overflow in nested
  `blob:` URLs).

### Fixed
- Shared-mount and inherited-folder encryption is reflected consistently in
  browse, sync shared-tree, preview, and WebDAV COPY/MOVE.
- Share-key cleanup preserves keys covered by direct user or other group
  shares; MLS keyring writes use an epoch/revision CAS transaction; MLS key
  package expiry is validated and capped.
- App-password scope checks canonicalize percent-encoded paths, and
  `PUT /api/files/key` is allowed for `files:write`/`sync`.
- WebDAV lock tokens use 32 random bytes, and calendar date/duration parsing
  handles overflow without panicking.

## [0.7.2] - 2026-11-22

### Security
- Re-authentication now requires both the account password and a current
  TOTP/recovery code when TOTP is enrolled. Password-only re-auth could let a
  stolen session plus a reused password bypass the second factor.
- Creating a user (including an administrator), invite, group, or group
  membership now requires a fresh `X-Reauth-Token`, matching account updates
  and deletion.
- Enabling TOTP or registering a passkey revokes every other session, so a
  session that predates the new factor cannot survive it.
- App passwords default to the least-privilege `files:read,files:write,sync`
  scopes and a 90-day lifetime. A full `*` token requires explicit scopes and
  a fresh re-authentication token.
- Public-link metadata, listings, uploads, and downloads are served with
  `Cache-Control: no-store`; the app sends `X-Frame-Options: DENY`,
  COOP/CORP, and `form-action 'none'` in its CSP.

### Changed
- Passwords must be at least 10 characters and are checked against a small
  common-password blocklist.
- The web UI and API docs prompt for both factors during re-auth; the CLI
  reads `KOLIMI_REAUTH_CODE` when rotating an E2EE keyring on a TOTP account.

## [0.7.1] - 2026-11-21

### Added
- Audit checkpoint signing and anchoring (RFC 0014): `audit keygen`,
  `audit sign`, `audit head`, and `audit anchors`. Checkpoints can carry
  detached Ed25519 signatures made with a key stored outside the data
  directory; `audit verify` checks them against operator-supplied
  `--trusted-key`/`--trusted-keys` and reports `rollback_detected` against an
  `--anchor-log`. Export bundles carry signatures. `audit verify-export
  --trusted-key` checks the archive independently.
- Anchor delivery to an append-only JSONL journal
  (`KOLIMI_AUDIT_ANCHOR_LOG`) and/or an HTTPS sink
  (`KOLIMI_AUDIT_ANCHOR_URL`, optional `KOLIMI_AUDIT_ANCHOR_TOKEN`) from a
  durable outbox with idempotency keys and exponential backoff. Anchor
  records contain no paths, users, actions, or audit details.

### Changed
- Server-only patch release; the desktop app remains 0.7.0.
- The audit janitor also seals when the oldest unsealed entry is older than
  `KOLIMI_AUDIT_SEAL_AGE_SECS` (default 24 hours), bounding the window that
  signatures and anchors do not cover.

## [0.7.0] - 2026-11-21

### Added
- Sealed audit checkpoints (RFC 0013): `audit seal`, `audit checkpoints`,
  `audit prune --checkpoint`, and `audit verify-export`. Checkpoints carry an
  RFC 6962-style Merkle root and link to the previous header; headers are
  retained forever while entry bodies can be exported and pruned. `audit
  verify` and `GET /api/audit/verify` verify the entry chain, every header,
  links, and available roots. The janitor seals automatically at 1,024
  pending entries.
- Backup retention and offsite mirroring: `--retain N` prunes the oldest
  marked sibling backups, and `--offsite DIR` mirrors the completed backup to
  a mounted second target. Each backup writes `kolimi-backup.json`.
- A 100k-file/multi-client soak gate now covers a 100k tree walk, a 100k
  change feed, and 16 clients × 10 rounds of mixed reads/writes at 100k
  files. `/api/sync/tree` now pages directly in SQLite instead of loading the
  whole namespace per page (100k walk: ~37s → ~2.6s in the release gate).
- `kolimi-sync` pushes incrementally: it caches directory mtimes in
  `.kolimi/state.json`, skips `read_dir` for unchanged directories, and
  stats only their tracked files. Content edits are still caught; new,
  removed, or renamed entries change the directory mtime and trigger a scan.
- The sync client now applies directory creation, moves, and deletes from
  the change feed instead of falling back to a full tree reconciliation.
  Only an unknown op/kind or an old server triggers the full snapshot.
- A local rename with unchanged content is pushed as a server-side WebDAV
  MOVE; deleting a local directory is pushed as one DELETE for the subtree.
- `kolimi-server migrate-manifests` moves legacy flat manifests into the
  fanout layout; the janitor also migrates them in bounded per-account
  batches and reports `kolimi_janitor_events_total{kind="manifests_migrated"}`.
- `/api/shares/received` preloads wrapped display names for all mounts in
  one query instead of one lookup per mount.
- The Grafana dashboard includes write/audit pressure, auth timestamp
  throttle, browse page size, search-indexer, and janitor account-batch
  panels.
- Scaling metrics: session/app-password timestamp writes split into
  `written`/`skipped`, SQLite write transactions, audit rows, change-feed
  rows, `/api/browse` page sizes, and search-indexer results.
- The search indexer now visits only accounts with unindexed changes, and the
  janitor processes bounded per-account batches (expired retention first, then
  pending deletes, then rotating GC/scrub) instead of every account each pass.
- `GET /api/trash` is paginated (`limit`, `cursor`, `has_more`,
  `next_cursor`), and the trash tab has a **Load more** action.
- `/api/shares/owned` preloads recipients, paths, and encryption in two
  queries instead of several lookups per share.
- `GET /api/sync/head` and `kind`/`encrypted` fields on the change feed let
  `kolimi-sync` apply file content updates without a full remote tree walk.
  Directory creation/deletion, moves, and other structural changes still
  trigger a full reconciliation. The client also caches server paths so an
  encrypted tree no longer needs a full path-map walk on every push.
- `kolimi-server backup --incremental` skips blobs already present in the
  destination and hard-links new ones on the same filesystem (falling back to
  copy), keeping repeated backups cheap.
- Manifest blobs now use the same two-level fanout as chunks
  (`manifests/aa/bb/<content-id>`), with reads falling back to the old flat
  layout.
- `GET /api/browse` now supports `limit` (default 1,000, max 5,000) and a
  keyset `cursor`, returning `has_more` and `next_cursor`. The file list has
  a **Load more** action instead of rendering an unbounded directory in one
  response.
- `kolimi-server audit prune --before <id> --to <file>` exports a JSONL
  prefix, then prunes it and records an anchored checkpoint. `audit verify`
  and `GET /api/audit/verify` resume from that anchor, so the retained tail
  still proves linkage to the exported prefix.
- A concurrent mixed WebDAV/browse load gate (16 clients × 10 rounds) runs
  with the release performance tests.

### Changed
- Session and app-password timestamps (`last_seen_at`, `last_used_at`) are
  refreshed at most once per minute instead of on every request. Credential
  rows are still read on every request, so revocation stays immediate.
- `docs/operations.md` now documents the single-node scaling profile,
  current limits, sealed audit checkpoints, and backup retention/offsite.
- Server and desktop are released as the paired **0.7.0** versions.

## [0.6.0] - 2026-11-20

### Added
- **Shared page** in the sidebar and at `#/shared`: *Received* lists shares
  from other people, *Shared by me* lists user/group shares, and *Links*
  lists public links. Rows show owner or recipient, permission, creation
  time, expiry, missing targets, and encryption; actions copy links, change
  user/group access, adjust link expiry or password, and revoke. Encrypted
  file links rebuild their `#k=…&l=…&n=…` fragment in the browser while the
  vault is unlocked and offer an unlock action while it is locked.
- **Scoped app passwords**: tokens now carry protocol scopes (`files`,
  `caldav`, `carddav`, `sync`, or `*`) and an optional expiry. Existing
  tokens default to full access; the Settings UI offers Sync client, Files
  read-only, Files read/write, Calendars & contacts, and Full access
  presets. Enforcement is deny-by-default after authentication, write
  implies read, and a failed scope never falls back to a cookie session.
- **Upload-only links / file requests**: `kind: "link"` with
  `permission: "write"` on a plaintext folder accepts anonymous uploads via
  `PUT /public/{token}/upload?name=…`. Links have file and byte caps,
  expiry, password protection, per-IP rate limiting, and collision-safe
  uploads (` (2)`, ` (3)`, …) that never overwrite. The public page shows
  only an upload form and remaining limits; listing and downloading are
  refused. Encrypted, trashed, missing, expired, and revoked targets are
  rejected.
- `PATCH /api/me/app-passwords/{id}` to rename, rescope, or change a token's
  expiry without rotating it.
- `PATCH /api/shares/{id}` can change link expiry and password; link mode is
  immutable after creation.

### Changed
- `POST /api/me/app-passwords` accepts optional `scopes` and
  `expires_in_secs`. Omitted scopes remain `*` for compatibility with older
  clients.
- `POST /api/shares` accepts `max_files` and `max_bytes` for file-request
  links. Share responses include `is_dir`, `encrypted`, `upload_only`, and
  upload counters.
- Server and desktop are released as the paired **0.6.0** versions.

### Fixed
- Deleting an account now removes its search entries from the orphan check
  immediately, without waiting for a Tantivy segment merge.

## [0.5.4] - 2026-11-20

### Changed
- Adopted the **Ink & Coral** palette: warm paper light theme, deeper
  indigo primary actions, a coral active-nav dot, a visible logo edge, and
  slightly calmer file-type colors. The desktop Accounts & Sync window uses
  the same tokens.
- Added restrained content, bulk-bar, upload-tray, context-menu, and
  drawer-scrim motion, with a global `prefers-reduced-motion` fallback.
- The repository README now uses the keyhole K mark, and
  `assets/branding/social-preview.png` is ready for the GitHub social preview.
- The desktop tray icon now uses the keyhole K, with amber syncing and red
  error badges instead of the old cloud. Desktop 0.4.12 ships the palette,
  motion, and tray icon update.

## [0.5.3] - 2026-11-20

### Changed
- Replaced the generic cloud mark with the **keyhole K** logo across the
  web UI, favicons, Apple touch icon, desktop window, and desktop bundles.
  The desktop app is released as **0.4.11** with the same brand update.

## [0.5.2] - 2026-11-16

### Added
- The web UI now ships Brotli and gzip variants of its static assets, serves
  strong `ETag`s with `304 Not Modified`, and paints a static loading shell
  before the WASM bundle finishes. `app_bg.wasm` is about 5.2 MB raw and
  1.1 MB over Brotli, instead of being sent uncompressed on every load.
- Grid/list, sort direction, sort field, and file filter preferences persist
  in `localStorage`.
- The file list is keyboard-operable: `/` focuses search, arrow keys move
  between rows, `Ctrl/Cmd+A` selects visible entries, `Delete` trashes the
  selection, and `Escape` clears search or selection.
- Mobile file lists hide selection checkboxes until **Select** is pressed;
  the drawer has a visible close button and the bulk bar wraps.
- Settings → Sharing and Settings → Devices now offer an **Unlock
  encryption** action instead of a dead-end message.
- A Playwright axe check covers the login, Files, Settings, and Admin pages.

### Changed
- Documentation: added deployment-specific `KOLIMI_METRICS_TOKEN` setup for
  systemd, Docker Compose, Docker run, Helm, and direct binary runs, with
  verification steps and Prometheus scrape examples.
- The theme button now cycles System → Light → Dark and shows the current
  choice.

### Fixed
- Manual dark mode now sets `color-scheme`, so native checkboxes and other
  controls match the theme.
- An unlimited quota shows “Unlimited” instead of `0%`.
- Light-theme muted text, status badges, and the login divider meet WCAG AA
  contrast; the app shell has a main landmark, heading, and skip link.
- Settings and Admin tabs expose `aria-selected` as `"true"`/`"false"`.

## [0.5.1] - 2026-11-15

### Added
- `/metrics` now covers transfer bytes, in-flight requests, login outcomes,
  sessions and app passwords, users/quota/storage, MLS commits, SSE
  pressure, rate limiting, DB pool use, janitor passes/events, process
  RSS/CPU/threads/FDs on Linux, build version, and start time. User/quota
  gauges refresh at most every 30 seconds instead of scanning all accounts
  on every scrape.
- `KOLIMI_METRICS_TOKEN` adds a read-only token accepted only by `/metrics`,
  so a scraper no longer needs a full admin app password. `/metrics` also
  sends `Vary: Accept` and `Cache-Control: no-store`.
- Added `docs/grafana/kolimi.json`, an importable Grafana dashboard for the
  request, transfer, auth, quota, SSE, SQLite, janitor, and process metrics.
- Added Linux process CPU time plus cumulative SQLite error and
  `SQLITE_BUSY`/`SQLITE_LOCKED` counters.
- The Helm chart accepts a first-class metrics token through
  `metrics.token` or `metrics.existingSecret`/`metrics.secretKey`.
- Desktop Accounts & Sync can enable **MLS group shares** per synced folder
  from the add/edit form (or `"mls": true` in `desktop.json`). This publishes
  the desktop as an MLS device and includes it in key-package/epoch handling.
- Desktop has an **Encrypt the entire sync folder** option. It stores the
  empty encrypted-root sentinel, so the remote sync root itself is marked
  encrypted instead of looking for a same-named subfolder.

### Changed
- Documentation: added [docs/clients.md](docs/clients.md) as the canonical
  client connection guide (app passwords, WebDAV/CalDAV/CardDAV URLs and
  mounts, desktop pairing, CLI sync) and [docs/how-to.md](docs/how-to.md) as
  the task-first recipe index, refreshed sign-in/MFA/app-password guidance,
  fixed CLI examples to pass a password, corrected stale operations/security
  claims (preview sandbox, metrics scraper auth, Settings locations, RFC 0010
  status), added [docs/metrics.md](docs/metrics.md), rewrote the top-level
  README as a narrative product overview, and removed duplicated desktop
  setup from the operations guide.

### Fixed
- Whole-root E2EE sync now marks the remote root folder encrypted (when the
  remote root is not the account root) and refuses only when that path still
  contains plaintext. This makes `local_dir: ~/kite` with the whole folder
  encrypted work as expected.

## [0.5.0] - 2026-11-15

### Added
- **App passwords** for sync and WebDAV/CalDAV. `GET|POST
  /api/me/app-passwords` creates, lists, and revokes long-lived per-device
  tokens; only a BLAKE3 digest is stored, and the token is shown once. Basic
  auth accepts an app password even when TOTP is enabled, so background sync
  no longer depends on a web session. The desktop client creates one after
  login, stores it in the OS keychain, and revokes it on sign-out. Settings →
  Passkeys lists app passwords with creation/last-used times and revokes them.
- **First-login MFA enrollment** for admin-created and invited users. New
  accounts get `must_setup_mfa`, which blocks data/API/WebDAV/sync access
  until the user enrolls TOTP or a passkey; `/api/me` exposes the flag and the
  web UI shows a mandatory **Secure your account** page with both options.
- Desktop Accounts & Sync can **link the current web session** instead of
  asking for a password again. This is the passkey-only path: the native
  client reads the signed-in webview session cookie locally, exchanges it for
  an app password, and never stores the session cookie.
- Database migrations `0030_app_passwords.sql` and
  `0031_mfa_onboarding.sql` add app-password storage and the first-login MFA
  flag. Migrations are forward-only; back up before upgrading.

### Fixed
- Trash rows and Settings → Devices rows (including pending enrollments and
  MLS devices) now use a two-column layout, so the file name/body fills the
  row and the Restore/Delete/Revoke actions stay at the right edge instead of
  being squeezed into the file-list columns.
- Desktop Accounts & Sync now supports TOTP. The sign-in form has an optional
  two-factor/recovery-code field; the client authenticates through
  `/api/session` and then creates a long-lived app password for background
  sync. Non-TOTP accounts keep the same flow, and the old misleading “invalid
  username or password” error now distinguishes a missing second factor.
  Users who have not finished mandatory MFA setup are told to complete it in
  the web app first.
- Admin recovery now revokes app passwords along with sessions, passkeys and
  TOTP.

## [0.4.9] - 2026-11-15

### Changed
- Web UI polish: file names are left-aligned in list view, grid labels stack
  correctly, the mobile toolbar wraps without clipping, empty folders offer
  Upload and New folder actions, counts use proper singular/plural copy, and
  icon-only actions have accessible labels.
- Dialogs now expose `role="dialog"`/`aria-modal`, trap Tab focus, close on
  Escape, restore focus to the opener, and lock page scroll while open. This
  applies to Admin dialogs, sharing, version history and first-run Vault
  setup; user details use a right-side drawer.
- Settings is now a full page with vertical section navigation (Account,
  Encryption, Sharing, Devices, Passkeys) and a **Back to files** action,
  instead of a cramped modal.
- Admin **Users** and **Audit** are data tables with sticky headers, role,
  status and usage pills, quota bars, last-seen times, and expandable audit
  details. User details open in a right-side drawer. Invites show
  active/expiring/expired status, and group membership renders as chips.
- The file browser now has a dense sortable/filterable list with column
  headers, size and modified columns, visible selection checkboxes,
  select-all, and a single per-row actions menu. Folders stay above files.
  The context menu offers a file-details drawer with quick actions, and the
  current folder is reflected in the URL so browser back/forward works.
- Desktop: the main window gets a sidebar **Sync** status item
  (idle/syncing/paused/error/locked/conflicts), an offline banner, and a
  **Server unreachable** retry path. Accounts & Sync now shows a live sync
  status card with last-sync time, conflict counts and expandable error
  details, plus a first-run checklist. Sync failures and conflicts notify
  once per state change instead of every interval.
- Desktop Accounts & Sync now records and shows a **last-sync timestamp per
  synced folder**, with an account-level latest time, and has **Pause** /
  **Resume** controls next to Sync now. Pause state is shared with the tray
  item, and a pass that is already running finishes without overwriting the
  paused state.
- The web and desktop clients now share the same design-token names and
  values for surfaces, status colours, spacing, type sizes, radii, shadows
  and focus rings. The web UI gained the missing `--warn-soft` token and a
  pill-radius token.
- File rows and tiles use distinct icons and colours for PDFs, documents,
  spreadsheets, presentations, archives, audio, video, source code, and
  plain text, instead of a generic document icon.
- The sign-in page has a responsive split layout: a product panel on wide
  screens and the same focused card on small screens. Password-change and
  invite pages keep the centred card.

## [0.4.8] - 2026-11-14

### Added
- **Self-service account security**: the web UI now has **Settings → Account**
  with a login-password change and active-session management. New endpoints:
  `POST /api/me/password`, `GET /api/me/sessions`,
  `DELETE /api/me/sessions`, and `DELETE /api/me/sessions/{id}`. Password
  changes require a re-authentication token and revoke every other session.
- Session rows now record the client IP and `User-Agent` (migration 0026), so
  the account page can show where each session came from.
- **Admin users page**: the sidebar Admin entry now opens a full page with
  search, filters, cursor paging, user creation, a detail view, quota editing,
  role/disable controls, password recovery, and force sign-out. Recovery and
  force sign-out require a fresh admin re-authentication token. Usernames
  record their last successful login (migration 0027). New admin endpoints:
  `POST /api/users/{username}/recover`,
  `POST /api/users/{username}/logout`, and
  `GET /api/users/{username}/sessions`; `GET /api/users` accepts `q=`.
- `POST /api/users` now accepts optional `admin` and `quota_bytes` fields.
- **Admin groups and audit tabs**: the Admin page now has **Users**,
  **Groups**, and **Audit** tabs. Groups can be created, inspected,
  deleted, and have members added or removed; the UI warns that membership
  changes do not rotate MLS keys. The audit tab lists newest-first entries
  with structured details, exact action/subject filters, keyset paging, and
  a hash-chain verification button. New admin-only endpoints:
  `GET|POST /api/groups`, `DELETE /api/groups/{name}`,
  `POST|DELETE /api/groups/{name}/members/{username}`,
  `GET /api/audit`, and `GET /api/audit/verify`.
- **Invite onboarding and forced rotation**: administrators can create
  single-use, expiring invite links from the new Admin → Invites tab. The
  token is stored only as a BLAKE3 hash; the link puts it in the URL
  fragment, and the acceptance page sends it in POST bodies so it never
  reaches server or proxy logs. Accepting an invite creates the account and
  sets its first password. Admin-created users can be marked
  `must_change_password`; the server then blocks every API, WebDAV, and sync
  surface except the `/api/me` probe, re-authentication, password change,
  and sign-out. New endpoints: `GET|POST /api/invites`,
  `DELETE /api/invites/{id}`, `POST /api/invites/lookup`,
  `POST /api/invites/accept`, and `PATCH /api/me` for optional display
  name/email profile fields (migration 0028).
### Changed
- **User-management hardening**: `PATCH` and `DELETE /api/users/{username}`
  now require a fresh `X-Reauth-Token`, matching recovery and force
  sign-out. This is a deliberate compatibility change for scripts. Password
  recovery now asks the admin to type the target username, and admin
  recovery requests are rate-limited. Session list/login responses are
  `Cache-Control: no-store`. Sessions can carry an optional user-edited
  label (migration 0029) via `PATCH /api/me/sessions/{id}`; labels appear in
  Settings → Account.
- This is a server/web release; the desktop app remains at 0.4.7.

## [0.4.7] - 2026-11-14

### Security
- Hardened the internal red-team findings: stored XSS through shared
  HTML/SVG, E2EE folder downgrade, MLS keyring/roster scoping, CLI encrypted
  roots not marked server-side, TOTP re-enrollment from a session, and
  passkey retention through account recovery.
- Passkey registration/removal and account-keyring replacement now require
  a short-lived re-authentication proof (password, TOTP/recovery code, or a
  fresh passkey assertion). Keyring writes also carry an optimistic epoch,
  so a stale or rolled-back keyring is rejected.
- Added `--e2ee-prf-stdin` so platform shells can supply the passkey-PRF
  output without exposing it in the process list.
- API/CLI recovery now removes passkeys by default; `--keep-passkeys` is an
  explicit opt-in. `user recover` keeps TOTP clearing unchanged.
- Browser E2EE tests now cover encrypted uploads, ciphertext at rest,
  recipient decryption, shared-name decoding, and the passkey re-auth flow.

### Changed
- **Removed the duplicate Passkeys sidebar entry**: passkeys and two-factor
  remain in **Settings → Passkeys**. The sidebar no longer shows a second
  entry that opened the same Settings dialog.
- Changing the E2EE passphrase asks for the account password (or a passkey)
  because it replaces the account keyring.

## [0.4.6] - 2026-11-05

### Changed
- **Desktop Accounts & Sync redesign** (desktop-only release): the window now
  has light and dark themes, account cards with clear sync/encryption badges,
  compact synced-folder rows with an actions menu, collapsible encryption,
  device and add-folder sections, and a proper add-account form. The Tauri
  commands and sync behavior are unchanged.

## [0.4.5] - 2026-11-05

### Changed
- **Grouped Settings**: the Settings dialog now has Encryption, Sharing,
  Devices and Passkeys tabs instead of one long scroll. The Passkeys sidebar
  shortcut opens the Passkeys tab. Encryption, MLS shares, the MLS device
  roster and device enrollment keep their existing actions and messages.
- **UI module split**: the browser MLS client is split into `state`, `types`,
  `api` and `protocol`; the admin, share, passkeys, vault, versions and
  settings dialogs moved out of `app.rs` into `dialogs/`; and the browser is
  split into actions, dialogs, overlays, rows, search, sharing, shell, types
  and uploads. File rows and tiles, empty states, toasts, the upload tray,
  the context menu, the lightbox, the sidebar and the top bar are now
  reusable components. Shared spacing and typography tokens cover the modal
  and Settings surfaces. This is internal only; no API or storage format
  changed.

## [0.4.3] - 2026-11-05

### Fixed
- **CSP-safe upload progress and context menu**: the upload progress bar and
  the file context menu set a whole `style` attribute, which the
  `style-src 'self'` policy blocks. They now set individual CSS properties
  (`style:width`, `style:left`, `style:top`) through the CSSOM, so the
  progress bar renders and the context menu appears at the pointer without
  adding `'unsafe-inline'`. A browser E2E regression test asserts there are
  no inline-style CSP violations during an upload and a right-click.
- **Large uploads through Traefik**: the bundled compose disables Traefik's
  60-second `readTimeout`; external Traefik deployments should set
  `entryPoints.websecure.transport.respondingTimeouts.readTimeout: 0`.
  A large upload on a slow link used to fail with `500` after exactly 60s
  while Traefik closed the request body. `idleTimeout` still reaps stalled
  connections.

## [0.4.2] - 2026-11-04

### Fixed
- **Container image startup**: the gnu release binaries are built on Ubuntu
  24.04 (glibc 2.39), but `v0.4.1` copied them into a Debian 12 distroless
  image (glibc 2.36). The container exited immediately with
  `GLIBC_2.38 not found` / weak `GLIBC_2.39`, so Traefik returned 502. The
  release image now uses `distroless/cc-debian13`, the gnu runners are
  pinned to Ubuntu 24.04 so `ubuntu-latest` cannot silently raise the glibc
  floor again, and CI starts the built image and waits for `/healthz` before
  pushing it. The `v0.4.1` image tag is still broken; use `v0.4.2` or later.
  The server tarballs, `.deb`, Helm chart and desktop bundles are otherwise
  unchanged.

## [0.4.1] - 2026-11-04

### Fixed
- **Release container build**: the per-target build job now passes the staged
  `dist/kolimi-<target>/Dockerfile` path to `docker/build-push-action`.
  `v0.4.0` built the binaries and Helm chart but the container jobs failed
  because the action looked for a workspace-root Dockerfile; no `v0.4.0`
  release was published.
- **Desktop macOS asset**: `*.app` is now expanded inside the macOS bundle
  directory before `tar`, so `kolimi-desktop_<version>_<arch>.app.tar.gz` is
  produced. The Linux and Windows bundles were unaffected.

## [0.4.0] - 2026-11-04

### Fixed
- **MLS fork recovery**: clients stage commits locally and merge only after
  the server accepts them. A losing concurrent committer discards its pending
  commit, replays the winning epoch and retries instead of stranding itself
  on a phantom epoch. Pending commits are persisted before posting; a lost
  response or crash is recovered only when the server echo matches those
  exact bytes, never from unauthenticated private-message framing.
- **MLS commit/welcome atomicity**: `POST /api/mls/commit` appends a commit
  and its optional Welcome in one transaction, so a concurrent epoch advance
  cannot leave a newly added device without a Welcome.

### Added
- **MLS device listing and revoke**: `kolimi-sync --mls-devices` shows the
  account's device roster (id, name, signature key, last seen and visible
  groups); `--mls-revoke-device <id>` removes one device's leaves, rotates
  each keyring, then clears the roster row and unpublished packages. The web
  UI lists the same roster under **Settings → Encryption → MLS devices**
  with a revoke action. A share owner can remove a recipient's device with
  `--mls-devices --with <user>` and `--mls-revoke-device <id> --with <user>`.
  Read-only received shares must be cleaned up by their owner before a
  self-revoke can clear the roster.
- **MLS group revocations**: removed signatures are recorded per group so
  automatic re-add skips leftover key packages. An explicit re-share clears
  the revocation. This prevents a revoked device from silently returning on
  the next owner sync.
- **MLS device and key-package caps**: the server keeps a device roster,
  allows at most 16 active MLS devices per account over a 180-day inactivity
  window, and at most 8 live key packages per device. Roster entries are
  pruned by the janitor; over-limit requests get `409` instead of growing the
  group without bound.
- **Automatic MLS re-join**: after a device loses its sealed state and
  publishes a fresh key package, a working device on the same account
  re-adds it on its next sync/unlock. This only touches a share's own group
  root, never an ancestor group with wider membership, and a scoped sync only
  refreshes shares under its root. Manual re-share (or recreating the share)
  remains the fallback when no working member is online or the lost device
  was the only owner device.

## [0.3.1] - 2026-11-04

### Fixed
- **Concurrent MLS commits**: message appends now run in a `BEGIN IMMEDIATE`
  transaction and a commit advances the epoch with a compare-and-swap. Two
  commits at the same parent epoch can no longer both land; the loser gets
  `409` instead of forking the group.
- **Single-file write shares**: `PUT /api/files` (manifest commits), chunk
  upload/existence and file-key writes now address a single-file mount root
  correctly, and sync treats a writable single-file mount as a file rather
  than an empty folder. A recipient can replace the shared file; the owner
  sees the edit.
- **MLS state recovery**: `kolimi-sync --mls-reset` deletes only the sealed
  MLS state (not the E2EE keyring or sync state) so a corrupt/lost device
  can re-publish a key package and be re-added. The key-package pool now
  counts only the current device, so an old device's full pool no longer
  prevents the new device from publishing.

### Added
- **Guided MLS recovery**: `kolimi-sync --mls-reset` asks for confirmation
  (`--yes` for automation), and the web UI has **Settings → Encryption →
  Reset this browser's MLS state**. Both explain the re-add flow.
- **Browser E2E suite**: Playwright drives a real server through web
  rename, delete, share, revoke, legacy-share MLS migration and the reset
  flow.
- **Windows/macOS desktop bundles**: the desktop release matrix now builds
  Windows `.msi`/NSIS and macOS `.app`/`.dmg` alongside Linux, with
  platform-specific config directories and icons.

### Changed
- **MLS janitor**: unused key packages expire after 30 days; clients report
  their last processed epoch, and the janitor prunes protocol messages and
  keyrings below the minimum fresh report (seven-day grace; reports older
  than 30 days are ignored).
- **Supply chain**: refreshed `async-executor` (yanked), `zstd`,
  `zstd-safe` and `zstd-sys` to their fixed releases (RUSTSEC-2026-0391,
  -0398, -0403, -0410), with temporary `cargo-vet` exemptions noted as
  non-audits.

## [0.3.0] - 2026-10-24

### Added
- **MLS membership lifecycle**: re-sharing an existing group adds new
  devices at a new epoch, unsharing removes every device of the recipient
  and re-encrypts the keyring, and `--update-permission` changes read/write
  access (upgrading a folder to write creates/joins the group).
- **Key-package pool**: the server keeps multiple unconsumed packages per
  device; clients publish a small pool, consume the packages actually used
  in a commit, and hide expired/consumed packages. Duplicate devices are
  skipped by signature key.
- **Keyring revisions**: `mls_share_keyrings.revision` and
  `if_revision` prevent two same-epoch writers from silently overwriting
  each other's file keys. Clients retry after a 409.
- **Browser IndexedDB**: web MLS state is now sealed in IndexedDB (with a
  one-time migration from the previous localStorage slot), so it survives
  reloads and browser restarts. Device state creation is serialized to
  avoid two UI effects creating incompatible devices.
- **Single-file MLS shares**: groups can attach to a file node; a shared
  encrypted file uses the `"."` keyring entry and no per-file v1 wrap.
- **Path integrity**: keyring entries are moved/removed on web rename,
  move, delete and bulk delete; sync removes keys when a remote file is
  deleted.
- **Web migration UI**: Settings → Encryption → *Upgrade shares to MLS*.
- **Desktop share UI**: per-pair Share / Unshare / MLS status / Migrate MLS
  actions, plus Tauri commands for the same operations.
- **Conflict handling**: web shared uploads use `if_content_id` so a
  concurrent edit becomes a conflict instead of an overwrite.
- **Rate limiting and fuzzing**: `/api/mls/*` is in the per-client rate
  limiter, and `fuzz/mls_keyring` exercises the keyring parser.

### Changed
- Web device credentials now use the account username instead of a shared
  `kolimi-web` identity, enabling user-level membership removal.
- The desktop sync pair config records the MLS opt-in; the UI commands
  force MLS for share/migrate/status actions.
- Sync caches group lookups within a pass and invalidates on keyring
  writes/membership changes.

### Security / limitations
- **The external MLS audit is still pending.** `docs/audit/mls-delta.md`
  remains the review package; the 89 openmls `cargo-vet` exemptions are
  temporary.
- Removal rotates the keyring and ACL; a removed member's already-downloaded
  plaintext cannot be recalled.
- Device-state loss still requires a remaining member to re-add the new
  device with a fresh key package.
- Same-epoch keyring updates are now revision-guarded, but a client that
  loses its local MLS state cannot recover group membership without re-add.

## [0.2.0] - 2026-10-24

### Added
- **MLS group shares work end to end on desktop/sync and the web.**
  Encrypted folder shares create a node-scoped MLS group and an
  epoch-bound keyring; recipients join from the Welcome, process commits,
  and decrypt through the keyring. Write recipients can add, edit and
  delete files that the owner then decrypts.
- **Sync/desktop MLS client** (`crates/kolimi-sync/src/mls.rs`): sealed
  device/group state (`mls-state.bin`, UMK-sealed, `0600`, atomic rename),
  key-package bootstrap, group create/join, commit processing, keyring
  read/update, and two-client tests covering owner → recipient read,
  recipient writes, and owner reads the recipient's file.
- **Web MLS client** (`crates/kolimi-ui/src/mls.rs`): openmls compiled to
  wasm, sealed state in browser `localStorage`, key-package publishing on
  unlock, group creation/joining, shared downloads, and encrypted uploads
  / folder creation / rename / delete into write shares.
- **Feature flags**: `E2eeOptions::mls` (sync/desktop; `kolimi-sync --mls`,
  desktop `SyncPair.mls` or `KOLIMI_MLS_SHARES=1`). The web UI enables MLS
  by default with a `localStorage["kolimi-mls"]="0"` kill switch.
- **Write shares**: `kolimi-sync --write` and `share_path_with_permission`
  create a write ACL plus MLS keyring for encrypted folders. The VFS now
  handles mount-aware writes for write recipients: manifest commits,
  chunk upload/existence, node keys, mkdir, move and delete use the
  owner's blob namespace while enforcing the share ACL.
- **Migration**: `kolimi-sync --mls-migrate` promotes existing encrypted
  folder shares to MLS groups/keyrings without changing their ACL.
- **Credentials**: `Device::device_id()` and persisted device ids for
  key-package publication; sealed state import/export.
- **Tests**: `crates/kolimi-server/tests/mls_sync.rs` (owner/recipient
  read, write recipient, delete, v1 migration) and a Chromium two-context
  browser E2E (web owner shares, recipient reads/writes, owner reads).

### Changed
- `GET /api/mls/group` defaults to a 100-message page.
- Shared-write chunks are stored under the owner's user id; `/api/chunks`
  accepts a `path` context for uploads/existence checks.
- `/api/files/key` accepts a write share (stored under the owner's node),
  needed for the opaque per-node key while group members use the keyring.
- The changelog's duplicated release headers were cleaned up.

### Security / limitations
- **The external MLS audit is still pending.** `docs/audit/mls-delta.md`
  is the review package; the 89 `cargo-vet` exemptions for openmls remain
  temporary (724 total, no audits).
- Write shares are opt-in in sync/desktop. Web MLS is on by default but
  can be disabled per browser.
- One key package per device is modeled; membership removal/rotation has
  format support but no UI/CLI workflow yet. Losing sealed device state
  loses that device's group membership.
- Legacy v1 per-file wraps remain readable; new folder shares use MLS when
  enabled.

## [0.1.43] - 2026-10-24

### Added
- **`kolimi-mls` is now a workspace crate.** It provides device
  credentials/key packages, group create/add, Welcome joins,
  `kolimi-share-keyring-v1` exporter access and the epoch-bound encrypted
  share-keyring format.
- **End-to-end MLS share test** (`crates/kolimi-server/tests/mls_e2e.rs`):
  publish key packages over HTTP, initialize a group, add a member via a
  Welcome, agree on the exporter, publish a keyring, then have a **write
  recipient** add a second file key that the owner decrypts.
- The server's group-state GET now defaults to a 100-message page instead
  of clamping a missing `limit` to one message.

### Changed
- `cargo-vet` has 89 new temporary exemptions for the openmls tree (724
  total, no audits); tracked in `docs/audit/mls-delta.md` for the review.
- Encrypted shares remain **read-only**. The protocol/keyring pieces are
  ready, but desktop/web group-state persistence is not wired yet; enabling
  writes before that would make writer-created files unreadable to others.

## [0.1.42] - 2026-10-24

### Added
- **MLS group-state API** (`/api/mls/*`): device key packages, node-scoped
  groups, ordered proposals/commits/welcomes, and one encrypted share
  keyring per epoch. The server validates VFS ACLs, exact epoch advancement
  and optimistic keyring concurrency, but never parses MLS plaintext.
- **Share-keyring format** in `spikes/mls`: file keys serialized as a map,
  encrypted with XChaCha20-Poly1305 under an HKDF of the MLS epoch
  exporter, bound to the group id and epoch. New-epoch re-encryption and
  tamper/rollback rejection are tested.
- **MLS audit delta package** (`docs/audit/mls-delta.md`) with invariants,
  test evidence, open review questions and a promotion checklist.

### Changed
- The MLS spike and server API are groundwork: encrypted shares remain
  **read-only** until the desktop/web group-state clients are wired and
  the review checklist is complete. No client behavior changed in this
  release.

## [0.1.41] - 2026-10-24

### Changed
- The decorative lock glyph in a file row's action cluster looked like a
  button next to Download/Share/Rename/Delete. It is removed; encryption
  state now lives in the row metadata (`Encrypted`, `Folder · Encrypted`),
  and the download action is explicitly labelled **Download & decrypt** in
  the row, context menu and lightbox. There was never a second decrypt
  action — the lock was informational.

## [0.1.40] - 2026-10-24

### Added
- **Setup and passphrase rotation no longer freeze the tab.** Both derive
  the Argon2id KEK in the KDF Web Worker; measured max main-thread gaps are
  27 ms (setup) and 20 ms (rotation), with an in-page fallback if workers
  are unavailable.
- **Encrypted-name search in the web UI.** The server index only sees
  `k1_…` ciphertext, so search now supplements its results with a
  client-side name search over the sync tree and received-share tree while
  unlocked. Content search inside encrypted files remains impossible by
  design; locked sessions fall back to server-only results.
- **A complete `.env.example`** at the repo root, covering server, sync CLI,
  desktop, Docker/Traefik and build/test variables. The Docker env example
  now includes image pinning and quota/metrics/log overrides; `.env` files
  are git-ignored.
- **MLS spike** in `spikes/mls` (package `kolimi-mls`, openmls 0.9): group
  creation, Welcome-based add, application messages, epoch exporter and
  epoch rotation. Host tests pass and the crate checks for wasm32. It is
  deliberately outside the audited workspace and not wired into the server.

### Changed
- Docker Compose defaults to image `0.1.40` and accepts `KOLIMI_IMAGE`,
  `KOLIMI_USER_QUOTA_BYTES`, `KOLIMI_METRICS_PER_USER` and `RUST_LOG` from
  `.env`.

### Known limitations
- Encrypted shares are still read-only. Writer-created files need a shared
  folder key/epoch so every member can read them; that is the MLS share
  keyring in RFC 0012, not a per-file UMK wrap. It lands with the MLS
  milestone rather than as a half-working patch.

## [0.1.39] - 2026-10-24

### Added
- **Encrypted share names for recipients.** Sharing an encrypted file or
  folder with a user or group now wraps the owner's real mount name, and
  for a folder the per-folder name key, for every recipient. `Shared with
  me` shows `Team`, `note.txt`, nested folders and files instead of
  `k1_…`. Name encryption is now hierarchical: a folder share hands out
  only that folder's key, so sibling names under the parent stay private.
  The server stores one opaque envelope per recipient and cannot read any
  of it.
- The sync client and web UI both decode received-share names; shared
  previews and downloads use the folder key chain.

### Fixed
- Downloading/previewing an encrypted **shared** file in the web UI failed
  with “Could not unwrap the share key” because it used the device-wrap AAD
  instead of the file-key share AAD. Both paths now use the correct
  identity method.
- Shared encrypted previews now strip the length-padding header before
  rendering (no more leading NUL bytes).

### Changed
- New names use per-folder keys (`HKDF` from the account root through the
  plaintext path). Names created by 0.1.37–0.1.38 still decode through the
  root-key fallback; no data migration is required.

## [0.1.38] - 2026-10-26

### Added
- **Unlocking no longer freezes the tab.** Argon2id runs in a dedicated
  Web Worker (`kdf-worker.js` + a 50 KB wasm module) and only the resulting
  KEK comes back to the UI thread. If workers are unavailable the UI falls
  back to deriving in-page rather than failing to unlock.
- **CalDAV/CardDAV filters are evaluated server-side.** `calendar-query` and
  `addressbook-query` now honour nested `comp-filter`, `prop-filter`,
  `text-match` (collation and negation), and `time-range`: all-day events,
  recurring series (bounded by `UNTIL`), dateless todos, and address-book
  property searches. Clients no longer need to fetch whole collections to
  filter locally.

### Changed
- CI checks that the KDF worker assets are staged and clippy-checks the
  worker crate.

## [0.1.37] - 2026-10-26

### Added
- **Encrypted names.** Files and folders created inside an encrypted folder
  are stored under opaque `k1_…` names. The server, its logs, search index
  and backups never see the plaintext name. The web UI decodes names for
  display, breadcrumbs, trash, search results and downloads; rename, new
  folder and move encode them, and crossing the encryption boundary is
  refused by both the client and the server.
- **Encrypted sizes.** Encrypted files carry an encrypted length header and
  zero padding to a coarse bucket (4 KiB powers of two up to 1 MiB, then
  1 MiB multiples), so the server learns only the bucket. Legacy encrypted
  files still decrypt, and public links understand the padded format.
- **Migrate existing names** in Settings → Encryption: renames items inside
  encrypted folders in place, parents first, and is safe to repeat.
  Plaintext files are skipped until their content is encrypted.
- Public-link fragments now carry the display name (`&n=`), so the public
  page shows the real name while the server still never sees it.

### Changed
- The sync client encodes and decodes names and pads/unpads content.
  Existing plaintext-named encrypted files are updated in place instead of
  being duplicated under an encoded name.
- Encrypted shares remain read-only and mount under the owner's opaque name
  for recipients, who do not have the owner's name key.
- The path segment limit is now 512 bytes (encoded names are longer than
  the plaintext they hide).

### Known limitations
- Encrypted shared folders show opaque names to recipients (sharing the
  name key per subtree is the next step).
- Server-side search cannot match encrypted names; items keep their old
  readable name until the migration is run.

## [0.1.36] - 2026-10-26

### Added
- **Encrypting a folder now encrypts the files already inside it.** The
  browser re-uploads each plaintext file encrypted (with an `if_content_id`
  guard so a concurrently edited file is not overwritten), then flips the
  folder flag. Progress is shown, an interrupted run is resumable (already
  encrypted files are skipped), and a plaintext file's version history is
  purged when it becomes encrypted.
- **Change the E2EE passphrase** from Settings → Encryption. Only the
  passphrase wrap of the master key changes; files are not re-uploaded and
  the recovery phrase and other devices keep working. The keyring integrity
  tag is verified before re-wrapping.
- The sidebar **Encryption** item is now **Settings**, with encryption and
  devices inside it.

### Fixed
- Version history is purged when a plaintext file transitions to
  encrypted, so `/api/versions` cannot expose the old plaintext content.

## [0.1.35] - 2026-10-26

### Security
- Update `tokio` to 1.54.1 for RUSTSEC-2026-0386 (`AsyncFd::new` and
  related constructors violate I/O safety). The advisory was published
  after 0.1.34 was tagged, so this is a dependency-only release.

## [0.1.34] - 2026-10-26

### Fixed
- **Sign-out could not stick in browsers holding cached HTTP Basic
  credentials.** Every 401 carried `WWW-Authenticate: Basic`, including
  `/api/me`. A browser that answered that challenge cached the password and
  then authenticated every request with it: the web app never received a
  session cookie, so `GET /logout` had nothing to revoke and a refresh
  signed straight back in. Session cookies now take precedence over
  `Authorization`, `/api/me` is cookie/Bearer only, and Basic challenges are
  sent only on `/dav`. WebDAV clients, `curl -u` API scripts and the sync
  client keep working.
- Rejected requests are logged at INFO with method, path and status, so a
  failed upload is visible in `docker compose logs` at the default log level
  instead of only as a toast in the browser.
- `scripts/smoke.sh` now covers the Basic/session split: `/api/me` must
  answer 401 without a challenge, while `/dav` and `/api/me/usage` still
  accept Basic.

## [0.1.33] - 2026-10-26

### Fixed
- **Sign out is a navigation, not a fetch.** `GET /logout` revokes the
  session row, clears both cookies, and 303-redirects to `/app/`. No SPA
  state, cached response or stale cookie can resurrect the session on
  refresh. Covered by an integration test and the smoke test.
- Upload failures now report the HTTP status and what it means instead of
  a bare "failed", so a rejected CSRF token or oversized file is visible.
- Added `scripts/smoke.sh` and run it in CI: it boots a real server and
  exercises login, root upload/download, default folders, Vault
  inheritance, plaintext refusal, keyless-commit refusal, public links and
  sign-out. This is the regression gate the last few fixes lacked.

## [0.1.32] - 2026-10-26

## [0.1.32] - 2026-10-26

### Fixed
- **Uploads into a folder created inside Vault work.** `GET
  /api/files/info` only reported a folder's own flag, so a subfolder of
  Vault looked plaintext: the uploader sent plaintext and the server
  (correctly) refused it with 403. The check now walks the ancestors.
- **Sign out can no longer fail on CSRF.** `DELETE /api/session` is exempt
  from the token (the worst case without it is being logged out), and the
  UI acts on the revoke response instead of a follow-up probe, reporting
  the HTTP code if the server refuses. Requests also send credentials
  explicitly.
- **The 24-word recovery phrase is actually shown.** The first-login Vault
  dialog called `on_done` immediately, closing itself before the words
  rendered; they now stay until "I saved it".
- Root listings show the lock on encrypted default folders.
- New integration tests: sign-out without a CSRF token, nested Vault
  inheritance, and keyless commits into Vault being refused.

## [0.1.31] - 2026-10-26

## [0.1.31] - 2026-10-26

### Fixed
- **Locked Vault is read-only.** While encryption is locked, the UI refuses
  to share, rename, move, or delete anything inside an encrypted folder
  (single and bulk actions), and prompts to unlock instead. Vault's
  contents are hidden behind a "Vault is locked" panel rather than listed.
- **Sharing requires the key.** Creating a user/group share or a public
  link for encrypted content is refused before the request is sent when
  the keyring is locked — previously the share was created but could never
  be opened.
- **Sign out no longer reports a false failure.** API responses are marked
  `Cache-Control: no-store` and the post-logout check is cache-busted, so
  a cached `/api/me` can't make a successful sign-out look broken.
- **Creating a folder inside Vault works.** `MKCOL` carries no content, so
  it is allowed in encrypted folders; `PUT`/`COPY`/`MOVE`/`PROPPATCH` still
  are not, which is what keeps plaintext out.
- The redundant per-row "Decrypt" button is now an encryption badge:
  Download already decrypts, so two buttons did the same thing.

## [0.1.30] - 2026-10-26

## [0.1.30] - 2026-10-26

### Changed
- **Encryption is now a property of a folder, not a setting to configure.**
  Folders carry an `encrypted` flag on the server, so every client —
  browser, desktop, phone — knows which paths must be encrypted before
  upload *even when the folder is empty*. This removes the circular
  "is this folder encrypted?" heuristic and makes the WebDAV boundary
  real: WebDAV can no longer write plaintext into an encrypted folder.
- **Every new account starts with `Photos`, `Videos`, `Images`, and
  `Vault`.** The media folders stay plaintext (fast server thumbnails,
  content search); `Vault` is encrypted from birth.
- **First login offers "Set up your Vault"** — one passphrase, one
  24-word recovery phrase, and a Later link. Dismissal is remembered and
  Vault prompts again on first use.
- **Sync follows the server policy per path**, so one pair syncing `/`
  handles a mixed account (`Vault/**` encrypted, everything else
  plaintext) with no per-pair configuration. Local `encrypted_roots`
  still counts as an override, so older setups never silently downgrade.
- Commits into an encrypted folder must carry the wrapped file key in the
  same request (`wrapped_key`), so a crash cannot leave unreadable
  ciphertext behind and a keyless client is refused.
- "Encrypt this folder" / "Make this folder plaintext" in the context
  menu; enabling is refused while plaintext files remain, disabling while
  ciphertext remains, so folders never mix.
- Setting up encryption twice is refused — a second setup would re-wrap a
  new master key and orphan existing files.

## [0.1.29] - 2026-10-26

## [0.1.29] - 2026-10-26

### Fixed
- Search-index orphans after account deletion: deleting a user via the CLI
  while the server runs can't lock the index, so their filenames stayed
  searchable (and a recycled user id could inherit them). The server now
  prunes documents of unknown users at startup and commits the result;
  the CLI warning says so explicitly.
- Verified sign-out, explicit encryption-setup states, per-folder
  encryption detection, bulk-download decryption (from 0.1.28, now
  released together).

## [0.1.28] - 2026-10-26

## [0.1.28] - 2026-10-26

### Fixed
- Sign out verifies the session is actually dead before leaving the login
  screen — a failed logout no longer looks like success until the next
  reload logs you back in.
- A fresh account can no longer land on the unlock form: the encryption
  dialog shows an explicit checking state, and a retryable error if the
  server can't be reached, instead of assuming a keyring exists.
- Folder encryption detection only treats a folder as encrypted when every
  file it holds is encrypted (mixed folders stay plaintext).

## [0.1.27] - 2026-10-26

## [0.1.27] - 2026-10-26

### Fixed
- **Uploads into encrypted folders actually encrypt.** `GET
  /api/files/info` now reports a folder as encrypted when every file it
  holds is encrypted (directory nodes never carry keys themselves), so the
  web UI's client-side-encrypt path is reachable; mixed and empty folders
  stay plaintext. Without this the new encrypted-upload flow could never
  trigger.
- Bulk download decrypts encrypted selections instead of fetching raw
  ciphertext URLs that 403.
- Integration coverage for `/api/files/move` + `/api/files/info` on
  encrypted files (move preserves keys, 409 on clash, 404 on missing).

## [0.1.26] - 2026-10-26

## [0.1.26] - 2026-10-26

### Changed
- **Phase 2: encrypted files work in the web UI.** Downloads decrypt
  (grid, list, search, context menu, lightbox); rename/move/bulk-move go
  through a new metadata-only `POST /api/files/move` that works on
  ciphertext; uploads into encrypted folders are encrypted client-side
  (chunk + commit + wrap key, like the sync client) while plaintext
  uploads stream from disk with no WASM-side copy; image and text previews
  decrypt to the lightbox; files shared with you decrypt via the share-key
  flow; sharing an encrypted file wraps its key per recipient (recursive
  for directories); public links carry the `#k=` fragment from a
  session-local map; shared mounts report their `encrypted` state.
  Desktop: account E2EE files propagate to every pair, passwordless
  devices report unlocked, per-account state lives under `~/.config`
  (no more `/tmp` fallback), and the recovery copy is no longer wiped.

### Fixed
- Shared-folder permission gating: Upload/New folder hidden in read-only
  shares; Rename/Delete allowed with write permission; single `Entry`
  `can_edit` gate in grid, list, and context menu.
- Versions UI: per-file version history with one-click restore; text
  previews in the lightbox; images and text files open the lightbox from
  grid and list views.
- Browser device enrollment survives reloads (pending id + secret in
  sessionStorage); toasts (undo, quota) auto-dismiss; passkey removal and
  share revocation surface errors; storage-usage refreshes after
  upload/trash/restore; selection clears on navigation.

### Changed
- **Phase 3 (simplification, I):** the recovery code is a 24-word phrase
  (BIP39 wordlist, checksum-verified; legacy hex still parses); the
  unlock persists for the tab session via sessionStorage; approving a
  device is one click (code comparison moved behind "Verify code");
  desktop auto-approves pending enrollments while unlocked (opt-out,
  with a "wasn't you?" notice).
- **Removed the WebAssembly plugin host** (`kolimi-plugins`, examples,
  `/plugins/*` + `/api/plugins` routes, build script): unused dead
  weight — an entire wasmtime tree for a KV toy with no file/user/event
  hooks. This also drops the wasmtime/cranelift advisory treadmill;
  `cargo vet` is down to 635 exemptions.

## [0.1.25] - 2026-10-23

## [0.1.25] - 2026-10-23

### Fixed
- **Phase 1 hardening.** Basic auth now rejects TOTP-enrolled accounts,
  lockout/cache keys are case-insensitive, `/api/totp/*` is rate-limited and
  `disable` consumes steps with per-account lockout. CSRF covers WebDAV
  mutating methods. WebDAV locks are per-owner with a cap. Group-share revoke
  is owner-only (members leave instead of revoking for all) with scoped key
  cleanup. Trash/restore are recursive, copies skip trashed nodes and preserve
  file keys. Sync fixes rooted E2EE paths, create-create protection,
  conflict pre-checks, manifest verification, downgrade refusal, symlink
  guards, key-cache retry, and a sync lockfile. Quota enforced on logical
  manifest size, chunk races use random temp files + fsync + mtime touch,
  public downloads stream, search snippets are UTF-8 safe, parent ETags bump,
  and DAV compat fixes (well-known, sync-token, href slashes, If-Match,
  vCard, lock lifecycle).


## [0.1.24] - 2026-10-17

### Changed
- **The web UI explains failures instead of dumping them.** A missing folder
  (404) falls back to your files rather than a bare *"Could not list folder"*;
  a denied folder (403), a server error, and a lost connection each say what
  happened and are retryable. The sign-in screen now states that the **account
  password** and the **encryption passphrase** are different things, shows
  plain-language errors (*incorrect username or password*, *too many attempts —
  wait a minute*), and tells you when a session expired instead of silently
  showing the login form again.

## [0.1.23] - 2026-10-17

### Added
- **E2EE can now be set up from the UI** (first slice of RFC 0009), in both the
  web app and the desktop's *Accounts & Sync*: when an account has no keyring,
  the Encryption section offers *Set up encryption* (choose a passphrase),
  uploads the keyring, publishes your identity, and shows the recovery code
  once.
- **Desktop: encrypted folders are configurable from the UI.** The add/edit
  folder forms take a comma-separated list of relative folders to encrypt, so
  E2EE no longer requires hand-editing `desktop.json`.
- **Desktop: E2EE status** (`none` / `locked` / `unlocked`) drives the
  Encryption section, and *Devices & keys* says to set up encryption first when
  there is none.

### Changed
- Desktop *Unlock* now **verifies** the passphrase against the keyring before
  storing it, so "unlocked" is never a lie.
- `kolimi-sync`: `setup_keyring`, `keyring_exists`, and `verify_unlock` helpers.

### Notes
- Encrypt-by-default, opt-out folders, and the WebDAV carve-out (the rest of
  RFC 0009) remain deferred per decision 0001.

## [0.1.22] - 2026-10-17

### Fixed
- **Desktop: the encryption passphrase box is now always shown**, not only for
  accounts with encrypted sync folders. Approving a device needs the master
  key, so an account with no encrypted folders had no way to unlock and every
  approve failed with a "locked" error. The *Devices & keys* section now also
  prompts you to unlock first, and the locked error for approve reads
  *"approving a device needs your encryption passphrase — unlock encryption
  first"*.

## [0.1.21] - 2026-10-17

### Added
- **Enrollment approval code in the desktop and web UIs.** The web's *Add this
  browser as a device* flow now shows the key-committing code (also encoded in
  the QR), and *Approve* requires the operator to type the code shown on the
  new device, refusing a mismatch. The desktop's **Accounts & Sync** gains a
  *Devices & keys* section: enroll this machine (code + fingerprint, then wait
  for approval), approve pending enrollments (code required), and review the
  **pinned recipient keys**.

### Fixed
- **Web: a keyring integrity failure no longer reads as "Wrong passphrase"** —
  a tampered or spliced keyring is reported as such.
- **Web: keyring anti-rollback.** The browser remembers the highest keyring
  epoch it accepted (in `localStorage`) and refuses a replayed or downgraded
  keyring, closing the gap noted for 0.1.19.
- Desktop: a pre-existing `clippy::collapsible_if` in `delete_secrets`.

## [0.1.20] - 2026-10-17

### Fixed
- **The desktop AUR package failed to build.** `apps/kolimi-desktop` is a
  separate Cargo workspace with its own `Cargo.lock`, which was not updated for
  0.1.19 (still 0.1.18 + rustls 0.23.45). The desktop PKGBUILD builds with
  `cargo build --release --locked`, so `makepkg` aborted with *"cannot update
  the lock file … because `--locked` was passed"*. The lockfile is synced, and
  the CI desktop job and the desktop release now build with `--locked` (and
  check the lockfile), so a stale lockfile cannot reach a release again.

## [0.1.19] - 2026-10-17

### Added
- **Bearer-token auth for mobile clients.** `SyncConfig` gains an optional
  `token`; the HTTP client sends `Authorization: Bearer` when it is set (else
  HTTP Basic), so a client can log in once (password + TOTP) and sync with the
  session token without retaining the password. The FFI exposes
  `FfiSyncConfig.token` and a dedicated `Locked` error class.
- **E2EE hardening: three server-trust gaps closed.**
  - **Device enrollment approval code** (RFC 0008). The new device and the
    approving device each derive a short code that commits to the device's
    public key and the enrollment id
    (`BLAKE3("kolimi-enroll-code-v1" ‖ device_public_key ‖ id)`).
    `--e2ee-enroll` prints it; `--e2ee-approve` shows the server's key
    fingerprint and requires the operator to confirm the code, refusing a
    mismatch. Previously the approving device wrapped the master key for
    whatever public key the server returned, so a malicious server could
    substitute its own key and receive the user master key.
  - **Recipient-key pinning (trust on first use).** `share_path` pins each
    recipient's published X25519 key in `.kolimi/known_keys.json` and refuses
    to wrap file keys for a key that changed, printing both fingerprints
    (`--e2ee-fingerprints` lists the pins). This stops a server substituting a
    recipient key to receive shared file keys.
  - **Keyring integrity tag and anti-rollback.** Keyrings now carry a monotonic
    `epoch` and an integrity tag keyed by a UMK-derived key, so the server
    cannot splice wraps across keyrings or forge a higher epoch; a client that
    has seen a tagged keyring refuses an untagged one and refuses an `epoch`
    lower than the highest it has accepted, so a rotated-away passphrase or
    recovery code cannot be resurrected.

### Changed
- **Device enrollment is two-phase** in `kolimi-sync`
  (`start_enrollment` / `finish_enrollment`) so the code can be shown before
  approval; `approve_device` now takes the confirmed code. The FFI mirrors it
  (`start_enrollment`, `finish_enrollment`, `pending_enrollment`,
  `approve_device`), and the CLI gains `--e2ee-code` and
  `--e2ee-fingerprints`.

### Security
- **Dependency advisories cleared.** Bumped `rustls` 0.23.45 → 0.23.46 and the
  `wasmtime` family 49.0.2 → 49.0.3, clearing 17 RUSTSEC advisories published
  since 0.1.18 (four in rustls; thirteen in `wasmtime`/`wasmtime-wasi`, which
  matter here because plugins run untrusted code inside wasmtime). This raises
  the minimum supported Rust version to **1.96** (wasmtime 49.0.3's
  requirement); `cargo-vet` exemptions are refreshed.

## [0.1.18] - 2026-10-14

### Added
- **Delta push**: `POST /api/chunks/exist` reports which chunk hashes the
  server already holds, and `kolimi-sync` now consults it before uploading —
  a one-chunk edit no longer re-uploads the whole file (#17).
- **CLI device key in the OS keystore**: `kolimi-sync`'s `keystore` feature
  stores the device key via `keyring` (Secret Service / Keychain / Credential
  Manager), keeping only non-secret fields in `.kolimi/device.json`. The
  `0600` file remains the fallback (headless, static/musl) and legacy files
  migrate on first use (#16).

### Changed
- **Received-share mounts are cached** and invalidated by a database
  `shares_epoch`, so `/Shared with me` resolution no longer re-reads every
  share on each call (#25).
- **Plugins link a sockets-free WASI surface**: the linker now omits
  `wasi:sockets/*` entirely, so a component that imports it cannot
  instantiate — not merely rejected at load (#25).

## [0.1.17] - 2026-10-14

### Fixed
- **Sessions survive the CSRF hardening (regression in 0.1.16).** After
  upgrading a server, session cookies issued before the upgrade had no bound
  CSRF hash, and the session-bound check rejected them — so every
  cookie-authenticated mutation (upload, delete, trash purge) returned **403**,
  which the UI surfaced as *"Delete failed"*. A session without a bound hash
  now accepts its double-submit token and is bound to it on first use; a wrong
  or missing token is still rejected.

## [0.1.16] - 2026-10-14

Correctness/security hardening across the whole workspace, from an
independent review (#17–#25).

### Security
- **CSRF is bound to the session**: the session stores a hash of its CSRF
  token (migration 0016) and the check compares against it, not just the
  double-submit cookie.
- **Passkey sign counter fails closed**: if the counter cannot be persisted,
  login is refused (no session with a stale counter).
- **Passkey challenge store** evicts the single oldest entry instead of
  wiping every in-flight challenge.
- **E2EE**: reject low-order/non-contributory X25519 recipient keys (RFC 7748);
  validate published identity keys; cap Argon2 `m_cost`/work so a tampered
  keyring can't force a huge allocation; reject an empty passphrase in the FFI.
- **Plugins**: refuse components that import `wasi:sockets` at load, keeping
  the network surface unused.
- **Crypto**: decrypted plaintext and KDF buffers are zeroized; the
  deterministic (fixed-nonce) wrap helpers are `#[doc(hidden)]`.
- **Scripts**: `install.sh` passes the admin password via stdin (never in the
  process list); `litmus.sh` verifies pinned sha256 for its downloaded sources.

### Fixed
- **Sync**: reject server-controlled `..`/absolute paths before writing outside
  the root; never follow symlinks when collecting files; add connect/request
  timeouts; verify each chunk against the manifest; never re-push local-only
  `.conflict-*` copies (nested paths included); skip a single bad file instead
  of aborting the whole pass; roll back a just-created node/share when their key
  upload fails; redact secrets in `Debug`.
- **DB**: `record_change` writes the change row and its audit entry in one
  transaction; atomic first-admin election and device registration (unique
  key + upsert); transactions for `clear_totp`/`delete_group`/`remove_group_member`;
  added missing indexes (migration 0015). `users.credentials_version`
  (migration 0017) invalidates the credential cache after an out-of-process
  password reset.
- **Server**: share of a deleted node returns `410 Gone`; listing users returns
  `has_more` and rejects cursors on non-id sorts; preview scratch files are
  removed on panic; `is_encrypted` fails safe to `true`; `write_chunk` checks
  quota before writing; a scrub audit failure no longer aborts the pass.
- **UI**: a 401 (and a periodic check) returns to the login view; a request
  sequence guards the loading state; the upload tray stores per-item signals
  (O(1) rows, pruned on completion, `File` handles released); toast timers only
  clear their own message; bulk trash/move surface failures.
- **Desktop**: settings accesses recover from mutex poisoning; the settings and
  autostart files are written atomically.

### Added
- **`wasm` UI tests** (`wasm-bindgen-test`) for the pure helpers, run in CI.

## [0.1.15] - 2026-10-13

### Added
- **In-app "Sync folders" button**: the desktop window now has a *Sync folders*
  button that opens the **Accounts & Sync** window, so synced folders are
  reachable without the tray. When the server UI's toolbar is present it is
  placed there (aligned with the other controls); otherwise it falls back to a
  floating pill at the bottom-center. It works by intercepting a sentinel
  navigation, so the remote server origin is **not** granted any Tauri IPC.
- **Inline editing of synced folders**: each directory in **Accounts & Sync**
  can be edited in place (change the local path and/or remote subfolder)
  instead of removing and re-adding it.

### Changed
- **UI polish / alignment**: the desktop tray menu is grouped with separators;
  the **Accounts & Sync** window aligns its edit rows and the encryption
  section; and the web UI moves **toasts to the top-right** so they no longer
  collide with the bottom-right upload tray. Duplicate modal/CSS rules removed.
- **Encryption is "locked", not "error"** (RFC 0011). A configured encrypted
  folder with no usable passphrase/recovery/device key — or an account with no
  keyring yet — is now a distinct **locked** state: the tray shows *locked*
  (not red), the status line says to unlock, and a notification fires **once
  per session** instead of every poll. `kolimi_sync::SyncError` gains a
  `Locked` variant (`is_locked()`); genuine policy/data E2EE errors remain
  `E2ee`. The desktop **Accounts & Sync** window now also takes the E2EE
  passphrase (stored in the OS keychain) to **unlock or forget** it, and
  re-signing in no longer drops a stored passphrase.

## [0.1.14] - 2026-10-13

### Fixed
- **Desktop single instance**: launching the client again (e.g. re-launching
  after an update) now focuses the running instance instead of starting a
  second process and a **second tray icon**. The second process exits.

## [0.1.13] - 2026-10-13

### Fixed
- **Web-UI upload progress** now moves. The upload tray's keyed list reused the
  row DOM, so the bar (and percentage) stayed frozen at 0% even though the file
  uploaded; progress/status are now read reactively.
- **Faster remote→local sync**: the desktop poll interval is now **60s** (was
  5 min) and **opening the window triggers a sync**, so changes made on the web
  land on disk promptly.

## [0.1.12] - 2026-10-13

### Added
- **Brand logo**: a gradient cloud mark, used as the web-UI favicon and
  sidebar/login logo, the desktop app icon (`.deb`/AppImage/AUR), and the tray
  icon (idle / syncing / error).
- **Desktop closes to tray**: closing the window hides it (the tray and the
  background sync loop keep running; use the tray's *Quit* to exit). Autostart
  launches the client with `--hidden`, so login starts it silently in the tray.
- **Desktop Accounts & Sync**: the desktop client now supports **multiple
  accounts** and **multiple synced directories per account**, managed from an
  in-app **Accounts & Sync** window (tray → *Accounts & Sync…*): sign in/out,
  add/remove accounts, and add/remove synced folders (local → remote
  subfolder). Config moves to a `version: 2` shape (`accounts[].pairs[]`),
  migrating the old single-account file automatically (and moving the keychain
  entry to `username@server`).
- **Sync to a remote subfolder**: `kolimi-sync` gains `--remote /Docs` (and
  `sync_once_rooted`), so a local folder mirrors a chosen server folder instead
  of always the account root — the mechanism behind multi-directory sync.
- **Desktop client (phase 1)**: promoted the tray into `apps/kolimi-desktop`
  (Tauri v2, own workspace). A native window loads the server's `/app/` UI
  (Option A), with a **first-run setup window** that writes
  `~/.config/kolimi/desktop.json`, a tray menu (Open / Open folder / Sync now
  / Setup / Quit), and background sync on startup, every 5 minutes, and on
  demand. Decision 0002 approved (Option A, Linux-first, in-repo).
- **Desktop native file integration**: OS **drag-and-drop uploads** work in
  the window (Tauri's file-drop handler is disabled so the web UI's own drop
  logic runs), and **downloads** from the web UI are saved to `~/Downloads`
  with the result shown in the tray (instead of failing silently). Rename,
  move, delete, versions/trash, search, and previews come from the loaded web
  UI, giving feature parity in the desktop shell.
- **Desktop sync polish**: the tray shows **idle/syncing/error/paused**
  states, **desktop notifications** fire on sync failure and on conflicts,
  **XDG autostart** is a "Start on login" toggle (setup checkbox + tray menu),
  and sync can be **paused/resumed** from the tray. Wayland-native via
  GTK/webkit2gtk (`GDK_BACKEND` auto-selects Wayland or X11).
- **Desktop OS keychain**: the account password and E2EE passphrase are stored
  in the **system keychain** (Secret Service via zbus on Linux; Credential
  Manager / Keychain on Windows/macOS), keyed by server URL. If no keychain is
  running they fall back to the Linux **kernel session keyring** (`keyctl`,
  session-only, never written to disk); only when neither is available do they
  fall back to the `0600` config file. The plaintext `desktop.json` no longer
  holds the password when a keychain or session keyring is present.
- **Desktop E2EE surfacing**: the tray and setup window show the encryption
  state ("Encryption: N root(s), unlocked/locked"), and the app **notifies**
  when secrets fall back to the config file so the weaker storage is never
  silent. Encrypted-root sync is verified end-to-end (server integration
  tests).
- **Desktop packaging + release**: `kolimi-desktop` bundles to **`.deb`** and
  **AppImage** (Tauri bundler) with icons and a `.desktop` entry, plus an AUR
  package (`kolimi-desktop`). A new **Desktop Release** workflow builds both
  bundles and updates the AUR on `desktop-v*` tags. CI now also runs the
  desktop unit tests and a `.deb` packaging check. First release:
  **`desktop-v0.1.11`**.

## [0.1.11]

### Added
- **Upload tray**: a floating panel with per-file **progress bars** and
  **retry** on failure (uploads now use `XMLHttpRequest` so progress is
  reported).
- **Multi-select + bulk actions**: ctrl/cmd/shift-click to select, then
  **download**, **move to…**, or **trash** the selection.
- **E2EE recovery-code unlock**: the Encryption dialog can now unlock the
  keyring with the **recovery code** ("Use recovery code"), and the login
  field accepts a **TOTP recovery code** (relabelled "two-factor or recovery
  code"). Added a **Recovery** section to `docs/operations.md` clarifying the
  three secrets (login password, TOTP recovery codes, E2EE recovery code).

## [0.1.10]

### Added
- **Web-UI polish**: a **storage ring** in the sidebar (used/quota donut,
  `GET /api/me/usage`), **right-click context menus**, an image **lightbox**,
  **loading skeletons**, **drag-to-move** onto folders and breadcrumbs, a
  **share-link QR**, and **undo** toasts for trash deletions.

## [0.1.9]

### Added
- **Web-UI multi-device management**: the Encryption dialog now has a
  **Devices** panel — approve pending enrollments, revoke devices, and
  enroll *this browser* as a new device (generating a device key and showing
  an enrollment QR) that unlocks once approved elsewhere (RFC 0008).

## [0.1.8]

### Fixed
- AUR build: set `AWS_LC_SYS_NO_JITTER_ENTROPY=1` in the PKGBUILD so
  `aws-lc-sys` (via rustls) compiles under Arch's hardened `CFLAGS` — its
  `jitterentropy` RNG requires `-O0`, which `makepkg`'s `-O2` overrode.
- **Code-review hardening.** CSRF is now enforced for every cookie-auth
  unsafe method (WebDAV, plugins), not just `/api/*`; passkey lockout is
  keyed on (user, IP); the preview worker fails closed if its sandbox did
  not apply; WebDAV escapes client-supplied property namespaces; the rate
  limiter and lockout recover from a poisoned mutex and the rate-limit map
  is hard-capped; the credential cache is invalidated on account changes.
- **Data-loss fixes.** Garbage collection aborts if a referenced manifest
  cannot be read (previously it could delete a live file's chunks); sync
  rejects a malformed tree response instead of wiping local files; a
  manifest's `size` must match its chunk lengths; quota is checked after
  dedup; moving a node onto its own path is a no-op; CalDAV sync keeps the
  latest change per object; `ingest_stream` cleans up on failure; sync
  conflict copies are never re-uploaded; the device-unlock master key is
  zeroized. Numerous DB errors that were masked as empty/false now surface.

### Changed
- Performance/cleanup: one shared content-id decoder, `HashSet` mount
  dedup (was O(n²)), a per-owner shared-tree path cache, a reusable plugin
  linker (built once, not per call), and a stack-allocated chunk nonce
  (no per-chunk allocation).

## [0.1.7]

### Added
- **Admin storage management**: `GET /api/users` now supports
  `sort`/`order`/`filter` (`used_bytes`, `over_quota`, `disabled`,
  `admin`); near-quota warnings (usage API flags, an
  `X-Kolimi-Quota-Warning` header on commits, a `quota.warn` audit event,
  and admin badges + a user toast); and per-user usage metrics
  (`kolimi_users_by_usage_bucket`, plus opt-in `kolimi_user_used_bytes` via
  `KOLIMI_METRICS_PER_USER=1`).
- **OpenTelemetry traces** (optional): build with `--features otel` and set
  `KOLIMI_OTEL_ENDPOINT` to export OTLP/gRPC spans (request spans come from
  the existing `tracing` instrumentation).
- **Metrics dashboard**: `/metrics` now renders a read-only HTML dashboard
  for browsers (metric families as cards, auto-refresh) while scrapers still
  get the Prometheus text format; `?format=text` forces text.

## [0.1.6]

### Fixed
- WebDAV no longer serves end-to-end encrypted files as ciphertext or lets a
  plaintext `PUT` overwrite one: `GET`/`HEAD`/`PUT`/`COPY`/`MOVE` on an
  encrypted node return `403` (RFC 0010, option A — plaintext-only DAV).

### Changed
- Documented accepted dependency advisories (`paste` unmaintained, `lru`
  unsound) with reasons and revisit conditions (`docs/known-advisories.md`);
  `cargo audit` and `cargo deny` now list them explicitly.

## [0.1.5]

### Added
- **Web-UI E2EE**: unlock the keyring (sidebar → Encryption) and decrypt
  encrypted files in the browser (wasm `kolimi-crypto`); the passphrase is
  never sent to the server.
- **Public links to encrypted files**: the file key and chunk lengths ride in
  the URL fragment (`#k=…&l=…`), so the server stays blind; the public page
  decrypts and downloads the plaintext.
- Multi-arch container image: `linux/amd64` + `linux/arm64`, built on native
  runners and merged into one manifest on GHCR.
- **Account recovery**: `kolimi-server user recover <user>` sets a new
  password, drops the account's sessions, and by default clears TOTP
  (optionally removes passkeys) for a user who lost every credential;
  recorded as `user.recover` in the audit log.
- **Multi-device E2EE (RFC 0008)**: enroll a new device without re-typing
  the passphrase — `kolimi-sync --e2ee-enroll <name>` on the new device and
  `kolimi-sync --e2ee-approve <id>` on an unlocked one. The server relays an
  opaque master key wrapped to the new device's X25519 key
  (`kolimi-crypto::wrap_secret_for`); the device stores `.kolimi/device.json`
  (0600) and unlocks from it. Device list/removal via `/api/e2ee/devices`.

### Fixed
- Storage usage now tracks **referenced** bytes and is refreshed when trash
  is emptied, so the admin panel and quota drop immediately after a file is
  permanently deleted instead of waiting for the grace-period GC and the
  hourly janitor.

## [0.1.4]

### Changed
- Web UI polish: multi-select and drag-and-drop upload, dialog refinements
  (Share, Passkeys, Admin), relative modified times, auto-dismissing toasts,
  a theme toggle on the login screen, and an admin-row overlap fix.

## [0.1.3]

### Added
- Web UI **redesign**: sidebar with a mobile drawer, list/grid file views,
  inline SVG icons, toast notifications, a persisted light/dark toggle, and
  a mobile-first responsive layout.
- WebDAV **mount-grade** features: byte-range requests (`Range`/`206`/
  `Accept-Ranges`) and streamed downloads (one chunk in memory, not the
  whole file), RFC 4918 **class 2** `LOCK`/`UNLOCK` with `If` conditionals
  and `lockdiscovery`/`supportedlock`, and RFC 4331
  `quota-used-bytes`/`quota-available-bytes`. This makes `/dav/` usable as
  a read/write **network drive** (Windows Explorer *Map network drive*, MS
  Office, macOS Finder, GNOME Files, davfs2/gvfs, `rclone mount`) and as a
  **backup target** (rclone/restic/duplicity), including from mobile
  clients (GrapheneOS file managers, DAVx5 for CalDAV/CardDAV).

## [0.1.2]

### Added
- Web UI **admin panel**: per-user storage quota editor, admin role
  changes, enable/disable, delete, and a usage recheck (backed by the
  admin quota/usage API).

## [0.1.1]

### Added
- Release artifacts for **`x86_64-unknown-linux-musl`** (static) and
  **`aarch64-unknown-linux-gnu`** targets, plus automated **AUR** updates.

### Fixed
- SBOM and release-publish steps in the release workflow.

First tagged release. A pure-Rust, single-binary Nextcloud alternative.

### Highlights
- Single static binary (or distroless container) — no PHP/nginx/Redis/MySQL.
- WebDAV (litmus 100%) + CalDAV/CardDAV with RFC 6578 sync-collection.
- Content-addressed storage: FastCDC chunks, BLAKE3, versions, trash,
  delta sync, dedup, scrubber.
- Delta sync client (`kolimi-sync`), Tauri tray, UniFFI bindings.
- End-to-end encryption (RFC 0007): per-file keys, passphrase/recovery/PRF
  unlock, encrypted sharing with users and groups (pre-MLS).
- Passkeys, TOTP + recovery codes, passwordless accounts.
- Append-only hash-chained audit log; Prometheus metrics; sandboxed
  previews (landlock/seccomp); sandboxed WASM plugin host.
- Per-user storage quotas with admin API/CLI (usage counters + reconciliation).
- Security review fixes: constant-time login, per-client rate limiting and
  per-source lockout, per-user quota, SSE caps, HSTS, admin-only metrics.

### Known limitations
- Group E2EE is per-member X25519 wrapping (no forward secrecy); MLS
  (RFC 9420) is planned.
- External crypto audit not yet performed.
