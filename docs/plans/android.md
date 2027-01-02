# Android client (NSH Rust) — plan and design

Status: **Phase A4 complete; Phase A5 next** · Tracks issue **#11** ·
Supersedes the 2026-11-16 Kotlin/Compose-over-`kolimi-ffi` plan.
`crates/kolimi-ffi` remains for other consumers, but it is **not** the
Android app architecture.

Phase A0 is verified in GitHub Actions: `apps/kolimi-android` builds an
`arm64-v8a` + `x86_64` debug APK with the shared NSH kit, the APK/no-GMS scan
passes, and the AOSP (no Google APIs) emulator smoke launches the app and
exercises rustls/ring, Android Keystore AES-GCM behind `SecretStore`, and the
AOSP `JobScheduler`/`JobService` + Rust JNI callback.

Phase A1 extracted `crates/kolimi-client` from the desktop app: typed API and
session clients, auth helpers, portable account/config models, the
`SecretStore`/`Secrets` contract and shared E2EE unlock/name/preview/download/
upload/share helpers. Desktop consumes it through re-exports; Android consumes
the shared secret-store contract and HTTP client.

Phase A2 adds the Android mobile shell (Files/Shared/Recent/Settings tabs,
safe-area shell), onboarding with password + TOTP sign-in and app-password
creation, pasted app-password login, browser-assisted pairing via `openUrl`,
account switching/sign-out, Android Keystore-backed settings/secrets storage
and root browsing with folder navigation. Headless tests cover sign-in
against a stub server, Keystore-backed secret storage and tab navigation; the
AOSP emulator smoke checks onboarding render and rotation survival.

Phase A3 adds file workflows: list/grid views, sorting/filtering, selection,
new folder, rename, move/copy destination picker, trash restore/purge, file
versions and restore, text/image previews with external open for media,
server search, locally persisted recent activity, chunked uploads with
progress/cancel/retry and staging temp cleanup, and downloads with
progress/cancel/open into app-private storage. Headless tests drive the UI
against a stub server, including cancel cleanup and `0600` download
permissions.

Phase A4 adds sharing, E2EE and settings: the Shared tab (received mounts open/
remove, own user/group shares with permission toggle/revoke, public links
copy/revoke), share creation for public links/users/groups with permission,
expiry, optional password and local encrypted key/name wrapping for encrypted
items, E2EE setup with one-time recovery phrase, passphrase unlock stored in
Android Keystore-backed secrets, session-only recovery-code unlock, forget-
passphrase lock, pending device enrollment approval and this-device enrollment
through a platform device-key-store bridge (Android Keystore on device), and
encrypted folder browsing, encoded names, uploads, previews, decrypting
downloads and encrypted link fragments. `kolimi-sync` now uses rustls/ring
with bundled webpki roots on Android and a pluggable `DeviceKeyStore`.
Headless tests cover setup, encrypted Vault upload/preview/download/rename
(asserting server-side ciphertext/opaque names), encrypted link and user
shares, Shared tab operations, locked-folder errors, wrong-passphrase errors,
and passphrase/recovery unlock. Admin screens remain a later sub-phase.

The Android UI now uses an opt-in **Material 3 (Material You) skin** in
`kolimi-nsh-ui::material` while the desktop kit stays unchanged: Material 3
colour roles seeded from Kolimi indigo with Android 12+ system dynamic accent
(`accent_color()`) and tonal fallbacks, NSH press ripple on pressables, pill
buttons, rounded cards/outlined fields, tonal badges/notices, and a bottom
navigation bar with active pill indicators and wider touch slop.

Builds on: [clients.md](clients.md), [native-desktop.md](native-desktop.md),
[decision 0002](../decisions/0002-client-stack.md), RFC 0006 (sync client),
RFC 0007 (E2EE), RFC 0008 (device enrollment)

## Decision and hard rules

The Android app uses the **same NSH (Native Shell) Rust framework and native
Rust component model as the desktop app**:

- **Pure native Rust + NSH**: no WebView, no HTML/CSS/JS, no QuickJS, no
  Compose UI, no Flutter. Android renders through NSH's Android backend
  (ordinary Android views + `StaticLayout` text, API 26+).
- **No local builds**: every compile, test, lint, package, emulator run and
  release build runs in **GitHub Actions**, never on a developer machine or
  the user's host. Local work is limited to editing/reviewing source and
  documentation. Any debug APK or verification result is produced by a CI
  workflow and downloaded as an artifact.
- **Shared Rust core**: API/models/auth/E2EE/sync logic lives in Rust and is
  shared with the desktop client rather than reimplemented per target.
- **Minimal platform glue only where NSH/Android requires it** (Keystore,
  background scheduling, content URIs/FileProvider). UI, screens, state,
  navigation and components remain Rust/NSH.
- **Zero Google Play Services dependency**: no GMS, Firebase, FCM, Play
  Integrity/SafetyNet, Play Billing, Play Auth, Play Services location/ads/
  analytics, Play Core in-app updates, Google Fonts provider, or any library
  that requires Google Play Services. Every feature must work on AOSP,
  GrapheneOS, LineageOS, CalyxOS and other de-Googled Android devices with
  no Play Services installed. A feature that needs Play Services is not
  shipped; use the AOSP framework equivalent or defer it. No feature may
  silently degrade or crash when GMS is absent.
- Keep the server as the single authorization boundary; never weaken CSRF,
  reauth or app-password scope rules for mobile.

## Feasibility in NSH 0.12.0

NSH 0.12.0 supports full Rust apps on Android via `nsh-platform-android`
and `nsh package --target android` (APK directly with SDK build tools, no
Gradle required; 0.12 trims unused runtime parts via `android.features` and
can run Android-host headless tests with `nsh test --attach`). Verified in
the pinned crates/docs:

| Need | NSH/Android support | Plan |
| --- | --- | --- |
| Rust-only UI | `nsh.json` `"rust"` + `"root"`, `#[component]`, `#[native_module]`; NSH builds `libnsh.so` | Build Android screens in Rust with `nsh-core`/`nsh-base`; reuse desktop visual tokens and component approach. |
| Native navigation/mobile patterns | `nsh-core` mobile APIs, `on_back_press`, safe areas, `NavStack`/`NavPage`, `nsh/mobile` TabBar, responsive layout | Mobile single-pane stack + bottom tabs/sheets; not a squeezed desktop sidebar. |
| App identity | `nsh.json` `id`, version/build, icon, `android` manifest options | `dev.kolimi.android`, minSdk 26, targetSdk 36, `allowBackup: false`, `usesCleartextTraffic: false` by default. |
| Networking | `reqwest`/Tokio Rust crates + existing Kolimi JSON/chunk APIs | Share the desktop typed API client and `kolimi-sync`; test TLS/NDK cross-compile in CI. |
| Files/pickers/downloads | NSH picker/file requests, app-private `data_dir()`/`cache_dir()` | App-private sync folder in v1; local file import/export; later SAF only if needed. |
| Open browser / links | `open_url` + Android `openUrl` capability; plain `Intent.ACTION_VIEW` to the system browser/`links` | Browser-assisted pairing and external links work with Vanadium/Firefox/system browser, no WebView and no Custom Tabs/GMS; respect capability grant. |
| Notifications | NSH notifications + Android framework `NotificationManager` + `POST_NOTIFICATIONS` | Sync result/conflict notifications; no FCM/push dependency; ask permission when sync enabled. |
| Keystore/secrets | No built-in cross-platform Keystore API; AOSP Android Keystore (`AndroidKeyStore` provider) via `ndk-context` + JNI (or a tiny Java helper library via `android.libraries`) | Implement Android Keystore AES-GCM behind the shared `SecretStore` trait; works with or without hardware-backed StrongBox, no Play Integrity. |
| Background sync | NSH has `background` threads but no exposed JobScheduler API | Spike a minimal Android framework `JobScheduler`/`JobService` Java glue in CI (or JNI) to invoke `kolimi-sync`; **no WorkManager/AndroidX/GMS/FCM**; fallback to foreground/manual sync in v1 if needed. |
| Native media/previews | NSH image/text/video/audio views; AOSP `FileProvider`/content URIs | Server previews + local decrypted previews; open unknown types through Android framework intents. |
| Testing | `nsh-testing` headless on Linux CI; `nsh check`; AOSP no-GMS emulator smoke in Actions | All tests run in CI on a non-Google-APIs AOSP image; no local Android SDK/NDK required. |

## Repo and crate layout

```
crates/kolimi-client/              # new shared UI-free Rust client (root workspace)
  api.rs / models.rs / auth.rs     # extracted from apps/kolimi-desktop/src
  session.rs                       # temporary session client (admin/security)
  e2ee.rs / sync_ops.rs            # shared encrypted ops over kolimi-crypto/sync
  secrets.rs (trait)               # SecretStore abstraction, no platform code
  config.rs (portable structs)     # Settings/Account/SyncPair models
apps/kolimi-nsh-ui/                # shared NSH design tokens + component kit (own workspace)
  src/design.rs                    # adaptive colors, spacing, radii, type, motion
  src/kit/                         # buttons, fields, icons, file rows, toggles...
apps/kolimi-desktop/               # existing NSH desktop app; consumes kolimi-client + kolimi-nsh-ui
  src/ui/...                       # desktop-specific shell/windows/tray
  src/platform/...                 # desktop keychain, files, open-with/autostart
apps/kolimi-android/               # new NSH Rust Android app (own Cargo workspace)
  Cargo.toml
  nsh.json                         # name Kolimi, id dev.kolimi.android, rust ".", root "App"
  theme.json / icon assets
  src/lib.rs                       # #[native_module("kolimi/native")] + App root
  src/ui/                          # mobile shell/screens using shared design tokens
  src/store.rs                     # NSH signals/state built over kolimi-client
  src/platform/                    # Android Keystore, sync scheduler, intents/share
  java/ (only if Phase 0 proves needed)  # tiny Java glue, built in CI
crates/kolimi-sync, kolimi-crypto, kolimi-chunk, kolimi-mls  # unchanged shared core
```

- `apps/kolimi-android` is its own Cargo workspace (like desktop) with path
  deps on `../../crates/kolimi-client`, `kolimi-sync`, `kolimi-crypto`,
  `kolimi-chunk` and `nsh-platform-android = 0.12.0` pinned.
- `crates/kolimi-client` stays in the root workspace so existing server
  `cargo test --workspace` and clippy gates also cover it.
- No UI kit dependency from server crates; NSH crates stay under `apps/`.

## Shared Rust extraction (Phase 1, before Android screens)

Extract UI-free code from `apps/kolimi-desktop` into `crates/kolimi-client`
without behavior changes:

1. `api.rs` + `api_session.rs` + `auth.rs`: typed API models, pagination,
   timeouts, error mapping, chunked upload/download, session/reauth client.
   These already have no NSH dependency beyond being called from UI tasks.
2. Portable settings/account models from `config.rs`; keep OS paths/autostart
   in each app's platform module.
3. `SecretStore` trait and `Secrets` model from `secrets.rs`; desktop
   implements keychain/session/file, Android implements Android Keystore.
4. E2EE/name/preview/download/share/sync helpers currently in desktop
   `store.rs` (the shared unlock helper, `kolimi-sync` config builders,
   encrypted name coding, recipient pinning) into `kolimi-client`/direct
   `kolimi-sync` calls.
5. Desktop rewired to the shared crate; all existing desktop headless/live
   tests and server workspace tests remain green in CI before Android work.

Rules: `kolimi-client` has no `nsh_core`/`nsh_base`/desktop-only deps, no
`std::env` config paths; platform capabilities are injected traits/types.

## Mobile UX and visual system

- Reuse the desktop token palette (design.rs) and icon set, adapted to
  mobile density and touch targets (44–48dp minimum), ripple/elevation on
  Android via NSH platform props where appropriate.
- Information architecture for phones:
  - Bottom navigation (where available): **Files**, **Shared**, **Recent**,
    **Settings** (Admin/Security reachable from Settings; desktop-style
    sidebar is not used).
  - `NavStack`/`NavPage` for folder drilling and file detail/preview; system
    back handling for dialogs/pages; safe-area padding and edge-to-edge.
  - Files: list/grid, breadcrumb/up, sort/filter, multi-select bar, upload
    FAB, transfer sheet; share/context actions in bottom sheets.
  - File detail/inspector becomes a full page/sheet on phone, side pane on
    wide tablets.
  - Forms use native inputs/keyboards, masked password fields, inline
    validation; encrypted folder names decoded exactly as desktop.
- Tablets/foldables: responsive two-pane Files/sidebar layout when width >=
  600dp; respect Android 16 orientation behavior and configuration changes
  (NSH keeps state across size/theme/font changes).
- Accessibility: roles/labels/states, TalkBack announcements, dynamic type,
  focus order, reduced motion, high contrast.

## Feature scope and phases

| Phase | Deliverable | Exit criteria (all in GitHub Actions) |
| --- | --- | --- |
| **A0 — CI feasibility spike** | `apps/kolimi-android` skeleton (NSH Rust root), Android CI workflow, debug APK artifact, NDK/Rust/NSH/TLS/Keystore prototypes | CI produces APK for `arm64-v8a` + `x86_64`; emulator smoke launches the app; `aws-lc-sys`/rustls cross-compile proven or switch to `ring`; Keystore encrypt/decrypt sits behind a trait. No local builds. |
| **A1 — shared core** | `crates/kolimi-client` extracted; desktop uses it | Server/desktop CI green; no duplicate API/auth/E2EE logic between apps. |
| **A2 — shell + accounts** | Mobile shell/navigation/theme, onboarding, password+TOTP login + app-password creation, paste app password, browser-assisted pairing, account switcher, Keystore storage | Fresh install signs in against a test server, stores app password in Android Keystore, browses root, survives rotation; pairing opens browser. |
| **A3 — files + transfers** | Files browser (list/grid, nav, sort/filter, multi-select), new folder/rename/move/copy/trash, uploads (chunked/resumable/cancel/retry), downloads, versions, previews (images/text/docs/media), search, recent | File workflows pass headless tests and emulator smoke; large transfer/cancel cleanup tests; no plaintext/key leaks in logs/temp. |
| **A4 — sharing + E2EE + settings** | Shared page, shares/links, own encrypted folders (decode names, decrypt preview/download, encrypted upload, share wrapping), E2EE setup/unlock/recovery/device enrollment, security/settings, Admin (later sub-phase) | Encrypted Vault names/preview/upload work; reauth/admin mutations gated; offline/locked errors clear. |
| **A5 — background sync** | `kolimi-sync` in app-private folder, framework `JobScheduler`/`JobService` bridge (no WorkManager/GMS), notifications/conflict handling, retry/backoff, account switch | Periodic sync runs from background on AOSP/no-GMS emulator in CI; locked state prompts unlock instead of retrying; sync status screen matches desktop. |
| **A6 — polish + release/F-Droid** | Material-native polish, accessibility sweep, performance, icon/launch screen, signing, GitHub release APK/AAB, F-Droid metadata/recipe | CI release workflow uploads signed APK/AAB + symbols; F-Droid source build (if pursued) reproduced in CI; docs/changelog updated. |

## Android platform integration details

### Auth and keys

- Password+TOTP login uses `POST /api/session`, immediately creates a scoped
  app password (`POST /api/me/app-passwords`, label `Android — <device>`),
  stores it in Android Keystore, discards session token.
- Password/passkey-only accounts can paste an app password or use the same
  browser-assisted pairing as desktop (`/api/pair/*`, `open_url` with
  capability `openUrl` limited to https/http). Passkeys/WebAuthn are out of
  v1 (no GMS dependency).
- `SecretStore` trait: Android implementation uses AndroidKeyStore AES-GCM
  key (`KeyGenParameterSpec`, per-account alias), encrypts the serialized
  secrets JSON in app-private storage; no plaintext in SharedPreferences,
  logs, auto-backup or crash reports. `android.allowBackup=false`.
- Device enrollment for E2EE: store `.kolimi/device.json` in app-private
  data and wrap/resolve device secret through the same Android Keystore
  mechanism (check `kolimi-sync` keystore hook in A0; avoid plaintext device
  secret if Keystore is available).
- Re-auth token stays in memory only; all response/error handling uses
  shared `kolimi-client` semantics.

### Background sync (framework APIs only)

- NSH's `background` runs Rust threads inside the app process; Android may
  kill idle apps, so periodic sync needs Android scheduling.
- A0/A5 spike: evaluate a **tiny Java glue library** (declared with
  `nsh.json` `android.libraries` and built in CI with JDK + Android SDK
  tools) implementing an AOSP framework `android.app.job.JobService`
  scheduled with `JobScheduler` (API 26+), which loads the app's native
  entrypoint to call `kolimi-sync::sync_once_rooted`. Do **not** add
  WorkManager, AndroidX Work, Firebase JobDispatcher, FCM or any Play
  Services dependency. If NSH cannot run a headless native entrypoint from
  `JobService`, v1 limits sync to app-open/manual foreground sync and
  documents the limitation rather than adding GMS.
- Manual "Sync now", lock file (already in sync crate), network constraints
  (`JobInfo` network/retry/backoff), standard framework notifications,
  unlocked/locked state reporting; long first sync uses a standard foreground
  service notification where required by Android 14+.

### Files, picks and sharing

- v1 sync folder is app-private (`data_dir()`), no runtime storage
  permission needed; export/import through NSH picker/SAF (`ACTION_OPEN_DOCUMENT`
  / `ACTION_CREATE_DOCUMENT`) or Android framework intents via AOSP/NSH
  `FileProvider` `content://` URIs. Share/open-with uses NSH
  `activity::content_uri`/intent helpers; temp decrypted files are 0600 and
  cleaned after use.
- Downloads go to app-private Downloads/cache and can be shared/exported;
  server previews/text extraction reused through `kolimi-client`.
- External links and pairing use `open_url` → `Intent.ACTION_VIEW` to the
  user's system browser (Vanadium, Firefox, etc.); no Custom Tabs library,
  no embedded WebView, no Google Chrome dependency.

### No Google Play Services requirement

- **Forbidden in APK, manifest, Java glue and Rust dependencies**: any
  `com.google.android.gms`, `com.google.firebase`, `com.google.android.c2dm`,
  `com.google.android.play`, `com.android.vending`, Play Integrity/SafetyNet,
  Google Play Billing/Licensing/In-App Updates, Google Ads/Analytics,
  `com.google.android.gms.permission.AD_ID`, Google Fonts provider, or any
  library whose runtime needs Play Services.
- **Allowed AOSP framework capabilities**: Android Keystore provider,
  `JobScheduler`/`JobService`, `NotificationManager`/notification channels,
  foreground services, Storage Access Framework, `Intent`/`ACTION_VIEW`,
  `FileProvider`, standard network/TLS with `rustls` (bundled roots or
  platform CA trust — never Play Services certificate verification),
  `PackageManager`/runtime permission APIs.
- **No runtime feature gate on GMS**: features do not detect/check Play
  Services and then degrade; they implement the AOSP path directly so
  GrapheneOS/LineageOS/CalyxOS users get the same behavior. Passkeys are
  deliberately out of v1; password/TOTP + app-password pairing covers
  passkey-only web accounts on de-Googled devices.
- **Updates/distribution**: GitHub Releases and F-Droid only; no Play Core
  in-app update API or Play Store checks. F-Droid builds/reproducibility are
  validated in GitHub Actions before claiming support.

### Notifications and lifecycle

- Use NSH notifications API; declare `POST_NOTIFICATIONS` and request when
  enabling sync, not first launch.
- Back button handled by NSH dialogs/pages/`on_back_press`; activity handles
  configuration changes via NSH packaged manifest defaults.
- Android 13+ notification permission, Android 14+ foreground service rules,
  Doze/network constraints documented in A5.

## GitHub Actions build and release pipeline

All Android builds are CI-only. No Android SDK/NDK/Gradle setup is required
on the developer machine.

### PR / main CI (`.github/workflows/android-ci.yml`, plus path filter)

- Trigger: PR/push touching `apps/kolimi-android/**`,
  `crates/kolimi-client/**`, `crates/kolimi-sync/**`,
  `crates/kolimi-crypto/**`, `crates/kolimi-chunk/**`, workflow files; also
  `workflow_dispatch` for artifact builds.
- `ubuntu-24.04` runner:
  1. `actions/checkout@v5`, JDK (Temurin 17/21), `android-actions/setup-android`
     (or equivalent), install `platforms;android-36`, `build-tools;35.0.1`,
     `platform-tools`, and pin Android NDK version via `sdkmanager` + env
     `ANDROID_NDK_HOME`.
  2. `dtolnay/rust-toolchain@stable` with targets
     `aarch64-linux-android`, `armv7-linux-androideabi`,
     `x86_64-linux-android`; `Swatinem/rust-cache@v2` for
     `apps/kolimi-android` (and root workspace for `kolimi-client`).
  3. `native-shell/setup-nsh@v1` with `version: "0.12.0"` and
     `components: android`.
  4. Fast checks: `cargo fmt --all --check`, `cargo clippy --locked
     --all-targets -- -D warnings` (host/headless where applicable),
     `nsh check`, `cargo test --locked` headless tests
     (`nsh-testing::Headless`, no device required).
  5. Android build: `nsh package --target android --abi arm64-v8a,x86_64
     --format apk` (debug-signed or CI debug keystore) with bounded build
     envs if runner memory requires (`CARGO_BUILD_JOBS`, profile overrides for
     NSH runner LTO; prove release defaults first).
  6. Upload `Kolimi-debug.apk` artifact (`actions/upload-artifact@v4`), plus
     `libnsh.so` symbols; fail on missing artifacts.
- Emulator smoke job (CI only): `reactivecircus/android-emulator-runner` with
  API 34/36 **AOSP `default` (no Google APIs/Play Store)** x86_64 system
  image (KVM on Ubuntu runner); assert `pm list packages` shows no
  `com.google.android.gms`/`com.android.vending`; install debug APK, launch
  activity, exercise login, file browse, pairing/browser intent, preview,
  share/open-with, JobScheduler sync and notification, capture
  logcat/screenshot, fail on crash. Keep optional/labeled initially if
  emulator flakiness blocks PRs; required before release.
- **No-GMS APK scan gate** (every Android build, including releases):
  inspect merged manifest/APK/DEX and dependency trees (`aapt2 dump
  xmltree/badging`, `unzip -l`, `dexdump`/`apkanalyzer`, `cargo tree`, Java
  glue checks) and fail if any forbidden `com.google.android.gms`,
  `com.google.firebase`, `com.google.android.c2dm`, `com.google.android.play`,
  `com.android.vending`, `AD_ID` or Google Play Services/Firebase entries are
  present. This prevents accidental GMS creep from a dependency or helper.
- Root CI path filters also trigger `crates/kolimi-client` tests; existing
  desktop Linux/Windows/macOS jobs verify sharing extraction didn't break
  desktop. Never run Android builds locally.

### Release workflow (`.github/workflows/android-release.yml`)

- Trigger: tags `android-v*`, or `workflow_dispatch` with `tag` (existing
  release tag for a real publish), optional `build` (versionCode override,
  default the workflow run number) and `dry_run`.
- **Dry runs** (`workflow_dispatch` with `dry_run=true`) build the full
  release artifacts with an ephemeral signing key, run the release
  verification, and upload clearly suffixed `*-dryrun*` workflow artifacts
  without publishing a GitHub Release. They work without release secrets.
- `prepare` validates the tag matches `apps/kolimi-android/nsh.json` and
  `Cargo.toml` versions (`android-v<version>`), resolves the build number and
  selects the signed or dry-run path.
- `build` on `ubuntu-24.04` mirrors the CI SDK/NDK/NSH setup and:
  - decodes the release keystore from GitHub secrets to a `0600` file under
    `$RUNNER_TEMP` (`ANDROID_KEYSTORE_BASE64`,
    `ANDROID_KEYSTORE_PASSWORD`, `ANDROID_KEY_ALIAS`, optional
    `ANDROID_KEY_PASSWORD` — normalized to a PKCS12 with NSH's single
    keystore password); missing secrets fail with a clear message;
  - packages `Kolimi-android-<version>-arm64.apk` (`arm64-v8a`),
    `Kolimi-android-<version>-universal.apk` (`arm64-v8a`, `armeabi-v7a`,
    `x86_64`) and `Kolimi-android-<version>.aab` using NSH's default release
    runner profile, plus `Kolimi-android-<version>-symbols.zip` from NSH's
    generated Android release symbols directory
    (`.nsh/*/android-rust-release/symbols/<abi>/libnsh.so`, discovered by the
    workflow), and uploads the artifacts;
- `verify` downloads the release artifact and runs
  `apps/kolimi-android/scripts/verify-apk.sh` on both APKs (the same script
  CI runs on the debug smoke APK): badging id/version/min+target SDK,
  label/icon, `allowBackup=false`, cleartext disabled, non-debuggable,
  permissions, SyncJobService, ABI set, Java glue classes, JNI callback
  symbol, no-GMS manifest/DEX/archive scan, and `apksigner` verification;
  release APKs must not be debug-signed. The AAB is verified with
  `jarsigner` and checked for `base/manifest/AndroidManifest.xml` and each
  ABI's `base/lib/<abi>/libnsh.so`; the symbols zip is checked for each ABI's
  `libnsh.so`;
- `publish` downloads the verified artifacts, writes `SHA256SUMS.txt` and
  attaches them to the GitHub Release (`Kolimi-android-<version>-arm64.apk`,
  `...-universal.apk`, `...aab`, `...-symbols.zip`, `SHA256SUMS.txt`); body
  notes signing/build provenance and that desktop/server are unaffected.
  Dry runs skip `publish`.
- `f-droid` job optional later: build recipe/metadata validation, never
  local; F-Droid's reproducible source build needs vendored crates/pinned
  toolchain/NDK/NSH CLI and must be proven in CI before claiming support.
- Secrets/versioning: never commit keystore/passwords; tags immutable.
  `android-v*` releases are independent of `desktop-v*` and server `v*`
  (server remains 0.7.3 until its own release). VersionName starts `0.1.0`
  for alpha or aligns with the current release train once beta; `versionCode`
  strictly increments for every uploaded AAB/APK. The release keystore must
  have matching store/key passwords unless `ANDROID_KEY_PASSWORD` is set.
  Documented secrets:
  `ANDROID_KEYSTORE_BASE64`, `ANDROID_KEYSTORE_PASSWORD`,
  `ANDROID_KEY_ALIAS`, optional `ANDROID_KEY_PASSWORD`.

## Testing and acceptance

- Headless Rust UI tests in CI for every screen: navigation/back, forms,
  auth/reauth, file navigation/actions, encrypted name decode, uploads/
  downloads cancellation, sharing, settings/admin guards, E2EE unlock.
- Shared-core unit tests for API pagination/timeouts/cancellation/secrets
  traits in root workspace.
- CI packaging assertions: APK contains `libnsh.so` for both ABIs, correct
  package id/version/min/target SDK, no `INTERNET` missing, no cleartext by
  default (`usesCleartextTraffic: false`), `allowBackup=false`, icon/label.
- AOSP no-GMS emulator smoke in Actions: `pm list packages` confirms
  Play Services and Play Store are absent; cold launch, sign in with
  throwaway server, browse root, open `Vault`, preview image, open browser
  pairing through `ACTION_VIEW`, share/open-with, JobScheduler sync and
  notification; capture logcat on failure.
- Security acceptance: no secrets in logs/APK, release keystore only from
  GitHub secrets, app password revocation on sign-out/remove, reauth for
  sensitive mutations, plaintext temp files cleaned, TLS verification on.
- No-GMS acceptance: the APK installs and every feature works on AOSP/
  GrapheneOS/LINEAGE-style systems with no GMS; forbidden-package scan clean;
  no Play Services/Google Play classes or permissions in manifest/APK.

## Risks and mitigations

| Risk | Mitigation |
| --- | --- |
| NDK/TLS cross-compile (aws-lc-sys) on CI | A0 proves it in GitHub Actions; fallback is `rustls` with `ring` provider; pin NDK/versions in workflow. |
| NSH runner fat LTO OOM/slow Android builds | Tune runner profile envs (`CARGO_BUILD_JOBS`, LTO/codegen) in CI; use build cache; split jobs. |
| Background sync requires Java glue | A0/A5 spike framework `JobScheduler`/`JobService` via `android.libraries` + JNI; no WorkManager/GMS; if blocked, ship v1 with foreground/manual sync and document; no local build workaround. |
| Google Play Services creep from a dependency or convenience API | Hard rule forbids GMS/Firebase/Play libraries; CI manifest/APK/DEX + dependency scan gate and non-Google-APIs AOSP emulator smoke test catch it before merge/release. |
| Keystore JNI complexity | Isolate behind `SecretStore`; prototype in CI/emulator; fallback app-private encrypted storage with clear security note only if Keystore impossible. |
| F-Droid offline reproducibility | Vendor crates, pin NSH/Rust/NDK, build recipe in CI; F-Droid is a later gate, not a v1 blocker. |
| Feature parity creep | Phase A2–A4 enforce phone-first essentials; admin/MLS/passkeys may follow; desktop/server unaffected. |
| CI-only workflow slows feedback | Cache Rust/Android/NSH, run quick `nsh check`/headless tests first, package artifact job parallel; workflow_dispatch for debug APK artifacts. |

## First implementation slice (when work starts)

1. Open `docs/plans/android.md` as approved plan; create `apps/kolimi-android`
   skeleton and `.github/workflows/android-ci.yml` only.
2. Run Phase A0 through GitHub Actions: confirm `nsh package --target android`
   builds a Rust app APK on Ubuntu runner, emulator smoke launches it, and
   Keystore/TLS spikes pass. No local SDK/NDK/build commands.
3. Then extract `crates/kolimi-client` and wire desktop + Android to it before
   building full Android screens.
