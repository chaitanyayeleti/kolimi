# Kolimi Android

Native Rust Android client built with [Native Shell](https://github.com/longbridge/nsh)
0.12.0, using the same NSH component kit as the desktop app. No WebView, no
TSX/QuickJS, and no Google Play Services dependency: it targets AOSP,
GrapheneOS, LineageOS and CalyxOS.

The app currently implements **Phase A4**: a phone shell with Files/Shared/
Recent/Settings tabs, onboarding by account password + TOTP (creates and
stores a scoped app password), pasted app-password login, browser-assisted
pairing, account switching/sign-out, Android Keystore-backed secret storage
and full file workflows through the shared `crates/kolimi-client` API:
list/grid browser, sort/filter, new folder, rename, move/copy, multi-select,
trash restore/purge, chunked uploads with cancel/retry and temp cleanup,
downloads with cancel/open, versions, native text/image previews with
external open for media, server search and local recent activity. It also
covers sharing and E2EE: the Shared tab (received mounts, user/group shares
with permission toggle/revoke, public links copy/revoke), share creation with
expiry/password and encrypted key/name wrapping, E2EE setup with one-time
recovery phrase, Keystore-backed passphrase unlock, session-only recovery-code
unlock, forget-passphrase lock, pending enrollment approval and this-device
enrollment through a Keystore-backed device key store, plus encrypted folder
browsing, encoded names, encrypted uploads/previews/decrypting downloads and
encrypted link fragments. The UI uses an opt-in Material 3/Material You skin
from `kolimi-nsh-ui::material` (system dynamic accent on Android 12+ with an
indigo fallback, press ripples, pill buttons, tonal cards/fields and a
Material bottom navigation bar) without changing the desktop kit. The Phase A0
build/no-GMS/emulator pipeline and TLS/Keystore/JobScheduler probes remain in
Settings → Platform diagnostics.

The tiny Java glue in `java/src/` is built to
`java/build/kolimi-android-glue.jar` in CI (not committed). Signed release
artifacts are produced by `.github/workflows/android-release.yml` from
`android-v*` tags (with a dry-run dispatch that uses an ephemeral key and
does not publish); release verification is shared with CI in
`scripts/verify-apk.sh`. Background sync and Android admin screens arrive
in later phases/sub-phases (see
[`docs/plans/android.md`](../../docs/plans/android.md)).

## Hard rules

- **No local builds.** Every compile, test, lint, APK build and emulator run
  happens in GitHub Actions (`.github/workflows/android-ci.yml`); local work
  is source and docs only.
- **No Google Play Services / Firebase / Play libraries** in Rust, Java glue,
  manifest or APK. CI scans the APK and runs on an AOSP `default` (no Google
  APIs) emulator image.
- Pure native NSH Rust UI using the shared `apps/kolimi-nsh-ui` tokens/kit.
- The server stays the single authorization boundary (CSRF, re-auth and app
  passwords are never weakened for mobile).
