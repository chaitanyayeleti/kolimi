# Kolimi Android

Native Rust Android client built with [Native Shell](https://github.com/longbridge/nsh)
0.12.0, using the same NSH component kit as the desktop app. No WebView, no
TSX/QuickJS, and no Google Play Services dependency: it targets AOSP,
GrapheneOS, LineageOS and CalyxOS.

This is the **Phase A0** skeleton: it proves the NSH Rust Android build,
packaging, no-GMS checks and AOSP emulator launch in GitHub Actions, plus the
TLS/rustls, Android Keystore (AES-GCM behind the `SecretStore` trait) and AOSP
`JobScheduler`/`JobService` spikes. The tiny Java glue in `java/src/` is built
to `java/build/kolimi-android-glue.jar` in CI (not committed). Sign-in, files,
previews, sharing, E2EE and sync arrive in phases A1–A5 (see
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
