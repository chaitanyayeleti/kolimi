# Decision 0003: Desktop client built with Native Shell (NSH)

Status: **Accepted** (WebView architecture superseded by
[the native desktop plan](../plans/native-desktop.md)) · Date: 2026-12-28 ·
Supersedes: [0002-client-stack.md](0002-client-stack.md) for the desktop
shell/stack.

## Outcome

- **Desktop stack:** [Native Shell](https://github.com/longbridge/nsh)
  0.12.0 with a pure-Rust app (no TSX, no QuickJS, no dynamic UI packages).
- **Architecture:** the initial cutover kept Option A (an NSH `WebView`
  loading the server's `/app/` UI) while native **Accounts & Sync**, tray,
  background sync, keychain/credential handling, E2EE/MLS actions and
  downloads were Rust. Phase 1 of the native desktop rework removes that
  WebView and replaces the whole UI with modern native Rust screens using
  NSH primitives and the app's own design tokens/component kit.
- **Identity:** app id `dev.kolimi.desktop`, `desktop.json`,
  `kolimi-desktop` keychain service and the existing `desktop-v*` release
  workflow stay compatible with Tauri installations.
- **Platforms:** Linux, Windows and macOS are built from the same Rust app
  via NSH. Linux is smoke-tested in CI; Windows and macOS packages remain
  unsigned until signing certificates are configured.
- **Layout:** `apps/kolimi-desktop` is a separate Cargo workspace for the
  NSH app and its lockfile. Tauri and its bundled Accounts & Sync HTML/JS
  are removed.
- **Follow-up:** [the native desktop plan](../plans/native-desktop.md)
  supersedes the WebView part of this decision with a complete modern,
  fully native NSH Rust UI. The desktop app now has no WebView capability,
  WebView features or browser runtime requirements.

## Context

The Tauri v2 client (decision 0002) shipped Linux, Windows and macOS
bundles and proved the remote-webview + native-sync architecture. Keeping
it maintained meant a second UI implementation in HTML/JS for Accounts &
Sync, a Tauri IPC surface for that window, and a GTK 3/WebKitGTK 4.1 stack
alongside the server's Rust workspace.

NSH 0.11.1 introduced GTK 4/WebKitGTK 6 (Linux), WebView2 (Windows) and
WKWebView (macOS) support; the app now targets NSH 0.12.0., native windows/tray, single-instance/reopen handling,
notifications, keyed assets and package generation for all three desktop
targets. A pure-Rust client removes the second UI language and lets the
desktop app share the Rust auth/config/sync model directly.

## Alternatives considered

- **Keep Tauri and add NSH only as a Linux experiment.** Rejected: two
  desktop clients and two Accounts & Sync UIs would diverge.
- **Rewrite the main file browser in NSH native views.** Rejected for now:
  the server `/app/` Leptos UI already covers files, sharing, search and
  previews, and stays the single browser/desktop UI. Native file browser
  remains a later option.
- **NSH without a WebView (native full UI).** Initially deferred, then
  chosen as the complete desktop rework in
  [the native desktop plan](../plans/native-desktop.md): a modern native UI
  is worth the Rust UI work and removes WebKitGTK/WebView2 requirements.

## Consequences

- `nsh` 0.12.0 is required to package the desktop client; the native app
  needs GTK 4.14+ on Linux, VS Build Tools and LLVM on Windows, and macOS
  14+ with Xcode CLT on macOS. It no longer requires WebKitGTK or WebView2.
- Desktop packaging changes to NSH outputs: Linux `.deb`/AppImage/tarball,
  Windows `.zip`/Inno Setup installer, macOS unsigned `.app` zip.
- Existing Tauri config/accounts/keychain entries keep working; the XDG
  autostart entry is rewritten on startup with `--hidden` to point at the
  new executable.
- Windows/macOS signing and notarization remain follow-ups; release
  artifacts there are unsigned.

## References

- [0002-client-stack.md](0002-client-stack.md)
- [plans/clients.md](../plans/clients.md)
- [plans/releases.md](../plans/releases.md)
- `apps/kolimi-desktop/README.md`
