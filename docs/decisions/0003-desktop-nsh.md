# Decision 0003: Desktop client built with Native Shell (NSH)

Status: **Accepted** · Date: 2026-12-28 ·
Supersedes: [0002-client-stack.md](0002-client-stack.md) for the desktop
shell/stack; keeps its remote-webview architecture.

## Outcome

- **Desktop stack:** [Native Shell](https://github.com/longbridge/nsh)
  0.11.1 with a pure-Rust app (no TSX, no QuickJS, no dynamic UI packages).
- **Architecture:** still Option A — the main window is an NSH `WebView`
  loading the Kolimi server's `/app/` UI. The native **Accounts & Sync**
  window, tray, background sync, keychain/credential handling, E2EE/MLS
  actions and downloads are Rust.
- **Identity:** app id `dev.kolimi.desktop`, `desktop.json`,
  `kolimi-desktop` keychain service and the existing `desktop-v*` release
  workflow stay compatible with Tauri installations.
- **Platforms:** Linux, Windows and macOS are built from the same Rust app
  via NSH. Linux is smoke-tested in CI; Windows and macOS packages remain
  unsigned until signing certificates are configured.
- **Layout:** `apps/kolimi-desktop` is a separate Cargo workspace for the
  NSH app and its lockfile. Tauri and its bundled Accounts & Sync HTML/JS
  are removed.
- **Follow-up:** the WebView main window in this decision is transitional.
  [The native desktop plan](../plans/native-desktop.md) reworks the whole
  desktop UI as modern, fully native NSH Rust with no WebView.

## Context

The Tauri v2 client (decision 0002) shipped Linux, Windows and macOS
bundles and proved the remote-webview + native-sync architecture. Keeping
it maintained meant a second UI implementation in HTML/JS for Accounts &
Sync, a Tauri IPC surface for that window, and a GTK 3/WebKitGTK 4.1 stack
alongside the server's Rust workspace.

NSH 0.11.1 provides GTK 4/WebKitGTK 6 (Linux), WebView2 (Windows) and
WKWebView (macOS), native windows/tray, single-instance/reopen handling,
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
- **NSH without a WebView (native full UI).** Deferred; much larger UI
  rewrite with no near-term user benefit.

## Consequences

- `nsh` 0.11.1 is required to package the desktop client; Linux builds need
  GTK 4.14+ and WebKitGTK 6.0, Windows needs WebView2 plus VS Build Tools
  and LLVM, macOS needs macOS 14+ and Xcode CLT.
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
