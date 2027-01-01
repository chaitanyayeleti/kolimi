# AGENTS.md

Kolimi is a single-binary, Rust-first self-hosted server for files,
calendars, and contacts. One Cargo workspace (16 crates) holds the server,
domain crates, sync client, FFI and WASM UI; `apps/kolimi-desktop`
(Native Shell / NSH) and `fuzz` are separate workspaces with their own
lockfiles. Rust 2024,
MSRV 1.96 (desktop app 1.97 for NSH 0.12), stable toolchain (nightly only for fuzz). Runtime is one process,
SQLite and a data directory — no Postgres, Redis or external services.

## Hard constraints

- Workspace lints deny `unsafe_code`, `clippy::unwrap_used`,
  `clippy::expect_used` and `clippy::panic` (`Cargo.toml`). Production code
  returns errors; tests opt out with a crate-level `#![allow(...)]` — don't
  remove those allows or add unwraps outside tests.
- Preserve the dependency direction in `docs/architecture.md`: the server is
  the composition root; business logic stays in domain crates. `kolimi-auth`
  must not depend on `kolimi-db`. The server links `kolimi-crypto` only to
  validate public keys in `api_e2ee.rs`; it stores ciphertext and must never
  receive plaintext file or group keys — don't move decryption or file-key
  logic into it.
- All file/share authorization is enforced inside `kolimi-vfs` (its internal
  `authz` module), including WebDAV, the JSON API and public links. Don't add
  route-local permission checks.
- Migrations are forward-only: never edit an applied file under
  `crates/kolimi-db/migrations/`; add the next `NNNN_*.sql`. They are
  embedded with `sqlx::migrate!`. Tests always start from a fresh DB, so
  upgrade paths are not covered — back up before deploying.
- E2EE is alpha; MLS (RFC 9420) is **not externally audited**. Read
  `docs/audit/mls-delta.md` and `docs/rfc/0012-mls-groups.md` before touching
  groups, keyrings, epochs, membership or device state. MLS state belongs to
  clients; the server stores opaque key material/protocol messages and
  enforces epoch/order rules. Keep legacy v1 per-file wraps readable; don't
  describe MLS as audited. The audit package is frozen at the 0.4.3 surface
  until the review completes — don't routinely bump `docs/audit/` with a
  release.
- Production is deployed outside this checkout. Releases are tag-driven in
  GitHub Actions; don't attempt to deploy from here, and never move or
  recreate a published tag.

## Verify (CI is the source of truth)

```sh
cargo test --workspace --all-features
cargo fmt --all --check
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo clippy -p kolimi-ui --target wasm32-unknown-unknown -- -D warnings
cargo clippy -p kolimi-kdf --target wasm32-unknown-unknown -- -D warnings
cargo deny check
cargo audit
cargo vet --locked
```

- Iterate with `cargo check --tests -p <crate>`; run the full clippy/test
  matrix once before finishing.
- Focused test: `cargo test -p kolimi-server --test mls_sync`, or
  `cargo test -p <crate> <name>`.
- WASM unit tests: set
  `CARGO_TARGET_WASM32_UNKNOWN_UNKNOWN_RUNNER=wasm-bindgen-test-runner`, then
  run `cargo test -p kolimi-ui --target wasm32-unknown-unknown`. CI uses the
  default Node runner, so keep these tests DOM-free; browser/component
  assertions belong in Playwright unless a browser runner is configured.
- CI's `test` job also generates UniFFI bindings from `kolimi-ffi` for
  Kotlin/Swift/Python and runs `scripts/smoke.sh`; `cargo test` alone does
  not cover either.
- `scripts/smoke.sh` builds a debug server, starts it on port 18080 with temp
  data, and exercises real HTTP, cookies, CSRF and WebDAV. Override with
  `SMOKE_PORT`.
- `scripts/litmus.sh` is the WebDAV compliance suite; it downloads and builds
  neon (network + C deps), so run it only for DAV changes. Port 18099.
- Perf gates are `#[ignore]`d:
  `cargo test --release -p kolimi-server --test load -- --ignored`. The perf
  job also runs the 100k-file/multi-client soak and the `< 50 MB` binary gate.
- Docs: `scripts/check-docs.sh` checks relative links, the RFC index and
  known stale claims (also a CI job).
- Browser: `./scripts/build-ui.sh && cargo build -p kolimi-server -p kolimi-sync`,
  then `npm ci --prefix browser-e2e && npm --prefix browser-e2e test`
  (Playwright Chromium; the config starts `scripts/browser-e2e-server.sh`
  automatically, also a CI job).
- CI is path-filtered: docs-only changes run only `docs (links)`; code
  changes run lint/test/supply-chain plus the relevant browser, UI, desktop,
  packaging, perf, litmus or fuzz jobs. Use a manual `workflow_dispatch` to
  force every expensive gate.
- `cargo vet --locked` fails on a new dependency until it has an audit or
  exemption in `supply-chain/`. The 724 temporary version exemptions include
  the openmls tree; none are audits.

## Separate workspaces

- Desktop: pure-Rust Native Shell (NSH) app in `apps/kolimi-desktop`.
  It has its own `Cargo.lock`; check it with
  `cargo metadata --locked --manifest-path apps/kolimi-desktop/Cargo.toml`.
  Build/test/lint from that directory with `nsh check`, `cargo test --locked`,
  `cargo clippy --locked --all-targets -- -D warnings` and `cargo fmt --check`
  using `nsh` 0.12.0. The app is fully native Rust with no WebView: the shared
  NSH design tokens and component kit live in `apps/kolimi-nsh-ui` (its own
  workspace, shared with future Android/web NSH clients), the main shell in
  `src/ui/shell.rs`, the component gallery in `src/ui/gallery.rs` and
  Accounts & Sync in `src/ui/accounts.rs`. Package with
  `nsh package --target linux --format deb` / `appimage`,
  `nsh package --target windows`, or `nsh package --target macos`.
  Linux needs `libgtk-4-dev`, `clang` and `pkgconf` (GTK 4.14+); Windows
  needs VS Build Tools + LLVM; macOS needs macOS 14+ and Xcode CLT.
  Windows/macOS artifacts are unsigned until signing certificates are
  configured; macOS defaults to arm64. Windows/macOS native autostart is not
  wired (Linux uses XDG autostart).
- Android: `apps/kolimi-android` is the NSH Rust Android client (own
  workspace, path-depends on `apps/kolimi-nsh-ui` and, with default features
  off, `crates/kolimi-client`). **All Android builds, tests, packaging and
  emulator runs are CI-only** in `.github/workflows/android-ci.yml` — never
  run Android build commands on this machine. No Google Play Services,
  Firebase, Play Core/Billing or other GMS-dependent dependencies are
  allowed. See `docs/plans/android.md`.
- Shared client core: `crates/kolimi-client` is UI-free (no NSH, keychain,
  filesystem paths or platform UI). Desktop and Android share its API/auth
  client, portable account models, `SecretStore` trait/`Secrets` model and
  E2EE helpers; keep platform code in each app's `platform`/`secrets` layer.
- Fuzz: nightly, from `fuzz/` (`cd fuzz && cargo fuzz run <target>`). Targets
  are `chunk_roundtrip`, `preview_image`, `e2ee_decrypt` and `mls_keyring`;
  CI only runs the first three, so run `mls_keyring` yourself for keyring work.

## Web UI

- UI layout: `src/app.rs` is the root/login shell; the authenticated app lives
  in `src/browser/` (`actions`, `uploads`, `sharing`, `rows`, `shell`,
  `overlays`, `dialogs`, `search`, `types`); modal dialogs are in
  `src/dialogs/`; MLS is `src/mls/{state,types,api,protocol}`. Add new code to
  the matching module instead of growing `app.rs`.
- `scripts/build-ui.sh` compiles `kolimi-ui` and `kolimi-kdf` to wasm and
  stages assets in `crates/kolimi-server/assets/ui/` (gitignored; only
  `not-built.html` is committed). It installs the exactly-matching
  `wasm-bindgen` CLI when needed.
- Debug builds read staged assets from disk; release builds embed them. Run
  the script before a release build, and rebuild `kolimi-server` after UI
  changes. If a release binary still serves the old/placeholder UI, force a
  recompile (e.g. `touch crates/kolimi-server/src/ui.rs`).
- `wasm32-unknown-unknown` is required. `.cargo/config.toml` sets getrandom's
  `wasm_js` backend for that target — don't remove it.
- The CSP forbids inline scripts and inline style attributes (`script-src
  'self' 'wasm-unsafe-eval'`, `style-src 'self'`). Keep JavaScript in external
  files such as `bootstrap.js`, never an inline module. Set individual style
  properties through the CSSOM (`style:width`, `style:left`, `style:top`),
  never `style=...`; CI and the browser suite check both.

## Server basics

- `KOLIMI_DATA` picks the data dir (default `./kolimi-data`);
  `KOLIMI_ORIGIN` must match the URL browsers use or passkeys fail;
  `KOLIMI_SECURE_COOKIES=false` is for local HTTP (as `smoke.sh` does).
- `serve` is the default subcommand; `user`, `group`, `backup`, `verify` and
  `audit` are the maintenance commands.
- Integration tests build the axum app in-process with temp dirs; no Docker,
  Postgres or external service is needed.
- Release images use distroless `nonroot` (UID 65532). A bind-mounted audit
  signing key must be owned by `65532` and mode `0600`. The Docker compose
  files set environment variables explicitly, so a variable only in `.env`
  does not reach the container unless the service references it.

## Auth and credentials

- `POST /api/reauth` must require **both** the account password and a current
  TOTP/recovery code when TOTP is enrolled; password-only re-auth would let a
  stolen session plus a reused password bypass the second factor. Accounts
  without TOTP still use password-only; passkey-only accounts use
  `/api/reauth/passkey/*`.
- Every admin mutation needs a fresh `X-Reauth-Token`, including user
  creation, invites, groups, and group membership. Do not add a new
  privileged route without `crate::reauth::require`.
- Enabling TOTP or registering a passkey revokes every other session; keep
  the current session only. A session that predates the new factor must not
  survive it.
- App passwords default to `files:read,files:write,sync` and a 90-day
  lifetime. A full `*` token needs explicit scopes plus a re-auth token.
- Passwords are at least 10 characters and pass a small common-password
  blocklist (`kolimi-auth/src/password.rs`). Keep link-password hashing
  mapped to `400`, not `500`, for policy failures.

## Audit log and signing

- `crates/kolimi-db/src/audit.rs` owns the hash chain, sealed checkpoints,
  Ed25519 signatures and the anchor outbox;
  `crates/kolimi-server/src/anchor.rs` owns journal/HTTP delivery. Do not move
  signing into `kolimi-crypto` — the server's use of that crate is limited to
  public-key validation.
- The signing-key format is `kolimi-audit-signing-key-v1` plus one line of 64
  hex chars (the 32-byte Ed25519 seed). There is no PEM/OpenSSH import; use
  `audit keygen`. The key must be a regular file, mode `0600`/`0400`, outside
  the data directory.
- When anchoring is enabled, the checkpoint, signature and anchor-outbox row
  commit in one transaction. If `KOLIMI_AUDIT_SIGNING_KEY` is set but
  unreadable, sealing must be refused; never reintroduce a fallback that
  writes silently unsigned checkpoints.
- Verify signatures against operator-pinned keys (`--trusted-key`), never the
  public key stored in `audit_signing_keys` — a DB writer can replace that
  row. `audit verify --anchor-log` also detects truncation/rollback.
- `audit prune` only accepts a sealed checkpoint boundary and always keeps the
  newest entry; checkpoint headers are never pruned. Anchoring is optional and
  signing needs no external service. The janitor seals at 1,024 unsealed
  entries or 24h (`KOLIMI_AUDIT_SEAL_AGE_SECS`).

## Sync client invariants

- `crates/kolimi-sync/src/lib.rs` keeps `.kolimi/state.json`. Directory mtimes
  skip `read_dir` for unchanged directories, but tracked files are still
  stat'ed. Keep the structural change-feed fast path; a full tree walk is
  only the fallback for unknown ops/kinds or an old server.
- `missing` and `deleted` are different states: pull marks a locally absent
  file `missing` so push can still detect a local rename, while `deleted` is a
  user tombstone. Collapsing them breaks MOVE detection.
- A local rename with unchanged content becomes one WebDAV MOVE; deleting a
  local directory becomes one DELETE for the subtree. The test server in
  `crates/kolimi-server/tests/sync_client.rs` counts tree walks and DAV
  DELETEs; add assertions there when changing this behavior.

## Cost / disk

- 684 locked packages, 16 crates and 40 integration test files. Full debug
  test/clippy matrices are heavy (multi-GB, historically hundreds of GB with
  full debuginfo/incremental). Batch edits, use `cargo check --tests`, run the
  full matrix once, and clean target dirs after release-verification passes.
- If `.cargo/config.toml` shows an uncommitted `[profile.dev]` tweak
  (`line-tables-only`, `incremental = false`), leave it out of commits; it is
  a local disk-saving change. The committed wasm getrandom rustflags must
  stay.

## Docs and release

- Read `docs/README.md`, `docs/architecture.md`, `docs/reference.md`,
  `docs/rfc/README.md`, `docs/audit/README.md` and `docs/plans/releases.md`.
- Audit work: read RFC 0013/0014 and the "Audit log", "Signing checkpoints"
  and "External anchoring" sections in `docs/operations.md`; the task recipe
  is `docs/how-to.md`.
- `docs/rfc/README.md` is the design/implementation status table; update it
  when an RFC ships. Keep the `Last verified` dates in `docs/README.md` and
  the RFC index in sync with a release. `scripts/check-docs.sh` guards links
  and stale claims.
- Releases: `vX.Y.Z` triggers the server/CLI/container/Helm/AUR release;
  `desktop-vX.Y.Z` triggers the desktop bundles. Paired releases push both
  tags at the same commit. A **server-only patch** (for example 0.7.1) pushes
  only `vX.Y.Z`: leave the desktop app version in
  `apps/kolimi-desktop/Cargo.toml` and `nsh.json` at its last release,
  bump only its `kolimi-sync` pin and desktop lockfile. Server containers are
  built from the release binaries (no second Rust compile in Docker); the gnu
  build is pinned to Ubuntu 24.04 and the runtime image to
  `distroless/cc-debian13`, so keep that glibc pair aligned. CI smoke-tests the
  built image's `/healthz` before pushing. Desktop platform builds run in
  parallel and publish once.
- Before tagging: `main` green (dispatch any expensive gates the path filters
  skipped), `CHANGELOG.md` entry, version bumped in `[workspace.package]`,
  every `version =` in `[workspace.dependencies]` (including
  `crates/kolimi-store`'s `kolimi-chunk`) and server packaging
  (`packaging/docker`, `packaging/helm`); regenerate the root, desktop and
  fuzz lockfiles. For a paired release also bump the desktop manifests. Test
  backup/restore for any new migration.
- After tagging, verify the triggered workflow(s), release assets, GHCR
  multi-arch images, Helm `appVersion`, AUR checksums, the installer and a
  desktop launch when one was released; the full checklist is in
  `docs/plans/releases.md`.
- Accepted RustSec warnings live in `.cargo/audit.toml`, `deny.toml` and
  `docs/known-advisories.md` with revisit conditions; keep them in sync and
  don't add new ignores silently.
