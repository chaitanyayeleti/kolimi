# Known dependency advisories (accepted)

The entries below are accepted, upstream-blocked risks. Most are RustSec
**warnings** (unmaintained / unsound); `RUSTSEC-2026-0459` is a local-only
vulnerability with no in-range fix, and `RUSTSEC-2026-0620` only affects an
inactive AVX-512 backend. The explicitly ignored ones are listed in
`.cargo/audit.toml` and `deny.toml` so the acceptance is intentional and
`cargo deny` stays green.

## Unmaintained warnings reported by cargo-audit

`cargo audit` also reports these six unmaintained crates as warnings. They
are not vulnerabilities and are not ignored in `.cargo/audit.toml`; keep
them visible and revisit when the upstream dependency moves.

| Advisory | Crate | Exposure | Revisit when |
| --- | --- | --- | --- |
| RUSTSEC-2026-0374 | `basic-toml` 0.1.10 | `askama_derive` → `uniffi_bindgen` (build-time FFI binding generation) | uniffi/askama updates |
| RUSTSEC-2026-0173 | `proc-macro-error2` 2.0.1 | `hax-lib-macros` → `libcrux-sha3` → `hpke-rs` → `openmls_rust_crypto` (MLS build graph) | upstream updates the macro |
| RUSTSEC-2026-0543 | `chrono` 0.4.45 | `icalendar` 0.17 → `kolimi-webdav` (CalDAV date handling) | icalendar/chrono updates |
| RUSTSEC-2026-0370 | `zvariant` 5.15.3 | `keyring` keystore feature (Secret Service); glibc releases/desktop, not server core | keyring/zbus updates |
| RUSTSEC-2026-0371 | `zbus_names` 4.3.4 | same keystore path | keyring/zbus updates |
| RUSTSEC-2026-0372 | `zvariant_derive` 5.15.0 | same keystore path (proc-macro) | keyring/zbus updates |

## RUSTSEC-2024-0436 — `paste` unmaintained

- **Crate:** `paste` 1.0.15 · **Via:** Leptos 0.8
  (`either_of` / `tachys` / `reactive_graph`).
- **What it is:** `paste` is a **compile-time proc-macro**. It is
  unmaintained (the maintained fork is `pastey`); there is **no known
  vulnerability** and no runtime exposure — it only affects builds.
- **Why accepted:** stable Leptos has not yet adopted `pastey`, and
  `paste` is transitive (not a direct workspace dependency), so it is not
  even flagged by cargo-deny's `unmaintained = "workspace"` scope.
- **Revisit when:** Leptos (stable) switches to `pastey`, or when a
  `paste` advisory becomes a vulnerability.

## RUSTSEC-2026-0253 — `lru` unsound (`LruCache::pop`)

- **Crate:** `lru` 0.16.4 · **Via:** `tantivy` 0.26 (search index).
- **What it is:** a potential use-after-free when a cache **key's** `Drop`
  panics during `LruCache::pop()` under `catch_unwind`. Fixed in
  `lru >= 0.18.2`.
- **Why accepted:** `tantivy` 0.26.2 (current release) depends on
  `lru 0.16`, and the versions are not semver-compatible, so there is no
  in-range fix. In Kolimi, `tantivy`'s cache keys are plain
  `(Field, u64)` / `String` values whose `Drop` cannot panic, so the
  unsound path is not reachable here.
- **Revisit when:** `tantivy` moves to `lru >= 0.18`, then remove the
  ignore.

## RUSTSEC-2026-0620 — `curve25519-dalek` AVX-512 backend arithmetic bug

- **Crate:** `curve25519-dalek` 4.1.3 · **Via:** `ed25519-dalek` 2.2 and
  `x25519-dalek` 2.0 (MLS / E2EE). `curve25519-dalek` 5.0.0 was upgraded
  to the fixed 5.1.1; 4.1.3 remains pinned by those crates.
- **What it is:** incorrect scalar multiplication results on the
  **AVX-512 backend**, which is only enabled on nightly with the unstable
  AVX-512 cfg/target features or `-C target-cpu=native`. Fixed in
  `curve25519-dalek >= 5.1.0`; the serial, fiat and AVX2 SIMD backends
  are unaffected.
- **Why accepted:** Kolimi builds on stable Rust without AVX-512 cfg or
  `target-cpu` flags, so the affected backend is not compiled in. The
  remaining 4.1.3 is semver-pinned by `ed25519-dalek 2.2` and
  `x25519-dalek 2.0`.
- **Revisit when:** `openmls`/`hpke-rs` moves to `ed25519-dalek` and
  `x25519-dalek` 3, or any build enables AVX-512 backends.

## RUSTSEC-2026-0459 — bundled SQLite uninitialized page-cache memory

- **Crate:** `libsqlite3-sys` 0.37.0 · **Via:** `sqlx-sqlite` 0.9.0 →
  `sqlx` 0.9.0 (all database access).
- **What it is:** CVE-2026-119375 (CVSS 6.8). SQLite before 3.54.0 can
  return uninitialized page-cache memory when a process opens a database
  file together with a sibling `-wal` whose page size differs from the
  database's. **The vector is local** and requires the victim to open files
  written by a less trusted party. Fixed by `libsqlite3-sys >= 0.39.0`
  (SQLite 3.54.0).
- **Why accepted:** `sqlx 0.9.0` (current release) pins
  `libsqlite3-sys 0.37`; 0.39 arrives with `rusqlite 0.41` and a future
  `sqlx` release, neither of which is available in range on 2026-11-14.
  Packaged deployments run the server with a `0700` data directory
  (systemd `UMask=0077`, deb/installer `chmod 700`), so a remote user
  cannot plant the database/WAL pair. The plausible path is restoring an
  untrusted backup; treat backups as trusted input and restore into a
  `0700` directory.
- **Revisit when:** `sqlx` moves to `libsqlite3-sys >= 0.39`, or the data
  directory is no longer a trusted boundary (multi-tenant local users,
  untrusted backup imports).

## RUSTSEC-2026-0387 — `crypto-bigint` timing variability

- **Crate:** `crypto-bigint` 0.5.5 · **Via:** `hpke-rs-rust-crypto` 0.7
  (P-256/P-384 HPKE) → `openmls_rust_crypto`.
- **What it is:** timing variability in operations intended to be
  constant-time. Fixed in `crypto-bigint >= 0.7.6`.
- **Why accepted:** `elliptic-curve 0.13` (used by `hpke-rs-rust-crypto`)
  requires `crypto-bigint 0.5`; there is no in-range upgrade. Kolimi’s MLS
  ciphersuite is `MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519`; the
  P-curve HPKE code is linked but not exercised by the group path.
- **Revisit when:** `hpke-rs` moves to `elliptic-curve 0.14` /
  `crypto-bigint >= 0.7.6`, or when a P-curve ciphersuite is enabled.

## RUSTSEC-2026-0330 / RUSTSEC-2026-0331 — `libcrux-kem`

- **Crate:** `libcrux-kem` 0.0.9 · **Via:** the optional
  `hpke-rs-libcrux` backend.
- **What it is:** a panic on a short seed and on decoding short hybrid
  keys; fixed in `libcrux-kem >= 0.0.10`.
- **Why accepted:** the `libcrux` feature is not enabled; the crate is in
  the lockfile because Cargo resolves optional dependencies, but it is
  absent from the host build graph. The RustCrypto backend is used instead.
- **Revisit when:** `openmls`/`hpke-rs` updates the optional backend or
  Cargo prunes the unused lock entry.

## Process

- CI runs both `cargo audit` (`.cargo/audit.toml`) and
  `cargo deny check advisories` (`deny.toml`).
- Every accepted advisory must have a reason and a **revisit condition**.
- Prefer an actual upgrade or removal; accept only when upstream blocks a
  fix, and document why the path is unreachable.
