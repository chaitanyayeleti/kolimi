# Release and distribution

Kolimi releases are tag-driven. A server release and a desktop release are
separate workflows but should be tagged together when both changed.

## Versioning and tags

- Semantic versioning: `vMAJOR.MINOR.PATCH` (for example `v0.3.0`).
- Server/CLI/container/Helm/AUR: tag **`vX.Y.Z`** →
  `.github/workflows/release.yml`.
- Desktop app: tag **`desktop-vX.Y.Z`** →
  `.github/workflows/desktop-release.yml`.
- Android app: tag **`android-vX.Y.Z`** →
  `.github/workflows/android-release.yml`; bumps must match
  `apps/kolimi-android/nsh.json` and `apps/kolimi-android/Cargo.toml`.
- For a paired release, tags point at the same commit. Push the tags you need.
- For a server/web-only release, push only `vX.Y.Z` and leave the desktop
  version and tag on the previous release. The desktop is a native Rust
  client now, so server-side web UI changes only reach desktop users through
  a new desktop release.
- Never move or re-create a published tag; ship a new patch instead.

## Channels

| Channel | Artifact | Built by |
| --- | --- | --- |
| GitHub Releases | gnu/musl/aarch64 tarballs, `.deb`, Helm chart, CycloneDX SBOM, cosign signatures | `release.yml` |
| GHCR | `ghcr.io/chaitanyayeleti/kolimi:{X.Y.Z, X.Y, latest}`, `linux/amd64` + `linux/arm64` | `release.yml` |
| Helm | chart tarball, `version`/`appVersion` set from the tag | `release.yml` |
| AUR | `kolimi-server` source package (PKGBUILD + `.SRCINFO`) | `release.yml`, gated on `AUR_SSH_KEY` |
| One-command installer | `scripts/install.sh` downloads the release tarball and verifies it | `install.sh` against the tag |
| Desktop | Linux `.deb`/AppImage/tarball, Windows `.zip`/Inno Setup installer, macOS `.app` zip, AUR `kolimi-desktop` | `desktop-release.yml` |
| Android | Signed `arm64`/`universal` APK, AAB, native symbols zip, `SHA256SUMS.txt` | `android-release.yml` |

## Server release pipeline (`v*`)

1. **build** — `x86_64-unknown-linux-gnu`, `x86_64-unknown-linux-musl` and
   `aarch64-unknown-linux-gnu` (native arm runner). Stages the WASM UI
   first, builds `kolimi-server` + `kolimi-sync`, packages tarballs, builds
   the x86_64 `.deb`, emits a CycloneDX SBOM and signs the tarballs with
   cosign (keyless). The two glibc jobs also build their container image
   from those release binaries; there is no second Rust compile in Docker.
   The gnu jobs are pinned to Ubuntu 24.04 (glibc 2.39), so the release
   image stays on `distroless/cc-debian13` (glibc 2.41). Do not move the
   runner forward or the runtime base backward without checking the glibc
   pair; `v0.4.1` shipped an Ubuntu 24.04 binary in a Debian 12 image and
   crash-looped with `GLIBC_2.38 not found`. A smoke test starts the built
   image and waits for `/healthz` before it is pushed.
2. **container manifest** — merges the amd64/arm64 digests into one manifest
   with the `X.Y.Z`, `X.Y` and `latest` tags.
3. **helm** — sets chart `version`/`appVersion` from the tag and packages
   the chart.
4. **publish** — attaches binaries, `.deb`, Helm chart, SBOMs and
   signatures to the GitHub release.
5. **aur** — waits for publish, then updates `pkgver`, `pkgrel`,
   `sha256sums` and `.SRCINFO` and pushes to
   `aur.archlinux.org/kolimi-server` (skipped when the secret is absent).

## Desktop release pipeline (`desktop-v*`)

1. **build** — three platform jobs run in parallel; each checks the desktop
   lockfile, builds NSH packages and uploads them as workflow artifacts:
   - Linux (Ubuntu 24.04): `.deb`, AppImage and tarball;
   - Windows (`windows-latest`): portable `.zip` and Inno Setup `-setup.exe`;
   - macOS (`macos-latest`): unsigned `.app` zip.
2. **publish** — one job downloads all platform artifacts and creates or
   updates the GitHub release, avoiding concurrent release creation.
3. **aur** — waits for publish, then updates the `kolimi-desktop` source
   package and the `kolimi-desktop-bin` prebuilt x86_64 package when
   `AUR_SSH_KEY` is present. `kolimi-desktop-bin` installs the release tarball
   without compiling; the source package remains the fallback for aarch64.

Windows and macOS packages are **unsigned** until signing certificates are
configured; SmartScreen/Gatekeeper warnings are expected. The NSH desktop
client has its own workspace and lockfile; it is not built by the server
workspace. The AUR recipe bundles the pinned NSH CLI source to build the
package.

## Android release pipeline (`android-v*`)

1. **prepare** — validates that the tag version matches
   `apps/kolimi-android/nsh.json` and `apps/kolimi-android/Cargo.toml`, and
   resolves the versionCode (input `build` override or workflow run number).
2. **build** — builds signed `Kolimi-android-<version>-arm64.apk`,
   `...-universal.apk`, `...aab` and `...-symbols.zip` from the release
   keystore secrets and uploads them.
3. **verify** — runs `apps/kolimi-android/scripts/verify-apk.sh` on both APKs
   (including no-GMS and release-signature checks), verifies the AAB with
   `jarsigner` and checks the AAB and symbols archive layouts.
4. **publish** — downloads the verified artifacts, writes `SHA256SUMS.txt`
   and creates/updates the GitHub Release.

`workflow_dispatch` with `dry_run=true` builds and verifies the full release
command path with an ephemeral key and uploads `*-dryrun*` artifacts without
publishing. This works before release secrets are configured.

Release secrets: `ANDROID_KEYSTORE_BASE64` (base64 of the keystore file),
`ANDROID_KEYSTORE_PASSWORD`, `ANDROID_KEY_ALIAS`, and optional
`ANDROID_KEY_PASSWORD` when the key password differs from the store
password. Never commit the keystore or passwords. F-Droid metadata/build
reproduction is a later optional gate.

## Version bump checklist

Before tagging:

- [ ] `main` is green. CI path filters skip unrelated expensive jobs; run
      `workflow_dispatch` for packaging/fuzz/litmus/perf when the changed
      files did not trigger them.
- [ ] `CHANGELOG.md` has an entry for the version.
- [ ] `[workspace.package] version` and every `version =` in
      `[workspace.dependencies]` are bumped in the root `Cargo.toml`
      (including `crates/kolimi-store`'s `kolimi-chunk`).
- [ ] Root lockfile refreshed: `cargo update -w`.
- [ ] Desktop bumped in `apps/kolimi-desktop/Cargo.toml` and `nsh.json`,
      then `cargo update -w` in that directory.
- [ ] `fuzz/Cargo.lock` refreshed if workspace package versions changed.
- [ ] `packaging/docker/compose.yaml`, `packaging/docker/.env.example` and
      `packaging/helm/kolimi/Chart.yaml` show the new version.
- [ ] AUR PKGBUILDs: the release jobs bump `pkgver`/checksums in the tagged
      copy (server `packaging/arch`, desktop `packaging/aur/kolimi-desktop`
      and `packaging/aur/kolimi-desktop-bin`). No manual edit is required for
      a release; update them only when testing a local package build.
- [ ] `scripts/check-docs.sh` passes. It verifies that `ROADMAP.md`,
      `CHANGELOG.md`, `docs/README.md`, the RFC index, every RFC's
      “Last verified” line, and the Docker/Helm defaults match
      `[workspace.package] version`, and that known stale claims stay out of
      current-facing guides.
- [ ] A backup/restore and upgrade path was tested for any new migration;
      migrations are forward-only.

## Tag and verify

```sh
git tag -a vX.Y.Z -m "Kolimi vX.Y.Z"
git tag -a desktop-vX.Y.Z -m "Kolimi Desktop vX.Y.Z"
git push origin vX.Y.Z desktop-vX.Y.Z
```

Then verify:

- [ ] Both workflows completed successfully.
- [ ] The GitHub release has the expected tarballs, `.deb`, Helm chart,
      SBOM and signatures.
- [ ] `ghcr.io/chaitanyayeleti/kolimi:X.Y.Z` pulls on amd64 and arm64 and
      reports the right `/version`.
- [ ] The container image starts and returns `ok` from `/healthz`; CI
      smoke-tests this before pushing, but verify the published tag too.
- [ ] The Helm chart `appVersion` matches the image tag.
- [ ] The AUR package points at the new tag and its checksum matches.
- [ ] `install.sh --version vX.Y.Z` installs and starts a working server.
- [ ] A desktop `.deb`/AppImage starts and can sign in; Windows installer and
      macOS app were produced on their runners.
- [ ] If the release includes audit signing, seal a checkpoint and verify it
      with the published binary using an external `--trusted-key`.

## Rollback

Migrations are forward-only. Rolling a server back across a migration
requires restoring the pre-upgrade backup, not just replacing the binary.
Do not retag a failed release; fix forward with a patch release and note
the problem in `CHANGELOG.md`.

## Secrets

- `GITHUB_TOKEN` is provided by Actions (release assets, GHCR).
- `AUR_SSH_KEY` enables the AUR jobs; without it they are skipped.
- Android release signing uses `ANDROID_KEYSTORE_BASE64`,
  `ANDROID_KEYSTORE_PASSWORD`, `ANDROID_KEY_ALIAS` and optional
  `ANDROID_KEY_PASSWORD`; without them release builds fail (dry-run dispatch
  uses an ephemeral key and does not publish).
- cosign uses GitHub OIDC keyless signing; no long-lived signing key is
  stored in the repository.
