# Release plan for Azcipher

**Status: planned (`v0.4.0` packaging target; no published releases yet).**

When Azcipher reaches releasable status, its packaging and verification model will follow the [Azuifer](https://github.com/monk-eee/azuifer) and [Azuniverse](https://github.com/monk-eee/azuniverse) standard:

## Planned distribution channels

- **Standalone native archives (GitHub Releases):** Six targets — Linux glibc (`x86_64-unknown-linux-gnu`, `aarch64-unknown-linux-gnu`, required by `arty`/`seismograph` per [ADR-0006](adr.d/0006-adopt-microsoft-oxidizer-and-arty-platform.md)), macOS (`x86_64`, `aarch64`), and Windows (`x86_64`, `aarch64`) — accompanied by `SHA256SUMS`, a Cargo SPDX 2.3 SBOM covering every package and version pinned in `Cargo.lock`, and signed GitHub build provenance (`gh attestation verify`).
- **Multi-arch container image (GHCR):** `linux/amd64` and `linux/arm64` distroless non-root Azure Linux 3.0 `base` image (`mcr.microsoft.com/azurelinux/distroless/base:3.0`, published to `ghcr.io/monk-eee/azcipher:<version>`) with BuildKit SBOM, provenance, and signed GitHub build provenance. No floating `latest` tag; consumers pin version tags.
- **Native package managers:** `[package.metadata.binstall]` for `cargo-binstall` and a release-generated Homebrew formula (`azcipher.rb`) derived from `SHA256SUMS` and covered by build provenance.
- **GitHub Actions setup action:** A pinned composite action that downloads the release archive, verifies `SHA256SUMS`, adds `azcipher` to `PATH`, and optionally starts the emulator and waits for `/readyz` on admin port `10021`.

## Release prerequisites

Before adding `.github/workflows/release.yml` or publishing any tag:

1. The Cargo workspace, `Cargo.lock`, and `cargo-deny` checks must pass on Linux, macOS, and Windows (including the `aws-lc-rs` cross-compile decision in [ADR-0004](adr.d/0004-crypto-supply-chain-and-unencrypted-local-storage.md) and Oxidizer/`arty` invariants in [ADR-0006](adr.d/0006-adopt-microsoft-oxidizer-and-arty-platform.md)).
2. A manual `workflow_dispatch` preview run must verify archive checksums, Linux glibc smoke tests (Debian 12, Ubuntu 24.04, Azure Linux 3.0 base), SBOM completeness against `Cargo.lock`, and upgrade rehearsal against persisted SQLite vault directories.
3. GitHub tag protection for `v*` tags must be enabled on `monk-eee/azcipher`. GitHub attestations verify build provenance; they are not Windows Authenticode signatures or macOS notarization.
