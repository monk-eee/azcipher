# Release plan for Azcipher

**Status: planned (`v0.4.0` packaging target). No release, runnable binary or container image exists yet.**

When Azcipher reaches releasable status, its packaging and verification model will follow the [Azuifer](https://github.com/monk-eee/azuifer) and [Azuniverse](https://github.com/monk-eee/azuniverse) standard:

## Planned distribution channels

- **Standalone native archives (GitHub Releases):** Six targets — Linux glibc (`x86_64-unknown-linux-gnu`, `aarch64-unknown-linux-gnu`, required by `arty`/`seismograph` per [ADR-0006](adr.d/0006-adopt-microsoft-oxidizer-and-arty-platform.md)), macOS (`x86_64`, `aarch64`), and Windows (`x86_64`, `aarch64`) — accompanied by `SHA256SUMS`, a Cargo SPDX 2.3 SBOM covering every package and version pinned in `Cargo.lock`, and signed GitHub build provenance (`gh attestation verify`).
- **Multi-arch container image (GHCR):** Target `linux/amd64` and `linux/arm64` on `mcr.microsoft.com/azurelinux/distroless/base:3.0`, running as non-root UID `65532`. Publish to `ghcr.io/monk-eee/azcipher:<version>` with BuildKit SBOM, provenance, and signed GitHub build provenance. No floating `latest` tag; consumers pin version tags. Alpine and Linux `musl` are not release targets.
- **Native package managers:** `[package.metadata.binstall]` for `cargo-binstall` and a release-generated Homebrew formula (`azcipher.rb`) derived from `SHA256SUMS` and covered by build provenance.
- **GitHub Actions setup action:** A pinned composite action that downloads the release archive, verifies `SHA256SUMS`, adds `azcipher` to `PATH`, and optionally starts the emulator and waits for `/readyz` on admin port `10021`.

## Release prerequisites

Before publishing any tag:

1. Before `v0.1.0`, build the locked crypto graph for all six native targets. [ADR-0004](adr.d/0004-crypto-supply-chain-and-unencrypted-local-storage.md) selects `aws-lc-rs` 1.19 with `prebuilt-nasm` for Windows and native `secp256k1` (no `k256`); keep zero advisory ignores in `deny.toml`. Three-OS Rust CI and the Linux `cargo-deny` check do not prove six-target builds. A failed target needs evidence and a superseding decision before any advisory exception.
2. A manual `workflow_dispatch` preview run must verify archive checksums, Linux glibc smoke tests (Debian 12, Ubuntu 24.04, Azure Linux 3.0 base), SBOM completeness against `Cargo.lock`, and upgrade rehearsal against persisted SQLite vault directories.
3. GitHub tag protection for `v*` tags must be enabled on `monk-eee/azcipher`. GitHub attestations verify build provenance; they are not Windows Authenticode signatures or macOS notarization.
