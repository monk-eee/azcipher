# Changelog

All notable changes to Azcipher are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and releases use [Semantic Versioning](https://semver.org/spec/v2.0.0.html). While the major version is `0`, plain `0.x` versions are published as stable releases; only a version with a hyphen suffix (such as `0.1.0-rc.1`) is marked a prerelease.

## [Unreleased]

### Added

- Accepted ADR-0001 and adopted the [foundation conventions](docs/conventions.md), including the product specification, portable audits, pre-commit hooks and pinned Rust toolchain. [ADRs 0002–0010](docs/adr.d/README.md) remain proposed.
- Added five libraries: `azcipher-wire` for protocol types, `azcipher-crypto` for key operations, `azcipher-cert` for issuance and import, `azcipher-store` for in-memory vault histories, managed families and backup/restore, and `azcipher-server` for the transport-agnostic `VaultService<S: VaultStore>`, `401` challenge, RBAC and `azcipher.toml` seeding. All five forbid unsafe code (`unsafe_code = "forbid"`). [Rust CI](.github/workflows/rust.yml) checks formatting, Clippy and tests on Linux, macOS and Windows, with a separate Linux dependency-policy check.
- Added 17 scrubbed [Azure Key Vault cassettes](tests/contracts/cassettes/) containing 232 exchanges and pinned four [wire discrepancies](docs/compatibility/wire-discrepancies.json). The wire tests check recorded DTOs; the [conformance manifests](specs/conformance/) do not claim implemented server endpoints. No binaries or releases have been published.
- Added [offline service replay](crates/azcipher-server/tests/cassette_replay.rs) across all 17 cassettes and a [five-language official SDK matrix](tests/sdk/README.md). Local builds or syntax checks and synthetic negative controls passed. HTTP replay and end-to-end SDK runs await a runnable binary; the manifests still record 0 matched exchanges.
