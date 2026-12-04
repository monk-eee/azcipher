# Changelog

All notable changes to Azcipher are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and releases use [Semantic Versioning](https://semver.org/spec/v2.0.0.html). While the major version is `0`, plain `0.x` versions are published as stable releases; only a version with a hyphen suffix (such as `0.1.0-rc.1`) is marked a prerelease.

## [Unreleased]

### Added

- Accepted ADR-0001 and adopted the [foundation conventions](docs/conventions.md), including the product specification, portable audits, pre-commit hooks and pinned Rust toolchain. [ADRs 0002–0010](docs/adr.d/README.md) remain proposed.
- Added four libraries: `azcipher-wire` for protocol types, `azcipher-crypto` for key operations, `azcipher-cert` for issuance and import, and `azcipher-store` for in-memory vault histories, managed families and backup/restore. All four forbid unsafe code (`unsafe_code = "forbid"`). [Rust CI](.github/workflows/rust.yml) checks formatting, Clippy and tests on Linux, macOS and Windows, with a separate Linux dependency-policy check.
- Added 17 scrubbed [Azure Key Vault cassettes](tests/contracts/cassettes/) containing 232 exchanges and pinned four [wire discrepancies](docs/compatibility/wire-discrepancies.json). The wire tests check recorded DTOs; the [conformance manifests](specs/conformance/) do not claim implemented server endpoints. No binaries or releases have been published.
