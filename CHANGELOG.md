# Changelog

All notable changes to Azcipher are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and releases use [Semantic Versioning](https://semver.org/spec/v2.0.0.html). While the major version is `0`, plain `0.x` versions are published as stable releases; only a version with a hyphen suffix (such as `0.1.0-rc.1`) is marked a prerelease.

## [Unreleased]

### Added

- Initial repository foundation adopting [Azuifer](https://github.com/monk-eee/azuifer) and [Azuniverse](https://github.com/monk-eee/azuniverse) conventions: [product specification](docs/specs/azcipher.md), [convention adoption record](docs/conventions.md), proposed ADRs (`ADR-0001` through `ADR-0005`), initial Key Vault `api-version` policy ([specs/versions.json](specs/versions.json)), per-domain conformance manifests ([specs/conformance/](specs/conformance/)), empty wire-discrepancy ledger ([docs/compatibility/wire-discrepancies.json](docs/compatibility/wire-discrepancies.json)), portable Python audits and unit tests, pinned Rust toolchain and `deny.toml`, pre-commit hooks, governor extension, and cross-platform CI workflows.
