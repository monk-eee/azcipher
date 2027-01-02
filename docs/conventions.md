# Azuifer convention adoption

Reference: [Azuifer revision 1cfb1c0](https://github.com/monk-eee/azuifer/tree/1cfb1c0368d561f20471798c17501e96d94a3efc), harmonized with the sibling [Azuniverse](https://github.com/monk-eee/azuniverse) platform repository foundation.

The baseline was inspected locally across Azuifer's contributor docs, engineering rules, ADR index, conformance manifests, wire-discrepancy ledger, API version policy, audit scripts, governance rules, pre-commit hooks, toolchain pins, and CI/release workflows. This is a scoped adaptation for an Azure Key Vault data-plane emulator built on Azuniverse — not a claim that every reference feature or Rust crate exists here yet.

## Adopted now

| Azuifer convention | Azcipher source of truth |
| --- | --- |
| README navigation, mascot, honest status and caveats | [README](../README.md) |
| Human/agent engineering rules: minimal code, typed boundaries, structured errors, safety | [AGENTS.md](../AGENTS.md) |
| First-day mental model and contributor workflow | [Onboarding](../ONBOARDING.md), [Contributing](../CONTRIBUTING.md) |
| Product specification plus indexed, verifiable ADRs | [Specification](specs/azcipher.md), [ADR index](adr.d/README.md) |
| Dual licensing (`MIT OR Apache-2.0`) and DCO sign-off | [MIT](../LICENSE-MIT), [Apache-2.0](../LICENSE-APACHE), [Contributing](../CONTRIBUTING.md) |
| Security reporting and participation policy | [Security](../SECURITY.md), [Conduct](../CODE_OF_CONDUCT.md) |
| LF line endings and portable ignore rules | [Attributes](../.gitattributes), [Ignore rules](../.gitignore) |
| Pinned Rust 2024 development toolchain and formatting | [Toolchain](../rust-toolchain.toml), [Formatting](../rustfmt.toml) |
| Public-source dependency, license, and advisory policy | [deny.toml](../deny.toml) |
| Data-driven API version policy | [specs/versions.json](../specs/versions.json) |
| Per-domain conformance manifests with honest evidence counts | [specs/conformance/](../specs/conformance/) (`secrets.json`, `keys.json`, `certificates.json`) |
| Scoped docs vs. SDK vs. live-wire discrepancy ledger and recording contract | [wire-discrepancies.json](compatibility/wire-discrepancies.json), [Azure contracts](compatibility/azure-contracts.md) |
| Stdlib-only portable Python audits and unit tests | [Docs audit](../scripts/audit-docs.py), [Ledger audit](../scripts/audit-wire-discrepancies.py), [File-size audit](../scripts/audit-file-size.py), [Tests](../scripts/test_audits.py) |
| Isolated local pre-commit hooks | [Hook configuration](../.pre-commit-config.yaml) |
| Cross-platform CI with SHA-pinned actions and read-only default permissions | [Repository CI](../.github/workflows/ci.yml) |
| Six native targets, non-root Azure Linux container, SPDX SBOM, checksums and signed provenance | [Release workflow](../.github/workflows/release.yml), [Dockerfile](../Dockerfile), [Compose](../compose.yml), [release gates](releases.md) |
| Six-target native release and multi-architecture image | [v0.1.0 release run](https://github.com/monk-eee/azcipher/actions/runs/47941924759), [latest published assets](https://github.com/monk-eee/azcipher/releases/latest) |
| Pinned setup action, six-target `cargo-binstall` metadata, release-bundled Homebrew formula and the shared `monk-eee/tap` | [Setup action](../action.yml), [server manifest](../crates/azcipher-server/Cargo.toml), [formula generation](releases.md#render-the-homebrew-formula), [tap](https://github.com/monk-eee/homebrew-tap) |
| Masked vault browser on the admin listener (`GET /ui`, `GET /ui/data.json`) | [Admin-plane decision](adr.d/0002-build-on-azuniverse-foundation.md) |
| Portable loopback benchmarks for startup, resident memory and request latency | [Harness](../scripts/bench-azcipher.py), [measurement guide](benchmarks.md) |
| SQLite server persistence with `serve --location`; disposable storage with `--in-memory` | [CLI and storage options](../README.md#azcipher) |
| Hosted five-language SDK matrix against the running binary | [SDK workflow](../.github/workflows/sdk-matrix.yml), [matrix runner](../tests/sdk/run_matrix.py), [observed results](../tests/sdk/README.md#observed-results) |
| Opt-in cross-product integration examples | [Examples](../examples/) |
| Five libraries in a locked Cargo workspace with `unsafe_code = "forbid"` | [Workspace](../Cargo.toml), [lockfile](../Cargo.lock), [library responsibilities](../ONBOARDING.md#workspace-layout) |
| PR and `main` Rust checks: fmt, Clippy with warnings denied, and tests on Linux/macOS/Windows; cargo-deny on Linux | [Reusable Rust workflow](../.github/workflows/rust.yml) |
| Weekly grouped Cargo minor/patch updates and monthly grouped GitHub Actions updates | [Dependabot](../.github/dependabot.yml) |
| Evidence-focused PR checklist and governor extension | [PR template](../.github/PULL_REQUEST_TEMPLATE.md), [Governor](../.github/governor.md) |
| Keep a Changelog format and SemVer prerelease rules | [Changelog](../CHANGELOG.md) |
| crates.io Trusted Publishing of the five crates | [crates.io workflow](../.github/workflows/publish-crates.yml) (environment `release`), [ADR-0011](adr.d/0011-publish-crates-to-crates-io.md), [azcipher-server](https://crates.io/crates/azcipher-server) |
| README commands replayed against the build ([Azuniverse ADR-0032](https://github.com/monk-eee/azuniverse/blob/242d415a8dc68de64cd3573f4098f30339ea68f6/docs/adr.d/0032-replay-documented-commands-in-every-product.md)) | [replay.toml](../replay.toml), [Rust workflow](../.github/workflows/rust.yml), [Contributing](../CONTRIBUTING.md#replaying-documented-commands) |

GitHub also enforces [repository rulesets](https://github.com/monk-eee/azcipher/rules): `main` requires a pull request and seven passing checks (repository audits and Rust checks on each of Linux, macOS and Windows, plus Rust dependencies). A tag ruleset protects `v*`. [Private vulnerability reporting](https://github.com/monk-eee/azcipher/security/advisories/new) is enabled.

## Deliberate adaptations

- **Key Vault scope, not Storage scope:** Azcipher's manifests (`secrets.json`, `keys.json`, `certificates.json`), API version policy (`2025-07-01`, `7.4`–`7.6`), and wire-discrepancy services (`secrets`, `keys`, `certificates`, `shared`) model Azure Key Vault data-plane semantics rather than copying Azuifer's Blob/DFS/Files/Queue/Table artifacts.
- **Built on Azuniverse:** The [workspace](../Cargo.toml) pins all nine `azuniverse-*` crates (runtime, identity, TLS, clock, store, discovery, faults, seed and HTTP) to `=0.4.0`. `SqliteVaultStore` uses the platform SQLite adapter; the runnable HTTP/HTTPS edge uses `arty`, `routerama` and `fundle`.
- **File-size policy (Gate 4):** Replaces Azuifer's older 800-line cliff with the current family standard (matching Azuniverse): an informational review band at `1,000`–`1,999` lines, a hard ceiling at `>= 2,000` lines, and large-file growth alerts (`scripts/audit-file-size.py`), paired with rule-of-three duplication checks and periodic net-negative-LOC passes.
- **No committed machine-local Cargo target directory:** Azuifer's `.cargo/config.toml` points to a Windows `D:` path. Azcipher keeps builds and CI portable; contributors on Windows configure drive `D:` worktrees and `CARGO_TARGET_DIR` locally.
- **Crypto supply-chain guardrails:** Explicitly tracks the `aws-lc-rs` vs. `rsa` (`RUSTSEC-2023-0071`) decision in [ADR-0004](adr.d/0004-crypto-supply-chain-and-unencrypted-local-storage.md) and keeps `deny.toml` free of advisory ignores until the cross-compile spike is completed.
- **Badge scope:** The README badges track repository checks and the SDK matrix on pushes to `main`, not a release or a published crate.

## Pending work

1. **SDK interoperability:** Record the pending-only certificate read against Azure for the JavaScript `v0.3.0` gate. See the [SDK results](../tests/sdk/README.md#observed-results).
2. **Testing:** Bolero fuzzing, coverage and mutation campaigns remain planned.
