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
| Five libraries in a locked Cargo workspace with `unsafe_code = "forbid"` | [Workspace](../Cargo.toml), [lockfile](../Cargo.lock), [library responsibilities](../ONBOARDING.md#workspace-layout) |
| PR and `main` Rust checks: fmt, Clippy with warnings denied, and tests on Linux/macOS/Windows; cargo-deny on Linux | [Reusable Rust workflow](../.github/workflows/rust.yml) |
| Weekly grouped Cargo minor/patch updates and monthly grouped GitHub Actions updates | [Dependabot](../.github/dependabot.yml) |
| Evidence-focused PR checklist and governor extension | [PR template](../.github/PULL_REQUEST_TEMPLATE.md), [Governor](../.github/governor.md) |
| Keep a Changelog format and SemVer prerelease rules | [Changelog](../CHANGELOG.md) |

"Adopted" describes what is in the repository, not the configuration of hosted GitHub settings.

## Deliberate adaptations

- **Key Vault scope, not Storage scope:** Azcipher's manifests (`secrets.json`, `keys.json`, `certificates.json`), API version policy (`2025-07-01`, `7.4`–`7.6`), and wire-discrepancy services (`secrets`, `keys`, `certificates`, `shared`) model Azure Key Vault data-plane semantics rather than copying Azuifer's Blob/DFS/Files/Queue/Table artifacts.
- **Built on Azuniverse:** Instead of embedding CLI, admin, clock, faults, TLS, identity, SQLite actor/pool, and recording plumbing directly (as Azuifer originally did before extraction), Azcipher will consume `azuniverse-*` crates pinned to exact versions.
- **File-size policy (Gate 4):** Replaces Azuifer's older 800-line cliff with the current family standard (matching Azuniverse): an informational review band at `1,000`–`1,999` lines, a hard ceiling at `>= 2,000` lines, and large-file growth alerts (`scripts/audit-file-size.py`), paired with rule-of-three duplication checks and periodic net-negative-LOC passes.
- **No committed machine-local Cargo target directory:** Azuifer's `.cargo/config.toml` points to a Windows `D:` path. Azcipher keeps builds and CI portable; contributors on Windows configure drive `D:` worktrees and `CARGO_TARGET_DIR` locally.
- **Crypto supply-chain guardrails:** Explicitly tracks the `aws-lc-rs` vs. `rsa` (`RUSTSEC-2023-0071`) decision in [ADR-0004](adr.d/0004-crypto-supply-chain-and-unencrypted-local-storage.md) and keeps `deny.toml` free of advisory ignores until the cross-compile spike is completed.
- **Badge scope:** The README badge tracks the repository checks on pushes to `main`, not a release or a published crate.

## Pending work

1. **Azuniverse publication and integration:** At Azcipher revision `d74b822`, crates.io had `0.1.0` of `azuniverse-clock`, `azuniverse-faults`, `azuniverse-http`, `azuniverse-seed`, `azuniverse-discovery` and `azuniverse-bench`. Of the four outstanding server-edge crates, [azuniverse-store](https://crates.io/crates/azuniverse-store) and [azuniverse-tls](https://crates.io/crates/azuniverse-tls) have since published `0.1.0`; `azuniverse-identity` and `azuniverse-runtime` still await publication. Publication alone does not wire these dependencies into Azcipher.
2. **Pre-`v0.1.0` verification:** Exercise the [source-verified SDK settings](adr.d/0003-key-vault-auth-and-challenge-verification.md) and local managed-identity path in all five languages; confirm `aws-lc-rs` cross-compilation across all release targets.
3. **Server and persistence:** The [server library](../crates/azcipher-server/) handles Key Vault requests without a transport. The runnable HTTP/CLI edge and SQLite adapter still need exact published platform dependencies ([ADR-0009](adr.d/0009-server-routing-auth-and-replay-harness.md)). There is no Azcipher release yet.
4. **Recordings and SDK matrix:** The [offline replay](../crates/azcipher-server/tests/cassette_replay.rs) covers 17 cassettes containing 232 exchanges. Repeat replay over loopback and run the [five SDK suites](../tests/sdk/README.md) against `azcipher serve` before claiming end-to-end results. Bolero fuzzing, coverage, and mutation campaigns are planned.
5. **Packaging and releases (`v0.4.0`):** Add the Azure Linux distroless `Dockerfile`, Compose files, native six-target release workflow, Cargo SPDX SBOM, `SHA256SUMS`, signed GitHub build provenance, `cargo-binstall` metadata, Homebrew formula, and GitHub setup action (see [Releases](releases.md)).
6. **Repository hosting:** Enable private vulnerability reporting, protect `main` with required checks, and protect release tags.
