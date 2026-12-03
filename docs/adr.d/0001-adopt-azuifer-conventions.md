# ADR-0001: Adopt Azuifer and Azuniverse repository conventions

- **Status:** Proposed

## Context

Azcipher is part of the `az*` emulator family alongside [Azuifer](https://github.com/monk-eee/azuifer) and [Azuniverse](https://github.com/monk-eee/azuniverse). Contributors and automated agents move between these repositories frequently and need consistent engineering standards, ADR hygiene, evidence-backed compatibility claims, supply-chain gates, and portable CI checks from the start.

## Decision and scope

Adopt Azuifer's repository foundation model (inspected at commit `1cfb1c0368d561f20471798c17501e96d94a3efc`) harmonized with Azuniverse's updates, as tracked in [docs/conventions.md](../conventions.md):

- Dual license (`MIT OR Apache-2.0`), DCO sign-off (`git commit --signoff`), conventional commits, private security/conduct reporting, and Keep a Changelog format.
- ADR-first workflow under `docs/adr.d/` with consecutive numbering, explicit `Status`, and falsifiable verification criteria.
- Pinned Rust `2024` toolchain (`1.100.0`), `unsafe_code = "forbid"`, no `unwrap`/`expect`/`panic!`/`todo!` outside tests, and `cargo-deny` public-source and license enforcement.
- Gate 4 source-size policy: `1,000`–`1,999` lines informational watch band, `>= 2,000` lines hard failure, and large-file growth reporting via [scripts/audit-file-size.py](../../scripts/audit-file-size.py), superseding Azuifer's older 800-line cliff.
- Portable stdlib-only Python audits running in isolated environments (`venv`/`uv run`) and cross-platform CI with SHA-pinned GitHub Actions and read-only default permissions.
- No premature placeholder Cargo crates, committed machine-local target paths, or unverified CI/release badges.

## Alternatives and consequences

- **Copy Azuifer wholesale (including Storage manifests, 800-line cliff, and machine-local `.cargo/config.toml`):** Rejected because it introduces Storage-specific artifacts, breaks non-Windows checkouts, and encourages mechanical file splitting just under 800 lines.
- **Defer governance and audits until `v0.1.0` code merges:** Rejected because undocumented design assumptions, unindexed ADRs, and unverified compatibility claims accumulate quickly during initial scaffolding.

## Verification criteria

- `python scripts/audit-docs.py`, `python scripts/audit-wire-discrepancies.py`, `python scripts/audit-file-size.py`, and `python -m unittest discover -s scripts -p "test_*.py"` all exit `0` locally and in [.github/workflows/ci.yml](../../.github/workflows/ci.yml) on Linux, macOS, and Windows.
- Every root entry doc, ADR, manifest, and workflow link resolves with exact letter case and makes no claim of implemented Rust endpoints or published releases.
