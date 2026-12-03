# Azcipher governor rules

Repository-specific governance invariants loaded by the externally installed
`multi-agent-governor` skill on top of its four core gates. This repository
does not duplicate that core framework. Run governor commands in an isolated
Python environment (`venv` or `uv run`).

CI runs the documentation, wire-ledger, and source-size audits. A `skipped`
result from any extension means evidence auditing did not run — **not a passing
conformance gate**. Inspect individual extension results, merge conflicts,
overlaps, and safety findings rather than relying on a single exit code.

## 1. Conformance honesty

- Never mark an operation `exact` in `specs/conformance/*.json` without
  sanitized, reviewed live Azure Key Vault recordings replayed offline for that
  operation, `api-version`, and auth mode.
- Operations implemented from Microsoft Learn or SDK behavior without live
  recordings stay `known-difference` (or `compatible` only where non-material
  differences are explicitly documented).
- Keep operation names synchronized across `specs/conformance/` (`secrets.json`,
  `keys.json`, `certificates.json`), Rust handlers once implemented, and docs.
- Never compare nondeterministic RSA-PSS or ECDSA signatures byte-for-byte;
  recordings and tests verify format/length and cryptographic validity.

## 2. Docs vs. SDK vs. live-wire discrepancy ledger

- Record concrete disagreements in
  [docs/compatibility/wire-discrepancies.json](../docs/compatibility/wire-discrepancies.json)
  with pinned documentation/SDK HTTPS URLs and scoped live cassette references.
- Allowed categories: `live_vs_docs`, `sdk_vs_docs`, `live_vs_sdk`,
  `docs_inconsistency`, `undocumented_live`.
- Count `entries` only; keep documented matches and unsubstantiated leads in
  `observations`. Do not invent disagreements.
- Validate with `python scripts/audit-wire-discrepancies.py`.

## 3. Azuniverse boundary, crypto hygiene, and structural health

- Keep Azcipher strictly on Key Vault semantics (`azcipher-wire`,
  `azcipher-crypto`, `azcipher-cert`, `azcipher-store`, `azcipher-server`).
  Do not reimplement CLI, admin, clock, faults, TLS, identity, or store
  plumbing owned by `azuniverse-*`.
- Keep HTTP types out of `azcipher-wire`, `azcipher-crypto`, `azcipher-cert`,
  and `azcipher-store`.
- Enforce [ADR-0004](../docs/adr.d/0004-crypto-supply-chain-and-unencrypted-local-storage.md):
  prefer `aws-lc-rs`, require an explicit recorded justification before any
  `cargo-deny` exception, and never commit real secrets, private keys, tokens,
  or vault identifiers into code, fixtures, or cassettes.
- Source-size policy (Gate 4): [scripts/audit-file-size.py](../scripts/audit-file-size.py)
  flags files in `1,000`–`1,999` lines informationally and fails at `>= 2,000`
  lines. Pass `--base origin/main` when available to surface growth in
  already-large files. Apply the rule of three for duplication and schedule
  periodic net-negative-LOC consolidation passes rather than splitting code
  mechanically just below a line count.

## 4. Docs, ADR hygiene, and Git coordination

- Keep ADR numbering consecutive from `0001`, filenames unique, and
  [docs/adr.d/README.md](../docs/adr.d/README.md) statuses synchronized with
  each record. Keep records `Proposed` until reviewed implementation merges;
  supersede rather than silently rewrite accepted decisions.
- Audit broken links, stale feature/release claims, README badges, and
  cross-branch ADR collisions. Do not add badges for nonexistent CI or releases.
- Assign non-overlapping file ownership before parallel work. Every retained
  unmerged branch needs an open PR or explicit disposition; delete merged local
  and remote branches and ephemeral worktrees after merge. On Windows, keep
  worktrees and Cargo caches on drive `D:` via local configuration only.
- Triage Dependabot PRs, open issues, and failed or flaky CI alongside feature
  work.
