# Working on Azcipher

> **Azcipher should contain the minimum amount of code necessary to express Azure Key Vault data-plane semantics correctly.**
>
> Build on Azuniverse for platform plumbing and keep Azcipher focused strictly on Key Vault wire, crypto, certificate, and vault-storage semantics. Introduce an abstraction only once its boundary is understood and it removes more complexity than it adds. Every compatibility claim must be backed by testable evidence.

Start with the [specification](docs/specs/azcipher.md), [ADR index](docs/adr.d/README.md), and [convention adoption record](docs/conventions.md). The [locked workspace](Cargo.toml) contains five libraries and the runnable `azcipher` CLI. The [release guide](docs/releases.md) covers the published binaries, container image, Homebrew formula and crates (latest release: [v0.3.0](https://github.com/monk-eee/azcipher/releases/tag/v0.3.0)). Treat the specification and proposed ADRs as targets; use the [manifests](specs/conformance/) for published conformance.

## Before writing

- Search the workspace and the pinned `azuniverse-*` platform crates for existing types, parsers, error mappings, and boundaries. Extend or refactor an existing implementation instead of creating a parallel one. Do not refactor unrelated code.
- Find the decision that covers the change. If the work introduces a new architectural, cryptographic, persistence, security, protocol, or distribution choice, draft a bounded ADR in [docs/adr.d/](docs/adr.d/README.md) with alternatives, trade-offs, and falsifiable verification criteria before writing code. Link relevant records in the pull request.
- Keep pull requests focused and never silently edit sibling repositories (`Azuifer`, `Azuniverse`).

## Reuse and dependency direction

- **Built on Azuniverse, Microsoft Oxidizer, and `arty` ([ADR-0006](docs/adr.d/0006-adopt-microsoft-oxidizer-and-arty-platform.md)).** Using Microsoft Oxidizer crates and the `arty` runtime is non-negotiable. Boot `azcipher-server` on `arty` + `arty_tokio` (accept seam only), spawn tasks and blocking work via `anyspawn`, use `rallocator` (`default = system`), `observed` + `data_privacy` for default-redacting logging and secret containers, `tick` + `future_assert` for time/async testing, `fetch`/`seatbelt_http`/`uniflight` for outbound HTTP, `routerama` + `http_extensions` + `fundle` for routing/DI, and `ohno` (`app-err`) for CLI/internal errors. Do not add `axum`, `reqwest`, or `anyhow` to production dependencies, and keep zero direct `tokio` normal dependencies inside library crates. CLI plumbing, admin endpoints (`/healthz`, `/readyz`, `/status`, `/metrics`, `/ui`), shared test clock, fault injection, seeding framework, local CA/TLS, identity validation, recordings, and events come from `azuniverse-*` crates pinned to exact versions. Do not reimplement platform plumbing inside Azcipher.
- **Workspace boundaries:**
  - `azcipher-wire` — Key Vault DTOs, error codes, paging tokens and `api-version` policy; Oxidizer `data_privacy` and `ohno`. No HTTP server framework, `tokio`, or SQLite dependencies.
  - `azcipher-crypto` — RSA/EC key generation, JWK import/export, pre-hashed and X.509 message signing, RSA encryption/wrapping, SHA-1 thumbprints and policy checks. Use `aws-lc-rs` 1.19 with `prebuilt-nasm` and native `secp256k1`, not a second EC backend.
  - `azcipher-cert` — Policy preparation, `Self` issuance, `Unknown` CSR and merge, and PFX/PEM import/export over `azcipher-crypto` and `azcipher-wire`. Use `rcgen`, `x509-parser`, `pem` and `p12-keystore`; reject `P-256K` for certificates.
  - `azcipher-store` — `MemoryVaultStore` and `SqliteVaultStore` implement `VaultStore` for atomic managed families, soft delete, `tick`-tested purge sweeps and `AZCB` v1 backup/restore. `serve --location` uses SQLite (`azuniverse-store = "=0.4.0"`); `--in-memory` selects the disposable store.
  - `azcipher-server` — `VaultService<S: VaultStore>` handles the `401` challenge, RBAC authorization and `azcipher.toml` seeding. Keep it independent of the `arty` HTTP/HTTPS and CLI edge ([ADR-0009](docs/adr.d/0009-server-routing-auth-and-replay-harness.md)).
- **Dependencies point down.** Keep HTTP transport types (`HeaderMap`, `Request<Body>`, `routerama` resolvers/extractors) strictly at the `azcipher-server` edge. Parse and validate wire input once at the protocol boundary, then pass validated domain types downward.
- **Start concrete.** Prefer a function, then a module, concrete type, generic type, trait, or macro. Use traits for real substitution boundaries (`VaultStore`, clock, identity validation, crypto backend if needed), not hypothetical mocking. Apply the rule of three with judgment before extracting helpers.
- **Opt-in cross-product integration.** Azuifer CMK, Storage client-side encryption, and future App Configuration references talk to Azcipher over real Key Vault REST APIs. Azcipher must never depend on Azuifer code or require Azuifer to run.

## Types, protocol, and errors

- Use validated domain types instead of passing raw strings across layers: `VaultName`, `ObjectName`, `ObjectVersion`, `ApiVersion`, `KeyType`, `KeyCurve`, `KeyOperation`, `RecoveryLevel`, `ContinuationToken`, and `VaultHost`. Do not weaken types for convenience.
- Preserve structured errors in library crates. Map them at the `azcipher-server` HTTP boundary to Azure Key Vault's JSON shape `{"error":{"code":"...","message":"...","innererror":{...}}}` and recorded HTTP status codes (`SecretNotFound`, `KeyNotFound`, `ObjectIsBeingDeleted`, `Conflict`, `BadParameter`, `Forbidden`, `Unauthorized`, `Throttled`). Use `ohno` (`ohno::AppError`) at CLI/startup/internal seams, never `anyhow` and never as the Key Vault wire error model.
- Never match on error-message text or turn unsupported operations, RBAC denials, SKU rejections, or persistence failures into successful responses.

## Rust, cryptography, and safety

- Use the [pinned toolchain](rust-toolchain.toml) (`1.101.0`), Rust `2024` edition, and the committed [Cargo.lock](Cargo.lock).
- Forbid unsafe code (`unsafe_code = "forbid"`) in every crate. No `unwrap()`, `expect()`, `panic!()`, or `todo!()` on normal request or library paths (tests may use them); deny `clippy::unwrap_used` and `clippy::expect_used` outside tests. Scope and explain any `#[allow(...)]`.
- Bound request bodies, paging limits, and concurrent background work; keep blocking SQLite and CPU-heavy key generation off async executor threads.
- **Crypto supply chain ([ADR-0004](docs/adr.d/0004-crypto-supply-chain-and-unencrypted-local-storage.md)):** Prefer `aws-lc-rs` for RSA and NIST EC operations to avoid `RUSTSEC-2023-0071` in the `rsa` crate. Do not add a `cargo-deny` advisory ignore without completing the cross-compile spike and recording the scoped justification in an ADR and [deny.toml](deny.toml).
- **Local-only test tool boundary:** Bind loopback by default. Never log, persist in cassettes, or print bearer tokens, private keys, or secret values. Keep unencrypted-at-rest storage warnings visible in the README, startup logs, and `azcipher doctor`.
- **File size and structural health:** Source files in `1,000`–`1,999` lines are an informational review band; `2,000` or more lines is a hard failure enforced by [audit-file-size.py](scripts/audit-file-size.py). Report growth in already-large files, split by responsibility rather than manufacturing files right below a threshold, watch for rule-of-three duplication, and periodically consolidate for net-negative LOC.

## Tests and compatibility evidence

The [wire tests](crates/azcipher-wire/tests/cassettes.rs) check DTOs. The [service replay](crates/azcipher-server/tests/cassette_replay.rs) exercises all 17 cassettes (232 exchanges) without a socket; the [loopback replay](crates/azcipher-server/tests/http_replay.rs) drives the same scenarios over HTTPS. Neither automatically graduates an operation. Run the [five official SDK suites](tests/sdk/README.md) against the binary; local builds, syntax checks and synthetic controls do not replace that gate.

| What changes | Required evidence |
| --- | --- |
| Bug | Write a regression test first. Show it fails before the fix and passes after it. |
| Wire primitive or DTO | Unit tests for parsing, `api-version` routing, error serialization, paging tokens, and host-based vault addressing. |
| Crypto or certificate logic | Property/round-trip tests (sign→verify, encrypt→decrypt, wrap→unwrap, CSR→merge, PFX/PEM round trip) across every supported algorithm and key size, plus negative `key_ops`, SKU, and clock-expiry tests. |
| Key Vault operation | Recording-backed wire test covering status, headers, JSON error/body shape, and resulting store state, plus an SDK test across the official matrix (.NET, Python, JavaScript, Java, Go). |
| CLI flag or command | Drive the built binary and verify exit status, persisted state, or wire behavior (not only `--help`). |
| Compatibility claim | Differential recordings against a real Azure Key Vault sanitized via `azuniverse-testkit` (never committing real secret values, private keys, tokens, or vault identifiers). Never compare nondeterministic RSA-PSS/ECDSA signatures byte-for-byte; check format/length and verify with the key. Track docs/SDK/live divergences in [wire-discrepancies.json](docs/compatibility/wire-discrepancies.json). |
| Documentation or audit scripts | Pass [audit-docs.py](scripts/audit-docs.py), [audit-wire-discrepancies.py](scripts/audit-wire-discrepancies.py), [audit-file-size.py](scripts/audit-file-size.py), and `scripts/test_audits.py`. |

Test observable outcomes, not internal call counts. Keep ordinary unit, protocol, and replay tests offline and independent of Azure credentials. Keep wire behavior, [conformance manifests](specs/conformance/), and docs synchronized.

## CI and completion

Run the [Python audits](CONTRIBUTING.md#validation) in an isolated environment (`venv` or `uv run`). The Rust merge gate is:

```sh
cargo fmt --all -- --check
cargo clippy --locked --workspace --all-targets --all-features -- -D warnings
cargo test --locked --workspace --all-features
cargo deny --all-features --locked check
```

Warnings fail the gate. [Repository CI](.github/workflows/ci.yml) calls the [Rust workflow](.github/workflows/rust.yml) on PRs and pushes to `main`. Do not report unrun checks as passed. Inspect your diff for duplication, unnecessary complexity, leaked secrets, and unrelated changes before finishing.

## Audits, governance, and Git hygiene

Repository governance checks are configured in [.github/governor.json](.github/governor.json) and explained in [.github/governor.md](.github/governor.md). Orchestration across parallel worktrees is owned externally by the read-only `multi-agent-governor` skill.

Use focused branches from `main`, conventional commits, and DCO sign-off (`git commit --signoff`). Keep every retained unmerged branch tied to an open PR or explicit disposition; delete merged local/remote branches and ephemeral worktrees after merge without touching uncommitted work. On Windows, place new worktrees and large Cargo build caches on drive `D:` via local configuration (`CARGO_TARGET_DIR` or user config) — never commit machine-local paths into `.cargo/config.toml`. Triage Dependabot PRs, open issues, and failed or flaky CI alongside feature work.
