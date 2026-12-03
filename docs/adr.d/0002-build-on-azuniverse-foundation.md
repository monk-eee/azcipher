# ADR-0002: Build Azcipher as five Key Vault crates on Azuniverse

- **Status:** Proposed

## Context

Azcipher needs CLI ergonomics, admin endpoints (`/healthz`, `/readyz`, `/status`, `/metrics`, `/ui`), a shared test clock, seeded fault injection, declarative seeding, local CA/TLS issuance, local identity validation, SQLite writer/read-pool persistence, event publishing, and sanitized recording helpers. Reimplementing this platform plumbing inside Azcipher would duplicate Azuifer and diverge on flags, ports, clock offsets, and identity behavior.

## Decision and scope

Build Azcipher on exact version pins of `azuniverse-*` platform crates (prerequisite: Azuniverse `v0.2.0` for TLS, identity, and SQLite store) and structure Azcipher itself into five Key Vault-only crates with downward-only dependencies:

1. `azcipher-wire` — Key Vault DTOs, error codes, paging tokens, and `api-version` routing (`2025-07-01`, `7.4`, `7.5`, `7.6` per [specs/versions.json](../../specs/versions.json)). No HTTP server or SQLite dependencies.
2. `azcipher-crypto` — Key generation and cryptographic operations (`RSA`, `RSA-HSM`, `EC`, `EC-HSM`, `/rng`). No HTTP or storage dependencies.
3. `azcipher-cert` — Certificate policy, CSR generation, self-signed issuance, merge, and PFX/PEM handling. Depends on `azcipher-crypto` and `azcipher-wire`, not HTTP.
4. `azcipher-store` — `VaultStore` trait and SQLite implementation (`vault_objects`, `deleted_objects`, `cert_operations`) over `azuniverse-store`. No HTTP dependencies.
5. `azcipher-server` — Axum HTTP router, Key Vault handlers, `azcipher.toml` seed schema, CLI flags, and `main` on ports `10020` (Key Vault HTTPS) and `10021` (admin).

Cross-product integrations (Azuifer customer-managed keys, Storage client-side encryption, App Configuration Key Vault references) remain strictly opt-in over real Key Vault REST APIs. Azcipher never depends on Azuifer crates.

## Alternatives and consequences

- **Single monolithic crate with custom TLS/clock/store plumbing:** Rejected because it duplicates Azuniverse, makes cross-product shared clock and managed-identity scenarios brittle, and mixes HTTP types with pure cryptographic and certificate code.
- **Embed Key Vault inside Azuniverse or Azuifer:** Rejected because each Azure service emulator must remain independently runnable, versioned, and scoped to its own protocol.

Consequence: Azcipher `v0.1.0` implementation is gated on Azuniverse `v0.2.0` delivering TLS, identity, and `azuniverse-store`.

## Verification criteria

- Once the workspace lands, `cargo metadata --locked --no-deps --format-version 1` confirms the five crates and verifies that `azcipher-wire`, `azcipher-crypto`, `azcipher-cert`, and `azcipher-store` have zero dependency edges on `axum` or `azcipher-server`, and zero workspace dependencies on `azuifer`.
- `azcipher-server` starts with `--in-memory --tls-generate` on ports `10020`/`10021`, exposes `/healthz` and `/readyz` through Azuniverse, and passes the reusable Rust CI gate ([.github/workflows/rust.yml](../../.github/workflows/rust.yml)).
