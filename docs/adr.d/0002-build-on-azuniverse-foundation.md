# ADR-0002: Build Azcipher as five Key Vault crates on Azuniverse

- **Status:** Accepted

> **Note (v0.3.0):** the workspace now pins nine platform crates, the eight below plus
> `azuniverse-http`, to `=0.4.0`. The `=0.2.0` pin in the verification criteria records
> the state when this decision was accepted.

## Context

Azcipher needs CLI ergonomics, admin endpoints (`/healthz`, `/readyz`, `/status`, `/metrics`, `/ui`), a shared test clock, seeded fault injection, declarative seeding, local CA/TLS issuance, local identity validation, SQLite writer/read-pool persistence, event publishing, and sanitized recording helpers. Reimplementing this platform plumbing inside Azcipher would duplicate Azuifer and diverge on flags, ports, clock offsets, and identity behavior.

## Decision and scope

Build Azcipher on exact version pins of `azuniverse-*` platform crates and structure Azcipher itself into five Key Vault-only crates with downward-only dependencies:

1. `azcipher-wire` — Key Vault DTOs, error codes, paging tokens, and `api-version` routing (`2025-07-01`, `7.4`, `7.5`, `7.6` per [specs/versions.json](../../specs/versions.json)). No HTTP server or SQLite dependencies.
2. `azcipher-crypto` — Key generation and cryptographic operations (`RSA`, `RSA-HSM`, `EC`, `EC-HSM`). The server rejects the Managed HSM-only `/rng` route. No HTTP or storage dependencies.
3. `azcipher-cert` — Certificate policy, CSR generation, self-signed issuance, merge, and PFX/PEM handling. Depends on `azcipher-crypto` and `azcipher-wire`, not HTTP.
4. `azcipher-store` — `VaultStore` trait and SQLite implementation (`vault_objects`, `deleted_objects`, `cert_operations`) over `azuniverse-store`. No HTTP dependencies.
5. `azcipher-server` — `arty` and `routerama` HTTP edge, Key Vault handlers, `azcipher.toml` seed schema, CLI flags, and `main` on ports `10020` (Key Vault HTTPS) and `10021` (admin).

Cross-product integrations (Azuifer customer-managed keys, Storage client-side encryption, App Configuration Key Vault references) remain strictly opt-in over real Key Vault REST APIs. Azcipher never depends on Azuifer crates.

Azcipher serves its read-only vault browser (`GET /ui`) and masked metadata (`GET /ui/data.json`) directly on `AdminPlane` with `routerama` and `arty`. Neither response includes secret values or private keys. `azuniverse-ui = "=0.1.0"` requires `axum 0.8` and returns an `axum` router; mounting it would introduce a second HTTP framework contrary to [ADR-0006](0006-adopt-microsoft-oxidizer-and-arty-platform.md).

## Alternatives and consequences

- **Single monolithic crate with custom TLS/clock/store plumbing:** Rejected because it duplicates Azuniverse, makes cross-product shared clock and managed-identity scenarios brittle, and mixes HTTP types with pure cryptographic and certificate code.
- **Embed Key Vault inside Azuniverse or Azuifer:** Rejected because each Azure service emulator must remain independently runnable, versioned, and scoped to its own protocol.

Consequence: Azcipher `v0.1.0` implementation is gated on Azuniverse `v0.2.0` delivering TLS, identity, and `azuniverse-store`.

## Verification criteria

- The [workspace](../../Cargo.toml) pins the platform clock, discovery, faults, seed, store, identity, TLS and runtime to `=0.2.0`. Check the five crates and downward dependency edges with `cargo metadata --locked --no-deps --format-version 1`. The [binary tests](../../crates/azcipher-server/tests/cli.rs) drive both generated TLS and SQLite restart.
- `azcipher-server` starts with `--in-memory --tls-generate` on ports `10020`/`10021`, exposes `/healthz` and `/readyz` through Azuniverse, and passes the reusable Rust CI gate ([.github/workflows/rust.yml](../../.github/workflows/rust.yml)).
