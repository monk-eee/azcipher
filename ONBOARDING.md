# Onboarding to Azcipher

## What to read first

1. Read the [project overview](README.md) for current status, ports, the localhost SDK challenge caveat, and the test-tool security warning.
2. Read the [product specification](docs/specs/azcipher.md) to understand the `v0.1.0`–`v0.4.0` scope, SQLite schema, cryptography choices, seeding format, and non-goals.
3. Browse the [ADR index](docs/adr.d/README.md) for the initial bounded decisions and their verification criteria. Every initial ADR is **Proposed** until reviewed implementation merges.
4. Read [Contributing](CONTRIBUTING.md) and the [engineering rules](AGENTS.md) before opening an issue or pull request.

## The mental model

Azcipher is a local Azure Key Vault data-plane emulator built on [Azuniverse](https://github.com/monk-eee/azuniverse):

- **Azuniverse owns platform infrastructure:** CLI scaffolding, admin port (`10021`), shared test clock, fault injection, local CA and TLS leaf issuance, managed-identity/JWKS token helpers, SQLite writer/read-pool plumbing (`azuniverse-store`), event publishing, and recording sanitization (`azuniverse-testkit`).
- **Azcipher owns Key Vault semantics only:** `api-version` routing (`2025-07-01`, `7.4`, `7.5`, `7.6`), host-based multi-vault addressing (`https://<name>.vault.localhost:10020`), Key Vault JSON error contracts, Secrets/Keys/Certificates lifecycles, soft delete and scheduled purge driven by the shared clock, managed backing keys/secrets for certificates, SKU and `key_ops` enforcement, and optional `--authz roles`.

### Key Vault quirks to keep in mind from day one

- **Bearer challenge resource check:** Official Key Vault SDKs send an unauthenticated probe, receive `401 WWW-Authenticate`, and check that `resource` matches the vault host domain. On `localhost`, clients must disable challenge resource verification unless using the optional hosts-file setup. See [ADR-0003](docs/adr.d/0003-key-vault-auth-and-challenge-verification.md).
- **Soft delete is always on:** Deleting a secret, key, or certificate moves all versions into `deleted_objects` until recovered or purged (and `--purge-protection` returns `403` until `scheduled_purge_at` passes on the shared clock).
- **Certificates create managed backing objects:** Creating or importing a certificate also creates a `managed` backing key and secret with the same name and version that cannot be modified or deleted directly.
- **Nondeterministic signatures:** RSA-PSS and ECDSA signatures vary per call, so recordings and tests check format/length and cryptographically verify signatures with the public key rather than comparing raw bytes.
- **No Managed HSM in `v0.x`:** Symmetric `oct`/`oct-HSM` keys, AES-GCM/AES-KW, and Ed25519 are intentionally out of scope for `v0.x`.

## Planned workspace layout

No Rust workspace is committed yet; the specification defines five crates once Azuniverse `v0.2.0` is ready:

| Planned crate | Responsibility |
| --- | --- |
| `azcipher-wire` | Key Vault DTOs, error codes, paging tokens, `api-version` routing |
| `azcipher-crypto` | Key generation and crypto operations (`RSA`, `RSA-HSM`, `EC`, `EC-HSM`, `/rng`); no HTTP |
| `azcipher-cert` | Certificate policy, CSR, self-signed issuance, merge, PFX/PEM handling |
| `azcipher-store` | `VaultStore` trait and SQLite persistence over `azuniverse-store` |
| `azcipher-server` | `arty` entrypoint, `routerama` + `fundle` router and handlers, `azcipher.toml` seed schema, CLI, and `main` |

## Current repository layout

| Path | What lives here today |
| --- | --- |
| [docs/specs/azcipher.md](docs/specs/azcipher.md) | Authoritative `v0.1.0`–`v0.4.0` product and architecture specification |
| [docs/adr.d/](docs/adr.d/README.md) | Indexed architecture decision records and ADR template |
| [docs/conventions.md](docs/conventions.md) | Record of conventions adopted from Azuifer and Azuniverse |
| [docs/compatibility/](docs/compatibility/azure-contracts.md) | Azure recording rules and [wire-discrepancies.json](docs/compatibility/wire-discrepancies.json) |
| [specs/versions.json](specs/versions.json) | Data-driven Key Vault `api-version` admission policy |
| [specs/conformance/](specs/conformance/) | Per-domain operation manifests (`secrets.json`, `keys.json`, `certificates.json`) |
| [scripts/](scripts/) | Portable stdlib Python audits and unit tests |
| [.github/](.github/governor.md) | Governor rules, PR template, Dependabot config, and CI workflows |

## First contribution

1. Run the current portable audit suite in an isolated Python 3.10+ environment (see [Contributing](CONTRIBUTING.md#validation)). No Azure account or Rust toolchain is needed for documentation and evidence checks.
2. Before writing `v0.1.0` server code, review the three pre-implementation spikes in [docs/specs/azcipher.md](docs/specs/azcipher.md) and [ADR-0003](docs/adr.d/0003-key-vault-auth-and-challenge-verification.md) / [ADR-0004](docs/adr.d/0004-crypto-supply-chain-and-unencrypted-local-storage.md):
   - Managed-identity token acquisition across .NET, Python, JavaScript, Java, and Go SDKs.
   - Exact per-SDK challenge-verification setting names.
   - `aws-lc-rs` cross-compilation across Linux, macOS, and Windows release targets.
3. Keep all fixtures, examples, and tests synthetic and offline; never commit real secrets, private keys, tokens, or subscription/vault identifiers.
