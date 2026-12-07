# Onboarding to Azcipher

## What to read first

1. Read the [project overview](README.md) for current status, ports, the localhost SDK challenge caveat, and the test-tool security warning.
2. Read the [product specification](docs/specs/azcipher.md) to understand the `v0.1.0`–`v0.4.0` scope, SQLite schema, cryptography choices, seeding format, and non-goals.
3. Browse the [ADR index](docs/adr.d/README.md) for each decision's status and verification criteria.
4. Read [Contributing](CONTRIBUTING.md) and the [engineering rules](AGENTS.md) before opening an issue or pull request.

## The mental model

Azcipher is a local Azure Key Vault data-plane emulator built on [Azuniverse](https://github.com/monk-eee/azuniverse):

- **Azuniverse owns platform infrastructure:** CLI scaffolding, admin port (`10021`), shared test clock, fault injection, local CA and TLS leaf issuance, managed-identity/JWKS token helpers, SQLite writer/read-pool plumbing (`azuniverse-store`), event publishing, and recording sanitization (`azuniverse-testkit`).
- **Azcipher owns Key Vault semantics only:** `api-version` routing (`2025-07-01`, `7.4`, `7.5`, `7.6`), host-based multi-vault addressing (`https://<name>.vault.localhost:10020`), Key Vault JSON error contracts, Secrets/Keys/Certificates lifecycles, soft delete and scheduled purge driven by the shared clock, managed backing keys/secrets for certificates, SKU and `key_ops` enforcement, and optional `--authz roles`.

### Key Vault quirks to keep in mind from day one

Use `GET /ui` on the admin port to browse local vault metadata, or `GET /ui/data.json` for the panel's JSON. Both are read-only and exclude secret values and private keys.

- **Bearer challenge resource check:** Official Key Vault SDKs send an unauthenticated probe, receive `401 WWW-Authenticate`, and check that `resource` matches the vault host domain. On `localhost`, clients must disable challenge resource verification unless using the optional hosts-file setup. See [ADR-0003](docs/adr.d/0003-key-vault-auth-and-challenge-verification.md).
- **Soft delete is always on:** Deleting a secret, key, or certificate moves all versions into `deleted_objects` until recovered or purged (and `--purge-protection` returns `403` until `scheduled_purge_at` passes on the shared clock).
- **Certificates create managed backing objects:** Creating or importing a certificate also creates a `managed` backing key and secret with the same name and version that cannot be modified or deleted directly.
- **Nondeterministic signatures:** RSA-PSS and ECDSA signatures vary per call, so recordings and tests check format/length and cryptographically verify signatures with the public key rather than comparing raw bytes.
- **No Managed HSM in `v0.x`:** Symmetric `oct`/`oct-HSM` keys, AES-GCM/AES-KW, and Ed25519 are intentionally out of scope for `v0.x`.

## Workspace layout

The [locked Cargo workspace](Cargo.toml) contains five libraries and the runnable `azcipher` binary. Follow the [native quick start](README.md#working-locally) or [build with Compose](docs/releases.md#run-locally-with-compose); no release tags or container images have been published. To trace a request, compare [service replay](crates/azcipher-server/tests/cassette_replay.rs) with [loopback HTTPS replay](crates/azcipher-server/tests/http_replay.rs): they exercise the same 17 scrubbed cassettes containing 232 exchanges. The separate [wire tests](crates/azcipher-wire/tests/cassettes.rs) check DTOs.

The [release workflow](docs/releases.md) builds six archives matching the server's `cargo-binstall` metadata and renders a Homebrew formula from the bundle's verified checksums. Installing a tagged archive requires a published release; a preview is not a release.

| Crate | Responsibility |
| --- | --- |
| [azcipher-wire](crates/azcipher-wire/) | DTOs, `api-version` policy, paging tokens and wire errors; Oxidizer `data_privacy` and `ohno` |
| [azcipher-crypto](crates/azcipher-crypto/) | RSA/EC key generation and JWK import/export, pre-hashed and X.509 message signing, RSA encryption/wrapping, SHA-1 thumbprints and policy checks using `aws-lc-rs` 1.19 (`prebuilt-nasm`, native `secp256k1`) |
| [azcipher-cert](crates/azcipher-cert/) | Prepare policy, issue `Self` certificates or `Unknown` CSRs, merge a signed certificate and import/export PFX or PEM. Uses `rcgen`, `x509-parser`, `pem` and `p12-keystore` over the crypto library; rejects `P-256K` certificates |
| [azcipher-store](crates/azcipher-store/) | Memory and SQLite (`SqliteVaultStore` over `azuniverse-store = "=0.1.0"`) implement atomic managed families, soft delete, purge sweeps and `AZCB` v1 backup/restore |
| [azcipher-server](crates/azcipher-server/) | `serve`, `status`, `doctor`, `reset`, `conformance export`, and `env`. The `arty` + `routerama` + `fundle` HTTP/HTTPS edge calls `VaultService<S: VaultStore>`; `serve --location` persists the vault in SQLite |

## Current repository layout

| Path | What lives here today |
| --- | --- |
| [docs/specs/azcipher.md](docs/specs/azcipher.md) | Authoritative `v0.1.0`–`v0.4.0` product and architecture specification |
| [docs/adr.d/](docs/adr.d/README.md) | Indexed architecture decision records and ADR template |
| [docs/conventions.md](docs/conventions.md) | Record of conventions adopted from Azuifer and Azuniverse |
| [docs/compatibility/](docs/compatibility/azure-contracts.md) | Azure recording rules and [wire-discrepancies.json](docs/compatibility/wire-discrepancies.json) |
| [specs/versions.json](specs/versions.json) | Data-driven Key Vault `api-version` admission policy |
| [specs/conformance/](specs/conformance/) | Per-domain operation manifests (`secrets.json`, `keys.json`, `certificates.json`) |
| [SDK matrix and runner instructions](tests/sdk/README.md) | Official [.NET](tests/sdk/dotnet/), [Python](tests/sdk/python/), [JavaScript](tests/sdk/js/), [Java](tests/sdk/java/) and [Go](tests/sdk/go/) suites. The [hosted run](tests/sdk/README.md#observed-results) passed 24 of 25 checks. |
| [scripts/](scripts/) | Portable stdlib Python audits and unit tests |
| [.github/](.github/governor.md) | Governor rules, PR template, Dependabot config, and CI workflows |

## First contribution

1. Run the current portable audit suite in an isolated Python 3.10+ environment (see [Contributing](CONTRIBUTING.md#validation)). No Azure account or Rust toolchain is needed for documentation and evidence checks.
2. For library changes, run the [Rust checks](AGENTS.md#ci-and-completion). For server work, start with the [service and replay design](docs/adr.d/0009-server-routing-auth-and-replay-harness.md) and [SDK challenge settings](docs/adr.d/0003-key-vault-auth-and-challenge-verification.md). See the [release gates](docs/releases.md#release-prerequisites) for what remains before publication.
3. Keep all fixtures, examples, and tests synthetic and offline; never commit real secrets, private keys, tokens, or subscription/vault identifiers.
