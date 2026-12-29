# Azcipher product and technical specification

**Goal: Azure Key Vault data-plane wire compatibility for Secrets, Keys, and Certificates.** This specification defines the target contract for `v0.1.0` through `v0.4.0`. The [Azure contract guide](../compatibility/azure-contracts.md) tracks implementation and verification; the [ADR index](../adr.d/README.md) records architecture decisions.

> Personal open-source project. Not affiliated with, endorsed by, or supported by Microsoft. **Never put real secrets or production keys into Azcipher.** It is a local test tool: payloads are stored unencrypted on disk and the cryptography is not hardened against side channels.

## 1. Product definition

Azcipher is an open-source Rust implementation of the Azure Key Vault data plane (Secrets, Keys, and Certificates) for local development, CI, integration testing, and compatibility testing.

Applications keep their official Key Vault SDKs and change endpoint configuration (plus the localhost challenge-resource setting documented in Section 9). Azcipher builds on `azuniverse-*` platform crates for CLI plumbing, admin endpoints, shared test clock, fault injection, seeding, local CA/TLS, identity validation, recordings, and events; Azcipher itself contains only Key Vault semantics. Its distribution target is one Rust binary and a non-root Azure Linux OCI image, under `MIT OR Apache-2.0`.

## 2. Positioning relative to existing emulators

`azure-keyvault-emulator` (.NET) provides Aspire and Testcontainers integration on the .NET runtime. Lowkey Vault (Java) provides broad Key Vault API coverage including current API versions on the JVM. Mocking `SecretClient` avoids running a process but skips HTTP wire serialization, authentication challenges, and pagination.

Azcipher's intended differentiation is a native Rust executable without a JVM or .NET runtime dependency, operation-level conformance backed by sanitized recordings of real Azure Key Vault, a shared test clock and local identity with [Azuifer](https://github.com/monk-eee/azuifer), and opt-in Storage + Key Vault workflows (customer-managed keys and Storage client-side encryption). The language choice alone is not a claim about performance or compatibility; startup time, memory, and throughput will be measured with benchmarks once the implementation exists.

## 3. Engineering goals

Implement the Secrets, Keys, and Certificates data-plane surfaces on `azuniverse-*` without reimplementing platform plumbing. Match Azure's request parsing, status codes, JSON error shapes, paging, soft-delete rules, and state transitions, and track every divergence until closed or documented. Support in-memory and persistent modes, deterministic test-clock and fault-injection workflows, local execution on Linux, macOS, and Windows, and a small non-root container image. Keep cross-product integrations strictly opt-in so Azcipher and Azuifer each run independently.

## 4. Compatibility contract

The boundary is the Azure Key Vault REST API as exercised by the .NET, Python, JavaScript, Java, and Go SDKs and raw HTTP clients.

Classify each operation, API version, and authentication mode:

| State | Meaning |
| --- | --- |
| `exact` | Observed behavior matches real Azure Key Vault for the tested contract. |
| `compatible` | Normal clients work with a documented, non-material difference. |
| `known-difference` | Implemented from docs or SDK behavior, or with a documented divergence from the recorded contract. |
| `unsupported` | Recognized but not implemented. The recorded rejection can be JSON (Release Key) or HTML (`POST /rng`). |

Store the canonical matrices under [specs/conformance/](../../specs/conformance/) (`secrets.json`, `keys.json`, `certificates.json`) and render them through `azcipher conformance export`. Never claim parity beyond the recorded evidence.

Pin API version policy in [specs/versions.json](../../specs/versions.json). Target `api-version=2025-07-01` and also accept `7.4`, `7.5`, and `7.6`. Unknown or missing `api-version` values return the same HTTP status and JSON error shape as Azure (from recordings). Responses follow the requested version's schema where versions differ.

Every error matches Azure's JSON shape `{"error":{"code":"...","message":"...","innererror":{...}}}`, with status codes and error codes taken from recordings (`SecretNotFound`, `KeyNotFound`, `ObjectIsBeingDeleted`, `Conflict`, `BadParameter`, `Forbidden`, `Unauthorized`, `Throttled`). Error messages may differ; HTTP statuses and error codes may not.

## 5. Functional scope

### Secrets (`v0.1.0`)

- Set secret, get secret (latest or explicit version), update secret attributes/content type/tags.
- List secrets and list secret versions with paged `nextLink`.
- Soft delete, get deleted secret, list deleted secrets, recover deleted secret, purge deleted secret.
- Backup and restore. The recorded restore returned `200` with secret metadata but no `value`.
- `GET` returned `200` with the stored value for both an enabled expired secret and an enabled secret with a future `nbf`. Disabling the secret instead returned `403` (`SecretDisabled`).

### Keys (`v0.2.0`)

- Create, import, get, update, list, list versions, rotate, get/update rotation policy (stored; rotation driven by the shared test clock), soft delete/recover/purge, backup, and restore.
- Release key (`POST /keys/{key-name}/{key-version}/release`) is a recognized unsupported boundary in `v0.x` and returns the recorded Azure error.
- Cryptographic operations: sign, verify, encrypt, decrypt, wrap key, and unwrap key. `POST /rng` is Managed HSM-only. The [Premium vault recording](../../tests/contracts/cassettes/keys-crypto-ops.json) returned `404` with `Content-Type: text/html`, not a Key Vault JSON error.
- Key types: `RSA` and `RSA-HSM` (`2048`, `3072`, `4096`); `EC` and `EC-HSM` (`P-256`, `P-384`, `P-521`, `P-256K`). `-HSM` types are software-backed in Azcipher and rejected when `--sku standard` is configured.
- Enforce `key_ops`, enabled state, and operation-specific time restrictions using the shared clock. In the [key recording](../../tests/contracts/cassettes/keys-edge-cases.json), getting an expired key returned `200`. Signing returned `403 Forbidden` with `KeyExpired` for the expired key and `KeyNotYetValid` for a key with a future `nbf`.
- Managed HSM symmetric key types (`oct`, `oct-HSM`), AES-GCM/AES-KW operations, and Ed25519 are out of scope for `v0.x`.

### Certificates (`v0.3.0`)

- `CreateCertificate`:
  - `Self` issuer completes synchronously (operation status `completed`).
  - `Unknown` issuer returns a pending operation with a CSR; merging the signed certificate completes it with `201 Created`.
  - Other issuer names (for example DigiCert or GlobalSign) return the recorded unsupported error.
- Pending operation get, cancel (`PATCH`), and delete.
- Import, get, update, list, versions, policy get/update, soft delete/recover/purge, backup, and restore.
- Creating or importing a certificate also creates the managed backing key and secret with the same name and version, marked `managed` so they cannot be modified or deleted directly. Secret content type follows the policy (`application/x-pkcs12` or `application/x-pem-file`).
- Stretch for `v0.3.0`: contacts, issuers, and test-clock-driven auto-renew from lifetime actions.

### Seeding (`azcipher.toml`)

Declarative seeding uses `azuniverse-seed` with a Key Vault schema. Seeding is idempotent: re-running with the same file creates no new versions.

```toml
[vault]
name = "default"
sku = "premium"

[[secrets]]
name = "db-password"
value = "local-only-not-a-real-password"
content_type = "text/plain"
tags = { env = "test" }

[[keys]]
name = "cmk"
kty = "RSA"
size = 3072
ops = ["wrapKey", "unwrapKey"]

[[certificates]]
name = "api-tls"
subject = "CN=api.local"
san_dns = ["api.local"]
validity_months = 12

[[rbac]]
oid = "00000000-0000-0000-0000-000000000001"
roles = ["Key Vault Secrets User"]
```

### Opt-in integrations

| Scenario | Protocol boundary |
| --- | --- |
| Azuifer customer-managed keys | Azuifer configured with an Azcipher key URL wraps and unwraps over the Key Vault REST API with a Bearer token. |
| Azure Storage client-side encryption | SDK `CryptographyClient` talks to Azcipher while blobs live in Azuifer; end-to-end sample in both repositories. |
| App Configuration Key Vault references | Future product resolves `keyVaultReference` URIs against Azcipher over REST. |
| Events (`SecretNearExpiry`, `SecretNewVersionCreated`, …) | Published through `azuniverse-events` when `--events-endpoint` is set (`v0.4.0`). |
| Group role assignments | With `--directory-url`, group memberships come from Azguard over Microsoft Graph `getMemberGroups`. |

## 6. System architecture

```text
Azure Key Vault SDKs / REST clients
                |
    azcipher-server (arty, routerama, fundle, CLI, seeding)
                |
  azuniverse-tls / azuniverse-identity / faults / clock (Oxidizer: tick, fetch, observed, data_privacy)
                |
   azcipher-wire    azcipher-crypto    azcipher-cert
                |
     azcipher-store (VaultStore trait + SQLite)
                |
     azuniverse-store (SQLite WAL writer + read pool)
```

Dependencies point downward. Azcipher builds on [Microsoft Oxidizer](https://github.com/microsoft/oxidizer) and `arty` ([ADR-0006](../adr.d/0006-adopt-microsoft-oxidizer-and-arty-platform.md)): `arty` through `azuniverse-runtime` for startup and spawning, `rallocator` (`default = system`) + `seismograph` (disabled by default) + `observed` + `data_privacy` for allocation/logging/privacy, `tick` + `future_assert` for time and async testing, `fetch` + `seatbelt_http` + `uniflight` for outbound HTTP, `routerama` + `http_extensions` + `fundle` for routing/DI, and `ohno` for CLI/internal errors. Library crates have zero normal dependencies on `tokio`, `axum`, `reqwest`, or `anyhow`.

HTTP transport types (`HeaderMap`, `Request<Body>`, `routerama` resolvers) stay at the `azcipher-server` edge; wire input is parsed and validated once into domain types (`VaultName`, `ObjectName`, `ObjectVersion`, `ApiVersion`, `KeyType`, `KeyCurve`, `KeyOperation`, `RecoveryLevel`, `ContinuationToken`, `VaultHost`).

| Crate | Responsibility |
| --- | --- |
| `azcipher-wire` | Key Vault DTOs, error codes, paging tokens, `api-version` routing. No HTTP server, `tokio`, or SQLite dependencies. |
| `azcipher-crypto` | Key generation and cryptographic operations. No HTTP, `tokio`, or storage dependencies. |
| `azcipher-cert` | Certificate policy, CSR generation, self-signed issuance, merge, PFX/PEM encoding. Depends on `azcipher-crypto` and `azcipher-wire`. |
| `azcipher-store` | `VaultStore` trait and SQLite implementation over `azuniverse-store`. No HTTP or direct `tokio` dependencies. |
| `azcipher-server` | `arty` entrypoint, `routerama` + `fundle` router and handlers, `azcipher.toml` seed schema, CLI, and `main`. |

CLI, admin routes, clock, fault injection, TLS, identity, recording helpers, and UI plumbing come from pinned `azuniverse-*` crates and are not reimplemented in Azcipher. See [ADR-0002](../adr.d/0002-build-on-azuniverse-foundation.md), [ADR-0006](../adr.d/0006-adopt-microsoft-oxidizer-and-arty-platform.md), and [AGENTS.md](../../AGENTS.md).

## 7. Persistence model

Persistence uses `azuniverse-store` (SQLite in WAL mode with a single writer actor and concurrent reader pool, or `:memory:` for CI).

```sql
CREATE TABLE vault_objects (
    vault           TEXT NOT NULL,
    object_type     TEXT NOT NULL,    -- 'secret' | 'key' | 'certificate'
    name            TEXT NOT NULL,
    version         TEXT NOT NULL,    -- 32-char lowercase hex
    enabled         INTEGER NOT NULL DEFAULT 1,
    not_before      INTEGER,
    expires_at      INTEGER,
    created_at      INTEGER NOT NULL,
    updated_at      INTEGER NOT NULL,
    recovery_level  TEXT NOT NULL,    -- e.g. 'Recoverable+Purgeable'
    managed         INTEGER NOT NULL DEFAULT 0,  -- backing secret/key of a certificate
    content_type    TEXT,
    tags_json       TEXT NOT NULL DEFAULT '{}',
    attributes_json TEXT NOT NULL DEFAULT '{}',
    payload         BLOB NOT NULL,    -- secret value, private JWK, or cert bundle
    PRIMARY KEY (vault, object_type, name, version)
);

CREATE TABLE deleted_objects (
    vault              TEXT NOT NULL,
    object_type        TEXT NOT NULL,
    name               TEXT NOT NULL,
    deleted_at         INTEGER NOT NULL,
    scheduled_purge_at INTEGER NOT NULL,
    recovery_id        TEXT NOT NULL,
    snapshot           BLOB NOT NULL,  -- all versions
    PRIMARY KEY (vault, object_type, name)
);

CREATE TABLE cert_operations (
    vault       TEXT NOT NULL,
    name        TEXT NOT NULL,
    status      TEXT NOT NULL,         -- 'inProgress' | 'completed' | 'cancelled' | 'failed'
    csr         BLOB,
    policy_json TEXT NOT NULL,
    created_at  INTEGER NOT NULL,
    PRIMARY KEY (vault, name)
);
```

Semantics:

- Every set, create, or import creates a new version and makes it current.
- Soft delete is always on. Delete moves the object and all versions to `deleted_objects`; reusing the name returns `409 Conflict` until recover or purge.
- `ObjectIsBeingDeleted` is reproduced only under `--fault-injection`; otherwise deletes complete immediately.
- Scheduled purge after `scheduled_purge_at` runs on read and on a background sweep driven by the shared clock so `--test-clock` advances purge deterministically.
- Payloads are stored unencrypted on disk.

## 8. Cryptography and supply chain

### Supported algorithms

| Operation | Algorithms |
| --- | --- |
| Sign / Verify | `RS256`, `RS384`, `RS512`, `PS256`, `PS384`, `PS512`, `ES256`, `ES384`, `ES512`, `ES256K` |
| Encrypt / Decrypt | `RSA-OAEP`, `RSA-OAEP-256`, `RSA1_5` |
| Wrap / Unwrap | `RSA-OAEP`, `RSA-OAEP-256`, `RSA1_5` |

### Crate selection

The pure-Rust `rsa` crate carries advisory `RUSTSEC-2023-0071` (Marvin timing attack, no fixed release), which fails `cargo-deny`. Decision order ([ADR-0004](../adr.d/0004-crypto-supply-chain-and-unencrypted-local-storage.md)):

1. **Selected:** `aws-lc-rs` 1.19 for RSA and EC operations, including native `secp256k1`. The [v0.1.0 release run](https://github.com/monk-eee/azcipher/actions/runs/47941924759) built the locked binary natively for all six release targets and published their archives.
2. **Fallback:** `rsa` only if the cross-compile spike fails, with a superseding ADR and a narrowly scoped advisory ignore in [deny.toml](../../deny.toml).

Certificate issuance and import/export use `rcgen`, `x509-parser`, `pem` and `p12-keystore` over the same crypto backend. Certificates reject `P-256K`.

### Nondeterminism

RSA-PSS and ECDSA signatures vary per call. Recordings and replay tests never compare signature bytes literally; they check format and length and verify the signature against the public key.

## 9. Endpoints, TLS, and authentication

### Ports and addressing

| Port | Purpose |
| --- | --- |
| `10020` | Key Vault data plane over HTTPS (`https://127.0.0.1:10020`) |
| `10021` | Admin listener: `/healthz`, `/readyz`, `/status`, `/metrics`, `/ui`. Refuses requests from other websites. Answers loopback names, private names when not bound to loopback, and `--allow-admin-host` names |

By default Azcipher serves a single vault at `https://127.0.0.1:10020`. Named vaults (`--vault <name>`) use host-based addressing (`https://<name>.vault.localhost:10020`), and returned `id`, `kid`, and `recoveryId` URLs echo the host the client called. All listeners bind to loopback (`127.0.0.1`) by default.

### TLS

`--tls-generate` uses the Azuniverse local CA to issue a leaf certificate with SANs `localhost`, `127.0.0.1`, `::1`, and `*.vault.localhost`. Startup prints the CA path; `azuniverse ca export` writes PEM or PFX for language and OS trust stores (`SSL_CERT_FILE`, `REQUESTS_CA_BUNDLE`, `NODE_EXTRA_CA_CERTS`, Java `keytool`, .NET/OS store).

### Bearer challenge and localhost SDK settings

1. Client sends an unauthenticated request.
2. Azcipher responds `401` with `WWW-Authenticate: Bearer authorization="<authority>/<tenant>", resource="https://vault.azure.net"`.
3. Client acquires a token for that resource and retries.

Current Key Vault SDKs check that the challenge `resource` matches the vault host domain. On `localhost` or `*.vault.localhost`, clients must disable challenge resource verification:

| SDK | Source-verified localhost override |
| --- | --- |
| .NET | `DisableChallengeResourceVerification = true` on `SecretClientOptions`, `KeyClientOptions`, `CryptographyClientOptions`, or `CertificateClientOptions` |
| Python | `verify_challenge_resource=False` as a constructor keyword for `SecretClient`, `KeyClient`, `CryptographyClient`, or `CertificateClient` |
| JavaScript | `{ disableChallengeResourceVerification: true }` as the options argument to `new SecretClient`, `KeyClient`, `CryptographyClient` (remote), or `CertificateClient` |
| Java | `.disableChallengeResourceVerification()` on `SecretClientBuilder`, `KeyClientBuilder`, `CryptographyClientBuilder`, or `CertificateClientBuilder` |
| Go | `DisableChallengeResourceVerification: true` in `azsecrets.ClientOptions`, `azkeys.ClientOptions` (including crypto), or `azcertificates.ClientOptions` |

See [ADR-0003](../adr.d/0003-key-vault-auth-and-challenge-verification.md) for pinned sources. The [five-SDK run](../../tests/sdk/README.md#observed-results) passed all secrets gates and challenge/TLS controls against `--tls-generate`, including Python 3.13+ with strict X.509 verification. JavaScript failed the certificate gate when reading a pending-only name. As an opt-in alternative to the challenge override, hosts-file mode maps `<name>.vault.azure.net` to `127.0.0.1` in the hosts file and starts Azcipher with `--advertise-host <name>.vault.azure.net[:port]`. Requests carrying that `Host` (with any port) reach the vault, returned identifiers echo it, `--tls-generate` adds it to the leaf certificate's SANs, `/status` lists it, and `azcipher doctor --advertise-host <name>` checks that it resolves to loopback. Supplied `--tls-cert`/`--tls-pfx` certificates must already name it.

### Token validation and optional RBAC

- `--auth basic` (default): accepts any structurally well-formed JWT. Use synthetic test tokens, not developer login credentials. Tokens must never be logged or stored.
- `--auth jwks`: verifies locally issued tokens against signing keys. `--managed-identity` exposes an App Service-style endpoint on the admin listener and trusts its issuer. Configure the client with `IDENTITY_ENDPOINT` and `IDENTITY_HEADER`; all five SDKs obtained and used local tokens.
- `--auth off`: disables token validation for local debugging.
- `--authz roles` (off by default, `v0.4.0`): enforces minimal RBAC from token `roles` claims or `[[rbac]]` seed entries and returns `403` (`Forbidden` / `ForbiddenByRbac` per recordings). Access policies are not emulated.
- `--directory-url <url>` with `--directory-client-id <id>` (off by default, needs `--authz roles`): lets an `[[rbac]]` entry name a group. When no direct grant permits an action, Azcipher acquires an app token with client credentials in the caller's `tid` and asks the directory, normally [Azguard](https://github.com/monk-eee/azguard) with `--graph-shim`, for the caller's groups over `POST /v1.0/directoryObjects/{oid}/getMemberGroups` ([ADR-0014](../adr.d/0014-resolve-groups-through-the-shared-directory.md)). The client secret comes from `AZCIPHER_DIRECTORY_CLIENT_SECRET`. The URL must use `https://` unless it is loopback. A lookup that fails never allows: the `403` carries `DecisionReason` `DirectoryTenantUnknown`, `DirectoryCallerUnknown` or `DirectoryUnavailable`. With `--auth basic`, `tid` and `oid` aren't verified, so use `--auth jwks` when the caller's identity matters.

| Role | Allowed operations |
| --- | --- |
| Key Vault Secrets User | Get and list secrets, including `GET /deletedsecrets` |
| Key Vault Secrets Officer | All secret operations, including purge (`secrets/*`) |
| Key Vault Crypto User | Get, list, update, and backup keys; sign, verify, encrypt, decrypt, wrap, unwrap |
| Key Vault Crypto Officer | All key and rotation-policy operations, including purge (`keys/*`, `keyrotationpolicies/*`) |
| Key Vault Certificates Officer | All certificate, issuer, and contact operations, including purge (`certificates/*`, `certificatecas/*`, `certificatecontacts/write`) |
| Key Vault Administrator | All operations, including purge |

## 10. Configuration and CLI

Shared Azuniverse commands:

```sh
azcipher serve --in-memory --tls-generate
azcipher serve --location ./data --seed ./azcipher.toml --tls-generate
azcipher status
azcipher doctor
azcipher reset --yes
azcipher conformance export --format markdown
azcipher env --shell bash
```

Shared Azuniverse flags (`--bind`, `--port`, `--admin-port`, `--in-memory`, `--location`, `--seed`, `--test-clock`, `--fault-injection`, `--fault-seed`, `--tls-*`, `--auth off|basic|jwks`) plus Azcipher flags:

| Flag | Default | Meaning |
| --- | --- | --- |
| `--sku standard\|premium` | `premium` | `standard` rejects `-HSM` key types, including in restored key and certificate backups |
| `--soft-delete-days <7-90>` | `90` | Retention period before scheduled purge |
| `--purge-protection` | off | Purge returns `403` until retention ends |
| `--authz off\|roles` | `off` | Optional RBAC enforcement |
| `--directory-url <url>` | off | Resolve group `[[rbac]]` entries through a Microsoft Graph directory; needs `--authz roles`, `--directory-client-id <id>` and `AZCIPHER_DIRECTORY_CLIENT_SECRET` |
| `--vault <name>` (repeatable) | `default` | Named vaults addressed by host |
| `--advertise-host <host[:port]>` (repeatable) | off | Hosts-file mode: also answer on this DNS name. A first label naming a `--vault` addresses that vault, otherwise the default vault |
| `--insecure-http` | off | Plain HTTP for curl/debugging (refused by most SDKs) |

## 11. Security requirements

Bind loopback by default, keep unencrypted-at-rest warnings visible in [README.md](../../README.md), startup logs, and `azcipher doctor` (flagging shared or world-readable `--location` paths), and never log or persist bearer tokens, secret values, or private keys in diagnostics or cassettes. Enforce `unsafe_code = "forbid"`, deny `clippy::unwrap_used` and `clippy::expect_used` outside tests, bound request sizes and background work, and run `cargo-deny` in CI. Document private reporting in [SECURITY.md](../../SECURITY.md). Direct exposure to untrusted networks is unsupported.

## 12. Testing and conformance

- **Differential recordings:** record each operation against an isolated Key Vault in the owner's subscription and sanitize through `azuniverse-testkit` before writing offline cassettes. Never commit live secret values, private keys, tokens, or vault identifiers.
- **SDK matrix:** run .NET, Python, JavaScript, Java, and Go SDK suites in CI for each implemented domain. SDK tests verify client interoperability; they do not establish live Azure wire parity on their own.
- **Property tests:** round-trip sign→verify, encrypt→decrypt, and wrap→unwrap across every supported algorithm and key size, plus negative `key_ops`, SKU, and clock-expiry checks.
- **Fuzzing:** JSON request bodies, JWK import, PFX/PEM import, and paging tokens.
- **Wire discrepancy ledger:** record divergences between Microsoft Learn docs, official SDKs, and live Azure Key Vault in [docs/compatibility/wire-discrepancies.json](../compatibility/wire-discrepancies.json).

Every new endpoint requires a recording-backed wire test and an SDK test before merge.

## 13. Packaging and distribution (`v0.4.0`)

Release artifacts follow the Azuniverse/Azuifer standard ([docs/releases.md](../releases.md), [ADR-0006](../adr.d/0006-adopt-microsoft-oxidizer-and-arty-platform.md)): six native archives (Linux glibc `x86_64`/`aarch64`, macOS, and Windows on `x86_64` and `aarch64`), a multi-arch non-root Azure Linux 3.0 `base` OCI image on GHCR, Cargo SPDX SBOM, `SHA256SUMS`, signed GitHub build provenance, `cargo-binstall` metadata, a generated Homebrew formula, and a pinned GitHub setup action. Benchmarks compare startup time, RSS, and ops/sec across releases and reference emulators under matching environments.

## 14. Delivery roadmap

Prerequisite: Azuniverse `v0.2.0` (TLS, identity, store).

| Milestone | Scope |
| --- | --- |
| `v0.1.0` — Secrets | Complete pre-implementation spikes (five-SDK managed-identity path, confirmed challenge options, `aws-lc-rs` cross-compile). Server on Azuniverse with TLS and Bearer challenge; full Secrets lifecycle, seeding, test clock, `api-version` handling, and green SDK matrix. |
| `v0.2.0` — Keys | Key lifecycle, rotation policy on the shared clock, recognized unsupported `release` boundary, sign/verify/encrypt/decrypt/wrap/unwrap, `--sku` and `key_ops` enforcement, and Azuifer CMK and client-side encryption samples. |
| `v0.3.0` — Certificates | Self-signed and pending-CSR issuance, operation get/cancel/delete, import, merge, policy, managed backing key/secret, delete/recover/purge/backup/restore. Stretch: contacts, issuers, auto-renew. |
| `v0.4.0` — Hardening and packaging | `--authz roles`, fault-injection scenarios, events, masked vault browser UI panel, release artifacts and provenance, and benchmark suite. |

### Non-goals (`v0.x`)

- Managed HSM (symmetric keys, security domain, AES operations).
- Management plane (ARM vault creation, access policies, private endpoints, network rules).
- Hardware HSM guarantees, key exportability enforcement beyond API reporting, or secure key release attestation.
- Suitability for real secrets or production workloads.

## 15. Open-source governance

Keep the specification, ADRs, conformance manifests, and wire-discrepancy ledger public under `MIT OR Apache-2.0` with DCO sign-off (`git commit --signoff`). Follow the engineering and structural health rules in [AGENTS.md](../../AGENTS.md) and [docs/conventions.md](../conventions.md) (including the `1,000`–`1,999`-line watch band and `2,000`-line hard ceiling). Ordinary unit, protocol, and replay tests run offline without Azure credentials.
