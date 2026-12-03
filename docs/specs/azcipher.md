# Azcipher — Product & Architecture Specification (`v0.1.0` – `v0.4.0`)

- **Repository:** `monk-eee/azcipher`
- **License:** `MIT OR Apache-2.0`
- **Mascot:** Electric eel holding a cube with a keyhole ([assets/azcipher_logo.jpg](../../assets/azcipher_logo.jpg))
- **Status:** Draft v2 (revises v1: built on Azuniverse, corrected SDK/auth claims, current API version, crypto supply-chain fix)
- **Goal:** A fast, single-binary Rust emulator of the Azure Key Vault data plane (Secrets, Keys, Certificates) for local development and CI, verified against recordings of real Azure.

> Personal open-source project. Not affiliated with, endorsed by, or supported by Microsoft. **Never put real secrets or production keys into Azcipher.** It is a test tool: keys are stored unencrypted on disk and the crypto is not hardened against side channels.

---

## 1. Why build it

| Existing option | Strength | Gap Azcipher fills |
| --- | --- | --- |
| James Gould's `azure-keyvault-emulator` (.NET, ~310 stars) | Aspire/TestContainers integration | Docker/.NET runtime; narrower API coverage |
| Lowkey Vault (Java, ~108 stars) | Broad coverage, current API version | JVM startup and memory; Docker-first |
| Mocking `SecretClient` in tests | No infrastructure | Doesn't test the real wire, auth or paging |

**Azcipher's position:** native binary, under 100 ms startup, real wire fidelity backed by recordings, shared test clock and identity with Azuifer, and the Storage ↔ Key Vault scenarios (customer-managed keys, client-side encryption) nobody else covers.

---

## 2. Design principles

1. **Built on Azuniverse.** CLI, admin port, clock, faults, seeding, TLS, identity, recordings and UI come from `azuniverse-*` crates. Azcipher contains only Key Vault logic.
2. **Honest compatibility claims.** The conformance table lists what is verified against real Azure, what is emulated without verification, and what is unsupported.
3. **No SDK patching, minimal SDK settings.** Azcipher works with official SDKs. The one required client setting on `localhost` (§4.2) is documented per language, not hidden.
4. **Deterministic CI.** In-memory mode, seeding, test clock, seeded fault injection.
5. **Opt-in integrations.** Azuifer can use Azcipher keys, but neither product needs the other.

---

## 3. CLI and runtime

```sh
# Fast CI: in-memory, generated TLS, any well-formed token accepted
azcipher serve --in-memory --tls-generate

# Persistent with seed data
azcipher serve --location ./data --seed ./azcipher.toml --tls-generate

# Standard Azuniverse commands
azcipher status
azcipher doctor
azcipher reset --yes
azcipher conformance export --format markdown
azcipher env --shell bash      # prints vault URL, CA path, identity variables
```

### Ports (Azuniverse port registry)

| Port | Purpose |
| --- | --- |
| `10020` | Key Vault data plane, HTTPS (`https://127.0.0.1:10020`) |
| `10021` | Admin: `/healthz`, `/readyz`, `/status`, `/metrics`, `/ui` |

### Flags

Shared Azuniverse flags (`--bind`, `--port`, `--admin-port`, `--in-memory`, `--location`, `--seed`, `--test-clock`, `--fault-injection`, `--fault-seed`, `--tls-*`, `--auth off|basic|jwks`) plus:

| Flag | Default | Meaning |
| --- | --- | --- |
| `--sku standard|premium` | `premium` | `standard` rejects `-HSM` key types, like a real Standard vault |
| `--soft-delete-days <7-90>` | `90` | Retention before scheduled purge (soft delete is always on, as in Azure) |
| `--purge-protection` | off | When on, purge returns `403` until retention ends |
| `--authz off|roles` | `off` | Optional minimal RBAC (§4.4) |
| `--vault <name>` (repeatable) | `default` | Named vaults, addressed by host (§4.5) |
| `--insecure-http` | off | Plain HTTP. Most SDKs will refuse it; for curl/debugging only |

---

## 4. Authentication, TLS and addressing

### 4.1 TLS

`--tls-generate` uses the Azuniverse local CA to issue a leaf certificate with SANs `localhost`, `127.0.0.1`, `::1`, `*.vault.localhost`. Startup prints the CA path; `azuniverse ca export` produces PEM/PFX for trust stores (`SSL_CERT_FILE`, `REQUESTS_CA_BUNDLE`, `NODE_EXTRA_CA_CERTS`, Java `keytool`, .NET/OS store).

### 4.2 Bearer challenge — what SDKs actually require

1. SDK sends a request without a token.
2. Azcipher returns `401` with `WWW-Authenticate: Bearer authorization="<authority>/<tenant>", resource="https://vault.azure.net"`.
3. SDK gets a token for that resource and retries.

**Correction from v1:** current SDKs check that the challenge `resource` matches the vault's host domain. A vault at `localhost` does not match `vault.azure.net`, so **clients must turn off challenge resource verification**:

| SDK | Setting |
| --- | --- |
| .NET | `new SecretClientOptions { DisableChallengeResourceVerification = true }` |
| Python | `SecretClient(..., verify_challenge_resource=False)` |
| JavaScript | `{ disableChallengeResourceVerification: true }` |
| Java | `.disableChallengeResourceVerification()` on the builder |
| Go | `&azsecrets.ClientOptions{DisableChallengeResourceVerification: true}` |

The same applies to `KeyClient`, `CryptographyClient` and `CertificateClient`. The README states this up front; the conformance suite tests every row. *(Exact option names to be confirmed during v0.1 SDK tests.)*

**Optional "zero-settings" mode (advanced, documented, not default):** map `<name>.vault.azure.net` to `127.0.0.1` in the hosts file, trust the local CA, and run with `--advertise-host <name>.vault.azure.net`. The domain then matches and no SDK setting is needed. Requires admin rights; easy to forget to undo; therefore never the default.

### 4.3 Getting a token without code changes

- `--auth basic` (default): any well-formed JWT is accepted, including a real one from `az login` via `DefaultAzureCredential`. Tokens are never logged or stored.
- With Azuniverse identity: export `IDENTITY_ENDPOINT` / `IDENTITY_HEADER` from `azuniverse env` and `DefaultAzureCredential` gets a locally signed token through its managed-identity path. Use `--auth jwks` to validate those tokens properly.
- **Spike before v0.1 ships:** confirm the managed-identity path works in all five SDKs; publish results in the README.

### 4.4 Optional RBAC (`--authz roles`)

Minimal, explicit, off by default. Roles come from the token `roles` claim or from the seed file (`[[rbac]] oid = "...", roles = [...]`).

| Role | Allowed |
| --- | --- |
| Key Vault Secrets User | Get/list secrets |
| Key Vault Secrets Officer | All secret operations except purge |
| Key Vault Crypto User | Get/list keys; sign, verify, encrypt, decrypt, wrap, unwrap |
| Key Vault Crypto Officer | All key operations except purge |
| Key Vault Certificates Officer | All certificate operations except purge |
| Key Vault Administrator | Everything, including purge |

Denied requests return `403` with `Forbidden` / `ForbiddenByRbac` error shape (exact code from recordings). Access policies are not emulated.

### 4.5 Multiple vaults

Default: a single vault at `https://127.0.0.1:10020`. Named vaults use host-based addressing (`https://<name>.vault.localhost:10020`), matching how Azure identifies a vault by host. All returned IDs (`kid`, `id`, `recoveryId`) use the host the client called.

---

## 5. API scope and versions

- **Target `api-version=2025-07-01`** (the current version Lowkey Vault already supports). Also accept `7.4`, `7.5`, `7.6`.
- Unknown or missing `api-version` returns the same error shape and status as Azure (from recordings).
- Responses follow the requested version's schema where versions differ.

### Error contract

Every error matches Azure's JSON shape `{"error":{"code":"...","message":"...","innererror":{...}}}`, with codes taken from recordings (`SecretNotFound`, `KeyNotFound`, `ObjectIsBeingDeleted`, `Conflict`, `BadParameter`, `Forbidden`, `Unauthorized`, `Throttled`). Messages may differ; codes and statuses may not.

---

## 6. Storage

Uses `azuniverse-store` (SQLite, WAL, writer actor + read pool; `:memory:` for CI).

```sql
CREATE TABLE vault_objects (
    vault        TEXT NOT NULL,
    object_type  TEXT NOT NULL,      -- 'secret' | 'key' | 'certificate'
    name         TEXT NOT NULL,
    version      TEXT NOT NULL,      -- 32-char lowercase hex
    enabled      INTEGER NOT NULL DEFAULT 1,
    not_before   INTEGER,
    expires_at   INTEGER,
    created_at   INTEGER NOT NULL,
    updated_at   INTEGER NOT NULL,
    recovery_level TEXT NOT NULL,    -- e.g. 'Recoverable+Purgeable'
    managed      INTEGER NOT NULL DEFAULT 0,  -- backing secret/key of a certificate
    content_type TEXT,
    tags_json    TEXT NOT NULL DEFAULT '{}',
    attributes_json TEXT NOT NULL DEFAULT '{}',
    payload      BLOB NOT NULL,      -- secret value, private JWK, or cert bundle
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
    vault TEXT NOT NULL, name TEXT NOT NULL,
    status TEXT NOT NULL,            -- 'inProgress' | 'completed' | 'cancelled' | 'failed'
    csr BLOB, policy_json TEXT NOT NULL, created_at INTEGER NOT NULL,
    PRIMARY KEY (vault, name)
);
```

### Semantics

- Every set/create/import makes a new version and makes it current.
- Delete moves the object and all its versions to `deleted_objects`; name reuse returns `409 Conflict` until recover or purge.
- While a delete is in progress Azure briefly returns `ObjectIsBeingDeleted`; Azcipher reproduces this only under `--fault-injection` (otherwise deletes complete immediately).
- Purge after `scheduled_purge_at` happens on read and on a background sweep driven by the shared clock, so `--test-clock` advances purge deterministically.
- Payloads are stored **unencrypted**. This is deliberate and documented (see warning at top).

---

## 7. Cryptography

### 7.1 Key types (Key Vault vaults, not Managed HSM)

| Type | Sizes / curves | SKU |
| --- | --- | --- |
| `RSA` | 2048, 3072, 4096 | standard, premium |
| `RSA-HSM` | 2048, 3072, 4096 | premium only (software-backed in Azcipher) |
| `EC` | P-256, P-384, P-521, P-256K | standard, premium |
| `EC-HSM` | P-256, P-384, P-521, P-256K | premium only |

**Removed from v1:** `oct` / `oct-HSM` symmetric keys and AES-GCM/AES-KW operations are **Managed HSM** features, not Key Vault vault features. Ed25519 is not a Key Vault key type. Both move to a possible future Managed HSM mode (non-goal for v0.x).

### 7.2 Operations

| Operation | Algorithms |
| --- | --- |
| Sign / Verify | `RS256/384/512`, `PS256/384/512`, `ES256/384/512`, `ES256K` |
| Encrypt / Decrypt | `RSA-OAEP`, `RSA-OAEP-256`, `RSA1_5` |
| Wrap / Unwrap | `RSA-OAEP`, `RSA-OAEP-256`, `RSA1_5` |
| Random bytes | `POST /rng` (count 1–128) |

`key_ops` on the key are enforced (`Forbidden` / `BadParameter` per recordings). Disabled, expired or not-yet-valid keys are rejected using the shared clock.

### 7.3 Crate choice (supply-chain fix)

**v1 used the `rsa` crate, which carries advisory RUSTSEC-2023-0071 (Marvin timing attack, no fixed release). `cargo-deny` will fail on it.**

Decision order:

1. **Preferred:** `aws-lc-rs` for RSA keygen, PKCS#1/PSS sign, OAEP and PKCS#1 v1.5 decrypt, ECDSA on P-256/P-384/P-521. Spike: confirm cross-compiles for all release targets (it needs a C toolchain/CMake).
2. **Fallback:** keep `rsa` with a documented, scoped `cargo-deny` exception, justified because Azcipher is a local test tool and not a security boundary.

Other crates: `k256` (P-256K), `p256`/`p384`/`p521` where needed, `rcgen` + `x509-parser` for certificates, `p12` handling for PFX import/export. All pure Rust except the `aws-lc-rs` option.

### 7.4 Nondeterminism

RSA-PSS and ECDSA signatures differ on every call. Recordings never compare them byte-for-byte; the test kit checks length/format and verifies them with the key.

---

## 8. Certificates

- `CreateCertificate`:
  - `Self` issuer: completes synchronously in the emulator (operation status `completed`).
  - `Unknown` issuer: returns a pending operation with a CSR; `MergeCertificate` completes it.
  - Other issuer names (DigiCert, GlobalSign): unsupported, error per recordings.
- Creating or importing a certificate also creates the **managed backing key and secret** with the same name and version, as Azure does. They are marked `managed` and cannot be modified or deleted directly.
- Secret content type follows the policy: `application/x-pkcs12` or `application/x-pem-file`.
- Policy: get/update; lifetime actions stored and reported, auto-renew triggered by the test clock (v0.3 stretch).
- Contacts and issuers APIs: v0.3 stretch.

---

## 9. Seeding (`azcipher.toml`)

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

Seeding is idempotent: re-running with the same file creates no new versions.

---

## 10. Integrations (all opt-in)

| Scenario | How |
| --- | --- |
| Azuifer customer-managed keys | Azuifer configured with an Azcipher key URL; wraps/unwraps over the real Key Vault REST API with a Bearer token |
| Azure Storage client-side encryption | SDK `CryptographyClient` against Azcipher, blobs in Azuifer; end-to-end sample in both repos |
| App Configuration Key Vault references | Future product resolves `keyVaultReference` URIs against Azcipher |
| Events (`SecretNearExpiry`, `SecretNewVersionCreated`, …) | Published through `azuniverse-events` when `--events-endpoint` is set (v0.4) |

---

## 11. Testing and conformance

- **Recordings:** each operation recorded against a real vault in the owner's subscription, sanitised by `azuniverse-testkit` (secret values, private keys, tokens never written).
- **SDK matrix:** .NET, Python, JavaScript, Java, Go; each CI run executes each SDK's basic secret, key and certificate flows against Azcipher.
- **Property tests:** sign→verify, encrypt→decrypt, wrap→unwrap round trips for every algorithm and key size.
- **Fuzzing:** JSON request bodies, JWK import, PFX/PEM import, paging tokens.
- **Conformance table:** `azcipher conformance export` lists each operation as *verified*, *emulated*, or *unsupported*.
- Every new endpoint needs a recording-backed wire test and an SDK test before merge.

---

## 12. Crate layout

| Crate | Responsibility |
| --- | --- |
| `azcipher-wire` | DTOs, error codes, paging tokens, api-version routing |
| `azcipher-crypto` | Key generation and operations, no HTTP |
| `azcipher-cert` | Certificate policy, CSR, issuance, merge, PFX/PEM |
| `azcipher-store` | `VaultStore` trait over `azuniverse-store` |
| `azcipher-server` | Router, handlers, seed schema, `main` |

TLS, auth, clock, admin, faults, seeding plumbing and recordings come from Azuniverse and are **not** reimplemented. Hygiene gates match the Azuifer/Azuniverse repository standard (no unsafe, no `unwrap`/`expect` outside tests; file-size policy updated from the older 800-line cliff to the 1,000–1,999 informational watch band and 2,000-line hard ceiling recorded in [conventions](../conventions.md)).

---

## 13. Roadmap

Prerequisite: Azuniverse `v0.2.0` (TLS, identity, store).

### `v0.1.0` — Secrets

- Spikes complete: managed-identity path, `aws-lc-rs` cross-compile, SDK challenge settings table confirmed.
- Server on Azuniverse with TLS and challenge auth.
- Secrets: set, get (latest/version), update, list, list versions (paged `nextLink`), delete, get/list deleted, recover, purge, backup, restore.
- Seeding, test clock, `api-version` handling, SDK matrix green for secrets.

### `v0.2.0` — Keys

- Create, import, get, update, list, list versions, rotate, get/update rotation policy (stored; rotation driven by test clock), release (unsupported error), delete/recover/purge, backup/restore.
- Sign, verify, encrypt, decrypt, wrap, unwrap, `rng`.
- `--sku`, `key_ops` enforcement.
- Azuifer CMK and client-side encryption samples.

### `v0.3.0` — Certificates

- Create (self-signed, pending CSR), operations get/cancel/delete, import, merge, get, update, list, versions, policy get/update, delete/recover/purge, backup/restore.
- Managed backing key/secret.
- Stretch: contacts, issuers, auto-renew.

### `v0.4.0` — Hardening and packaging

- `--authz roles`, fault injection scenarios, events, UI panels (vault browser with values masked).
- Release artefacts per Azuniverse standard (binaries, SBOM, provenance, GHCR, binstall, Homebrew tap, GitHub setup action).
- Benchmarks vs Lowkey Vault and the .NET emulator (startup, memory, ops/sec).

---

## 14. Non-goals (v0.x)

- Managed HSM (symmetric keys, security domain, AES operations).
- Management plane (ARM vault creation, access policies, private endpoints, network rules).
- Real HSM guarantees, key exportability rules beyond what the API reports, secure key release attestation.
- Being safe for real secrets.

---

## 15. Risks

| Risk | Mitigation |
| --- | --- |
| Users store real secrets | Warning at top of README, startup log line, and `doctor` check when `--location` is on a shared path |
| SDK challenge setting confuses users | Per-language table and copy-paste snippets; `azcipher env` prints them |
| Managed-identity path fails in some SDKs | Spike first; fall back to `basic` auth with any token; document per SDK |
| Crypto dependency advisory | §7.3 decision; `cargo-deny` in CI from day one |
| Competing with established emulators | Lead with speed, Storage integration and recordings, not feature count |
| Outside-activities approval | Confirm coverage before public launch |
