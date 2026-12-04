# ADR-0008: Certificate issuance and managed objects

- **Status:** Accepted

The [certificate tests](../../crates/azcipher-cert/tests/) and [managed-family tests](../../crates/azcipher-store/tests/certificates.rs) exercise the implemented decision. Six-target build evidence and live five-SDK interoperability remain outstanding; acceptance does not graduate a conformance operation.

## Context

Certificate creation has two results: an operation that an SDK polls, and an issued version that owns a key and a secret. The [functional scope](../specs/azcipher.md#5-functional-scope) calls for synchronous local self-signing. The [lifecycle recording](../../tests/contracts/cassettes/certificates-lifecycle.json) nevertheless shows **both** `Self` create requests returning `202`, `inProgress` and a CSR; it is a later pending GET that returns `completed`. Local signing need not simulate network delay to preserve this distinction.

## Decision and scope

`azcipher-cert` transforms validated policy, sampled time and key material into a CSR, an issued bundle, or a typed error. Its only **workspace** dependencies are `azcipher-crypto` (generate/import keys and sign) and `azcipher-wire` (policy, operation and bundle types). No HTTP, `tokio`, SQLite, direct store dependency or external CA client. Use `unsafe_code = "forbid"` and deny `clippy::unwrap_used` / `clippy::expect_used` outside tests. The server offloads CPU work through the platform and submits a prepared result to a single [VaultStore transaction](0007-vault-store-and-backup-format.md).

### Format dependencies

The [workspace](../../Cargo.toml) pins the format layer to exact crates.io versions. Keep key operations behind [ADR-0004](0004-crypto-supply-chain-and-unencrypted-local-storage.md); *pure Rust* describes the format codecs, not the underlying AWS-LC signer.

| Task | Pin and license | Use and limits |
| --- | --- | --- |
| Generate X.509 and PKCS#10 | [`rcgen =0.14.10`](https://crates.io/crates/rcgen/0.14.10), MIT OR Apache-2.0 | Disable defaults (no second `ring` key backend). Adapt the crypto key to [`SigningKey`](https://docs.rs/rcgen/0.14.10/rcgen/trait.SigningKey.html); set validity from policy and the supplied clock. Sign the certificate/CSR encoding, not an already hashed digest a second time. |
| Read DER and PEM | [`x509-parser =0.18.1`](https://crates.io/crates/x509-parser/0.18.1), MIT OR Apache-2.0; [`pem =3.0.6`](https://crates.io/crates/pem/3.0.6), MIT | Parse certificate/CSR DER with no verifier backend; reject unconsumed bytes. Decode labeled PEM blocks, retain chain order and verify the leaf public key against the pending/imported key. Don't mistake successful ASN.1 parsing for signature verification. |
| Import/export PFX | [`p12-keystore =0.4.1`](https://crates.io/crates/p12-keystore/0.4.1), MIT/Apache-2.0 (dual license) | Its [reader and writer](https://docs.rs/p12-keystore/0.4.1/p12_keystore/) handle PKCS#8 keys and X.509 chains. Disable default `pbes1`; use PBES2/AES-256 and a SHA-256 MAC for new exports. Check MAC and key/leaf correspondence before import; reject ambiguous key bags, wrong passwords and unsupported legacy encryption rather than silently dropping a key or trying weaker algorithms. |

These direct licenses are permitted by [deny.toml](../../deny.toml). Exact pins don't certify future lockfiles, all targets or transitive unsafe code. Bound chain count, DER/PFX bytes and password-KDF work **before** expensive decoding. Keep passphrases, private material and managed secret bytes out of errors, traces and cassettes. Respect policy exportability: no private key in a non-exportable certificate's downloadable secret.

### Operation transitions

The statuses and response shapes below are from [lifecycle](../../tests/contracts/cassettes/certificates-lifecycle.json) and [edge cases](../../tests/contracts/cassettes/certificates-edge-cases.json), API `2025-07-01`. The transaction and timing choices describe the proposed emulator.

| Input and prior state | Response and next state |
| --- | --- |
| Create, `issuer.name = Self` | Prepare an initial `inProgress` operation with CSR, self-sign inline, atomically commit the issued family and completed operation. Return the initial operation (`202`, `/pending` ID, issuer and CSR), **not** the bundle or completed response. Subsequent pending GET: `200 completed` with unversioned certificate target; latest GET: `200` with `cer`, `x5t`, `kid`, `sid`. No polling delay or background signing job. |
| Create, `Unknown` | `202 inProgress` with nonempty DER PKCS#10 CSR. Persist policy, reserved version, request identity and matching private key in pending state only. Don't publish the new family until merge; any previously issued version stays current. |
| Merge, live pending request | Decode `x5c`, validate chain encoding and match the leaf SPKI to the CSR key. Recheck request identity and cancellation under the write lock; publish the family and mark completed together. Return `201 Created` with certificate bundle. A stale completion must never publish over a deleted or replaced request. Merge against the already completed object in the probe: `409 Conflict`, `A pending object is already complete.` |
| Cancel and delete pending | `PATCH` with `cancellation_requested: true` returns `200`, still `inProgress`, with the flag set; it is not proof of terminal `cancelled`. Locally prevent publication after that flag commits. `DELETE /pending` returns `200` with the removed operation, not `204`; discard pending-only material, never delete an issued version. GET with no pending record: `404 PendingCertificateNotFound`. |
| Import | Validate PFX or PEM before starting a write; publish the family without waiting for merge. Recorded PFX import: `200` with bundle. Corrupt PFX: `400 BadParameter`, `The specified PKCS#12 X.509 certificate content can not be read. Please check if certificate is in valid PKCS#12 format.` No partial version. |
| Missing or unconfigured issuer | Named but unconfigured `DigiCert`: `400 BadParameter`, `Issuer DigiCert as specified in policy was not found`. **Omitted** issuer in `create_cert_missing_issuer`: `202` with operation-shaped keys, no observed error code (the recorder labeled its projection `kind: error`). Keep an accepted pending request; the cassette does not establish a default issuer, final status or completion time. GET of a missing issuer resource is different: `404 CertificateIssuerNotFound` in [contacts and issuers](../../tests/contracts/cassettes/certificates-contacts-and-issuers.json). Issuer configuration is not an integration with a real CA. |

Missing certificate or policy GET returns `404 CertificateNotFound`, not `PendingCertificateNotFound`. A create over a deleted certificate returns `409 Conflict / ObjectIsDeletedButRecoverable`, not a new operation. These checks belong before publication, not after successful signing.

### Managed family

Publish exactly one certificate, key and secret version for an issuance, merge or import. All share `(vault, name, version)`; the certificate's `kid` and `sid` address those versions. Mark both backing objects `managed: true`. The key GET exposes public material; the secret GET exposes the bundle with `contentType` from policy: `application/x-pkcs12` or `application/x-pem-file`. Set ownership explicitly rather than inferring it from a name match. Never adopt an unrelated same-named object.

Enforce ownership in the store write, regardless of entry point. Direct secret set/update/delete returns `403 Forbidden` with `innererror.code = SecretManagedByKeyVault`; key create/update/delete returns `403 Forbidden / KeyManagedByKeyVault`. Reject equivalent overwrite paths (including key import) as an ownership rule, not a separately recorded probe. Rejected calls must leave payloads, tags and current pointers unchanged.

The [certificate deletion/backup recording](../../tests/contracts/cassettes/certificates-soft-delete-and-backup.json) observes the certificate endpoints, not a transaction log. Our stronger invariant: delete/recover/purge move all family versions and their ownership together; backup reads one snapshot; restore checks collisions on all three names before writing. There is never a visible certificate pointing to a missing backing version, an orphaned writable key/secret, or a pending task that can resurrect a purged family. Vault-wide contacts and issuer records are unaffected.

## Alternatives and consequences

Returning a completed operation from create would be simpler but contradicts both `Self` recordings. A timer or external issuer queue buys no observable benefit for local self-signing. Three independent writes would expose broken `kid`/`sid` links on failure. Building PKCS#12 directly from ASN.1 primitives would make Azcipher responsible for password derivation, bag association and MAC handling. OpenSSL bindings would add a native format dependency; the selected Rust codecs trade legacy PFX coverage for a smaller enabled algorithm set. Unsupported formats need negative tests, not compatibility claims.

## Verification criteria

1. Replay both `Self` encodings and the `Unknown` create/merge flow. Assert initial and polled shapes separately, validate CSR signatures and self-signatures with the public key, and check subject/SAN, validity and leaf SPKI. Use a frozen clock; compare signature validity, not nondeterministic signature bytes.
2. Round-trip synthetic multi-certificate chains through PFX and PEM for every supported key type/size/curve; use an independent reader for exports. Test incorrect passwords, corrupt MACs, oversized inputs/KDF counts, mismatched keys, disabled/expired keys, non-exportability and Standard SKU restrictions. No failed import or merge may advance the current version.
3. Race cancellation/deletion/replacement with merge. Verify no stale completion and all managed guard errors against the recordings. Across create, import, delete, recover, purge and restore, check matching versions, ownership, content type and usable key material after restart; inject a write failure and check that none of the three changed.
4. Before release, compile the chosen feature set under the workspace lints on all six [release targets](0006-adopt-microsoft-oxidizer-and-arty-platform.md); inspect normal dependency edges and run `cargo deny --all-features --locked check` on the **implemented** graph. No license/advisory exception, second signing backend or git source. Gate operation-level claims on sanitized replay and the official SDK matrix; this ADR alone changes no supported operation.
