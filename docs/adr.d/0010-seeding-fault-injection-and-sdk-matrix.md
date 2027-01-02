# ADR-0010: Seeding, fault injection and the official SDK matrix

- **Status:** Accepted

## Context

A second startup must not replace a fixture's key or invalidate a certificate that a client already trusts. A retry test must be able to reproduce a transient failure without making ordinary deletes transient. Neither test tells us whether an official SDK can trust the local CA, answer a vault challenge and use a local identity. These are separate gates in the [product roadmap](../specs/azcipher.md#14-delivery-roadmap).

## Decision and scope

### Startup seeds create missing entries; they do not reconcile state

Use the platform [seed loader and applier](https://github.com/monk-eee/azuniverse/tree/80f078a3bd4b5922b10143daf77bd7599e92020d/crates/azuniverse-seed). This and the platform links below identify inspected source, not Cargo dependencies: wait for exact published registry pins as required by [ADR-0009](0009-server-routing-auth-and-replay-harness.md). The CLI loads `--seed <path>` with `load_seed_file` and `DEFAULT_MAX_SEED_FILE_BYTES` (16 MiB). Azcipher owns this closed TOML schema, including the [worked example](../specs/azcipher.md#seeding-azciphertoml):

| Table | Required fields | Optional fields and defaults |
| --- | --- | --- |
| `[vault]` (exactly one) | `name`: `VaultName` string | `sku`: `standard` or `premium` (default `premium`); reject a mismatch with the configured vault/SKU |
| `[[secrets]]` | `name`: `ObjectName` string; `value`: string | `content_type`: string (absent); `tags`: string-to-string table (empty) |
| `[[keys]]` | `name`: `ObjectName`; `kty`: `RSA`, `RSA-HSM`, `EC` or `EC-HSM`; exactly one of integer `size` (RSA: 2048, 3072, 4096) or string `curve` (EC: `P-256`, `P-384`, `P-521`, `P-256K`) | `ops`: array of unique Key Vault operation strings, restricted to the key type; omission selects its normal crypto defaults |
| `[[certificates]]` | `name`: `ObjectName`; `subject`: distinguished-name string | `san_dns`: array of DNS strings (empty); `validity_months`: positive integer (12). Issue with `Self` and the certificate library's default key and PFX policy; no import or issuer selection here |
| `[[rbac]]` | `oid`: UUID string; `roles`: nonempty array of unique role names from the [vault role table](../specs/azcipher.md#token-validation-and-optional-rbac) | None; scope is this vault only |

Omitted arrays are empty. Reject unknown fields at every level. Deserialize secret values into the wire crate's `Secret<String>` (`data_privacy::Sensitive`); never serialize the seed for diagnostics. Report a TOML offset or an entry index, field and typed cause, never a source line or rejected value. Use only synthetic fixtures: redacted diagnostics do not encrypt the seed file or the store.

Validate the **whole** file before writing, including name and role validation, SKU restrictions, duplicate identities and collisions with a certificate's backing key or secret. Before readiness, with exclusive startup access, call `apply_all` with a product `SeedApplier` in table order above, preserving array order. Look up by vault, kind and canonical name (vault and OID for RBAC), not by payload hash. Create only if absent. For an existing live entry return `Unchanged` **before** generating material, even if the file now specifies a different value or policy. Never overwrite operator changes. Reject pending, tombstoned or conflicting managed ownership rather than recovering or adopting it. A certificate and its managed versions commit together under [ADR-0007](0007-vault-store-and-backup-format.md). Return `Skipped` for validated RBAC entries when roles are off, not for bad input or unsupported domain entries.

On a store or issuance failure stop at the first failing index, surface `ApplyError` and its completed counts, exit nonzero and do not serve. Earlier committed entries remain; the failed entry leaves no partial family. A corrected restart can finish without repeating successful work. A successful replay of identical input over that state reports `created == 0`, preserves version lists, latest IDs, key material, certificate bytes and grants, and never rotates or reissues.

### Faults change responses, not vault history

`--fault-injection` is off by default and restricted to loopback. `--fault-seed <u64>` selects the [platform fault engine](https://github.com/monk-eee/azuniverse/tree/80f078a3bd4b5922b10143daf77bd7599e92020d/crates/azuniverse-faults)'s RNG, **never** crypto randomness; a seed alone must not enable faults. Register bounded `RuleSpec`s with `Faults::new(seed)` and `add`. After admission and authorization, but before dispatch to a store or crypto operation, call `take_match("keyvault", method, path)` on eligible data requests only. Admin, clock controls, authentication challenges and denials do not consume hits. Scope by method and path prefix; FIFO order, `percent`, and `remaining` determine selection and exhaustion. Reproduction requires the same rules, seed **and evaluation order**; drive requests serially in deterministic tests.

For these two profiles require `delay_ms = 0`, no reset and a response outcome. Map `Outcome::Respond(FaultSpec)` at the HTTP edge to the Key Vault JSON error envelope:

- On a deletion-transition retry, inject `409`, `error.code = Conflict`, `error.innererror.code = ObjectIsBeingDeleted`. Do not write a deleting state. Without injection, reuse of a recoverable name returns the normal `ObjectIsDeletedButRecoverable` conflict.
- On a throttled request, inject `429`, `error.code = Throttled` and `Retry-After` as decimal seconds from the validated `retry_after_secs` rule field. Require that field for this profile. Neither the engine nor the handler sleeps. When the rule expires the next request observes the underlying state.

### One clock for lifecycle decisions

Sample [azuniverse-clock](https://github.com/monk-eee/azuniverse/tree/80f078a3bd4b5922b10143daf77bd7599e92020d/crates/azuniverse-clock) once per command or bounded maintenance pass. Pass `UnixMillis` to the store and whole Unix seconds to crypto policy checks. Normally use `SystemClock`; `--test-clock <ISO8601>` parses an instant with `parse_instant` and starts a shared `TestClock::frozen` there. Advance explicitly and drive due work to completion. Use `TestClock::controlled` with `tick::ClockControl` (`test-util`) when testing running-clock behavior. Domain code and deterministic tests read no wall clock and use no sleeps.

Keep a deleted history until `now >= scheduled_purge_at`; a sweep must recheck in the write before removing it. An expired key can still be fetched, but signing must fail with `403` / `KeyExpired`. For a stored rotation policy, evaluate its next due action on the same clock, committing the new version and advancing the due marker together. Re-evaluating the same instant must not rotate twice. Clock advancement is not a request fault or a seed reapplication.

### Five SDK suites, one loopback service

> **Amended by [ADR-0013](0013-serve-vaults-at-named-local-hosts.md):** no suite sets
> the challenge override in the table below any more. The positive and `tls` rows call
> `https://default.vault.azcipher.localhost:<port>` with SDK defaults and expect
> `resource="https://vault.azcipher.localhost:<port>"`; the `challenge` row calls the
> loopback origin and its recorded `https://vault.azure.net` challenge, which the SDK
> must reject. The trust column still applies. Clients need no challenge override
> ([current guidance](0003-key-vault-auth-and-challenge-verification.md)).

The [SDK suites](../../tests/sdk/) use one locked, official Key Vault + Identity SDK project per language. Start a fresh in-memory vault with loopback HTTPS, an admitted API version and `--auth jwks --managed-identity`. Trust the development **CA**, not a leaf or private key. The options below are [source-verified in ADR-0003](0003-key-vault-auth-and-challenge-verification.md); the trust setup is for isolated test processes, not a global developer-machine change. Keep chain and hostname validation on.

| Directory | Trusted loopback challenge override | Test CA trust |
| --- | --- | --- |
| `dotnet` | `DisableChallengeResourceVerification = true` on each client options object, including remote crypto | The suite loads `SSL_CERT_FILE` into its custom root store |
| `python` | `verify_challenge_resource=False` on each client constructor | `REQUESTS_CA_BUNDLE` points to the PEM CA for the synchronous Requests transport |
| `js` | `{ disableChallengeResourceVerification: true }` in Node client options | Set `NODE_EXTRA_CA_CERTS` to the PEM CA before starting Node |
| `java` | `.disableChallengeResourceVerification()` on each builder | Import the CA using `keytool` into a temporary trust store; set `JAVA_TOOL_OPTIONS` with `-Djavax.net.ssl.trustStore=<path>` for the test JVM |
| `go` | `DisableChallengeResourceVerification: true` on `azsecrets`, `azkeys` and `azcertificates` client options; crypto uses `azkeys.Client` | `SSL_CERT_FILE` points to the PEM CA on Linux; use a test transport with an explicit root pool where OS trust differs |

For **every language**, use a fresh process and explicit system-assigned managed-identity credential, not a default credential chain. Supply only the local `IDENTITY_ENDPOINT` and `IDENTITY_HEADER` identity configuration; exclude competing identity selectors and block external traffic. Assert a `401` Bearer challenge for `https://vault.azure.net`, an App Service token GET (`api-version=2019-08-01`, that `resource`, correct `X-IDENTITY-HEADER`), then an authenticated vault retry accepted against local JWKS. Compare header values in memory only. Use separate fresh clients to prove the default challenge check rejects the mismatch even with a trusted CA, and the override cannot make an untrusted CA work.

| Gate (all five languages, cumulative) | Observable client scenarios |
| --- | --- |
| `v0.1.0` secrets | Challenge and identity checks above; set two versions, get both, page names/versions, delete, recover, backup, purge and restore |
| `v0.2.0` keys | Create/import, fetch, rotate and list distinct versions; remote sign/verify, encrypt/decrypt and wrap/unwrap; reject a disallowed operation |
| `v0.3.0` certificates | Issue `Self`; get `Unknown` CSR and merge a signed chain; import and retrieve managed key/secret with the certificate's version; delete/recover the family |

Record language, resolved package versions, vault API version and scenario results for each gate; do not report an unrun row as green. Fault profiles and role enforcement are hardening targets, not prerequisites claimed complete by the secrets gate.

## Alternatives and consequences

- Replaying unconditional set/create calls is simpler but grows histories and changes key identity. Create-only seeds cannot update fixtures in place; use explicit service operations or a fresh vault instead. Per-entry commits permit restart but deliberately give no whole-file rollback.
- A random middleware error or a wall-clock timer needs less setup but can mask a real denial or race a purge. Ordered rules and an explicitly advanced clock trade realistic scheduling for reproducibility.
- One REST client or five clients with TLS validation disabled would miss language-specific challenge and trust failures. Maintaining five dependency locks costs more. Even five passing suites establish only SDK interoperability, not Azure wire parity.

## Verification criteria

The [replay scenarios](../../crates/azcipher-server/tests/cassette_replay/) exercise memory seeding, clock transitions and fault rules; the [CLI test](../../crates/azcipher-server/tests/cli.rs) reopens a seeded SQLite vault without reseeding. The [five-SDK binary run](../../tests/sdk/README.md#observed-results) passed 24 of 25 checks. JavaScript `v0.3.0` fails on the unrecorded pending-only certificate read; that gap is not waived by accepting this decision. Every row runs against `--tls-generate`, including Python 3.13+ with `VERIFY_X509_STRICT` enabled.

1. Seed a fresh vault, restart on the same store and compare version IDs, public JWK, certificate bytes, backing IDs and RBAC membership. Repeat with a changed value: original state survives. Invalid final input writes nothing; a forced mid-apply store error reports the failing index and prior counts, leaves later entries absent and prevents readiness. Scan diagnostics, including malformed TOML errors, for a synthetic secret sentinel.
2. With a fixed seed replay the same ordered requests twice and compare statuses, inner codes, `Retry-After`, and final histories. A one-hit rule fails the first eligible mutation without writing; retry succeeds once. Repeat with faults off and verify the ordinary lifecycle. Drive retries explicitly with SDK auto-retry disabled in fault assertions.
3. Advance to one millisecond before purge and then to its deadline; verify absence and name reuse only at the latter. Cross the key expiry boundary, compare get vs. sign, and cross a rotation deadline twice (advance then rerun the pass): exactly one new version. Run without delays or real-time polling.
4. Require the cumulative five-language scenarios against the built binary, including both negative TLS/challenge controls. Separately require [ADR-0005](0005-publish-operation-level-conformance.md) sanitized live-Azure differential evidence and [ADR-0009](0009-server-routing-auth-and-replay-harness.md) replay of status, headers, body and resulting state. Neither synthetic faults, DTO tests nor SDK success justify marking an operation `exact`.
