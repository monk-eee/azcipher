# ADR-0009: Server routing, authorization and cassette replay

- **Status:** Accepted

## Context

The [wire tests](../../crates/azcipher-wire/tests/cassettes.rs) read recorded response projections. The [service](../../crates/azcipher-server/tests/cassette_replay.rs) and [HTTPS](../../crates/azcipher-server/tests/http_replay.rs) replay drivers exercise admission, authorization and mutation against the same 17 cassettes; the HTTPS driver also exercises serialization. The [manifests](../../specs/conformance/) count domain exchanges once, not once per driver.

## Decision and scope

### One service for the CLI, HTTP and tests

In `azcipher-server`, `VaultService<S: VaultStore>` owns Key Vault decisions for all 55 operations, including explicit unsupported outcomes. Supply the vault host, requested version, operation inputs, authentication outcome, vault-scoped roles and sampled time as data. Return a protocol outcome (status, typed body or error, and response metadata such as a challenge), not a framework response. The service uses no sockets, HTTP framework types, CLI parser or wall clock.

Use `azcipher-wire` for DTOs, `api-version` admission and structured errors. Admit `2025-07-01`, `7.4`, `7.5` and `7.6`; reject missing, malformed or unknown versions with the recorded `400 BadParameter`. Delegate key operations to `azcipher-crypto`, policy/issuance/merge to `azcipher-cert`, and state transitions to `azcipher-store`; publish an issued family in one [store transaction](0007-vault-store-and-backup-format.md). Validate and authorize before mutating state. Do not flatten a failed commit into a successful response.

Token validation belongs to the identity adapter. The service decides when to challenge under the configured [auth mode](0003-key-vault-auth-and-challenge-verification.md): an unauthenticated probe in the default mode returns `401 Unauthorized` with `WWW-Authenticate: Bearer authorization="<authority>/<tenant>", resource="https://vault.azure.net"`. An authenticated caller denied by `--authz roles` instead receives `403 Forbidden` with `innererror.code = ForbiddenByRbac`. Use the Wave 2 [denials](../../tests/contracts/cassettes/rbac-denials.json) and Wave 3 [role matrix](../../tests/contracts/cassettes/rbac-roles-matrix.json): Secrets User can list active and deleted secrets but cannot write them; Secrets Officer, Crypto Officer and Certificates Officer may each purge in their own domain (`204`, empty body, purge protection off). Do not grant cross-domain access or grant Crypto User the Officer's create/delete permissions.

The CLI supplies the parsed `azcipher.toml` seed via the platform seeding framework. The service applies its Key Vault schema to the selected vault through the same validated domain and store operations. Reapplying an unchanged entry must preserve the current version and history, not rotate a key or mint another certificate. Report invalid input and store errors; never print seed payloads.

### HTTP and CLI edge after platform publication

Wait for the required `azuniverse-*` crates maintained by `monk-eee` to publish on crates.io; pin exact registry versions. No temporary git dependencies or local copies of platform components ([dependency policy](../../deny.toml), [ADR-0006](0006-adopt-microsoft-oxidizer-and-arty-platform.md)). Use `azuniverse-http` for HTTP plumbing, `azuniverse-tls` for loopback TLS, `azuniverse-identity` for token handling, `azuniverse-clock` for sampled time, `azuniverse-faults` for injected failures and `azuniverse-store` for SQLite.

Start with `azuniverse_runtime::boot`: one `arty` worker per core, and the monitor off by default. Run request tasks through its `exec` module. Key generation and certificate signing run on up to 64 other threads, and one starts whenever none is idle, so a slow key holds up no other request. SQLite reads run on a `StorePool` of their own, because offloaded requests wait for them and could otherwise fill the only pool. It keeps `arty`'s own threads: starting one whenever none is idle made small reads and writes up to 10% slower on Linux, and Azcipher has no slow reads. `routerama` resolves the route and `fundle` supplies the service. Bound and decode the HTTP input once, pass the service its transport-independent inputs, then serialize its outcome. Do not reimplement RBAC or domain rules in handlers.

A panic ends only its own request, on both listeners, with azuniverse's `PanicGuard` ([azuniverse ADR-0019](https://github.com/monk-eee/azuniverse/blob/main/docs/adr.d/0019-survive-panics-in-single-requests.md)). The client gets a `500`, and the log names the panic once, as an error with the same request ID. This holds as long as every operation makes at most one store write, nothing depends on clean-up after an `await`, and no lock stays poisoned; [`panics.rs`](../../crates/azcipher-server/tests/panics.rs) and [`survive_panics.rs`](../../crates/azcipher-server/tests/survive_panics.rs) check it. A panic in the accept loop still stops the process. One in a maintenance pass is logged, and the next pass runs.

### Offline replay and conformance

Replay all [17 scrubbed cassettes](../compatibility/azure-contracts.md) (232 baseline exchanges) twice: first against `VaultService<MemoryVaultStore>` without a socket, then through the loopback HTTP edge against fresh equivalent state. Use the same named scenario steps and assertions for both drivers. These are projections, not raw requests: supply synthetic inputs and prerequisites, capture returned version IDs, page tokens and backup blobs for dependent steps, and expand composite steps such as `sign+verify` into real calls. Never use a recorded response as the service implementation. An unhandled step is a gap, not a pass.

Compare recorded statuses (including secondary calls), header values and presence markers, JSON member sets including omitted versus null fields, and outer/inner error codes. Check empty bodies and non-JSON content types where recorded. Normalize generated identifiers consistently across linked responses, rather than ignoring them. Verify signature encoding and length and verify RSA-PSS/ECDSA signatures with the generated public key; decrypt/unwrap randomized outputs and compare recovered plaintext. Check resulting versions and family links, including unchanged state after denied requests.

## Alternatives and consequences

Putting decisions in handlers would make loopback TLS and platform publication prerequisites for testing even a role denial. Testing the service alone would miss route selection, challenge serialization and JSON omissions. Two drivers cost an adapter and independent fixture setup; one set of Azure expectations keeps them from drifting. Neither driver establishes SDK interoperability on its own.

## Verification criteria

1. Enumerate cassette and step IDs, fail on omissions or duplicates, and report mismatches by driver, case and step. Both runs must cover the same 232 baseline exchanges without Azure credentials or external network access; running two drivers does not double the manifest count. Assert the challenge, in-domain purge and cross-domain denial against their recorded responses.
2. Run the same seed twice and compare version IDs, version counts and managed links. Fail an invalid seed explicitly. Run loopback requests under `arty`, check request task thread identity and show that blocking work does not run on a request worker. Inspect the locked dependency graph for git sources and HTTP dependencies below the edge.
3. Promote only the operation, version and auth mode exercised. Link passing replay and state assertions, exercise the official .NET, Python, JavaScript, Java and Go SDK matrix, and record material differences in the [wire ledger](../compatibility/wire-discrepancies.json). Apply [ADR-0005](0005-publish-operation-level-conformance.md): no `exact` without reviewed live differential evidence for the claimed contract. A passing DTO test, a service-only replay or one matched scenario does not graduate a whole operation.
