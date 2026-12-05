# ADR-0007: VaultStore transactions and local backup format

- **Status:** Accepted

The [memory and SQLite stores](../../crates/azcipher-store/src/) share the [store tests](../../crates/azcipher-store/tests/). `azcipher serve --location` opens `SqliteVaultStore`; a [binary restart test](../../crates/azcipher-server/tests/cli.rs) reads back persisted state without reseeding. This does not certify upgrades between released versions.

## Context

A name in Key Vault represents a history, not a row. Deleting only the latest version would expose an older one; restoring a certificate without its backing key would return a bundle that cannot be used. The [persistence model](../specs/azcipher.md#7-persistence-model) needs the same transaction semantics in offline tests and on disk. Neither an HTTP handler nor a certificate encoder should have to implement rollback.

## Decision and scope

`azcipher-store` owns an async `VaultStore` boundary. Use `VaultName`, `ObjectKind`, `ObjectName`, `ObjectVersion`, validated paging inputs and secret-bearing types from `azcipher-wire`. Reads select latest, explicit version, page, or a complete named snapshot. Writes append a version, patch metadata, delete/recover/purge a history, restore a snapshot, change a pending operation, commit a certificate family, or replace vault contacts/issuer records. Each call is one consistency boundary; do not expose SQL, mutable maps, HTTP types or a generic transaction handle to callers. Return typed domain failures separately from persistence failures. Only the server selects the HTTP response. No HTTP or direct normal `tokio` dependency.

| Backend | How it provides that boundary |
| --- | --- |
| `MemoryVaultStore` first | In-process vault-scoped maps; hold one lock for a snapshot or a commit. Validate and stage the whole change before replacing state. No SQLite, platform checkout or executor-specific task required for offline unit and wire tests. |
| `SqliteVaultStore` after publication | Exact crates.io pin, never a git dependency. The platform abstraction sometimes called *SqlStore* is exported as [`azuniverse_store::Store`](https://github.com/monk-eee/azuniverse/blob/b2dad13aa58ccb522d5b80ab59e0a0c445ae4d1e/crates/azuniverse-store/src/store.rs). Use `open_with` with product `Schema` migrations and the `arty`-backed spawner. Use one `read` or `write` closure over the supplied transaction. Preserve both layers of `Result<Result<T,E>,StoreError>`; a failed commit is never a successful domain operation. Reuse its bounded writer, reader pool, disk lock and WAL; platform shared-memory SQLite is not WAL. |

Pass one sampled Unix timestamp to each command. The actual [`azuniverse_clock::Clock`](https://github.com/monk-eee/azuniverse/blob/b2dad13aa58ccb522d5b80ab59e0a0c445ae4d1e/crates/azuniverse-clock/src/lib.rs) supplies `now()` and `now_millis()` over `tick::SimpleClock`; tests can drive `TestClock::controlled` with `tick::ClockControl`. Persist signed Unix milliseconds; convert to whole Unix seconds for Key Vault dates. Use checked retention arithmetic. No wall-clock reads in SQL or map logic. Before platform publication, tests pass timestamps from a controlled `tick` clock; don't copy the clock or introduce another clock trait.

### What a transaction moves

- Partition versions by `(vault, kind, name)`. Append sets a fresh current version; patch retains the version. Preserve insertion order and current pointer explicitly (timestamps can tie; random version IDs are not an ordering). Delete moves **all** versions, payloads, attributes, tags and policies from `vault_objects` to one recoverable history in `deleted_objects`, with one `deletedDate`, retention-derived `scheduledPurgeDate` and domain recovery ID. Hide the history from active reads and lists immediately.
- Until purge, a new set/create under that name fails with `409 Conflict`, inner `ObjectIsDeletedButRecoverable`. Recover reinstates the same versions and current pointer, not copies with fresh IDs. Explicit purge removes the history and releases the name. The [secret](../../tests/contracts/cassettes/secrets-soft-delete-and-backup.json), [key](../../tests/contracts/cassettes/keys-soft-delete-backup-and-sku.json), and [certificate](../../tests/contracts/cassettes/certificates-soft-delete-and-backup.json) recordings show delete/get-deleted/list-deleted/recover `200` and purge `204` with no body. [Certificate edges](../../tests/contracts/cassettes/certificates-edge-cases.json) record the certificate name conflict.
- At `now >= scheduled_purge_at`, treat a tombstone as absent. Filter expired rows in reads, reclaim due rows on access and in bounded, shared-clock-driven background sweeps; recheck the deadline in the writer before removing anything. Check/reclaim in the **same write** that reserves a name. Old sweep work cannot erase a newly recovered or recreated object. There is no ordinary intermediate deleting state: [immediate secret reuse and recovery](../../tests/contracts/cassettes/secrets-transitions-and-conflicts.json) returned the recoverable conflict and `200`, respectively. Only an explicit platform fault may surface transient `409 Conflict / ObjectIsBeingDeleted`; this is an injection target, not a recorded normal outcome. Retrying without the fault observes the committed state.
- For a certificate, snapshot the version-aligned managed key and secret histories, ownership links, policy and any associated `cert_operations` record together ([ADR-0008](0008-certificate-issuance-and-managed-objects.md)). Reserve all family names while deleted. Recovery, purge and restore affect the whole family or nothing. A pending-only request is not an issued certificate. Contacts are one replaceable collection per vault; issuers are independent named vault records. Each read/list sees a committed snapshot and each mutation is atomic, but neither participates in an individual certificate backup or deletion. [Contacts and issuers](../../tests/contracts/cassettes/certificates-contacts-and-issuers.json) records contacts set/get/delete `200`, absent `404 ContactsNotFound`; issuer set/get/update/delete and list (including empty) `200`, absent get `404 CertificateIssuerNotFound`.

### Backup v1

`POST .../backup` takes one read snapshot of the active named history. Return `200` with the wire `BackupBlob` (`value` is base64url bytes). Inside that field, define this **Azcipher-only** envelope, in byte order:

| Field | Encoding |
| --- | --- |
| Magic, version, domain | ASCII `AZCB`, then one byte `0x01`, then one byte: `1` secret, `2` key, `3` certificate |
| Payload length and payload | Unsigned 32-bit big-endian byte length; exactly that many bytes of UTF-8 JSON, no compression |
| Integrity | 32 raw bytes of SHA-256 over all preceding bytes, including magic, version, tag and length; no trailing data |

The v1 payload describes the object name, ordered versions, current version, timestamps, attributes, tags, policies and typed payloads (binary fields base64url without padding). Certificate payloads also carry the family and operation state above. Store logical identities, not source-vault URLs; rebuild IDs in the destination vault. This is not a dump of SQLite tables or an Azure HSM-encrypted opaque blob. The checksum detects damage, **not forgery**. These blobs contain unencrypted secrets and private keys, even for simulated HSM keys. Restrict files to their owner; never log a blob, persist it in a cassette, or promise Azure interoperability. Apply the warnings in [ADR-0004](0004-crypto-supply-chain-and-unencrypted-local-storage.md).

On restore, bound encoded/decoded size before allocation, then check framing, checksum, route domain, and the typed payload before acquiring the writer. Reject unknown versions, duplicate version IDs, invalid current pointers, foreign names or broken managed links. Compare the digest over the incoming bytes, not reserialized JSON. Inside one write, check **every** destination name for active or unexpired deleted state; never merge histories or overwrite. A failure leaves every destination unchanged.

| Restore case | Wire result and evidence |
| --- | --- |
| Corrupt bytes | `400`, `{"error":{"code":"Malformed backup blob","message":"Backup blob is corrupt."}}`; recorded for [secrets](../../tests/contracts/cassettes/secrets-edge-cases.json) and [keys](../../tests/contracts/cassettes/keys-edge-cases.json). Use that same error for wrong domain (including key into `/secrets/restore`) or invalid v1 structure; these are local validation rules. |
| Occupied name | `409 Conflict`, with a restore-specific message and no invented inner code. Active collisions are recorded for [secrets](../../tests/contracts/cassettes/secrets-transitions-and-conflicts.json), [keys](../../tests/contracts/cassettes/keys-rsa-import-and-paging.json) and [certificates](../../tests/contracts/cassettes/certificates-versions-and-paging.json). Apply the same rule to a tombstone; this is distinct from the *create* name-reuse error. Samples are truncated, not full message templates. |
| Success | `200` with the current bundle. Key response exposes public material only. Secret restore returns `attributes`, `contentType`, `id`, `tags` for the recorded object and **omits** `value` (not null); the stored value remains retrievable. Certificate response links the restored key and secret. |

## Alternatives and consequences

SQLite-only tests would block storage semantics on a platform release. Two adapters cost a shared contract suite, but require no temporary git pin or duplicate writer. Per-row CRUD is smaller until recovery and certificate writes need rollback across rows. A database export would couple backups to migrations and include unrelated vault data. Authenticating or encrypting exports would require a separately managed trust root; v1 deliberately offers neither.

## Verification criteria

1. Run the same offline contract suite against memory and disk WAL. With a frozen clock, append two versions in the same millisecond, delete/recover, backup/purge/restore and compare both versions, latest selection and private payload use. Reopen SQLite and repeat the reads. Assert the recorded wire status, headers, body keys and errors, not just row counts.
2. Read at deadline minus one millisecond and at the deadline, then repeat using only the sweep. Race recover, restore and create with the sweep; one valid history survives or none if purged. Exercise both fault-on and fault-off paths without sleeping.
3. Flip bytes in header, payload and digest; truncate, append, exceed limits, swap domains, and supply correctly checksummed invalid family links. Verify the exact malformed response and no mutation. Race two valid restores and assert one winner; test collisions with both active and deleted families.
4. Fail a family write between members; a concurrent snapshot and a post-restart read must see all old or all new state, never a mixture. Deleting a certificate must not change vault contacts or issuers. Inspect normal dependency edges for HTTP, direct `tokio`, or git sources. These are implementation gates, not current conformance claims.
