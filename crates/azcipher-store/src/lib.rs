//! Azure Key Vault vault storage for Azcipher ([ADR-0007]).
//!
//! [`VaultStore`] is the async transaction boundary between protocol handlers and persisted
//! state. Each call is one consistency boundary: reads see a committed snapshot and writes
//! commit entirely or not at all. Commands take validated `azcipher-wire` types and one sampled
//! [`UnixMillis`]; the store never reads a wall clock. Results separate persistence failures
//! ([`StoreError`]) from Key Vault domain errors ([`azcipher_wire::KeyVaultError`]); only the
//! server chooses the HTTP response.
//!
//! [`MemoryVaultStore`] and [`SqliteVaultStore`] implement the same domain transitions.
//!
//! Payloads, including backups, are stored unencrypted ([ADR-0004]).
//!
//! [ADR-0004]: https://github.com/monk-eee/azcipher/blob/main/docs/adr.d/0004-crypto-supply-chain-and-unencrypted-local-storage.md
//! [ADR-0007]: https://github.com/monk-eee/azcipher/blob/main/docs/adr.d/0007-vault-store-and-backup-format.md

mod backend;
mod backup;
mod commands;
mod error;
mod family;
mod memory;
mod model;
mod paging;
mod render;
mod serde_str;
mod sqlite;
mod state;
mod time;

pub use backup::{FORMAT_VERSION, MAGIC, MAX_BACKUP_BYTES, backup_key_material};
pub use error::{StoreError, StoreErrorKind, StoreResult};
pub use memory::{Faults, MemoryVaultStore, SweepReport};
pub use model::{
    CertificateMaterial, DeletedView, IssuedFamily, NewVersion, ObjectView, Payload,
    PendingOperation, Policy, VersionPatch, VersionRecord,
};
pub use paging::{PageRequest, StorePage};
pub use sqlite::SqliteVaultStore;
pub use time::{RetentionDays, UnixMillis};

use azcipher_wire::{
    BackupBlob, Contacts, IssuerBundle, ObjectKind, ObjectName, ObjectVersion, VaultName,
};
use std::future::Future;

/// The vault storage boundary. `now` is the caller's sampled command time.
///
/// Certificates' managed keys and secrets are enforced here, whatever the entry point:
/// direct writes, updates, deletes, and backups of them return `403` with
/// `SecretManagedByKeyVault` or `KeyManagedByKeyVault` and change nothing.
pub trait VaultStore: Send + Sync {
    /// The current version, or an explicit one.
    fn get(
        &self,
        vault: &VaultName,
        kind: ObjectKind,
        name: &ObjectName,
        version: Option<&ObjectVersion>,
        now: UnixMillis,
    ) -> impl Future<Output = StoreResult<ObjectView>> + Send;

    /// Active names of one kind, ordered by case-insensitive name, current version each.
    fn list(
        &self,
        vault: &VaultName,
        kind: ObjectKind,
        page: &PageRequest,
        now: UnixMillis,
    ) -> impl Future<Output = StoreResult<StorePage<ObjectView>>> + Send;

    /// Every version of one name in insertion order.
    fn list_versions(
        &self,
        vault: &VaultName,
        kind: ObjectKind,
        name: &ObjectName,
        page: &PageRequest,
        now: UnixMillis,
    ) -> impl Future<Output = StoreResult<StorePage<ObjectView>>> + Send;

    /// Appends a secret or key version and makes it current. A name held by an unexpired
    /// tombstone returns `409 Conflict / ObjectIsDeletedButRecoverable`.
    fn append(
        &self,
        vault: &VaultName,
        kind: ObjectKind,
        name: &ObjectName,
        new: NewVersion,
        now: UnixMillis,
    ) -> impl Future<Output = StoreResult<ObjectView>> + Send;

    /// Patches one version in place (the current one when `version` is `None`).
    fn update(
        &self,
        vault: &VaultName,
        kind: ObjectKind,
        name: &ObjectName,
        version: Option<&ObjectVersion>,
        patch: VersionPatch,
        now: UnixMillis,
    ) -> impl Future<Output = StoreResult<ObjectView>> + Send;

    /// Moves every version (and a certificate's whole family) into one recoverable history.
    fn delete(
        &self,
        vault: &VaultName,
        kind: ObjectKind,
        name: &ObjectName,
        now: UnixMillis,
    ) -> impl Future<Output = StoreResult<DeletedView>> + Send;

    fn get_deleted(
        &self,
        vault: &VaultName,
        kind: ObjectKind,
        name: &ObjectName,
        now: UnixMillis,
    ) -> impl Future<Output = StoreResult<DeletedView>> + Send;

    fn list_deleted(
        &self,
        vault: &VaultName,
        kind: ObjectKind,
        page: &PageRequest,
        now: UnixMillis,
    ) -> impl Future<Output = StoreResult<StorePage<DeletedView>>> + Send;

    /// Reinstates the same versions and current pointer.
    fn recover(
        &self,
        vault: &VaultName,
        kind: ObjectKind,
        name: &ObjectName,
        now: UnixMillis,
    ) -> impl Future<Output = StoreResult<ObjectView>> + Send;

    /// Removes a deleted history and releases its names.
    fn purge(
        &self,
        vault: &VaultName,
        kind: ObjectKind,
        name: &ObjectName,
        now: UnixMillis,
    ) -> impl Future<Output = StoreResult<()>> + Send;

    /// One snapshot of an active history as an `AZCB` v1 blob.
    fn backup(
        &self,
        vault: &VaultName,
        kind: ObjectKind,
        name: &ObjectName,
        now: UnixMillis,
    ) -> impl Future<Output = StoreResult<BackupBlob>> + Send;

    /// Validates the blob before writing, then restores only into entirely free names.
    fn restore(
        &self,
        vault: &VaultName,
        kind: ObjectKind,
        blob: &BackupBlob,
        now: UnixMillis,
    ) -> impl Future<Output = StoreResult<ObjectView>> + Send;

    /// A key rotation policy or certificate policy, if one is stored.
    fn get_policy(
        &self,
        vault: &VaultName,
        kind: ObjectKind,
        name: &ObjectName,
        now: UnixMillis,
    ) -> impl Future<Output = StoreResult<Option<Policy>>> + Send;

    fn set_policy(
        &self,
        vault: &VaultName,
        kind: ObjectKind,
        name: &ObjectName,
        policy: Policy,
        now: UnixMillis,
    ) -> impl Future<Output = StoreResult<Policy>> + Send;

    /// Publishes a self-signed or imported family, with an optional completed operation.
    fn commit_certificate(
        &self,
        vault: &VaultName,
        name: &ObjectName,
        family: IssuedFamily,
        operation: Option<PendingOperation>,
        now: UnixMillis,
    ) -> impl Future<Output = StoreResult<ObjectView>> + Send;

    fn put_pending(
        &self,
        vault: &VaultName,
        name: &ObjectName,
        operation: PendingOperation,
        now: UnixMillis,
    ) -> impl Future<Output = StoreResult<PendingOperation>> + Send;

    fn get_pending(
        &self,
        vault: &VaultName,
        name: &ObjectName,
        now: UnixMillis,
    ) -> impl Future<Output = StoreResult<PendingOperation>> + Send;

    fn request_cancellation(
        &self,
        vault: &VaultName,
        name: &ObjectName,
        now: UnixMillis,
    ) -> impl Future<Output = StoreResult<PendingOperation>> + Send;

    fn delete_pending(
        &self,
        vault: &VaultName,
        name: &ObjectName,
        now: UnixMillis,
    ) -> impl Future<Output = StoreResult<PendingOperation>> + Send;

    /// Completes `request_id` and publishes its family in one write.
    fn merge_pending(
        &self,
        vault: &VaultName,
        name: &ObjectName,
        request_id: &str,
        family: IssuedFamily,
        now: UnixMillis,
    ) -> impl Future<Output = StoreResult<ObjectView>> + Send;

    fn set_contacts(
        &self,
        vault: &VaultName,
        contacts: Contacts,
        now: UnixMillis,
    ) -> impl Future<Output = StoreResult<Contacts>> + Send;

    fn get_contacts(
        &self,
        vault: &VaultName,
        now: UnixMillis,
    ) -> impl Future<Output = StoreResult<Contacts>> + Send;

    fn delete_contacts(
        &self,
        vault: &VaultName,
        now: UnixMillis,
    ) -> impl Future<Output = StoreResult<Contacts>> + Send;

    fn set_issuer(
        &self,
        vault: &VaultName,
        name: &ObjectName,
        issuer: IssuerBundle,
        now: UnixMillis,
    ) -> impl Future<Output = StoreResult<IssuerBundle>> + Send;

    fn get_issuer(
        &self,
        vault: &VaultName,
        name: &ObjectName,
        now: UnixMillis,
    ) -> impl Future<Output = StoreResult<IssuerBundle>> + Send;

    fn delete_issuer(
        &self,
        vault: &VaultName,
        name: &ObjectName,
        now: UnixMillis,
    ) -> impl Future<Output = StoreResult<IssuerBundle>> + Send;

    fn list_issuers(
        &self,
        vault: &VaultName,
        page: &PageRequest,
        now: UnixMillis,
    ) -> impl Future<Output = StoreResult<StorePage<(ObjectName, IssuerBundle)>>> + Send;

    /// Removes up to `limit` tombstones whose purge date is due at `now`, rechecking each
    /// deadline under the writer so stale sweeps cannot remove recovered or newer histories.
    fn sweep_expired(
        &self,
        now: UnixMillis,
        limit: usize,
    ) -> impl Future<Output = Result<SweepReport, StoreError>> + Send;
}
