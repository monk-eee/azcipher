//! The vault store `azcipher serve` runs on: in memory (`--in-memory`) or the durable SQLite
//! store under `--location` ([ADR-0007]).
//!
//! [ADR-0007]: https://github.com/monk-eee/azcipher/blob/main/docs/adr.d/0007-vault-store-and-backup-format.md

use super::runtime::StorePool;
use crate::VaultService;
use azcipher_store::{
    DeletedView, Faults, IssuedFamily, MemoryVaultStore, NewVersion, ObjectView, PageRequest,
    PendingOperation, Policy, RetentionDays, SqliteVaultStore, StoreError, StorePage, StoreResult,
    SweepReport, UnixMillis, VaultStore, VersionPatch,
};
use azcipher_wire::{
    BackupBlob, Contacts, IssuerBundle, ObjectKind, ObjectName, ObjectVersion, VaultName,
};
use azuniverse_store::{DiskLayout, Location, StoreOptions};
use ohno::{AppError, app_err};
use std::future::Future;
use std::num::NonZeroUsize;
use std::path::Path;

/// SQLite read connections, each read running on a [`StorePool`] blocking thread.
pub const STORE_READERS: usize = 8;
/// Lock file that keeps a second `azcipher serve` off the same `--location`.
pub const STORE_LOCK_FILE: &str = "azcipher.lock";

/// The service every listener of one `azcipher serve` shares.
pub type EdgeService = VaultService<EdgeStore>;

/// One of the two engines behind the same [`VaultStore`] contract.
pub enum EdgeStore {
    Memory(MemoryVaultStore),
    Sqlite(SqliteVaultStore),
}

impl From<MemoryVaultStore> for EdgeStore {
    fn from(store: MemoryVaultStore) -> Self {
        Self::Memory(store)
    }
}

impl From<SqliteVaultStore> for EdgeStore {
    fn from(store: SqliteVaultStore) -> Self {
        Self::Sqlite(store)
    }
}

impl EdgeStore {
    /// Opens (creating or migrating) `<directory>/<database>` with WAL. Opening, migrations and
    /// reads run on `pool`; writes run on the store's own writer thread.
    pub async fn open_sqlite(
        directory: &Path,
        database: &str,
        retention: RetentionDays,
        pool: &StorePool,
    ) -> Result<Self, AppError> {
        let layout = DiskLayout {
            directory: directory.to_path_buf(),
            database: database.to_owned(),
            lock: STORE_LOCK_FILE.to_owned(),
        };
        let options = StoreOptions {
            readers: NonZeroUsize::new(STORE_READERS),
            ..StoreOptions::default()
        };
        let store =
            SqliteVaultStore::open_with(Location::Disk(layout), options, pool.spawner(), retention)
                .await
                .map_err(|error| {
                    app_err!(
                        "could not open the SQLite vault store under {}: {}",
                        directory.display(),
                        error.message()
                    )
                })?;
        Ok(Self::Sqlite(store))
    }

    /// `memory` or `sqlite`, for `/status` and logs.
    pub fn kind(&self) -> &'static str {
        match self {
            Self::Memory(_) => "memory",
            Self::Sqlite(_) => "sqlite",
        }
    }

    pub fn faults(&self) -> &Faults {
        match self {
            Self::Memory(store) => store.faults(),
            Self::Sqlite(store) => store.faults(),
        }
    }

    /// Drains queued SQLite writes and releases the directory lock.
    pub async fn close(self) -> Result<(), StoreError> {
        match self {
            Self::Memory(_) => Ok(()),
            Self::Sqlite(store) => store.close().await,
        }
    }
}

macro_rules! delegate {
    ($($method:ident($($arg:ident: $ty:ty),*) -> $output:ty;)*) => {$(
        fn $method(&self, $($arg: $ty),*) -> impl Future<Output = $output> + Send {
            async move {
                match self {
                    Self::Memory(store) => store.$method($($arg),*).await,
                    Self::Sqlite(store) => store.$method($($arg),*).await,
                }
            }
        }
    )*};
}

impl VaultStore for EdgeStore {
    delegate! {
        get(vault: &VaultName, kind: ObjectKind, name: &ObjectName,
            version: Option<&ObjectVersion>, now: UnixMillis) -> StoreResult<ObjectView>;
        list(vault: &VaultName, kind: ObjectKind, page: &PageRequest, now: UnixMillis)
            -> StoreResult<StorePage<ObjectView>>;
        list_versions(vault: &VaultName, kind: ObjectKind, name: &ObjectName,
            page: &PageRequest, now: UnixMillis) -> StoreResult<StorePage<ObjectView>>;
        append(vault: &VaultName, kind: ObjectKind, name: &ObjectName, new: NewVersion,
            now: UnixMillis) -> StoreResult<ObjectView>;
        update(vault: &VaultName, kind: ObjectKind, name: &ObjectName,
            version: Option<&ObjectVersion>, patch: VersionPatch, now: UnixMillis)
            -> StoreResult<ObjectView>;
        delete(vault: &VaultName, kind: ObjectKind, name: &ObjectName, now: UnixMillis)
            -> StoreResult<DeletedView>;
        get_deleted(vault: &VaultName, kind: ObjectKind, name: &ObjectName, now: UnixMillis)
            -> StoreResult<DeletedView>;
        list_deleted(vault: &VaultName, kind: ObjectKind, page: &PageRequest, now: UnixMillis)
            -> StoreResult<StorePage<DeletedView>>;
        recover(vault: &VaultName, kind: ObjectKind, name: &ObjectName, now: UnixMillis)
            -> StoreResult<ObjectView>;
        purge(vault: &VaultName, kind: ObjectKind, name: &ObjectName, now: UnixMillis)
            -> StoreResult<()>;
        backup(vault: &VaultName, kind: ObjectKind, name: &ObjectName, now: UnixMillis)
            -> StoreResult<BackupBlob>;
        restore(vault: &VaultName, kind: ObjectKind, blob: &BackupBlob, now: UnixMillis)
            -> StoreResult<ObjectView>;
        get_policy(vault: &VaultName, kind: ObjectKind, name: &ObjectName, now: UnixMillis)
            -> StoreResult<Option<Policy>>;
        set_policy(vault: &VaultName, kind: ObjectKind, name: &ObjectName, policy: Policy,
            now: UnixMillis) -> StoreResult<Policy>;
        commit_certificate(vault: &VaultName, name: &ObjectName, family: IssuedFamily,
            operation: Option<PendingOperation>, now: UnixMillis) -> StoreResult<ObjectView>;
        put_pending(vault: &VaultName, name: &ObjectName, operation: PendingOperation,
            now: UnixMillis) -> StoreResult<PendingOperation>;
        get_pending(vault: &VaultName, name: &ObjectName, now: UnixMillis)
            -> StoreResult<PendingOperation>;
        request_cancellation(vault: &VaultName, name: &ObjectName, now: UnixMillis)
            -> StoreResult<PendingOperation>;
        delete_pending(vault: &VaultName, name: &ObjectName, now: UnixMillis)
            -> StoreResult<PendingOperation>;
        merge_pending(vault: &VaultName, name: &ObjectName, request_id: &str,
            family: IssuedFamily, now: UnixMillis) -> StoreResult<ObjectView>;
        set_contacts(vault: &VaultName, contacts: Contacts, now: UnixMillis)
            -> StoreResult<Contacts>;
        get_contacts(vault: &VaultName, now: UnixMillis) -> StoreResult<Contacts>;
        delete_contacts(vault: &VaultName, now: UnixMillis) -> StoreResult<Contacts>;
        set_issuer(vault: &VaultName, name: &ObjectName, issuer: IssuerBundle, now: UnixMillis)
            -> StoreResult<IssuerBundle>;
        get_issuer(vault: &VaultName, name: &ObjectName, now: UnixMillis)
            -> StoreResult<IssuerBundle>;
        delete_issuer(vault: &VaultName, name: &ObjectName, now: UnixMillis)
            -> StoreResult<IssuerBundle>;
        list_issuers(vault: &VaultName, page: &PageRequest, now: UnixMillis)
            -> StoreResult<StorePage<(ObjectName, IssuerBundle)>>;
        sweep_expired(now: UnixMillis, limit: usize) -> Result<SweepReport, StoreError>;
    }
}
