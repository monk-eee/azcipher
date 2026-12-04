//! The in-process [`VaultStore`]: vault-scoped maps behind one lock.
//!
//! Reads run on the committed state (reclaiming due tombstones, which are already invisible).
//! Writes run on a staged copy of the vault and replace it only after every check passed, so a
//! domain error, persistence failure, or injected commit failure leaves the vault unchanged.

use crate::VaultStore;
use crate::backup;
use crate::error::{StoreError, StoreErrorKind, StoreResult};
use crate::model::{
    DeletedView, IssuedFamily, NewVersion, ObjectView, PendingOperation, Policy, VersionPatch,
};
use crate::paging::{PageRequest, StorePage};
use crate::state::{Ctx, Failure, Outcome, VaultState};
use crate::time::{RetentionDays, UnixMillis};
use azcipher_wire::{
    BackupBlob, Contacts, IssuerBundle, ObjectKind, ObjectName, ObjectVersion, VaultName,
};
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, MutexGuard};

/// Platform fault injection targets. Disarmed by default.
#[derive(Debug, Default)]
pub struct Faults {
    being_deleted: AtomicBool,
    fail_next_commit: AtomicBool,
}

impl Faults {
    /// While armed, touching a deleted name returns the transient
    /// `409 Conflict` "is currently being deleted" instead of the committed outcome.
    pub fn set_object_is_being_deleted(&self, armed: bool) {
        self.being_deleted.store(armed, Ordering::SeqCst);
    }

    /// Aborts the next write after it is staged and before it is committed.
    pub fn fail_next_commit(&self) {
        self.fail_next_commit.store(true, Ordering::SeqCst);
    }

    fn take_commit_failure(&self) -> bool {
        self.fail_next_commit.swap(false, Ordering::SeqCst)
    }
}

/// What one [`VaultStore::sweep_expired`] pass removed.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct SweepReport {
    pub purged: usize,
    /// More tombstones were due than `limit` allowed.
    pub more_due: bool,
}

#[derive(Debug, Default)]
pub struct MemoryVaultStore {
    vaults: Mutex<BTreeMap<VaultName, VaultState>>,
    retention: RetentionDays,
    faults: Faults,
}

fn split<T>(outcome: Outcome<T>) -> StoreResult<T> {
    match outcome {
        Ok(value) => Ok(Ok(value)),
        Err(Failure::Domain(error)) => Ok(Err(error)),
        Err(Failure::Store(error)) => Err(error),
    }
}

impl MemoryVaultStore {
    pub fn new(retention: RetentionDays) -> Self {
        Self {
            retention,
            ..Self::default()
        }
    }

    pub fn faults(&self) -> &Faults {
        &self.faults
    }

    fn lock(&self) -> Result<MutexGuard<'_, BTreeMap<VaultName, VaultState>>, StoreError> {
        self.vaults
            .lock()
            .map_err(|_| StoreError::new(StoreErrorKind::Unavailable, "vault state lock poisoned"))
    }

    fn ctx(&self, now: UnixMillis) -> Ctx {
        Ctx {
            now,
            retention: self.retention,
            being_deleted: self.faults.being_deleted.load(Ordering::SeqCst),
        }
    }

    fn read<T>(
        &self,
        vault: &VaultName,
        now: UnixMillis,
        command: impl FnOnce(&mut VaultState, &Ctx) -> Outcome<T>,
    ) -> StoreResult<T> {
        let ctx = self.ctx(now);
        let mut vaults = self.lock()?;
        let mut empty = VaultState::default();
        let state = vaults.get_mut(vault).unwrap_or(&mut empty);
        split(command(state, &ctx))
    }

    fn write<T>(
        &self,
        vault: &VaultName,
        now: UnixMillis,
        command: impl FnOnce(&mut VaultState, &Ctx) -> Outcome<T>,
    ) -> StoreResult<T> {
        let ctx = self.ctx(now);
        let mut vaults = self.lock()?;
        let mut staged = vaults.get(vault).cloned().unwrap_or_default();
        let value = match split(command(&mut staged, &ctx))? {
            Ok(value) => value,
            Err(error) => return Ok(Err(error)),
        };
        if self.faults.take_commit_failure() {
            return Err(StoreError::new(
                StoreErrorKind::CommitFailed,
                "injected commit failure; no change was applied",
            ));
        }
        vaults.insert(vault.clone(), staged);
        Ok(Ok(value))
    }
}

impl VaultStore for MemoryVaultStore {
    async fn get(
        &self,
        vault: &VaultName,
        kind: ObjectKind,
        name: &ObjectName,
        version: Option<&ObjectVersion>,
        now: UnixMillis,
    ) -> StoreResult<ObjectView> {
        self.read(vault, now, |s, c| s.get(kind, name, version, c.retention))
    }

    async fn list(
        &self,
        vault: &VaultName,
        kind: ObjectKind,
        page: &PageRequest,
        now: UnixMillis,
    ) -> StoreResult<StorePage<ObjectView>> {
        self.read(vault, now, |s, c| s.list(kind, page, c.retention))
    }

    async fn list_versions(
        &self,
        vault: &VaultName,
        kind: ObjectKind,
        name: &ObjectName,
        page: &PageRequest,
        now: UnixMillis,
    ) -> StoreResult<StorePage<ObjectView>> {
        self.read(vault, now, |s, c| {
            s.list_versions(kind, name, page, c.retention)
        })
    }

    async fn append(
        &self,
        vault: &VaultName,
        kind: ObjectKind,
        name: &ObjectName,
        new: NewVersion,
        now: UnixMillis,
    ) -> StoreResult<ObjectView> {
        self.write(vault, now, |s, c| s.append(kind, name, new, c))
    }

    async fn update(
        &self,
        vault: &VaultName,
        kind: ObjectKind,
        name: &ObjectName,
        version: Option<&ObjectVersion>,
        patch: VersionPatch,
        now: UnixMillis,
    ) -> StoreResult<ObjectView> {
        self.write(vault, now, |s, c| s.update(kind, name, version, patch, c))
    }

    async fn delete(
        &self,
        vault: &VaultName,
        kind: ObjectKind,
        name: &ObjectName,
        now: UnixMillis,
    ) -> StoreResult<DeletedView> {
        self.write(vault, now, |s, c| s.delete(kind, name, c))
    }

    async fn get_deleted(
        &self,
        vault: &VaultName,
        kind: ObjectKind,
        name: &ObjectName,
        now: UnixMillis,
    ) -> StoreResult<DeletedView> {
        self.read(vault, now, |s, c| s.get_deleted(kind, name, c))
    }

    async fn list_deleted(
        &self,
        vault: &VaultName,
        kind: ObjectKind,
        page: &PageRequest,
        now: UnixMillis,
    ) -> StoreResult<StorePage<DeletedView>> {
        self.read(vault, now, |s, c| s.list_deleted(kind, page, c))
    }

    async fn recover(
        &self,
        vault: &VaultName,
        kind: ObjectKind,
        name: &ObjectName,
        now: UnixMillis,
    ) -> StoreResult<ObjectView> {
        self.write(vault, now, |s, c| s.recover(kind, name, c))
    }

    async fn purge(
        &self,
        vault: &VaultName,
        kind: ObjectKind,
        name: &ObjectName,
        now: UnixMillis,
    ) -> StoreResult<()> {
        self.write(vault, now, |s, c| s.purge(kind, name, c))
    }

    async fn backup(
        &self,
        vault: &VaultName,
        kind: ObjectKind,
        name: &ObjectName,
        now: UnixMillis,
    ) -> StoreResult<BackupBlob> {
        self.read(vault, now, |s, _| s.backup(kind, name))
    }

    async fn restore(
        &self,
        vault: &VaultName,
        kind: ObjectKind,
        blob: &BackupBlob,
        now: UnixMillis,
    ) -> StoreResult<ObjectView> {
        // Framing, digest, domain, and structure are checked before taking the writer.
        let restorable = match backup::decode(kind, blob.value.expose().as_bytes()) {
            Ok(restorable) => restorable,
            Err(error) => return Ok(Err(error)),
        };
        self.write(vault, now, |s, c| s.restore(restorable, c))
    }

    async fn get_policy(
        &self,
        vault: &VaultName,
        kind: ObjectKind,
        name: &ObjectName,
        now: UnixMillis,
    ) -> StoreResult<Option<Policy>> {
        self.read(vault, now, |s, _| Ok(s.history(kind, name)?.policy.clone()))
    }

    async fn set_policy(
        &self,
        vault: &VaultName,
        kind: ObjectKind,
        name: &ObjectName,
        policy: Policy,
        now: UnixMillis,
    ) -> StoreResult<Policy> {
        self.write(vault, now, |s, _| s.set_policy(kind, name, policy))
    }

    async fn commit_certificate(
        &self,
        vault: &VaultName,
        name: &ObjectName,
        family: IssuedFamily,
        operation: Option<PendingOperation>,
        now: UnixMillis,
    ) -> StoreResult<ObjectView> {
        self.write(vault, now, |s, c| {
            s.commit_certificate(name, family, operation, c)
        })
    }

    async fn put_pending(
        &self,
        vault: &VaultName,
        name: &ObjectName,
        operation: PendingOperation,
        now: UnixMillis,
    ) -> StoreResult<PendingOperation> {
        self.write(vault, now, |s, c| s.put_pending(name, operation, c))
    }

    async fn get_pending(
        &self,
        vault: &VaultName,
        name: &ObjectName,
        now: UnixMillis,
    ) -> StoreResult<PendingOperation> {
        self.read(vault, now, |s, _| s.get_pending(name))
    }

    async fn request_cancellation(
        &self,
        vault: &VaultName,
        name: &ObjectName,
        now: UnixMillis,
    ) -> StoreResult<PendingOperation> {
        self.write(vault, now, |s, _| s.request_cancellation(name))
    }

    async fn delete_pending(
        &self,
        vault: &VaultName,
        name: &ObjectName,
        now: UnixMillis,
    ) -> StoreResult<PendingOperation> {
        self.write(vault, now, |s, _| s.delete_pending(name))
    }

    async fn merge_pending(
        &self,
        vault: &VaultName,
        name: &ObjectName,
        request_id: &str,
        family: IssuedFamily,
        now: UnixMillis,
    ) -> StoreResult<ObjectView> {
        self.write(vault, now, |s, c| {
            s.merge_pending(name, request_id, family, c)
        })
    }

    async fn set_contacts(
        &self,
        vault: &VaultName,
        contacts: Contacts,
        now: UnixMillis,
    ) -> StoreResult<Contacts> {
        self.write(vault, now, |s, _| Ok(s.set_contacts(contacts)))
    }

    async fn get_contacts(&self, vault: &VaultName, now: UnixMillis) -> StoreResult<Contacts> {
        self.read(vault, now, |s, _| s.get_contacts())
    }

    async fn delete_contacts(&self, vault: &VaultName, now: UnixMillis) -> StoreResult<Contacts> {
        self.write(vault, now, |s, _| s.delete_contacts())
    }

    async fn set_issuer(
        &self,
        vault: &VaultName,
        name: &ObjectName,
        issuer: IssuerBundle,
        now: UnixMillis,
    ) -> StoreResult<IssuerBundle> {
        self.write(vault, now, |s, c| Ok(s.set_issuer(name, issuer, c.now)))
    }

    async fn get_issuer(
        &self,
        vault: &VaultName,
        name: &ObjectName,
        now: UnixMillis,
    ) -> StoreResult<IssuerBundle> {
        self.read(vault, now, |s, _| s.get_issuer(name))
    }

    async fn delete_issuer(
        &self,
        vault: &VaultName,
        name: &ObjectName,
        now: UnixMillis,
    ) -> StoreResult<IssuerBundle> {
        self.write(vault, now, |s, _| s.delete_issuer(name))
    }

    async fn list_issuers(
        &self,
        vault: &VaultName,
        page: &PageRequest,
        now: UnixMillis,
    ) -> StoreResult<StorePage<(ObjectName, IssuerBundle)>> {
        self.read(vault, now, |s, _| s.list_issuers(page))
    }

    async fn sweep_expired(
        &self,
        now: UnixMillis,
        limit: usize,
    ) -> Result<SweepReport, StoreError> {
        let mut vaults = self.lock()?;
        let mut report = SweepReport::default();
        for state in vaults.values_mut() {
            let due: Vec<_> = state
                .deleted
                .iter()
                .filter(|(_, tombstone)| now >= tombstone.purge_at)
                .map(|(slot, _)| slot.clone())
                .collect();
            for slot in due {
                if report.purged == limit {
                    report.more_due = true;
                    return Ok(report);
                }
                state.reclaim(&slot, now);
                report.purged += 1;
            }
        }
        Ok(report)
    }
}
