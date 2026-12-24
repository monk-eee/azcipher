//! The in-process vault store: vault-scoped maps behind one lock.
//!
//! Reads run on the committed state (reclaiming due tombstones, which are already invisible).
//! Writes run on a staged copy of the vault and replace it only after every check passed, so a
//! domain error, persistence failure, or injected commit failure leaves the vault unchanged.

use crate::backend::{Backend, Selection, split};
use crate::error::{StoreError, StoreErrorKind, StoreResult};
use crate::state::{Ctx, Outcome, VaultState};
use crate::time::{RetentionDays, UnixMillis};
use azcipher_wire::VaultName;
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, MutexGuard, PoisonError};

/// Platform fault injection targets. Disarmed by default.
#[derive(Debug, Default)]
pub struct Faults {
    being_deleted: AtomicBool,
    fail_next_commit: AtomicBool,
    panic_next_commit: AtomicBool,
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

    /// Panics in the next write after it is staged and before it is committed. For tests of
    /// what a bug in Azcipher does to other requests.
    pub fn panic_next_commit(&self) {
        self.panic_next_commit.store(true, Ordering::SeqCst);
    }

    pub(crate) fn being_deleted(&self) -> bool {
        self.being_deleted.load(Ordering::SeqCst)
    }

    pub(crate) fn take_commit_failure(&self) -> bool {
        if self.panic_next_commit.swap(false, Ordering::SeqCst) {
            std::panic::panic_any("injected panic in a write");
        }
        self.fail_next_commit.swap(false, Ordering::SeqCst)
    }
}

/// What one [`crate::VaultStore::sweep_expired`] pass removed.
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

    /// A panic under this lock leaves every vault whole, so later requests carry on: a write
    /// swaps in a finished copy, and a read only drops expired tombstones, one at a time.
    fn lock(&self) -> MutexGuard<'_, BTreeMap<VaultName, VaultState>> {
        self.vaults.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn ctx(&self, now: UnixMillis) -> Ctx {
        Ctx {
            now,
            retention: self.retention,
            being_deleted: self.faults.being_deleted(),
        }
    }

    fn read<T>(
        &self,
        vault: &VaultName,
        now: UnixMillis,
        command: impl FnOnce(&mut VaultState, &Ctx) -> Outcome<T>,
    ) -> StoreResult<T> {
        let ctx = self.ctx(now);
        let mut vaults = self.lock();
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
        let mut vaults = self.lock();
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

impl Backend for MemoryVaultStore {
    async fn transact<T: Send + 'static>(
        &self,
        vault: &VaultName,
        _selection: Selection<'_>,
        write: bool,
        now: UnixMillis,
        command: impl FnOnce(&mut VaultState, &Ctx) -> Outcome<T> + Send + 'static,
    ) -> StoreResult<T> {
        if write {
            self.write(vault, now, command)
        } else {
            self.read(vault, now, command)
        }
    }
    async fn sweep(&self, now: UnixMillis, limit: usize) -> Result<SweepReport, StoreError> {
        let mut vaults = self.lock();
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{NewVersion, Payload};
    use azcipher_wire::{Attributes, ObjectKind, ObjectVersion, Secret};
    use std::panic::{AssertUnwindSafe, catch_unwind};

    #[test]
    fn a_panic_in_a_write_changes_nothing_and_later_requests_work() {
        let store = MemoryVaultStore::default();
        let vault: VaultName = "default".parse().unwrap();
        let now = UnixMillis::new(1_767_225_600_000);
        let name = "kept".parse().unwrap();
        let new = NewVersion {
            version: "0123456789abcdef0123456789abcdef"
                .parse::<ObjectVersion>()
                .unwrap(),
            attributes: Attributes::default(),
            tags: None,
            content_type: None,
            payload: Payload::Secret(Secret::new("value".to_owned())),
            verb: "set",
        };
        let set = store.write(&vault, now, |state, ctx| {
            state.append(ObjectKind::Secret, &name, new, ctx)
        });
        assert!(set.unwrap().is_ok());

        let panicked = catch_unwind(AssertUnwindSafe(|| {
            store.write(&vault, now, |state, _| -> Outcome<()> {
                state.active.clear();
                panic!("halfway through")
            })
        }));
        assert!(panicked.is_err());

        let kept = store.read(&vault, now, |state, _| Ok(state.active.len()));
        assert_eq!(kept.unwrap().unwrap(), 1);
    }
}
