//! Bounded lifecycle maintenance on the shared clock ([ADR-0010]).
//!
//! Each pass takes one sampled instant. Purge sweeps delegate to the store, which removes a
//! deleted history only once `now >= scheduled_purge_at` and rechecks that under its writer.
//! Rotation passes evaluate each stored key rotation policy's `Rotate` triggers against the
//! current version: the new version and its creation time commit together in one append, and
//! that creation time is the due marker, so re-evaluating the same instant never rotates twice.
//!
//! [ADR-0010]: https://github.com/monk-eee/azcipher/blob/main/docs/adr.d/0010-seeding-fault-injection-and-sdk-matrix.md

use crate::VaultService;
use crate::dispatch::Call;
use crate::error::{Failure, Outcome, run};
use crate::keys::parse_duration;
use azcipher_store::{ObjectView, PageRequest, Policy, SweepReport, UnixMillis, VaultStore};
use azcipher_wire::{Domain, KeyRotationPolicy, ObjectKind, RotationActionType, VaultName};
use ohno::{AppError, app_err};

/// Tombstones one sweep removes at most; `SweepReport::more_due` asks for another pass.
pub const MAX_SWEEP_PURGES: usize = 256;

/// Keys one rotation pass rotates at most; `RotationReport::more_due` asks for another pass.
pub const MAX_ROTATIONS_PER_PASS: usize = 64;

const MILLIS_PER_SECOND: i64 = 1000;

/// What one [`VaultService::evaluate_key_rotations`] pass did.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct RotationReport {
    /// Keys with a stored rotation policy that were checked.
    pub evaluated: usize,
    pub rotated: usize,
    /// More keys were due than [`MAX_ROTATIONS_PER_PASS`] allowed.
    pub more_due: bool,
}

/// The instant a trigger fires for `current`, in Unix milliseconds.
fn trigger_at(policy: &KeyRotationPolicy, current: &ObjectView) -> Option<i64> {
    let created = current.record.created.get();
    let millis = |raw: &str| {
        parse_duration(raw)
            .ok()
            .and_then(|seconds| seconds.checked_mul(MILLIS_PER_SECOND))
    };
    policy
        .lifetime_actions
        .iter()
        .filter(|action| action.action.action_type == RotationActionType::Rotate)
        .filter_map(|action| {
            let trigger = &action.trigger;
            if let Some(after) = trigger.time_after_create.as_deref() {
                created.checked_add(millis(after)?)
            } else {
                let expires = current
                    .record
                    .attributes
                    .exp?
                    .checked_mul(MILLIS_PER_SECOND)?;
                expires.checked_sub(millis(trigger.time_before_expiry.as_deref()?)?)
            }
        })
        // Emulator-chosen: a version created inside its own rotation window does not rotate
        // again, so a `timeBeforeExpiry` longer than the new validity cannot loop.
        .filter(|&due| due > created)
        .min()
}

impl<S: VaultStore> VaultService<S> {
    /// Purges deleted histories whose retention ended at or before `now`: still recoverable
    /// one millisecond before the deadline, gone and reusable at it.
    pub async fn sweep_expired_deletions(&self, now: UnixMillis) -> Result<SweepReport, AppError> {
        self.store
            .sweep_expired(now, MAX_SWEEP_PURGES)
            .await
            .map_err(|error| app_err!("purge sweep failed: {error}"))
    }

    /// Rotates every key whose stored rotation policy is due at `now`, once.
    pub async fn evaluate_key_rotations(
        &self,
        now: UnixMillis,
    ) -> Result<RotationReport, AppError> {
        let mut report = RotationReport::default();
        for vault in &self.vaults {
            if !self
                .rotate_vault(vault, now, &mut report)
                .await
                .map_err(|failure| app_err!("rotation pass for vault {vault} failed: {failure}"))?
            {
                break;
            }
        }
        Ok(report)
    }

    /// One sample of the shared clock drives a purge sweep, then a rotation pass.
    pub async fn run_maintenance(&self) -> Result<(SweepReport, RotationReport), AppError> {
        let now = self.now();
        let swept = self.sweep_expired_deletions(now).await?;
        let rotated = self.evaluate_key_rotations(now).await?;
        Ok((swept, rotated))
    }

    /// Returns `false` once the pass budget is spent.
    async fn rotate_vault(
        &self,
        vault: &VaultName,
        now: UnixMillis,
        report: &mut RotationReport,
    ) -> Outcome<bool> {
        let call = Call {
            host: self.host_for(vault)?,
            vault: vault.clone(),
            api: self
                .versions
                .target(Domain::Keys)
                .cloned()
                .ok_or(Failure::Internal("no target api-version"))?,
            now,
        };
        let mut page = PageRequest::default();
        loop {
            let listed = run(self.store.list(vault, ObjectKind::Key, &page, now).await)?;
            for view in listed.items.iter().filter(|view| !view.record.managed) {
                let policy = run(self
                    .store
                    .get_policy(vault, ObjectKind::Key, &view.name, now)
                    .await)?;
                let Some(Policy::KeyRotation(policy)) = policy else {
                    continue;
                };
                report.evaluated += 1;
                // `list` and `get_policy` read one committed snapshot each; re-read the
                // current version so the trigger uses the version a rotation would replace.
                let current = run(self
                    .store
                    .get(vault, ObjectKind::Key, &view.name, None, now)
                    .await)?;
                if !trigger_at(&policy, &current).is_some_and(|due| due <= now.get()) {
                    continue;
                }
                if report.rotated == MAX_ROTATIONS_PER_PASS {
                    report.more_due = true;
                    return Ok(false);
                }
                self.rotate(&call, &view.name).await?;
                report.rotated += 1;
            }
            match listed.next {
                Some(token) => page.token = Some(token),
                None => return Ok(true),
            }
        }
    }
}
