//! Both engines apply the same domain transitions; only snapshot selection and commit differ.

use crate::state::{Ctx, Failure, Outcome, VaultState};
use crate::{StoreError, StoreResult, SweepReport, UnixMillis};
use azcipher_wire::{ObjectKind, ObjectName, VaultName};
use std::future::Future;

#[derive(Clone, Copy)]
pub(crate) enum Selection<'a> {
    Family(&'a ObjectName),
    Active(ObjectKind),
    Deleted(ObjectKind, Option<&'a ObjectName>),
    Contacts,
    Issuer(&'a ObjectName),
    Issuers,
}

pub(crate) trait Backend: Send + Sync {
    fn transact<T: Send + 'static>(
        &self,
        vault: &VaultName,
        selection: Selection<'_>,
        write: bool,
        now: UnixMillis,
        command: impl FnOnce(&mut VaultState, &Ctx) -> Outcome<T> + Send + 'static,
    ) -> impl Future<Output = StoreResult<T>> + Send;

    fn sweep(
        &self,
        now: UnixMillis,
        limit: usize,
    ) -> impl Future<Output = Result<SweepReport, StoreError>> + Send;
}

pub(crate) fn split<T>(outcome: Outcome<T>) -> StoreResult<T> {
    match outcome {
        Ok(value) => Ok(Ok(value)),
        Err(Failure::Domain(error)) => Ok(Err(error)),
        Err(Failure::Store(error)) => Err(error),
    }
}
