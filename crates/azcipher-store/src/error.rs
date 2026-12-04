//! Persistence failures, kept apart from Key Vault domain errors.
//!
//! Every store command returns [`StoreResult`]: the outer `Result` reports whether the store
//! could run the command at all; the inner one is the Key Vault outcome. A persistence failure
//! is never a successful domain operation, and only the server chooses the HTTP response.

use azcipher_wire::{ErrorCode, InnerErrorCode, KeyVaultError, ObjectKind, ObjectName};
use std::fmt;

/// `Ok(Ok(value))` on success, `Ok(Err(domain))` for a Key Vault error, `Err(store)` when the
/// command could not be executed or committed.
pub type StoreResult<T> = Result<Result<T, KeyVaultError>, StoreError>;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum StoreErrorKind {
    /// The backend cannot serve requests (for example a poisoned lock).
    Unavailable,
    /// The commit was aborted before any state changed.
    CommitFailed,
    /// The caller issued a command the store does not accept for this object kind.
    InvalidCommand,
    /// Retention arithmetic overflowed the timestamp range.
    TimeOverflow,
}

/// A failure of the store itself. Messages never include secret values or key material.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct StoreError {
    kind: StoreErrorKind,
    message: String,
}

impl StoreError {
    pub(crate) fn new(kind: StoreErrorKind, message: impl Into<String>) -> Self {
        Self {
            kind,
            message: message.into(),
        }
    }

    pub(crate) fn invalid_command(message: impl Into<String>) -> Self {
        Self::new(StoreErrorKind::InvalidCommand, message)
    }

    pub fn kind(&self) -> StoreErrorKind {
        self.kind
    }

    pub fn message(&self) -> &str {
        &self.message
    }
}

impl fmt::Display for StoreError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{:?}: {}", self.kind, self.message)
    }
}

impl std::error::Error for StoreError {}

pub(crate) const fn noun(kind: ObjectKind) -> &'static str {
    match kind {
        ObjectKind::Secret => "secret",
        ObjectKind::Key => "key",
        ObjectKind::Certificate => "certificate",
    }
}

pub(crate) const fn collection(kind: ObjectKind) -> &'static str {
    match kind {
        ObjectKind::Secret => "secrets",
        ObjectKind::Key => "keys",
        ObjectKind::Certificate => "certificates",
    }
}

/// `403 Forbidden` for a direct write to a certificate's backing key or secret. The sentence
/// matches `certificates-edge-cases.json`; the truncated help link that follows is omitted.
pub(crate) fn managed_by_key_vault(kind: ObjectKind, verb: &str) -> KeyVaultError {
    let (object, inner) = match kind {
        ObjectKind::Key => ("Key", InnerErrorCode::KeyManagedByKeyVault),
        ObjectKind::Secret | ObjectKind::Certificate => {
            ("secret", InnerErrorCode::SecretManagedByKeyVault)
        }
    };
    KeyVaultError::new(
        ErrorCode::Forbidden,
        format!(
            "Operation \"{verb}\" is not allowed on this {object}, since it is associated with a \
             certificate. Perform the operation on the corresponding certificate."
        ),
    )
    .with_inner(inner)
}

/// `409 Conflict` for restoring over an active or deleted name. The recorded samples are
/// truncated and quote the full object URL; the store only knows the logical path.
pub(crate) fn restore_conflict(
    kind: ObjectKind,
    name: &ObjectName,
    version: &str,
) -> KeyVaultError {
    let noun = noun(kind);
    KeyVaultError::new(
        ErrorCode::Conflict,
        format!(
            "There was a conflict restoring the {noun} '{}/{name}/{version}'. This can happen if \
             either: a second {noun} with the same name was created after the first was deleted, \
             or the {noun} is deleted but recoverable.",
            collection(kind)
        ),
    )
}

/// Transient `409 Conflict` raised only by fault injection. `azcipher-wire` has no
/// `ObjectIsBeingDeleted` inner code yet, so the error carries none.
pub(crate) fn being_deleted(kind: ObjectKind, name: &ObjectName) -> KeyVaultError {
    let title = match kind {
        ObjectKind::Secret => "Secret",
        ObjectKind::Key => "Key",
        ObjectKind::Certificate => "Certificate",
    };
    KeyVaultError::new(
        ErrorCode::Conflict,
        format!("{title} {name} is currently being deleted."),
    )
}

/// Emulator-chosen: a certificate never adopts an unrelated key or secret of the same name.
pub(crate) fn name_owned_by_other(kind: ObjectKind, name: &ObjectName) -> KeyVaultError {
    KeyVaultError::new(
        ErrorCode::Conflict,
        format!(
            "A {} named {name} already exists and is not managed by a certificate.",
            noun(kind)
        ),
    )
}

/// Recorded in `certificates-edge-cases.json` for merging into a completed operation.
pub(crate) fn pending_already_complete() -> KeyVaultError {
    KeyVaultError::new(ErrorCode::Conflict, "A pending object is already complete.")
}

/// Emulator-chosen: merge after cancellation was requested never publishes.
pub(crate) fn pending_cancelled() -> KeyVaultError {
    KeyVaultError::new(
        ErrorCode::Conflict,
        "The pending certificate operation was cancelled.",
    )
}

/// Emulator-chosen: a version identifier that already exists in the history.
pub(crate) fn version_exists(kind: ObjectKind, name: &ObjectName) -> KeyVaultError {
    KeyVaultError::new(
        ErrorCode::Conflict,
        format!(
            "The {} {name} already has the requested version.",
            noun(kind)
        ),
    )
}
