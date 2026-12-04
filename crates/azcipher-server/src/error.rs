//! Failures inside one request, and how each becomes an HTTP response.
//!
//! Key Vault rejections keep their recorded status and JSON shape. Store and crypto-backend
//! failures are never client errors and never successful responses: they become `500` with an
//! emulator-chosen `InternalServerError` body whose message carries no secret material.

use azcipher_crypto::CryptoError;
use azcipher_store::{StoreError, StoreResult};
use azcipher_wire::KeyVaultError;
use std::fmt;

#[derive(Debug)]
pub(crate) enum Failure {
    /// A Key Vault wire rejection.
    Wire(KeyVaultError),
    /// The store could not run or commit the command.
    Store(StoreError),
    /// A crypto backend failure, or persisted material that no longer loads.
    Internal(&'static str),
}

pub(crate) type Outcome<T> = Result<T, Failure>;

impl From<KeyVaultError> for Failure {
    fn from(error: KeyVaultError) -> Self {
        Self::Wire(error)
    }
}

impl From<StoreError> for Failure {
    fn from(error: StoreError) -> Self {
        Self::Store(error)
    }
}

impl From<CryptoError> for Failure {
    fn from(error: CryptoError) -> Self {
        match error {
            CryptoError::Rejected(error) => Self::Wire(error),
            CryptoError::Backend(context) => Self::Internal(context),
        }
    }
}

impl fmt::Display for Failure {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Wire(error) => error.fmt(formatter),
            Self::Store(error) => write!(formatter, "vault store failure: {error}"),
            Self::Internal(context) => write!(formatter, "internal failure: {context}"),
        }
    }
}

impl std::error::Error for Failure {}

/// Flattens a store result: persistence failure first, then the Key Vault outcome.
pub(crate) fn run<T>(result: StoreResult<T>) -> Outcome<T> {
    Ok(result??)
}
