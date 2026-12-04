//! The crate error: a Key Vault wire rejection, or a backend failure the caller did not cause.

use azcipher_wire::KeyVaultError;
use std::fmt;

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum CryptoError {
    /// A request Key Vault rejects on the wire; write it with [`KeyVaultError::to_response`].
    Rejected(KeyVaultError),
    /// The crypto backend failed, or persisted key material could not be loaded. Never a
    /// client error; `azcipher-server` should answer it as an internal failure.
    Backend(&'static str),
}

impl CryptoError {
    /// The wire rejection, if this is one.
    pub fn rejection(&self) -> Option<&KeyVaultError> {
        match self {
            Self::Rejected(error) => Some(error),
            Self::Backend(_) => None,
        }
    }
}

impl From<KeyVaultError> for CryptoError {
    fn from(error: KeyVaultError) -> Self {
        Self::Rejected(error)
    }
}

impl fmt::Display for CryptoError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Rejected(error) => error.fmt(formatter),
            Self::Backend(context) => write!(formatter, "crypto backend failure: {context}"),
        }
    }
}

impl std::error::Error for CryptoError {}

/// Recorded for oversized plaintext and corrupt ciphertext (`keys-edge-cases.json`).
pub(crate) fn parameter_incorrect() -> CryptoError {
    KeyVaultError::bad_parameter("The parameter is incorrect.\r\n").into()
}

pub(crate) fn backend<E>(context: &'static str) -> impl FnOnce(E) -> CryptoError {
    move |_| CryptoError::Backend(context)
}
