//! Key material at the store boundary, and random identifiers.
//!
//! The store persists a key version as its full private JWK ([ADR-0007]); `azcipher-crypto`
//! exports it with [`VaultKey::private_jwk`] and reloads it with
//! [`VaultKey::from_stored_jwk`].
//!
//! [ADR-0007]: https://github.com/monk-eee/azcipher/blob/main/docs/adr.d/0007-vault-store-and-backup-format.md

use crate::error::{Failure, Outcome};
use azcipher_crypto::{VaultKey, default_key_ops};
use azcipher_wire::{JsonWebKey, KeyOperation, ObjectVersion};

/// Reloads a stored private JWK; the SKU was enforced when the key was written.
pub(crate) fn load(jwk: &JsonWebKey) -> Outcome<VaultKey> {
    Ok(VaultKey::from_stored_jwk(jwk)?)
}

/// The permitted operations recorded on a stored JWK.
pub(crate) fn key_ops(jwk: &JsonWebKey) -> Vec<KeyOperation> {
    jwk.key_ops
        .clone()
        .unwrap_or_else(|| default_key_ops(jwk.kty))
}

fn random_hex() -> Outcome<String> {
    let mut bytes = [0u8; 16];
    aws_lc_rs::rand::fill(&mut bytes).map_err(|_| Failure::Internal("random generator"))?;
    Ok(bytes.iter().map(|byte| format!("{byte:02x}")).collect())
}

/// A fresh 32-character lowercase hexadecimal object version.
pub(crate) fn new_version() -> Outcome<ObjectVersion> {
    Ok(random_hex()?.parse()?)
}

/// A fresh certificate operation `request_id`.
pub(crate) fn new_request_id() -> Outcome<String> {
    random_hex()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn versions_are_random_lowercase_hex() {
        let (a, b) = (new_version().unwrap(), new_version().unwrap());
        assert_ne!(a, b);
        assert_eq!(a.as_str().len(), 32);
    }
}
