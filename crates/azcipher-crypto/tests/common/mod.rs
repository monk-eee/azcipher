//! Key fixtures shared by the integration tests.

#![allow(
    dead_code,
    reason = "each test crate uses a different subset of these fixtures"
)]

use azcipher_crypto::{CryptoError, VaultKey, VaultSku};
use azcipher_wire::{JsonWebKey, KeyCreateParameters, KeyImportParameters, KeyVaultError};
use serde_json::json;

pub const KID: &str = "https://vault.example/keys/k/0123456789abcdef0123456789abcdef";

pub fn create(body: serde_json::Value) -> KeyCreateParameters {
    serde_json::from_value(body).unwrap()
}

pub fn rsa(bits: u32) -> VaultKey {
    VaultKey::generate(
        &create(json!({"kty": "RSA", "key_size": bits})),
        VaultSku::Standard,
    )
    .unwrap()
}

pub fn ec(curve: &str) -> VaultKey {
    VaultKey::generate(
        &create(json!({"kty": "EC", "crv": curve})),
        VaultSku::Standard,
    )
    .unwrap()
}

pub fn rejection<T: std::fmt::Debug>(result: Result<T, CryptoError>) -> KeyVaultError {
    result.unwrap_err().rejection().cloned().unwrap()
}

pub fn import(jwk: JsonWebKey, hsm: Option<bool>, sku: VaultSku) -> Result<VaultKey, CryptoError> {
    let params = KeyImportParameters {
        key: jwk,
        hsm,
        attributes: None,
        tags: None,
    };
    VaultKey::import(&params, sku)
}

/// A private import request with no explicit operations.
pub fn private_jwk(key: &VaultKey) -> JsonWebKey {
    let mut jwk = key.private_jwk(vec![]).unwrap();
    jwk.key_ops = None;
    jwk
}
