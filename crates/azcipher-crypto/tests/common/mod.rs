//! Key fixtures shared by the integration tests.

#![allow(
    dead_code,
    reason = "each test crate uses a different subset of these fixtures"
)]

use aws_lc_rs::encoding::AsBigEndian;
use aws_lc_rs::signature::{self, EcdsaKeyPair, EcdsaSigningAlgorithm};
use azcipher_crypto::{CryptoError, VaultKey, VaultSku};
use azcipher_wire::{
    Base64Url, JsonWebKey, KeyCreateParameters, KeyCurve, KeyImportParameters, KeyVaultError,
    Secret,
};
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

/// The full private JWK of `key`, rebuilt from its PKCS#8 export.
pub fn private_jwk(key: &VaultKey) -> JsonWebKey {
    let der = key.to_pkcs8().unwrap();
    let mut jwk = key.public_jwk(KID, vec![]);
    jwk.kid = None;
    jwk.key_ops = None;
    let secret = |bytes: &[u8]| Some(Secret::new(Base64Url::new(bytes.to_vec())));
    match key.curve() {
        None => {
            let integers = rsa_private_key_integers(der.expose());
            let [_, _, _, d, p, q, dp, dq, qi] = integers.as_slice() else {
                panic!("unexpected RSAPrivateKey shape");
            };
            jwk.d = secret(d);
            jwk.p = secret(p);
            jwk.q = secret(q);
            jwk.dp = secret(dp);
            jwk.dq = secret(dq);
            jwk.qi = secret(qi);
        }
        Some(curve) => {
            let pair = EcdsaKeyPair::from_pkcs8(signing_alg(curve), der.expose()).unwrap();
            jwk.d = secret(pair.private_key().as_be_bytes().unwrap().as_ref());
        }
    }
    jwk
}

fn signing_alg(curve: KeyCurve) -> &'static EcdsaSigningAlgorithm {
    match curve {
        KeyCurve::P256 => &signature::ECDSA_P256_SHA256_FIXED_SIGNING,
        KeyCurve::P384 => &signature::ECDSA_P384_SHA384_FIXED_SIGNING,
        KeyCurve::P521 => &signature::ECDSA_P521_SHA512_FIXED_SIGNING,
        KeyCurve::P256K => &signature::ECDSA_P256K1_SHA256_FIXED_SIGNING,
    }
}

/// Walks `PrivateKeyInfo { version, algorithm, OCTET STRING { RSAPrivateKey } }` and returns
/// the nine `RSAPrivateKey` integers without DER sign bytes.
fn rsa_private_key_integers(pkcs8: &[u8]) -> Vec<Vec<u8>> {
    let (_, info) = tlv(pkcs8);
    let (_, rest) = split(info);
    let (_, rest) = split(rest);
    let (octets, _) = split(rest);
    let (_, rsa_private_key) = tlv(octets);
    let (_, mut fields) = tlv(rsa_private_key);
    let mut integers = Vec::new();
    while !fields.is_empty() {
        let (field, rest) = split(fields);
        let (_, value) = tlv(field);
        let start = value
            .iter()
            .position(|&byte| byte != 0)
            .unwrap_or(value.len());
        integers.push(value[start..].to_vec());
        fields = rest;
    }
    integers
}

/// `(header_len, contents)` of the DER element at the start of `input`.
fn tlv(input: &[u8]) -> (usize, &[u8]) {
    let (header, len) = match input[1] {
        short if short < 0x80 => (2, usize::from(short)),
        long => {
            let count = usize::from(long & 0x7f);
            let len = input[2..2 + count]
                .iter()
                .fold(0, |acc, &byte| (acc << 8) | usize::from(byte));
            (2 + count, len)
        }
    };
    (header, &input[header..header + len])
}

fn split(input: &[u8]) -> (&[u8], &[u8]) {
    let (header, contents) = tlv(input);
    input.split_at(header + contents.len())
}
