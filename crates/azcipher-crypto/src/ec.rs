//! NIST and secp256k1 EC keys over `aws-lc-rs`: generation, PKCS#8 persistence, and ECDSA on a
//! pre-hashed digest with fixed-width IEEE P1363 (`r || s`) signatures.

use crate::error::{CryptoError, backend};
use crate::key::import_digest;
use aws_lc_rs::signature::{
    self, EcdsaKeyPair, EcdsaSigningAlgorithm, EcdsaVerificationAlgorithm, KeyPair as _,
    UnparsedPublicKey,
};
use azcipher_wire::{JsonWebKey, KeyCurve, KeyVaultError, Secret, SignatureAlgorithm};

/// Recorded for an EC import without `d` (`keys-edge-cases.json#import_jwk_missing_private_d`)
/// and reused for every other unusable EC JWK.
const INVALID_JWK: &str = "EC key is not valid - cannot instantiate crypto service.";

pub(crate) struct EcKey {
    curve: KeyCurve,
    pair: EcdsaKeyPair,
}

impl EcKey {
    pub(crate) fn generate(curve: KeyCurve) -> Result<Self, CryptoError> {
        let pair = EcdsaKeyPair::generate(signing(curve)).map_err(backend("EC key generation"))?;
        Ok(Self { curve, pair })
    }

    pub(crate) fn from_pkcs8(curve: KeyCurve, der: &[u8]) -> Result<Self, CryptoError> {
        let pair =
            EcdsaKeyPair::from_pkcs8(signing(curve), der).map_err(backend("EC PKCS#8 load"))?;
        Ok(Self { curve, pair })
    }

    /// Requires `crv`, `x`, `y`, and `d`; short big-endian members are left-padded.
    pub(crate) fn from_jwk(jwk: &JsonWebKey) -> Result<Self, CryptoError> {
        let invalid = || CryptoError::from(KeyVaultError::bad_parameter(INVALID_JWK));
        let (Some(curve), Some(x), Some(y), Some(d)) = (jwk.crv, &jwk.x, &jwk.y, &jwk.d) else {
            return Err(invalid());
        };
        let width = field_len(curve);
        let private = pad(d.expose().as_bytes(), width).ok_or_else(invalid)?;
        let mut point = vec![0x04];
        point.extend(pad(x.as_bytes(), width).ok_or_else(invalid)?);
        point.extend(pad(y.as_bytes(), width).ok_or_else(invalid)?);
        let pair = EcdsaKeyPair::from_private_key_and_public_key(signing(curve), &private, &point)
            .map_err(|_| invalid())?;
        Ok(Self { curve, pair })
    }

    pub(crate) fn curve(&self) -> KeyCurve {
        self.curve
    }

    pub(crate) fn to_pkcs8(&self) -> Result<Secret<Vec<u8>>, CryptoError> {
        let document = self
            .pair
            .to_pkcs8v1()
            .map_err(backend("EC PKCS#8 encode"))?;
        Ok(Secret::new(document.as_ref().to_vec()))
    }

    /// The fixed-width affine coordinates `(x, y)`.
    pub(crate) fn public_coordinates(&self) -> (Vec<u8>, Vec<u8>) {
        let point = self.pair.public_key().as_ref();
        let coordinates = point.get(1..).unwrap_or_default();
        let (x, y) = coordinates.split_at(coordinates.len() / 2);
        (x.to_vec(), y.to_vec())
    }

    /// The only signature algorithm this key's curve accepts.
    pub(crate) fn algorithm(&self) -> SignatureAlgorithm {
        match self.curve {
            KeyCurve::P256 => SignatureAlgorithm::ES256,
            KeyCurve::P384 => SignatureAlgorithm::ES384,
            KeyCurve::P521 => SignatureAlgorithm::ES512,
            KeyCurve::P256K => SignatureAlgorithm::ES256K,
        }
    }

    pub(crate) fn sign(
        &self,
        alg: SignatureAlgorithm,
        digest: &[u8],
    ) -> Result<Vec<u8>, CryptoError> {
        let digest = import_digest(alg, digest)?;
        let signature = self
            .pair
            .sign_digest(&digest)
            .map_err(backend("ECDSA sign"))?;
        Ok(signature.as_ref().to_vec())
    }

    pub(crate) fn verify(
        &self,
        alg: SignatureAlgorithm,
        digest: &[u8],
        signature: &[u8],
    ) -> Result<bool, CryptoError> {
        let digest = import_digest(alg, digest)?;
        let public =
            UnparsedPublicKey::new(verification(self.curve), self.pair.public_key().as_ref());
        Ok(public.verify_digest(&digest, signature).is_ok())
    }
}

fn signing(curve: KeyCurve) -> &'static EcdsaSigningAlgorithm {
    match curve {
        KeyCurve::P256 => &signature::ECDSA_P256_SHA256_FIXED_SIGNING,
        KeyCurve::P384 => &signature::ECDSA_P384_SHA384_FIXED_SIGNING,
        KeyCurve::P521 => &signature::ECDSA_P521_SHA512_FIXED_SIGNING,
        KeyCurve::P256K => &signature::ECDSA_P256K1_SHA256_FIXED_SIGNING,
    }
}

fn verification(curve: KeyCurve) -> &'static EcdsaVerificationAlgorithm {
    match curve {
        KeyCurve::P256 => &signature::ECDSA_P256_SHA256_FIXED,
        KeyCurve::P384 => &signature::ECDSA_P384_SHA384_FIXED,
        KeyCurve::P521 => &signature::ECDSA_P521_SHA512_FIXED,
        KeyCurve::P256K => &signature::ECDSA_P256K1_SHA256_FIXED,
    }
}

const fn field_len(curve: KeyCurve) -> usize {
    match curve {
        KeyCurve::P256 | KeyCurve::P256K => 32,
        KeyCurve::P384 => 48,
        KeyCurve::P521 => 66,
    }
}

fn pad(bytes: &[u8], width: usize) -> Option<Vec<u8>> {
    let mut padded = vec![0; width.checked_sub(bytes.len())?];
    padded.extend_from_slice(bytes);
    Some(padded)
}
