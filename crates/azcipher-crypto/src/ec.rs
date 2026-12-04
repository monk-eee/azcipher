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

    pub(crate) fn public_key_der(&self) -> &[u8] {
        self.pair.public_key().as_ref()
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

    /// Signs a pre-hashed digest and encodes the `(r, s)` pair as canonical ASN.1 DER
    /// (`SEQUENCE { INTEGER r, INTEGER s }`) for X.509 certificates and PKCS#10 CSRs.
    pub(crate) fn sign_x509(
        &self,
        alg: SignatureAlgorithm,
        digest: &[u8],
    ) -> Result<Vec<u8>, CryptoError> {
        let fixed = self.sign(alg, digest)?;
        encode_ecdsa_der(&fixed)
    }

    pub(crate) fn verify_x509(
        &self,
        alg: SignatureAlgorithm,
        digest: &[u8],
        signature: &[u8],
    ) -> Result<bool, CryptoError> {
        let digest = import_digest(alg, digest)?;
        let public = UnparsedPublicKey::new(
            verification_asn1(self.curve),
            self.pair.public_key().as_ref(),
        );
        Ok(public.verify_digest(&digest, signature).is_ok())
    }
}

fn verification_asn1(curve: KeyCurve) -> &'static EcdsaVerificationAlgorithm {
    match curve {
        KeyCurve::P256 => &signature::ECDSA_P256_SHA256_ASN1,
        KeyCurve::P384 => &signature::ECDSA_P384_SHA384_ASN1,
        KeyCurve::P521 => &signature::ECDSA_P521_SHA512_ASN1,
        KeyCurve::P256K => &signature::ECDSA_P256K1_SHA256_ASN1,
    }
}

/// Encodes fixed-width IEEE P1363 `r || s` bytes into canonical ASN.1 DER.
fn encode_ecdsa_der(fixed: &[u8]) -> Result<Vec<u8>, CryptoError> {
    if fixed.is_empty() || !fixed.len().is_multiple_of(2) {
        return Err(CryptoError::Backend("unexpected ECDSA signature width"));
    }
    let (r, s) = fixed.split_at(fixed.len() / 2);
    let mut body = Vec::with_capacity(fixed.len() + 6);
    push_der_uint(&mut body, r)?;
    push_der_uint(&mut body, s)?;
    let mut out = Vec::with_capacity(body.len() + 4);
    out.push(0x30);
    push_der_len(&mut out, body.len())?;
    out.extend_from_slice(&body);
    Ok(out)
}

fn push_der_uint(out: &mut Vec<u8>, bytes: &[u8]) -> Result<(), CryptoError> {
    let first_nonzero = bytes
        .iter()
        .position(|&b| b != 0)
        .unwrap_or(bytes.len().saturating_sub(1));
    let trimmed = bytes.get(first_nonzero..).unwrap_or(&[0]);
    let needs_pad = trimmed.first().is_some_and(|&b| b & 0x80 != 0);
    let len = trimmed.len() + usize::from(needs_pad);
    out.push(0x02);
    push_der_len(out, len)?;
    if needs_pad {
        out.push(0x00);
    }
    out.extend_from_slice(trimmed);
    Ok(())
}

fn push_der_len(out: &mut Vec<u8>, len: usize) -> Result<(), CryptoError> {
    if len < 0x80 {
        out.push(u8::try_from(len).map_err(|_| CryptoError::Backend("DER length overflow"))?);
    } else if len <= 0xff {
        out.push(0x81);
        out.push(u8::try_from(len).map_err(|_| CryptoError::Backend("DER length overflow"))?);
    } else {
        return Err(CryptoError::Backend("DER length exceeds ECDSA bounds"));
    }
    Ok(())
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

pub(crate) const fn field_len(curve: KeyCurve) -> usize {
    match curve {
        KeyCurve::P256 | KeyCurve::P256K => 32,
        KeyCurve::P384 => 48,
        KeyCurve::P521 => 66,
    }
}

pub(crate) fn pad(bytes: &[u8], width: usize) -> Option<Vec<u8>> {
    let mut padded = vec![0; width.checked_sub(bytes.len())?];
    padded.extend_from_slice(bytes);
    Some(padded)
}
