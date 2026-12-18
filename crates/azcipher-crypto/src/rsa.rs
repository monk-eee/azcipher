//! RSA keys over `aws-lc-rs`: generation, PKCS#8 persistence, pre-hashed PKCS#1 v1.5 and PSS
//! signatures, and OAEP / OAEP-256 / PKCS#1 v1.5 encryption.

use crate::error::{CryptoError, backend, parameter_incorrect};
use crate::key::import_digest;
use aws_lc_rs::encoding::AsDer;
use aws_lc_rs::rsa::{
    KeyPair, KeyPairComponents, KeySize, OAEP_SHA1_MGF1SHA1, OAEP_SHA256_MGF1SHA256, OaepAlgorithm,
    OaepPrivateDecryptingKey, OaepPublicEncryptingKey, Pkcs1PrivateDecryptingKey,
    Pkcs1PublicEncryptingKey, PrivateDecryptingKey, PublicKeyComponents,
};
use aws_lc_rs::signature::{self, KeyPair as _, RsaEncoding, RsaParameters, UnparsedPublicKey};
use azcipher_wire::{
    EncryptionAlgorithm, JsonWebKey, KeyVaultError, RsaKeySize, Secret, SignatureAlgorithm,
};

/// Emulator-chosen by analogy with the recorded EC import rejection.
const INVALID_JWK: &str = "RSA key is not valid - cannot instantiate crypto service.";

pub(crate) struct RsaKey {
    signing: KeyPair,
    oaep: OaepPrivateDecryptingKey,
    pkcs1: Pkcs1PrivateDecryptingKey,
    oaep_public: OaepPublicEncryptingKey,
    pkcs1_public: Pkcs1PublicEncryptingKey,
}

impl RsaKey {
    pub(crate) fn generate(size: RsaKeySize) -> Result<Self, CryptoError> {
        let size = match size.bits() {
            2048 => KeySize::Rsa2048,
            3072 => KeySize::Rsa3072,
            4096 => KeySize::Rsa4096,
            _ => return Err(CryptoError::Backend("unsupported RSA key size")),
        };
        Self::from_signing(KeyPair::generate(size).map_err(backend("RSA key generation"))?)
    }

    pub(crate) fn from_pkcs8(der: &[u8]) -> Result<Self, CryptoError> {
        Self::from_signing(KeyPair::from_pkcs8(der).map_err(backend("RSA PKCS#8 load"))?)
    }

    /// Requires every private member, including the CRT parameters.
    pub(crate) fn from_jwk(jwk: &JsonWebKey) -> Result<Self, CryptoError> {
        let invalid = || CryptoError::from(KeyVaultError::bad_parameter(INVALID_JWK));
        let (Some(n), Some(e), Some(d), Some(p), Some(q), Some(dp), Some(dq), Some(qi)) = (
            &jwk.n, &jwk.e, &jwk.d, &jwk.p, &jwk.q, &jwk.dp, &jwk.dq, &jwk.qi,
        ) else {
            return Err(invalid());
        };
        let components = KeyPairComponents {
            public_key: PublicKeyComponents {
                n: strip_leading_zeros(n.as_bytes()),
                e: strip_leading_zeros(e.as_bytes()),
            },
            d: d.expose().as_bytes(),
            p: p.expose().as_bytes(),
            q: q.expose().as_bytes(),
            dP: dp.expose().as_bytes(),
            dQ: dq.expose().as_bytes(),
            qInv: qi.expose().as_bytes(),
        };
        let signing = KeyPair::from_components(&components).map_err(|_| invalid())?;
        Self::from_signing(signing)
    }

    fn from_signing(signing: KeyPair) -> Result<Self, CryptoError> {
        let der = signing.as_der().map_err(backend("RSA PKCS#8 encode"))?;
        let load = || {
            PrivateDecryptingKey::from_pkcs8(der.as_ref()).map_err(backend("RSA decrypting key"))
        };
        let oaep_key = load()?;
        let oaep_public = OaepPublicEncryptingKey::new(oaep_key.public_key())
            .map_err(backend("RSA OAEP public key"))?;
        let pkcs1_public = Pkcs1PublicEncryptingKey::new(oaep_key.public_key())
            .map_err(backend("RSA PKCS#1 public key"))?;
        Ok(Self {
            oaep: OaepPrivateDecryptingKey::new(oaep_key).map_err(backend("RSA OAEP key"))?,
            pkcs1: Pkcs1PrivateDecryptingKey::new(load()?).map_err(backend("RSA PKCS#1 key"))?,
            signing,
            oaep_public,
            pkcs1_public,
        })
    }

    pub(crate) fn to_pkcs8(&self) -> Result<Secret<Vec<u8>>, CryptoError> {
        let der = self
            .signing
            .as_der()
            .map_err(backend("RSA PKCS#8 encode"))?;
        Ok(Secret::new(der.as_ref().to_vec()))
    }

    pub(crate) fn bits(&self) -> u32 {
        u32::try_from(self.signing.public_modulus_len() * 8).unwrap_or(u32::MAX)
    }

    pub(crate) fn public_key_der(&self) -> &[u8] {
        self.signing.public_key().as_ref()
    }

    /// The public modulus and exponent, big-endian without leading zeros.
    pub(crate) fn public_components(&self) -> (Vec<u8>, Vec<u8>) {
        let public = self.signing.public_key();
        (
            public.modulus().big_endian_without_leading_zero().to_vec(),
            public.exponent().big_endian_without_leading_zero().to_vec(),
        )
    }

    pub(crate) fn sign(
        &self,
        alg: SignatureAlgorithm,
        digest: &[u8],
    ) -> Result<Vec<u8>, CryptoError> {
        let (encoding, _) = scheme(alg).ok_or(CryptoError::Backend("not an RSA algorithm"))?;
        let digest = import_digest(alg, digest)?;
        let mut signature = vec![0; self.signing.public_modulus_len()];
        self.signing
            .sign_digest(encoding, &digest, &mut signature)
            .map_err(backend("RSA sign"))?;
        Ok(signature)
    }

    pub(crate) fn verify(
        &self,
        alg: SignatureAlgorithm,
        digest: &[u8],
        signature: &[u8],
    ) -> Result<bool, CryptoError> {
        verify_rsa_digest(self.signing.public_key(), alg, digest, signature)
    }

    pub(crate) fn encrypt(
        &self,
        alg: EncryptionAlgorithm,
        plaintext: &[u8],
    ) -> Result<Vec<u8>, CryptoError> {
        let mut ciphertext = vec![0; self.signing.public_modulus_len()];
        let written = match oaep(alg) {
            Some(oaep) => {
                if plaintext.len() > self.oaep_public.max_plaintext_size(oaep) {
                    return Err(parameter_incorrect());
                }
                self.oaep_public
                    .encrypt(oaep, plaintext, &mut ciphertext, None)
                    .map_err(backend("RSA OAEP encrypt"))?
                    .len()
            }
            None => {
                if plaintext.len() > self.pkcs1_public.max_plaintext_size() {
                    return Err(parameter_incorrect());
                }
                self.pkcs1_public
                    .encrypt(plaintext, &mut ciphertext)
                    .map_err(backend("RSA PKCS#1 encrypt"))?
                    .len()
            }
        };
        ciphertext.truncate(written);
        Ok(ciphertext)
    }

    pub(crate) fn decrypt(
        &self,
        alg: EncryptionAlgorithm,
        ciphertext: &[u8],
    ) -> Result<Secret<Vec<u8>>, CryptoError> {
        if ciphertext.len() != self.signing.public_modulus_len() {
            return Err(parameter_incorrect());
        }
        let mut plaintext = vec![0; ciphertext.len()];
        let written = match oaep(alg) {
            Some(oaep) => self.oaep.decrypt(oaep, ciphertext, &mut plaintext, None),
            None => self.pkcs1.decrypt(ciphertext, &mut plaintext),
        }
        .map_err(|_| parameter_incorrect())?
        .len();
        plaintext.truncate(written);
        Ok(Secret::new(plaintext))
    }
}

/// Verify a pre-hashed signature without importing private key material.
pub fn verify_rsa_digest(
    key: &aws_lc_rs::rsa::PublicKey,
    alg: SignatureAlgorithm,
    digest: &[u8],
    signature: &[u8],
) -> Result<bool, CryptoError> {
    let (_, parameters) = scheme(alg).ok_or(CryptoError::Backend("not an RSA algorithm"))?;
    let digest = import_digest(alg, digest)?;
    let public = UnparsedPublicKey::new(parameters, key.as_ref());
    Ok(public.verify_digest(&digest, signature).is_ok())
}

fn scheme(alg: SignatureAlgorithm) -> Option<(&'static dyn RsaEncoding, &'static RsaParameters)> {
    Some(match alg {
        SignatureAlgorithm::RS256 => (
            &signature::RSA_PKCS1_SHA256,
            &signature::RSA_PKCS1_2048_8192_SHA256,
        ),
        SignatureAlgorithm::RS384 => (
            &signature::RSA_PKCS1_SHA384,
            &signature::RSA_PKCS1_2048_8192_SHA384,
        ),
        SignatureAlgorithm::RS512 => (
            &signature::RSA_PKCS1_SHA512,
            &signature::RSA_PKCS1_2048_8192_SHA512,
        ),
        SignatureAlgorithm::PS256 => (
            &signature::RSA_PSS_SHA256,
            &signature::RSA_PSS_2048_8192_SHA256,
        ),
        SignatureAlgorithm::PS384 => (
            &signature::RSA_PSS_SHA384,
            &signature::RSA_PSS_2048_8192_SHA384,
        ),
        SignatureAlgorithm::PS512 => (
            &signature::RSA_PSS_SHA512,
            &signature::RSA_PSS_2048_8192_SHA512,
        ),
        SignatureAlgorithm::ES256
        | SignatureAlgorithm::ES384
        | SignatureAlgorithm::ES512
        | SignatureAlgorithm::ES256K => return None,
    })
}

/// `None` selects PKCS#1 v1.5 (`RSA1_5`).
fn oaep(alg: EncryptionAlgorithm) -> Option<&'static OaepAlgorithm> {
    match alg {
        EncryptionAlgorithm::RsaOaep => Some(&OAEP_SHA1_MGF1SHA1),
        EncryptionAlgorithm::RsaOaep256 => Some(&OAEP_SHA256_MGF1SHA256),
        EncryptionAlgorithm::Rsa15 => None,
    }
}

fn strip_leading_zeros(bytes: &[u8]) -> &[u8] {
    let start = bytes
        .iter()
        .position(|&byte| byte != 0)
        .unwrap_or(bytes.len());
    &bytes[start..]
}
