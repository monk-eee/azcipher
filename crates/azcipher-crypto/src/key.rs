//! [`VaultKey`]: a Key Vault key version's private material and the operations it supports.

use crate::ec::EcKey;
use crate::error::{CryptoError, backend};
use crate::rsa::RsaKey;
use aws_lc_rs::digest::{self, Digest};
use azcipher_wire::{
    Base64Url, KeyCreateParameters, KeyCurve, KeyOperation, KeyOperationParameters,
    KeySignParameters, KeyType, KeyVaultError, KeyVerifyParameters, Secret, SignatureAlgorithm,
};
use std::fmt;

/// The vault pricing tier. Only `Premium` vaults hold `-HSM` keys.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum VaultSku {
    Standard,
    Premium,
}

impl VaultSku {
    /// Rejects `RSA-HSM` and `EC-HSM` in a standard vault with the recorded error.
    pub fn admit(self, kty: KeyType) -> Result<(), KeyVaultError> {
        if kty.is_hsm() && self == Self::Standard {
            return Err(KeyVaultError::hardware_keys_not_supported());
        }
        Ok(())
    }
}

/// `key_ops` granted when a create or import request omits them, as recorded for
/// `create_rec_*` in `keys-lifecycle.json`.
pub fn default_key_ops(kty: KeyType) -> Vec<KeyOperation> {
    if kty.is_rsa() {
        vec![
            KeyOperation::Encrypt,
            KeyOperation::Decrypt,
            KeyOperation::Sign,
            KeyOperation::Verify,
            KeyOperation::WrapKey,
            KeyOperation::UnwrapKey,
        ]
    } else {
        vec![KeyOperation::Sign, KeyOperation::Verify]
    }
}

pub(crate) enum Material {
    Rsa(RsaKey),
    Ec(EcKey),
}

/// One key version's material. `Debug` names only the key type and size or curve.
///
/// Operations validate algorithm and input shape but not key policy; call
/// [`crate::authorize`] first.
pub struct VaultKey {
    pub(crate) kty: KeyType,
    pub(crate) material: Material,
}

impl VaultKey {
    /// Creates a key for `POST /keys/{name}/create`. RSA keys default to 2048 bits and EC
    /// keys to `P-256` (emulator-chosen); only the public exponent 65537 is supported, and an
    /// exponent of `0` (the Java SDK's unset value) selects it.
    pub fn generate(params: &KeyCreateParameters, sku: VaultSku) -> Result<Self, CryptoError> {
        let kty = params.key_type()?;
        sku.admit(kty)?;
        let material = if kty.is_rsa() {
            let size = params.rsa_key_size()?;
            if let Some(exponent) = params
                .public_exponent
                .filter(|&exponent| exponent != 0 && exponent != 65537)
            {
                return Err(KeyVaultError::bad_parameter(format!(
                    "Unsupported public exponent: {exponent}. Only 65537 is supported."
                ))
                .into());
            }
            Material::Rsa(RsaKey::generate(size)?)
        } else {
            Material::Ec(EcKey::generate(params.curve()?.unwrap_or(KeyCurve::P256))?)
        };
        Ok(Self { kty, material })
    }

    /// Loads material written by [`VaultKey::to_pkcs8`]. `curve` is required for EC keys.
    pub fn from_pkcs8(
        kty: KeyType,
        curve: Option<KeyCurve>,
        der: &[u8],
    ) -> Result<Self, CryptoError> {
        let material = if kty.is_rsa() {
            Material::Rsa(RsaKey::from_pkcs8(der)?)
        } else {
            let curve = curve.ok_or(CryptoError::Backend("EC key stored without a curve"))?;
            Material::Ec(EcKey::from_pkcs8(curve, der)?)
        };
        Ok(Self { kty, material })
    }

    /// The private key as unencrypted PKCS#8 DER for the vault store.
    pub fn to_pkcs8(&self) -> Result<Secret<Vec<u8>>, CryptoError> {
        match &self.material {
            Material::Rsa(key) => key.to_pkcs8(),
            Material::Ec(key) => key.to_pkcs8(),
        }
    }

    pub fn key_type(&self) -> KeyType {
        self.kty
    }

    pub fn curve(&self) -> Option<KeyCurve> {
        match &self.material {
            Material::Rsa(_) => None,
            Material::Ec(key) => Some(key.curve()),
        }
    }

    /// The RSA modulus size for `attributes.key_size`; `None` for EC keys.
    pub fn rsa_bits(&self) -> Option<u32> {
        match &self.material {
            Material::Rsa(key) => Some(key.bits()),
            Material::Ec(_) => None,
        }
    }

    /// Public key payload bytes for X.509 `SubjectPublicKeyInfo` BIT STRING encoding:
    /// DER `RSAPublicKey` for RSA keys, or uncompressed SEC1 point (`0x04 || x || y`) for EC keys.
    pub fn public_key_der(&self) -> &[u8] {
        match &self.material {
            Material::Rsa(key) => key.public_key_der(),
            Material::Ec(key) => key.public_key_der(),
        }
    }

    /// Hashes `message` once with `alg`'s SHA-2 digest and signs it in Key Vault's native format
    /// (PKCS#1 v1.5 or PSS for RSA, fixed-width IEEE P1363 `r || s` for ECDSA).
    pub fn sign_message(
        &self,
        alg: SignatureAlgorithm,
        message: &[u8],
    ) -> Result<Vec<u8>, CryptoError> {
        let alg = self.signature_algorithm("", &format!("{alg:?}"), Some(alg))?;
        let hashed = digest::digest(digest_algorithm(alg), message);
        match &self.material {
            Material::Rsa(key) => key.sign(alg, hashed.as_ref()),
            Material::Ec(key) => key.sign(alg, hashed.as_ref()),
        }
    }

    /// Hashes `message` once with `alg`'s SHA-2 digest and verifies a Key Vault native signature.
    pub fn verify_message(
        &self,
        alg: SignatureAlgorithm,
        message: &[u8],
        signature: &[u8],
    ) -> Result<bool, CryptoError> {
        let alg = self.signature_algorithm("", &format!("{alg:?}"), Some(alg))?;
        let hashed = digest::digest(digest_algorithm(alg), message);
        match &self.material {
            Material::Rsa(key) => key.verify(alg, hashed.as_ref(), signature),
            Material::Ec(key) => key.verify(alg, hashed.as_ref(), signature),
        }
    }

    /// Hashes `message` once and signs it for X.509 certificates and PKCS#10 CSRs:
    /// PKCS#1 v1.5 for RSA (`RS256`/`RS384`/`RS512`) or canonical ASN.1 DER for ECDSA.
    pub fn sign_x509_message(
        &self,
        alg: SignatureAlgorithm,
        message: &[u8],
    ) -> Result<Vec<u8>, CryptoError> {
        let alg = self.signature_algorithm("", &format!("{alg:?}"), Some(alg))?;
        let hashed = digest::digest(digest_algorithm(alg), message);
        match &self.material {
            Material::Rsa(key) => key.sign(alg, hashed.as_ref()),
            Material::Ec(key) => key.sign_x509(alg, hashed.as_ref()),
        }
    }

    /// Hashes `message` once and verifies an X.509 / PKCS#10 signature (ASN.1 DER for ECDSA).
    pub fn verify_x509_message(
        &self,
        alg: SignatureAlgorithm,
        message: &[u8],
        signature: &[u8],
    ) -> Result<bool, CryptoError> {
        let alg = self.signature_algorithm("", &format!("{alg:?}"), Some(alg))?;
        let hashed = digest::digest(digest_algorithm(alg), message);
        match &self.material {
            Material::Rsa(key) => key.verify(alg, hashed.as_ref(), signature),
            Material::Ec(key) => key.verify_x509(alg, hashed.as_ref(), signature),
        }
    }

    /// Signs the caller's pre-computed digest. `kid` appears in the incompatibility message.
    pub fn sign(&self, kid: &str, params: &KeySignParameters) -> Result<Base64Url, CryptoError> {
        let alg = self.signature_algorithm(kid, &params.alg, params.algorithm())?;
        let digest = params.value.as_bytes();
        alg.check_digest(digest)?;
        let signature = match &self.material {
            Material::Rsa(key) => key.sign(alg, digest)?,
            Material::Ec(key) => key.sign(alg, digest)?,
        };
        Ok(Base64Url::new(signature))
    }

    /// Verifies `params.value` over `params.digest`. A wrong or tampered signature is
    /// `Ok(false)`, not an error.
    pub fn verify(&self, kid: &str, params: &KeyVerifyParameters) -> Result<bool, CryptoError> {
        let alg = self.signature_algorithm(kid, &params.alg, params.algorithm())?;
        let digest = params.digest.as_bytes();
        alg.check_digest(digest)?;
        let signature = params.value.as_bytes();
        match &self.material {
            Material::Rsa(key) => key.verify(alg, digest, signature),
            Material::Ec(key) => key.verify(alg, digest, signature),
        }
    }

    pub fn encrypt(&self, params: &KeyOperationParameters) -> Result<Base64Url, CryptoError> {
        self.seal(KeyOperation::Encrypt, params)
    }

    pub fn decrypt(
        &self,
        params: &KeyOperationParameters,
    ) -> Result<Secret<Base64Url>, CryptoError> {
        self.open(KeyOperation::Decrypt, params)
    }

    pub fn wrap_key(&self, params: &KeyOperationParameters) -> Result<Base64Url, CryptoError> {
        self.seal(KeyOperation::WrapKey, params)
    }

    pub fn unwrap_key(
        &self,
        params: &KeyOperationParameters,
    ) -> Result<Secret<Base64Url>, CryptoError> {
        self.open(KeyOperation::UnwrapKey, params)
    }

    fn seal(
        &self,
        operation: KeyOperation,
        params: &KeyOperationParameters,
    ) -> Result<Base64Url, CryptoError> {
        let key = self.rsa_for(operation)?;
        key.encrypt(params.alg, params.value.expose().as_bytes())
            .map(Base64Url::new)
    }

    fn open(
        &self,
        operation: KeyOperation,
        params: &KeyOperationParameters,
    ) -> Result<Secret<Base64Url>, CryptoError> {
        let key = self.rsa_for(operation)?;
        let plaintext = key.decrypt(params.alg, params.value.expose().as_bytes())?;
        Ok(Secret::new(Base64Url::new(plaintext.into_exposed())))
    }

    /// EC keys cannot encrypt or wrap; recorded as `KeyOperationForbidden`
    /// (`keys-edge-cases.json#encrypt_rsa_oaep_on_ec_key`).
    fn rsa_for(&self, operation: KeyOperation) -> Result<&RsaKey, CryptoError> {
        match &self.material {
            Material::Rsa(key) => Ok(key),
            Material::Ec(_) => Err(KeyVaultError::key_operation_forbidden(operation).into()),
        }
    }

    fn signature_algorithm(
        &self,
        kid: &str,
        raw: &str,
        parsed: Option<SignatureAlgorithm>,
    ) -> Result<SignatureAlgorithm, KeyVaultError> {
        let supported = match (&self.material, parsed) {
            (Material::Rsa(_), Some(alg)) => alg.is_rsa(),
            (Material::Ec(key), Some(alg)) => key.algorithm() == alg,
            (_, None) => false,
        };
        match parsed {
            Some(alg) if supported => Ok(alg),
            _ => Err(incompatible(kid, self.kty, raw, parsed)),
        }
    }
}

impl fmt::Debug for VaultKey {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut debug = formatter.debug_struct("VaultKey");
        debug.field("kty", &self.kty);
        match &self.material {
            Material::Rsa(key) => debug.field("bits", &key.bits()),
            Material::Ec(key) => debug.field("crv", &key.curve()),
        };
        debug.finish_non_exhaustive()
    }
}

/// The recorded prefix is exact up to "can only be used with"; the recording truncates the
/// rest, so the ending is emulator-chosen.
fn incompatible(
    kid: &str,
    kty: KeyType,
    raw: &str,
    parsed: Option<SignatureAlgorithm>,
) -> KeyVaultError {
    let required = match parsed {
        Some(alg) if alg.is_rsa() => "RSA keys.",
        Some(SignatureAlgorithm::ES256) => "EC keys on curve P-256.",
        Some(SignatureAlgorithm::ES384) => "EC keys on curve P-384.",
        Some(SignatureAlgorithm::ES512) => "EC keys on curve P-521.",
        Some(_) => "EC keys on curve P-256K.",
        None => "a key type Azcipher does not support.",
    };
    KeyVaultError::bad_parameter(format!(
        "Key and signing algorithm are incompatible. Key {kid} is of type '{kty}', and \
         algorithm '{raw}' can only be used with {required}"
    ))
}

/// Computes the 20-byte SHA-1 certificate thumbprint (`x5t` in Azure Key Vault bundles).
pub fn sha1_thumbprint(der: &[u8]) -> [u8; 20] {
    let hashed = digest::digest(&digest::SHA1_FOR_LEGACY_USE_ONLY, der);
    let mut out = [0u8; 20];
    out.copy_from_slice(hashed.as_ref());
    out
}

fn digest_algorithm(alg: SignatureAlgorithm) -> &'static digest::Algorithm {
    match alg.digest_len() {
        32 => &digest::SHA256,
        48 => &digest::SHA384,
        _ => &digest::SHA512,
    }
}

/// Wraps a caller digest whose length [`SignatureAlgorithm::check_digest`] has already checked.
pub(crate) fn import_digest(alg: SignatureAlgorithm, bytes: &[u8]) -> Result<Digest, CryptoError> {
    Digest::import_less_safe(bytes, digest_algorithm(alg)).map_err(backend("digest import"))
}
