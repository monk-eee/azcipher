use azcipher_crypto::VaultKey;
use azcipher_wire::{KeyCurve, KeyVaultError, SignatureAlgorithm};
use rcgen::{PublicKeyData, SigningKey};

pub(crate) struct Signer<'a> {
    key: &'a VaultKey,
    digest_algorithm: SignatureAlgorithm,
    x509_algorithm: &'static rcgen::SignatureAlgorithm,
}

impl<'a> Signer<'a> {
    pub(crate) fn new(key: &'a VaultKey) -> Result<Self, KeyVaultError> {
        let (digest_algorithm, x509_algorithm) = match key.curve() {
            None => (SignatureAlgorithm::RS256, &rcgen::PKCS_RSA_SHA256),
            Some(KeyCurve::P256) => (SignatureAlgorithm::ES256, &rcgen::PKCS_ECDSA_P256_SHA256),
            Some(KeyCurve::P384) => (SignatureAlgorithm::ES384, &rcgen::PKCS_ECDSA_P384_SHA384),
            Some(KeyCurve::P521) => (SignatureAlgorithm::ES512, &rcgen::PKCS_ECDSA_P521_SHA512),
            Some(KeyCurve::P256K) => {
                return Err(KeyVaultError::bad_parameter(
                    "The certificate signer does not support P-256K.",
                ));
            }
        };
        Ok(Self {
            key,
            digest_algorithm,
            x509_algorithm,
        })
    }
}

impl PublicKeyData for Signer<'_> {
    fn der_bytes(&self) -> &[u8] {
        self.key.public_key_der()
    }
    fn algorithm(&self) -> &'static rcgen::SignatureAlgorithm {
        self.x509_algorithm
    }
}

impl SigningKey for Signer<'_> {
    fn sign(&self, msg: &[u8]) -> Result<Vec<u8>, rcgen::Error> {
        self.key
            .sign_x509_message(self.digest_algorithm, msg)
            .map_err(|_| rcgen::Error::RemoteKeyError)
    }
}
