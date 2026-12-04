//! Cryptographic operation DTOs: sign, verify, encrypt, decrypt, wrap, and unwrap.

use crate::bytes::Base64Url;
use crate::error::KeyVaultError;
use crate::kinds::{from_wire_name, wire_name};
use crate::privacy::Secret;
use serde::{Deserialize, Serialize};

/// Signature algorithms Azcipher implements for RSA and EC keys.
#[derive(Clone, Copy, Debug, Deserialize, Eq, Hash, PartialEq, Serialize)]
pub enum SignatureAlgorithm {
    RS256,
    RS384,
    RS512,
    PS256,
    PS384,
    PS512,
    ES256,
    ES384,
    ES512,
    ES256K,
}

impl SignatureAlgorithm {
    /// The digest length, in bytes, the algorithm signs.
    pub const fn digest_len(self) -> usize {
        match self {
            Self::RS256 | Self::PS256 | Self::ES256 | Self::ES256K => 32,
            Self::RS384 | Self::PS384 | Self::ES384 => 48,
            Self::RS512 | Self::PS512 | Self::ES512 => 64,
        }
    }

    pub const fn is_rsa(self) -> bool {
        matches!(
            self,
            Self::RS256 | Self::RS384 | Self::RS512 | Self::PS256 | Self::PS384 | Self::PS512
        )
    }

    /// Rejects a digest of the wrong length with the recorded message.
    pub fn check_digest(self, digest: &[u8]) -> Result<(), KeyVaultError> {
        let expected = self.digest_len();
        if digest.len() == expected {
            return Ok(());
        }
        Err(KeyVaultError::bad_parameter(format!(
            "Invalid length of 'value': {} bytes. {} requires {expected} bytes, encoded with base64url.",
            digest.len(),
            wire_name(&self)
        )))
    }
}

/// `POST /keys/{name}/{version}/sign` body. `alg` stays raw because Key Vault echoes an
/// unknown algorithm (such as `HS256`) in its key-incompatibility message; resolve it with
/// [`KeySignParameters::algorithm`].
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct KeySignParameters {
    pub alg: String,
    pub value: Base64Url,
}

impl KeySignParameters {
    pub fn algorithm(&self) -> Option<SignatureAlgorithm> {
        from_wire_name(&self.alg)
    }
}

/// `POST /keys/{name}/{version}/verify` body.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct KeyVerifyParameters {
    pub alg: String,
    pub digest: Base64Url,
    pub value: Base64Url,
}

impl KeyVerifyParameters {
    pub fn algorithm(&self) -> Option<SignatureAlgorithm> {
        from_wire_name(&self.alg)
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct KeyVerifyResult {
    pub value: bool,
}

/// RSA encryption and key-wrap algorithms.
#[derive(Clone, Copy, Debug, Deserialize, Eq, Hash, PartialEq, Serialize)]
pub enum EncryptionAlgorithm {
    #[serde(rename = "RSA-OAEP")]
    RsaOaep,
    #[serde(rename = "RSA-OAEP-256")]
    RsaOaep256,
    #[serde(rename = "RSA1_5")]
    Rsa15,
}

/// `encrypt`, `decrypt`, `wrapkey`, and `unwrapkey` body. `value` may be plaintext or key
/// material, so it is always redacted.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct KeyOperationParameters {
    pub alg: EncryptionAlgorithm,
    pub value: Secret<Base64Url>,
}

/// Result of `sign`, `encrypt`, `decrypt`, `wrapkey`, and `unwrapkey`.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct KeyOperationResult {
    pub kid: String,
    pub value: Secret<Base64Url>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn digest_lengths_match_the_recorded_rejections() {
        let rs256 = SignatureAlgorithm::RS256
            .check_digest(&[0; 16])
            .unwrap_err();
        assert_eq!(
            rs256.message(),
            "Invalid length of 'value': 16 bytes. RS256 requires 32 bytes, encoded with base64url."
        );
        let es256 = SignatureAlgorithm::ES256
            .check_digest(&[0; 48])
            .unwrap_err();
        assert_eq!(
            es256.message(),
            "Invalid length of 'value': 48 bytes. ES256 requires 32 bytes, encoded with base64url."
        );
        assert!(SignatureAlgorithm::ES512.check_digest(&[0; 64]).is_ok());
        assert!(SignatureAlgorithm::PS384.is_rsa());
        assert!(!SignatureAlgorithm::ES256K.is_rsa());
    }

    #[test]
    fn unknown_sign_algorithms_survive_parsing_for_the_incompatibility_message() {
        let sign: KeySignParameters =
            serde_json::from_value(json!({"alg": "HS256", "value": "AAAA"})).unwrap();
        assert_eq!(sign.algorithm(), None);
        assert_eq!(sign.alg, "HS256");
        let verify: KeyVerifyParameters =
            serde_json::from_value(json!({"alg": "ES256K", "digest": "AA", "value": "AQ"}))
                .unwrap();
        assert_eq!(verify.algorithm(), Some(SignatureAlgorithm::ES256K));
    }

    #[test]
    fn encryption_algorithms_and_results_use_wire_names() {
        let request: KeyOperationParameters =
            serde_json::from_value(json!({"alg": "RSA1_5", "value": "cGxhaW4"})).unwrap();
        assert_eq!(request.alg, EncryptionAlgorithm::Rsa15);
        assert!(!format!("{request:?}").contains("cGxhaW4"));
        let result = KeyOperationResult {
            kid: "k".to_owned(),
            value: Secret::new(Base64Url::new(b"plain".to_vec())),
        };
        assert_eq!(
            serde_json::to_value(&result).unwrap(),
            json!({"kid": "k", "value": "cGxhaW4"})
        );
    }
}
