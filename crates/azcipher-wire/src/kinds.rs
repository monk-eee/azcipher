//! Closed Key Vault vocabularies: key types, curves, key operations, recovery levels, and RSA
//! key sizes. Wire spellings live only in the serde attributes; `FromStr` reuses them.

use crate::error::{InnerErrorCode, KeyVaultError};
use serde::de::IntoDeserializer;
use serde::de::value::Error as ValueError;
use serde::{Deserialize, Serialize};
use std::fmt;
use std::str::FromStr;

pub(crate) fn wire_name<T: Serialize>(value: &T) -> String {
    match serde_json::to_value(value) {
        Ok(serde_json::Value::String(text)) => text,
        _ => String::new(),
    }
}

pub(crate) fn from_wire_name<'de, T: Deserialize<'de>>(raw: &'de str) -> Option<T> {
    T::deserialize(IntoDeserializer::<ValueError>::into_deserializer(raw)).ok()
}

/// The key types Azcipher creates and imports (`kty`).
#[derive(Clone, Copy, Debug, Deserialize, Eq, Hash, PartialEq, Serialize)]
pub enum KeyType {
    #[serde(rename = "RSA")]
    Rsa,
    #[serde(rename = "RSA-HSM")]
    RsaHsm,
    #[serde(rename = "EC")]
    Ec,
    #[serde(rename = "EC-HSM")]
    EcHsm,
}

impl KeyType {
    pub const fn is_hsm(self) -> bool {
        matches!(self, Self::RsaHsm | Self::EcHsm)
    }

    pub const fn is_rsa(self) -> bool {
        matches!(self, Self::Rsa | Self::RsaHsm)
    }
}

impl FromStr for KeyType {
    type Err = KeyVaultError;

    /// Software `oct` keys have their own recorded rejection; any other unknown `kty`
    /// (for example `OKP`) is a generic invalid property.
    fn from_str(raw: &str) -> Result<Self, Self::Err> {
        from_wire_name(raw).ok_or_else(|| {
            if raw == "oct" {
                KeyVaultError::bad_parameter("Software oct key type is not supported. Use oct-HSM.")
                    .with_inner(InnerErrorCode::KeyTypeNotSupported)
            } else {
                KeyVaultError::invalid_property("")
            }
        })
    }
}

impl fmt::Display for KeyType {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&wire_name(self))
    }
}

/// Elliptic curves (`crv`). Live Key Vault also accepts `SECP256K1` for `P-256K`.
#[derive(Clone, Copy, Debug, Deserialize, Eq, Hash, PartialEq, Serialize)]
pub enum KeyCurve {
    #[serde(rename = "P-256")]
    P256,
    #[serde(rename = "P-384")]
    P384,
    #[serde(rename = "P-521")]
    P521,
    #[serde(rename = "P-256K", alias = "SECP256K1")]
    P256K,
}

impl FromStr for KeyCurve {
    type Err = KeyVaultError;

    fn from_str(raw: &str) -> Result<Self, Self::Err> {
        from_wire_name(raw).ok_or_else(|| {
            KeyVaultError::bad_parameter(format!(
                "Unsupported curve: \"{raw}\". Supported curves are \"P-256\", \"P-384\", \
                 \"P-521\", \"P-256K\", \"SECP256K1\"."
            ))
        })
    }
}

/// Permitted operations on a key (`key_ops`).
#[derive(Clone, Copy, Debug, Deserialize, Eq, Hash, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum KeyOperation {
    Encrypt,
    Decrypt,
    Sign,
    Verify,
    WrapKey,
    UnwrapKey,
    Import,
    Export,
}

impl fmt::Display for KeyOperation {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&wire_name(self))
    }
}

/// `attributes.recoveryLevel`.
#[derive(Clone, Copy, Debug, Deserialize, Eq, Hash, PartialEq, Serialize)]
pub enum RecoveryLevel {
    Purgeable,
    #[serde(rename = "Recoverable+Purgeable")]
    RecoverablePurgeable,
    Recoverable,
    #[serde(rename = "Recoverable+ProtectedSubscription")]
    RecoverableProtectedSubscription,
    #[serde(rename = "CustomizedRecoverable+Purgeable")]
    CustomizedRecoverablePurgeable,
    CustomizedRecoverable,
    #[serde(rename = "CustomizedRecoverable+ProtectedSubscription")]
    CustomizedRecoverableProtectedSubscription,
}

/// An RSA modulus size Key Vault will create.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct RsaKeySize(u32);

impl RsaKeySize {
    /// Used when a create request omits `key_size`.
    pub const DEFAULT: Self = Self(2048);

    pub fn new(bits: u32) -> Result<Self, KeyVaultError> {
        match bits {
            2048 | 3072 | 4096 => Ok(Self(bits)),
            _ => Err(KeyVaultError::bad_parameter(format!(
                "Unsupported key size: {bits}. Valid values for created keys are 2048, 3072, 4096."
            ))
            .with_inner(InnerErrorCode::KeySizeNotSupported)),
        }
    }

    pub const fn bits(self) -> u32 {
        self.0
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::error::ErrorCode;

    #[test]
    fn key_types_parse_and_display_their_wire_names() {
        for (raw, kty, hsm, rsa) in [
            ("RSA", KeyType::Rsa, false, true),
            ("RSA-HSM", KeyType::RsaHsm, true, true),
            ("EC", KeyType::Ec, false, false),
            ("EC-HSM", KeyType::EcHsm, true, false),
        ] {
            assert_eq!(raw.parse::<KeyType>().unwrap(), kty);
            assert_eq!(kty.to_string(), raw);
            assert_eq!((kty.is_hsm(), kty.is_rsa()), (hsm, rsa));
        }
    }

    #[test]
    fn oct_has_a_dedicated_rejection_and_other_unknown_types_are_generic() {
        let oct = "oct".parse::<KeyType>().unwrap_err();
        assert_eq!(oct.code(), ErrorCode::BadParameter);
        assert_eq!(oct.inner(), Some(InnerErrorCode::KeyTypeNotSupported));
        let okp = "OKP".parse::<KeyType>().unwrap_err();
        assert_eq!(okp.inner(), None);
        assert_eq!(okp.message(), "Property  has invalid value\r\n");
        assert!("rsa".parse::<KeyType>().is_err(), "kty is case-sensitive");
    }

    #[test]
    fn curves_accept_the_secp256k1_alias_and_reject_others_with_the_live_message() {
        assert_eq!("P-521".parse::<KeyCurve>().unwrap(), KeyCurve::P521);
        assert_eq!("SECP256K1".parse::<KeyCurve>().unwrap(), KeyCurve::P256K);
        assert_eq!(
            serde_json::to_string(&KeyCurve::P256K).unwrap(),
            r#""P-256K""#
        );
        let error = "P-192".parse::<KeyCurve>().unwrap_err();
        assert_eq!(
            error.message(),
            r#"Unsupported curve: "P-192". Supported curves are "P-256", "P-384", "P-521", "P-256K", "SECP256K1"."#
        );
    }

    #[test]
    fn key_operations_use_camel_case() {
        let ops: Vec<KeyOperation> =
            serde_json::from_str(r#"["wrapKey","unwrapKey","sign","export"]"#).unwrap();
        assert_eq!(ops[0].to_string(), "wrapKey");
        assert!(serde_json::from_str::<KeyOperation>(r#""WrapKey""#).is_err());
    }

    #[test]
    fn recovery_levels_keep_plus_signs() {
        let level: RecoveryLevel =
            serde_json::from_str(r#""CustomizedRecoverable+Purgeable""#).unwrap();
        assert_eq!(level, RecoveryLevel::CustomizedRecoverablePurgeable);
    }

    #[test]
    fn rsa_key_sizes_are_limited_to_what_key_vault_creates() {
        assert_eq!(RsaKeySize::DEFAULT.bits(), 2048);
        for bits in [2048, 3072, 4096] {
            assert_eq!(RsaKeySize::new(bits).unwrap().bits(), bits);
        }
        let error = RsaKeySize::new(1024).unwrap_err();
        assert_eq!(error.inner(), Some(InnerErrorCode::KeySizeNotSupported));
        assert_eq!(
            error.message(),
            "Unsupported key size: 1024. Valid values for created keys are 2048, 3072, 4096."
        );
    }
}
