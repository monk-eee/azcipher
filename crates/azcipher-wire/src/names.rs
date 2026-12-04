//! Validated vault, object, and version names from request URIs and host headers.

use crate::error::KeyVaultError;
use std::fmt;
use std::str::FromStr;

/// A vault name: 3–24 ASCII letters, digits, and hyphens, starting with a letter, ending with
/// a letter or digit, without consecutive hyphens. Stored lowercase because it is a DNS label.
#[derive(Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct VaultName(String);

impl VaultName {
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl FromStr for VaultName {
    type Err = KeyVaultError;

    fn from_str(raw: &str) -> Result<Self, Self::Err> {
        let bytes = raw.as_bytes();
        let valid = (3..=24).contains(&bytes.len())
            && bytes.first().is_some_and(u8::is_ascii_alphabetic)
            && bytes.last().is_some_and(u8::is_ascii_alphanumeric)
            && bytes
                .iter()
                .all(|b| b.is_ascii_alphanumeric() || *b == b'-')
            && !raw.contains("--");
        if valid {
            Ok(Self(raw.to_ascii_lowercase()))
        } else {
            // Emulator-chosen: Azure resolves vault names through DNS and never sees an invalid one.
            Err(KeyVaultError::bad_parameter(format!(
                "The vault name is invalid: {raw}"
            )))
        }
    }
}

impl fmt::Display for VaultName {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

/// A secret, key, or certificate name: 1–127 ASCII letters, digits, and hyphens.
#[derive(Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct ObjectName(String);

impl ObjectName {
    pub const MAX_LEN: usize = 127;

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl FromStr for ObjectName {
    type Err = KeyVaultError;

    fn from_str(raw: &str) -> Result<Self, Self::Err> {
        let valid = (1..=Self::MAX_LEN).contains(&raw.len())
            && raw.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-');
        if valid {
            Ok(Self(raw.to_owned()))
        } else {
            Err(KeyVaultError::invalid_name(raw))
        }
    }
}

impl fmt::Display for ObjectName {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

/// An object version: exactly 32 lowercase hexadecimal characters.
#[derive(Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct ObjectVersion(String);

impl ObjectVersion {
    pub const LEN: usize = 32;

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl FromStr for ObjectVersion {
    type Err = KeyVaultError;

    fn from_str(raw: &str) -> Result<Self, Self::Err> {
        let valid = raw.len() == Self::LEN
            && raw
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b));
        if valid {
            Ok(Self(raw.to_owned()))
        } else {
            // Emulator-chosen: no invalid-version response has been recorded yet.
            Err(KeyVaultError::bad_parameter(format!(
                "The request URI contains an invalid version: {raw}"
            )))
        }
    }
}

impl fmt::Display for ObjectVersion {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::error::ErrorCode;

    #[test]
    fn vault_names_follow_dns_label_rules_and_normalize_case() {
        assert_eq!(
            "My-Vault1".parse::<VaultName>().unwrap().as_str(),
            "my-vault1"
        );
        assert!("abc".parse::<VaultName>().is_ok());
        assert!("a".repeat(24).parse::<VaultName>().is_ok());
        for bad in [
            "ab",
            &"a".repeat(25),
            "1vault",
            "vault-",
            "va--ult",
            "va_ult",
            "vault.x",
        ] {
            let error = bad.parse::<VaultName>().unwrap_err();
            assert_eq!(error.code(), ErrorCode::BadParameter, "{bad}");
        }
    }

    #[test]
    fn object_names_match_the_recorded_invalid_name_response() {
        assert!("rec-sec-alpha".parse::<ObjectName>().is_ok());
        assert!("A".repeat(127).parse::<ObjectName>().is_ok());
        assert!("A".repeat(128).parse::<ObjectName>().is_err());
        assert!("".parse::<ObjectName>().is_err());
        let error = "bad_name!".parse::<ObjectName>().unwrap_err();
        assert_eq!(error.status(), 400);
        assert_eq!(
            error.message(),
            "The request URI contains an invalid name: bad_name!"
        );
    }

    #[test]
    fn versions_are_32_lowercase_hex_characters() {
        let raw = "6296088b9e4847cd86eb7bd971b2daca";
        assert_eq!(raw.parse::<ObjectVersion>().unwrap().as_str(), raw);
        for bad in [
            &raw[..31],
            &raw.to_ascii_uppercase(),
            "g296088b9e4847cd86eb7bd971b2daca",
        ] {
            assert!(bad.parse::<ObjectVersion>().is_err(), "{bad}");
        }
    }
}
