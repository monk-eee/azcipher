//! Binary wire fields: base64url for JWK members, signatures, `x5t`, and backup blobs;
//! standard base64 for certificate `cer` values, CSRs and `x5c` chains.

use base64::Engine as _;
use base64::engine::GeneralPurpose;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD_INDIFFERENT};
use serde::de::Error as _;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::fmt;
use std::marker::PhantomData;

/// How a [`Bytes`] value is written as JSON text.
pub trait Encoding {
    const ENGINE: GeneralPurpose;
}

/// Unpadded base64url on output; padded or unpadded input is accepted.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum UrlSafe {}

/// RFC 4648 padded base64.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Standard {}

impl Encoding for UrlSafe {
    const ENGINE: GeneralPurpose = URL_SAFE_NO_PAD_INDIFFERENT;
}

impl Encoding for Standard {
    const ENGINE: GeneralPurpose = STANDARD;
}

/// Raw bytes that serialize as a base64 string in the chosen [`Encoding`].
#[derive(Clone, Eq, PartialEq)]
pub struct Bytes<E> {
    bytes: Vec<u8>,
    encoding: PhantomData<E>,
}

pub type Base64Url = Bytes<UrlSafe>;
pub type Base64 = Bytes<Standard>;

impl<E: Encoding> Bytes<E> {
    pub fn new(bytes: Vec<u8>) -> Self {
        Self {
            bytes,
            encoding: PhantomData,
        }
    }

    /// Decodes wire text, returning `None` when it is not valid in this encoding.
    pub fn decode(text: &str) -> Option<Self> {
        E::ENGINE.decode(text).ok().map(Self::new)
    }

    pub fn encode(&self) -> String {
        E::ENGINE.encode(&self.bytes)
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    pub fn into_bytes(self) -> Vec<u8> {
        self.bytes
    }
}

impl<E: Encoding> fmt::Debug for Bytes<E> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.encode())
    }
}

impl<E: Encoding> Serialize for Bytes<E> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.encode())
    }
}

impl<'de, E: Encoding> Deserialize<'de> for Bytes<E> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let text = String::deserialize(deserializer)?;
        Self::decode(&text).ok_or_else(|| D::Error::custom("invalid base64 value"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base64url_writes_unpadded_and_reads_either_padding() {
        let value = Base64Url::new(vec![0xfb, 0xff]);
        assert_eq!(serde_json::to_string(&value).unwrap(), r#""-_8""#);
        assert_eq!(Base64Url::decode("-_8=").unwrap(), value);
        assert_eq!(Base64Url::decode("-_8").unwrap(), value);
        assert!(Base64Url::decode("+/8=").is_none());
    }

    #[test]
    fn standard_base64_requires_the_standard_alphabet() {
        let value = Base64::new(vec![0xfb, 0xff]);
        assert_eq!(value.encode(), "+/8=");
        assert!(serde_json::from_str::<Base64>(r#""-_8=""#).is_err());
        assert_eq!(serde_json::from_str::<Base64>(r#""+/8=""#).unwrap(), value);
    }
}
