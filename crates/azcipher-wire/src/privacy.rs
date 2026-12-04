//! Default-redacting container for secret values, private key material, plaintext, and tokens.

use data_privacy::{Classified, DataClass, Sensitive};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::fmt;

/// Text written in place of a secret by `Display`.
pub const MASK: &str = "REDACTED";
const CLASS: DataClass = DataClass::new("azcipher", "secret");

/// A value that must reach the wire but never a log line.
///
/// `Debug` and `Display` never print the raw value; only [`Secret::expose`] and serialization
/// (which writes the Key Vault response body) read it.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Secret<T>(Sensitive<T>);

impl<T> Secret<T> {
    pub fn new(value: T) -> Self {
        Self(Sensitive::new(value, CLASS))
    }

    pub fn expose(&self) -> &T {
        self.0.declassify_ref()
    }

    pub fn into_exposed(self) -> T {
        self.0.declassify_into()
    }
}

impl<T> Classified for Secret<T> {
    fn data_class(&self) -> &DataClass {
        self.0.data_class()
    }
}

impl<T> fmt::Display for Secret<T> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(MASK)
    }
}

impl<T: Serialize> Serialize for Secret<T> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        self.expose().serialize(serializer)
    }
}

impl<'de, T: Deserialize<'de>> Deserialize<'de> for Secret<T> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        T::deserialize(deserializer).map(Self::new)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Base64Url, SecretSetParameters};

    #[test]
    fn debug_and_display_never_print_the_raw_value() {
        let raw = "synthetic-secret-value";
        let secret = Secret::new(raw.to_owned());
        assert_eq!(secret.data_class(), &CLASS);
        assert_eq!(secret.expose(), raw);
        for output in [
            format!("{secret:?}"),
            format!("{secret:#?}"),
            secret.to_string(),
        ] {
            assert!(!output.contains(raw), "{output}");
        }
        assert_eq!(secret.to_string(), MASK);
        assert_eq!(secret.into_exposed(), raw);
    }

    #[test]
    fn binary_secrets_are_redacted_in_debug() {
        let key = Secret::new(Base64Url::new(b"synthetic-private-d".to_vec()));
        let debug = format!("{key:?}");
        assert!(!debug.contains("115, 121, 110"), "{debug}");
        assert!(!debug.contains("c3ludGhldGlj"), "{debug}");
    }

    #[test]
    fn serialization_round_trips_the_raw_value_but_dto_debug_stays_redacted() {
        let body = r#"{"value":"synthetic-hunter2","contentType":"text/plain"}"#;
        let parameters: SecretSetParameters = serde_json::from_str(body).unwrap();
        assert_eq!(parameters.value.expose(), "synthetic-hunter2");
        assert!(!format!("{parameters:?}").contains("synthetic-hunter2"));
        let written = serde_json::to_value(&parameters).unwrap();
        assert_eq!(written["value"], "synthetic-hunter2");
    }
}
