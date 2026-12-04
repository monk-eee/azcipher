//! Key DTOs: JSON Web Keys, bundles, list items, create/import/update bodies, and rotation
//! policies.

use crate::bytes::Base64Url;
use crate::common::{Attributes, Deleted, Tags};
use crate::error::KeyVaultError;
use crate::kinds::{KeyCurve, KeyOperation, KeyType, RsaKeySize};
use crate::privacy::Secret;
use serde::{Deserialize, Serialize};

/// A JSON Web Key (`key`). Private members are [`Secret`] and are only present on import
/// requests; responses carry the public half.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct JsonWebKey {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub kid: Option<String>,
    pub kty: KeyType,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub key_ops: Option<Vec<KeyOperation>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub n: Option<Base64Url>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub e: Option<Base64Url>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub crv: Option<KeyCurve>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub x: Option<Base64Url>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub y: Option<Base64Url>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub d: Option<Secret<Base64Url>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dp: Option<Secret<Base64Url>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dq: Option<Secret<Base64Url>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub qi: Option<Secret<Base64Url>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub p: Option<Secret<Base64Url>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub q: Option<Secret<Base64Url>>,
}

/// A key version. `managed` appears on keys backing a certificate.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct KeyBundle {
    pub key: JsonWebKey,
    pub attributes: Attributes,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tags: Option<Tags>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub managed: Option<bool>,
}

/// A key in a list response.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct KeyItem {
    pub kid: String,
    pub attributes: Attributes,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tags: Option<Tags>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub managed: Option<bool>,
}

pub type DeletedKeyBundle = Deleted<KeyBundle>;
pub type DeletedKeyItem = Deleted<KeyItem>;

/// `POST /keys/{name}/create` body.
///
/// `kty`, `key_size`, and `crv` stay raw because Key Vault answers unsupported values with
/// specific codes (`KeyTypeNotSupported`, `KeySizeNotSupported`, an unsupported-curve
/// message) rather than the generic body rejection; validate them with the accessors.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct KeyCreateParameters {
    pub kty: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub key_size: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub public_exponent: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub key_ops: Option<Vec<KeyOperation>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub attributes: Option<Attributes>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tags: Option<Tags>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub crv: Option<String>,
}

impl KeyCreateParameters {
    pub fn key_type(&self) -> Result<KeyType, KeyVaultError> {
        self.kty.parse()
    }

    /// The requested RSA size, or [`RsaKeySize::DEFAULT`] when omitted.
    pub fn rsa_key_size(&self) -> Result<RsaKeySize, KeyVaultError> {
        self.key_size
            .map_or(Ok(RsaKeySize::DEFAULT), RsaKeySize::new)
    }

    pub fn curve(&self) -> Result<Option<KeyCurve>, KeyVaultError> {
        self.crv.as_deref().map(str::parse).transpose()
    }
}

/// `PUT /keys/{name}` body.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct KeyImportParameters {
    pub key: JsonWebKey,
    #[serde(rename = "Hsm", skip_serializing_if = "Option::is_none")]
    pub hsm: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub attributes: Option<Attributes>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tags: Option<Tags>,
}

/// `PATCH /keys/{name}/{version}` body.
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
pub struct KeyUpdateParameters {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub key_ops: Option<Vec<KeyOperation>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub attributes: Option<Attributes>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tags: Option<Tags>,
}

/// `GET`/`PUT /keys/{name}/rotationpolicy`. Durations are ISO 8601 strings such as `P90D`.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct KeyRotationPolicy {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    #[serde(default)]
    pub lifetime_actions: Vec<RotationLifetimeAction>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub attributes: Option<RotationPolicyAttributes>,
}

#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RotationPolicyAttributes {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expiry_time: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub created: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub updated: Option<i64>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct RotationLifetimeAction {
    pub trigger: RotationTrigger,
    pub action: RotationAction,
}

#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RotationTrigger {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub time_after_create: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub time_before_expiry: Option<String>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct RotationAction {
    #[serde(rename = "type")]
    pub action_type: RotationActionType,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub enum RotationActionType {
    Rotate,
    Notify,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::error::InnerErrorCode;
    use serde_json::json;

    #[test]
    fn create_parameters_defer_semantic_validation_to_typed_accessors() {
        let rsa: KeyCreateParameters = serde_json::from_value(json!({"kty": "RSA"})).unwrap();
        assert_eq!(rsa.key_type().unwrap(), KeyType::Rsa);
        assert_eq!(rsa.rsa_key_size().unwrap(), RsaKeySize::DEFAULT);
        assert_eq!(rsa.curve().unwrap(), None);

        let bad: KeyCreateParameters =
            serde_json::from_value(json!({"kty": "oct", "key_size": 1536, "crv": "P-192"}))
                .unwrap();
        assert_eq!(
            bad.key_type().unwrap_err().inner(),
            Some(InnerErrorCode::KeyTypeNotSupported)
        );
        assert_eq!(
            bad.rsa_key_size().unwrap_err().inner(),
            Some(InnerErrorCode::KeySizeNotSupported)
        );
        assert!(bad.curve().is_err());
    }

    #[test]
    fn unknown_key_ops_are_a_body_rejection() {
        let body = json!({"kty": "EC", "key_ops": ["sign", "launch"]});
        assert!(serde_json::from_value::<KeyCreateParameters>(body).is_err());
    }

    #[test]
    fn rotation_policy_round_trips_the_recorded_default() {
        let body = json!({
            "id": "https://127.0.0.1:10020/keys/k/rotationpolicy",
            "lifetimeActions": [
                {"trigger": {"timeAfterCreate": "P90D"}, "action": {"type": "Rotate"}},
                {"trigger": {"timeBeforeExpiry": "P30D"}, "action": {"type": "Notify"}}
            ],
            "attributes": {"expiryTime": "P180D", "created": 1, "updated": 2}
        });
        let policy: KeyRotationPolicy = serde_json::from_value(body.clone()).unwrap();
        assert_eq!(
            policy.lifetime_actions[1].action.action_type,
            RotationActionType::Notify
        );
        assert_eq!(serde_json::to_value(&policy).unwrap(), body);
    }

    #[test]
    fn imported_private_members_are_redacted_and_omitted_when_absent() {
        let body =
            json!({"key": {"kty": "EC", "crv": "P-256", "x": "AQ", "y": "Ag", "d": "c2VjcmV0"}});
        let import: KeyImportParameters = serde_json::from_value(body).unwrap();
        assert!(!format!("{import:?}").contains("c2VjcmV0"));
        let public = JsonWebKey {
            d: None,
            ..import.key
        };
        let written = serde_json::to_value(&public).unwrap();
        assert_eq!(
            written,
            json!({"kty": "EC", "crv": "P-256", "x": "AQ", "y": "Ag"})
        );
    }
}
