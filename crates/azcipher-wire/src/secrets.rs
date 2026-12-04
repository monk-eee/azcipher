//! Secret DTOs.

use crate::common::{Attributes, Deleted, Tags};
use crate::privacy::Secret;
use serde::{Deserialize, Serialize};

/// `PUT /secrets/{name}` body. A missing `value` is the recorded generic invalid-property
/// rejection; an empty string is accepted.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SecretSetParameters {
    pub value: Secret<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub content_type: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub attributes: Option<Attributes>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tags: Option<Tags>,
}

/// `PATCH /secrets/{name}/{version}` body.
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SecretUpdateParameters {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub content_type: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub attributes: Option<Attributes>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tags: Option<Tags>,
}

/// A secret version. `value` is absent from update, recover, and restore responses; `kid`
/// and `managed` appear on secrets backing a certificate.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SecretBundle {
    pub id: String,
    pub attributes: Attributes,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub value: Option<Secret<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub content_type: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tags: Option<Tags>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub kid: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub managed: Option<bool>,
}

/// A secret in a list response; never carries `value`.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SecretItem {
    pub id: String,
    pub attributes: Attributes,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub content_type: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tags: Option<Tags>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub managed: Option<bool>,
}

pub type DeletedSecretBundle = Deleted<SecretBundle>;
pub type DeletedSecretItem = Deleted<SecretItem>;

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn set_parameters_require_value_but_accept_an_empty_one() {
        assert!(serde_json::from_value::<SecretSetParameters>(json!({"tags": {}})).is_err());
        let empty: SecretSetParameters = serde_json::from_value(json!({"value": ""})).unwrap();
        assert_eq!(empty.value.expose(), "");
    }

    #[test]
    fn deleted_secrets_flatten_deletion_fields_beside_the_bundle() {
        let body = json!({
            "id": "https://127.0.0.1:10020/secrets/s/0123456789abcdef0123456789abcdef",
            "attributes": {"enabled": true, "recoveryLevel": "Recoverable+Purgeable"},
            "contentType": "text/plain",
            "recoveryId": "https://127.0.0.1:10020/deletedsecrets/s",
            "deletedDate": 1,
            "scheduledPurgeDate": 2
        });
        let deleted: DeletedSecretBundle = serde_json::from_value(body.clone()).unwrap();
        assert_eq!(deleted.deletion.scheduled_purge_date, 2);
        assert!(deleted.object.value.is_none());
        assert_eq!(serde_json::to_value(&deleted).unwrap(), body);
    }
}
