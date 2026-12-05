//! Certificate DTOs: bundles, list items, policies, pending operations, and request bodies.
//! Policy and operation members use the snake-case names Key Vault records.

use crate::bytes::{Base64, Base64Url};
use crate::common::{Attributes, Deleted, Tags};
use crate::kinds::{KeyCurve, KeyType};
use crate::privacy::Secret;
use serde::{Deserialize, Serialize};

/// A certificate version. `pending` appears while a pending operation exists.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CertificateBundle {
    pub id: String,
    pub attributes: Attributes,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub kid: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sid: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub x5t: Option<Base64Url>,
    /// DER certificate: standard padded base64 (`format: byte`), unlike base64url `x5t`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cer: Option<Base64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub content_type: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tags: Option<Tags>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub policy: Option<CertificatePolicy>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pending: Option<PendingReference>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct PendingReference {
    pub id: String,
}

/// A certificate in a list response.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct CertificateItem {
    pub id: String,
    pub attributes: Attributes,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tags: Option<Tags>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub x5t: Option<Base64Url>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub subject: Option<String>,
}

pub type DeletedCertificateBundle = Deleted<CertificateBundle>;
pub type DeletedCertificateItem = Deleted<CertificateItem>;

/// `GET`/`PATCH /certificates/{name}/policy`, and the policy inside bundles and requests.
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
pub struct CertificatePolicy {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub key_props: Option<KeyProperties>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub secret_props: Option<SecretProperties>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub x509_props: Option<X509CertificateProperties>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub lifetime_actions: Option<Vec<LifetimeAction>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub issuer: Option<IssuerParameters>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub attributes: Option<Attributes>,
}

#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
pub struct KeyProperties {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub exportable: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub kty: Option<KeyType>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub key_size: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reuse_key: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub crv: Option<KeyCurve>,
}

/// `secret_props`; `contentType` selects PFX (`application/x-pkcs12`) or PEM
/// (`application/x-pem-file`) for the managed secret.
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
pub struct SecretProperties {
    #[serde(rename = "contentType", skip_serializing_if = "Option::is_none")]
    pub content_type: Option<String>,
}

#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
pub struct X509CertificateProperties {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub subject: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ekus: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sans: Option<SubjectAlternativeNames>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub key_usage: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub validity_months: Option<u32>,
}

#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
pub struct SubjectAlternativeNames {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub emails: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dns_names: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub upns: Option<Vec<String>>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct LifetimeAction {
    pub trigger: LifetimeTrigger,
    pub action: CertificateAction,
}

#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
pub struct LifetimeTrigger {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub lifetime_percentage: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub days_before_expiry: Option<u32>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct CertificateAction {
    pub action_type: LifetimeActionType,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub enum LifetimeActionType {
    EmailContacts,
    AutoRenew,
}

/// `issuer` in a policy or pending operation; `Self` and `Unknown` are the local issuers.
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
pub struct IssuerParameters {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cty: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cert_transparency: Option<bool>,
}

/// `/certificates/{name}/pending`.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct CertificateOperation {
    pub id: String,
    pub issuer: IssuerParameters,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub csr: Option<Base64>,
    pub cancellation_requested: bool,
    pub status: CertificateOperationStatus,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub status_details: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub target: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub request_id: Option<String>,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum CertificateOperationStatus {
    InProgress,
    Completed,
    Failed,
}

/// `POST /certificates/{name}/create` body.
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
pub struct CertificateCreateParameters {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub policy: Option<CertificatePolicy>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub attributes: Option<Attributes>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tags: Option<Tags>,
}

/// `POST /certificates/{name}/import` body: base64 PFX or PEM text plus optional password.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct CertificateImportParameters {
    pub value: Secret<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pwd: Option<Secret<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub policy: Option<CertificatePolicy>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub attributes: Option<Attributes>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tags: Option<Tags>,
}

/// `PATCH /certificates/{name}/{version}` body.
pub type CertificateUpdateParameters = CertificateCreateParameters;

/// `POST /certificates/{name}/pending/merge` body.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct CertificateMergeParameters {
    pub x5c: Vec<Base64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub attributes: Option<Attributes>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tags: Option<Tags>,
}

/// `PATCH /certificates/{name}/pending` body.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct CertificateOperationUpdateParameter {
    pub cancellation_requested: bool,
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn policy_round_trips_the_recorded_snake_case_members() {
        let body = json!({
            "key_props": {"exportable": true, "kty": "RSA", "key_size": 2048, "reuse_key": false},
            "secret_props": {"contentType": "application/x-pkcs12"},
            "x509_props": {"subject": "CN=local", "sans": {"dns_names": ["localhost"]}, "validity_months": 12},
            "lifetime_actions": [{"trigger": {"days_before_expiry": 30}, "action": {"action_type": "EmailContacts"}}],
            "issuer": {"name": "Self"}
        });
        let policy: CertificatePolicy = serde_json::from_value(body.clone()).unwrap();
        assert_eq!(
            policy.issuer.as_ref().unwrap().name.as_deref(),
            Some("Self")
        );
        assert_eq!(serde_json::to_value(&policy).unwrap(), body);
    }

    #[test]
    fn pending_operation_carries_a_standard_base64_csr() {
        let body = json!({
            "id": "https://127.0.0.1:10020/certificates/c/pending",
            "issuer": {"name": "Unknown"},
            "csr": "MIIB+w==",
            "cancellation_requested": false,
            "status": "inProgress",
            "status_details": "Pending certificate created.",
            "request_id": "0123"
        });
        let operation: CertificateOperation = serde_json::from_value(body.clone()).unwrap();
        assert_eq!(operation.status, CertificateOperationStatus::InProgress);
        assert_eq!(
            operation.csr.as_ref().unwrap().as_bytes(),
            [0x30, 0x82, 0x01, 0xfb]
        );
        assert_eq!(serde_json::to_value(&operation).unwrap(), body);
    }

    #[test]
    fn bundle_cer_is_standard_base64_and_x5t_is_base64url() {
        let bundle = CertificateBundle {
            id: "https://127.0.0.1:10020/certificates/c/0123".to_owned(),
            attributes: Attributes::default(),
            kid: None,
            sid: None,
            x5t: Some(Base64Url::new(vec![0xfb, 0xff])),
            cer: Some(Base64::new(vec![0x30, 0xfb, 0xff])),
            content_type: None,
            tags: None,
            policy: None,
            pending: None,
        };
        let body = serde_json::to_value(&bundle).unwrap();
        assert_eq!(body["cer"], "MPv/");
        assert_eq!(body["x5t"], "-_8");
        let mut url_safe = body.clone();
        url_safe["cer"] = json!("MPv_");
        assert_eq!(
            serde_json::from_value::<CertificateBundle>(body).unwrap(),
            bundle
        );
        assert!(serde_json::from_value::<CertificateBundle>(url_safe).is_err());
    }

    #[test]
    fn import_password_and_value_are_redacted() {
        let import: CertificateImportParameters =
            serde_json::from_value(json!({"value": "UEZYREFUQQ", "pwd": "synthetic-pfx-pass"}))
                .unwrap();
        let debug = format!("{import:?}");
        assert!(!debug.contains("UEZYREFUQQ") && !debug.contains("synthetic-pfx-pass"));
    }
}
