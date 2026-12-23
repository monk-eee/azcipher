//! Stored records and the inputs and views that cross the [`crate::VaultStore`] boundary.
//!
//! Records hold logical identities only (names and versions, never vault URLs); the server
//! rebuilds identifiers for the host the client called. Secret values and private JWK members
//! stay inside [`azcipher_wire::Secret`], so `Debug` output is redacted.

use crate::time::{RetentionDays, UnixMillis};
use azcipher_wire::{
    Attributes, Base64Url, CertificateOperationStatus, CertificatePolicy, IssuerParameters,
    JsonWebKey, KeyOperation, KeyRotationPolicy, ObjectKind, ObjectName, ObjectVersion,
    RecoveryLevel, Secret, Tags,
};
use serde::{Deserialize, Serialize};

/// The DER certificate and its SHA-1 thumbprint, both public.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CertificateMaterial {
    pub cer: Base64Url,
    pub x5t: Base64Url,
}

/// The typed payload of one version.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum Payload {
    Secret(Secret<String>),
    /// The full JWK, including private members.
    Key(Box<JsonWebKey>),
    Certificate(CertificateMaterial),
}

impl Payload {
    pub(crate) fn fits(&self, kind: ObjectKind) -> bool {
        matches!(
            (self, kind),
            (Self::Secret(_), ObjectKind::Secret)
                | (Self::Key(_), ObjectKind::Key)
                | (Self::Certificate(_), ObjectKind::Certificate)
        )
    }
}

/// One stored version. `attributes` holds only caller-controlled fields; `created`,
/// `updated`, and the recovery fields are derived by [`ObjectView::attributes`].
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct VersionRecord {
    #[serde(with = "crate::serde_str")]
    pub version: ObjectVersion,
    pub created: UnixMillis,
    pub updated: UnixMillis,
    pub attributes: Attributes,
    pub tags: Option<Tags>,
    pub content_type: Option<String>,
    /// Set only on the key and secret versions backing a certificate.
    pub managed: bool,
    pub payload: Payload,
}

/// The name-level policy of a key (rotation) or certificate (issuance).
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum Policy {
    KeyRotation(KeyRotationPolicy),
    Certificate(Box<CertificatePolicy>),
}

impl Policy {
    pub(crate) fn fits(&self, kind: ObjectKind) -> bool {
        matches!(
            (self, kind),
            (Self::KeyRotation(_), ObjectKind::Key)
                | (Self::Certificate(_), ObjectKind::Certificate)
        )
    }
}

/// All versions of one name, in insertion order, with an explicit current pointer.
/// Timestamps can tie and version identifiers are random, so neither is an ordering.
#[derive(Clone, Debug, Deserialize, Serialize)]
pub(crate) struct History {
    #[serde(with = "crate::serde_str")]
    pub name: ObjectName,
    pub versions: Vec<VersionRecord>,
    pub current: usize,
    pub policy: Option<Policy>,
}

impl History {
    pub fn new(name: ObjectName, first: VersionRecord) -> Self {
        Self {
            name,
            versions: vec![first],
            current: 0,
            policy: None,
        }
    }

    pub fn current(&self) -> Option<&VersionRecord> {
        self.versions.get(self.current)
    }

    pub fn is_managed(&self) -> bool {
        self.current().is_some_and(|record| record.managed)
    }

    pub fn position(&self, version: &ObjectVersion) -> Option<usize> {
        self.versions
            .iter()
            .position(|record| &record.version == version)
    }

    pub fn push(&mut self, record: VersionRecord) {
        self.versions.push(record);
        self.current = self.versions.len() - 1;
    }
}

/// A new secret or key version. Certificates are written through
/// [`crate::VaultStore::commit_certificate`].
#[derive(Clone, Debug)]
pub struct NewVersion {
    pub version: ObjectVersion,
    pub attributes: Attributes,
    pub tags: Option<Tags>,
    pub content_type: Option<String>,
    pub payload: Payload,
    /// The verb named in a managed-object rejection, such as `set`, `create`, or `import`.
    pub verb: &'static str,
}

/// `PATCH` of one version. `None` leaves a field unchanged; `enabled`, `nbf`, and `exp` are
/// read from `attributes`.
#[derive(Clone, Debug, Default)]
pub struct VersionPatch {
    pub attributes: Option<Attributes>,
    pub tags: Option<Tags>,
    pub content_type: Option<String>,
    /// Keys only.
    pub key_ops: Option<Vec<KeyOperation>>,
    /// The new policy of the whole name, stored in the same step.
    pub policy: Option<Policy>,
}

/// An issued, imported, or merged certificate version and its managed key and secret.
#[derive(Clone, Debug)]
pub struct IssuedFamily {
    pub version: ObjectVersion,
    /// Certificate and secret attributes.
    pub attributes: Attributes,
    /// Key attributes, which may add `exportable` and `key_size`.
    pub key_attributes: Attributes,
    pub tags: Option<Tags>,
    pub certificate: CertificateMaterial,
    pub key: JsonWebKey,
    pub secret_value: Secret<String>,
    /// `application/x-pkcs12` or `application/x-pem-file`, from the policy.
    pub secret_content_type: String,
    pub policy: CertificatePolicy,
}

/// A certificate operation (`/certificates/{name}/pending`). `version` is the version the
/// issued family will use; `private_key` is the CSR key held until merge.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PendingOperation {
    pub request_id: String,
    #[serde(with = "crate::serde_str")]
    pub version: ObjectVersion,
    pub issuer: IssuerParameters,
    pub csr: Option<Base64Url>,
    pub cancellation_requested: bool,
    pub status: CertificateOperationStatus,
    pub status_details: Option<String>,
    pub policy: CertificatePolicy,
    pub private_key: Option<JsonWebKey>,
    pub created: UnixMillis,
}

/// One version as a caller sees it.
#[derive(Clone, Debug)]
pub struct ObjectView {
    pub kind: ObjectKind,
    pub name: ObjectName,
    pub record: VersionRecord,
    pub policy: Option<Policy>,
    pub retention: RetentionDays,
}

impl ObjectView {
    /// Wire `attributes` with `created`, `updated` (Unix seconds) and the recovery fields.
    pub fn attributes(&self) -> Attributes {
        let days = self.retention.get();
        Attributes {
            created: Some(self.record.created.unix_seconds()),
            updated: Some(self.record.updated.unix_seconds()),
            recovery_level: Some(if days == RetentionDays::MAX {
                RecoveryLevel::RecoverablePurgeable
            } else {
                RecoveryLevel::CustomizedRecoverablePurgeable
            }),
            recoverable_days: Some(days),
            ..self.record.attributes.clone()
        }
    }
}

/// The current version of a deleted history plus its deletion dates.
#[derive(Clone, Debug)]
pub struct DeletedView {
    pub object: ObjectView,
    pub deleted: UnixMillis,
    pub scheduled_purge: UnixMillis,
}

/// Fields a caller may store; created and updated times are assigned by the store.
pub(crate) fn caller_attributes(attributes: Attributes) -> Attributes {
    Attributes {
        created: None,
        updated: None,
        recovery_level: None,
        recoverable_days: None,
        ..attributes
    }
}
