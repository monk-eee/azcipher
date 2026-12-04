//! The Azure Key Vault JSON error model:
//! `{"error":{"code":"...","message":"...","innererror":{"code":"..."}}}`.
//!
//! Every code and status below is observed in `tests/contracts/cassettes/*.json` except
//! [`ErrorCode::Throttled`], which the specification requires for local fault injection.

use crate::kinds::{KeyOperation, wire_name};
use serde::{Deserialize, Serialize};
use std::fmt;

/// Top-level `error.code`. Each code has exactly one HTTP status.
#[derive(Clone, Copy, Debug, Deserialize, Eq, Hash, PartialEq, Serialize)]
pub enum ErrorCode {
    Unauthorized,
    BadParameter,
    Forbidden,
    Conflict,
    Throttled,
    SecretNotFound,
    KeyNotFound,
    CertificateNotFound,
    PendingCertificateNotFound,
    CertificateIssuerNotFound,
    ContactsNotFound,
    /// Recorded verbatim, spaces included, for corrupt key and secret restore blobs.
    #[serde(rename = "Malformed backup blob")]
    MalformedBackupBlob,
}

impl ErrorCode {
    pub const fn status(self) -> u16 {
        match self {
            Self::BadParameter | Self::MalformedBackupBlob => 400,
            Self::Unauthorized => 401,
            Self::Forbidden => 403,
            Self::SecretNotFound
            | Self::KeyNotFound
            | Self::CertificateNotFound
            | Self::PendingCertificateNotFound
            | Self::CertificateIssuerNotFound
            | Self::ContactsNotFound => 404,
            Self::Conflict => 409,
            Self::Throttled => 429,
        }
    }
}

/// `error.innererror.code`, which refines `Forbidden`, `BadParameter`, and `Conflict`.
#[derive(Clone, Copy, Debug, Deserialize, Eq, Hash, PartialEq, Serialize)]
pub enum InnerErrorCode {
    SecretDisabled,
    KeyDisabled,
    KeyExpired,
    KeyNotYetValid,
    KeyOperationForbidden,
    HardwareKeysNotSupported,
    ForbiddenByRbac,
    SecretManagedByKeyVault,
    KeyManagedByKeyVault,
    AccessDenied,
    KeyTypeNotSupported,
    KeySizeNotSupported,
    ObjectIsDeletedButRecoverable,
}

/// The vault object family named in not-found, deleted, and disabled messages.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ObjectKind {
    Secret,
    Key,
    Certificate,
}

impl ObjectKind {
    const fn noun(self) -> &'static str {
        match self {
            Self::Secret => "secret",
            Self::Key => "key",
            Self::Certificate => "certificate",
        }
    }

    const fn title(self) -> &'static str {
        match self {
            Self::Secret => "Secret",
            Self::Key => "Key",
            Self::Certificate => "Certificate",
        }
    }

    const fn not_found(self) -> ErrorCode {
        match self {
            Self::Secret => ErrorCode::SecretNotFound,
            Self::Key => ErrorCode::KeyNotFound,
            Self::Certificate => ErrorCode::CertificateNotFound,
        }
    }
}

/// A Key Vault wire error. Library code returns it; `azcipher-server` writes
/// [`KeyVaultError::status`] and [`KeyVaultError::to_response`] at the HTTP edge.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct KeyVaultError {
    code: ErrorCode,
    message: String,
    inner: Option<InnerErrorCode>,
}

impl KeyVaultError {
    pub fn new(code: ErrorCode, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
            inner: None,
        }
    }

    #[must_use]
    pub fn with_inner(mut self, inner: InnerErrorCode) -> Self {
        self.inner = Some(inner);
        self
    }

    pub fn code(&self) -> ErrorCode {
        self.code
    }

    pub fn inner(&self) -> Option<InnerErrorCode> {
        self.inner
    }

    pub fn message(&self) -> &str {
        &self.message
    }

    pub fn status(&self) -> u16 {
        self.code.status()
    }

    pub fn to_response(&self) -> ErrorResponse {
        ErrorResponse {
            error: ErrorBody {
                code: self.code,
                message: self.message.clone(),
                innererror: self.inner.map(|code| InnerError { code }),
            },
        }
    }

    pub fn bad_parameter(message: impl Into<String>) -> Self {
        Self::new(ErrorCode::BadParameter, message)
    }

    pub fn unauthorized() -> Self {
        Self::new(
            ErrorCode::Unauthorized,
            "AKV10000: Request is missing a Bearer, PoP, or MTLS_POP token.",
        )
    }

    /// A body that is not JSON, or JSON that does not fit the operation. Live Key Vault
    /// leaves `name` empty for most body failures.
    pub fn invalid_property(name: &str) -> Self {
        Self::bad_parameter(format!("Property {name} has invalid value\r\n"))
    }

    pub fn invalid_name(raw: &str) -> Self {
        Self::bad_parameter(format!("The request URI contains an invalid name: {raw}"))
    }

    pub fn invalid_max_results() -> Self {
        Self::bad_parameter("invalid maxresults")
    }

    pub fn invalid_skip_token() -> Self {
        Self::bad_parameter("Invalid skip token")
    }

    pub fn not_found(kind: ObjectKind, name: &str) -> Self {
        let noun = kind.noun();
        Self::new(
            kind.not_found(),
            format!(
                "A {noun} with (name/id) {name} was not found in this key vault. If you recently \
                 deleted this {noun} you may be able to recover it using the correct recovery \
                 command. For help resolving this issue, please see \
                 https://go.microsoft.com/fwlink/?linkid=2125182"
            ),
        )
    }

    pub fn deleted_but_recoverable(kind: ObjectKind, name: &str) -> Self {
        Self::new(
            ErrorCode::Conflict,
            format!(
                "{} {name} is currently in a deleted but recoverable state, and its name cannot \
                 be reused; in this state, the {} can only be recovered or purged.",
                kind.title(),
                kind.noun()
            ),
        )
        .with_inner(InnerErrorCode::ObjectIsDeletedButRecoverable)
    }

    pub fn pending_certificate_not_found(name: &str) -> Self {
        Self::new(
            ErrorCode::PendingCertificateNotFound,
            format!("Pending Certificate not found: {name}"),
        )
    }

    pub fn contacts_not_found() -> Self {
        Self::new(ErrorCode::ContactsNotFound, "Contacts not found")
    }

    pub fn issuer_not_found() -> Self {
        Self::new(ErrorCode::CertificateIssuerNotFound, "Issuer not found")
    }

    /// `operation` is the REST verb Key Vault names, such as `get` or `verify`.
    pub fn disabled(kind: ObjectKind, operation: &str) -> Self {
        let inner = match kind {
            ObjectKind::Key => InnerErrorCode::KeyDisabled,
            ObjectKind::Secret | ObjectKind::Certificate => InnerErrorCode::SecretDisabled,
        };
        Self::new(
            ErrorCode::Forbidden,
            format!(
                "Operation {operation} is not allowed on a disabled {}.",
                kind.noun()
            ),
        )
        .with_inner(inner)
    }

    pub fn key_operation_forbidden(operation: KeyOperation) -> Self {
        Self::new(
            ErrorCode::Forbidden,
            format!("Operation {operation} is not permitted on this key."),
        )
        .with_inner(InnerErrorCode::KeyOperationForbidden)
    }

    pub fn key_expired(operation: KeyOperation) -> Self {
        Self::new(
            ErrorCode::Forbidden,
            format!("Operation {operation} is not allowed on an expired key."),
        )
        .with_inner(InnerErrorCode::KeyExpired)
    }

    pub fn key_not_yet_valid(operation: KeyOperation) -> Self {
        Self::new(
            ErrorCode::Forbidden,
            format!(
                "Operation {operation} is not allowed because the 'not before' constraint on \
                 this key is not met."
            ),
        )
        .with_inner(InnerErrorCode::KeyNotYetValid)
    }

    pub fn hardware_keys_not_supported() -> Self {
        Self::new(
            ErrorCode::Forbidden,
            "Hardware key operation not allowed on standard vault",
        )
        .with_inner(InnerErrorCode::HardwareKeysNotSupported)
    }

    pub fn malformed_backup_blob() -> Self {
        Self::new(ErrorCode::MalformedBackupBlob, "Backup blob is corrupt.")
    }
}

impl fmt::Display for KeyVaultError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{}: {}", wire_name(&self.code), self.message)
    }
}

impl std::error::Error for KeyVaultError {}

/// The JSON body of every Key Vault error response.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct ErrorResponse {
    pub error: ErrorBody,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct ErrorBody {
    pub code: ErrorCode,
    pub message: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub innererror: Option<InnerError>,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct InnerError {
    pub code: InnerErrorCode,
}

impl From<ErrorResponse> for KeyVaultError {
    fn from(response: ErrorResponse) -> Self {
        Self {
            code: response.error.code,
            message: response.error.message,
            inner: response.error.innererror.map(|inner| inner.code),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn serializes_the_key_vault_envelope_with_and_without_innererror() {
        let plain = KeyVaultError::contacts_not_found();
        assert_eq!(plain.status(), 404);
        assert_eq!(
            serde_json::to_value(plain.to_response()).unwrap(),
            json!({"error": {"code": "ContactsNotFound", "message": "Contacts not found"}})
        );

        let inner = KeyVaultError::disabled(ObjectKind::Secret, "get");
        assert_eq!(inner.status(), 403);
        assert_eq!(
            serde_json::to_value(inner.to_response()).unwrap(),
            json!({"error": {
                "code": "Forbidden",
                "message": "Operation get is not allowed on a disabled secret.",
                "innererror": {"code": "SecretDisabled"}
            }})
        );
    }

    #[test]
    fn round_trips_through_the_wire_body() {
        let original = KeyVaultError::deleted_but_recoverable(ObjectKind::Key, "k");
        let text = serde_json::to_string(&original.to_response()).unwrap();
        let parsed: ErrorResponse = serde_json::from_str(&text).unwrap();
        assert_eq!(KeyVaultError::from(parsed), original);
    }

    #[test]
    fn malformed_backup_blob_code_keeps_its_recorded_spaces() {
        let error = KeyVaultError::malformed_backup_blob();
        assert_eq!(error.status(), 400);
        assert_eq!(
            error.to_string(),
            "Malformed backup blob: Backup blob is corrupt."
        );
        let body = serde_json::to_value(error.to_response()).unwrap();
        assert_eq!(body["error"]["code"], "Malformed backup blob");
    }

    #[test]
    fn unknown_codes_are_rejected_rather_than_guessed() {
        let body = r#"{"error":{"code":"SomethingNew","message":"m"}}"#;
        assert!(serde_json::from_str::<ErrorResponse>(body).is_err());
    }
}
