//! Azure Key Vault data-plane wire semantics for Azcipher.
//!
//! This crate owns everything a Key Vault client can observe on the wire without an HTTP
//! server: validated names and enums, `api-version` admission, paging tokens, host-based vault
//! addressing, JSON DTOs, and the structured Key Vault error model. It has no HTTP framework,
//! async runtime, or storage dependency; `azcipher-server` maps these types onto HTTP.
//!
//! Error messages quoted from `tests/contracts/cassettes/*.json` are live Azure Key Vault
//! recordings. Messages for behavior that has not been recorded are marked emulator-chosen
//! where they are defined.

mod bytes;
mod certificates;
mod common;
mod crypto;
mod error;
mod host;
mod issuers;
mod keys;
mod kinds;
mod names;
mod paging;
mod privacy;
mod secrets;
mod versions;

pub use bytes::{Base64, Base64Url, Bytes, Encoding, Standard, UrlSafe};
pub use certificates::{
    CertificateAction, CertificateBundle, CertificateCreateParameters, CertificateImportParameters,
    CertificateItem, CertificateMergeParameters, CertificateOperation, CertificateOperationStatus,
    CertificateOperationUpdateParameter, CertificatePolicy, CertificateUpdateParameters,
    DeletedCertificateBundle, DeletedCertificateItem, IssuerParameters, KeyProperties,
    LifetimeAction, LifetimeActionType, LifetimeTrigger, PendingReference, SecretProperties,
    SubjectAlternativeNames, X509CertificateProperties,
};
pub use common::{Attributes, BackupBlob, Deleted, DeletionInfo, Tags};
pub use crypto::{
    EncryptionAlgorithm, KeyOperationParameters, KeyOperationResult, KeySignParameters,
    KeyVerifyParameters, KeyVerifyResult, SignatureAlgorithm,
};
pub use error::{
    ErrorBody, ErrorCode, ErrorResponse, InnerError, InnerErrorCode, KeyVaultError, ObjectKind,
};
pub use host::{AdvertisedHost, VaultHost, VaultSuffix};
pub use issuers::{
    AdministratorDetails, Contact, Contacts, IssuerBundle, IssuerCredentials, IssuerItem,
    OrganizationDetails,
};
pub use keys::{
    DeletedKeyBundle, DeletedKeyItem, JsonWebKey, KeyBundle, KeyCreateParameters,
    KeyImportParameters, KeyItem, KeyRotationPolicy, KeyUpdateParameters, RotationAction,
    RotationActionType, RotationLifetimeAction, RotationPolicyAttributes, RotationTrigger,
};
pub use kinds::{KeyCurve, KeyOperation, KeyType, RecoveryLevel, RsaKeySize};
pub use names::{ObjectName, ObjectVersion, VaultName};
pub use paging::{ContinuationToken, MaxResults, Page, next_link};
pub use privacy::{MASK, Secret};
pub use secrets::{
    DeletedSecretBundle, DeletedSecretItem, SecretBundle, SecretItem, SecretSetParameters,
    SecretUpdateParameters,
};
pub use versions::{ApiVersion, ApiVersionPolicy, Domain};
