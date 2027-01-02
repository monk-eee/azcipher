//! The minimal Key Vault RBAC matrix (`--authz roles`).
//!
//! Every routed operation maps to one Azure data action. Each built-in role permits a fixed
//! set of actions, matching `rbac-denials.json` and `rbac-roles-matrix.json` and the role
//! table in the specification. Access policies are not emulated.

use crate::auth::KeyVaultRole;
use crate::directory::DirectoryDenial;
use azcipher_wire::{ErrorCode, InnerErrorCode, KeyVaultError, VaultName};

/// Azure Key Vault data actions, under `Microsoft.KeyVault/vaults/`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DataAction {
    SecretGet,
    /// List, list versions, and the deleted-secret reads.
    SecretReadMetadata,
    SecretSet,
    SecretUpdate,
    SecretDelete,
    SecretRecover,
    SecretPurge,
    SecretBackup,
    SecretRestore,
    /// Get, list, list versions, and the deleted-key reads.
    KeyRead,
    KeyCreate,
    KeyImport,
    KeyUpdate,
    KeyRotate,
    KeyDelete,
    KeyRecover,
    KeyPurge,
    KeyBackup,
    KeyRestore,
    KeySign,
    KeyVerify,
    KeyEncrypt,
    KeyDecrypt,
    KeyWrap,
    KeyUnwrap,
    KeyRelease,
    KeyRotationPolicyRead,
    KeyRotationPolicyWrite,
    /// Get, list, versions, policy, pending operation, and the deleted-certificate reads.
    CertificateRead,
    CertificateCreate,
    CertificateImport,
    /// Update, policy update, merge, and pending cancel/delete.
    CertificateUpdate,
    CertificateDelete,
    CertificateRecover,
    CertificatePurge,
    CertificateBackup,
    CertificateRestore,
    IssuerRead,
    IssuerWrite,
    IssuerDelete,
    ContactsRead,
    ContactsWrite,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Family {
    Secrets,
    Keys,
    RotationPolicies,
    Certificates,
}

impl DataAction {
    /// The action as Azure writes it in RBAC denials.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::SecretGet => "secrets/getSecret/action",
            Self::SecretReadMetadata => "secrets/readMetadata/action",
            Self::SecretSet => "secrets/setSecret/action",
            Self::SecretUpdate => "secrets/update/action",
            Self::SecretDelete => "secrets/delete",
            Self::SecretRecover => "secrets/recover/action",
            Self::SecretPurge => "secrets/purge/action",
            Self::SecretBackup => "secrets/backup/action",
            Self::SecretRestore => "secrets/restore/action",
            Self::KeyRead => "keys/read",
            Self::KeyCreate => "keys/create/action",
            Self::KeyImport => "keys/import/action",
            Self::KeyUpdate => "keys/update/action",
            Self::KeyRotate => "keys/rotate/action",
            Self::KeyDelete => "keys/delete",
            Self::KeyRecover => "keys/recover/action",
            Self::KeyPurge => "keys/purge/action",
            Self::KeyBackup => "keys/backup/action",
            Self::KeyRestore => "keys/restore/action",
            Self::KeySign => "keys/sign/action",
            Self::KeyVerify => "keys/verify/action",
            Self::KeyEncrypt => "keys/encrypt/action",
            Self::KeyDecrypt => "keys/decrypt/action",
            Self::KeyWrap => "keys/wrap/action",
            Self::KeyUnwrap => "keys/unwrap/action",
            Self::KeyRelease => "keys/release/action",
            Self::KeyRotationPolicyRead => "keyrotationpolicies/read",
            Self::KeyRotationPolicyWrite => "keyrotationpolicies/write",
            Self::CertificateRead => "certificates/read",
            Self::CertificateCreate => "certificates/create/action",
            Self::CertificateImport => "certificates/import/action",
            Self::CertificateUpdate => "certificates/update/action",
            Self::CertificateDelete => "certificates/delete",
            Self::CertificateRecover => "certificates/recover/action",
            Self::CertificatePurge => "certificates/purge/action",
            Self::CertificateBackup => "certificates/backup/action",
            Self::CertificateRestore => "certificates/restore/action",
            Self::IssuerRead => "certificatecas/read",
            Self::IssuerWrite => "certificatecas/write",
            Self::IssuerDelete => "certificatecas/delete",
            Self::ContactsRead => "certificatecontacts/read",
            Self::ContactsWrite => "certificatecontacts/write",
        }
    }

    const fn family(self) -> Family {
        match self {
            Self::SecretGet
            | Self::SecretReadMetadata
            | Self::SecretSet
            | Self::SecretUpdate
            | Self::SecretDelete
            | Self::SecretRecover
            | Self::SecretPurge
            | Self::SecretBackup
            | Self::SecretRestore => Family::Secrets,
            Self::KeyRotationPolicyRead | Self::KeyRotationPolicyWrite => Family::RotationPolicies,
            Self::KeyRead
            | Self::KeyCreate
            | Self::KeyImport
            | Self::KeyUpdate
            | Self::KeyRotate
            | Self::KeyDelete
            | Self::KeyRecover
            | Self::KeyPurge
            | Self::KeyBackup
            | Self::KeyRestore
            | Self::KeySign
            | Self::KeyVerify
            | Self::KeyEncrypt
            | Self::KeyDecrypt
            | Self::KeyWrap
            | Self::KeyUnwrap
            | Self::KeyRelease => Family::Keys,
            _ => Family::Certificates,
        }
    }
}

impl KeyVaultRole {
    pub fn permits(self, action: DataAction) -> bool {
        match self {
            Self::Administrator => true,
            Self::SecretsOfficer => action.family() == Family::Secrets,
            Self::SecretsUser => matches!(
                action,
                DataAction::SecretGet | DataAction::SecretReadMetadata
            ),
            Self::CryptoOfficer => {
                matches!(action.family(), Family::Keys | Family::RotationPolicies)
            }
            Self::CryptoUser => matches!(
                action,
                DataAction::KeyRead
                    | DataAction::KeyUpdate
                    | DataAction::KeyBackup
                    | DataAction::KeySign
                    | DataAction::KeyVerify
                    | DataAction::KeyEncrypt
                    | DataAction::KeyDecrypt
                    | DataAction::KeyWrap
                    | DataAction::KeyUnwrap
            ),
            Self::CertificatesOfficer => action.family() == Family::Certificates,
        }
    }
}

/// `403 Forbidden / ForbiddenByRbac`. The first two sentences are recorded verbatim; the
/// diagnostic lines after `Caller:` follow Azure's layout with local values. A directory
/// denial replaces the `DecisionReason`.
pub(crate) fn forbidden(
    object_id: Option<&str>,
    action: DataAction,
    vault: &VaultName,
    directory: Option<DirectoryDenial>,
) -> KeyVaultError {
    let caller = object_id.map_or_else(|| "anonymous".to_owned(), |oid| format!("oid={oid}"));
    let reason = directory.map_or("DeniedWithNoValidRBAC", DirectoryDenial::decision_reason);
    KeyVaultError::new(
        ErrorCode::Forbidden,
        format!(
            "Caller is not authorized to perform action on resource.\r\nIf role assignments, deny \
             assignments or role definitions were changed recently, please observe propagation \
             time.\r\nCaller: {caller};\r\nAction: 'Microsoft.KeyVault/vaults/{}'\r\nResource: \
             '/vaults/{vault}'\r\nAssignment: (not found)\r\nDecisionReason: \
             '{reason}' \r\nVault: {vault};location=local\r\n",
            action.as_str()
        ),
    )
    .with_inner(InnerErrorCode::ForbiddenByRbac)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn user_roles_are_read_only_or_crypto_only_and_officers_stay_in_their_domain() {
        use DataAction as A;
        use KeyVaultRole as R;
        let cases = [
            (R::SecretsUser, A::SecretReadMetadata, true),
            (R::SecretsUser, A::SecretGet, true),
            (R::SecretsUser, A::SecretSet, false),
            (R::SecretsUser, A::SecretDelete, false),
            (R::SecretsUser, A::KeyRead, false),
            (R::SecretsUser, A::CertificateRead, false),
            (R::SecretsOfficer, A::SecretPurge, true),
            (R::SecretsOfficer, A::KeyRead, false),
            (R::CryptoOfficer, A::KeyPurge, true),
            (R::CryptoOfficer, A::KeyRotationPolicyWrite, true),
            (R::CryptoOfficer, A::SecretReadMetadata, false),
            (R::CryptoUser, A::KeyRead, true),
            (R::CryptoUser, A::KeyUnwrap, true),
            (R::CryptoUser, A::KeyCreate, false),
            (R::CryptoUser, A::KeyDelete, false),
            (R::CryptoUser, A::SecretReadMetadata, false),
            (R::CertificatesOfficer, A::CertificatePurge, true),
            (R::CertificatesOfficer, A::IssuerWrite, true),
            (R::CertificatesOfficer, A::ContactsWrite, true),
            (R::CertificatesOfficer, A::SecretReadMetadata, false),
            (R::Administrator, A::KeyRelease, true),
        ];
        for (role, action, allowed) in cases {
            assert_eq!(role.permits(action), allowed, "{role} {action:?}");
        }
    }

    #[test]
    fn denials_carry_the_recorded_prefix_and_inner_code() {
        let vault: VaultName = "default".parse().unwrap();
        let error = forbidden(Some("oid-1"), DataAction::SecretSet, &vault, None);
        assert_eq!(error.status(), 403);
        assert_eq!(error.inner(), Some(InnerErrorCode::ForbiddenByRbac));
        assert!(error.message().starts_with(
            "Caller is not authorized to perform action on resource.\r\nIf role assignments, deny \
             assignments or role definitions were changed recently, please observe propagation \
             time.\r\nCaller: "
        ));
        assert!(error.message().contains("secrets/setSecret/action"));
        assert!(error.message().contains("'DeniedWithNoValidRBAC'"));
        let unreachable = forbidden(
            Some("oid-1"),
            DataAction::SecretSet,
            &vault,
            Some(DirectoryDenial::Unavailable),
        );
        assert_eq!(unreachable.status(), 403);
        assert!(
            unreachable
                .message()
                .contains("DecisionReason: 'DirectoryUnavailable'")
        );
    }
}
