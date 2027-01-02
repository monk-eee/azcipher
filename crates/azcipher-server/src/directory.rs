//! Opt-in group resolution through a shared directory ([ADR-0014]).
//!
//! With `--directory-url`, an `[[rbac]]` assignment may name a group object id. When the
//! caller's own roles and assignments don't permit an action, [`VaultService`] asks the
//! [`Directory`] which groups the caller belongs to in its token's tenant. A directory that
//! can't answer denies; it never allows.
//!
//! [`VaultService`]: crate::VaultService
//! [ADR-0014]: https://github.com/monk-eee/azcipher/blob/main/docs/adr.d/0014-resolve-groups-through-the-shared-directory.md

use std::collections::BTreeSet;
use std::future::Future;
use std::pin::Pin;

/// Why a directory lookup denied access. Each name appears as the `DecisionReason` of the
/// `403 ForbiddenByRbac` answer.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DirectoryDenial {
    /// The directory was unreachable, timed out, or answered with something unexpected.
    Unavailable,
    /// The token carries no tenant, or the directory doesn't hold the token's tenant.
    TenantUnknown,
    /// The token carries no object id, or the tenant holds no such object.
    CallerUnknown,
}

impl DirectoryDenial {
    pub const fn decision_reason(self) -> &'static str {
        match self {
            Self::Unavailable => "DirectoryUnavailable",
            Self::TenantUnknown => "DirectoryTenantUnknown",
            Self::CallerUnknown => "DirectoryCallerUnknown",
        }
    }
}

impl std::fmt::Display for DirectoryDenial {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(self.decision_reason())
    }
}

/// The groups a directory says a caller belongs to, as lowercase object ids.
pub type MemberGroups = Result<BTreeSet<String>, DirectoryDenial>;

/// A directory that resolves a caller's group memberships.
pub trait Directory: Send + Sync {
    /// The groups `object_id` belongs to in `tenant_id`, transitively.
    fn member_groups<'a>(
        &'a self,
        tenant_id: &'a str,
        object_id: &'a str,
    ) -> Pin<Box<dyn Future<Output = MemberGroups> + Send + 'a>>;
}
