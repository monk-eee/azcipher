//! Request routing: path shapes, their data actions, and the handler each one runs.

use crate::VaultService;
use crate::auth::{self, BEARER_CHALLENGE};
use crate::error::{Failure, Outcome};
use crate::rbac::DataAction;
use crate::request::{self, Target, VaultRequest, VaultResponse};
use azcipher_store::{UnixMillis, VaultStore};
use azcipher_wire::{
    ApiVersion, Domain, KeyOperation, KeyVaultError, ObjectKind, ObjectName, ObjectVersion,
    VaultHost, VaultName,
};

/// What one request is about, after routing and admission.
#[derive(Clone, Debug)]
pub(crate) struct Call {
    pub host: VaultHost,
    pub vault: VaultName,
    pub api: ApiVersion,
    pub now: UnixMillis,
}

impl Call {
    pub fn now_seconds(&self) -> i64 {
        self.now.unix_seconds()
    }

    /// `https://<host>/<collection>/<name>`.
    pub fn url(&self, collection: &str, name: &str) -> String {
        format!("{}/{collection}/{name}", self.host.base_url())
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum CryptoOp {
    Sign,
    Verify,
    Encrypt,
    Decrypt,
    WrapKey,
    UnwrapKey,
}

impl CryptoOp {
    fn parse(raw: &str) -> Option<Self> {
        Some(match raw.to_ascii_lowercase().as_str() {
            "sign" => Self::Sign,
            "verify" => Self::Verify,
            "encrypt" => Self::Encrypt,
            "decrypt" => Self::Decrypt,
            "wrapkey" => Self::WrapKey,
            "unwrapkey" => Self::UnwrapKey,
            _ => return None,
        })
    }

    pub const fn operation(self) -> KeyOperation {
        match self {
            Self::Sign => KeyOperation::Sign,
            Self::Verify => KeyOperation::Verify,
            Self::Encrypt => KeyOperation::Encrypt,
            Self::Decrypt => KeyOperation::Decrypt,
            Self::WrapKey => KeyOperation::WrapKey,
            Self::UnwrapKey => KeyOperation::UnwrapKey,
        }
    }
}

type Name = ObjectName;
type Version = Option<ObjectVersion>;

#[derive(Clone, Debug)]
pub(crate) enum Route {
    List(ObjectKind),
    ListVersions(ObjectKind, Name),
    Get(ObjectKind, Name, Version),
    Update(ObjectKind, Name, Version),
    Delete(ObjectKind, Name),
    Backup(ObjectKind, Name),
    Restore(ObjectKind),
    ListDeleted(ObjectKind),
    GetDeleted(ObjectKind, Name),
    Recover(ObjectKind, Name),
    Purge(ObjectKind, Name),
    SetSecret(Name),
    CreateKey(Name),
    ImportKey(Name),
    RotateKey(Name),
    GetRotationPolicy(Name),
    SetRotationPolicy(Name),
    Crypto(Name, Version, CryptoOp),
    ReleaseKey(Name, Version),
    Rng,
    CreateCertificate(Name),
    ImportCertificate(Name),
    GetPolicy(Name),
    UpdatePolicy(Name),
    GetPending(Name),
    CancelPending(Name),
    DeletePending(Name),
    MergePending(Name),
    GetContacts,
    SetContacts,
    DeleteContacts,
    ListIssuers,
    GetIssuer(Name),
    SetIssuer(Name),
    UpdateIssuer(Name),
    DeleteIssuer(Name),
}

fn name(raw: &str) -> Result<ObjectName, KeyVaultError> {
    raw.parse()
}

fn version(raw: &str) -> Result<Version, KeyVaultError> {
    raw.parse().map(Some)
}

fn is(segment: &str, literal: &str) -> bool {
    segment.eq_ignore_ascii_case(literal)
}

/// Routes `method` and `segments` to a domain and route. `None` is an unrecognized path;
/// `Some((_, Err))` is a recognized shape with an invalid name or version.
pub(crate) fn parse(
    method: &str,
    segments: &[String],
) -> Option<(Domain, Result<Route, KeyVaultError>)> {
    let segments: Vec<&str> = segments.iter().map(String::as_str).collect();
    let (&collection, rest) = segments.split_first()?;
    let method = method.to_ascii_uppercase();
    let method = method.as_str();
    let (domain, kind, deleted) = match collection.to_ascii_lowercase().as_str() {
        "secrets" => (Domain::Secrets, ObjectKind::Secret, false),
        "deletedsecrets" => (Domain::Secrets, ObjectKind::Secret, true),
        "keys" => (Domain::Keys, ObjectKind::Key, false),
        "deletedkeys" => (Domain::Keys, ObjectKind::Key, true),
        "certificates" => (Domain::Certificates, ObjectKind::Certificate, false),
        "deletedcertificates" => (Domain::Certificates, ObjectKind::Certificate, true),
        "rng" => return rest.is_empty().then_some((Domain::Keys, Ok(Route::Rng))),
        _ => return None,
    };
    let route = if deleted {
        deleted_route(kind, method, rest)?
    } else {
        match kind {
            ObjectKind::Secret => secret_route(method, rest)?,
            ObjectKind::Key => key_route(method, rest)?,
            ObjectKind::Certificate => certificate_route(method, rest)?,
        }
    };
    Some((domain, route))
}

fn deleted_route(
    kind: ObjectKind,
    method: &str,
    rest: &[&str],
) -> Option<Result<Route, KeyVaultError>> {
    Some(match (method, rest) {
        ("GET", []) => Ok(Route::ListDeleted(kind)),
        ("GET", [n]) => name(n).map(|n| Route::GetDeleted(kind, n)),
        ("DELETE", [n]) => name(n).map(|n| Route::Purge(kind, n)),
        ("POST", [n, r]) if is(r, "recover") => name(n).map(|n| Route::Recover(kind, n)),
        _ => return None,
    })
}

/// Shapes every object collection shares: list, restore, get/update/delete by name, versions,
/// backup, and get/update by version.
fn common_route(
    kind: ObjectKind,
    method: &str,
    rest: &[&str],
) -> Option<Result<Route, KeyVaultError>> {
    Some(match (method, rest) {
        ("GET", []) => Ok(Route::List(kind)),
        ("POST", [r]) if is(r, "restore") => Ok(Route::Restore(kind)),
        ("GET", [n]) => name(n).map(|n| Route::Get(kind, n, None)),
        ("PATCH", [n]) => name(n).map(|n| Route::Update(kind, n, None)),
        ("DELETE", [n]) => name(n).map(|n| Route::Delete(kind, n)),
        ("GET", [n, v]) if is(v, "versions") => name(n).map(|n| Route::ListVersions(kind, n)),
        ("POST", [n, b]) if is(b, "backup") => name(n).map(|n| Route::Backup(kind, n)),
        ("GET", [n, v]) => name(n).and_then(|n| Ok(Route::Get(kind, n, version(v)?))),
        ("PATCH", [n, v]) => name(n).and_then(|n| Ok(Route::Update(kind, n, version(v)?))),
        _ => return None,
    })
}

fn secret_route(method: &str, rest: &[&str]) -> Option<Result<Route, KeyVaultError>> {
    match (method, rest) {
        ("PUT", [n]) => Some(name(n).map(Route::SetSecret)),
        _ => common_route(ObjectKind::Secret, method, rest),
    }
}

fn key_route(method: &str, rest: &[&str]) -> Option<Result<Route, KeyVaultError>> {
    let named = |n: &str, route: fn(Name) -> Route| Some(name(n).map(route));
    match (method, rest) {
        ("PUT", [n]) => named(n, Route::ImportKey),
        ("POST", [n, a]) if is(a, "create") => named(n, Route::CreateKey),
        ("POST", [n, a]) if is(a, "rotate") => named(n, Route::RotateKey),
        ("GET", [n, a]) if is(a, "rotationpolicy") => named(n, Route::GetRotationPolicy),
        ("PUT", [n, a]) if is(a, "rotationpolicy") => named(n, Route::SetRotationPolicy),
        ("POST", [n, a]) if is(a, "release") => Some(name(n).map(|n| Route::ReleaseKey(n, None))),
        ("POST", [n, a]) if CryptoOp::parse(a).is_some() => {
            let op = CryptoOp::parse(a)?;
            Some(name(n).map(|n| Route::Crypto(n, None, op)))
        }
        ("POST", [n, v, a]) if is(a, "release") => {
            Some(name(n).and_then(|n| Ok(Route::ReleaseKey(n, version(v)?))))
        }
        ("POST", [n, v, a]) => {
            let op = CryptoOp::parse(a)?;
            Some(name(n).and_then(|n| Ok(Route::Crypto(n, version(v)?, op))))
        }
        _ => common_route(ObjectKind::Key, method, rest),
    }
}

fn certificate_route(method: &str, rest: &[&str]) -> Option<Result<Route, KeyVaultError>> {
    let named = |n: &str, route: fn(Name) -> Route| Some(name(n).map(route));
    match (method, rest) {
        ("GET", [c]) if is(c, "contacts") => Some(Ok(Route::GetContacts)),
        ("PUT", [c]) if is(c, "contacts") => Some(Ok(Route::SetContacts)),
        ("DELETE", [c]) if is(c, "contacts") => Some(Ok(Route::DeleteContacts)),
        (_, [c, ..]) if is(c, "contacts") => None,
        ("GET", [i]) if is(i, "issuers") => Some(Ok(Route::ListIssuers)),
        ("GET", [i, n]) if is(i, "issuers") => named(n, Route::GetIssuer),
        ("PUT", [i, n]) if is(i, "issuers") => named(n, Route::SetIssuer),
        ("PATCH", [i, n]) if is(i, "issuers") => named(n, Route::UpdateIssuer),
        ("DELETE", [i, n]) if is(i, "issuers") => named(n, Route::DeleteIssuer),
        (_, [i, ..]) if is(i, "issuers") => None,
        ("POST", [n, a]) if is(a, "create") => named(n, Route::CreateCertificate),
        ("POST", [n, a]) if is(a, "import") => named(n, Route::ImportCertificate),
        ("GET", [n, a]) if is(a, "policy") => named(n, Route::GetPolicy),
        ("PATCH", [n, a]) if is(a, "policy") => named(n, Route::UpdatePolicy),
        ("GET", [n, a]) if is(a, "pending") => named(n, Route::GetPending),
        ("PATCH", [n, a]) if is(a, "pending") => named(n, Route::CancelPending),
        ("DELETE", [n, a]) if is(a, "pending") => named(n, Route::DeletePending),
        ("POST", [n, a, m]) if is(a, "pending") && is(m, "merge") => named(n, Route::MergePending),
        _ => common_route(ObjectKind::Certificate, method, rest),
    }
}

impl Route {
    /// The RBAC data action; `None` for routes that never reach a vault object.
    pub(crate) fn action(&self) -> Option<DataAction> {
        use DataAction as A;
        use ObjectKind::{Certificate as C, Key as K, Secret as S};
        Some(match self {
            Self::List(S) | Self::ListVersions(S, _) | Self::ListDeleted(S) => {
                A::SecretReadMetadata
            }
            Self::GetDeleted(S, _) => A::SecretReadMetadata,
            Self::Get(S, ..) => A::SecretGet,
            Self::Update(S, ..) => A::SecretUpdate,
            Self::Delete(S, _) => A::SecretDelete,
            Self::Backup(S, _) => A::SecretBackup,
            Self::Restore(S) => A::SecretRestore,
            Self::Recover(S, _) => A::SecretRecover,
            Self::Purge(S, _) => A::SecretPurge,
            Self::SetSecret(_) => A::SecretSet,
            Self::List(K) | Self::ListVersions(K, _) | Self::ListDeleted(K) => A::KeyRead,
            Self::Get(K, ..) | Self::GetDeleted(K, _) => A::KeyRead,
            Self::Update(K, ..) => A::KeyUpdate,
            Self::Delete(K, _) => A::KeyDelete,
            Self::Backup(K, _) => A::KeyBackup,
            Self::Restore(K) => A::KeyRestore,
            Self::Recover(K, _) => A::KeyRecover,
            Self::Purge(K, _) => A::KeyPurge,
            Self::CreateKey(_) => A::KeyCreate,
            Self::ImportKey(_) => A::KeyImport,
            Self::RotateKey(_) => A::KeyRotate,
            Self::GetRotationPolicy(_) => A::KeyRotationPolicyRead,
            Self::SetRotationPolicy(_) => A::KeyRotationPolicyWrite,
            Self::ReleaseKey(..) => A::KeyRelease,
            Self::Crypto(_, _, op) => match op {
                CryptoOp::Sign => A::KeySign,
                CryptoOp::Verify => A::KeyVerify,
                CryptoOp::Encrypt => A::KeyEncrypt,
                CryptoOp::Decrypt => A::KeyDecrypt,
                CryptoOp::WrapKey => A::KeyWrap,
                CryptoOp::UnwrapKey => A::KeyUnwrap,
            },
            Self::Rng => return None,
            Self::List(C) | Self::ListVersions(C, _) | Self::ListDeleted(C) => A::CertificateRead,
            Self::Get(C, ..) | Self::GetDeleted(C, _) => A::CertificateRead,
            Self::GetPolicy(_) | Self::GetPending(_) => A::CertificateRead,
            Self::Update(C, ..) | Self::UpdatePolicy(_) => A::CertificateUpdate,
            Self::CancelPending(_) | Self::DeletePending(_) | Self::MergePending(_) => {
                A::CertificateUpdate
            }
            Self::Delete(C, _) => A::CertificateDelete,
            Self::Backup(C, _) => A::CertificateBackup,
            Self::Restore(C) => A::CertificateRestore,
            Self::Recover(C, _) => A::CertificateRecover,
            Self::Purge(C, _) => A::CertificatePurge,
            Self::CreateCertificate(_) => A::CertificateCreate,
            Self::ImportCertificate(_) => A::CertificateImport,
            Self::GetContacts => A::ContactsRead,
            Self::SetContacts | Self::DeleteContacts => A::ContactsWrite,
            Self::ListIssuers | Self::GetIssuer(_) => A::IssuerRead,
            Self::SetIssuer(_) | Self::UpdateIssuer(_) => A::IssuerWrite,
            Self::DeleteIssuer(_) => A::IssuerDelete,
        })
    }
}

impl<S: VaultStore> VaultService<S> {
    /// Challenge, vault, route, `api-version`, names, RBAC, fault rules, then the operation.
    pub(crate) async fn dispatch(&self, request: &VaultRequest) -> Outcome<VaultResponse> {
        let Some(caller) = auth::authenticate(
            self.auth,
            request.caller.as_ref(),
            request.header("authorization"),
        ) else {
            let challenge = Failure::Wire(KeyVaultError::unauthorized());
            let header = match self.vault_suffix.challenge_resource(&request.host) {
                Some(resource) => auth::bearer_challenge(&resource),
                None => BEARER_CHALLENGE.to_owned(),
            };
            return Ok(request::failure(&challenge).with_header("www-authenticate", header));
        };
        let host =
            VaultHost::resolve_with(&request.host, &self.advertised, Some(&self.vault_suffix))?;
        let vault = self.vault_for(&host, &request.host)?;
        let target = Target::parse(&request.path_and_query);
        let Some((domain, route)) = parse(&request.method, &target.segments) else {
            return Ok(request::not_found_html());
        };
        // `/rng` is Managed HSM-only; a vault answers with the static IIS 404 page.
        if matches!(route, Ok(Route::Rng)) {
            return Ok(request::not_found_html());
        }
        let api = self.versions.admit(domain, target.api_version.as_deref())?;
        let route = route?;
        if let Some(action) = route.action() {
            self.authorize(&caller, action, &vault).await?;
        }
        // After admission, before any store or crypto work: denials never consume a hit and
        // an injected response writes nothing.
        let path = request
            .path_and_query
            .split_once('?')
            .map_or(request.path_and_query.as_str(), |(path, _)| path);
        if let Some(injected) = self.faults.take(&request.method, path)? {
            return Ok(injected);
        }
        let call = Call {
            host,
            vault,
            api,
            now: request.now,
        };
        #[cfg(target_os = "linux")]
        if let Some(signer) = &self.external {
            return signer.execute(&call, &caller, route, &request.body).await;
        }
        self.execute(&call, route, &target, &request.body).await
    }

    async fn execute(
        &self,
        call: &Call,
        route: Route,
        target: &Target,
        body: &[u8],
    ) -> Outcome<VaultResponse> {
        match route {
            Route::List(kind) => self.list(call, kind, target).await,
            Route::ListVersions(kind, name) => self.list_versions(call, kind, &name, target).await,
            Route::Get(ObjectKind::Secret, name, version) => {
                self.get_secret(call, &name, version.as_ref()).await
            }
            Route::Get(ObjectKind::Key, name, version) => {
                self.get_key(call, &name, version.as_ref()).await
            }
            Route::Get(ObjectKind::Certificate, name, version) => {
                self.get_certificate(call, &name, version.as_ref()).await
            }
            Route::Update(ObjectKind::Secret, name, version) => {
                self.update_secret(call, &name, version.as_ref(), body)
                    .await
            }
            Route::Update(ObjectKind::Key, name, version) => {
                self.update_key(call, &name, version.as_ref(), body).await
            }
            Route::Update(ObjectKind::Certificate, name, version) => {
                self.update_certificate(call, &name, version.as_ref(), body)
                    .await
            }
            Route::Delete(kind, name) => self.delete(call, kind, &name).await,
            Route::Backup(kind, name) => self.backup(call, kind, &name).await,
            Route::Restore(kind) => self.restore(call, kind, body).await,
            Route::ListDeleted(kind) => self.list_deleted(call, kind, target).await,
            Route::GetDeleted(kind, name) => self.get_deleted(call, kind, &name).await,
            Route::Recover(kind, name) => self.recover(call, kind, &name).await,
            Route::Purge(kind, name) => self.purge(call, kind, &name).await,
            Route::SetSecret(name) => self.set_secret_request(call, &name, body).await,
            Route::CreateKey(name) => self.create_key_request(call, &name, body).await,
            Route::ImportKey(name) => self.import_key(call, &name, body).await,
            Route::RotateKey(name) => self.rotate_key(call, &name).await,
            Route::GetRotationPolicy(name) => self.get_rotation_policy(call, &name).await,
            Route::SetRotationPolicy(name) => self.set_rotation_policy(call, &name, body).await,
            Route::Crypto(name, version, op) => {
                self.crypto(call, &name, version.as_ref(), op, body).await
            }
            Route::ReleaseKey(name, version) => {
                self.release_key(call, &name, version.as_ref()).await
            }
            Route::Rng => Ok(request::not_found_html()),
            Route::CreateCertificate(name) => {
                self.create_certificate_request(call, &name, body).await
            }
            Route::ImportCertificate(name) => self.import_certificate(call, &name, body).await,
            Route::GetPolicy(name) => self.get_certificate_policy(call, &name).await,
            Route::UpdatePolicy(name) => self.update_certificate_policy(call, &name, body).await,
            Route::GetPending(name) => self.get_pending(call, &name).await,
            Route::CancelPending(name) => self.cancel_pending(call, &name, body).await,
            Route::DeletePending(name) => self.delete_pending(call, &name).await,
            Route::MergePending(name) => self.merge_pending(call, &name, body).await,
            Route::GetContacts => self.get_contacts(call).await,
            Route::SetContacts => self.set_contacts(call, body).await,
            Route::DeleteContacts => self.delete_contacts(call).await,
            Route::ListIssuers => self.list_issuers(call, target).await,
            Route::GetIssuer(name) => self.get_issuer(call, &name).await,
            Route::SetIssuer(name) => self.set_issuer(call, &name, body).await,
            Route::UpdateIssuer(name) => self.update_issuer(call, &name, body).await,
            Route::DeleteIssuer(name) => self.delete_issuer(call, &name).await,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn route(method: &str, path: &str) -> Option<Result<Route, KeyVaultError>> {
        parse(method, &Target::parse(path).segments).map(|(_, route)| route)
    }

    #[test]
    fn reserved_segments_win_over_object_names() {
        assert!(matches!(
            route("POST", "/secrets/restore"),
            Some(Ok(Route::Restore(_)))
        ));
        assert!(matches!(
            route("GET", "/certificates/contacts"),
            Some(Ok(Route::GetContacts))
        ));
        assert!(matches!(
            route("GET", "/certificates/issuers"),
            Some(Ok(Route::ListIssuers))
        ));
        assert!(matches!(
            route("POST", "/keys/k/wrapKey"),
            Some(Ok(Route::Crypto(_, None, CryptoOp::WrapKey)))
        ));
        assert!(matches!(
            route("POST", "/certificates/c/pending/merge"),
            Some(Ok(Route::MergePending(_)))
        ));
        assert!(matches!(
            route("GET", "/secrets/s/"),
            Some(Ok(Route::Get(_, _, None)))
        ));
    }

    #[test]
    fn unknown_shapes_are_unrouted_and_bad_names_are_rejected() {
        for (method, path) in [
            ("GET", "/vaults"),
            ("PUT", "/secrets"),
            ("POST", "/keys/k/0123456789abcdef0123456789abcdef/launch"),
            ("POST", "/certificates/contacts"),
            ("GET", "/rng/x"),
        ] {
            assert!(route(method, path).is_none(), "{method} {path}");
        }
        let Some(Err(error)) = route("PUT", "/secrets/bad_name!") else {
            panic!("expected an invalid name");
        };
        assert_eq!(
            error.message(),
            "The request URI contains an invalid name: bad_name!"
        );
        assert!(matches!(route("GET", "/secrets/s/NOTHEX"), Some(Err(_))));
    }
}
