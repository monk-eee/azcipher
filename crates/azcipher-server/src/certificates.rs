//! Certificate create, import, get, update, and policy ([ADR-0008]).
//!
//! `Self` issuance completes inside the create request: the store publishes the certificate,
//! its managed key, and its managed secret as one family together with a completed operation,
//! while the response is the recorded `202 inProgress` snapshot with its CSR. `Unknown` (or
//! omitted) issuers store an in-progress operation holding the CSR key until merge.
//!
//! [ADR-0008]: https://github.com/monk-eee/azcipher/blob/main/docs/adr.d/0008-certificate-issuance-and-managed-objects.md

use crate::VaultService;
use crate::dispatch::Call;
use crate::error::{Failure, Outcome, run};
use crate::keymat::{new_request_id, new_version};
use crate::objects::{caller_attributes, certificate_bundle, check_tags, patch_attributes};
use crate::request::{self, VaultResponse};
use azcipher_cert::{CertificateFormat, CertificateRequest, ImportedCertificate};
use azcipher_crypto::{VaultKey, default_key_ops, sha1_thumbprint};
use azcipher_store::{
    CertificateMaterial, IssuedFamily, ObjectView, PendingOperation, Policy, VaultStore,
    VersionPatch,
};
use azcipher_wire::{
    Attributes, Base64Url, CertificateAction, CertificateCreateParameters,
    CertificateImportParameters, CertificateOperation, CertificateOperationStatus,
    CertificatePolicy, CertificateUpdateParameters, IssuerParameters, KeyType, KeyVaultError,
    LifetimeAction, LifetimeActionType, LifetimeTrigger, ObjectKind, ObjectName, ObjectVersion,
    Secret, Tags,
};

const PFX: &str = "application/x-pkcs12";
const PEM: &str = "application/x-pem-file";

pub(crate) fn format_of(policy: &CertificatePolicy) -> Outcome<CertificateFormat> {
    match policy
        .secret_props
        .as_ref()
        .and_then(|props| props.content_type.as_deref())
    {
        None | Some(PFX) => Ok(CertificateFormat::Pfx),
        Some(PEM) => Ok(CertificateFormat::Pem),
        // Emulator-chosen, matching `azcipher-cert`'s create-time rejection.
        Some(_) => {
            Err(KeyVaultError::bad_parameter("Unsupported certificate secret content type.").into())
        }
    }
}

/// Whether the managed secret includes the private key (never for `-HSM` keys).
pub(crate) fn exportable(policy: &CertificatePolicy, kty: KeyType) -> bool {
    policy
        .key_props
        .as_ref()
        .and_then(|props| props.exportable)
        .unwrap_or(true)
        && !kty.is_hsm()
}

/// Fills the members Key Vault returns on every stored policy. Defaults not taken from the
/// request (lifetime action, validity) are emulator-chosen.
fn normalize_policy(
    mut policy: CertificatePolicy,
    key: &VaultKey,
    format: CertificateFormat,
    issuer: Option<&str>,
    now: i64,
) -> CertificatePolicy {
    policy.id = None;
    let props = policy.key_props.get_or_insert_with(Default::default);
    props.kty.get_or_insert(key.key_type());
    props.exportable.get_or_insert(true);
    props.reuse_key.get_or_insert(false);
    match key.rsa_bits() {
        Some(bits) => {
            props.key_size.get_or_insert(bits);
        }
        None => props.crv = props.crv.or(key.curve()),
    }
    policy
        .secret_props
        .get_or_insert_with(Default::default)
        .content_type
        .get_or_insert_with(|| format.content_type().to_owned());
    policy
        .x509_props
        .get_or_insert_with(Default::default)
        .validity_months
        .get_or_insert(12);
    if policy.issuer.is_none()
        && let Some(name) = issuer
    {
        policy.issuer = Some(IssuerParameters {
            name: Some(name.to_owned()),
            ..IssuerParameters::default()
        });
    }
    let self_signed = policy
        .issuer
        .as_ref()
        .and_then(|issuer| issuer.name.as_deref())
        == Some("Self");
    policy.lifetime_actions.get_or_insert_with(|| {
        vec![LifetimeAction {
            trigger: LifetimeTrigger {
                lifetime_percentage: Some(80),
                days_before_expiry: None,
            },
            action: CertificateAction {
                action_type: if self_signed {
                    LifetimeActionType::AutoRenew
                } else {
                    LifetimeActionType::EmailContacts
                },
            },
        }]
    });
    let attributes = policy.attributes.get_or_insert_with(Default::default);
    attributes.enabled.get_or_insert(true);
    attributes.created.get_or_insert(now);
    attributes.updated = Some(now);
    policy
}

/// Replaces each top-level member the patch sends (`PATCH .../policy`).
fn merge_policy(
    mut stored: CertificatePolicy,
    patch: CertificatePolicy,
    now: i64,
) -> CertificatePolicy {
    stored.key_props = patch.key_props.or(stored.key_props);
    stored.secret_props = patch.secret_props.or(stored.secret_props);
    stored.x509_props = patch.x509_props.or(stored.x509_props);
    stored.lifetime_actions = patch.lifetime_actions.or(stored.lifetime_actions);
    stored.issuer = patch.issuer.or(stored.issuer);
    let attributes = stored.attributes.get_or_insert_with(Default::default);
    if let Some(enabled) = patch.attributes.and_then(|a| a.enabled) {
        attributes.enabled = Some(enabled);
    }
    attributes.updated = Some(now);
    stored.id = None;
    stored
}

/// One issued, imported, or merged version and how to store it.
pub(crate) struct Issued<'a> {
    pub version: ObjectVersion,
    pub der: &'a [u8],
    pub validity: (i64, i64),
    pub key: &'a VaultKey,
    pub secret_value: Secret<String>,
    pub format: CertificateFormat,
    pub policy: CertificatePolicy,
    pub enabled: bool,
    pub tags: Option<Tags>,
}

pub(crate) fn family(issued: Issued<'_>) -> Outcome<IssuedFamily> {
    let kty = issued.key.key_type();
    let (nbf, exp) = issued.validity;
    let attributes = Attributes {
        enabled: Some(issued.enabled),
        nbf: Some(nbf),
        exp: Some(exp),
        ..Attributes::default()
    };
    let key_attributes = Attributes {
        exportable: Some(exportable(&issued.policy, kty)),
        hsm_platform: Some("0".to_owned()),
        key_size: issued.key.rsa_bits(),
        ..attributes.clone()
    };
    Ok(IssuedFamily {
        version: issued.version,
        attributes,
        key_attributes,
        tags: issued.tags,
        certificate: CertificateMaterial {
            cer: Base64Url::new(issued.der.to_vec()),
            x5t: Base64Url::new(sha1_thumbprint(issued.der).to_vec()),
        },
        key: issued.key.private_jwk(default_key_ops(kty))?,
        secret_value: issued.secret_value,
        secret_content_type: issued.format.content_type().to_owned(),
        policy: issued.policy,
    })
}

impl<S: VaultStore> VaultService<S> {
    /// Returns the initial operation snapshot. Also used by seeding.
    pub(crate) async fn create_certificate(
        &self,
        call: &Call,
        name: &ObjectName,
        params: CertificateCreateParameters,
    ) -> Outcome<CertificateOperation> {
        let attributes = caller_attributes(params.attributes.as_ref())?;
        check_tags(params.tags.as_ref())?;
        let policy = params.policy.unwrap_or_default();
        let version = new_version()?;
        let request_id = new_request_id()?;
        let now = call.now_seconds();
        let request = CertificateRequest::create(
            &call.host,
            name,
            version.clone(),
            request_id.clone(),
            policy.clone(),
            now,
            self.sku,
        )?;
        let key = request.key_material();
        let format = format_of(&policy)?;
        let mut normalized = normalize_policy(policy, key, format, None, now);
        // The policy carries the requested enabled state until an external issuer merges.
        if let Some(policy_attributes) = normalized.attributes.as_mut() {
            policy_attributes.enabled = attributes.enabled;
        }
        let initial = request.initial().clone();
        let mut operation = PendingOperation {
            request_id,
            version: version.clone(),
            issuer: initial.issuer.clone(),
            csr: initial
                .csr
                .as_ref()
                .map(|csr| Base64Url::new(csr.as_bytes().to_vec())),
            cancellation_requested: false,
            status: CertificateOperationStatus::InProgress,
            status_details: initial.status_details.clone(),
            policy: normalized.clone(),
            private_key: None,
            created: call.now,
        };
        if let Some(issued) = request.issued() {
            let der = issued
                .certificate
                .cer
                .as_ref()
                .ok_or(Failure::Internal("issued certificate without DER"))?;
            let attrs = &issued.certificate.attributes;
            let issued_family = family(Issued {
                version,
                der: der.as_bytes(),
                validity: (attrs.nbf.unwrap_or(now), attrs.exp.unwrap_or(now)),
                key,
                secret_value: issued
                    .secret
                    .value
                    .clone()
                    .ok_or(Failure::Internal("issued certificate without secret"))?,
                format,
                policy: normalized,
                enabled: attributes.enabled.unwrap_or(true),
                tags: params.tags,
            })?;
            operation.status = CertificateOperationStatus::Completed;
            operation.status_details = None;
            run(self
                .store
                .commit_certificate(&call.vault, name, issued_family, Some(operation), call.now)
                .await)?;
        } else {
            operation.private_key = Some(key.private_jwk(default_key_ops(key.key_type()))?);
            run(self
                .store
                .put_pending(&call.vault, name, operation, call.now)
                .await)?;
        }
        Ok(initial)
    }

    pub(crate) async fn create_certificate_request(
        &self,
        call: &Call,
        name: &ObjectName,
        body: &[u8],
    ) -> Outcome<VaultResponse> {
        let initial = self
            .create_certificate(call, name, request::body(body)?)
            .await?;
        let location = format!(
            "{}/pending?api-version={}",
            call.url("certificates", name.as_str()),
            call.api
        );
        Ok(request::json(202, &initial)?.with_header("location", location))
    }

    /// PFX or PEM import. Without a policy `kty`, RSA is tried before EC.
    pub(crate) async fn import_certificate(
        &self,
        call: &Call,
        name: &ObjectName,
        body: &[u8],
    ) -> Outcome<VaultResponse> {
        let params: CertificateImportParameters = request::body(body)?;
        let attributes = caller_attributes(params.attributes.as_ref())?;
        check_tags(params.tags.as_ref())?;
        let policy = params.policy.unwrap_or_default();
        let format = format_of(&policy)?;
        let password = params.pwd.unwrap_or_else(|| Secret::new(String::new()));
        let candidates = match policy.key_props.as_ref().and_then(|props| props.kty) {
            Some(kty) => vec![kty],
            None => vec![KeyType::Rsa, KeyType::Ec],
        };
        let mut imported: Option<ImportedCertificate> = None;
        let mut rejection = None;
        for kty in candidates {
            match format.import(&params.value, &password, kty, self.sku) {
                Ok(certificate) => {
                    imported = Some(certificate);
                    break;
                }
                Err(error) => {
                    rejection.get_or_insert(error);
                }
            }
        }
        let Some(ImportedCertificate { key, chain }) = imported else {
            return Err(rejection.map_or(Failure::Internal("no import candidate"), Failure::from));
        };
        let secret_value = format.export(
            &chain,
            &key,
            exportable(&policy, key.key_type()),
            &Secret::new(String::new()),
        )?;
        let der = chain
            .certificates()
            .first()
            .ok_or(Failure::Internal("imported chain without leaf"))?;
        let now = call.now_seconds();
        let issued_family = family(Issued {
            version: new_version()?,
            der,
            validity: chain.validity(),
            key: &key,
            secret_value,
            format,
            policy: normalize_policy(policy, &key, format, Some("Unknown"), now),
            enabled: attributes.enabled.unwrap_or(true),
            tags: params.tags,
        })?;
        let view = run(self
            .store
            .commit_certificate(&call.vault, name, issued_family, None, call.now)
            .await)?;
        self.certificate_response(call, &view, 200).await
    }

    pub(crate) async fn certificate_response(
        &self,
        call: &Call,
        view: &ObjectView,
        status: u16,
    ) -> Outcome<VaultResponse> {
        let pending = self.pending_ref(call, &view.name).await?;
        request::json(status, &certificate_bundle(call, view, pending)?)
    }

    pub(crate) async fn get_certificate(
        &self,
        call: &Call,
        name: &ObjectName,
        version: Option<&ObjectVersion>,
    ) -> Outcome<VaultResponse> {
        let view = run(self
            .store
            .get(
                &call.vault,
                ObjectKind::Certificate,
                name,
                version,
                call.now,
            )
            .await)?;
        self.certificate_response(call, &view, 200).await
    }

    /// Attributes and tags follow onto the managed key and secret; a policy is merged.
    pub(crate) async fn update_certificate(
        &self,
        call: &Call,
        name: &ObjectName,
        version: Option<&ObjectVersion>,
        body: &[u8],
    ) -> Outcome<VaultResponse> {
        let params: CertificateUpdateParameters = request::body(body)?;
        check_tags(params.tags.as_ref())?;
        let patch = VersionPatch {
            attributes: patch_attributes(params.attributes.as_ref())?,
            tags: params.tags,
            content_type: None,
            key_ops: None,
        };
        // Validate the merged policy before the attribute write, so a rejection changes nothing.
        let merged = match params.policy {
            Some(patch) => Some(self.merge_validated(call, name, patch).await?),
            None => None,
        };
        let mut view = run(self
            .store
            .update(
                &call.vault,
                ObjectKind::Certificate,
                name,
                version,
                patch,
                call.now,
            )
            .await)?;
        if let Some(merged) = merged {
            let stored = self.store_policy(call, name, merged).await?;
            view.policy = Some(Policy::Certificate(Box::new(stored)));
        }
        self.certificate_response(call, &view, 200).await
    }

    pub(crate) async fn get_certificate_policy(
        &self,
        call: &Call,
        name: &ObjectName,
    ) -> Outcome<VaultResponse> {
        let stored = run(self
            .store
            .get_policy(&call.vault, ObjectKind::Certificate, name, call.now)
            .await)?;
        let policy = match stored {
            Some(Policy::Certificate(policy)) => *policy,
            _ => CertificatePolicy::default(),
        };
        policy_response(call, name, policy)
    }

    /// The stored policy with `patch` applied, checked but not yet written.
    async fn merge_validated(
        &self,
        call: &Call,
        name: &ObjectName,
        patch: CertificatePolicy,
    ) -> Outcome<CertificatePolicy> {
        let stored = match run(self
            .store
            .get_policy(&call.vault, ObjectKind::Certificate, name, call.now)
            .await)?
        {
            Some(Policy::Certificate(policy)) => *policy,
            _ => CertificatePolicy::default(),
        };
        let merged = merge_policy(stored, patch, call.now_seconds());
        format_of(&merged)?;
        Ok(merged)
    }

    async fn store_policy(
        &self,
        call: &Call,
        name: &ObjectName,
        merged: CertificatePolicy,
    ) -> Outcome<CertificatePolicy> {
        match run(self
            .store
            .set_policy(
                &call.vault,
                ObjectKind::Certificate,
                name,
                Policy::Certificate(Box::new(merged)),
                call.now,
            )
            .await)?
        {
            Policy::Certificate(policy) => Ok(*policy),
            Policy::KeyRotation(_) => Err(Failure::Internal("stored policy changed kind")),
        }
    }

    pub(crate) async fn update_certificate_policy(
        &self,
        call: &Call,
        name: &ObjectName,
        body: &[u8],
    ) -> Outcome<VaultResponse> {
        let patch: CertificatePolicy = request::body(body)?;
        let merged = self.merge_validated(call, name, patch).await?;
        let stored = self.store_policy(call, name, merged).await?;
        policy_response(call, name, stored)
    }
}

fn policy_response(
    call: &Call,
    name: &ObjectName,
    mut policy: CertificatePolicy,
) -> Outcome<VaultResponse> {
    policy.id = Some(format!(
        "{}/policy",
        call.url("certificates", name.as_str())
    ));
    request::json(200, &policy)
}
