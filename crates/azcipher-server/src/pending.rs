//! Certificate operations (`/certificates/{name}/pending`): get, cancel, delete, and merge.
//!
//! Merge is rebuilt entirely from the persisted operation (CSR, CSR key, and policy), so it
//! survives restarts; the store rechecks request identity and cancellation under its writer.

use crate::VaultService;
use crate::certificates::{Issued, exportable, family, format_of};
use crate::dispatch::Call;
use crate::error::{Failure, Outcome, run};
use crate::keymat;
use crate::objects::check_tags;
use crate::request::{self, VaultResponse};
use azcipher_cert::CertificateChain;
use azcipher_store::{PendingOperation, VaultStore};
use azcipher_wire::{
    Base64, CertificateMergeParameters, CertificateOperation, CertificateOperationStatus,
    CertificateOperationUpdateParameter, ErrorCode, KeyVaultError, ObjectName, Secret,
};

fn operation(call: &Call, name: &ObjectName, stored: PendingOperation) -> CertificateOperation {
    let target = call.url("certificates", name.as_str());
    let completed = stored.status == CertificateOperationStatus::Completed;
    CertificateOperation {
        id: format!("{target}/pending"),
        issuer: stored.issuer,
        csr: stored.csr.map(|csr| Base64::new(csr.into_bytes())),
        cancellation_requested: stored.cancellation_requested,
        status: stored.status,
        status_details: stored.status_details,
        target: completed.then_some(target),
        request_id: Some(stored.request_id),
    }
}

impl<S: VaultStore> VaultService<S> {
    pub(crate) async fn get_pending(
        &self,
        call: &Call,
        name: &ObjectName,
    ) -> Outcome<VaultResponse> {
        let stored = run(self.store.get_pending(&call.vault, name, call.now).await)?;
        request::json(200, &operation(call, name, stored))
    }

    /// `{"cancellation_requested": true}` flags the operation; the status stays `inProgress`.
    pub(crate) async fn cancel_pending(
        &self,
        call: &Call,
        name: &ObjectName,
        body: &[u8],
    ) -> Outcome<VaultResponse> {
        let params: CertificateOperationUpdateParameter = request::body(body)?;
        let stored = if params.cancellation_requested {
            run(self
                .store
                .request_cancellation(&call.vault, name, call.now)
                .await)?
        } else {
            run(self.store.get_pending(&call.vault, name, call.now).await)?
        };
        request::json(200, &operation(call, name, stored))
    }

    pub(crate) async fn delete_pending(
        &self,
        call: &Call,
        name: &ObjectName,
    ) -> Outcome<VaultResponse> {
        let stored = run(self.store.delete_pending(&call.vault, name, call.now).await)?;
        request::json(200, &operation(call, name, stored))
    }

    /// Publishes the externally signed chain as the operation's version (`201 Created`).
    pub(crate) async fn merge_pending(
        &self,
        call: &Call,
        name: &ObjectName,
        body: &[u8],
    ) -> Outcome<VaultResponse> {
        let params: CertificateMergeParameters = request::body(body)?;
        check_tags(params.tags.as_ref())?;
        let stored = run(self.store.get_pending(&call.vault, name, call.now).await)?;
        if stored.status != CertificateOperationStatus::InProgress {
            return Err(KeyVaultError::new(
                ErrorCode::Conflict,
                "A pending object is already complete.",
            )
            .into());
        }
        let csr = stored
            .csr
            .as_ref()
            .ok_or(Failure::Internal("pending operation without CSR"))?;
        let x5c: Vec<String> = params.x5c.iter().map(Base64::encode).collect();
        let chain = CertificateChain::from_merge(&x5c, csr.as_bytes())?;
        let jwk = stored
            .private_key
            .as_ref()
            .ok_or(Failure::Internal("pending operation without CSR key"))?;
        let key = keymat::load(jwk)?;
        let format = format_of(&stored.policy)?;
        let secret_value = format.export(
            &chain,
            &key,
            exportable(&stored.policy, key.key_type()),
            &Secret::new(String::new()),
        )?;
        let der = chain
            .certificates()
            .first()
            .ok_or(Failure::Internal("merged chain without leaf"))?;
        let requested = stored.policy.attributes.as_ref().and_then(|a| a.enabled);
        let merged = params.attributes.as_ref().and_then(|a| a.enabled);
        let issued_family = family(Issued {
            version: stored.version.clone(),
            der,
            validity: chain.validity(),
            key: &key,
            secret_value,
            format,
            policy: stored.policy.clone(),
            enabled: merged.or(requested).unwrap_or(true),
            tags: params.tags,
        })?;
        let view = run(self
            .store
            .merge_pending(
                &call.vault,
                name,
                &stored.request_id,
                issued_family,
                call.now,
            )
            .await)?;
        self.certificate_response(call, &view, 201).await
    }
}
