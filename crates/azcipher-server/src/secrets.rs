//! Secret set, get, and update. The shared lifecycle lives in [`crate::objects`].

use crate::VaultService;
use crate::dispatch::Call;
use crate::error::{Outcome, run};
use crate::keymat::new_version;
use crate::objects::{caller_attributes, check_tags, patch_attributes, secret_bundle};
use crate::request::{self, VaultResponse};
use azcipher_store::{NewVersion, ObjectView, Payload, VaultStore, VersionPatch};
use azcipher_wire::{
    KeyVaultError, ObjectKind, ObjectName, ObjectVersion, SecretSetParameters,
    SecretUpdateParameters,
};

impl<S: VaultStore> VaultService<S> {
    /// Appends a new current version. Shared by `PUT /secrets/{name}` and seeding.
    pub(crate) async fn set_secret(
        &self,
        call: &Call,
        name: &ObjectName,
        params: SecretSetParameters,
    ) -> Outcome<ObjectView> {
        let attributes = caller_attributes(params.attributes.as_ref())?;
        check_tags(params.tags.as_ref())?;
        let new = NewVersion {
            version: new_version()?,
            attributes,
            tags: params.tags,
            content_type: params.content_type,
            payload: Payload::Secret(params.value),
            verb: "set",
        };
        run(self
            .store
            .append(&call.vault, ObjectKind::Secret, name, new, call.now)
            .await)
    }

    pub(crate) async fn set_secret_request(
        &self,
        call: &Call,
        name: &ObjectName,
        body: &[u8],
    ) -> Outcome<VaultResponse> {
        let view = self.set_secret(call, name, request::body(body)?).await?;
        request::json(200, &secret_bundle(call, &view, true))
    }

    /// Expired and not-yet-valid secrets are still returned; a disabled one is `403`.
    pub(crate) async fn get_secret(
        &self,
        call: &Call,
        name: &ObjectName,
        version: Option<&ObjectVersion>,
    ) -> Outcome<VaultResponse> {
        let view = run(self
            .store
            .get(&call.vault, ObjectKind::Secret, name, version, call.now)
            .await)?;
        if view.record.attributes.enabled == Some(false) {
            return Err(KeyVaultError::disabled(ObjectKind::Secret, "get").into());
        }
        request::json(200, &secret_bundle(call, &view, true))
    }

    /// The response omits `value`, as recorded for `update_secret_disable`.
    pub(crate) async fn update_secret(
        &self,
        call: &Call,
        name: &ObjectName,
        version: Option<&ObjectVersion>,
        body: &[u8],
    ) -> Outcome<VaultResponse> {
        let params: SecretUpdateParameters = request::body(body)?;
        check_tags(params.tags.as_ref())?;
        let patch = VersionPatch {
            attributes: patch_attributes(params.attributes.as_ref())?,
            tags: params.tags,
            content_type: params.content_type,
            key_ops: None,
            policy: None,
        };
        let view = run(self
            .store
            .update(
                &call.vault,
                ObjectKind::Secret,
                name,
                version,
                patch,
                call.now,
            )
            .await)?;
        request::json(200, &secret_bundle(call, &view, false))
    }
}
