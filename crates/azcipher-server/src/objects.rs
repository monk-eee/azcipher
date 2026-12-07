//! Behavior every object kind shares: caller-attribute validation, rendering stored views for
//! the called host and `api-version`, and the list, delete, backup, restore, and soft-delete
//! lifecycle.

use crate::VaultService;
use crate::dispatch::Call;
use crate::error::{Failure, Outcome, run};
use crate::keymat;
use crate::request::{self, Target, VaultResponse, is_not_found};
use azcipher_store::{ObjectView, Policy, VaultStore, backup_key_material};
use azcipher_wire::{
    Attributes, BackupBlob, CertificateBundle, CertificateItem, Deleted, KeyBundle, KeyItem,
    KeyVaultError, ObjectKind, ObjectName, Page, PendingReference, SecretBundle, Tags, next_link,
};
use serde::Serialize;
use serde_json::Value;

/// Key Vault rejects more than 15 tags with the generic invalid-property message.
const MAX_TAGS: usize = 15;
const MAX_TAG_NAME: usize = 512;
const MAX_TAG_VALUE: usize = 256;

pub(crate) const fn collection(kind: ObjectKind) -> &'static str {
    match kind {
        ObjectKind::Secret => "secrets",
        ObjectKind::Key => "keys",
        ObjectKind::Certificate => "certificates",
    }
}

/// The caller-controlled attributes (`enabled`, defaulting to `true`, `nbf`, and `exp`).
/// `nbf` after `exp` is the recorded `Property attributes has invalid value`.
pub(crate) fn caller_attributes(attributes: Option<&Attributes>) -> Outcome<Attributes> {
    let attributes = attributes.cloned().unwrap_or_default();
    if let (Some(nbf), Some(exp)) = (attributes.nbf, attributes.exp)
        && nbf > exp
    {
        return Err(KeyVaultError::invalid_property("attributes").into());
    }
    Ok(Attributes {
        enabled: Some(attributes.enabled.unwrap_or(true)),
        nbf: attributes.nbf,
        exp: attributes.exp,
        ..Attributes::default()
    })
}

/// A `PATCH` keeps only the fields the caller sent.
pub(crate) fn patch_attributes(attributes: Option<&Attributes>) -> Outcome<Option<Attributes>> {
    let Some(attributes) = attributes else {
        return Ok(None);
    };
    let mut checked = caller_attributes(Some(attributes))?;
    checked.enabled = attributes.enabled;
    Ok(Some(checked))
}

pub(crate) fn check_tags(tags: Option<&Tags>) -> Outcome<()> {
    let Some(tags) = tags else {
        return Ok(());
    };
    let too_long = tags
        .iter()
        .any(|(name, value)| name.len() > MAX_TAG_NAME || value.len() > MAX_TAG_VALUE);
    if tags.len() > MAX_TAGS || too_long {
        return Err(KeyVaultError::invalid_property("").into());
    }
    Ok(())
}

pub(crate) fn to_json<T: Serialize>(value: &T) -> Outcome<Value> {
    serde_json::to_value(value).map_err(|_| Failure::Internal("response serialization"))
}

/// `hsmPlatform` first appears in `api-version` 7.5 (`keys-edge-cases.json` schema steps).
fn shape_key_attributes(call: &Call, attributes: &mut Attributes) {
    if call.api.as_str() == "7.4" {
        attributes.hsm_platform = None;
    }
}

pub(crate) fn secret_bundle(call: &Call, view: &ObjectView, include_value: bool) -> SecretBundle {
    view.secret_bundle(&call.host, include_value)
}

pub(crate) fn key_bundle(call: &Call, view: &ObjectView) -> Outcome<KeyBundle> {
    let mut bundle = view
        .key_bundle(&call.host)
        .ok_or(Failure::Internal("key version without key material"))?;
    shape_key_attributes(call, &mut bundle.attributes);
    Ok(bundle)
}

pub(crate) fn certificate_bundle(
    call: &Call,
    view: &ObjectView,
    pending: Option<PendingReference>,
) -> Outcome<CertificateBundle> {
    let mut bundle = view
        .certificate_bundle(&call.host)
        .ok_or(Failure::Internal("certificate version without material"))?;
    bundle.pending = pending;
    Ok(bundle)
}

fn item(call: &Call, view: &ObjectView, versioned: bool, deleted: bool) -> Outcome<Value> {
    match view.kind {
        ObjectKind::Secret => to_json(&view.secret_item(&call.host, versioned)),
        ObjectKind::Key => {
            let mut item: KeyItem = view.key_item(&call.host, versioned);
            shape_key_attributes(call, &mut item.attributes);
            to_json(&item)
        }
        ObjectKind::Certificate => {
            let mut item: CertificateItem = view.certificate_item(&call.host, versioned);
            // Active list items carry `subject`; deleted ones do not (both recorded).
            if !deleted {
                let subject = match &view.policy {
                    Some(Policy::Certificate(policy)) => policy
                        .x509_props
                        .as_ref()
                        .and_then(|props| props.subject.clone()),
                    _ => None,
                };
                item.subject = Some(subject.unwrap_or_default());
            }
            to_json(&item)
        }
    }
}

impl<S: VaultStore> VaultService<S> {
    /// The `pending` link a certificate bundle carries while an operation exists.
    pub(crate) async fn pending_ref(
        &self,
        call: &Call,
        name: &ObjectName,
    ) -> Outcome<Option<PendingReference>> {
        match run(self.store.get_pending(&call.vault, name, call.now).await) {
            Ok(_) => Ok(Some(PendingReference {
                id: format!("{}/pending", call.url("certificates", name.as_str())),
            })),
            Err(failure) if is_not_found(&failure) => Ok(None),
            Err(failure) => Err(failure),
        }
    }

    /// One version as its kind's bundle. Secrets carry `value` only when asked.
    pub(crate) async fn render(
        &self,
        call: &Call,
        view: &ObjectView,
        include_value: bool,
    ) -> Outcome<Value> {
        match view.kind {
            ObjectKind::Secret => to_json(&secret_bundle(call, view, include_value)),
            ObjectKind::Key => to_json(&key_bundle(call, view)?),
            ObjectKind::Certificate => {
                let pending = self.pending_ref(call, &view.name).await?;
                to_json(&certificate_bundle(call, view, pending)?)
            }
        }
    }

    pub(crate) fn page<T>(
        call: &Call,
        path: &str,
        target: &Target,
        page: azcipher_store::StorePage<T>,
        render: impl Fn(&T) -> Outcome<Value>,
    ) -> Outcome<VaultResponse> {
        let max_results = target.page()?.max_results;
        let value = page.items.iter().map(render).collect::<Outcome<Vec<_>>>()?;
        let next_link = page
            .next
            .map(|token| next_link(&call.host, path, &call.api, &token, max_results));
        request::json(200, &Page { value, next_link })
    }

    pub(crate) async fn list(
        &self,
        call: &Call,
        kind: ObjectKind,
        target: &Target,
    ) -> Outcome<VaultResponse> {
        let request = target.page()?;
        let page = run(self.store.list(&call.vault, kind, &request, call.now).await)?;
        let path = format!("/{}", collection(kind));
        Self::page(call, &path, target, page, |view| {
            item(call, view, false, false)
        })
    }

    pub(crate) async fn list_versions(
        &self,
        call: &Call,
        kind: ObjectKind,
        name: &ObjectName,
        target: &Target,
    ) -> Outcome<VaultResponse> {
        let request = target.page()?;
        let page = run(self
            .store
            .list_versions(&call.vault, kind, name, &request, call.now)
            .await)?;
        let path = format!("/{}/{name}/versions", collection(kind));
        Self::page(call, &path, target, page, |view| {
            item(call, view, true, false)
        })
    }

    pub(crate) async fn list_deleted(
        &self,
        call: &Call,
        kind: ObjectKind,
        target: &Target,
    ) -> Outcome<VaultResponse> {
        let request = target.page()?;
        let page = run(self
            .store
            .list_deleted(&call.vault, kind, &request, call.now)
            .await)?;
        let path = format!("/deleted{}", collection(kind));
        Self::page(call, &path, target, page, |deleted| {
            to_json(&Deleted {
                object: item(call, &deleted.object, false, true)?,
                deletion: deleted.deletion(&call.host),
            })
        })
    }

    pub(crate) async fn delete(
        &self,
        call: &Call,
        kind: ObjectKind,
        name: &ObjectName,
    ) -> Outcome<VaultResponse> {
        // The tombstone keeps the operation but the store does not expose it, so a deleted
        // certificate's `pending` link is read before the delete.
        let pending = match kind {
            ObjectKind::Certificate => self.pending_ref(call, name).await?,
            _ => None,
        };
        let deleted = run(self.store.delete(&call.vault, kind, name, call.now).await)?;
        let object = match kind {
            ObjectKind::Certificate => {
                to_json(&certificate_bundle(call, &deleted.object, pending)?)?
            }
            _ => self.render(call, &deleted.object, false).await?,
        };
        request::json(
            200,
            &Deleted {
                object,
                deletion: deleted.deletion(&call.host),
            },
        )
    }

    pub(crate) async fn get_deleted(
        &self,
        call: &Call,
        kind: ObjectKind,
        name: &ObjectName,
    ) -> Outcome<VaultResponse> {
        let deleted = run(self
            .store
            .get_deleted(&call.vault, kind, name, call.now)
            .await)?;
        let object = match kind {
            ObjectKind::Certificate => to_json(&certificate_bundle(call, &deleted.object, None)?)?,
            _ => self.render(call, &deleted.object, false).await?,
        };
        request::json(
            200,
            &Deleted {
                object,
                deletion: deleted.deletion(&call.host),
            },
        )
    }

    pub(crate) async fn recover(
        &self,
        call: &Call,
        kind: ObjectKind,
        name: &ObjectName,
    ) -> Outcome<VaultResponse> {
        let view = run(self.store.recover(&call.vault, kind, name, call.now).await)?;
        request::json(200, &self.render(call, &view, false).await?)
    }

    pub(crate) async fn purge(
        &self,
        call: &Call,
        kind: ObjectKind,
        name: &ObjectName,
    ) -> Outcome<VaultResponse> {
        run(self.store.purge(&call.vault, kind, name, call.now).await)?;
        Ok(request::no_content())
    }

    pub(crate) async fn backup(
        &self,
        call: &Call,
        kind: ObjectKind,
        name: &ObjectName,
    ) -> Outcome<VaultResponse> {
        let blob = run(self.store.backup(&call.vault, kind, name, call.now).await)?;
        request::json(200, &blob)
    }

    pub(crate) async fn restore(
        &self,
        call: &Call,
        kind: ObjectKind,
        body: &[u8],
    ) -> Outcome<VaultResponse> {
        let blob: BackupBlob = request::body(body)?;
        // The digest detects damage, not forgery: refuse key material that could never load,
        // then any `-HSM` version a standard vault cannot hold. Nothing is written either way.
        let material = backup_key_material(kind, &blob)?;
        for jwk in &material {
            keymat::load(jwk).map_err(|_| KeyVaultError::malformed_backup_blob())?;
        }
        for jwk in &material {
            self.sku.admit(jwk.kty)?;
        }
        let view = run(self.store.restore(&call.vault, kind, &blob, call.now).await)?;
        request::json(200, &self.render(call, &view, false).await?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn attributes_default_to_enabled_and_reject_an_inverted_window() {
        let defaulted = caller_attributes(None).unwrap();
        assert_eq!(defaulted.enabled, Some(true));
        let inverted = Attributes {
            nbf: Some(10),
            exp: Some(5),
            ..Attributes::default()
        };
        let Err(Failure::Wire(error)) = caller_attributes(Some(&inverted)) else {
            panic!("expected a rejection");
        };
        assert_eq!(error.message(), "Property attributes has invalid value\r\n");
        let foreign = Attributes {
            created: Some(1),
            exportable: Some(true),
            ..Attributes::default()
        };
        let cleaned = caller_attributes(Some(&foreign)).unwrap();
        assert_eq!((cleaned.created, cleaned.exportable), (None, None));
        assert_eq!(
            patch_attributes(Some(&Attributes::default()))
                .unwrap()
                .unwrap()
                .enabled,
            None
        );
    }

    #[test]
    fn more_than_fifteen_tags_or_oversized_tags_are_rejected() {
        let tags =
            |count: usize| -> Tags { (0..count).map(|i| (format!("t{i}"), "v".into())).collect() };
        assert!(check_tags(Some(&tags(15))).is_ok());
        assert!(check_tags(Some(&tags(16))).is_err());
        let long: Tags = [("k".to_owned(), "v".repeat(MAX_TAG_VALUE + 1))].into();
        assert!(check_tags(Some(&long)).is_err());
    }
}
