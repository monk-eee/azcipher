//! Managed certificate families (ADR-0008), pending operations, contacts, and issuers.
//!
//! A family is one certificate, key, and secret version sharing `(vault, name, version)`.
//! It is published, deleted, recovered, purged, and restored as a unit. Contacts and issuers are
//! vault-wide records that no certificate transition touches.

use crate::error::{
    name_owned_by_other, pending_already_complete, pending_cancelled, version_exists,
};
use crate::model::{
    History, IssuedFamily, ObjectView, Payload, PendingOperation, Policy, VersionRecord,
    caller_attributes,
};
use crate::paging::{PageRequest, Scope, StorePage, paginate};
use crate::state::{Ctx, Outcome, VaultState, slot, view_current};
use crate::time::UnixMillis;
use azcipher_wire::{
    CertificateOperationStatus, Contacts, IssuerBundle, KeyVaultError, ObjectKind, ObjectName,
};

const CERTIFICATE: ObjectKind = ObjectKind::Certificate;

/// The current record and timestamp shape shared by all three family members.
fn record(
    family: &IssuedFamily,
    attributes: &azcipher_wire::Attributes,
    content_type: Option<String>,
    managed: bool,
    payload: Payload,
    now: UnixMillis,
) -> VersionRecord {
    VersionRecord {
        version: family.version.clone(),
        created: now,
        updated: now,
        attributes: caller_attributes(attributes.clone()),
        tags: family.tags.clone(),
        content_type,
        managed,
        payload,
    }
}

fn append_member(
    state: &mut VaultState,
    kind: ObjectKind,
    name: &ObjectName,
    record: VersionRecord,
) {
    let key = slot(kind, name);
    match state.active.get_mut(&key) {
        Some(history) => history.push(record),
        None => {
            state.active.insert(key, History::new(name.clone(), record));
        }
    }
}

impl VaultState {
    fn pending_mut(&mut self, name: &ObjectName) -> Outcome<&mut PendingOperation> {
        self.pending
            .get_mut(&slot(CERTIFICATE, name).1)
            .map(|(_, operation)| operation)
            .ok_or_else(|| KeyVaultError::pending_certificate_not_found(name.as_str()).into())
    }

    /// Checks all three names, then appends the certificate, key, and secret versions.
    fn publish(&mut self, name: &ObjectName, family: IssuedFamily, ctx: &Ctx) -> Outcome<()> {
        for kind in [CERTIFICATE, ObjectKind::Key, ObjectKind::Secret] {
            self.reserve(kind, name, ctx)?;
            if let Some(history) = self.active.get(&slot(kind, name)) {
                if kind != CERTIFICATE && !history.is_managed() {
                    return Err(name_owned_by_other(kind, name).into());
                }
                if history.position(&family.version).is_some() {
                    return Err(version_exists(kind, name).into());
                }
            }
        }
        let now = ctx.now;
        let certificate = record(
            &family,
            &family.attributes,
            None,
            false,
            Payload::Certificate(family.certificate.clone()),
            now,
        );
        let key = record(
            &family,
            &family.key_attributes,
            None,
            true,
            Payload::Key(Box::new(family.key.clone())),
            now,
        );
        let secret = record(
            &family,
            &family.attributes,
            Some(family.secret_content_type.clone()),
            true,
            Payload::Secret(family.secret_value.clone()),
            now,
        );
        append_member(self, CERTIFICATE, name, certificate);
        append_member(self, ObjectKind::Key, name, key);
        append_member(self, ObjectKind::Secret, name, secret);
        if let Some(history) = self.active.get_mut(&slot(CERTIFICATE, name)) {
            history.policy = Some(Policy::Certificate(Box::new(family.policy)));
        }
        Ok(())
    }

    fn current_certificate(&self, name: &ObjectName, ctx: &Ctx) -> Outcome<ObjectView> {
        view_current(CERTIFICATE, self.history(CERTIFICATE, name)?, ctx.retention)
    }

    /// Self-signed issuance or import. A supplied operation replaces any earlier one, so a
    /// stale merge for the replaced request can no longer publish.
    pub fn commit_certificate(
        &mut self,
        name: &ObjectName,
        family: IssuedFamily,
        operation: Option<PendingOperation>,
        ctx: &Ctx,
    ) -> Outcome<ObjectView> {
        self.publish(name, family, ctx)?;
        if let Some(operation) = operation {
            self.pending
                .insert(slot(CERTIFICATE, name).1, (name.clone(), operation));
        }
        self.current_certificate(name, ctx)
    }

    /// Stores an in-progress request (for example issuer `Unknown`), replacing any earlier one.
    pub fn put_pending(
        &mut self,
        name: &ObjectName,
        operation: PendingOperation,
        ctx: &Ctx,
    ) -> Outcome<PendingOperation> {
        self.reserve(CERTIFICATE, name, ctx)?;
        self.pending
            .insert(slot(CERTIFICATE, name).1, (name.clone(), operation.clone()));
        Ok(operation)
    }

    pub fn get_pending(&self, name: &ObjectName) -> Outcome<PendingOperation> {
        self.pending
            .get(&slot(CERTIFICATE, name).1)
            .map(|(_, operation)| operation.clone())
            .ok_or_else(|| KeyVaultError::pending_certificate_not_found(name.as_str()).into())
    }

    /// Sets `cancellation_requested`; the status stays as recorded (`inProgress`).
    pub fn request_cancellation(&mut self, name: &ObjectName) -> Outcome<PendingOperation> {
        let operation = self.pending_mut(name)?;
        operation.cancellation_requested = true;
        Ok(operation.clone())
    }

    /// Removes the operation and any pending-only key; never an issued version.
    pub fn delete_pending(&mut self, name: &ObjectName) -> Outcome<PendingOperation> {
        self.pending
            .remove(&slot(CERTIFICATE, name).1)
            .map(|(_, operation)| operation)
            .ok_or_else(|| KeyVaultError::pending_certificate_not_found(name.as_str()).into())
    }

    /// Publishes a merged family and completes the operation in the same write. The request
    /// identity, version, and cancellation flag are rechecked here, under the writer.
    pub fn merge_pending(
        &mut self,
        name: &ObjectName,
        request_id: &str,
        family: IssuedFamily,
        ctx: &Ctx,
    ) -> Outcome<ObjectView> {
        let operation = self.pending_mut(name)?;
        if operation.request_id != request_id || operation.version != family.version {
            return Err(KeyVaultError::pending_certificate_not_found(name.as_str()).into());
        }
        if operation.status != CertificateOperationStatus::InProgress {
            return Err(pending_already_complete().into());
        }
        if operation.cancellation_requested {
            return Err(pending_cancelled().into());
        }
        operation.status = CertificateOperationStatus::Completed;
        operation.private_key = None;
        self.publish(name, family, ctx)?;
        self.current_certificate(name, ctx)
    }

    pub fn set_contacts(&mut self, contacts: Contacts) -> Contacts {
        self.contacts = Some(contacts.clone());
        contacts
    }

    pub fn get_contacts(&self) -> Outcome<Contacts> {
        self.contacts
            .clone()
            .ok_or_else(|| KeyVaultError::contacts_not_found().into())
    }

    pub fn delete_contacts(&mut self) -> Outcome<Contacts> {
        self.contacts
            .take()
            .ok_or_else(|| KeyVaultError::contacts_not_found().into())
    }

    /// Creates or replaces an issuer, keeping its original creation time.
    pub fn set_issuer(
        &mut self,
        name: &ObjectName,
        mut bundle: IssuerBundle,
        now: UnixMillis,
    ) -> IssuerBundle {
        let key = slot(CERTIFICATE, name).1;
        let created = self
            .issuers
            .get(&key)
            .and_then(|(_, existing)| existing.attributes.as_ref())
            .and_then(|attributes| attributes.created)
            .unwrap_or(now.unix_seconds());
        let mut attributes = bundle.attributes.take().unwrap_or_default();
        attributes.created = Some(created);
        attributes.updated = Some(now.unix_seconds());
        bundle.attributes = Some(attributes);
        self.issuers.insert(key, (name.clone(), bundle.clone()));
        bundle
    }

    pub fn get_issuer(&self, name: &ObjectName) -> Outcome<IssuerBundle> {
        self.issuers
            .get(&slot(CERTIFICATE, name).1)
            .map(|(_, bundle)| bundle.clone())
            .ok_or_else(|| KeyVaultError::issuer_not_found().into())
    }

    pub fn delete_issuer(&mut self, name: &ObjectName) -> Outcome<IssuerBundle> {
        self.issuers
            .remove(&slot(CERTIFICATE, name).1)
            .map(|(_, bundle)| bundle)
            .ok_or_else(|| KeyVaultError::issuer_not_found().into())
    }

    pub fn list_issuers(
        &self,
        request: &PageRequest,
    ) -> Outcome<StorePage<(ObjectName, IssuerBundle)>> {
        let entries = self
            .issuers
            .iter()
            .map(|(key, (name, bundle))| (key.clone(), (name.clone(), bundle.clone())))
            .collect();
        Ok(paginate(Scope::Issuers, request, entries)?)
    }
}
