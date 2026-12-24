//! Vault-scoped state and the secret/key/certificate history transitions.
//!
//! Every function here runs on one vault's state while the caller holds the store lock. Write
//! commands run on a staged copy, so an error anywhere leaves the committed state unchanged.

use crate::error::{
    StoreError, StoreErrorKind, being_deleted, managed_by_key_vault, version_exists,
};
use crate::model::{
    DeletedView, History, NewVersion, ObjectView, PendingOperation, Policy, VersionPatch,
    VersionRecord, caller_attributes,
};
use crate::paging::{PageRequest, Scope, StorePage, paginate};
use crate::time::{RetentionDays, UnixMillis};
use azcipher_wire::{Contacts, IssuerBundle, KeyVaultError, ObjectKind, ObjectName, ObjectVersion};
use std::collections::BTreeMap;

/// A domain or persistence failure inside one command.
#[derive(Debug)]
pub(crate) enum Failure {
    Domain(KeyVaultError),
    Store(StoreError),
}

impl From<KeyVaultError> for Failure {
    fn from(error: KeyVaultError) -> Self {
        Self::Domain(error)
    }
}

impl From<StoreError> for Failure {
    fn from(error: StoreError) -> Self {
        Self::Store(error)
    }
}

pub(crate) type Outcome<T> = Result<T, Failure>;

/// What one command was given: its sampled time, vault retention, and armed faults.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Ctx {
    pub now: UnixMillis,
    pub retention: RetentionDays,
    pub being_deleted: bool,
}

/// `(kind, lowercased name)`: Key Vault object names are case-insensitive.
pub(crate) type Slot = (&'static str, String);

pub(crate) const fn tag(kind: ObjectKind) -> &'static str {
    match kind {
        ObjectKind::Secret => "secret",
        ObjectKind::Key => "key",
        ObjectKind::Certificate => "certificate",
    }
}

pub(crate) fn slot(kind: ObjectKind, name: &ObjectName) -> Slot {
    (tag(kind), name.as_str().to_ascii_lowercase())
}

/// A certificate's managed key and secret histories.
#[derive(Clone, Debug, serde::Deserialize, serde::Serialize)]
pub(crate) struct Family {
    pub key: History,
    pub secret: History,
}

/// One deleted, recoverable history (a certificate also carries its family and operation).
#[derive(Clone, Debug)]
pub(crate) struct Tombstone {
    pub kind: ObjectKind,
    pub history: History,
    pub family: Option<Family>,
    pub pending: Option<PendingOperation>,
    pub deleted: UnixMillis,
    pub purge_at: UnixMillis,
}

impl Tombstone {
    fn view(&self, retention: RetentionDays) -> Outcome<DeletedView> {
        Ok(DeletedView {
            object: view_current(self.kind, &self.history, retention)?,
            deleted: self.deleted,
            scheduled_purge: self.purge_at,
        })
    }
}

#[derive(Clone, Debug, Default)]
pub(crate) struct VaultState {
    pub active: BTreeMap<Slot, History>,
    pub deleted: BTreeMap<Slot, Tombstone>,
    pub pending: BTreeMap<String, (ObjectName, PendingOperation)>,
    pub contacts: Option<Contacts>,
    pub issuers: BTreeMap<String, (ObjectName, IssuerBundle)>,
}

pub(crate) fn view_at(
    kind: ObjectKind,
    history: &History,
    index: usize,
    retention: RetentionDays,
) -> Outcome<ObjectView> {
    let record =
        history.versions.get(index).cloned().ok_or_else(|| {
            StoreError::new(StoreErrorKind::Unavailable, "dangling version index")
        })?;
    Ok(ObjectView {
        kind,
        name: history.name.clone(),
        record,
        policy: history.policy.clone(),
        retention,
    })
}

pub(crate) fn view_current(
    kind: ObjectKind,
    history: &History,
    retention: RetentionDays,
) -> Outcome<ObjectView> {
    view_at(kind, history, history.current, retention)
}

fn not_found(kind: ObjectKind, name: &ObjectName) -> Failure {
    KeyVaultError::not_found(kind, name.as_str()).into()
}

fn is_backing(kind: ObjectKind) -> bool {
    matches!(kind, ObjectKind::Secret | ObjectKind::Key)
}

impl VaultState {
    /// Removes the tombstone at `slot` once `now >= scheduled_purge_at`.
    pub fn reclaim(&mut self, slot: &Slot, now: UnixMillis) {
        if self.deleted.get(slot).is_some_and(|t| now >= t.purge_at) {
            self.deleted.remove(slot);
        }
    }

    pub fn reclaim_all(&mut self, now: UnixMillis) {
        self.deleted.retain(|_, tombstone| now < tombstone.purge_at);
    }

    /// Rejects a name reserved by an unexpired tombstone, reclaiming expired ones in the same
    /// write. A backing key or secret name is also reserved by a deleted certificate.
    pub fn reserve(&mut self, kind: ObjectKind, name: &ObjectName, ctx: &Ctx) -> Outcome<()> {
        let mut slots = vec![slot(kind, name)];
        if is_backing(kind) {
            slots.push(slot(ObjectKind::Certificate, name));
        }
        for reserved in &slots {
            self.reclaim(reserved, ctx.now);
            if self.deleted.contains_key(reserved) {
                return Err(if ctx.being_deleted {
                    being_deleted(kind, name)
                } else {
                    KeyVaultError::deleted_but_recoverable(kind, name.as_str())
                }
                .into());
            }
        }
        Ok(())
    }

    pub fn history(&self, kind: ObjectKind, name: &ObjectName) -> Outcome<&History> {
        self.active
            .get(&slot(kind, name))
            .ok_or_else(|| not_found(kind, name))
    }

    fn history_mut(&mut self, kind: ObjectKind, name: &ObjectName) -> Outcome<&mut History> {
        self.active
            .get_mut(&slot(kind, name))
            .ok_or_else(|| not_found(kind, name))
    }

    /// The live tombstone at a name, or not-found; an armed fault reports it as being deleted.
    fn tombstone(&mut self, kind: ObjectKind, name: &ObjectName, ctx: &Ctx) -> Outcome<Slot> {
        let key = slot(kind, name);
        self.reclaim(&key, ctx.now);
        if !self.deleted.contains_key(&key) {
            return Err(not_found(kind, name));
        }
        if ctx.being_deleted {
            return Err(being_deleted(kind, name).into());
        }
        Ok(key)
    }

    pub fn get(
        &self,
        kind: ObjectKind,
        name: &ObjectName,
        version: Option<&ObjectVersion>,
        retention: RetentionDays,
    ) -> Outcome<ObjectView> {
        let history = self.history(kind, name)?;
        let index = match version {
            None => history.current,
            Some(version) => history
                .position(version)
                .ok_or_else(|| not_found(kind, name))?,
        };
        view_at(kind, history, index, retention)
    }

    pub fn list(
        &self,
        kind: ObjectKind,
        request: &PageRequest,
        retention: RetentionDays,
    ) -> Outcome<StorePage<ObjectView>> {
        let entries = self
            .active
            .iter()
            .filter(|((t, _), _)| *t == tag(kind))
            .map(|((_, key), history)| Ok((key.clone(), view_current(kind, history, retention)?)))
            .collect::<Outcome<Vec<_>>>()?;
        Ok(paginate(Scope::Active(kind), request, entries)?)
    }

    pub fn list_versions(
        &self,
        kind: ObjectKind,
        name: &ObjectName,
        request: &PageRequest,
        retention: RetentionDays,
    ) -> Outcome<StorePage<ObjectView>> {
        let history = self.history(kind, name)?;
        let entries = (0..history.versions.len())
            .map(|index| {
                let view = view_at(kind, history, index, retention)?;
                Ok((view.record.version.to_string(), view))
            })
            .collect::<Outcome<Vec<_>>>()?;
        Ok(paginate(Scope::Versions(kind), request, entries)?)
    }

    pub fn append(
        &mut self,
        kind: ObjectKind,
        name: &ObjectName,
        new: NewVersion,
        ctx: &Ctx,
    ) -> Outcome<ObjectView> {
        if !is_backing(kind) || !new.payload.fits(kind) {
            return Err(StoreError::invalid_command(
                "append accepts a secret or key payload of the addressed kind",
            )
            .into());
        }
        let record = VersionRecord {
            version: new.version,
            created: ctx.now,
            updated: ctx.now,
            attributes: caller_attributes(new.attributes),
            tags: new.tags,
            content_type: new.content_type,
            managed: false,
            payload: new.payload,
        };
        let key = slot(kind, name);
        if let Some(history) = self.active.get_mut(&key) {
            if history.is_managed() {
                return Err(managed_by_key_vault(kind, new.verb).into());
            }
            if history.position(&record.version).is_some() {
                return Err(version_exists(kind, name).into());
            }
            history.push(record);
        } else {
            self.reserve(kind, name, ctx)?;
            self.active
                .insert(key.clone(), History::new(name.clone(), record));
        }
        let history = self.history(kind, name)?;
        view_current(kind, history, ctx.retention)
    }

    pub fn update(
        &mut self,
        kind: ObjectKind,
        name: &ObjectName,
        version: Option<&ObjectVersion>,
        patch: VersionPatch,
        ctx: &Ctx,
    ) -> Outcome<ObjectView> {
        if patch.key_ops.is_some() && kind != ObjectKind::Key {
            return Err(StoreError::invalid_command("key_ops apply to keys only").into());
        }
        if patch
            .policy
            .as_ref()
            .is_some_and(|policy| !policy.fits(kind))
        {
            return Err(StoreError::invalid_command("policy does not fit the object kind").into());
        }
        let history = self.history_mut(kind, name)?;
        if is_backing(kind) && history.is_managed() {
            return Err(managed_by_key_vault(kind, "update").into());
        }
        let index = match version {
            None => history.current,
            Some(version) => history
                .position(version)
                .ok_or_else(|| not_found(kind, name))?,
        };
        let record = history
            .versions
            .get_mut(index)
            .ok_or_else(|| not_found(kind, name))?;
        apply_attributes(record, patch.attributes.as_ref(), ctx.now);
        if let Some(tags) = patch.tags {
            record.tags = Some(tags);
        }
        if let Some(content_type) = patch.content_type {
            record.content_type = Some(content_type);
        }
        if let (Some(ops), crate::model::Payload::Key(jwk)) = (patch.key_ops, &mut record.payload) {
            jwk.key_ops = Some(ops);
        }
        let version = record.version.clone();
        if patch.policy.is_some() {
            history.policy = patch.policy;
        }
        let view = view_at(kind, history, index, ctx.retention)?;
        if kind == ObjectKind::Certificate {
            // Enabled state and validity follow the certificate onto its backing versions.
            for backing in [ObjectKind::Key, ObjectKind::Secret] {
                if let Some(member) = self.active.get_mut(&slot(backing, name))
                    && let Some(index) = member.position(&version)
                    && let Some(record) = member.versions.get_mut(index)
                {
                    apply_attributes(record, patch.attributes.as_ref(), ctx.now);
                }
            }
        }
        Ok(view)
    }

    pub fn delete(
        &mut self,
        kind: ObjectKind,
        name: &ObjectName,
        ctx: &Ctx,
    ) -> Outcome<DeletedView> {
        let key = slot(kind, name);
        let history = self.history(kind, name)?;
        if is_backing(kind) && history.is_managed() {
            return Err(managed_by_key_vault(kind, "delete").into());
        }
        let purge_at = ctx.now.checked_add_days(ctx.retention).ok_or_else(|| {
            StoreError::new(
                StoreErrorKind::TimeOverflow,
                "scheduled purge date overflows",
            )
        })?;
        let history = self
            .active
            .remove(&key)
            .ok_or_else(|| not_found(kind, name))?;
        let (family, pending) = if kind == ObjectKind::Certificate {
            let key_history = self.active.remove(&slot(ObjectKind::Key, name));
            let secret_history = self.active.remove(&slot(ObjectKind::Secret, name));
            let family = match (key_history, secret_history) {
                (Some(key), Some(secret)) => Family { key, secret },
                _ => {
                    return Err(StoreError::new(
                        StoreErrorKind::Unavailable,
                        "certificate family is missing a managed member",
                    )
                    .into());
                }
            };
            let pending = self.pending.remove(&key.1).map(|(_, operation)| operation);
            (Some(family), pending)
        } else {
            (None, None)
        };
        let tombstone = Tombstone {
            kind,
            history,
            family,
            pending,
            deleted: ctx.now,
            purge_at,
        };
        let view = tombstone.view(ctx.retention)?;
        self.deleted.insert(key, tombstone);
        Ok(view)
    }

    pub fn get_deleted(
        &mut self,
        kind: ObjectKind,
        name: &ObjectName,
        ctx: &Ctx,
    ) -> Outcome<DeletedView> {
        let key = self.tombstone(kind, name, ctx)?;
        self.deleted
            .get(&key)
            .ok_or_else(|| not_found(kind, name))?
            .view(ctx.retention)
    }

    pub fn list_deleted(
        &mut self,
        kind: ObjectKind,
        request: &PageRequest,
        ctx: &Ctx,
    ) -> Outcome<StorePage<DeletedView>> {
        self.reclaim_all(ctx.now);
        let entries = self
            .deleted
            .iter()
            .filter(|((t, _), _)| *t == tag(kind))
            .map(|((_, key), tombstone)| Ok((key.clone(), tombstone.view(ctx.retention)?)))
            .collect::<Outcome<Vec<_>>>()?;
        Ok(paginate(Scope::Deleted(kind), request, entries)?)
    }

    pub fn recover(
        &mut self,
        kind: ObjectKind,
        name: &ObjectName,
        ctx: &Ctx,
    ) -> Outcome<ObjectView> {
        let key = self.tombstone(kind, name, ctx)?;
        let tombstone = self
            .deleted
            .remove(&key)
            .ok_or_else(|| not_found(kind, name))?;
        let view = view_current(kind, &tombstone.history, ctx.retention)?;
        let mut members = vec![(key, tombstone.history)];
        if let Some(family) = tombstone.family {
            members.push((slot(ObjectKind::Key, name), family.key));
            members.push((slot(ObjectKind::Secret, name), family.secret));
        }
        if members
            .iter()
            .any(|(slot, _)| self.active.contains_key(slot))
        {
            return Err(StoreError::new(
                StoreErrorKind::Unavailable,
                "a recovered name is active; reservation was bypassed",
            )
            .into());
        }
        self.active.extend(members);
        if let Some(pending) = tombstone.pending {
            self.pending
                .insert(slot(kind, name).1, (name.clone(), pending));
        }
        Ok(view)
    }

    pub fn purge(&mut self, kind: ObjectKind, name: &ObjectName, ctx: &Ctx) -> Outcome<()> {
        let key = self.tombstone(kind, name, ctx)?;
        self.deleted.remove(&key);
        Ok(())
    }

    pub fn set_policy(
        &mut self,
        kind: ObjectKind,
        name: &ObjectName,
        policy: Policy,
    ) -> Outcome<Policy> {
        if !policy.fits(kind) {
            return Err(StoreError::invalid_command("policy does not fit the object kind").into());
        }
        let history = self.history_mut(kind, name)?;
        if is_backing(kind) && history.is_managed() {
            return Err(managed_by_key_vault(kind, "update").into());
        }
        history.policy = Some(policy.clone());
        Ok(policy)
    }
}

fn apply_attributes(
    record: &mut VersionRecord,
    attributes: Option<&azcipher_wire::Attributes>,
    now: UnixMillis,
) {
    if let Some(attributes) = attributes {
        if attributes.enabled.is_some() {
            record.attributes.enabled = attributes.enabled;
        }
        if attributes.nbf.is_some() {
            record.attributes.nbf = attributes.nbf;
        }
        if attributes.exp.is_some() {
            record.attributes.exp = attributes.exp;
        }
    }
    record.updated = now;
}
