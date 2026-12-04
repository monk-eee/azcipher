use crate::SweepReport;
use crate::VaultStore;
use crate::backend::{Backend, Selection};
use crate::backup;
use crate::error::{StoreError, StoreResult};
use crate::model::{
    DeletedView, IssuedFamily, NewVersion, ObjectView, PendingOperation, Policy, VersionPatch,
};
use crate::paging::{PageRequest, StorePage};
use crate::time::UnixMillis;
use azcipher_wire::{
    BackupBlob, Contacts, IssuerBundle, ObjectKind, ObjectName, ObjectVersion, VaultName,
};

impl<B: Backend> VaultStore for B {
    async fn get(
        &self,
        vault: &VaultName,
        kind: ObjectKind,
        name: &ObjectName,
        version: Option<&ObjectVersion>,
        now: UnixMillis,
    ) -> StoreResult<ObjectView> {
        let owned_name = name.clone();
        let version = version.cloned();
        self.transact(vault, Selection::Family(name), false, now, move |s, c| {
            s.get(kind, &owned_name, version.as_ref(), c.retention)
        })
        .await
    }

    async fn list(
        &self,
        vault: &VaultName,
        kind: ObjectKind,
        page: &PageRequest,
        now: UnixMillis,
    ) -> StoreResult<StorePage<ObjectView>> {
        let page = page.clone();
        self.transact(vault, Selection::Active(kind), false, now, move |s, c| {
            s.list(kind, &page, c.retention)
        })
        .await
    }

    async fn list_versions(
        &self,
        vault: &VaultName,
        kind: ObjectKind,
        name: &ObjectName,
        page: &PageRequest,
        now: UnixMillis,
    ) -> StoreResult<StorePage<ObjectView>> {
        let owned_name = name.clone();
        let page = page.clone();
        self.transact(vault, Selection::Family(name), false, now, move |s, c| {
            s.list_versions(kind, &owned_name, &page, c.retention)
        })
        .await
    }

    async fn append(
        &self,
        vault: &VaultName,
        kind: ObjectKind,
        name: &ObjectName,
        new: NewVersion,
        now: UnixMillis,
    ) -> StoreResult<ObjectView> {
        let owned_name = name.clone();
        self.transact(vault, Selection::Family(name), true, now, move |s, c| {
            s.append(kind, &owned_name, new, c)
        })
        .await
    }

    async fn update(
        &self,
        vault: &VaultName,
        kind: ObjectKind,
        name: &ObjectName,
        version: Option<&ObjectVersion>,
        patch: VersionPatch,
        now: UnixMillis,
    ) -> StoreResult<ObjectView> {
        let owned_name = name.clone();
        let version = version.cloned();
        self.transact(vault, Selection::Family(name), true, now, move |s, c| {
            s.update(kind, &owned_name, version.as_ref(), patch, c)
        })
        .await
    }

    async fn delete(
        &self,
        vault: &VaultName,
        kind: ObjectKind,
        name: &ObjectName,
        now: UnixMillis,
    ) -> StoreResult<DeletedView> {
        let owned_name = name.clone();
        self.transact(vault, Selection::Family(name), true, now, move |s, c| {
            s.delete(kind, &owned_name, c)
        })
        .await
    }

    async fn get_deleted(
        &self,
        vault: &VaultName,
        kind: ObjectKind,
        name: &ObjectName,
        now: UnixMillis,
    ) -> StoreResult<DeletedView> {
        let owned_name = name.clone();
        self.transact(
            vault,
            Selection::Deleted(kind, Some(name)),
            false,
            now,
            move |s, c| s.get_deleted(kind, &owned_name, c),
        )
        .await
    }

    async fn list_deleted(
        &self,
        vault: &VaultName,
        kind: ObjectKind,
        page: &PageRequest,
        now: UnixMillis,
    ) -> StoreResult<StorePage<DeletedView>> {
        let page = page.clone();
        self.transact(
            vault,
            Selection::Deleted(kind, None),
            false,
            now,
            move |s, c| s.list_deleted(kind, &page, c),
        )
        .await
    }

    async fn recover(
        &self,
        vault: &VaultName,
        kind: ObjectKind,
        name: &ObjectName,
        now: UnixMillis,
    ) -> StoreResult<ObjectView> {
        let owned_name = name.clone();
        self.transact(vault, Selection::Family(name), true, now, move |s, c| {
            s.recover(kind, &owned_name, c)
        })
        .await
    }

    async fn purge(
        &self,
        vault: &VaultName,
        kind: ObjectKind,
        name: &ObjectName,
        now: UnixMillis,
    ) -> StoreResult<()> {
        let owned_name = name.clone();
        self.transact(vault, Selection::Family(name), true, now, move |s, c| {
            s.purge(kind, &owned_name, c)
        })
        .await
    }

    async fn backup(
        &self,
        vault: &VaultName,
        kind: ObjectKind,
        name: &ObjectName,
        now: UnixMillis,
    ) -> StoreResult<BackupBlob> {
        let owned_name = name.clone();
        self.transact(vault, Selection::Family(name), false, now, move |s, _| {
            s.backup(kind, &owned_name)
        })
        .await
    }

    async fn restore(
        &self,
        vault: &VaultName,
        kind: ObjectKind,
        blob: &BackupBlob,
        now: UnixMillis,
    ) -> StoreResult<ObjectView> {
        // Framing, digest, domain, and structure are checked before taking the writer.
        let restorable = match backup::decode(kind, blob.value.expose().as_bytes()) {
            Ok(restorable) => restorable,
            Err(error) => return Ok(Err(error)),
        };
        let name = restorable.history.name.clone();
        self.transact(vault, Selection::Family(&name), true, now, move |s, c| {
            s.restore(restorable, c)
        })
        .await
    }

    async fn get_policy(
        &self,
        vault: &VaultName,
        kind: ObjectKind,
        name: &ObjectName,
        now: UnixMillis,
    ) -> StoreResult<Option<Policy>> {
        let owned_name = name.clone();
        self.transact(vault, Selection::Family(name), false, now, move |s, _| {
            Ok(s.history(kind, &owned_name)?.policy.clone())
        })
        .await
    }

    async fn set_policy(
        &self,
        vault: &VaultName,
        kind: ObjectKind,
        name: &ObjectName,
        policy: Policy,
        now: UnixMillis,
    ) -> StoreResult<Policy> {
        let owned_name = name.clone();
        self.transact(vault, Selection::Family(name), true, now, move |s, _| {
            s.set_policy(kind, &owned_name, policy)
        })
        .await
    }

    async fn commit_certificate(
        &self,
        vault: &VaultName,
        name: &ObjectName,
        family: IssuedFamily,
        operation: Option<PendingOperation>,
        now: UnixMillis,
    ) -> StoreResult<ObjectView> {
        let owned_name = name.clone();
        self.transact(vault, Selection::Family(name), true, now, move |s, c| {
            s.commit_certificate(&owned_name, family, operation, c)
        })
        .await
    }

    async fn put_pending(
        &self,
        vault: &VaultName,
        name: &ObjectName,
        operation: PendingOperation,
        now: UnixMillis,
    ) -> StoreResult<PendingOperation> {
        let owned_name = name.clone();
        self.transact(vault, Selection::Family(name), true, now, move |s, c| {
            s.put_pending(&owned_name, operation, c)
        })
        .await
    }

    async fn get_pending(
        &self,
        vault: &VaultName,
        name: &ObjectName,
        now: UnixMillis,
    ) -> StoreResult<PendingOperation> {
        let owned_name = name.clone();
        self.transact(vault, Selection::Family(name), false, now, move |s, _| {
            s.get_pending(&owned_name)
        })
        .await
    }

    async fn request_cancellation(
        &self,
        vault: &VaultName,
        name: &ObjectName,
        now: UnixMillis,
    ) -> StoreResult<PendingOperation> {
        let owned_name = name.clone();
        self.transact(vault, Selection::Family(name), true, now, move |s, _| {
            s.request_cancellation(&owned_name)
        })
        .await
    }

    async fn delete_pending(
        &self,
        vault: &VaultName,
        name: &ObjectName,
        now: UnixMillis,
    ) -> StoreResult<PendingOperation> {
        let owned_name = name.clone();
        self.transact(vault, Selection::Family(name), true, now, move |s, _| {
            s.delete_pending(&owned_name)
        })
        .await
    }

    async fn merge_pending(
        &self,
        vault: &VaultName,
        name: &ObjectName,
        request_id: &str,
        family: IssuedFamily,
        now: UnixMillis,
    ) -> StoreResult<ObjectView> {
        let owned_name = name.clone();
        let request_id = request_id.to_owned();
        self.transact(vault, Selection::Family(name), true, now, move |s, c| {
            s.merge_pending(&owned_name, &request_id, family, c)
        })
        .await
    }

    async fn set_contacts(
        &self,
        vault: &VaultName,
        contacts: Contacts,
        now: UnixMillis,
    ) -> StoreResult<Contacts> {
        self.transact(vault, Selection::Contacts, true, now, move |s, _| {
            Ok(s.set_contacts(contacts))
        })
        .await
    }

    async fn get_contacts(&self, vault: &VaultName, now: UnixMillis) -> StoreResult<Contacts> {
        self.transact(vault, Selection::Contacts, false, now, move |s, _| {
            s.get_contacts()
        })
        .await
    }

    async fn delete_contacts(&self, vault: &VaultName, now: UnixMillis) -> StoreResult<Contacts> {
        self.transact(vault, Selection::Contacts, true, now, move |s, _| {
            s.delete_contacts()
        })
        .await
    }

    async fn set_issuer(
        &self,
        vault: &VaultName,
        name: &ObjectName,
        issuer: IssuerBundle,
        now: UnixMillis,
    ) -> StoreResult<IssuerBundle> {
        let owned_name = name.clone();
        self.transact(vault, Selection::Issuer(name), true, now, move |s, c| {
            Ok(s.set_issuer(&owned_name, issuer, c.now))
        })
        .await
    }

    async fn get_issuer(
        &self,
        vault: &VaultName,
        name: &ObjectName,
        now: UnixMillis,
    ) -> StoreResult<IssuerBundle> {
        let owned_name = name.clone();
        self.transact(vault, Selection::Issuer(name), false, now, move |s, _| {
            s.get_issuer(&owned_name)
        })
        .await
    }

    async fn delete_issuer(
        &self,
        vault: &VaultName,
        name: &ObjectName,
        now: UnixMillis,
    ) -> StoreResult<IssuerBundle> {
        let owned_name = name.clone();
        self.transact(vault, Selection::Issuer(name), true, now, move |s, _| {
            s.delete_issuer(&owned_name)
        })
        .await
    }

    async fn list_issuers(
        &self,
        vault: &VaultName,
        page: &PageRequest,
        now: UnixMillis,
    ) -> StoreResult<StorePage<(ObjectName, IssuerBundle)>> {
        let page = page.clone();
        self.transact(vault, Selection::Issuers, false, now, move |s, _| {
            s.list_issuers(&page)
        })
        .await
    }

    async fn sweep_expired(
        &self,
        now: UnixMillis,
        limit: usize,
    ) -> Result<SweepReport, StoreError> {
        self.sweep(now, limit).await
    }
}
