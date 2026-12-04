//! Certificate contacts and issuers: vault-wide records no certificate transition touches.

use crate::VaultService;
use crate::dispatch::Call;
use crate::error::{Outcome, run};
use crate::objects::to_json;
use crate::request::{self, Target, VaultResponse};
use azcipher_store::VaultStore;
use azcipher_wire::{
    Attributes, Contacts, IssuerBundle, IssuerCredentials, IssuerItem, ObjectName,
    OrganizationDetails,
};
use serde::Deserialize;

/// `PATCH /certificates/issuers/{name}`: every member is optional, unlike the `PUT` body
/// (`update_issuer_disable` sends only `attributes`).
#[derive(Debug, Default, Deserialize)]
struct IssuerPatch {
    provider: Option<String>,
    credentials: Option<IssuerCredentials>,
    org_details: Option<OrganizationDetails>,
    attributes: Option<Attributes>,
}

/// Issuers store only `enabled`; `created` and `updated` are assigned by the store.
fn issuer_attributes(attributes: Option<&Attributes>, current: Option<bool>) -> Attributes {
    Attributes {
        enabled: Some(
            attributes
                .and_then(|attributes| attributes.enabled)
                .or(current)
                .unwrap_or(true),
        ),
        ..Attributes::default()
    }
}

fn issuer(call: &Call, name: &ObjectName, mut bundle: IssuerBundle) -> IssuerBundle {
    bundle.id = Some(call.url("certificates/issuers", name.as_str()));
    bundle
}

fn contacts(call: &Call, mut contacts: Contacts) -> Contacts {
    contacts.id = Some(format!("{}/certificates/contacts", call.host.base_url()));
    contacts
}

impl<S: VaultStore> VaultService<S> {
    pub(crate) async fn get_contacts(&self, call: &Call) -> Outcome<VaultResponse> {
        let stored = run(self.store.get_contacts(&call.vault, call.now).await)?;
        request::json(200, &contacts(call, stored))
    }

    pub(crate) async fn set_contacts(&self, call: &Call, body: &[u8]) -> Outcome<VaultResponse> {
        let mut requested: Contacts = request::body(body)?;
        requested.id = None;
        let stored = run(self
            .store
            .set_contacts(&call.vault, requested, call.now)
            .await)?;
        request::json(200, &contacts(call, stored))
    }

    pub(crate) async fn delete_contacts(&self, call: &Call) -> Outcome<VaultResponse> {
        let stored = run(self.store.delete_contacts(&call.vault, call.now).await)?;
        request::json(200, &contacts(call, stored))
    }

    pub(crate) async fn list_issuers(
        &self,
        call: &Call,
        target: &Target,
    ) -> Outcome<VaultResponse> {
        let request = target.page()?;
        let page = run(self
            .store
            .list_issuers(&call.vault, &request, call.now)
            .await)?;
        Self::page(
            call,
            "/certificates/issuers",
            target,
            page,
            |(name, bundle)| {
                to_json(&IssuerItem {
                    id: call.url("certificates/issuers", name.as_str()),
                    provider: bundle.provider.clone(),
                })
            },
        )
    }

    pub(crate) async fn get_issuer(
        &self,
        call: &Call,
        name: &ObjectName,
    ) -> Outcome<VaultResponse> {
        let stored = run(self.store.get_issuer(&call.vault, name, call.now).await)?;
        request::json(200, &issuer(call, name, stored))
    }

    pub(crate) async fn set_issuer(
        &self,
        call: &Call,
        name: &ObjectName,
        body: &[u8],
    ) -> Outcome<VaultResponse> {
        let mut requested: IssuerBundle = request::body(body)?;
        requested.id = None;
        requested.attributes = Some(issuer_attributes(requested.attributes.as_ref(), None));
        let stored = run(self
            .store
            .set_issuer(&call.vault, name, requested, call.now)
            .await)?;
        request::json(200, &issuer(call, name, stored))
    }

    pub(crate) async fn update_issuer(
        &self,
        call: &Call,
        name: &ObjectName,
        body: &[u8],
    ) -> Outcome<VaultResponse> {
        let patch: IssuerPatch = request::body(body)?;
        let mut current = run(self.store.get_issuer(&call.vault, name, call.now).await)?;
        let enabled = current.attributes.as_ref().and_then(|a| a.enabled);
        current.attributes = Some(issuer_attributes(patch.attributes.as_ref(), enabled));
        current.provider = patch.provider.unwrap_or(current.provider);
        current.credentials = patch.credentials.or(current.credentials);
        current.org_details = patch.org_details.or(current.org_details);
        let stored = run(self
            .store
            .set_issuer(&call.vault, name, current, call.now)
            .await)?;
        request::json(200, &issuer(call, name, stored))
    }

    pub(crate) async fn delete_issuer(
        &self,
        call: &Call,
        name: &ObjectName,
    ) -> Outcome<VaultResponse> {
        let stored = run(self.store.delete_issuer(&call.vault, name, call.now).await)?;
        request::json(200, &issuer(call, name, stored))
    }
}
