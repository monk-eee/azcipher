//! Rendering stored views as Key Vault response DTOs for the host the client called.
//!
//! Records keep logical identities; identifiers (`id`, `kid`, `sid`, `recoveryId`) are rebuilt
//! here from the request [`VaultHost`], so a restored object gets destination-vault URLs.

use crate::error::collection;
use crate::model::{DeletedView, ObjectView, Payload, Policy};
use azcipher_wire::{
    Base64, CertificateBundle, CertificateItem, DeletionInfo, JsonWebKey, KeyBundle, KeyItem,
    ObjectKind, SecretBundle, SecretItem, VaultHost,
};

fn object_url(host: &VaultHost, kind: ObjectKind, name: &str, version: Option<&str>) -> String {
    let base = format!("{}/{}/{name}", host.base_url(), collection(kind));
    version.map_or(base.clone(), |version| format!("{base}/{version}"))
}

/// Drops every private JWK member.
fn public_key(jwk: &JsonWebKey, kid: String) -> JsonWebKey {
    JsonWebKey {
        kid: Some(kid),
        d: None,
        dp: None,
        dq: None,
        qi: None,
        p: None,
        q: None,
        ..jwk.clone()
    }
}

impl ObjectView {
    /// The versioned identifier, or the unversioned one used by name lists.
    pub fn id(&self, host: &VaultHost, versioned: bool) -> String {
        let version = self.record.version.as_str();
        object_url(
            host,
            self.kind,
            self.name.as_str(),
            versioned.then_some(version),
        )
    }

    fn managed(&self) -> Option<bool> {
        self.record.managed.then_some(true)
    }

    /// `include_value` is false for update, recover, and restore responses, which omit
    /// `value` entirely; the stored value is unchanged.
    pub fn secret_bundle(&self, host: &VaultHost, include_value: bool) -> SecretBundle {
        let value = match (&self.record.payload, include_value) {
            (Payload::Secret(value), true) => Some(value.clone()),
            _ => None,
        };
        let version = self.record.version.as_str();
        SecretBundle {
            id: self.id(host, true),
            attributes: self.attributes(),
            value,
            content_type: self.record.content_type.clone(),
            tags: self.record.tags.clone(),
            kid: self
                .record
                .managed
                .then(|| object_url(host, ObjectKind::Key, self.name.as_str(), Some(version))),
            managed: self.managed(),
        }
    }

    pub fn secret_item(&self, host: &VaultHost, versioned: bool) -> SecretItem {
        SecretItem {
            id: self.id(host, versioned),
            attributes: self.attributes(),
            content_type: self.record.content_type.clone(),
            tags: self.record.tags.clone(),
            managed: self.managed(),
        }
    }

    /// Public key material only; `None` if this view is not a key.
    pub fn key_bundle(&self, host: &VaultHost) -> Option<KeyBundle> {
        let Payload::Key(jwk) = &self.record.payload else {
            return None;
        };
        Some(KeyBundle {
            key: public_key(jwk, self.id(host, true)),
            attributes: self.attributes(),
            tags: self.record.tags.clone(),
            managed: self.managed(),
        })
    }

    pub fn key_item(&self, host: &VaultHost, versioned: bool) -> KeyItem {
        KeyItem {
            kid: self.id(host, versioned),
            attributes: self.attributes(),
            tags: self.record.tags.clone(),
            managed: self.managed(),
        }
    }

    /// Links the managed key and secret of the same version; `None` if not a certificate.
    pub fn certificate_bundle(&self, host: &VaultHost) -> Option<CertificateBundle> {
        let Payload::Certificate(material) = &self.record.payload else {
            return None;
        };
        let name = self.name.as_str();
        let version = Some(self.record.version.as_str());
        let policy = match &self.policy {
            Some(Policy::Certificate(policy)) => {
                let mut policy = policy.clone();
                policy.id = Some(format!(
                    "{}/policy",
                    object_url(host, ObjectKind::Certificate, name, None)
                ));
                Some(*policy)
            }
            _ => None,
        };
        Some(CertificateBundle {
            id: self.id(host, true),
            attributes: self.attributes(),
            kid: Some(object_url(host, ObjectKind::Key, name, version)),
            sid: Some(object_url(host, ObjectKind::Secret, name, version)),
            x5t: Some(material.x5t.clone()),
            cer: Some(Base64::new(material.cer.as_bytes().to_vec())),
            content_type: None,
            tags: self.record.tags.clone(),
            policy,
            pending: None,
        })
    }

    pub fn certificate_item(&self, host: &VaultHost, versioned: bool) -> CertificateItem {
        let x5t = match &self.record.payload {
            Payload::Certificate(material) => Some(material.x5t.clone()),
            _ => None,
        };
        CertificateItem {
            id: self.id(host, versioned),
            attributes: self.attributes(),
            tags: self.record.tags.clone(),
            x5t,
            subject: None,
        }
    }
}

impl DeletedView {
    /// `recoveryId`, `deletedDate`, and `scheduledPurgeDate` (whole Unix seconds).
    pub fn deletion(&self, host: &VaultHost) -> DeletionInfo {
        DeletionInfo {
            recovery_id: format!(
                "{}/deleted{}/{}",
                host.base_url(),
                collection(self.object.kind),
                self.object.name
            ),
            deleted_date: self.deleted.unix_seconds(),
            scheduled_purge_date: self.scheduled_purge.unix_seconds(),
        }
    }
}
