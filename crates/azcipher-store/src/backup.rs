//! Azcipher `AZCB` v1 local backup blobs (ADR-0007).
//!
//! Byte layout: ASCII `AZCB`, version `0x01`, domain (`1` secret, `2` key, `3` certificate),
//! a big-endian `u32` payload length, that many bytes of UTF-8 JSON, then 32 raw bytes of
//! SHA-256 over everything before it. No trailing data.
//!
//! The digest detects damage, not forgery. Blobs carry unencrypted secrets and private keys:
//! never log them, write them to cassettes, or promise Azure interoperability.

use crate::error::{StoreError, StoreErrorKind, managed_by_key_vault, restore_conflict};
use crate::model::{History, ObjectView, Payload, PendingOperation, Policy, VersionRecord};
use crate::state::{Family, Outcome, VaultState, slot, view_current};
use aws_lc_rs::digest::{SHA256, digest};
use azcipher_wire::{
    BackupBlob, Base64Url, JsonWebKey, KeyVaultError, ObjectKind, ObjectName, ObjectVersion, Secret,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

pub const MAGIC: [u8; 4] = *b"AZCB";
pub const FORMAT_VERSION: u8 = 1;
/// Upper bound on a decoded blob, checked before any parsing. The server should bound the
/// request body to the base64url length of this many bytes.
pub const MAX_BACKUP_BYTES: usize = 16 * 1024 * 1024;
const HEADER_LEN: usize = MAGIC.len() + 2 + 4;
const DIGEST_LEN: usize = 32;

const fn domain(kind: ObjectKind) -> u8 {
    match kind {
        ObjectKind::Secret => 1,
        ObjectKind::Key => 2,
        ObjectKind::Certificate => 3,
    }
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct HistoryV1 {
    #[serde(with = "crate::serde_str")]
    current: ObjectVersion,
    versions: Vec<VersionRecord>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    policy: Option<Policy>,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct FamilyV1 {
    key: HistoryV1,
    secret: HistoryV1,
}

/// The v1 JSON payload: one named history, plus the family and operation for certificates.
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct BackupV1 {
    #[serde(with = "crate::serde_str")]
    name: ObjectName,
    history: HistoryV1,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    family: Option<FamilyV1>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pending: Option<PendingOperation>,
}

/// A decoded and fully validated blob, ready for one restore write.
pub(crate) struct Restorable {
    kind: ObjectKind,
    pub(crate) history: History,
    family: Option<Family>,
    pending: Option<PendingOperation>,
}

fn to_v1(history: &History) -> Outcome<HistoryV1> {
    let current = history
        .current()
        .ok_or_else(|| StoreError::new(StoreErrorKind::Unavailable, "dangling current version"))?;
    Ok(HistoryV1 {
        current: current.version.clone(),
        versions: history.versions.clone(),
        policy: history.policy.clone(),
    })
}

/// Validates one history: versions present and unique, payloads and policy of this kind,
/// ownership flags as expected, and a current pointer that names one of the versions.
fn from_v1(kind: ObjectKind, name: &ObjectName, v1: HistoryV1, managed: bool) -> Option<History> {
    let mut seen = BTreeSet::new();
    let valid = !v1.versions.is_empty()
        && v1.versions.iter().all(|record| {
            seen.insert(record.version.as_str())
                && record.payload.fits(kind)
                && record.managed == managed
        })
        && v1.policy.as_ref().is_none_or(|policy| policy.fits(kind));
    if !valid {
        return None;
    }
    let current = v1
        .versions
        .iter()
        .position(|record| record.version == v1.current)?;
    Some(History {
        name: name.clone(),
        versions: v1.versions,
        current,
        policy: v1.policy,
    })
}

/// Backing histories must mirror the certificate's version sequence and current pointer.
fn aligned(certificate: &History, member: &History) -> bool {
    member.current == certificate.current
        && member.versions.len() == certificate.versions.len()
        && member
            .versions
            .iter()
            .zip(&certificate.versions)
            .all(|(a, b)| a.version == b.version)
        && member.policy.is_none()
}

fn validate(kind: ObjectKind, payload: BackupV1) -> Option<Restorable> {
    let name = payload.name;
    let history = from_v1(kind, &name, payload.history, false)?;
    let (family, pending) = match (kind, payload.family) {
        (ObjectKind::Certificate, Some(family)) => {
            let key = from_v1(ObjectKind::Key, &name, family.key, true)?;
            let secret = from_v1(ObjectKind::Secret, &name, family.secret, true)?;
            if !aligned(&history, &key) || !aligned(&history, &secret) {
                return None;
            }
            (Some(Family { key, secret }), payload.pending)
        }
        (ObjectKind::Secret | ObjectKind::Key, None) if payload.pending.is_none() => (None, None),
        _ => return None,
    };
    Some(Restorable {
        kind,
        history,
        family,
        pending,
    })
}

/// Frames a JSON payload as an `AZCB` v1 blob.
pub(crate) fn encode(kind: ObjectKind, json: &[u8]) -> Result<Vec<u8>, StoreError> {
    let too_large = || {
        StoreError::new(
            StoreErrorKind::InvalidCommand,
            "backup exceeds the v1 size limit",
        )
    };
    let length = u32::try_from(json.len()).map_err(|_| too_large())?;
    if HEADER_LEN + json.len() + DIGEST_LEN > MAX_BACKUP_BYTES {
        return Err(too_large());
    }
    let mut bytes = Vec::with_capacity(HEADER_LEN + json.len() + DIGEST_LEN);
    bytes.extend_from_slice(&MAGIC);
    bytes.push(FORMAT_VERSION);
    bytes.push(domain(kind));
    bytes.extend_from_slice(&length.to_be_bytes());
    bytes.extend_from_slice(json);
    let checksum = digest(&SHA256, &bytes);
    bytes.extend_from_slice(checksum.as_ref());
    Ok(bytes)
}

/// Checks framing, digest (over the incoming bytes), domain, and structure. Every failure is
/// the recorded `400 Malformed backup blob`.
pub(crate) fn decode(kind: ObjectKind, bytes: &[u8]) -> Result<Restorable, KeyVaultError> {
    let malformed = KeyVaultError::malformed_backup_blob;
    if bytes.len() > MAX_BACKUP_BYTES || bytes.len() < HEADER_LEN + DIGEST_LEN {
        return Err(malformed());
    }
    let (framed, checksum) = bytes.split_at(bytes.len() - DIGEST_LEN);
    let (header, json) = framed.split_at(HEADER_LEN);
    let declared = header
        .get(6..HEADER_LEN)
        .and_then(|raw| <[u8; 4]>::try_from(raw).ok())
        .map(u32::from_be_bytes)
        .and_then(|length| usize::try_from(length).ok());
    let framing_ok = header.get(..4) == Some(MAGIC.as_slice())
        && header.get(4) == Some(&FORMAT_VERSION)
        && declared == Some(json.len());
    if !framing_ok || digest(&SHA256, framed).as_ref() != checksum {
        return Err(malformed());
    }
    if header.get(5) != Some(&domain(kind)) {
        return Err(malformed());
    }
    let payload: BackupV1 = serde_json::from_slice(json).map_err(|_| malformed())?;
    validate(kind, payload).ok_or_else(malformed)
}

/// Every private JWK a blob would restore: key versions, a certificate's managed key versions,
/// and its pending CSR key. The store never interprets key material, so a caller that can load
/// keys checks these before [`crate::VaultStore::restore`]; a forged blob with a valid digest
/// must not persist material that fails every later key operation. Fails exactly as `restore`
/// does on a malformed blob.
pub fn backup_key_material(
    kind: ObjectKind,
    blob: &BackupBlob,
) -> Result<Vec<JsonWebKey>, KeyVaultError> {
    let restorable = decode(kind, blob.value.expose().as_bytes())?;
    let histories =
        std::iter::once(&restorable.history).chain(restorable.family.as_ref().map(|f| &f.key));
    let mut keys: Vec<JsonWebKey> = histories
        .flat_map(|history| &history.versions)
        .filter_map(|record| match &record.payload {
            Payload::Key(jwk) => Some(jwk.as_ref().clone()),
            Payload::Secret(_) | Payload::Certificate(_) => None,
        })
        .collect();
    keys.extend(restorable.pending.and_then(|pending| pending.private_key));
    Ok(keys)
}

impl VaultState {
    /// Reads one active history (and, for a certificate, its family and operation).
    pub fn backup(&self, kind: ObjectKind, name: &ObjectName) -> Outcome<BackupBlob> {
        let history = self.history(kind, name)?;
        if kind != ObjectKind::Certificate && history.is_managed() {
            return Err(managed_by_key_vault(kind, "backup").into());
        }
        let (family, pending) = if kind == ObjectKind::Certificate {
            let key = to_v1(self.history(ObjectKind::Key, name)?)?;
            let secret = to_v1(self.history(ObjectKind::Secret, name)?)?;
            let pending = self
                .pending
                .get(&slot(kind, name).1)
                .map(|(_, operation)| operation.clone());
            (Some(FamilyV1 { key, secret }), pending)
        } else {
            (None, None)
        };
        let payload = BackupV1 {
            name: history.name.clone(),
            history: to_v1(history)?,
            family,
            pending,
        };
        let json = serde_json::to_vec(&payload).map_err(|_| {
            StoreError::new(
                StoreErrorKind::Unavailable,
                "backup payload did not serialize",
            )
        })?;
        let bytes = encode(kind, &json)?;
        Ok(BackupBlob {
            value: Secret::new(Base64Url::new(bytes)),
        })
    }

    /// Writes a validated blob only if every destination name is free: no active history and
    /// no unexpired tombstone for the object or any family member. Never merges or overwrites.
    pub(crate) fn restore(
        &mut self,
        restorable: Restorable,
        ctx: &crate::state::Ctx,
    ) -> Outcome<ObjectView> {
        let Restorable {
            kind,
            history,
            family,
            pending,
        } = restorable;
        let name = history.name.clone();
        let kinds: &[ObjectKind] = match kind {
            ObjectKind::Certificate => {
                &[ObjectKind::Certificate, ObjectKind::Key, ObjectKind::Secret]
            }
            ObjectKind::Secret | ObjectKind::Key => &[kind, ObjectKind::Certificate],
        };
        let pending_taken = pending.is_some() && self.pending.contains_key(&slot(kind, &name).1);
        let occupied = pending_taken
            || kinds.iter().any(|&member| {
                let key = slot(member, &name);
                self.reclaim(&key, ctx.now);
                let active = member == kind || kind == ObjectKind::Certificate;
                (active && self.active.contains_key(&key)) || self.deleted.contains_key(&key)
            });
        if occupied {
            let current = history
                .current()
                .map(|record| record.version.to_string())
                .unwrap_or_default();
            return Err(restore_conflict(kind, &name, &current).into());
        }
        let view = view_current(kind, &history, ctx.retention)?;
        self.active.insert(slot(kind, &name), history);
        if let Some(family) = family {
            self.active.insert(slot(ObjectKind::Key, &name), family.key);
            self.active
                .insert(slot(ObjectKind::Secret, &name), family.secret);
        }
        if let Some(pending) = pending {
            self.pending.insert(slot(kind, &name).1, (name, pending));
        }
        Ok(view)
    }
}
