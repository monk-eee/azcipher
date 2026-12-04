//! DTO pieces shared by secrets, keys, and certificates.

use crate::bytes::Base64Url;
use crate::kinds::RecoveryLevel;
use crate::privacy::Secret;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Object tags (`tags`).
pub type Tags = BTreeMap<String, String>;

/// `attributes` on secrets, keys, and certificates. Times are Unix seconds. Fields absent
/// from a response are omitted rather than written as `null`; `exportable`, `hsmPlatform`,
/// and `key_size` appear only on keys.
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Attributes {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub enabled: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub nbf: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub exp: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub created: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub updated: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub recovery_level: Option<RecoveryLevel>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub recoverable_days: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub exportable: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hsm_platform: Option<String>,
    /// Recorded in snake case on RSA key attributes.
    #[serde(rename = "key_size", skip_serializing_if = "Option::is_none")]
    pub key_size: Option<u32>,
}

/// Soft-delete fields added to a deleted object or list item.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DeletionInfo {
    pub recovery_id: String,
    pub deleted_date: i64,
    pub scheduled_purge_date: i64,
}

/// A bundle or list item plus its [`DeletionInfo`].
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct Deleted<T> {
    #[serde(flatten)]
    pub object: T,
    #[serde(flatten)]
    pub deletion: DeletionInfo,
}

/// Backup response and restore request body. The blob holds secret material.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct BackupBlob {
    pub value: Secret<Base64Url>,
}
