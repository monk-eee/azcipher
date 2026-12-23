//! Key create, import, get, update, rotate, rotation policy, and release.
//! The shared lifecycle lives in [`crate::objects`]; cryptographic operations in
//! [`crate::crypto_ops`].

use crate::VaultService;
use crate::dispatch::Call;
use crate::error::{Failure, Outcome, run};
use crate::keymat::{self, new_version};
use crate::objects::{caller_attributes, check_tags, key_bundle, patch_attributes};
use crate::request::{self, VaultResponse};
use azcipher_crypto::{VaultKey, default_key_ops};
use azcipher_store::{NewVersion, ObjectView, Payload, Policy, VaultStore, VersionPatch};
use azcipher_wire::{
    Attributes, ErrorCode, InnerErrorCode, KeyCreateParameters, KeyCurve, KeyImportParameters,
    KeyOperation, KeyRotationPolicy, KeyUpdateParameters, KeyVaultError, ObjectKind, ObjectName,
    ObjectVersion, RotationAction, RotationActionType, RotationLifetimeAction,
    RotationPolicyAttributes, RotationTrigger, Tags,
};

const DAY: i64 = 86_400;
const DURATION_FORMAT: &str =
    "It should have the format 'P[n]Y[n]M[n]DT[n]H[n]M[n]S', where each [n] is an integer.";

/// What a new key version carries besides its material.
pub(crate) struct KeyVersion {
    pub key_ops: Option<Vec<KeyOperation>>,
    pub attributes: Attributes,
    pub tags: Option<Tags>,
    pub verb: &'static str,
}

pub(crate) fn curve_name(curve: KeyCurve) -> Option<String> {
    serde_json::to_value(curve)
        .ok()
        .and_then(|value| value.as_str().map(str::to_owned))
}

fn key_material(view: &ObjectView) -> Outcome<&azcipher_wire::JsonWebKey> {
    match &view.record.payload {
        Payload::Key(jwk) => Ok(jwk),
        _ => Err(Failure::Internal("key version without key material")),
    }
}

impl<S: VaultStore> VaultService<S> {
    /// Stores `key` as a new current version with the recorded key attributes
    /// (`exportable: false`, `hsmPlatform`, and `key_size` for RSA).
    pub(crate) async fn append_key(
        &self,
        call: &Call,
        name: &ObjectName,
        key: &VaultKey,
        version: KeyVersion,
    ) -> Outcome<ObjectView> {
        let key_ops = version
            .key_ops
            .unwrap_or_else(|| default_key_ops(key.key_type()));
        let jwk = key.private_jwk(key_ops)?;
        let attributes = Attributes {
            exportable: Some(version.attributes.exportable.unwrap_or(false)),
            hsm_platform: Some("0".to_owned()),
            key_size: key.rsa_bits(),
            ..version.attributes
        };
        let new = NewVersion {
            version: new_version()?,
            attributes,
            tags: version.tags,
            content_type: None,
            payload: Payload::Key(Box::new(jwk)),
            verb: version.verb,
        };
        run(self
            .store
            .append(&call.vault, ObjectKind::Key, name, new, call.now)
            .await)
    }

    /// `POST /keys/{name}/create`, also used by seeding.
    pub(crate) async fn create_key(
        &self,
        call: &Call,
        name: &ObjectName,
        params: &KeyCreateParameters,
    ) -> Outcome<ObjectView> {
        let attributes = caller_attributes(params.attributes.as_ref())?;
        check_tags(params.tags.as_ref())?;
        let key = VaultKey::generate(params, self.sku)?;
        let version = KeyVersion {
            key_ops: params.key_ops.clone(),
            attributes,
            tags: params.tags.clone(),
            verb: "create",
        };
        self.append_key(call, name, &key, version).await
    }

    pub(crate) async fn create_key_request(
        &self,
        call: &Call,
        name: &ObjectName,
        body: &[u8],
    ) -> Outcome<VaultResponse> {
        let params: KeyCreateParameters = request::body(body)?;
        let view = self.create_key(call, name, &params).await?;
        request::json(200, &key_bundle(call, &view)?)
    }

    /// `PUT /keys/{name}`. Responses carry only the public members.
    pub(crate) async fn import_key(
        &self,
        call: &Call,
        name: &ObjectName,
        body: &[u8],
    ) -> Outcome<VaultResponse> {
        let params: KeyImportParameters = request::body(body)?;
        let attributes = caller_attributes(params.attributes.as_ref())?;
        check_tags(params.tags.as_ref())?;
        let key = VaultKey::import(&params, self.sku)?;
        let version = KeyVersion {
            key_ops: params.key.key_ops.clone(),
            attributes,
            tags: params.tags.clone(),
            verb: "import",
        };
        let view = self.append_key(call, name, &key, version).await?;
        request::json(200, &key_bundle(call, &view)?)
    }

    /// An expired or not-yet-valid key is still returned (`keys-edge-cases.json`).
    pub(crate) async fn get_key(
        &self,
        call: &Call,
        name: &ObjectName,
        version: Option<&ObjectVersion>,
    ) -> Outcome<VaultResponse> {
        let view = run(self
            .store
            .get(&call.vault, ObjectKind::Key, name, version, call.now)
            .await)?;
        request::json(200, &key_bundle(call, &view)?)
    }

    pub(crate) async fn update_key(
        &self,
        call: &Call,
        name: &ObjectName,
        version: Option<&ObjectVersion>,
        body: &[u8],
    ) -> Outcome<VaultResponse> {
        let params: KeyUpdateParameters = request::body(body)?;
        check_tags(params.tags.as_ref())?;
        let patch = VersionPatch {
            attributes: patch_attributes(params.attributes.as_ref())?,
            tags: params.tags,
            content_type: None,
            key_ops: params.key_ops,
            policy: None,
        };
        let view = run(self
            .store
            .update(&call.vault, ObjectKind::Key, name, version, patch, call.now)
            .await)?;
        request::json(200, &key_bundle(call, &view)?)
    }

    /// A new version with the current type, size or curve, `key_ops`, and tags. `exp` follows
    /// the rotation policy's `expiryTime`, else keeps the current version's validity span.
    pub(crate) async fn rotate_key(
        &self,
        call: &Call,
        name: &ObjectName,
    ) -> Outcome<VaultResponse> {
        let view = self.rotate(call, name).await?;
        request::json(200, &key_bundle(call, &view)?)
    }

    /// Appends the rotated version; shared by `POST /keys/{name}/rotate` and the policy pass.
    pub(crate) async fn rotate(&self, call: &Call, name: &ObjectName) -> Outcome<ObjectView> {
        let current = run(self
            .store
            .get(&call.vault, ObjectKind::Key, name, None, call.now)
            .await)?;
        let jwk = key_material(&current)?;
        let loaded = keymat::load(jwk)?;
        let params = KeyCreateParameters {
            kty: loaded.key_type().to_string(),
            key_size: loaded.rsa_bits(),
            public_exponent: None,
            key_ops: None,
            attributes: None,
            tags: None,
            crv: loaded.curve().and_then(curve_name),
        };
        let key = VaultKey::generate(&params, self.sku)?;
        let now = call.now_seconds();
        let policy_expiry = match &current.policy {
            Some(Policy::KeyRotation(policy)) => policy
                .attributes
                .as_ref()
                .and_then(|attributes| attributes.expiry_time.as_deref())
                .and_then(|raw| parse_duration(raw).ok()),
            _ => None,
        };
        let created = current.record.created.unix_seconds();
        let span = current.record.attributes.exp.map(|exp| exp - created);
        let attributes = Attributes {
            enabled: Some(true),
            exp: policy_expiry
                .or(span)
                .and_then(|span| now.checked_add(span)),
            ..Attributes::default()
        };
        let version = KeyVersion {
            key_ops: Some(keymat::key_ops(jwk)),
            attributes,
            tags: current.record.tags.clone(),
            verb: "rotate",
        };
        self.append_key(call, name, &key, version).await
    }

    pub(crate) async fn get_rotation_policy(
        &self,
        call: &Call,
        name: &ObjectName,
    ) -> Outcome<VaultResponse> {
        let stored = run(self
            .store
            .get_policy(&call.vault, ObjectKind::Key, name, call.now)
            .await)?;
        let mut policy = match stored {
            Some(Policy::KeyRotation(policy)) => policy,
            _ => default_rotation_policy(),
        };
        policy.id = Some(format!(
            "{}/rotationpolicy",
            call.url("keys", name.as_str())
        ));
        request::json(200, &policy)
    }

    pub(crate) async fn set_rotation_policy(
        &self,
        call: &Call,
        name: &ObjectName,
        body: &[u8],
    ) -> Outcome<VaultResponse> {
        let mut policy: KeyRotationPolicy = request::body(body)?;
        validate_rotation_policy(&policy)?;
        let existing = run(self
            .store
            .get_policy(&call.vault, ObjectKind::Key, name, call.now)
            .await)?;
        let created = match existing {
            Some(Policy::KeyRotation(existing)) => existing.attributes.and_then(|a| a.created),
            _ => None,
        };
        let now = call.now_seconds();
        policy.id = None;
        // Azure answers `Rotate` actions before `Notify` ones (`update_rotation_policy`).
        policy
            .lifetime_actions
            .sort_by_key(|action| action.action.action_type == RotationActionType::Notify);
        policy.attributes = Some(RotationPolicyAttributes {
            expiry_time: policy.attributes.and_then(|a| a.expiry_time),
            created: Some(created.unwrap_or(now)),
            updated: Some(now),
        });
        let stored = run(self
            .store
            .set_policy(
                &call.vault,
                ObjectKind::Key,
                name,
                Policy::KeyRotation(policy),
                call.now,
            )
            .await)?;
        let Policy::KeyRotation(mut policy) = stored else {
            return Err(Failure::Internal("stored policy changed kind"));
        };
        policy.id = Some(format!(
            "{}/rotationpolicy",
            call.url("keys", name.as_str())
        ));
        request::json(200, &policy)
    }

    /// Secure key release needs an attestation service; `v0.x` answers the recorded denial.
    pub(crate) async fn release_key(
        &self,
        call: &Call,
        name: &ObjectName,
        version: Option<&ObjectVersion>,
    ) -> Outcome<VaultResponse> {
        run(self
            .store
            .get(&call.vault, ObjectKind::Key, name, version, call.now)
            .await)?;
        Err(KeyVaultError::new(
            ErrorCode::Forbidden,
            "Target environment attestation statement cannot be verified.",
        )
        .with_inner(InnerErrorCode::AccessDenied)
        .into())
    }
}

/// Returned before any policy is stored, as recorded for `get_default_rotation_policy`.
fn default_rotation_policy() -> KeyRotationPolicy {
    let action = |trigger, action_type| RotationLifetimeAction {
        trigger,
        action: RotationAction { action_type },
    };
    KeyRotationPolicy {
        id: None,
        lifetime_actions: vec![
            action(
                RotationTrigger {
                    time_after_create: Some("P90D".to_owned()),
                    time_before_expiry: None,
                },
                RotationActionType::Rotate,
            ),
            action(
                RotationTrigger {
                    time_after_create: None,
                    time_before_expiry: Some("P30D".to_owned()),
                },
                RotationActionType::Notify,
            ),
        ],
        attributes: Some(RotationPolicyAttributes::default()),
    }
}

/// Seconds in an ISO 8601 duration (`P1Y2M3W4DT5H6M7S`), with a year as 365 days and a
/// month as 30. `Err` carries the reason after the field name.
pub(crate) fn parse_duration(raw: &str) -> Result<i64, String> {
    let Some(rest) = raw.strip_prefix('P') else {
        return Err(format!(
            "doesn't start with 'P': '{raw}'. {DURATION_FORMAT}"
        ));
    };
    let invalid = || format!("is not a valid ISO 8601 duration: '{raw}'. {DURATION_FORMAT}");
    let (date, time) = match rest.split_once('T') {
        Some((date, time)) if !time.is_empty() => (date, Some(time)),
        Some(_) => return Err(invalid()),
        None => (rest, None),
    };
    let mut total: i64 = 0;
    let mut components = 0;
    for (part, units) in [
        (
            date,
            &[
                ('Y', 365 * DAY),
                ('M', 30 * DAY),
                ('W', 7 * DAY),
                ('D', DAY),
            ][..],
        ),
        (time.unwrap_or(""), &[('H', 3600), ('M', 60), ('S', 1)][..]),
    ] {
        let mut digits = String::new();
        let mut next = 0;
        for ch in part.chars() {
            if ch.is_ascii_digit() {
                digits.push(ch);
                continue;
            }
            let position = units[next..]
                .iter()
                .position(|(unit, _)| *unit == ch)
                .ok_or_else(invalid)?;
            let (_, scale) = units[next + position];
            let count: i64 = digits.parse().map_err(|_| invalid())?;
            total = count
                .checked_mul(scale)
                .and_then(|seconds| total.checked_add(seconds))
                .ok_or_else(invalid)?;
            digits.clear();
            next += position + 1;
            components += 1;
        }
        if !digits.is_empty() {
            return Err(invalid());
        }
    }
    if components == 0 {
        return Err(invalid());
    }
    Ok(total)
}

fn validate_rotation_policy(policy: &KeyRotationPolicy) -> Outcome<()> {
    for (index, action) in policy.lifetime_actions.iter().enumerate() {
        let trigger = &action.trigger;
        let fields = [
            ("TimeAfterCreate", trigger.time_after_create.as_deref()),
            ("TimeBeforeExpiry", trigger.time_before_expiry.as_deref()),
        ];
        if fields.iter().filter(|(_, raw)| raw.is_some()).count() != 1 {
            return Err(KeyVaultError::invalid_property(&format!(
                "lifetimeActions[{index}].trigger"
            ))
            .into());
        }
        for (label, raw) in fields {
            let Some(raw) = raw else { continue };
            let seconds = parse_duration(raw).map_err(|reason| {
                KeyVaultError::bad_parameter(format!(
                    "Property lifetimeActions[{index}].trigger has invalid value. {label} {reason}"
                ))
            })?;
            if seconds < 7 * DAY {
                return Err(KeyVaultError::bad_parameter(format!(
                    "{label} cannot be less than 7 days.\r\n"
                ))
                .into());
            }
        }
    }
    // Emulator-chosen messages: no invalid `expiryTime` has been recorded.
    if let Some(raw) = policy
        .attributes
        .as_ref()
        .and_then(|a| a.expiry_time.as_deref())
    {
        let seconds = parse_duration(raw).map_err(|reason| {
            KeyVaultError::bad_parameter(format!(
                "Property attributes.expiryTime has invalid value. ExpiryTime {reason}"
            ))
        })?;
        if seconds < 28 * DAY {
            return Err(KeyVaultError::bad_parameter(
                "ExpiryTime cannot be less than 28 days.\r\n",
            )
            .into());
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn durations_parse_every_unit_and_reject_malformed_text() {
        assert_eq!(parse_duration("P90D"), Ok(90 * DAY));
        assert_eq!(parse_duration("P1Y2M1W"), Ok((365 + 60 + 7) * DAY));
        assert_eq!(parse_duration("PT1H30M5S"), Ok(5405));
        assert_eq!(parse_duration("P1DT1M"), Ok(DAY + 60));
        assert!(parse_duration("not-iso").unwrap_err().starts_with(
            "doesn't start with 'P': 'not-iso'. It should have the format 'P[n]Y[n]M[n]DT[n]H[n]M[n]S', where each [n] is "
        ));
        for bad in [
            "P", "PT", "P1", "PD", "P1M1Y", "P1D1D", "P1H", "P1DT", "P-1D",
        ] {
            assert!(parse_duration(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn rotation_policies_need_one_trigger_of_at_least_seven_days() {
        let policy = |trigger: RotationTrigger, expiry: Option<&str>| KeyRotationPolicy {
            id: None,
            lifetime_actions: vec![RotationLifetimeAction {
                trigger,
                action: RotationAction {
                    action_type: RotationActionType::Rotate,
                },
            }],
            attributes: Some(RotationPolicyAttributes {
                expiry_time: expiry.map(str::to_owned),
                ..RotationPolicyAttributes::default()
            }),
        };
        let after = |raw: &str| RotationTrigger {
            time_after_create: Some(raw.to_owned()),
            time_before_expiry: None,
        };
        assert!(validate_rotation_policy(&policy(after("P7D"), Some("P28D"))).is_ok());
        let message = |p: &KeyRotationPolicy| match validate_rotation_policy(p) {
            Err(Failure::Wire(error)) => error.message().to_owned(),
            other => panic!("expected a rejection, got {other:?}"),
        };
        assert_eq!(
            message(&policy(after("P1D"), None)),
            "TimeAfterCreate cannot be less than 7 days.\r\n"
        );
        assert!(message(&policy(RotationTrigger::default(), None)).contains("trigger"));
        assert!(message(&policy(after("P7D"), Some("P1D"))).contains("28 days"));
        assert!(message(&policy(after("P7D"), Some("x"))).contains("expiryTime"));
    }
}
