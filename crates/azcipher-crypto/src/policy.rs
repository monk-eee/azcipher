//! Per-operation key policy: `enabled`, `nbf`, `exp`, and `key_ops`.

use azcipher_wire::{Attributes, KeyOperation, KeyVaultError, ObjectKind};

/// Checks that `operation` may run on a key with these attributes and permitted operations
/// at `now` (Unix seconds, supplied by the caller's clock).
///
/// Absent `enabled` counts as enabled. The key is not yet valid while `now < nbf` and expired
/// once `now >= exp`. The check order (disabled, not-before, expiry, `key_ops`) is
/// emulator-chosen; each individual rejection matches the recorded code and message.
pub fn authorize(
    attributes: &Attributes,
    key_ops: &[KeyOperation],
    operation: KeyOperation,
    now: i64,
) -> Result<(), KeyVaultError> {
    if attributes.enabled == Some(false) {
        return Err(KeyVaultError::disabled(
            ObjectKind::Key,
            &operation.to_string(),
        ));
    }
    if attributes.nbf.is_some_and(|nbf| now < nbf) {
        return Err(KeyVaultError::key_not_yet_valid(operation));
    }
    if attributes.exp.is_some_and(|exp| now >= exp) {
        return Err(KeyVaultError::key_expired(operation));
    }
    if !key_ops.contains(&operation) {
        return Err(KeyVaultError::key_operation_forbidden(operation));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use azcipher_wire::{ErrorCode, InnerErrorCode};

    const NOW: i64 = 1_800_000_000;
    const ALL: [KeyOperation; 2] = [KeyOperation::Sign, KeyOperation::Verify];

    fn attributes(enabled: Option<bool>, nbf: Option<i64>, exp: Option<i64>) -> Attributes {
        Attributes {
            enabled,
            nbf,
            exp,
            ..Attributes::default()
        }
    }

    fn rejection(
        attributes: &Attributes,
        ops: &[KeyOperation],
    ) -> (ErrorCode, InnerErrorCode, String) {
        let error = authorize(attributes, ops, KeyOperation::Sign, NOW).unwrap_err();
        (
            error.code(),
            error.inner().unwrap(),
            error.message().to_owned(),
        )
    }

    #[test]
    fn permits_an_enabled_current_key_with_the_operation() {
        assert!(authorize(&attributes(None, None, None), &ALL, KeyOperation::Sign, NOW).is_ok());
        let window = attributes(Some(true), Some(NOW), Some(NOW + 1));
        assert!(authorize(&window, &ALL, KeyOperation::Verify, NOW).is_ok());
    }

    #[test]
    fn rejections_match_the_recordings() {
        assert_eq!(
            rejection(&attributes(None, None, None), &[KeyOperation::Verify]),
            (
                ErrorCode::Forbidden,
                InnerErrorCode::KeyOperationForbidden,
                "Operation sign is not permitted on this key.".to_owned()
            )
        );
        assert_eq!(
            rejection(&attributes(None, None, Some(NOW)), &ALL),
            (
                ErrorCode::Forbidden,
                InnerErrorCode::KeyExpired,
                "Operation sign is not allowed on an expired key.".to_owned()
            )
        );
        assert_eq!(
            rejection(&attributes(None, Some(NOW + 1), None), &ALL),
            (
                ErrorCode::Forbidden,
                InnerErrorCode::KeyNotYetValid,
                "Operation sign is not allowed because the 'not before' constraint on this key \
                 is not met."
                    .to_owned()
            )
        );
        let disabled = authorize(
            &attributes(Some(false), None, None),
            &ALL,
            KeyOperation::Verify,
            NOW,
        )
        .unwrap_err();
        assert_eq!(disabled.inner(), Some(InnerErrorCode::KeyDisabled));
        assert_eq!(
            disabled.message(),
            "Operation verify is not allowed on a disabled key."
        );
    }

    #[test]
    fn disabled_wins_over_every_other_rejection() {
        let everything_wrong = attributes(Some(false), Some(NOW + 1), Some(NOW - 1));
        let (_, inner, _) = rejection(&everything_wrong, &[]);
        assert_eq!(inner, InnerErrorCode::KeyDisabled);
    }
}
