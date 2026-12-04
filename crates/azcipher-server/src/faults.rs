//! Deterministic fault injection over `azuniverse-faults` ([ADR-0010]).
//!
//! `--fault-injection` is off by default; without it no engine exists, no rule can be added,
//! and `--fault-seed` changes nothing. The seed drives only the engine's rule-selection stream,
//! never key generation or any other crypto randomness. Rules are restricted to the two
//! response profiles ADR-0010 defines, so a fault changes a response, never vault history:
//!
//! - `409` `Conflict` with `innererror.code = ObjectIsBeingDeleted`;
//! - `429` `Throttled` with a `Retry-After` header in decimal seconds (`retry_after_secs`).
//!
//! Both require `delay_ms = 0` and no reset, so neither the engine nor the service sleeps.
//! The service evaluates rules after authentication and RBAC admission and before any store or
//! crypto operation, so challenges and denials never consume a hit.
//!
//! [ADR-0010]: https://github.com/monk-eee/azcipher/blob/main/docs/adr.d/0010-seeding-fault-injection-and-sdk-matrix.md

use crate::error::{Failure, Outcome};
use crate::request::{self, VaultResponse};
use azuniverse_faults::{FaultSpec, Faults, FaultsError, Outcome as FaultOutcome, RuleSpec};
use serde_json::json;
use std::fmt;

/// The service label every Key Vault rule is matched against.
pub const FAULT_SERVICE: &str = "keyvault";

// Emulator-chosen messages: injected faults have no recorded Key Vault text.
const BEING_DELETED_MESSAGE: &str = "The object is currently being deleted.";
const THROTTLED_MESSAGE: &str = "Request was not processed because too many requests were \
                                 received. Retry after the time in the Retry-After header.";

/// `--fault-injection` and `--fault-seed`.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct FaultConfig {
    /// Off by default. The seed alone never enables injection.
    pub enabled: bool,
    /// The engine's selection seed; `None` starts the stream at zero.
    pub seed: Option<u64>,
}

/// A rule could not be registered.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FaultRuleError {
    /// `--fault-injection` is off.
    Disabled,
    /// The rule is outside the two ADR-0010 response profiles.
    Profile(&'static str),
    /// The platform engine rejected the rule.
    Engine(FaultsError),
}

impl fmt::Display for FaultRuleError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Disabled => formatter.write_str("fault injection is disabled"),
            Self::Profile(reason) => write!(formatter, "unsupported fault rule: {reason}"),
            Self::Engine(error) => write!(formatter, "invalid fault rule: {error}"),
        }
    }
}

impl std::error::Error for FaultRuleError {}

/// The engine, present only when injection is enabled.
pub(crate) struct FaultInjector {
    engine: Option<Faults>,
}

impl FaultInjector {
    pub fn new(config: FaultConfig) -> Self {
        Self {
            engine: config
                .enabled
                .then(|| Faults::new(config.seed.unwrap_or(0))),
        }
    }

    pub fn is_enabled(&self) -> bool {
        self.engine.is_some()
    }

    pub fn add(&self, mut rule: RuleSpec) -> Result<u64, FaultRuleError> {
        let engine = self.engine.as_ref().ok_or(FaultRuleError::Disabled)?;
        restrict_to_profiles(&mut rule)?;
        engine.add(rule).map_err(FaultRuleError::Engine)
    }

    pub fn clear(&self) -> Result<(), FaultRuleError> {
        match &self.engine {
            Some(engine) => engine.clear().map_err(FaultRuleError::Engine),
            None => Ok(()),
        }
    }

    /// Consumes at most one hit for an admitted data request; `None` lets it proceed.
    pub fn take(&self, method: &str, path: &str) -> Outcome<Option<VaultResponse>> {
        let Some(engine) = &self.engine else {
            return Ok(None);
        };
        let matched = engine
            .take_match(FAULT_SERVICE, &method.to_ascii_uppercase(), path)
            .map_err(|_| Failure::Internal("fault rule lock poisoned"))?;
        match matched.map(|matched| matched.action.outcome) {
            Some(FaultOutcome::Respond(spec)) => respond(&spec).map(Some),
            // Registration admits only response profiles.
            Some(FaultOutcome::Continue | FaultOutcome::ResetConnection) | None => Ok(None),
        }
    }
}

/// Admits only the two ADR-0010 profiles and fills their Key Vault code and message.
fn restrict_to_profiles(rule: &mut RuleSpec) -> Result<(), FaultRuleError> {
    if rule.delay_ms != 0 {
        return Err(FaultRuleError::Profile("delay_ms must be 0"));
    }
    if rule.reset {
        return Err(FaultRuleError::Profile("reset is not a Key Vault response"));
    }
    if rule
        .service
        .as_deref()
        .is_some_and(|service| !service.trim().eq_ignore_ascii_case(FAULT_SERVICE))
    {
        return Err(FaultRuleError::Profile("service must be keyvault"));
    }
    let (code, message) = match rule.status {
        Some(409) => {
            if rule.retry_after_secs.is_some() {
                return Err(FaultRuleError::Profile(
                    "retry_after_secs applies only to 429",
                ));
            }
            ("Conflict", BEING_DELETED_MESSAGE)
        }
        Some(429) => {
            if rule.retry_after_secs.is_none() {
                return Err(FaultRuleError::Profile("429 requires retry_after_secs"));
            }
            ("Throttled", THROTTLED_MESSAGE)
        }
        _ => return Err(FaultRuleError::Profile("status must be 409 or 429")),
    };
    if rule
        .error_code
        .as_deref()
        .is_some_and(|given| given != code)
    {
        return Err(FaultRuleError::Profile(
            "error_code must match the profile (Conflict or Throttled)",
        ));
    }
    rule.error_code = Some(code.to_owned());
    rule.message.get_or_insert_with(|| message.to_owned());
    Ok(())
}

/// The Key Vault JSON error envelope for a matched profile.
fn respond(spec: &FaultSpec) -> Outcome<VaultResponse> {
    match (spec.status, spec.retry_after_secs) {
        (409, _) => request::json(
            409,
            &json!({"error": {
                "code": spec.error_code,
                "message": spec.message,
                "innererror": {"code": "ObjectIsBeingDeleted"}
            }}),
        ),
        (429, Some(seconds)) => Ok(request::json(
            429,
            &json!({"error": {"code": spec.error_code, "message": spec.message}}),
        )?
        .with_header("retry-after", seconds.to_string())),
        _ => Err(Failure::Internal("fault outside the admitted profiles")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rule(status: u16) -> RuleSpec {
        RuleSpec {
            status: Some(status),
            remaining: Some(1),
            ..RuleSpec::default()
        }
    }

    #[test]
    fn rules_outside_the_two_profiles_are_rejected() {
        let injector = FaultInjector::new(FaultConfig {
            enabled: true,
            seed: Some(7),
        });
        let cases = [
            (rule(500), "status must be 409 or 429"),
            (rule(429), "429 requires retry_after_secs"),
            (
                RuleSpec {
                    retry_after_secs: Some(1),
                    ..rule(409)
                },
                "retry_after_secs applies only to 429",
            ),
            (
                RuleSpec {
                    delay_ms: 5,
                    ..rule(409)
                },
                "delay_ms must be 0",
            ),
            (
                RuleSpec {
                    error_code: Some("Throttled".to_owned()),
                    ..rule(409)
                },
                "error_code must match the profile (Conflict or Throttled)",
            ),
            (
                RuleSpec {
                    service: Some("blob".to_owned()),
                    ..rule(409)
                },
                "service must be keyvault",
            ),
        ];
        for (rule, reason) in cases {
            assert_eq!(injector.add(rule), Err(FaultRuleError::Profile(reason)));
        }
        assert!(matches!(
            injector.add(RuleSpec {
                path_prefix: Some("relative".to_owned()),
                ..rule(409)
            }),
            Err(FaultRuleError::Engine(_))
        ));
    }

    #[test]
    fn a_seed_without_the_flag_registers_and_matches_nothing() {
        let injector = FaultInjector::new(FaultConfig {
            enabled: false,
            seed: Some(42),
        });
        assert!(!injector.is_enabled());
        assert_eq!(injector.add(rule(409)), Err(FaultRuleError::Disabled));
        assert!(matches!(injector.take("DELETE", "/secrets/s"), Ok(None)));
    }
}
