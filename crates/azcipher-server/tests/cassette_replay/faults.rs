//! Deterministic fault injection over `azuniverse-faults` ([ADR-0010] verification 2).
//!
//! [ADR-0010]: https://github.com/monk-eee/azcipher/blob/main/docs/adr.d/0010-seeding-fault-injection-and-sdk-matrix.md

use crate::support::*;
use azcipher_server::{AuthzMode, FaultConfig, FaultRule, FaultRuleError, ServiceConfig};
use serde_json::json;

fn enabled(seed: u64) -> ServiceConfig {
    ServiceConfig {
        faults: FaultConfig {
            enabled: true,
            seed: Some(seed),
        },
        ..ServiceConfig::default()
    }
}

fn conflict(method: &str, path_prefix: &str, remaining: u32) -> FaultRule {
    FaultRule {
        method: Some(method.to_owned()),
        path_prefix: Some(path_prefix.to_owned()),
        remaining: Some(remaining),
        status: Some(409),
        ..FaultRule::default()
    }
}

fn throttle(path_prefix: &str, retry_after_secs: u64) -> FaultRule {
    FaultRule {
        path_prefix: Some(path_prefix.to_owned()),
        status: Some(429),
        retry_after_secs: Some(retry_after_secs),
        ..FaultRule::default()
    }
}

/// Status, error code, inner code and `Retry-After` of one reply.
fn outcome(reply: &Reply) -> (u16, Option<String>, Option<String>, Option<String>) {
    (
        reply.status,
        reply.error_code().map(str::to_owned),
        reply
            .body
            .pointer("/error/innererror/code")
            .and_then(|code| code.as_str())
            .map(str::to_owned),
        reply.header("retry-after").map(str::to_owned),
    )
}

#[test]
fn a_fixed_seed_replays_identical_statuses_codes_and_histories() {
    let run = |seed: u64| {
        let harness = Harness::with(enabled(seed));
        harness
            .service
            .add_fault_rule(FaultRule {
                method: Some("PUT".to_owned()),
                percent: Some(50),
                ..throttle("/secrets/", 3)
            })
            .unwrap();
        let outcomes: Vec<_> = (0..16)
            .map(|index| {
                let body = json!({"value": format!("v{index}")});
                outcome(&harness.send("PUT", "/secrets/replayed", Some(body)))
            })
            .collect();
        let versions = harness.send("GET", "/secrets/replayed/versions", None);
        let history = versions.body["value"].as_array().map_or(0, Vec::len);
        (outcomes, history)
    };
    let (first, history) = run(42);
    assert_eq!(
        run(42),
        (first.clone(), history),
        "same rules, seed and order"
    );
    let throttled = first.iter().filter(|o| o.0 == 429).count();
    assert!(
        (1..16).contains(&throttled),
        "a 50% rule both fires and falls through: {first:?}"
    );
    assert_eq!(history, 16 - throttled, "throttled writes add no version");
    for faulted in first.iter().filter(|o| o.0 == 429) {
        assert_eq!(
            faulted,
            &(
                429,
                Some("Throttled".to_owned()),
                None,
                Some("3".to_owned())
            )
        );
    }
}

#[test]
fn a_one_hit_conflict_fails_the_first_delete_without_writing_and_the_retry_succeeds() {
    let harness = Harness::with(enabled(1));
    harness.send("PUT", "/secrets/s", Some(json!({"value": "synthetic"})));
    harness
        .service
        .add_fault_rule(conflict("DELETE", "/secrets/", 1))
        .unwrap();

    let injected = harness.send("DELETE", "/secrets/s", None);
    assert_eq!(
        outcome(&injected),
        (
            409,
            Some("Conflict".to_owned()),
            Some("ObjectIsBeingDeleted".to_owned()),
            None
        )
    );
    assert_eq!(harness.send("GET", "/secrets/s", None).status, 200);
    assert_eq!(harness.send("GET", "/deletedsecrets/s", None).status, 404);

    assert_eq!(harness.send("DELETE", "/secrets/s", None).status, 200);
    assert_eq!(harness.send("GET", "/deletedsecrets/s", None).status, 200);
    let reuse = harness.send("PUT", "/secrets/s", Some(json!({"value": "x"})));
    assert_eq!(
        outcome(&reuse).2.as_deref(),
        Some("ObjectIsDeletedButRecoverable"),
        "the expired rule leaves the committed state visible"
    );
}

#[test]
fn a_throttle_rule_sets_retry_after_until_its_hits_run_out() {
    let harness = Harness::with(enabled(9));
    harness
        .service
        .add_fault_rule(FaultRule {
            remaining: Some(2),
            ..throttle("/keys", 7)
        })
        .unwrap();
    for _ in 0..2 {
        let reply = harness.send("GET", "/keys", None);
        assert_eq!(
            outcome(&reply),
            (
                429,
                Some("Throttled".to_owned()),
                None,
                Some("7".to_owned())
            )
        );
    }
    assert_eq!(harness.send("GET", "/keys", None).status, 200);
    assert_eq!(
        harness.send("GET", "/secrets", None).status,
        200,
        "out of scope"
    );
}

#[test]
fn challenges_and_rbac_denials_never_consume_a_hit() {
    let mut harness = Harness::with(ServiceConfig {
        authz: AuthzMode::Roles,
        ..enabled(5)
    });
    let admin = bearer(&json!({"roles": ["Key Vault Administrator"]}));
    harness.authorization = Some(admin.clone());
    harness.send("PUT", "/secrets/s", Some(json!({"value": "synthetic"})));
    harness
        .service
        .add_fault_rule(conflict("DELETE", "/secrets/", 1))
        .unwrap();

    harness.authorization = None;
    assert_eq!(harness.send("DELETE", "/secrets/s", None).status, 401);
    harness.authorization = Some(bearer(&json!({"roles": ["Key Vault Secrets User"]})));
    let denied = harness.send("DELETE", "/secrets/s", None);
    assert_eq!(
        (denied.status, outcome(&denied).2.as_deref()),
        (403, Some("ForbiddenByRbac"))
    );

    harness.authorization = Some(admin);
    assert_eq!(harness.send("DELETE", "/secrets/s", None).status, 409);
    assert_eq!(harness.send("DELETE", "/secrets/s", None).status, 200);
}

#[test]
fn a_seed_without_fault_injection_is_inert() {
    let harness = Harness::with(ServiceConfig {
        faults: FaultConfig {
            enabled: false,
            seed: Some(42),
        },
        ..ServiceConfig::default()
    });
    assert_eq!(
        harness
            .service
            .add_fault_rule(conflict("DELETE", "/secrets/", 1)),
        Err(FaultRuleError::Disabled)
    );
    harness.send("PUT", "/secrets/s", Some(json!({"value": "synthetic"})));
    assert_eq!(harness.send("DELETE", "/secrets/s", None).status, 200);
    let reuse = harness.send("PUT", "/secrets/s", Some(json!({"value": "x"})));
    assert_eq!(
        outcome(&reuse),
        (
            409,
            Some("Conflict".to_owned()),
            Some("ObjectIsDeletedButRecoverable".to_owned()),
            None
        )
    );
}
