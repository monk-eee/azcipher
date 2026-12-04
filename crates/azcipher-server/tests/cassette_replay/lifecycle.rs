//! Shared-clock lifecycle: purge deadlines, key expiry and rotation policies
//! ([ADR-0010] verification 3). Time only moves when a test moves it; nothing sleeps.
//!
//! [ADR-0010]: https://github.com/monk-eee/azcipher/blob/main/docs/adr.d/0010-seeding-fault-injection-and-sdk-matrix.md

use crate::support::*;
use azcipher_server::{RotationReport, ServiceConfig, TestClock, VaultRequest, VaultService};
use azcipher_store::{MemoryVaultStore, RetentionDays};
use azcipher_wire::Base64Url;
use serde_json::json;
use std::sync::Arc;
use std::time::Duration;

const RETENTION_MS: u64 = 7 * DAY as u64 * 1000;

fn days(count: u64) -> Duration {
    Duration::from_secs(count * DAY as u64)
}

fn versions(harness: &Harness, name: &str) -> usize {
    let reply = harness.send("GET", &format!("/keys/{name}/versions"), None);
    reply.body["value"].as_array().map_or(0, Vec::len)
}

fn rotations(harness: &Harness) -> RotationReport {
    block_on(harness.service.evaluate_key_rotations(harness.now())).unwrap()
}

#[test]
fn a_deleted_secret_is_recoverable_until_its_purge_deadline_and_reusable_at_it() {
    let harness = Harness::new();
    harness.send("PUT", "/secrets/s", Some(json!({"value": "synthetic"})));
    assert_eq!(harness.send("DELETE", "/secrets/s", None).status, 200);

    harness
        .clock
        .advance(Duration::from_millis(RETENTION_MS - 1));
    let swept = block_on(harness.service.sweep_expired_deletions(harness.now())).unwrap();
    assert_eq!(swept.purged, 0, "one millisecond early");
    assert_eq!(harness.send("GET", "/deletedsecrets/s", None).status, 200);
    let early = harness.send("PUT", "/secrets/s", Some(json!({"value": "x"})));
    assert_eq!(early.status, 409);

    harness.clock.advance(Duration::from_millis(1));
    let swept = block_on(harness.service.sweep_expired_deletions(harness.now())).unwrap();
    assert_eq!(
        (swept.purged, swept.more_due),
        (1, false),
        "at the deadline"
    );
    assert_eq!(harness.send("GET", "/deletedsecrets/s", None).status, 404);
    let reused = harness.send("PUT", "/secrets/s", Some(json!({"value": "x"})));
    assert_eq!(reused.status, 200);
}

#[test]
fn an_expired_key_can_be_fetched_but_not_used_to_sign() {
    let harness = Harness::new();
    let exp = harness.now_seconds() + 60;
    let created = harness.send(
        "POST",
        "/keys/expiring/create",
        Some(json!({"kty": "EC", "attributes": {"exp": exp}})),
    );
    assert_eq!(created.status, 200);
    let digest = Base64Url::new(vec![3; 32]).encode();
    let sign = || {
        harness.send(
            "POST",
            "/keys/expiring/sign",
            Some(json!({"alg": "ES256", "value": digest})),
        )
    };
    harness.advance_secs(59);
    assert_eq!(sign().status, 200, "one second before exp");

    harness.advance_secs(1);
    assert_eq!(harness.send("GET", "/keys/expiring", None).status, 200);
    let denied = sign();
    assert_eq!(denied.status, 403);
    assert_eq!(denied.str("/error/innererror/code"), "KeyExpired");
}

#[test]
fn crossing_a_time_after_create_deadline_twice_rotates_once() {
    let harness = Harness::new();
    harness.send("POST", "/keys/rk/create", Some(json!({"kty": "EC"})));
    let policy = json!({
        "lifetimeActions": [
            {"trigger": {"timeAfterCreate": "P30D"}, "action": {"type": "Rotate"}},
            {"trigger": {"timeBeforeExpiry": "P7D"}, "action": {"type": "Notify"}}
        ]
    });
    assert_eq!(
        harness
            .send("PUT", "/keys/rk/rotationpolicy", Some(policy))
            .status,
        200
    );
    harness.send("POST", "/keys/plain/create", Some(json!({"kty": "EC"})));

    harness.clock.advance(days(30) - Duration::from_millis(1));
    assert_eq!(rotations(&harness).rotated, 0, "one millisecond early");
    harness.clock.advance(Duration::from_millis(1));
    assert_eq!(
        rotations(&harness),
        RotationReport {
            evaluated: 1,
            rotated: 1,
            more_due: false
        }
    );
    assert_eq!(
        rotations(&harness).rotated,
        0,
        "same instant, no second rotation"
    );
    assert_eq!(versions(&harness, "rk"), 2);
    assert_eq!(versions(&harness, "plain"), 1, "no policy, no rotation");

    harness.advance_secs(30 * DAY as u64);
    assert_eq!(
        rotations(&harness).rotated,
        1,
        "the new version is the due marker"
    );
    assert_eq!(versions(&harness, "rk"), 3);
}

#[test]
fn a_time_before_expiry_trigger_rotates_once_and_the_new_expiry_moves_the_deadline() {
    let harness = Harness::new();
    let exp = harness.now_seconds() + 60 * DAY;
    harness.send(
        "POST",
        "/keys/expiry-rk/create",
        Some(json!({"kty": "EC", "attributes": {"exp": exp}})),
    );
    let policy = json!({
        "lifetimeActions": [
            {"trigger": {"timeBeforeExpiry": "P30D"}, "action": {"type": "Rotate"}}
        ],
        "attributes": {"expiryTime": "P90D"}
    });
    harness.send("PUT", "/keys/expiry-rk/rotationpolicy", Some(policy));

    harness.advance_secs(30 * DAY as u64);
    assert_eq!(rotations(&harness).rotated, 1);
    let current = harness.send("GET", "/keys/expiry-rk", None);
    assert_eq!(
        current.body["attributes"]["exp"].as_i64(),
        Some(harness.now_seconds() + 90 * DAY)
    );
    assert_eq!(rotations(&harness).rotated, 0);
    harness.advance_secs(59 * DAY as u64);
    assert_eq!(
        rotations(&harness).rotated,
        0,
        "the next window opens 60 days after the rotation"
    );
    assert_eq!(versions(&harness, "expiry-rk"), 2);
}

#[test]
fn a_frozen_test_clock_drives_maintenance_without_moving_on_its_own() {
    let clock = TestClock::frozen(azuniverse_clock::parse_instant("2026-01-01T00:00:00Z").unwrap());
    let store = MemoryVaultStore::new(RetentionDays::new(7).unwrap());
    let service = VaultService::new(store, ServiceConfig::default())
        .unwrap()
        .with_clock(Arc::new(clock.clone()));
    let token = bearer(&json!({"oid": "00000000-0000-0000-0000-0000000000aa"}));
    let send = |method: &str, path: &str, body: &str| {
        let request = VaultRequest::new(
            method,
            HOST,
            &format!("{path}?api-version={API}"),
            service.now(),
        )
        .with_header("Authorization", &token)
        .with_body(body);
        block_on(service.handle(request)).status
    };
    assert_eq!(send("PUT", "/secrets/f", r#"{"value":"synthetic"}"#), 200);
    assert_eq!(send("DELETE", "/secrets/f", ""), 200);
    assert_eq!(service.now(), service.now(), "frozen");
    assert_eq!(service.now().get(), clock.now_millis());

    clock.advance(Duration::from_millis(RETENTION_MS - 1));
    let (swept, _) = block_on(service.run_maintenance()).unwrap();
    assert_eq!(swept.purged, 0);
    clock.advance(azuniverse_clock::parse_duration("PT0.001S").unwrap());
    let (swept, rotated) = block_on(service.run_maintenance()).unwrap();
    assert_eq!((swept.purged, rotated.rotated), (1, 0));
    assert_eq!(send("GET", "/deletedsecrets/f", ""), 404);
}
