//! `secrets-lifecycle`, `secrets-soft-delete-and-backup`, `secrets-edge-cases`, and
//! `secrets-transitions-and-conflicts`.

use crate::support::*;
use serde_json::{Value, json};

fn value_of(reply: &Reply) -> Option<&str> {
    reply.body.get("value").and_then(Value::as_str)
}

#[test]
fn secrets_lifecycle() {
    let cassette = Cassette::load("secrets-lifecycle");
    let harness = Harness::new();
    let now = harness.now_seconds();
    let v1 = json!({
        "value": "synthetic-v1",
        "contentType": "text/plain",
        "attributes": {"enabled": true, "nbf": now - DAY, "exp": now + 30 * DAY},
        "tags": {"env": "test", "step": "v1"}
    });
    let set_v1 = harness.send("PUT", "/secrets/rec-sec-alpha", Some(v1));
    cassette.check("set_secret_v1", &set_v1);
    assert_eq!(value_of(&set_v1), Some("synthetic-v1"));
    let version_1 = set_v1.version();

    let latest = harness.send("GET", "/secrets/rec-sec-alpha", None);
    cassette.check("get_secret_latest", &latest);
    assert_eq!(value_of(&latest), Some("synthetic-v1"));
    let explicit = harness.send("GET", &format!("/secrets/rec-sec-alpha/{version_1}"), None);
    cassette.check("get_secret_version", &explicit);
    assert_eq!(value_of(&explicit), Some("synthetic-v1"));

    let set_v2 = harness.send(
        "PUT",
        "/secrets/rec-sec-alpha",
        Some(json!({"value": "synthetic-v2"})),
    );
    cassette.check("set_secret_v2", &set_v2);
    assert_ne!(set_v2.version(), version_1, "version_changed");
    assert_eq!(value_of(&set_v2), Some("synthetic-v2"));
    let version_2 = set_v2.version();

    harness.send(
        "PUT",
        "/secrets/rec-sec-beta",
        Some(json!({"value": "b", "tags": {"k": "v"}})),
    );
    let page_1 = harness.send("GET", "/secrets?maxresults=1", None);
    cassette.check("list_secrets_page_1", &page_1);
    let next = page_1.str("/nextLink").replace(BASE, "");
    let page_2 = harness.send("GET", &next.replace("&maxresults=1", ""), None);
    cassette.check("list_secrets_page_2", &page_2);
    assert!(page_2.str("/value/0/id").ends_with("/secrets/rec-sec-beta"));
    cassette.check(
        "list_secret_versions_page_1",
        &harness.send("GET", "/secrets/rec-sec-alpha/versions?maxresults=1", None),
    );

    let update = json!({
        "contentType": "application/json",
        "attributes": {"enabled": false},
        "tags": {"updated": "yes"}
    });
    let path = format!("/secrets/rec-sec-alpha/{version_2}");
    cassette.check(
        "update_secret_disable",
        &harness.send("PATCH", &path, Some(update)),
    );
    cassette.check("get_disabled_secret", &harness.send("GET", &path, None));
    cassette.check(
        "get_missing_secret",
        &harness.send("GET", "/secrets/does-not-exist-999", None),
    );
    cassette.check(
        "set_invalid_secret_name",
        &harness.send("PUT", "/secrets/bad_name!", Some(json!({"value": "x"}))),
    );
    cassette.finish();
}

#[test]
fn secrets_soft_delete_and_backup() {
    let cassette = Cassette::load("secrets-soft-delete-and-backup");
    let harness = Harness::new();
    let body =
        json!({"value": "synthetic-alpha", "contentType": "text/plain", "tags": {"env": "test"}});
    let original = harness.send("PUT", "/secrets/rec-sec-alpha", Some(body));
    let backup = harness.send("POST", "/secrets/rec-sec-alpha/backup", None);
    cassette.check("backup_secret", &backup);

    let deleted = harness.send("DELETE", "/secrets/rec-sec-alpha", None);
    cassette.check("delete_secret", &deleted);
    let deleted_on = deleted.body["deletedDate"].as_i64().unwrap();
    assert_eq!(
        deleted.body["scheduledPurgeDate"].as_i64().unwrap() - deleted_on,
        7 * DAY
    );
    cassette.check(
        "get_deleted_secret",
        &harness.send("GET", "/deletedsecrets/rec-sec-alpha", None),
    );
    cassette.check(
        "set_secret_conflict_while_deleted",
        &harness.send("PUT", "/secrets/rec-sec-alpha", Some(json!({"value": "x"}))),
    );
    cassette.check(
        "list_deleted_secrets",
        &harness.send("GET", "/deletedsecrets?maxresults=5", None),
    );
    let recovered = harness.send("POST", "/deletedsecrets/rec-sec-alpha/recover", None);
    cassette.check("recover_deleted_secret", &recovered);
    assert_eq!(recovered.version(), original.version());
    let read_back = harness.send("GET", "/secrets/rec-sec-alpha", None);
    assert_eq!(value_of(&read_back), Some("synthetic-alpha"));

    harness.send("DELETE", "/secrets/rec-sec-alpha", None);
    cassette.check(
        "purge_deleted_secret",
        &harness.send("DELETE", "/deletedsecrets/rec-sec-alpha", None),
    );
    cassette.check(
        "get_purged_secret",
        &harness.send("GET", "/deletedsecrets/rec-sec-alpha", None),
    );
    let restored = harness.send(
        "POST",
        "/secrets/restore",
        Some(json!({"value": backup.str("/value")})),
    );
    cassette.check("restore_secret", &restored);
    assert_eq!(value_of(&restored), None, "restore omits value");
    assert_eq!(restored.version(), original.version());
    let read_back = harness.send("GET", "/secrets/rec-sec-alpha", None);
    assert_eq!(value_of(&read_back), Some("synthetic-alpha"));
    cassette.finish();
}

#[test]
fn secrets_edge_cases() {
    let cassette = Cassette::load("secrets-edge-cases");
    let harness = Harness::new();
    let now = harness.now_seconds();
    let window = |name: &str, attributes: Value| {
        let body = json!({"value": format!("synthetic-{name}"), "attributes": attributes});
        harness.send("PUT", &format!("/secrets/{name}"), Some(body))
    };
    cassette.check(
        "set_expired_secret",
        &window("edge-sec-expired", json!({"exp": now - DAY})),
    );
    let expired = harness.send("GET", "/secrets/edge-sec-expired", None);
    cassette.check("get_expired_secret", &expired);
    assert_eq!(value_of(&expired), Some("synthetic-edge-sec-expired"));
    cassette.check(
        "set_future_nbf_secret",
        &window("edge-sec-nbf-future", json!({"nbf": now + DAY})),
    );
    let future = harness.send("GET", "/secrets/edge-sec-nbf-future", None);
    cassette.check("get_future_nbf_secret", &future);
    assert_eq!(value_of(&future), Some("synthetic-edge-sec-nbf-future"));
    cassette.check(
        "set_secret_nbf_gt_exp",
        &window(
            "edge-sec-bad-window",
            json!({"nbf": now + DAY, "exp": now - DAY}),
        ),
    );
    cassette.check(
        "set_secret_empty_value",
        &harness.send("PUT", "/secrets/edge-sec-empty", Some(json!({"value": ""}))),
    );
    cassette.check(
        "set_secret_missing_value",
        &harness.send(
            "PUT",
            "/secrets/edge-sec-no-val",
            Some(json!({"contentType": "text/plain"})),
        ),
    );
    let tags: serde_json::Map<String, Value> =
        (0..16).map(|i| (format!("t{i}"), json!("v"))).collect();
    cassette.check(
        "set_secret_16_tags",
        &harness.send(
            "PUT",
            "/secrets/edge-sec-16-tags",
            Some(json!({"value": "x", "tags": tags})),
        ),
    );
    for (step, query) in [
        ("list_secrets_maxresults_0", "maxresults=0"),
        ("list_secrets_maxresults_26", "maxresults=26"),
        ("list_secrets_maxresults_alpha", "maxresults=abc"),
        (
            "list_secrets_invalid_skiptoken",
            "$skiptoken=not-a-valid-token",
        ),
    ] {
        cassette.check(
            step,
            &harness.send("GET", &format!("/secrets?{query}"), None),
        );
    }
    let missing_version = "/secrets/missing-sec/00000000000000000000000000000001";
    cassette.check(
        "update_missing_secret",
        &harness.send("PATCH", missing_version, Some(json!({"tags": {}}))),
    );
    cassette.check(
        "delete_missing_secret",
        &harness.send("DELETE", "/secrets/missing-sec", None),
    );
    cassette.check(
        "recover_missing_deleted_secret",
        &harness.send("POST", "/deletedsecrets/missing-sec/recover", None),
    );
    cassette.check(
        "purge_missing_deleted_secret",
        &harness.send("DELETE", "/deletedsecrets/missing-sec", None),
    );
    cassette.check(
        "restore_secret_corrupt_blob",
        &harness.send(
            "POST",
            "/secrets/restore",
            Some(json!({"value": "bm90LWEtdmFsaWQtYmFja3Vw"})),
        ),
    );
    for (step, version) in [
        ("get_secret_schema_v_7_4", "7.4"),
        ("get_secret_schema_v_7_5", "7.5"),
        ("get_secret_schema_v_7_6", "7.6"),
        ("get_secret_schema_v_2025_07_01", "2025-07-01"),
    ] {
        let path = format!("/secrets/edge-sec-empty?api-version={version}");
        cassette.check(step, &harness.send("GET", &path, None));
    }
    cassette.finish();
}

#[test]
fn secrets_transitions_and_conflicts() {
    let cassette = Cassette::load("secrets-transitions-and-conflicts");
    let harness = Harness::new();
    harness.send(
        "PUT",
        "/secrets/w3-sec-restore",
        Some(json!({"value": "x"})),
    );
    let backup = harness.send("POST", "/secrets/w3-sec-restore/backup", None);
    // The recorded message quotes the full Azure object URL; the store knows only the path.
    cassette.check_status_and_shape(
        "restore_secret_conflict_active",
        &harness.send(
            "POST",
            "/secrets/restore",
            Some(json!({"value": backup.str("/value")})),
        ),
    );

    harness.send(
        "PUT",
        "/secrets/w3-sec-del-probe",
        Some(json!({"value": "x"})),
    );
    harness.send("DELETE", "/secrets/w3-sec-del-probe", None);
    // The recording's sanitizer renamed the object inside the message only.
    let conflict = harness.send(
        "PUT",
        "/secrets/w3-sec-del-probe",
        Some(json!({"value": "y"})),
    );
    cassette.check_status_and_shape("set_secret_immediately_after_delete", &conflict);
    assert!(
        conflict
            .str("/error/message")
            .starts_with("Secret w3-sec-del-probe is currently in a deleted but recoverable state")
    );
    cassette.check(
        "recover_secret_immediately_after_delete",
        &harness.send("POST", "/deletedsecrets/w3-sec-del-probe/recover", None),
    );
    cassette.finish();
}
