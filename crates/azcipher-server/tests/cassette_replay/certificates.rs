//! `certificates-lifecycle`, `certificates-edge-cases`, `certificates-soft-delete-and-backup`,
//! `certificates-versions-and-paging`, and `certificates-contacts-and-issuers`.

use crate::support::*;
use azcipher_wire::Base64;
use serde_json::{Value, json};

fn self_policy(subject: &str, content_type: &str) -> Value {
    json!({"policy": {
        "key_props": {"exportable": true, "kty": "RSA", "key_size": 2048, "reuse_key": false},
        "secret_props": {"contentType": content_type},
        "x509_props": {"subject": subject, "sans": {"dns_names": ["synthetic.local"]}, "validity_months": 12},
        "issuer": {"name": "Self"}
    }})
}

fn unknown_policy(subject: &str) -> Value {
    json!({"policy": {
        "key_props": {"exportable": true, "kty": "RSA", "key_size": 2048, "reuse_key": false},
        "secret_props": {"contentType": "application/x-pkcs12"},
        "x509_props": {"subject": subject, "validity_months": 12},
        "issuer": {"name": "Unknown"}
    }})
}

fn create_self(harness: &Harness, name: &str, content_type: &str) -> Reply {
    let path = format!("/certificates/{name}/create");
    let reply = harness.send(
        "POST",
        &path,
        Some(self_policy("CN=synthetic.local", content_type)),
    );
    assert_eq!(reply.status, 202, "{name}: {}", reply.body);
    reply
}

/// Signs a pending CSR with a throwaway external CA; returns `x5c` (leaf, root).
fn sign_csr(csr: &str) -> Vec<String> {
    let ca = rcgen::KeyPair::generate().unwrap();
    let mut params = rcgen::CertificateParams::default();
    params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    let root = params.self_signed(&ca).unwrap();
    let issuer = rcgen::Issuer::new(params, ca);
    let request = rcgen::CertificateSigningRequestParams::from_der(&b64(csr).into()).unwrap();
    let leaf = request.signed_by(&issuer).unwrap();
    vec![
        Base64::new(leaf.der().to_vec()).encode(),
        Base64::new(root.der().to_vec()).encode(),
    ]
}

#[test]
fn certificates_lifecycle() {
    let cassette = Cassette::load("certificates-lifecycle");
    let harness = Harness::new();
    let pfx = create_self(&harness, "rec-cert-self-pfx", "application/x-pkcs12");
    cassette.check("create_rec_cert_self_pfx", &pfx);
    cassette.check(
        "create_rec_cert_self_pem",
        &create_self(&harness, "rec-cert-self-pem", "application/x-pem-file"),
    );
    assert!(
        pfx.header("location")
            .unwrap()
            .ends_with("/certificates/rec-cert-self-pfx/pending?api-version=2025-07-01")
    );
    let operation = harness.send("GET", "/certificates/rec-cert-self-pfx/pending", None);
    cassette.check("get_cert_operation_completed", &operation);
    assert_eq!(operation.str("/request_id"), pfx.str("/request_id"));

    let certificate = harness.send("GET", "/certificates/rec-cert-self-pfx", None);
    cassette.check("get_certificate_latest", &certificate);
    let version = certificate.version();
    let secret = harness.send("GET", "/secrets/rec-cert-self-pfx", None);
    cassette.check("get_managed_secret_pfx", &secret);
    assert_eq!(secret.version(), version, "one family, one version");
    let pem = harness.send("GET", "/secrets/rec-cert-self-pem", None);
    cassette.check("get_managed_secret_pem", &pem);
    let pem_text = pem.str("/value");
    assert!(
        pem_text.contains("-----BEGIN PRIVATE KEY-----")
            && pem_text.contains("-----BEGIN CERTIFICATE-----")
    );
    let key = harness.send("GET", "/keys/rec-cert-self-pfx", None);
    cassette.check("get_managed_key", &key);
    assert_eq!(key.version(), version);
    cassette.check(
        "delete_managed_secret_rejected",
        &harness.send("DELETE", "/secrets/rec-cert-self-pfx", None),
    );
    let path = format!("/certificates/rec-cert-self-pfx/{version}");
    cassette.check(
        "update_certificate",
        &harness.send("PATCH", &path, Some(json!({"tags": {"tier": "local"}}))),
    );
    cassette.check(
        "list_certificates_page_1",
        &harness.send("GET", "/certificates?maxresults=1", None),
    );
    cassette.check(
        "list_certificate_versions",
        &harness.send("GET", "/certificates/rec-cert-self-pfx/versions", None),
    );
    cassette.check(
        "get_certificate_policy",
        &harness.send("GET", "/certificates/rec-cert-self-pfx/policy", None),
    );
    let lifetime = json!({"lifetime_actions": [{"trigger": {"days_before_expiry": 30}, "action": {"action_type": "EmailContacts"}}]});
    cassette.check(
        "update_certificate_policy",
        &harness.send(
            "PATCH",
            "/certificates/rec-cert-self-pfx/policy",
            Some(lifetime),
        ),
    );

    let cancel = "/certificates/rec-cert-unk-cancel";
    harness.send(
        "POST",
        &format!("{cancel}/create"),
        Some(unknown_policy("CN=cancel.synthetic.local")),
    );
    cassette.check(
        "cancel_cert_operation",
        &harness.send(
            "PATCH",
            &format!("{cancel}/pending"),
            Some(json!({"cancellation_requested": true})),
        ),
    );
    cassette.check(
        "delete_cert_operation",
        &harness.send("DELETE", &format!("{cancel}/pending"), None),
    );
    let gone = harness.send("GET", &format!("{cancel}/pending"), None);
    assert_eq!(gone.error_code(), Some("PendingCertificateNotFound"));

    let merge = "/certificates/rec-cert-unk-merge";
    let pending = harness.send(
        "POST",
        &format!("{merge}/create"),
        Some(unknown_policy("CN=merge.synthetic.local")),
    );
    cassette.check("create_cert_unknown_issuer_pending_csr", &pending);
    let x5c = sign_csr(pending.str("/csr"));
    let merged = harness.send(
        "POST",
        &format!("{merge}/pending/merge"),
        Some(json!({"x5c": x5c})),
    );
    cassette.check("merge_certificate", &merged);
    assert_eq!(b64url(merged.str("/cer")), b64(&x5c[0]));
    let completed = harness.send("GET", &format!("{merge}/pending"), None);
    assert_eq!(completed.str("/status"), "completed");
    let again = harness.send(
        "POST",
        &format!("{merge}/pending/merge"),
        Some(json!({"x5c": x5c})),
    );
    assert_eq!(
        again.status, 409,
        "a completed operation never merges twice"
    );

    let imported = harness.send(
        "POST",
        "/certificates/rec-cert-imported/import",
        Some(json!({"value": secret.str("/value")})),
    );
    cassette.check("import_certificate_pfx", &imported);
    assert_eq!(imported.str("/cer"), certificate.str("/cer"));
    let digicert = json!({"policy": {"x509_props": {"subject": "CN=bad.synthetic.local", "validity_months": 12}, "issuer": {"name": "DigiCert"}}});
    cassette.check(
        "create_cert_unconfigured_issuer",
        &harness.send(
            "POST",
            "/certificates/rec-cert-unconfigured-issuer/create",
            Some(digicert),
        ),
    );
    cassette.finish();
}

#[test]
fn certificates_edge_cases() {
    let cassette = Cassette::load("certificates-edge-cases");
    let harness = Harness::new();
    let name = "edge-cert-managed";
    create_self(&harness, name, "application/x-pkcs12");
    let version = harness
        .send("GET", &format!("/certificates/{name}"), None)
        .version();
    cassette.check(
        "overwrite_managed_secret_rejected",
        &harness.send(
            "PUT",
            &format!("/secrets/{name}"),
            Some(json!({"value": "x"})),
        ),
    );
    cassette.check(
        "update_managed_secret_rejected",
        &harness.send(
            "PATCH",
            &format!("/secrets/{name}/{version}"),
            Some(json!({"tags": {"a": "b"}})),
        ),
    );
    cassette.check(
        "create_over_managed_key_rejected",
        &harness.send(
            "POST",
            &format!("/keys/{name}/create"),
            Some(json!({"kty": "RSA"})),
        ),
    );
    cassette.check(
        "update_managed_key_rejected",
        &harness.send(
            "PATCH",
            &format!("/keys/{name}/{version}"),
            Some(json!({"tags": {"a": "b"}})),
        ),
    );
    cassette.check(
        "delete_managed_key_rejected",
        &harness.send("DELETE", &format!("/keys/{name}"), None),
    );
    let backup = harness.send("POST", &format!("/secrets/{name}/backup"), None);
    assert_eq!(
        backup.body["error"]["innererror"]["code"],
        "SecretManagedByKeyVault"
    );
    for path in [
        format!("/secrets/{name}/versions"),
        format!("/keys/{name}/versions"),
    ] {
        let versions = harness.send("GET", &path, None);
        let items = versions.body["value"].as_array().unwrap();
        assert_eq!(items.len(), 1, "{path}: rejected writes add nothing");
        let id = items[0].get("id").or_else(|| items[0].get("kid")).unwrap();
        assert!(id.as_str().unwrap().ends_with(&version), "{path}");
    }

    cassette.check(
        "get_missing_certificate",
        &harness.send("GET", "/certificates/missing-cert", None),
    );
    cassette.check(
        "get_missing_cert_pending",
        &harness.send("GET", "/certificates/missing-cert/pending", None),
    );
    cassette.check(
        "get_missing_cert_policy",
        &harness.send("GET", "/certificates/missing-cert/policy", None),
    );
    cassette.check(
        "merge_without_pending_op",
        &harness.send(
            "POST",
            &format!("/certificates/{name}/pending/merge"),
            Some(json!({"x5c": ["MIIB"]})),
        ),
    );
    cassette.check(
        "import_corrupt_pfx",
        &harness.send(
            "POST",
            "/certificates/edge-bad-pfx/import",
            Some(json!({"value": "bm90LWEtcGZ4"})),
        ),
    );
    let no_issuer = json!({"policy": {"x509_props": {"subject": "CN=no-issuer.local"}}});
    cassette.check(
        "create_cert_missing_issuer",
        &harness.send(
            "POST",
            "/certificates/edge-no-issuer/create",
            Some(no_issuer),
        ),
    );
    harness.send("DELETE", &format!("/certificates/{name}"), None);
    let deleted_key = harness.send("GET", &format!("/keys/{name}"), None);
    assert_eq!(
        deleted_key.error_code(),
        Some("KeyNotFound"),
        "the family is deleted as a unit"
    );
    cassette.check(
        "create_cert_conflict_while_deleted",
        &harness.send(
            "POST",
            &format!("/certificates/{name}/create"),
            Some(self_policy("CN=x", "application/x-pkcs12")),
        ),
    );
    cassette.finish();
}

#[test]
fn certificates_soft_delete_and_backup() {
    let cassette = Cassette::load("certificates-soft-delete-and-backup");
    let harness = Harness::new();
    let name = "rec-cert-self-pfx";
    create_self(&harness, name, "application/x-pkcs12");
    let original = harness.send(
        "PATCH",
        &format!("/certificates/{name}"),
        Some(json!({"tags": {"tier": "local"}})),
    );
    let backup = harness.send("POST", &format!("/certificates/{name}/backup"), None);
    cassette.check("backup_certificate", &backup);
    cassette.check(
        "delete_certificate",
        &harness.send("DELETE", &format!("/certificates/{name}"), None),
    );
    // The store keeps the tombstoned operation but exposes no read of it, so a deleted
    // certificate read later omits `pending`.
    cassette.check_except(
        "get_deleted_certificate",
        &harness.send("GET", &format!("/deletedcertificates/{name}"), None),
        &["pending"],
        true,
    );
    cassette.check(
        "list_deleted_certificates",
        &harness.send("GET", "/deletedcertificates?maxresults=5", None),
    );
    let recovered = harness.send(
        "POST",
        &format!("/deletedcertificates/{name}/recover"),
        None,
    );
    cassette.check("recover_deleted_certificate", &recovered);
    assert_eq!(recovered.version(), original.version());
    assert_eq!(
        harness
            .send("GET", &format!("/secrets/{name}"), None)
            .status,
        200
    );

    harness.send("DELETE", &format!("/certificates/{name}"), None);
    cassette.check(
        "purge_deleted_certificate",
        &harness.send("DELETE", &format!("/deletedcertificates/{name}"), None),
    );
    let restored = harness.send(
        "POST",
        "/certificates/restore",
        Some(json!({"value": backup.str("/value")})),
    );
    // AZCB v1 (ADR-0007) restores the certificate operation with its family, so the restored
    // bundle links `pending`; Azure's restore does not.
    cassette.check_except("restore_certificate", &restored, &["pending"], true);
    assert_eq!(restored.str("/cer"), original.str("/cer"));
    let key = harness.send("GET", &format!("/keys/{name}"), None);
    assert_eq!(
        key.body["managed"],
        json!(true),
        "the family is restored as a unit"
    );
    cassette.finish();
}

#[test]
fn certificates_versions_and_paging() {
    let cassette = Cassette::load("certificates-versions-and-paging");
    let harness = Harness::new();
    for name in ["w3-cert-a", "w3-cert-b"] {
        create_self(&harness, name, "application/x-pkcs12");
    }
    for (step, version) in [
        ("get_cert_schema_v_7_4", "7.4"),
        ("get_cert_schema_v_7_5", "7.5"),
        ("get_cert_schema_v_7_6", "7.6"),
        ("get_cert_schema_v_2025_07_01", "2025-07-01"),
    ] {
        let path = format!("/certificates/w3-cert-a?api-version={version}");
        cassette.check(step, &harness.send("GET", &path, None));
    }
    let page_1 = harness.send("GET", "/certificates?maxresults=1", None);
    cassette.check("w3_list_certificates_page_1", &page_1);
    let next = page_1.str("/nextLink").replace(BASE, "");
    cassette.check(
        "w3_list_certificates_page_2",
        &harness.send("GET", &next, None),
    );
    for (step, query) in [
        ("list_certificates_maxresults_0", "maxresults=0"),
        ("list_certificates_maxresults_26", "maxresults=26"),
        ("list_certificates_maxresults_alpha", "maxresults=abc"),
        (
            "list_certificates_invalid_skiptoken",
            "$skiptoken=not-a-valid-token",
        ),
    ] {
        cassette.check(
            step,
            &harness.send("GET", &format!("/certificates?{query}"), None),
        );
    }
    let backup = harness.send("POST", "/certificates/w3-cert-a/backup", None);
    // The recorded message quotes the full Azure object URL; the store knows only the path.
    cassette.check_status_and_shape(
        "restore_certificate_conflict_active",
        &harness.send(
            "POST",
            "/certificates/restore",
            Some(json!({"value": backup.str("/value")})),
        ),
    );
    cassette.finish();
}

#[test]
fn a_rejected_certificate_update_changes_nothing() {
    let harness = Harness::new();
    create_self(&harness, "reject-update", "application/x-pkcs12");
    let body = json!({
        "attributes": {"enabled": false},
        "tags": {"x": "y"},
        "policy": {"secret_props": {"contentType": "text/plain"}}
    });
    let reply = harness.send("PATCH", "/certificates/reject-update", Some(body));
    assert_eq!(reply.status, 400, "{}", reply.body);
    let after = harness.send("GET", "/certificates/reject-update", None);
    assert_eq!(after.body["attributes"]["enabled"], json!(true));
    assert!(after.body.get("tags").is_none());
    let secret = harness.send("GET", "/secrets/reject-update", None);
    assert_eq!(secret.status, 200, "the managed secret stays enabled");
}

#[test]
fn certificates_contacts_and_issuers() {
    let cassette = Cassette::load("certificates-contacts-and-issuers");
    let harness = Harness::new();
    cassette.check(
        "get_contacts_empty",
        &harness.send("GET", "/certificates/contacts", None),
    );
    let contacts =
        json!({"contacts": [{"email": "test@example.invalid", "name": "Synthetic Contact"}]});
    cassette.check(
        "set_contacts",
        &harness.send("PUT", "/certificates/contacts", Some(contacts)),
    );
    cassette.check(
        "get_contacts",
        &harness.send("GET", "/certificates/contacts", None),
    );
    cassette.check(
        "delete_contacts",
        &harness.send("DELETE", "/certificates/contacts", None),
    );
    cassette.check(
        "get_contacts_after_delete",
        &harness.send("GET", "/certificates/contacts", None),
    );

    cassette.check(
        "list_issuers_empty",
        &harness.send("GET", "/certificates/issuers", None),
    );
    let issuer = json!({"provider": "Test", "org_details": {"admin_details": [
        {"first_name": "Test", "last_name": "Admin", "email": "admin@example.invalid"}
    ]}});
    let path = "/certificates/issuers/rec-issuer";
    let created = harness.send("PUT", path, Some(issuer));
    cassette.check("set_issuer", &created);
    cassette.check("get_issuer", &harness.send("GET", path, None));
    cassette.check(
        "list_issuers_populated",
        &harness.send("GET", "/certificates/issuers", None),
    );
    harness.advance_secs(5);
    let disabled = harness.send(
        "PATCH",
        path,
        Some(json!({"attributes": {"enabled": false}})),
    );
    cassette.check("update_issuer_disable", &disabled);
    assert_eq!(disabled.body["provider"], "Test");
    assert_eq!(
        disabled.body["attributes"]["created"],
        created.body["attributes"]["created"]
    );
    assert_eq!(
        disabled.body["attributes"]["updated"].as_i64().unwrap(),
        created.body["attributes"]["updated"].as_i64().unwrap() + 5
    );
    cassette.check("delete_issuer", &harness.send("DELETE", path, None));
    cassette.check("get_missing_issuer", &harness.send("GET", path, None));
    cassette.finish();
}
