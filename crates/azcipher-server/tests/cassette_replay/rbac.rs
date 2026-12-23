//! `rbac-denials.json` and `rbac-roles-matrix.json` under `--authz roles`.

use crate::support::*;
use azcipher_server::{AuthzMode, ServiceConfig};
use azcipher_wire::Base64Url;
use serde_json::json;

fn as_role(harness: &mut Harness, role: &str) {
    harness.authorization = Some(bearer(&json!({
        "oid": format!("oid-{}", role.replace(' ', "-")),
        "roles": [role],
    })));
}

fn rbac_harness() -> Harness {
    Harness::with(ServiceConfig {
        authz: AuthzMode::Roles,
        ..ServiceConfig::default()
    })
}

#[test]
fn rbac_denials() {
    let cassette = Cassette::load("rbac-denials");
    let mut harness = rbac_harness();
    as_role(&mut harness, "Key Vault Administrator");
    harness.send("PUT", "/secrets/seeded", Some(json!({"value": "v"})));
    harness.send("PUT", "/secrets/gone", Some(json!({"value": "v"})));
    harness.send("DELETE", "/secrets/gone", None);

    as_role(&mut harness, "Key Vault Secrets User");
    let steps = [
        (
            "secrets_user_list_secrets_allowed",
            "GET",
            "/secrets?maxresults=1",
            None,
        ),
        (
            "secrets_user_set_secret_denied",
            "PUT",
            "/secrets/denied-write",
            Some(json!({"value": "x"})),
        ),
        (
            "secrets_user_delete_secret_denied",
            "DELETE",
            "/secrets/denied-delete",
            None,
        ),
        (
            "secrets_user_list_deleted_secrets_denied",
            "GET",
            "/deletedsecrets?maxresults=1",
            None,
        ),
        (
            "secrets_user_list_keys_denied",
            "GET",
            "/keys?maxresults=1",
            None,
        ),
        (
            "secrets_user_create_key_denied",
            "POST",
            "/keys/denied-key/create",
            Some(json!({"kty": "EC"})),
        ),
        (
            "secrets_user_list_certificates_denied",
            "GET",
            "/certificates?maxresults=1",
            None,
        ),
    ];
    for (step, method, path, body) in steps {
        cassette.check(step, &harness.send(method, path, body));
    }
    let reply = harness.send("GET", "/secrets/seeded", None);
    assert_eq!(reply.status, 200, "Secrets User reads values");

    // Denied requests change nothing.
    as_role(&mut harness, "Key Vault Administrator");
    for path in ["/secrets/denied-write", "/keys/denied-key"] {
        assert_eq!(harness.send("GET", path, None).status, 404, "{path}");
    }
    cassette.finish();
}

#[test]
fn rbac_roles_matrix() {
    let cassette = Cassette::load("rbac-roles-matrix");
    let mut harness = rbac_harness();

    as_role(&mut harness, "Key Vault Secrets Officer");
    cassette.check(
        "secrets_officer_set_secret_allowed",
        &harness.send("PUT", "/secrets/rbac-so-sec", Some(json!({"value": "v"}))),
    );
    cassette.check(
        "secrets_officer_delete_secret_allowed",
        &harness.send("DELETE", "/secrets/rbac-so-sec", None),
    );
    cassette.check(
        "secrets_officer_purge_secret_allowed",
        &harness.send("DELETE", "/deletedsecrets/rbac-so-sec", None),
    );
    cassette.check(
        "secrets_officer_list_keys_denied",
        &harness.send("GET", "/keys?maxresults=1", None),
    );

    as_role(&mut harness, "Key Vault Crypto Officer");
    let created = harness.send(
        "POST",
        "/keys/rbac-co-key/create",
        Some(json!({"kty": "EC", "crv": "P-256"})),
    );
    cassette.check("crypto_officer_create_key_allowed", &created);
    let sign = harness.send(
        "POST",
        &format!("/keys/rbac-co-key/{}/sign", created.version()),
        Some(json!({"alg": "ES256", "value": Base64Url::new(vec![1; 32]).encode()})),
    );
    cassette.check("crypto_officer_sign_allowed", &sign);
    cassette.check(
        "crypto_officer_delete_key_allowed",
        &harness.send("DELETE", "/keys/rbac-co-key", None),
    );
    cassette.check(
        "crypto_officer_purge_key_allowed",
        &harness.send("DELETE", "/deletedkeys/rbac-co-key", None),
    );
    cassette.check(
        "crypto_officer_list_secrets_denied",
        &harness.send("GET", "/secrets?maxresults=1", None),
    );

    as_role(&mut harness, "Key Vault Certificates Officer");
    let policy = json!({"policy": {
        "key_props": {"exportable": true, "kty": "RSA", "key_size": 2048, "reuse_key": false},
        "secret_props": {"contentType": "application/x-pkcs12"},
        "x509_props": {"subject": "CN=rbac-cf.synthetic.local", "validity_months": 12},
        "issuer": {"name": "Self"}
    }});
    cassette.check(
        "certificates_officer_create_cert_allowed",
        &harness.send("POST", "/certificates/rbac-cf-cert/create", Some(policy)),
    );
    cassette.check(
        "certificates_officer_delete_cert_allowed",
        &harness.send("DELETE", "/certificates/rbac-cf-cert", None),
    );
    cassette.check(
        "certificates_officer_purge_cert_allowed",
        &harness.send("DELETE", "/deletedcertificates/rbac-cf-cert", None),
    );
    cassette.check(
        "certificates_officer_list_secrets_denied",
        &harness.send("GET", "/secrets?maxresults=1", None),
    );

    as_role(&mut harness, "Key Vault Crypto User");
    cassette.check(
        "crypto_user_list_keys_allowed",
        &harness.send("GET", "/keys?maxresults=1", None),
    );
    cassette.check(
        "crypto_user_create_key_denied",
        &harness.send("POST", "/keys/cu-denied/create", Some(json!({"kty": "EC"}))),
    );
    cassette.check(
        "crypto_user_delete_key_denied",
        &harness.send("DELETE", "/keys/cu-denied", None),
    );
    cassette.check(
        "crypto_user_list_secrets_denied",
        &harness.send("GET", "/secrets?maxresults=1", None),
    );

    as_role(&mut harness, "Key Vault Administrator");
    let reply = harness.send("GET", "/keys/cu-denied", None);
    assert_eq!(reply.status, 404, "a denied create writes nothing");
    cassette.finish();
}

#[test]
fn seeded_role_assignments_apply_to_the_token_object_id() {
    let mut harness = rbac_harness();
    harness.authorization = Some(bearer(&json!({"oid": "seeded-oid"})));
    assert_eq!(harness.send("GET", "/secrets", None).status, 403);
    let panicking = std::iter::from_fn(|| -> Option<azcipher_server::KeyVaultRole> {
        panic!("while listing roles")
    });
    let service = &harness.service;
    assert!(
        std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            service.assign_roles("seeded-oid", panicking)
        }))
        .is_err()
    );
    harness
        .service
        .assign_roles("seeded-oid", [azcipher_server::KeyVaultRole::SecretsUser])
        .unwrap();
    assert_eq!(harness.send("GET", "/secrets", None).status, 200);
    let denied = harness.send("PUT", "/secrets/x", Some(json!({"value": "v"})));
    assert_eq!(
        denied.body["error"]["innererror"]["code"],
        "ForbiddenByRbac"
    );
}
