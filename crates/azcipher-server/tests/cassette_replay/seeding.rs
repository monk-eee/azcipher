//! `azcipher.toml` seeding ([ADR-0010]): create-only, whole-file validation, no overwrite.
//!
//! [ADR-0010]: https://github.com/monk-eee/azcipher/blob/main/docs/adr.d/0010-seeding-fault-injection-and-sdk-matrix.md

use crate::support::*;
use azcipher_server::{ApplyReport as SeedReport, AuthzMode, Seed, ServiceConfig, VaultSku};
use serde_json::json;

const SEED: &str = r#"
[vault]
name = "default"
sku = "premium"

[[secrets]]
name = "db-password"
value = "local-only-not-a-real-password"
content_type = "text/plain"
tags = { env = "test" }

[[keys]]
name = "cmk"
kty = "RSA"
size = 3072
ops = ["wrapKey", "unwrapKey"]

[[certificates]]
name = "api-tls"
subject = "CN=api.local"
san_dns = ["api.local"]
validity_months = 12

[[rbac]]
oid = "00000000-0000-0000-0000-000000000001"
roles = ["Key Vault Secrets User"]
"#;

fn admin(harness: &mut Harness) {
    harness.authorization = Some(bearer(&json!({"roles": ["Key Vault Administrator"]})));
}

fn apply(harness: &Harness, text: &str) -> Result<SeedReport, String> {
    let seed = Seed::parse(text).map_err(|e| e.to_string())?;
    block_on(harness.service.apply_seed(&seed, harness.now())).map_err(|e| e.to_string())
}

fn count(created: usize, unchanged: usize, skipped: usize) -> SeedReport {
    SeedReport {
        created,
        unchanged,
        skipped,
    }
}

fn versions(harness: &Harness, path: &str) -> usize {
    harness.send("GET", path, None).body["value"]
        .as_array()
        .unwrap()
        .len()
}

/// Version IDs, public key material, certificate bytes, and family links.
fn snapshot(harness: &Harness) -> Vec<String> {
    let secret = harness.send("GET", "/secrets/db-password", None);
    let key = harness.send("GET", "/keys/cmk", None);
    let certificate = harness.send("GET", "/certificates/api-tls", None);
    vec![
        secret.version(),
        secret.str("/value").to_owned(),
        key.version(),
        key.str("/key/n").to_owned(),
        certificate.version(),
        certificate.str("/cer").to_owned(),
        certificate.str("/kid").to_owned(),
        certificate.str("/sid").to_owned(),
    ]
}

#[test]
fn the_specification_seed_creates_once_and_replays_as_unchanged() {
    let mut harness = Harness::with(ServiceConfig {
        authz: AuthzMode::Roles,
        ..ServiceConfig::default()
    });
    admin(&mut harness);
    assert_eq!(apply(&harness, SEED), Ok(count(4, 0, 0)));
    let before = snapshot(&harness);
    assert!(before[6].ends_with(&format!("/keys/api-tls/{}", before[4])));
    assert!(before[7].ends_with(&format!("/secrets/api-tls/{}", before[4])));
    harness.advance_secs(60);
    assert_eq!(apply(&harness, SEED), Ok(count(0, 4, 0)));
    assert_eq!(
        snapshot(&harness),
        before,
        "replay never rotates or reissues"
    );
    for path in [
        "/secrets/db-password/versions",
        "/keys/cmk/versions",
        "/certificates/api-tls/versions",
    ] {
        assert_eq!(versions(&harness, path), 1, "{path}");
    }
    let key = harness.send("GET", "/keys/cmk", None);
    assert_eq!(key.body["key"]["key_ops"], json!(["wrapKey", "unwrapKey"]));
    assert_eq!(key.body["attributes"]["key_size"], json!(3072));

    harness.authorization = Some(bearer(
        &json!({"oid": "00000000-0000-0000-0000-000000000001"}),
    ));
    let secret = harness.send("GET", "/secrets/db-password", None);
    assert_eq!(secret.status, 200, "[[rbac]] grants Secrets User");
    assert_eq!(harness.send("GET", "/keys", None).status, 403);
}

#[test]
fn changed_entries_never_overwrite_existing_state() {
    let mut harness = Harness::new();
    admin(&mut harness);
    assert_eq!(
        apply(&harness, SEED),
        Ok(count(3, 0, 1)),
        "rbac is skipped with roles off"
    );
    let before = snapshot(&harness);
    let changed = SEED
        .replace("local-only-not-a-real-password", "a-different-local-value")
        .replace(r#"ops = ["wrapKey", "unwrapKey"]"#, r#"ops = ["wrapKey"]"#)
        .replace("CN=api.local", "CN=other.local");
    assert_eq!(apply(&harness, &changed), Ok(count(0, 3, 1)));
    assert_eq!(snapshot(&harness), before);
}

#[test]
fn invalid_or_conflicting_seeds_write_nothing() {
    let unsku = SEED.replace("sku = \"premium\"", "sku = \"standard\"");
    let cases = [
        (
            VaultSku::Premium,
            SEED.replace("size = 3072", "size = 1024"),
            "[[keys]][0].size",
        ),
        (
            VaultSku::Standard,
            unsku.replace("kty = \"RSA\"", "kty = \"RSA-HSM\""),
            "[[keys]][0].kty",
        ),
        (VaultSku::Standard, SEED.to_owned(), "[vault].sku"),
        (
            VaultSku::Premium,
            SEED.replace("CN=api.local", "CN=a+b"),
            "[[certificates]][0]",
        ),
        (
            VaultSku::Premium,
            SEED.replace("name = \"default\"", "name = \"team-z\""),
            "[vault].name",
        ),
    ];
    for (sku, text, field) in cases {
        let mut harness = Harness::with(ServiceConfig {
            sku,
            ..ServiceConfig::default()
        });
        admin(&mut harness);
        let message = apply(&harness, &text).unwrap_err();
        assert!(message.starts_with(field), "{field}: {message}");
        assert!(
            !message.contains("local-only-not-a-real-password"),
            "{message}"
        );
        assert_eq!(
            harness.send("GET", "/secrets/db-password", None).status,
            404,
            "{field}"
        );
    }
}

#[test]
fn deleted_pending_and_certificate_owned_names_are_refused() {
    let mut harness = Harness::new();
    admin(&mut harness);
    harness.send("PUT", "/secrets/db-password", Some(json!({"value": "x"})));
    harness.send("DELETE", "/secrets/db-password", None);
    let message = apply(&harness, SEED).unwrap_err();
    assert!(
        message.starts_with("[[secrets]][0].name: name is deleted"),
        "{message}"
    );
    assert_eq!(
        harness.send("GET", "/keys/cmk", None).status,
        404,
        "nothing written"
    );

    let mut harness = Harness::new();
    admin(&mut harness);
    let unknown =
        json!({"policy": {"x509_props": {"subject": "CN=p"}, "issuer": {"name": "Unknown"}}});
    harness.send("POST", "/certificates/api-tls/create", Some(unknown));
    let message = apply(&harness, SEED).unwrap_err();
    assert!(
        message.starts_with("[[certificates]][0].name: name has a pending"),
        "{message}"
    );

    let mut harness = Harness::new();
    admin(&mut harness);
    let self_signed =
        json!({"policy": {"x509_props": {"subject": "CN=c"}, "issuer": {"name": "Self"}}});
    harness.send("POST", "/certificates/cmk/create", Some(self_signed));
    let message = apply(&harness, SEED).unwrap_err();
    assert!(
        message.starts_with("[[keys]][0].name: name is owned by a certificate"),
        "{message}"
    );
}

#[test]
fn a_mid_apply_store_failure_stops_at_its_index_and_a_corrected_restart_finishes() {
    let mut harness = Harness::new();
    admin(&mut harness);
    let two_secrets = SEED.replace(
        "[[keys]]",
        "[[secrets]]\nname = \"second\"\nvalue = \"synthetic\"\n\n[[keys]]",
    );
    harness.service.store().faults().fail_next_commit();
    let message = apply(&harness, &two_secrets).unwrap_err();
    assert!(message.starts_with("[[secrets]][0]:"), "{message}");
    assert!(
        message.contains("created 0, unchanged 0, skipped 0"),
        "{message}"
    );
    assert_eq!(
        harness.send("GET", "/secrets/second", None).status,
        404,
        "later entries absent"
    );
    assert_eq!(harness.send("GET", "/keys/cmk", None).status, 404);
    assert_eq!(apply(&harness, &two_secrets), Ok(count(4, 0, 1)));
}
