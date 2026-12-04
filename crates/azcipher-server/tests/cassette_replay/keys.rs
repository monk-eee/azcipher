//! `keys-lifecycle`, `keys-crypto-ops`, `keys-edge-cases`, `keys-rsa-import-and-paging`, and
//! `keys-soft-delete-backup-and-sku`.

use crate::support::*;
use azcipher_crypto::VaultKey;
use azcipher_server::{ServiceConfig, VaultSku};
use azcipher_wire::{Base64Url, KeyCreateParameters};
use serde_json::{Value, json};

fn encode(bytes: &[u8]) -> String {
    Base64Url::new(bytes.to_vec()).encode()
}

/// A synthetic private JWK to import, without `key_ops` so the import defaults apply.
fn private_jwk(kty: &str, crv: Option<&str>) -> Value {
    let params = KeyCreateParameters {
        kty: kty.to_owned(),
        key_size: None,
        public_exponent: None,
        key_ops: None,
        attributes: None,
        tags: None,
        crv: crv.map(str::to_owned),
    };
    let key = VaultKey::generate(&params, azcipher_crypto::VaultSku::Premium).unwrap();
    let mut jwk = serde_json::to_value(key.private_jwk(Vec::new()).unwrap()).unwrap();
    jwk.as_object_mut().unwrap().remove("key_ops");
    jwk
}

fn ec_jwk(private: bool) -> Value {
    let mut jwk = private_jwk("EC", Some("P-256"));
    if !private {
        jwk.as_object_mut().unwrap().remove("d");
    }
    jwk
}

fn create(harness: &Harness, name: &str, body: Value) -> Reply {
    let reply = harness.send("POST", &format!("/keys/{name}/create"), Some(body));
    assert_eq!(reply.status, 200, "{name}: {}", reply.body);
    reply
}

/// Signs a fixed digest, verifies it, and verifies a tampered copy.
fn sign_verify(
    harness: &Harness,
    key: &str,
    alg: &str,
    digest_len: usize,
) -> (Reply, Reply, Reply) {
    let digest = encode(&vec![0x5a; digest_len]);
    let sign = harness.send(
        "POST",
        &format!("{key}/sign"),
        Some(json!({"alg": alg, "value": digest})),
    );
    let signature = sign.str("/value").to_owned();
    let verify = harness.send(
        "POST",
        &format!("{key}/verify"),
        Some(json!({"alg": alg, "digest": digest, "value": signature})),
    );
    let mut tampered = b64url(&signature);
    tampered[0] ^= 0x01;
    let tamper = harness.send(
        "POST",
        &format!("{key}/verify"),
        Some(json!({"alg": alg, "digest": digest, "value": encode(&tampered)})),
    );
    (sign, verify, tamper)
}

/// A composite `sign+verify` step: nondeterministic signatures are checked by length and by
/// verifying them with the key, never byte-for-byte.
fn check_sign_verify(cassette: &Cassette, step: &str, harness: &Harness, key: &str) {
    let expected = cassette.asserted(step);
    let alg = expected["body"]["alg"].as_str().unwrap();
    let digest_len = match &alg[2..] {
        "256" | "256K" => 32,
        "384" => 48,
        _ => 64,
    };
    let (sign, verify, tamper) = sign_verify(harness, key, alg, digest_len);
    assert_eq!(
        u64::from(sign.status),
        expected["status"].as_u64().unwrap(),
        "{step}"
    );
    assert_eq!(
        u64::from(verify.status),
        expected["verify_status"].as_u64().unwrap(),
        "{step}"
    );
    let body = &expected["body"];
    let signature = b64url(sign.str("/value"));
    assert_eq!(
        signature.len() as u64,
        body["signature_bytes"].as_u64().unwrap(),
        "{step}"
    );
    assert_eq!(verify.body["value"], body["verified"], "{step}");
    assert_eq!(tamper.body["value"], json!(false), "{step}: tampered");
    if let Some(keys) = body.get("sign_keys") {
        assert_eq!(sorted_keys(&sign.body), strings(keys), "{step}");
        assert_eq!(
            sorted_keys(&verify.body),
            strings(&body["verify_keys"]),
            "{step}"
        );
    }
    assert!(normalize(sign.str("/kid")).starts_with("https://vault.example/keys/"));
}

/// A composite `encrypt+decrypt` or `wrapkey+unwrapkey` step.
fn check_round_trip(
    cassette: &Cassette,
    step: &str,
    harness: &Harness,
    key: &str,
    ops: (&str, &str),
) {
    let expected = cassette.asserted(step);
    let body = &expected["body"];
    let alg = body["alg"].as_str().unwrap();
    let plaintext = encode(b"synthetic-plaintext-32-bytes!!!!");
    let sealed = harness.send(
        "POST",
        &format!("{key}/{}", ops.0),
        Some(json!({"alg": alg, "value": plaintext})),
    );
    assert_eq!(
        u64::from(sealed.status),
        expected["status"].as_u64().unwrap(),
        "{step}"
    );
    let length = body
        .get("ciphertext_bytes")
        .or_else(|| body.get("wrapped_bytes"))
        .unwrap();
    assert_eq!(
        b64url(sealed.str("/value")).len() as u64,
        length.as_u64().unwrap(),
        "{step}"
    );
    let opened = harness.send(
        "POST",
        &format!("{key}/{}", ops.1),
        Some(json!({"alg": alg, "value": sealed.str("/value")})),
    );
    let status = expected
        .get("decrypt_status")
        .or_else(|| expected.get("unwrap_status"))
        .unwrap();
    assert_eq!(u64::from(opened.status), status.as_u64().unwrap(), "{step}");
    assert_eq!(
        (opened.str("/value") == plaintext),
        body["roundtrip_matches"].as_bool().unwrap(),
        "{step}"
    );
}

#[test]
fn keys_lifecycle() {
    let cassette = Cassette::load("keys-lifecycle");
    let harness = Harness::new();
    let exp = harness.now_seconds() + 365 * DAY;
    let creates = [
        (
            "create_rec_rsa_2048",
            "rec-rsa-2048",
            json!({"kty": "RSA", "key_size": 2048, "attributes": {"exp": exp}}),
        ),
        (
            "create_rec_rsa_3072",
            "rec-rsa-3072",
            json!({"kty": "RSA", "key_size": 3072}),
        ),
        (
            "create_rec_rsahsm_2048",
            "rec-rsahsm-2048",
            json!({"kty": "RSA-HSM", "key_size": 2048}),
        ),
        (
            "create_rec_ec_p256",
            "rec-ec-p256",
            json!({"kty": "EC", "crv": "P-256"}),
        ),
        (
            "create_rec_ec_p384",
            "rec-ec-p384",
            json!({"kty": "EC", "crv": "P-384"}),
        ),
        (
            "create_rec_ec_p521",
            "rec-ec-p521",
            json!({"kty": "EC", "crv": "P-521"}),
        ),
        (
            "create_rec_ec_p256k",
            "rec-ec-p256k",
            json!({"kty": "EC", "crv": "P-256K"}),
        ),
        (
            "create_rec_echsm_p256",
            "rec-echsm-p256",
            json!({"kty": "EC-HSM", "crv": "P-256"}),
        ),
    ];
    let mut rsa_version = String::new();
    for (step, name, body) in creates {
        let reply = create(&harness, name, body);
        cassette.check(step, &reply);
        if name == "rec-rsa-2048" {
            rsa_version = reply.version();
        }
    }
    let imported = harness.send(
        "PUT",
        "/keys/rec-ec-imported",
        Some(json!({"key": ec_jwk(true)})),
    );
    cassette.check("import_ec_key", &imported);

    cassette.check(
        "get_key_latest",
        &harness.send("GET", "/keys/rec-rsa-2048", None),
    );
    let explicit = format!("/keys/rec-rsa-2048/{rsa_version}");
    cassette.check("get_key_version", &harness.send("GET", &explicit, None));
    let rsa_3072 = harness.send("GET", "/keys/rec-rsa-3072", None).version();
    let update = json!({"key_ops": ["verify"], "tags": {"role": "verify-only"}});
    cassette.check(
        "update_key_ops_and_tags",
        &harness.send(
            "PATCH",
            &format!("/keys/rec-rsa-3072/{rsa_3072}"),
            Some(update),
        ),
    );
    cassette.check(
        "list_keys_page_1",
        &harness.send("GET", "/keys?maxresults=2", None),
    );

    let rotated = harness.send("POST", "/keys/rec-rsa-2048/rotate", None);
    cassette.check("rotate_key", &rotated);
    assert_ne!(rotated.version(), rsa_version, "version_changed");
    cassette.check(
        "list_key_versions_page_1",
        &harness.send("GET", "/keys/rec-rsa-2048/versions?maxresults=1", None),
    );
    cassette.check(
        "get_default_rotation_policy",
        &harness.send("GET", "/keys/rec-rsa-2048/rotationpolicy", None),
    );
    let policy = json!({
        "lifetimeActions": [
            {"trigger": {"timeBeforeExpiry": "P30D"}, "action": {"type": "Notify"}},
            {"trigger": {"timeAfterCreate": "P90D"}, "action": {"type": "Rotate"}}
        ],
        "attributes": {"expiryTime": "P180D"}
    });
    cassette.check(
        "update_rotation_policy",
        &harness.send("PUT", "/keys/rec-rsa-2048/rotationpolicy", Some(policy)),
    );
    let rotated_again = harness.send("POST", "/keys/rec-rsa-2048/rotate", None);
    assert_eq!(
        rotated_again.body["attributes"]["exp"].as_i64(),
        Some(harness.now_seconds() + 180 * DAY),
        "rotation follows expiryTime"
    );
    let release = format!("/keys/rec-rsa-2048/{}/release", rotated.version());
    cassette.check(
        "release_non_exportable_key",
        &harness.send(
            "POST",
            &release,
            Some(json!({"target": "synthetic-attestation-token"})),
        ),
    );
    cassette.check(
        "get_missing_key",
        &harness.send("GET", "/keys/does-not-exist-999", None),
    );
    cassette.finish();
}

#[test]
fn keys_crypto_ops() {
    let cassette = Cassette::load("keys-crypto-ops");
    let harness = Harness::new();
    let mut keys = std::collections::BTreeMap::new();
    for (name, body) in [
        ("rec-rsa-2048", json!({"kty": "RSA", "key_size": 2048})),
        ("rec-rsa-3072", json!({"kty": "RSA", "key_size": 3072})),
        ("rec-ec-p256", json!({"kty": "EC", "crv": "P-256"})),
        ("rec-ec-p384", json!({"kty": "EC", "crv": "P-384"})),
        ("rec-ec-p521", json!({"kty": "EC", "crv": "P-521"})),
        ("rec-ec-p256k", json!({"kty": "EC", "crv": "P-256K"})),
    ] {
        let version = create(&harness, name, body).version();
        keys.insert(name, format!("/keys/{name}/{version}"));
    }
    for (step, key) in [
        ("sign_verify_rs256", "rec-rsa-2048"),
        ("sign_verify_rs384", "rec-rsa-2048"),
        ("sign_verify_rs512", "rec-rsa-2048"),
        ("sign_verify_ps256", "rec-rsa-2048"),
        ("sign_verify_ps384", "rec-rsa-2048"),
        ("sign_verify_ps512", "rec-rsa-2048"),
        ("sign_verify_es256", "rec-ec-p256"),
        ("sign_verify_es384", "rec-ec-p384"),
        ("sign_verify_es512", "rec-ec-p521"),
        ("sign_verify_es256k", "rec-ec-p256k"),
    ] {
        check_sign_verify(&cassette, step, &harness, &keys[key]);
    }
    let (_, _, tampered) = sign_verify(&harness, &keys["rec-ec-p256"], "ES256", 32);
    cassette.check("verify_tampered_es256", &tampered);
    for (step, ops) in [
        ("encrypt_decrypt_rsa_oaep", ("encrypt", "decrypt")),
        ("wrap_unwrap_rsa_oaep", ("wrapkey", "unwrapkey")),
        ("encrypt_decrypt_rsa_oaep_256", ("encrypt", "decrypt")),
        ("wrap_unwrap_rsa_oaep_256", ("wrapkey", "unwrapkey")),
        ("encrypt_decrypt_rsa1_5", ("encrypt", "decrypt")),
        ("wrap_unwrap_rsa1_5", ("wrapkey", "unwrapkey")),
    ] {
        check_round_trip(&cassette, step, &harness, &keys["rec-rsa-2048"], ops);
    }

    let rsa_3072 = &keys["rec-rsa-3072"];
    harness.send("PATCH", rsa_3072, Some(json!({"key_ops": ["verify"]})));
    let digest = encode(&[1; 32]);
    cassette.check(
        "sign_disallowed_by_key_ops",
        &harness.send(
            "POST",
            &format!("{rsa_3072}/sign"),
            Some(json!({"alg": "RS256", "value": digest})),
        ),
    );
    harness.send(
        "PATCH",
        rsa_3072,
        Some(json!({"attributes": {"enabled": false}})),
    );
    let verify = json!({"alg": "RS256", "digest": digest, "value": encode(&[0; 384])});
    cassette.check(
        "verify_disabled_key",
        &harness.send("POST", &format!("{rsa_3072}/verify"), Some(verify)),
    );

    for (step, count) in [
        ("rng_count_1", 1),
        ("rng_count_32", 32),
        ("rng_count_128", 128),
        ("rng_count_0", 0),
        ("rng_count_129", 129),
    ] {
        let reply = harness.send("POST", "/rng", Some(json!({"count": count})));
        let expected = cassette.check(step, &reply);
        assert_eq!(
            reply.raw.len() as u64,
            expected["length"].as_u64().unwrap(),
            "{step}: length"
        );
    }
    cassette.finish();
}

#[test]
fn keys_edge_cases() {
    let cassette = Cassette::load("keys-edge-cases");
    let harness = Harness::new();
    let now = harness.now_seconds();
    let rsa = create(
        &harness,
        "edge-rsa-4096",
        json!({"kty": "RSA", "key_size": 4096}),
    );
    cassette.check("create_rsa_4096", &rsa);
    let rsa_key = format!("/keys/edge-rsa-4096/{}", rsa.version());
    check_sign_verify(&cassette, "rsa_4096_sign_verify_rs512", &harness, &rsa_key);
    check_sign_verify(&cassette, "rsa_4096_sign_verify_ps512", &harness, &rsa_key);

    let expired = create(
        &harness,
        "edge-key-expired",
        json!({"kty": "EC", "attributes": {"exp": now - DAY}}),
    );
    cassette.check("create_expired_key", &expired);
    cassette.check(
        "get_expired_key",
        &harness.send("GET", "/keys/edge-key-expired", None),
    );
    let digest = encode(&[3; 32]);
    let sign = |key: &str, alg: &str, value: &str| {
        harness.send(
            "POST",
            &format!("{key}/sign"),
            Some(json!({"alg": alg, "value": value})),
        )
    };
    let expired_key = format!("/keys/edge-key-expired/{}", expired.version());
    cassette.check(
        "sign_with_expired_key",
        &sign(&expired_key, "ES256", &digest),
    );
    let future = create(
        &harness,
        "edge-key-nbf-future",
        json!({"kty": "EC", "attributes": {"nbf": now + DAY}}),
    );
    cassette.check("create_future_nbf_key", &future);
    let future_key = format!("/keys/edge-key-nbf-future/{}", future.version());
    cassette.check(
        "sign_with_future_nbf_key",
        &sign(&future_key, "ES256", &digest),
    );

    for (step, name, body) in [
        (
            "create_rsa_1024_rejected",
            "create-rsa-1024-rejected",
            json!({"kty": "RSA", "key_size": 1024}),
        ),
        (
            "create_rsa_1536_rejected",
            "create-rsa-1536-rejected",
            json!({"kty": "RSA", "key_size": 1536}),
        ),
        (
            "create_ec_invalid_curve",
            "create-ec-invalid-curve",
            json!({"kty": "EC", "crv": "P-192"}),
        ),
        (
            "create_key_invalid_ops",
            "create-key-invalid-ops",
            json!({"kty": "EC", "key_ops": ["sign", "launch"]}),
        ),
    ] {
        cassette.check(
            step,
            &harness.send("POST", &format!("/keys/{name}/create"), Some(body)),
        );
    }
    cassette.check(
        "import_jwk_missing_private_d",
        &harness.send(
            "PUT",
            "/keys/edge-bad-import",
            Some(json!({"key": ec_jwk(false)})),
        ),
    );

    let ec = create(&harness, "edge-ec-ok", json!({"kty": "EC", "crv": "P-256"}));
    let ec_key = format!("/keys/edge-ec-ok/{}", ec.version());
    cassette.check(
        "sign_wrong_digest_len_rs256",
        &sign(&rsa_key, "RS256", &encode(&[1; 16])),
    );
    cassette.check(
        "sign_wrong_digest_len_es256",
        &sign(&ec_key, "ES256", &encode(&[1; 48])),
    );
    cassette.check("sign_es256_on_rsa_key", &sign(&rsa_key, "ES256", &digest));
    cassette.check("sign_rs256_on_ec_key", &sign(&ec_key, "RS256", &digest));
    let encrypt = |key: &str, value: Vec<u8>| {
        harness.send(
            "POST",
            &format!("{key}/encrypt"),
            Some(json!({"alg": "RSA-OAEP", "value": encode(&value)})),
        )
    };
    cassette.check("encrypt_rsa_oaep_on_ec_key", &encrypt(&ec_key, vec![1; 16]));
    cassette.check("sign_unknown_alg_hs256", &sign(&rsa_key, "HS256", &digest));
    let corrupt = json!({"alg": "RSA-OAEP", "value": encode(&[7; 512])});
    cassette.check(
        "decrypt_corrupt_ciphertext",
        &harness.send("POST", &format!("{rsa_key}/decrypt"), Some(corrupt)),
    );
    cassette.check(
        "encrypt_oversized_plaintext",
        &encrypt(&rsa_key, vec![1; 600]),
    );

    for (step, trigger) in [
        ("rotation_policy_too_short", "P1D"),
        ("rotation_policy_bad_duration", "not-iso"),
    ] {
        let body = json!({"lifetimeActions": [{"trigger": {"timeAfterCreate": trigger}, "action": {"type": "Rotate"}}]});
        cassette.check(
            step,
            &harness.send("PUT", "/keys/edge-ec-ok/rotationpolicy", Some(body)),
        );
    }
    cassette.check(
        "list_keys_maxresults_0",
        &harness.send("GET", "/keys?maxresults=0", None),
    );
    cassette.check(
        "delete_missing_key",
        &harness.send("DELETE", "/keys/missing-key", None),
    );
    cassette.check(
        "backup_missing_key",
        &harness.send("POST", "/keys/missing-key/backup", None),
    );
    cassette.check(
        "restore_key_corrupt_blob",
        &harness.send(
            "POST",
            "/keys/restore",
            Some(json!({"value": "bm90LWEtdmFsaWQtYmFja3Vw"})),
        ),
    );
    for (step, version) in [
        ("get_key_schema_v_7_4", "7.4"),
        ("get_key_schema_v_7_5", "7.5"),
        ("get_key_schema_v_7_6", "7.6"),
        ("get_key_schema_v_2025_07_01", "2025-07-01"),
    ] {
        let path = format!("/keys/edge-rsa-4096?api-version={version}");
        cassette.check(step, &harness.send("GET", &path, None));
    }
    cassette.finish();
}

#[test]
fn keys_rsa_import_and_paging() {
    let cassette = Cassette::load("keys-rsa-import-and-paging");
    let harness = Harness::new();
    let imported = harness.send(
        "PUT",
        "/keys/w3-rsa-import",
        Some(json!({"key": private_jwk("RSA", None)})),
    );
    cassette.check("import_rsa_2048_jwk", &imported);
    let key = format!("/keys/w3-rsa-import/{}", imported.version());
    check_sign_verify(&cassette, "imported_rsa_sign_verify_rs256", &harness, &key);

    for name in ["w3-ec-a", "w3-ec-b"] {
        create(&harness, name, json!({"kty": "EC"}));
    }
    let page_1 = harness.send("GET", "/keys?maxresults=1", None);
    cassette.check("w3_list_keys_page_1", &page_1);
    let next = page_1.str("/nextLink").replace(BASE, "");
    cassette.check("w3_list_keys_page_2", &harness.send("GET", &next, None));
    for (step, query) in [
        ("list_keys_maxresults_26", "maxresults=26"),
        ("list_keys_maxresults_alpha", "maxresults=abc"),
        (
            "list_keys_invalid_skiptoken",
            "$skiptoken=not-a-valid-token",
        ),
    ] {
        cassette.check(step, &harness.send("GET", &format!("/keys?{query}"), None));
    }
    let backup = harness.send("POST", "/keys/w3-rsa-import/backup", None);
    // The recorded message quotes the full Azure object URL; the store knows only the path.
    cassette.check_status_and_shape(
        "restore_key_conflict_active",
        &harness.send(
            "POST",
            "/keys/restore",
            Some(json!({"value": backup.str("/value")})),
        ),
    );
    cassette.finish();
}

#[test]
fn keys_soft_delete_backup_and_sku() {
    let cassette = Cassette::load("keys-soft-delete-backup-and-sku");
    let harness = Harness::new();
    let created = create(
        &harness,
        "rec-ec-p256",
        json!({"kty": "EC", "crv": "P-256"}),
    );
    let backup = harness.send("POST", "/keys/rec-ec-p256/backup", None);
    cassette.check("backup_key", &backup);
    cassette.check(
        "delete_key",
        &harness.send("DELETE", "/keys/rec-ec-p256", None),
    );
    cassette.check(
        "get_deleted_key",
        &harness.send("GET", "/deletedkeys/rec-ec-p256", None),
    );
    cassette.check(
        "create_key_conflict_while_deleted",
        &harness.send(
            "POST",
            "/keys/rec-ec-p256/create",
            Some(json!({"kty": "EC"})),
        ),
    );
    cassette.check(
        "list_deleted_keys",
        &harness.send("GET", "/deletedkeys?maxresults=5", None),
    );
    let recovered = harness.send("POST", "/deletedkeys/rec-ec-p256/recover", None);
    cassette.check("recover_deleted_key", &recovered);
    assert_eq!(recovered.body["key"], created.body["key"]);

    harness.send("DELETE", "/keys/rec-ec-p256", None);
    cassette.check(
        "purge_deleted_key",
        &harness.send("DELETE", "/deletedkeys/rec-ec-p256", None),
    );
    let restored = harness.send(
        "POST",
        "/keys/restore",
        Some(json!({"value": backup.str("/value")})),
    );
    cassette.check("restore_key", &restored);
    assert_eq!(restored.body["key"], created.body["key"]);
    let digest = encode(&[9; 32]);
    let signature = harness.send(
        "POST",
        &format!("/keys/rec-ec-p256/{}/sign", restored.version()),
        Some(json!({"alg": "ES256", "value": digest})),
    );
    assert_eq!(
        signature.status, 200,
        "restored private material still signs"
    );

    let standard = Harness::with(ServiceConfig {
        sku: VaultSku::Standard,
        ..ServiceConfig::default()
    });
    for (step, name, kty) in [
        (
            "standard_sku_reject_rsa_hsm",
            "std-reject-rsa-hsm",
            "RSA-HSM",
        ),
        ("standard_sku_reject_ec_hsm", "std-reject-ec-hsm", "EC-HSM"),
    ] {
        let path = format!("/keys/{name}/create");
        cassette.check(
            step,
            &standard.send("POST", &path, Some(json!({"kty": kty}))),
        );
    }
    for (step, name, kty) in [
        ("reject_unsupported_kty_oct", "unsupported-oct", "oct"),
        ("reject_unsupported_kty_okp", "unsupported-okp", "OKP"),
    ] {
        let path = format!("/keys/{name}/create");
        cassette.check(
            step,
            &harness.send("POST", &path, Some(json!({"kty": kty}))),
        );
    }
    cassette.finish();
}
