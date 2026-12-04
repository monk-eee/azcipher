//! Checks the wire crate against the sanitized live Azure Key Vault recordings in
//! `tests/contracts/cassettes/`. A new recorded field, code, or message shape fails here until
//! the wire types model it.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "fixture helpers in this test-only crate should fail loudly on malformed recordings"
)]

use azcipher_wire::{
    ApiVersionPolicy, Attributes, BackupBlob, CertificateBundle, CertificateItem,
    CertificateOperation, CertificatePolicy, Contacts, ContinuationToken, DeletedCertificateBundle,
    DeletedCertificateItem, DeletedKeyBundle, DeletedKeyItem, DeletedSecretBundle,
    DeletedSecretItem, Domain, ErrorCode, ErrorResponse, InnerErrorCode, IssuerBundle, IssuerItem,
    JsonWebKey, KeyBundle, KeyCurve, KeyItem, KeyOperation, KeyOperationResult, KeyRotationPolicy,
    KeyType, KeyVaultError, KeyVerifyResult, MaxResults, ObjectKind, ObjectName, Page, RsaKeySize,
    SecretBundle, SecretItem, SignatureAlgorithm,
};
use serde::Serialize;
use serde::de::DeserializeOwned;
use serde_json::{Map, Value, json};
use std::collections::BTreeSet;
use std::fs;
use std::path::Path;

/// Recorded messages are truncated to this many characters.
const SAMPLE_LIMIT: usize = 180;
const URL: &str = "https://127.0.0.1:10020/secrets/s/0123456789abcdef0123456789abcdef";

struct Exchange {
    file: String,
    step: String,
    status: u16,
    api_version: Option<String>,
    body: Value,
}

fn exchanges() -> Vec<Exchange> {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tests/contracts/cassettes");
    let mut files: Vec<_> = fs::read_dir(dir)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .filter(|path| path.extension().is_some_and(|ext| ext == "json"))
        .collect();
    files.sort();
    assert_eq!(files.len(), 17, "expected the 17 recorded cassettes");
    let mut all = Vec::new();
    for path in files {
        let cassette: Value = serde_json::from_str(&fs::read_to_string(&path).unwrap()).unwrap();
        for exchange in cassette["exchanges"].as_array().unwrap() {
            all.push(Exchange {
                file: path.file_name().unwrap().to_string_lossy().into_owned(),
                step: exchange["step"].as_str().unwrap().to_owned(),
                status: u16::try_from(exchange["status"].as_u64().unwrap()).unwrap(),
                api_version: exchange["api_version"].as_str().map(str::to_owned),
                body: exchange["body"].clone(),
            });
        }
    }
    all
}

fn step<'a>(all: &'a [Exchange], name: &str) -> &'a Exchange {
    let mut found = all.iter().filter(|exchange| exchange.step == name);
    let exchange = found
        .next()
        .unwrap_or_else(|| panic!("no recorded step {name}"));
    assert!(found.next().is_none(), "step {name} is recorded twice");
    exchange
}

fn strings(value: &Value) -> BTreeSet<String> {
    value
        .as_array()
        .unwrap()
        .iter()
        .map(|key| key.as_str().unwrap().to_owned())
        .collect()
}

fn keys(value: &Value) -> BTreeSet<String> {
    value.as_object().unwrap().keys().cloned().collect()
}

fn wire<T: Serialize>(value: T) -> String {
    serde_json::to_value(value)
        .unwrap()
        .as_str()
        .unwrap()
        .to_owned()
}

fn assert_recorded(exchange: &Exchange, error: &KeyVaultError) {
    let body = &exchange.body;
    let context = format!("{}::{}", exchange.file, exchange.step);
    assert_eq!(error.status(), exchange.status, "{context}");
    assert_eq!(wire(error.code()), body["code"], "{context}");
    assert_eq!(
        error.inner().map(wire),
        body["innererror_code"].as_str().map(str::to_owned),
        "{context}"
    );
    let sample = body["message_sample"].as_str().unwrap();
    if sample.chars().count() < SAMPLE_LIMIT {
        assert_eq!(error.message(), sample, "{context}");
    } else {
        assert!(
            error.message().starts_with(sample),
            "{context}: {:?} does not start with {sample:?}",
            error.message()
        );
    }
}

#[test]
fn every_recorded_error_code_has_its_recorded_status_and_envelope() {
    let mut seen = BTreeSet::new();
    for exchange in exchanges() {
        let body = &exchange.body;
        let Some(code) = body["code"].as_str() else {
            continue;
        };
        let context = format!("{}::{}", exchange.file, exchange.step);
        let code: ErrorCode = serde_json::from_value(json!(code)).expect(&context);
        assert_eq!(code.status(), exchange.status, "{context}");
        let mut error = json!({"code": code, "message": body["message_sample"]});
        if let Some(inner) = body["innererror_code"].as_str() {
            let inner: InnerErrorCode = serde_json::from_value(json!(inner)).expect(&context);
            error["innererror"] = json!({"code": inner});
        }
        let response: ErrorResponse = serde_json::from_value(json!({"error": error})).unwrap();
        let written = serde_json::to_value(&response).unwrap();
        assert_eq!(keys(&written), strings(&body["top_keys"]), "{context}");
        seen.insert(wire(code));
    }
    assert_eq!(seen.len(), 11, "every recorded top-level code: {seen:?}");
}

#[test]
fn api_version_admission_matches_the_recorded_responses() {
    let policy = ApiVersionPolicy::bundled().unwrap();
    let all = exchanges();
    let mut checked = 0;
    for exchange in all.iter().filter(|e| e.file == "auth-and-versions.json") {
        let admitted = policy.admit(Domain::Secrets, exchange.api_version.as_deref());
        if exchange.step.ends_with("api_version") {
            assert_recorded(exchange, &admitted.unwrap_err());
            checked += 1;
        } else if exchange.status == 200 {
            assert!(admitted.is_ok(), "{}", exchange.step);
            checked += 1;
        }
    }
    assert_eq!(checked, 7);
}

#[test]
fn constructed_errors_reproduce_the_recorded_responses() {
    use ObjectKind::{Certificate, Key, Secret};
    let all = exchanges();
    let cases: Vec<(&str, KeyVaultError)> = vec![
        ("unauthenticated_challenge", KeyVaultError::unauthorized()),
        ("malformed_json_body", KeyVaultError::invalid_property("")),
        (
            "set_secret_missing_value",
            KeyVaultError::invalid_property(""),
        ),
        ("set_secret_16_tags", KeyVaultError::invalid_property("")),
        (
            "create_key_invalid_ops",
            KeyVaultError::invalid_property(""),
        ),
        (
            "set_secret_nbf_gt_exp",
            KeyVaultError::invalid_property("attributes"),
        ),
        (
            "set_invalid_secret_name",
            "bad_name!".parse::<ObjectName>().unwrap_err(),
        ),
        (
            "list_secrets_maxresults_0",
            "0".parse::<MaxResults>().unwrap_err(),
        ),
        (
            "list_secrets_maxresults_26",
            "26".parse::<MaxResults>().unwrap_err(),
        ),
        (
            "list_secrets_maxresults_alpha",
            "abc".parse::<MaxResults>().unwrap_err(),
        ),
        (
            "list_keys_maxresults_0",
            "0".parse::<MaxResults>().unwrap_err(),
        ),
        (
            "list_keys_maxresults_26",
            "26".parse::<MaxResults>().unwrap_err(),
        ),
        (
            "list_keys_maxresults_alpha",
            "abc".parse::<MaxResults>().unwrap_err(),
        ),
        (
            "list_keys_invalid_skiptoken",
            "!".parse::<ContinuationToken>().unwrap_err(),
        ),
        (
            "list_certificates_maxresults_0",
            "0".parse::<MaxResults>().unwrap_err(),
        ),
        (
            "list_certificates_maxresults_26",
            "26".parse::<MaxResults>().unwrap_err(),
        ),
        (
            "list_certificates_maxresults_alpha",
            "abc".parse::<MaxResults>().unwrap_err(),
        ),
        (
            "list_certificates_invalid_skiptoken",
            "!".parse::<ContinuationToken>().unwrap_err(),
        ),
        (
            "list_secrets_invalid_skiptoken",
            "!".parse::<ContinuationToken>().unwrap_err(),
        ),
        (
            "get_missing_secret",
            KeyVaultError::not_found(Secret, "does-not-exist-999"),
        ),
        (
            "update_missing_secret",
            KeyVaultError::not_found(Secret, "missing-sec"),
        ),
        (
            "purge_missing_deleted_secret",
            KeyVaultError::not_found(Secret, "missing-sec"),
        ),
        (
            "get_purged_secret",
            KeyVaultError::not_found(Secret, "rec-sec-alpha"),
        ),
        (
            "get_missing_key",
            KeyVaultError::not_found(Key, "does-not-exist-999"),
        ),
        (
            "backup_missing_key",
            KeyVaultError::not_found(Key, "missing-key"),
        ),
        (
            "get_missing_certificate",
            KeyVaultError::not_found(Certificate, "missing-cert"),
        ),
        (
            "get_missing_cert_policy",
            KeyVaultError::not_found(Certificate, "missing-cert"),
        ),
        (
            "get_missing_cert_pending",
            KeyVaultError::pending_certificate_not_found("missing-cert"),
        ),
        ("get_contacts_empty", KeyVaultError::contacts_not_found()),
        ("get_missing_issuer", KeyVaultError::issuer_not_found()),
        (
            "set_secret_conflict_while_deleted",
            KeyVaultError::deleted_but_recoverable(Secret, "rec-sec-alpha"),
        ),
        (
            "create_key_conflict_while_deleted",
            KeyVaultError::deleted_but_recoverable(Key, "rec-ec-p256"),
        ),
        (
            "create_cert_conflict_while_deleted",
            KeyVaultError::deleted_but_recoverable(Certificate, "edge-cert-managed"),
        ),
        (
            "get_disabled_secret",
            KeyVaultError::disabled(Secret, "get"),
        ),
        (
            "verify_disabled_key",
            KeyVaultError::disabled(Key, "verify"),
        ),
        (
            "sign_disallowed_by_key_ops",
            KeyVaultError::key_operation_forbidden(KeyOperation::Sign),
        ),
        (
            "encrypt_rsa_oaep_on_ec_key",
            KeyVaultError::key_operation_forbidden(KeyOperation::Encrypt),
        ),
        (
            "sign_with_expired_key",
            KeyVaultError::key_expired(KeyOperation::Sign),
        ),
        (
            "sign_with_future_nbf_key",
            KeyVaultError::key_not_yet_valid(KeyOperation::Sign),
        ),
        (
            "standard_sku_reject_rsa_hsm",
            KeyVaultError::hardware_keys_not_supported(),
        ),
        (
            "standard_sku_reject_ec_hsm",
            KeyVaultError::hardware_keys_not_supported(),
        ),
        (
            "restore_key_corrupt_blob",
            KeyVaultError::malformed_backup_blob(),
        ),
        (
            "restore_secret_corrupt_blob",
            KeyVaultError::malformed_backup_blob(),
        ),
        (
            "create_rsa_1024_rejected",
            RsaKeySize::new(1024).unwrap_err(),
        ),
        (
            "create_rsa_1536_rejected",
            RsaKeySize::new(1536).unwrap_err(),
        ),
        (
            "create_ec_invalid_curve",
            "P-192".parse::<KeyCurve>().unwrap_err(),
        ),
        (
            "reject_unsupported_kty_oct",
            "oct".parse::<KeyType>().unwrap_err(),
        ),
        (
            "reject_unsupported_kty_okp",
            "OKP".parse::<KeyType>().unwrap_err(),
        ),
        (
            "sign_wrong_digest_len_rs256",
            SignatureAlgorithm::RS256
                .check_digest(&[0; 16])
                .unwrap_err(),
        ),
        (
            "sign_wrong_digest_len_es256",
            SignatureAlgorithm::ES256
                .check_digest(&[0; 48])
                .unwrap_err(),
        ),
    ];
    for (name, error) in &cases {
        assert_recorded(step(&all, name), error);
    }
}

fn round_trip<T: DeserializeOwned + Serialize>(value: Value) -> BTreeSet<String> {
    let typed: T =
        serde_json::from_value(value.clone()).unwrap_or_else(|error| panic!("{error}: {value}"));
    keys(&serde_json::to_value(typed).unwrap())
}

type RoundTrip = fn(Value) -> BTreeSet<String>;

/// The DTO for a recorded body kind. `error` bodies without a code are success bodies the
/// recorder classified by status-free heuristics, so they are resolved by their keys.
fn body_dto(kind: &str, top_keys: &BTreeSet<String>) -> RoundTrip {
    match kind {
        "secret_bundle" | "managed_secret" => round_trip::<SecretBundle>,
        "secret_item" => round_trip::<SecretItem>,
        "deleted_secret" => round_trip::<DeletedSecretBundle>,
        "key_bundle" | "managed_key" => round_trip::<KeyBundle>,
        "deleted_key" => round_trip::<DeletedKeyBundle>,
        "rotation_policy" => round_trip::<KeyRotationPolicy>,
        "backup" => round_trip::<BackupBlob>,
        "cert_bundle" => round_trip::<CertificateBundle>,
        "deleted_cert" => round_trip::<DeletedCertificateBundle>,
        "cert_policy" => round_trip::<CertificatePolicy>,
        "cert_operation" => round_trip::<CertificateOperation>,
        "contacts" => round_trip::<Contacts>,
        "issuer" => round_trip::<IssuerBundle>,
        "sign_result" => round_trip::<KeyOperationResult>,
        "error" if top_keys.contains("csr") => round_trip::<CertificateOperation>,
        "error" if top_keys.contains("nextLink") => round_trip::<Page<DeletedSecretItem>>,
        "error" => round_trip::<ErrorResponse>,
        _ => item_dto(kind).map_or_else(|| panic!("unmodelled body kind {kind}"), |(page, _)| page),
    }
}

fn item_dto(kind: &str) -> Option<(RoundTrip, RoundTrip)> {
    Some(match kind {
        "list" | "secret_list" => (round_trip::<Page<SecretItem>>, round_trip::<SecretItem>),
        "deleted_secret_list" => (
            round_trip::<Page<DeletedSecretItem>>,
            round_trip::<DeletedSecretItem>,
        ),
        "key_list" => (round_trip::<Page<KeyItem>>, round_trip::<KeyItem>),
        "deleted_key_list" => (
            round_trip::<Page<DeletedKeyItem>>,
            round_trip::<DeletedKeyItem>,
        ),
        "cert_list" => (
            round_trip::<Page<CertificateItem>>,
            round_trip::<CertificateItem>,
        ),
        "deleted_cert_list" => (
            round_trip::<Page<DeletedCertificateItem>>,
            round_trip::<DeletedCertificateItem>,
        ),
        "issuer_list" => (round_trip::<Page<IssuerItem>>, round_trip::<IssuerItem>),
        _ => return None,
    })
}

/// A synthetic value for a recorded member, shaped so the owning DTO accepts it.
fn sample(kind: &str, key: &str) -> Value {
    match key {
        "id" | "kid" | "sid" | "recoveryId" | "target" => json!(URL),
        "value" if kind == "verify_keys" => json!(true),
        "value" if item_dto(kind).is_some() || kind == "error" => json!([]),
        "value" | "cer" | "x5t" | "csr" | "n" | "e" | "x" | "y" => json!("AQAB"),
        "attributes" => json!({"enabled": true, "created": 1, "updated": 2}),
        "nextLink" => Value::Null,
        "contentType" => json!("text/plain"),
        "tags" => json!({"k": "v"}),
        "key" => json!({"kty": "RSA", "n": "AQAB", "e": "AQAB"}),
        "policy" => json!({"issuer": {"name": "Self"}}),
        "pending" => json!({"id": URL}),
        "deletedDate" | "scheduledPurgeDate" | "created" | "updated" | "exp" | "nbf" => json!(1),
        "lifetimeActions" | "lifetime_actions" => json!([]),
        "issuer" => json!({"name": "Self"}),
        "key_props" => json!({"kty": "RSA"}),
        "secret_props" => json!({"contentType": "application/x-pkcs12"}),
        "subject" => json!("CN=local"),
        "x509_props" => json!({"subject": "CN=local"}),
        "cancellation_requested" | "exportable" => json!(false),
        "enabled" | "managed" => json!(true),
        "status" => json!("inProgress"),
        "status_details" | "request_id" | "hsmPlatform" => json!("0"),
        "contacts" => json!([{"email": "test@example.invalid", "name": "Synthetic Contact"}]),
        "provider" => json!("Test"),
        "org_details" => json!({"id": "org"}),
        "error" => json!({"code": "BadParameter", "message": "m"}),
        "recoverableDays" => json!(7),
        "recoveryLevel" => json!("CustomizedRecoverable+Purgeable"),
        "key_size" => json!(2048),
        "key_ops" => json!(["sign", "verify"]),
        "kty" => json!("RSA"),
        "crv" => json!("P-256"),
        other => panic!("no sample for recorded member {other} in {kind}"),
    }
}

fn synthesize(kind: &str, members: &BTreeSet<String>) -> Value {
    let object: Map<String, Value> = members
        .iter()
        .map(|key| (key.clone(), sample(kind, key)))
        .collect();
    Value::Object(object)
}

#[test]
fn dtos_write_exactly_the_recorded_member_sets() {
    let mut checked = 0;
    for exchange in exchanges() {
        let body = &exchange.body;
        let kind = body["kind"].as_str().unwrap();
        let context = format!("{}::{}", exchange.file, exchange.step);
        let shapes: [(&str, Option<RoundTrip>); 6] = [
            (
                "top_keys",
                body.get("top_keys")
                    .filter(|v| v.is_array())
                    .map(|v| body_dto(kind, &strings(v))),
            ),
            ("item_keys", item_dto(kind).map(|(_, item)| item)),
            ("key_keys", Some(round_trip::<JsonWebKey>)),
            ("sign_keys", Some(round_trip::<KeyOperationResult>)),
            ("verify_keys", Some(round_trip::<KeyVerifyResult>)),
            ("attributes", Some(round_trip::<Attributes>)),
        ];
        for (field, dto) in shapes {
            let recorded = match field {
                "attributes" => body["attributes"].get("keys"),
                _ => body.get(field),
            };
            let (Some(recorded), Some(dto)) = (recorded.filter(|v| v.is_array()), dto) else {
                continue;
            };
            let members = strings(recorded);
            let sample_kind = if field == "top_keys" { kind } else { field };
            assert_eq!(
                dto(synthesize(sample_kind, &members)),
                members,
                "{context} {field}"
            );
            checked += 1;
        }
    }
    assert!(
        checked >= 211,
        "only {checked} recorded shapes were checked"
    );
}
