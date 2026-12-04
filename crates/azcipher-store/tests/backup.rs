//! `AZCB` v1 backup and restore (ADR-0007): framing, corruption and domain checks, structural
//! validation, collisions, and round trips for secrets, keys, and certificates.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "test helpers in this test-only crate should fail loudly"
)]

mod common;

use aws_lc_rs::digest::{SHA256, digest};
use azcipher_store::{MAX_BACKUP_BYTES, PageRequest, Payload, Policy};
use azcipher_wire::{
    BackupBlob, Base64Url, ErrorCode, KeyRotationPolicy, KeyVaultError, ObjectKind, Secret,
    VaultHost,
};
use common::*;
use serde_json::{Value, json};

const SECRET: ObjectKind = ObjectKind::Secret;
const KEY: ObjectKind = ObjectKind::Key;
const CERT: ObjectKind = ObjectKind::Certificate;

/// An independent framing of the ADR-0007 layout.
fn frame(format: u8, domain: u8, json: &[u8]) -> Vec<u8> {
    let mut bytes = b"AZCB".to_vec();
    bytes.extend([format, domain]);
    bytes.extend(u32::try_from(json.len()).unwrap().to_be_bytes());
    bytes.extend_from_slice(json);
    let checksum = digest(&SHA256, &bytes);
    bytes.extend_from_slice(checksum.as_ref());
    bytes
}

fn blob(bytes: Vec<u8>) -> BackupBlob {
    BackupBlob {
        value: Secret::new(Base64Url::new(bytes)),
    }
}

fn raw(blob: &BackupBlob) -> Vec<u8> {
    blob.value.expose().as_bytes().to_vec()
}

fn payload(bytes: &[u8]) -> Value {
    let length = u32::from_be_bytes(bytes[6..10].try_into().unwrap()) as usize;
    serde_json::from_slice(&bytes[10..10 + length]).unwrap()
}

fn assert_malformed(error: KeyVaultError) {
    assert_eq!(error.status(), 400);
    assert_eq!(
        serde_json::to_value(error.to_response()).unwrap(),
        json!({"error": {"code": "Malformed backup blob", "message": "Backup blob is corrupt."}})
    );
}

/// A two-version secret backed up from one store, for restoring elsewhere.
fn secret_backup<S: Contract>(make: impl Fn() -> S) -> (BackupBlob, TestClock) {
    let (source, clock, v, n) = (make(), TestClock::at(T0), vault(), name("backed"));
    ok(block_on(source.append(
        &v,
        SECRET,
        &n,
        secret_version(9, "older"),
        clock.now(),
    )));
    ok(block_on(source.append(
        &v,
        SECRET,
        &n,
        secret_version(1, "newer"),
        clock.now(),
    )));
    (
        ok(block_on(source.backup(&v, SECRET, &n, clock.now()))),
        clock,
    )
}

contract!(the_blob_has_the_exact_v1_framing);
fn the_blob_has_the_exact_v1_framing<S: Contract>(make: impl Fn() -> S + Sync) {
    let (backup, _) = secret_backup(&make);
    let bytes = raw(&backup);
    assert_eq!(&bytes[..6], b"AZCB\x01\x01");
    let length = u32::from_be_bytes(bytes[6..10].try_into().unwrap()) as usize;
    assert_eq!(bytes.len(), 10 + length + 32);
    assert_eq!(
        &bytes[10 + length..],
        digest(&SHA256, &bytes[..10 + length]).as_ref()
    );
    let json = payload(&bytes);
    assert_eq!(json["name"], "backed");
    assert_eq!(json["history"]["current"], version(1).to_string());
    assert!(
        !format!("{backup:?}").contains("newer"),
        "blobs are redacted in Debug"
    );
}

contract!(secret_round_trip_keeps_versions_order_and_value_but_the_response_omits_it);
fn secret_round_trip_keeps_versions_order_and_value_but_the_response_omits_it<S: Contract>(
    make: impl Fn() -> S + Sync,
) {
    let (backup, clock) = secret_backup(&make);
    let (target, v, n) = (make(), vault(), name("backed"));
    let restored = ok(block_on(target.restore(&v, SECRET, &backup, clock.now())));
    assert_eq!(restored.record.version, version(1));

    let host = VaultHost::parse("team-a.vault.localhost:10020").unwrap();
    let body = serde_json::to_value(restored.secret_bundle(&host, false)).unwrap();
    let mut keys: Vec<_> = body.as_object().unwrap().keys().cloned().collect();
    keys.sort();
    assert_eq!(keys, ["attributes", "contentType", "id", "tags"]);
    assert_eq!(
        body["id"],
        format!(
            "https://team-a.vault.localhost:10020/secrets/backed/{}",
            version(1)
        )
    );

    assert_eq!(
        secret_value(&ok(block_on(target.get(&v, SECRET, &n, None, clock.now())))),
        "newer"
    );
    let versions = ok(block_on(target.list_versions(
        &v,
        SECRET,
        &n,
        &PageRequest::default(),
        clock.now(),
    )));
    let values: Vec<_> = versions.items.iter().map(secret_value).collect();
    assert_eq!(values, ["older", "newer"]);
}

contract!(backup_delete_purge_restore_returns_the_same_key_history_and_policy);
fn backup_delete_purge_restore_returns_the_same_key_history_and_policy<S: Contract>(
    make: impl Fn() -> S + Sync,
) {
    let (store, clock, v, n) = (make(), TestClock::at(T0), vault(), name("rsa"));
    ok(block_on(store.append(
        &v,
        KEY,
        &n,
        key_version(1),
        clock.now(),
    )));
    ok(block_on(store.append(
        &v,
        KEY,
        &n,
        key_version(2),
        clock.now(),
    )));
    let policy = Policy::KeyRotation(KeyRotationPolicy {
        id: None,
        lifetime_actions: vec![],
        attributes: None,
    });
    ok(block_on(store.set_policy(
        &v,
        KEY,
        &n,
        policy.clone(),
        clock.now(),
    )));
    let before: Vec<_> = ok(block_on(store.list_versions(
        &v,
        KEY,
        &n,
        &PageRequest::default(),
        clock.now(),
    )))
    .items
    .into_iter()
    .map(|view| view.record)
    .collect();

    let backup = ok(block_on(store.backup(&v, KEY, &n, clock.now())));
    ok(block_on(store.delete(&v, KEY, &n, clock.now())));
    ok(block_on(store.purge(&v, KEY, &n, clock.now())));
    let restored = ok(block_on(store.restore(&v, KEY, &backup, clock.now())));

    let after: Vec<_> = ok(block_on(store.list_versions(
        &v,
        KEY,
        &n,
        &PageRequest::default(),
        clock.now(),
    )))
    .items
    .into_iter()
    .map(|view| view.record)
    .collect();
    assert_eq!(
        after, before,
        "private payloads, timestamps and order survive"
    );
    assert!(
        matches!(&after[0].payload, Payload::Key(jwk) if jwk.d.as_ref().unwrap().expose().as_bytes() == [1; 32])
    );
    assert_eq!(restored.policy, Some(policy));
    let host = VaultHost::parse("127.0.0.1:10020").unwrap();
    assert!(restored.key_bundle(&host).unwrap().key.d.is_none());
}

contract!(certificate_round_trip_restores_the_whole_family_and_operation);
fn certificate_round_trip_restores_the_whole_family_and_operation<S: Contract>(
    make: impl Fn() -> S + Sync,
) {
    let (source, clock, v, n) = (make(), TestClock::at(T0), vault(), name("cert"));
    ok(block_on(source.commit_certificate(
        &v,
        &n,
        family(1),
        None,
        clock.now(),
    )));
    ok(block_on(source.commit_certificate(
        &v,
        &n,
        family(2),
        None,
        clock.now(),
    )));
    ok(block_on(source.put_pending(
        &v,
        &n,
        pending(3, "req", clock.now()),
        clock.now(),
    )));
    let backup = ok(block_on(source.backup(&v, CERT, &n, clock.now())));
    assert_eq!(raw(&backup)[5], 3);

    let target = make();
    let restored = ok(block_on(target.restore(&v, CERT, &backup, clock.now())));
    let host = VaultHost::parse("127.0.0.1:10020").unwrap();
    let bundle = restored.certificate_bundle(&host).unwrap();
    assert!(
        bundle
            .kid
            .unwrap()
            .ends_with(&format!("/keys/cert/{}", version(2)))
    );
    assert!(
        bundle
            .sid
            .unwrap()
            .ends_with(&format!("/secrets/cert/{}", version(2)))
    );
    for kind in [CERT, KEY, SECRET] {
        let versions = ok(block_on(target.list_versions(
            &v,
            kind,
            &n,
            &PageRequest::default(),
            clock.now(),
        )));
        let ids: Vec<_> = versions
            .items
            .iter()
            .map(|view| view.record.version.clone())
            .collect();
        assert_eq!(ids, [version(1), version(2)], "{kind:?}");
    }
    assert_eq!(
        secret_value(&ok(block_on(target.get(&v, SECRET, &n, None, clock.now())))),
        "synthetic-pfx-2"
    );
    assert_eq!(
        ok(block_on(target.get_pending(&v, &n, clock.now()))).request_id,
        "req"
    );
    // Managed guards apply to restored members too.
    assert_eq!(
        domain_err(block_on(target.delete(&v, KEY, &n, clock.now()))).status(),
        403
    );
}

contract!(damaged_bytes_are_malformed_and_change_nothing);
fn damaged_bytes_are_malformed_and_change_nothing<S: Contract>(make: impl Fn() -> S + Sync) {
    let (backup, clock) = secret_backup(&make);
    let bytes = raw(&backup);
    let mut cases: Vec<Vec<u8>> = Vec::new();
    for index in [
        0,
        4,
        6,
        9,
        10,
        bytes.len() / 2,
        bytes.len() - 33,
        bytes.len() - 1,
    ] {
        let mut flipped = bytes.clone();
        flipped[index] ^= 0x01;
        cases.push(flipped);
    }
    cases.push(bytes[..bytes.len() - 1].to_vec());
    cases.push([bytes.clone(), vec![0]].concat());
    cases.push(Vec::new());
    cases.push(b"AZCB".to_vec());
    cases.push(vec![0; MAX_BACKUP_BYTES + 1]);

    let target = make();
    for case in cases {
        assert_malformed(domain_err(block_on(target.restore(
            &vault(),
            SECRET,
            &blob(case),
            clock.now(),
        ))));
    }
    assert!(
        ok(block_on(target.list(
            &vault(),
            SECRET,
            &PageRequest::default(),
            clock.now()
        )))
        .items
        .is_empty()
    );
}

contract!(a_blob_restored_into_the_wrong_domain_is_malformed);
fn a_blob_restored_into_the_wrong_domain_is_malformed<S: Contract>(make: impl Fn() -> S + Sync) {
    let (secret, clock) = secret_backup(&make);
    let (source, v) = (make(), vault());
    ok(block_on(source.append(
        &v,
        KEY,
        &name("k"),
        key_version(1),
        clock.now(),
    )));
    ok(block_on(source.commit_certificate(
        &v,
        &name("c"),
        family(1),
        None,
        clock.now(),
    )));
    let key = ok(block_on(source.backup(&v, KEY, &name("k"), clock.now())));
    let cert = ok(block_on(source.backup(&v, CERT, &name("c"), clock.now())));

    let target = make();
    for (kind, backup) in [
        (SECRET, &key),
        (KEY, &secret),
        (SECRET, &cert),
        (CERT, &key),
    ] {
        assert_malformed(domain_err(block_on(target.restore(
            &v,
            kind,
            backup,
            clock.now(),
        ))));
    }
    // A key blob relabelled as a secret with a fresh checksum is still invalid structure.
    let relabelled = frame(1, 1, &serde_json::to_vec(&payload(&raw(&key))).unwrap());
    assert_malformed(domain_err(block_on(target.restore(
        &v,
        SECRET,
        &blob(relabelled),
        clock.now(),
    ))));
}

contract!(correctly_checksummed_but_invalid_structures_are_malformed);
fn correctly_checksummed_but_invalid_structures_are_malformed<S: Contract>(
    make: impl Fn() -> S + Sync,
) {
    let (secret, clock) = secret_backup(&make);
    let secret_json = payload(&raw(&secret));
    let source = make();
    ok(block_on(source.commit_certificate(
        &vault(),
        &name("c"),
        family(1),
        None,
        clock.now(),
    )));
    let cert_json = payload(&raw(&ok(block_on(source.backup(
        &vault(),
        CERT,
        &name("c"),
        clock.now(),
    )))));

    let edit = |base: &Value, change: &dyn Fn(&mut Value)| {
        let mut json = base.clone();
        change(&mut json);
        json
    };
    let secret_cases = [
        edit(&secret_json, &|j| {
            j["history"]["versions"][1]["version"] = j["history"]["versions"][0]["version"].clone()
        }),
        edit(&secret_json, &|j| {
            j["history"]["current"] = json!(version(7).to_string())
        }),
        edit(&secret_json, &|j| j["history"]["versions"] = json!([])),
        edit(&secret_json, &|j| j["unexpected"] = json!(true)),
        edit(&secret_json, &|j| j["name"] = json!("bad_name!")),
        edit(&secret_json, &|j| {
            j["history"]["versions"][0]["managed"] = json!(true)
        }),
        edit(&secret_json, &|j| {
            j["history"]["versions"][0]["payload"] =
                json!({"certificate": {"cer": "AQ", "x5t": "AQ"}})
        }),
        edit(&secret_json, &|j| j["family"] = cert_json["family"].clone()),
        edit(&secret_json, &|j| {
            j["history"]["policy"] = json!({"key_rotation": {"lifetimeActions": []}})
        }),
    ];
    let cert_cases = [
        edit(&cert_json, &|j| {
            j["family"]["key"]["versions"][0]["version"] = json!(version(8).to_string())
        }),
        edit(&cert_json, &|j| {
            j["family"]["secret"]["versions"][0]["managed"] = json!(false)
        }),
        edit(&cert_json, &|j| {
            j.as_object_mut().unwrap().remove("family");
        }),
    ];
    let target = make();
    let cases = secret_cases
        .iter()
        .map(|j| (SECRET, 1, j))
        .chain(cert_cases.iter().map(|j| (CERT, 3, j)));
    for (kind, domain, json) in cases {
        let bytes = frame(1, domain, &serde_json::to_vec(json).unwrap());
        assert_malformed(domain_err(block_on(target.restore(
            &vault(),
            kind,
            &blob(bytes),
            clock.now(),
        ))));
    }

    let valid = serde_json::to_vec(&secret_json).unwrap();
    assert_malformed(domain_err(block_on(target.restore(
        &vault(),
        SECRET,
        &blob(frame(2, 1, &valid)),
        clock.now(),
    ))));
    assert_malformed(domain_err(block_on(target.restore(
        &vault(),
        SECRET,
        &blob(frame(1, 1, &[0xff, 0xfe])),
        clock.now(),
    ))));
    // The untouched payload reframed independently restores, proving the cases above fail on
    // their edits rather than on framing.
    ok(block_on(target.restore(
        &vault(),
        SECRET,
        &blob(frame(1, 1, &valid)),
        clock.now(),
    )));
}

contract!(restore_into_an_active_or_deleted_name_conflicts_without_change);
fn restore_into_an_active_or_deleted_name_conflicts_without_change<S: Contract>(
    make: impl Fn() -> S + Sync,
) {
    let (backup, clock) = secret_backup(&make);
    let (target, v, n) = (make(), vault(), name("backed"));
    ok(block_on(target.append(
        &v,
        SECRET,
        &n,
        secret_version(5, "resident"),
        clock.now(),
    )));
    let active = domain_err(block_on(target.restore(&v, SECRET, &backup, clock.now())));
    assert_eq!((active.code(), active.inner()), (ErrorCode::Conflict, None));
    assert!(
        active
            .message()
            .starts_with("There was a conflict restoring the secret 'secrets/backed/")
    );
    assert_eq!(
        secret_value(&ok(block_on(target.get(&v, SECRET, &n, None, clock.now())))),
        "resident"
    );

    let deleted = ok(block_on(target.delete(&v, SECRET, &n, clock.now())));
    let tombstoned = domain_err(block_on(target.restore(&v, SECRET, &backup, clock.now())));
    assert_eq!(tombstoned.code(), ErrorCode::Conflict);
    assert_eq!(
        ok(block_on(target.recover(&v, SECRET, &n, clock.now())))
            .record
            .version,
        version(5)
    );

    // Once the tombstone is due, the same write reclaims it and restores.
    ok(block_on(target.delete(&v, SECRET, &n, clock.now())));
    let due = deleted.scheduled_purge;
    assert_eq!(
        ok(block_on(target.restore(&v, SECRET, &backup, due)))
            .record
            .version,
        version(1)
    );
}

contract!(certificate_restore_checks_every_family_name);
fn certificate_restore_checks_every_family_name<S: Contract>(make: impl Fn() -> S + Sync) {
    let (source, clock, v, n) = (make(), TestClock::at(T0), vault(), name("fam"));
    ok(block_on(source.commit_certificate(
        &v,
        &n,
        family(1),
        None,
        clock.now(),
    )));
    let backup = ok(block_on(source.backup(&v, CERT, &n, clock.now())));

    // A standalone key holding one member name blocks the whole restore.
    let target = make();
    ok(block_on(target.append(
        &v,
        KEY,
        &n,
        key_version(4),
        clock.now(),
    )));
    let error = domain_err(block_on(target.restore(&v, CERT, &backup, clock.now())));
    assert!(
        error
            .message()
            .starts_with("There was a conflict restoring the certificate")
    );
    for kind in [CERT, SECRET] {
        assert!(domain_err(block_on(target.get(&v, kind, &n, None, clock.now()))).status() == 404);
    }
    assert_eq!(
        ok(block_on(target.get(&v, KEY, &n, None, clock.now())))
            .record
            .version,
        version(4)
    );

    // A deleted family blocks it too, and remains recoverable.
    ok(block_on(source.delete(&v, CERT, &n, clock.now())));
    assert_eq!(
        domain_err(block_on(source.restore(&v, CERT, &backup, clock.now()))).code(),
        ErrorCode::Conflict
    );
    ok(block_on(source.recover(&v, CERT, &n, clock.now())));

    // A secret restore under a deleted family's name conflicts as well.
    let (secret, _) = secret_backup(&make);
    let shared = make();
    ok(block_on(shared.commit_certificate(
        &v,
        &name("backed"),
        family(1),
        None,
        clock.now(),
    )));
    ok(block_on(shared.delete(
        &v,
        CERT,
        &name("backed"),
        clock.now(),
    )));
    assert_eq!(
        domain_err(block_on(shared.restore(&v, SECRET, &secret, clock.now()))).code(),
        ErrorCode::Conflict
    );
}

contract!(racing_restores_of_one_blob_have_exactly_one_winner);
fn racing_restores_of_one_blob_have_exactly_one_winner<S: Contract>(make: impl Fn() -> S + Sync) {
    let (backup, clock) = secret_backup(&make);
    let target = make();
    let now = clock.now();
    let outcomes: Vec<_> = std::thread::scope(|scope| {
        let handles: Vec<_> = (0..8)
            .map(|_| {
                scope.spawn(|| block_on(target.restore(&vault(), SECRET, &backup, now)).unwrap())
            })
            .collect();
        handles
            .into_iter()
            .map(|handle| handle.join().unwrap())
            .collect()
    });
    assert_eq!(outcomes.iter().filter(|outcome| outcome.is_ok()).count(), 1);
    for error in outcomes.into_iter().filter_map(Result::err) {
        assert_eq!(error.code(), ErrorCode::Conflict);
    }
}
