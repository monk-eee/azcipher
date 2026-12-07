//! Spec §12 adversarial input for `AZCB` v1 restore: arbitrary bytes, bad magic and version,
//! truncated framing, bit flips in every region, cross-domain replay, and payloads that were
//! re-framed with a *valid* digest after their JSON was mutated (the digest detects damage, not
//! forgery). Every rejection must be the recorded `400 Malformed backup blob`, a valid restore
//! must leave a readable history, and nothing may surface as a store failure or a panic.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "test helpers in this test-only crate should fail loudly"
)]

mod common;

use aws_lc_rs::digest::{SHA256, digest};
use azcipher_store::{
    MAX_BACKUP_BYTES, MemoryVaultStore, PageRequest, StoreResult, VaultStore, backup_key_material,
};
use azcipher_wire::{BackupBlob, Base64Url, ErrorCode, ObjectKind, Secret};
use common::*;
use serde_json::{Value, json};

struct Rng(u64);

impl Rng {
    fn new(seed: u64) -> Self {
        Self(seed.max(1))
    }

    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }

    fn below(&mut self, bound: usize) -> usize {
        (self.next() % bound.max(1) as u64) as usize
    }

    fn bytes(&mut self, len: usize) -> Vec<u8> {
        (0..len).map(|_| self.next() as u8).collect()
    }
}

const KINDS: [ObjectKind; 3] = [SECRET, KEY, CERT];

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

fn domain_of(kind: ObjectKind) -> u8 {
    match kind {
        ObjectKind::Secret => 1,
        ObjectKind::Key => 2,
        ObjectKind::Certificate => 3,
    }
}

/// Valid blobs for one secret, one key, and one certificate family with a pending operation.
fn backups<S: Contract>(source: &S) -> [(ObjectKind, Vec<u8>); 3] {
    let (v, now) = (vault(), TestClock::at(T0).now());
    append(
        source,
        &v,
        SECRET,
        &name("s"),
        secret_version(1, "synthetic"),
        now,
    );
    append(source, &v, KEY, &name("k"), key_version(2), now);
    issue(source, &v, &name("c"), family(3), now);
    ok(block_on(source.put_pending(
        &v,
        &name("c"),
        pending(4, "r", now),
        now,
    )));
    KINDS.map(|kind| {
        let object = match kind {
            ObjectKind::Secret => "s",
            ObjectKind::Key => "k",
            ObjectKind::Certificate => "c",
        };
        let backup = ok(block_on(source.backup(&v, kind, &name(object), now)));
        (kind, backup.value.expose().as_bytes().to_vec())
    })
}

/// Restores `bytes` and checks the contract. Returns whether the restore was accepted.
fn check_restore<S: VaultStore>(
    store: &S,
    kind: ObjectKind,
    bytes: Vec<u8>,
    context: &str,
) -> bool {
    let now = TestClock::at(T0).now();
    let result: StoreResult<_> = block_on(store.restore(&vault(), kind, &blob(bytes), now));
    match result.unwrap_or_else(|error| panic!("{context}: store failure {error}")) {
        Ok(view) => {
            // A restored history must be fully readable, listable, and backed up again.
            let read = ok(block_on(store.get(&vault(), kind, &view.name, None, now)));
            assert_eq!(read.record.version, view.record.version, "{context}");
            ok(block_on(store.list_versions(
                &vault(),
                kind,
                &view.name,
                &PageRequest::default(),
                now,
            )));
            if !view.record.managed {
                ok(block_on(store.backup(&vault(), kind, &view.name, now)));
            }
            true
        }
        Err(error) => {
            assert!(
                matches!(
                    error.code(),
                    ErrorCode::MalformedBackupBlob | ErrorCode::Conflict
                ),
                "{context}: {error}"
            );
            if error.code() == ErrorCode::MalformedBackupBlob {
                assert_eq!(error.message(), "Backup blob is corrupt.");
            }
            false
        }
    }
}

fn assert_malformed<S: VaultStore>(store: &S, kind: ObjectKind, bytes: Vec<u8>, context: &str) {
    let now = TestClock::at(T0).now();
    let error = domain_err(block_on(store.restore(&vault(), kind, &blob(bytes), now)));
    assert_eq!(
        error.code(),
        ErrorCode::MalformedBackupBlob,
        "{context}: {error}"
    );
    assert_eq!(error.status(), 400);
}

contract!(framing_corruption_and_cross_domain_replay_are_malformed);
fn framing_corruption_and_cross_domain_replay_are_malformed<S: Contract>(
    make: impl Fn() -> S + Sync,
) {
    let blobs = backups(&make());
    let target = make();
    let mut rng = Rng::new(0x5eed_0301);
    let mut cases = 0;
    for (kind, bytes) in &blobs {
        // Every bit of every region: magic, version, domain, length, JSON, digest.
        let step = (bytes.len() / 400).max(1);
        for at in (0..bytes.len())
            .step_by(step)
            .chain([0, 3, 4, 5, 6, 9, 10, bytes.len() - 1])
        {
            let mut flipped = bytes.clone();
            flipped[at] ^= 1 << (at % 8);
            assert_malformed(&target, *kind, flipped, &format!("{kind:?} flip {at}"));
            cases += 1;
        }
        for len in (0..bytes.len()).step_by(step * 2) {
            assert_malformed(&target, *kind, bytes[..len].to_vec(), "truncated");
            cases += 1;
        }
        let json = &bytes[10..bytes.len() - 32];
        for (format, domain) in [
            (0, domain_of(*kind)),
            (2, domain_of(*kind)),
            (0xff, domain_of(*kind)),
            (1, 0),
            (1, 4),
            (1, 0xff),
        ] {
            assert_malformed(&target, *kind, frame(format, domain, json), "header");
            cases += 1;
        }
        for other in KINDS.into_iter().filter(|other| other != kind) {
            // Replay as-is (domain byte mismatch) and re-framed for the other domain, so only
            // the structural validation can catch it.
            assert_malformed(
                &target,
                other,
                bytes.clone(),
                &format!("{kind:?} as {other:?}"),
            );
            assert_malformed(&target, other, frame(1, domain_of(other), json), "reframed");
            cases += 2;
        }
        let mut lying = bytes.clone();
        lying[6..10].copy_from_slice(&u32::MAX.to_be_bytes());
        assert_malformed(&target, *kind, lying, "declared length");
        for extra in [vec![0], rng.bytes(32), vec![0; 1024]] {
            assert_malformed(
                &target,
                *kind,
                [bytes.as_slice(), &extra].concat(),
                "trailing",
            );
            cases += 1;
        }
    }
    for _ in 0..2_000 {
        let len = rng.below(256);
        let kind = KINDS[rng.below(3)];
        let mut bytes = rng.bytes(len);
        if rng.below(2) == 0 && bytes.len() >= 6 {
            bytes[..6].copy_from_slice(&[b'A', b'Z', b'C', b'B', 1, domain_of(kind)]);
        }
        assert_malformed(&target, kind, bytes, "random");
        cases += 1;
    }
    assert_malformed(&target, SECRET, vec![0; MAX_BACKUP_BYTES + 1], "oversized");
    assert!(cases > 3_000, "{cases}");
    for (kind, bytes) in blobs {
        assert!(check_restore(&target, kind, bytes.clone(), "valid"));
        assert!(!check_restore(&target, kind, bytes, "collision"));
    }
}

/// A random structural edit at a random depth of a JSON document.
fn mutate_json(rng: &mut Rng, value: &mut Value, depth: usize) {
    let descend = depth < 12 && rng.below(4) != 0;
    match value {
        Value::Object(map) if descend && !map.is_empty() => {
            let key = map.keys().nth(rng.below(map.len())).cloned().unwrap();
            if rng.below(8) == 0 {
                map.remove(&key);
            } else if let Some(child) = map.get_mut(&key) {
                mutate_json(rng, child, depth + 1);
            }
        }
        Value::Array(items) if descend && !items.is_empty() => {
            let at = rng.below(items.len());
            match rng.below(6) {
                0 => {
                    items.remove(at);
                }
                1 => {
                    let copy = items[at].clone();
                    items.push(copy);
                }
                _ => mutate_json(rng, &mut items[at], depth + 1),
            }
        }
        _ => {
            *value = match rng.below(14) {
                0 => Value::Null,
                1 => json!(true),
                2 => json!(-1),
                3 => json!(i64::MAX),
                4 => json!(u64::MAX),
                5 => json!(1.5),
                6 => json!(""),
                7 => json!("AZCB\u{0}"),
                8 => json!("ffffffffffffffffffffffffffffffff"),
                9 => json!([]),
                10 => json!({}),
                11 => json!({"secret": "x"}),
                12 => {
                    let mut nested = json!(0);
                    for _ in 0..200 {
                        nested = json!([nested]);
                    }
                    nested
                }
                _ => json!("a".repeat(rng.below(4096))),
            };
        }
    }
}

contract!(re_framed_mutated_payloads_are_malformed_or_fully_valid);
fn re_framed_mutated_payloads_are_malformed_or_fully_valid<S: Contract>(
    make: impl Fn() -> S + Sync,
) {
    let blobs = backups(&make());
    let target = make();
    let mut rng = Rng::new(0x5eed_0302);
    let (mut cases, mut accepted) = (0, 0);
    for round in 0..600 {
        let (kind, bytes) = &blobs[round % blobs.len()];
        let mut payload: Value = serde_json::from_slice(&bytes[10..bytes.len() - 32]).unwrap();
        for _ in 0..=rng.below(3) {
            mutate_json(&mut rng, &mut payload, 0);
        }
        // Rename the object so a structurally valid mutation is not a mere collision.
        if payload.get("name").is_some_and(Value::is_string) {
            payload["name"] = json!(format!("m{round}"));
        }
        let json = serde_json::to_vec(&payload).unwrap();
        if check_restore(
            &target,
            *kind,
            frame(1, domain_of(*kind), &json),
            &format!("round {round}"),
        ) {
            accepted += 1;
        }
        cases += 1;
    }
    for text in [
        "",
        "null",
        "{}",
        "[]",
        "{\"name\":\"x\"}",
        "{\"name\":\"bad name\",\"history\":{\"current\":\"\",\"versions\":[]}}",
        &format!("{}{}", "[".repeat(100_000), "]".repeat(100_000)),
        &format!("{{\"name\":{}", "{\"a\":".repeat(100_000)),
        "{\"name\":\"x\",\"name\":\"y\"}",
        "\u{feff}{}",
    ] {
        for kind in KINDS {
            assert_malformed(
                &target,
                kind,
                frame(1, domain_of(kind), text.as_bytes()),
                text.get(..32).unwrap_or(text),
            );
            cases += 1;
        }
    }
    assert!(cases > 600, "{cases}");
    assert!(accepted < cases, "{accepted}/{cases}");
}

#[test]
fn backup_key_material_lists_every_restorable_private_key() {
    let blobs = backups(&MemoryVaultStore::new(
        azcipher_store::RetentionDays::DEFAULT,
    ));
    let counts: Vec<usize> = blobs
        .iter()
        .map(|(kind, bytes)| {
            backup_key_material(*kind, &blob(bytes.clone()))
                .unwrap()
                .len()
        })
        .collect();
    // Secret: none. Key: its one version. Certificate: the managed key plus the pending CSR key.
    assert_eq!(counts, [0, 1, 2]);
    let (kind, bytes) = &blobs[1];
    let mut flipped = bytes.clone();
    flipped[12] ^= 1;
    let error = backup_key_material(*kind, &blob(flipped)).unwrap_err();
    assert_eq!(error.code(), ErrorCode::MalformedBackupBlob);
    assert!(backup_key_material(CERT, &blob(bytes.clone())).is_err());
}

/// The SKU gate in `azcipher-server` restore relies on this list naming the `kty` of every
/// version a blob would write: an older `-HSM` key version, a certificate's managed key, and
/// its pending CSR key.
#[test]
fn backup_key_material_reports_the_key_type_of_every_restorable_version() {
    use azcipher_store::{NewVersion, Payload};
    use azcipher_wire::KeyType;
    let store = MemoryVaultStore::new(azcipher_store::RetentionDays::DEFAULT);
    let (v, now) = (vault(), TestClock::at(T0).now());
    let mut older = key_version(1);
    if let Payload::Key(jwk) = &mut older.payload {
        jwk.kty = KeyType::EcHsm;
    }
    let newer: NewVersion = key_version(2);
    append(&store, &v, KEY, &name("k"), older, now);
    append(&store, &v, KEY, &name("k"), newer, now);
    let mut issued = family(3);
    issued.key.kty = KeyType::RsaHsm;
    issue(&store, &v, &name("c"), issued, now);
    let mut operation = pending(4, "r", now);
    if let Some(jwk) = operation.private_key.as_mut() {
        jwk.kty = KeyType::EcHsm;
    }
    ok(block_on(store.put_pending(&v, &name("c"), operation, now)));
    for (kind, object, hsm, total) in [(KEY, "k", 1, 2), (CERT, "c", 2, 2)] {
        let backup = ok(block_on(store.backup(&v, kind, &name(object), now)));
        let types: Vec<KeyType> = backup_key_material(kind, &backup)
            .unwrap()
            .iter()
            .map(|jwk| jwk.kty)
            .collect();
        assert_eq!(types.len(), total, "{object}: {types:?}");
        assert_eq!(
            types.iter().filter(|kty| kty.is_hsm()).count(),
            hsm,
            "{object}: {types:?}"
        );
    }
}
