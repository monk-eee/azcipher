//! Fixtures shared by the store contract tests.

#![allow(
    dead_code,
    reason = "each test crate uses a different subset of these fixtures"
)]

use azcipher_store::{
    CertificateMaterial, IssuedFamily, MemoryVaultStore, NewVersion, ObjectView, Payload,
    PendingOperation, RetentionDays, StoreResult, UnixMillis,
};
use azcipher_store::{Faults, SqliteVaultStore, VaultStore};
use azcipher_wire::{
    Attributes, Base64Url, CertificateOperationStatus, CertificatePolicy, IssuerParameters,
    JsonWebKey, KeyCurve, KeyType, KeyVaultError, ObjectKind, ObjectName, ObjectVersion, Secret,
    VaultName,
};
use azuniverse_store::{DiskLayout, Location, StoreOptions, anyspawn::Spawner};
use std::future::Future;
use std::path::Path;
use std::sync::LazyLock;
use std::time::{Duration, UNIX_EPOCH};
use tick::{ClockControl, SimpleClock};

pub const DAY_MS: i64 = 86_400_000;
pub const T0: i64 = 1_767_225_600_123;

pub const SECRET: ObjectKind = ObjectKind::Secret;
pub const KEY: ObjectKind = ObjectKind::Key;
pub const CERT: ObjectKind = ObjectKind::Certificate;

static RUNTIME: LazyLock<tokio::runtime::Runtime> = LazyLock::new(|| {
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .build()
        .unwrap()
});

pub fn block_on<F: Future>(future: F) -> F::Output {
    RUNTIME.block_on(future)
}

/// Unwraps the persistence layer and the domain layer.
pub fn ok<T>(result: StoreResult<T>) -> T {
    result.expect("store failure").expect("domain error")
}

/// Unwraps the persistence layer and expects a domain error.
pub fn domain_err<T: std::fmt::Debug>(result: StoreResult<T>) -> KeyVaultError {
    result
        .expect("store failure")
        .expect_err("expected a domain error")
}

/// Appends one version that must commit.
pub fn append<S: VaultStore + ?Sized>(
    store: &S,
    vault: &VaultName,
    kind: ObjectKind,
    name: &ObjectName,
    new: NewVersion,
    now: UnixMillis,
) -> ObjectView {
    ok(block_on(store.append(vault, kind, name, new, now)))
}

/// Commits a certificate family without a pending operation; it must succeed.
pub fn issue<S: VaultStore + ?Sized>(
    store: &S,
    vault: &VaultName,
    name: &ObjectName,
    family: IssuedFamily,
    now: UnixMillis,
) -> ObjectView {
    ok(block_on(
        store.commit_certificate(vault, name, family, None, now),
    ))
}

/// A frozen, controlled `tick` clock that samples command timestamps.
pub struct TestClock {
    control: ClockControl,
    clock: SimpleClock,
}

impl TestClock {
    pub fn at(millis: i64) -> Self {
        let control = ClockControl::new_at(UNIX_EPOCH + Duration::from_millis(millis as u64));
        let clock = control.to_simple_clock();
        Self { control, clock }
    }

    pub fn now(&self) -> UnixMillis {
        UnixMillis::from_system_time(self.clock.system_time()).unwrap()
    }

    pub fn advance_ms(&self, millis: u64) {
        self.control.advance_millis(millis);
    }
}

pub trait Contract: VaultStore {
    fn faults(&self) -> &Faults;
}
impl Contract for MemoryVaultStore {
    fn faults(&self) -> &Faults {
        self.faults()
    }
}
impl Contract for SqliteVaultStore {
    fn faults(&self) -> &Faults {
        self.faults()
    }
}

pub fn sqlite(dir: Option<&Path>, retention: RetentionDays) -> SqliteVaultStore {
    let location = dir.map_or(Location::Memory, |path| {
        Location::Disk(DiskLayout {
            directory: path.to_owned(),
            database: "vault.db".into(),
            lock: "vault.lock".into(),
        })
    });
    block_on(SqliteVaultStore::open_with(
        location,
        StoreOptions {
            readers: std::num::NonZeroUsize::new(2),
            ..Default::default()
        },
        Spawner::new_tokio(None),
        retention,
    ))
    .unwrap()
}

macro_rules! contract {
    ($case:ident) => {
        contract!($case, azcipher_store::RetentionDays::DEFAULT);
    };
    ($case:ident, $retention:expr) => {
        mod $case {
            #[test]
            fn memory() {
                super::$case(|| azcipher_store::MemoryVaultStore::new($retention));
            }
            #[test]
            fn sqlite_memory() {
                super::$case(|| super::common::sqlite(None, $retention));
            }
            #[test]
            fn wal() {
                let dir = tempfile::tempdir().unwrap();
                let count = std::sync::atomic::AtomicUsize::new(0);
                super::$case(|| {
                    let id = count.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    super::common::sqlite(Some(&dir.path().join(id.to_string())), $retention)
                });
            }
        }
    };
}
#[allow(
    unused_imports,
    reason = "only contract test targets instantiate the matrix"
)]
pub(crate) use contract;

pub fn vault() -> VaultName {
    "team-a".parse().unwrap()
}

pub fn name(raw: &str) -> ObjectName {
    raw.parse().unwrap()
}

/// Deterministic version identifiers; `version(2) < version(1)` is never assumed.
pub fn version(seed: u8) -> ObjectVersion {
    format!("{:032x}", u128::from(seed) * 0x1111_1111)
        .parse()
        .unwrap()
}

pub fn enabled() -> Attributes {
    Attributes {
        enabled: Some(true),
        ..Attributes::default()
    }
}

pub fn secret_version(seed: u8, value: &str) -> NewVersion {
    NewVersion {
        version: version(seed),
        attributes: enabled(),
        tags: Some([("env".to_owned(), "test".to_owned())].into()),
        content_type: Some("text/plain".to_owned()),
        payload: Payload::Secret(Secret::new(value.to_owned())),
        verb: "set",
    }
}

/// A synthetic EC JWK; the store never interprets key material.
pub fn jwk(private: &[u8]) -> JsonWebKey {
    JsonWebKey {
        kid: None,
        kty: KeyType::Ec,
        key_ops: None,
        n: None,
        e: None,
        crv: Some(KeyCurve::P256),
        x: Some(Base64Url::new(vec![1; 32])),
        y: Some(Base64Url::new(vec![2; 32])),
        d: Some(Secret::new(Base64Url::new(private.to_vec()))),
        dp: None,
        dq: None,
        qi: None,
        p: None,
        q: None,
    }
}

pub fn key_version(seed: u8) -> NewVersion {
    NewVersion {
        version: version(seed),
        attributes: enabled(),
        tags: None,
        content_type: None,
        payload: Payload::Key(Box::new(jwk(&[seed; 32]))),
        verb: "create",
    }
}

pub fn family(seed: u8) -> IssuedFamily {
    IssuedFamily {
        version: version(seed),
        attributes: enabled(),
        key_attributes: Attributes {
            exportable: Some(true),
            ..enabled()
        },
        tags: None,
        certificate: CertificateMaterial {
            cer: Base64Url::new(vec![0x30, seed]),
            x5t: Base64Url::new(vec![seed; 20]),
        },
        key: jwk(&[seed; 32]),
        secret_value: Secret::new(format!("synthetic-pfx-{seed}")),
        secret_content_type: "application/x-pkcs12".to_owned(),
        policy: CertificatePolicy {
            issuer: Some(IssuerParameters {
                name: Some("Self".to_owned()),
                ..IssuerParameters::default()
            }),
            ..CertificatePolicy::default()
        },
    }
}

pub fn pending(seed: u8, request_id: &str, now: UnixMillis) -> PendingOperation {
    PendingOperation {
        request_id: request_id.to_owned(),
        version: version(seed),
        issuer: IssuerParameters {
            name: Some("Unknown".to_owned()),
            ..IssuerParameters::default()
        },
        csr: Some(Base64Url::new(vec![0x30, 0x82])),
        cancellation_requested: false,
        status: CertificateOperationStatus::InProgress,
        status_details: None,
        policy: CertificatePolicy::default(),
        private_key: Some(jwk(&[0xee; 32])),
        created: now,
    }
}

pub fn secret_value(view: &azcipher_store::ObjectView) -> String {
    match &view.record.payload {
        Payload::Secret(value) => value.expose().clone(),
        other => panic!("not a secret payload: {other:?}"),
    }
}
