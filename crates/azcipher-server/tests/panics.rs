//! A request that panics halfway leaves the vault as it was, or completely changed.
//!
//! Every changing operation runs again and again on a fresh vault, with a panic before and
//! after each of its store calls in turn. What clients can read must then equal what they
//! could read before the request, or after an undisturbed one.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "test-only crate; a failed expectation should abort the case loudly"
)]

use azcipher_server::{AuthMode, ServiceConfig, VaultRequest, VaultService};
use azcipher_store::{
    DeletedView, IssuedFamily, MemoryVaultStore, NewVersion, ObjectView, PageRequest,
    PendingOperation, Policy, RetentionDays, StoreError, StorePage, StoreResult, SweepReport,
    UnixMillis, VaultStore, VersionPatch,
};
use azcipher_wire::{
    BackupBlob, Contacts, IssuerBundle, ObjectKind, ObjectName, ObjectVersion, VaultName,
};
use serde_json::{Value, json};
use std::future::Future;
use std::panic::{AssertUnwindSafe, catch_unwind, resume_unwind};
use std::pin::pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::task::{Context, Poll, Waker};

const T0: i64 = 1_767_225_600_123;

/// Panics at one point: `2n` is just before the `n`th call and `2n + 1` just after it.
#[derive(Default)]
struct Trigger {
    point: AtomicUsize,
    calls: AtomicUsize,
}

impl Trigger {
    fn arm(&self, point: usize) {
        self.calls.store(0, Ordering::SeqCst);
        self.point.store(point, Ordering::SeqCst);
    }

    fn reach(&self, point: usize) {
        if self.point.load(Ordering::SeqCst) == point {
            resume_unwind(Box::new("expected"));
        }
    }
}

struct Panicking {
    store: MemoryVaultStore,
    trigger: Arc<Trigger>,
}

macro_rules! delegate {
    ($($method:ident($($arg:ident: $ty:ty),*) -> $output:ty;)*) => {$(
        fn $method(&self, $($arg: $ty),*) -> impl Future<Output = $output> + Send {
            async move {
                let call = self.trigger.calls.fetch_add(1, Ordering::SeqCst) + 1;
                self.trigger.reach(2 * call);
                let output = self.store.$method($($arg),*).await;
                self.trigger.reach(2 * call + 1);
                output
            }
        }
    )*};
}

impl VaultStore for Panicking {
    delegate! {
        get(vault: &VaultName, kind: ObjectKind, name: &ObjectName,
            version: Option<&ObjectVersion>, now: UnixMillis) -> StoreResult<ObjectView>;
        list(vault: &VaultName, kind: ObjectKind, page: &PageRequest, now: UnixMillis)
            -> StoreResult<StorePage<ObjectView>>;
        list_versions(vault: &VaultName, kind: ObjectKind, name: &ObjectName,
            page: &PageRequest, now: UnixMillis) -> StoreResult<StorePage<ObjectView>>;
        append(vault: &VaultName, kind: ObjectKind, name: &ObjectName, new: NewVersion,
            now: UnixMillis) -> StoreResult<ObjectView>;
        update(vault: &VaultName, kind: ObjectKind, name: &ObjectName,
            version: Option<&ObjectVersion>, patch: VersionPatch, now: UnixMillis)
            -> StoreResult<ObjectView>;
        delete(vault: &VaultName, kind: ObjectKind, name: &ObjectName, now: UnixMillis)
            -> StoreResult<DeletedView>;
        get_deleted(vault: &VaultName, kind: ObjectKind, name: &ObjectName, now: UnixMillis)
            -> StoreResult<DeletedView>;
        list_deleted(vault: &VaultName, kind: ObjectKind, page: &PageRequest, now: UnixMillis)
            -> StoreResult<StorePage<DeletedView>>;
        recover(vault: &VaultName, kind: ObjectKind, name: &ObjectName, now: UnixMillis)
            -> StoreResult<ObjectView>;
        purge(vault: &VaultName, kind: ObjectKind, name: &ObjectName, now: UnixMillis)
            -> StoreResult<()>;
        backup(vault: &VaultName, kind: ObjectKind, name: &ObjectName, now: UnixMillis)
            -> StoreResult<BackupBlob>;
        restore(vault: &VaultName, kind: ObjectKind, blob: &BackupBlob, now: UnixMillis)
            -> StoreResult<ObjectView>;
        get_policy(vault: &VaultName, kind: ObjectKind, name: &ObjectName, now: UnixMillis)
            -> StoreResult<Option<Policy>>;
        set_policy(vault: &VaultName, kind: ObjectKind, name: &ObjectName, policy: Policy,
            now: UnixMillis) -> StoreResult<Policy>;
        commit_certificate(vault: &VaultName, name: &ObjectName, family: IssuedFamily,
            operation: Option<PendingOperation>, now: UnixMillis) -> StoreResult<ObjectView>;
        put_pending(vault: &VaultName, name: &ObjectName, operation: PendingOperation,
            now: UnixMillis) -> StoreResult<PendingOperation>;
        get_pending(vault: &VaultName, name: &ObjectName, now: UnixMillis)
            -> StoreResult<PendingOperation>;
        request_cancellation(vault: &VaultName, name: &ObjectName, now: UnixMillis)
            -> StoreResult<PendingOperation>;
        delete_pending(vault: &VaultName, name: &ObjectName, now: UnixMillis)
            -> StoreResult<PendingOperation>;
        merge_pending(vault: &VaultName, name: &ObjectName, request_id: &str,
            family: IssuedFamily, now: UnixMillis) -> StoreResult<ObjectView>;
        set_contacts(vault: &VaultName, contacts: Contacts, now: UnixMillis)
            -> StoreResult<Contacts>;
        get_contacts(vault: &VaultName, now: UnixMillis) -> StoreResult<Contacts>;
        delete_contacts(vault: &VaultName, now: UnixMillis) -> StoreResult<Contacts>;
        set_issuer(vault: &VaultName, name: &ObjectName, issuer: IssuerBundle, now: UnixMillis)
            -> StoreResult<IssuerBundle>;
        get_issuer(vault: &VaultName, name: &ObjectName, now: UnixMillis)
            -> StoreResult<IssuerBundle>;
        delete_issuer(vault: &VaultName, name: &ObjectName, now: UnixMillis)
            -> StoreResult<IssuerBundle>;
        list_issuers(vault: &VaultName, page: &PageRequest, now: UnixMillis)
            -> StoreResult<StorePage<(ObjectName, IssuerBundle)>>;
        sweep_expired(now: UnixMillis, limit: usize) -> Result<SweepReport, StoreError>;
    }
}

/// Store and service futures never wait, so a no-op waker drives them.
fn block_on<F: Future>(future: F) -> F::Output {
    match pin!(future).poll(&mut Context::from_waker(Waker::noop())) {
        Poll::Ready(output) => output,
        Poll::Pending => panic!("service futures never wait"),
    }
}

struct Vault {
    service: VaultService<Panicking>,
    trigger: Arc<Trigger>,
}

impl Vault {
    fn new() -> Self {
        let trigger = Arc::<Trigger>::default();
        let store = Panicking {
            store: MemoryVaultStore::new(RetentionDays::new(7).unwrap()),
            trigger: Arc::clone(&trigger),
        };
        let config = ServiceConfig {
            auth: AuthMode::Off,
            ..ServiceConfig::default()
        };
        let vault = Self {
            service: VaultService::new(store, config).unwrap(),
            trigger,
        };
        for (method, path, body) in [
            ("PUT", "/secrets/s", json!({"value": "one"})),
            ("PUT", "/secrets/gone", json!({"value": "two"})),
            ("DELETE", "/secrets/gone", Value::Null),
            ("POST", "/keys/k/create", json!({"kty": "EC"})),
            ("POST", "/certificates/c/create", certificate("Self")),
            ("POST", "/certificates/p/create", certificate("Unknown")),
            ("PUT", "/certificates/contacts", contacts("old")),
            (
                "PUT",
                "/certificates/issuers/i",
                json!({"provider": "Test"}),
            ),
        ] {
            vault.ok(method, path, &body);
        }
        vault
    }

    fn send(&self, method: &str, path: &str, body: &Value) -> (u16, Value) {
        let target = format!("{path}?api-version=7.6");
        let mut request =
            VaultRequest::new(method, "127.0.0.1:10020", &target, UnixMillis::new(T0));
        if !body.is_null() {
            request = request.with_body(body.to_string());
        }
        let response = block_on(self.service.handle(request));
        (response.status, response.json().unwrap_or_default())
    }

    fn ok(&self, method: &str, path: &str, body: &Value) -> Value {
        let (status, reply) = self.send(method, path, body);
        assert!(status < 300, "{method} {path}: {status} {reply}");
        reply
    }

    /// Everything clients can read, without what is random in each vault.
    fn contents(&self) -> Vec<(&'static str, u16, Value)> {
        [
            "/secrets",
            "/secrets/s",
            "/secrets/s/versions",
            "/deletedsecrets",
            "/keys",
            "/keys/k",
            "/keys/k/versions",
            "/keys/k/rotationpolicy",
            "/deletedkeys",
            "/keys/new",
            "/certificates",
            "/certificates/c",
            "/certificates/c/versions",
            "/certificates/c/policy",
            "/certificates/c/pending",
            "/keys/c",
            "/secrets/c",
            "/certificates/new",
            "/certificates/new/pending",
            "/deletedcertificates",
            "/certificates/p/pending",
            "/certificates/contacts",
            "/certificates/issuers",
            "/certificates/issuers/i",
        ]
        .into_iter()
        .map(|path| {
            let (status, mut reply) = self.send("GET", path, &Value::Null);
            hide_random(&mut reply);
            (path, status, reply)
        })
        .collect()
    }
}

fn certificate(issuer: &str) -> Value {
    json!({"policy": {
        "issuer": {"name": issuer},
        "key_props": {"kty": "EC", "crv": "P-256"},
        "x509_props": {"subject": "CN=synthetic.invalid"},
    }})
}

fn contacts(name: &str) -> Value {
    json!({"contacts": [{"email": format!("{name}@example.invalid")}]})
}

/// Versions, key material and what is made from it differ from vault to vault.
fn hide_random(value: &mut Value) {
    match value {
        Value::Object(members) => {
            for (name, member) in members {
                let random = matches!(
                    name.as_str(),
                    "x" | "y" | "cer" | "csr" | "x5t" | "request_id"
                ) || name == "value" && member.as_str().is_some_and(|v| v.len() > 40);
                if random {
                    *member = "random".into();
                } else {
                    hide_random(member);
                }
            }
        }
        Value::Array(items) => items.iter_mut().for_each(hide_random),
        Value::String(text) => {
            *text = text
                .split('/')
                .map(|part| {
                    let version = part.len() == 32 && part.bytes().all(|b| b.is_ascii_hexdigit());
                    if version { "version" } else { part }
                })
                .collect::<Vec<_>>()
                .join("/");
        }
        _ => {}
    }
}

/// A method, a path, and a body that may first prepare the vault.
type Operation = (&'static str, &'static str, fn(&Vault) -> Value);

const OPERATIONS: &[Operation] = &[
    ("PUT", "/secrets/s", |_| json!({"value": "new"})),
    (
        "PATCH",
        "/secrets/s",
        |_| json!({"attributes": {"enabled": false}, "tags": {"a": "b"}, "contentType": "text/plain"}),
    ),
    ("DELETE", "/secrets/s", |_| Value::Null),
    ("POST", "/deletedsecrets/gone/recover", |_| Value::Null),
    ("DELETE", "/deletedsecrets/gone", |_| Value::Null),
    ("POST", "/secrets/restore", |vault| {
        let backup = vault.ok("POST", "/secrets/s/backup", &Value::Null);
        vault.ok("DELETE", "/secrets/s", &Value::Null);
        vault.ok("DELETE", "/deletedsecrets/s", &Value::Null);
        backup
    }),
    ("POST", "/keys/new/create", |_| json!({"kty": "EC"})),
    (
        "PATCH",
        "/keys/k",
        |_| json!({"attributes": {"enabled": false}, "tags": {"a": "b"}, "key_ops": ["sign"]}),
    ),
    ("POST", "/keys/k/rotate", |_| Value::Null),
    (
        "PUT",
        "/keys/k/rotationpolicy",
        |_| json!({"lifetimeActions": [{"trigger": {"timeAfterCreate": "P90D"}, "action": {"type": "Rotate"}}]}),
    ),
    ("DELETE", "/keys/k", |_| Value::Null),
    ("POST", "/certificates/new/create", |_| certificate("Self")),
    ("POST", "/certificates/c/create", |_| certificate("Self")),
    ("POST", "/certificates/new/create", |_| {
        certificate("Unknown")
    }),
    ("PATCH", "/certificates/c", |_| {
        json!({"attributes": {"enabled": false}, "tags": {"a": "b"},
               "policy": {"x509_props": {"subject": "CN=changed.invalid"}}})
    }),
    (
        "PATCH",
        "/certificates/c/policy",
        |_| json!({"x509_props": {"subject": "CN=changed.invalid"}}),
    ),
    ("DELETE", "/certificates/c", |_| Value::Null),
    (
        "PATCH",
        "/certificates/p/pending",
        |_| json!({"cancellation_requested": true}),
    ),
    ("DELETE", "/certificates/p/pending", |_| Value::Null),
    ("PUT", "/certificates/contacts", |_| contacts("new")),
    ("DELETE", "/certificates/contacts", |_| Value::Null),
    (
        "PUT",
        "/certificates/issuers/new",
        |_| json!({"provider": "Test"}),
    ),
    (
        "PATCH",
        "/certificates/issuers/i",
        |_| json!({"attributes": {"enabled": false}}),
    ),
    ("DELETE", "/certificates/issuers/i", |_| Value::Null),
];

#[test]
fn a_panic_at_any_store_call_changes_everything_or_nothing() {
    let mut half_done = Vec::new();
    for (method, path, body) in OPERATIONS {
        let undisturbed = Vault::new();
        let request = body(&undisturbed);
        let before = undisturbed.contents();
        undisturbed.ok(method, path, &request);
        let after = undisturbed.contents();
        assert_ne!(before, after, "{method} {path} changes something");

        for point in 2.. {
            let vault = Vault::new();
            let request = body(&vault);
            vault.trigger.arm(point);
            let outcome = catch_unwind(AssertUnwindSafe(|| vault.send(method, path, &request)));
            vault.trigger.arm(0);
            if outcome.is_ok() {
                assert!(point > 3, "{method} {path} never reached the store");
                break;
            }
            let found = vault.contents();
            if found != before && found != after {
                half_done.push(format!("{method} {path} at point {point}"));
            }
        }
    }
    assert!(half_done.is_empty(), "left half done: {half_done:#?}");
}
