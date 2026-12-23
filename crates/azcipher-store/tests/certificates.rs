//! Managed certificate families (ADR-0008): atomic publication, ownership guards, whole-family
//! delete/recover/purge, pending operations, and independence of contacts and issuers.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "test helpers in this test-only crate should fail loudly"
)]

mod common;

use azcipher_store::{PageRequest, Payload, Policy, StoreErrorKind, VaultStore, VersionPatch};
use azcipher_wire::{
    Attributes, CertificateOperationStatus, CertificatePolicy, Contact, Contacts, ErrorCode,
    InnerErrorCode, IssuerBundle, KeyRotationPolicy, VaultHost,
};
use common::*;
use serde_json::json;

fn host() -> VaultHost {
    VaultHost::parse("127.0.0.1:10020").unwrap()
}

#[test]
fn wal_reopen_preserves_private_family_order_tombstones_and_failed_commits() {
    use azcipher_store::{RetentionDays, UnixMillis};
    use azuniverse_store::rusqlite::Connection;
    let dir = tempfile::tempdir().unwrap();
    let open = || sqlite(Some(dir.path()), RetentionDays::DEFAULT);
    let (v, n, gone) = (vault(), name("web"), name("deleted"));
    let now = UnixMillis::new(-123);
    let db = open();
    for seed in [9, 2] {
        issue(&db, &v, &n, family(seed), now);
    }
    let snapshot = ok(block_on(db.backup(&v, CERT, &n, now)));
    issue(&db, &v, &gone, family(4), now);
    let tomb = ok(block_on(db.delete(&v, CERT, &gone, now)));
    db.faults().fail_next_commit();
    assert_eq!(
        block_on(db.commit_certificate(&v, &n, family(3), None, now))
            .unwrap_err()
            .kind(),
        StoreErrorKind::CommitFailed
    );
    block_on(db.close()).unwrap();

    // Let all family writes succeed but fail SQLite's COMMIT, not just the command closure.
    let raw = Connection::open(dir.path().join("vault.db")).unwrap();
    assert_eq!(
        raw.query_row("PRAGMA journal_mode", [], |r| r.get::<_, String>(0))
            .unwrap(),
        "wal"
    );
    raw.execute_batch(
        "CREATE TABLE parent(id INTEGER PRIMARY KEY);
        CREATE TABLE child(id INTEGER REFERENCES parent(id) DEFERRABLE INITIALLY DEFERRED);
        CREATE TRIGGER reject_commit AFTER INSERT ON vault_objects
        BEGIN INSERT INTO child VALUES(1); END;",
    )
    .unwrap();
    drop(raw);
    let db = open();
    assert!(block_on(db.commit_certificate(&v, &n, family(5), None, now)).is_err());
    block_on(db.close()).unwrap();

    let db = open();
    assert_eq!(ok(block_on(db.backup(&v, CERT, &n, now))), snapshot);
    for kind in [CERT, KEY, SECRET] {
        let versions = ok(block_on(db.list_versions(
            &v,
            kind,
            &n,
            &PageRequest::default(),
            now,
        )));
        assert_eq!(
            versions
                .items
                .into_iter()
                .map(|view| view.record.version)
                .collect::<Vec<_>>(),
            [version(9), version(2)]
        );
        assert_eq!(
            ok(block_on(db.get(&v, kind, &n, None, now))).record.version,
            version(2)
        );
    }
    let view = ok(block_on(db.get(&v, KEY, &n, None, now)));
    assert_eq!(view.record.created, now);
    assert!(matches!(view.record.payload, Payload::Key(k) if k.d == family(2).key.d));
    assert_eq!(
        ok(block_on(db.get_policy(&v, CERT, &n, now))),
        Some(azcipher_store::Policy::Certificate(Box::new(
            family(2).policy
        )))
    );
    let deleted = ok(block_on(db.get_deleted(&v, CERT, &gone, now)));
    assert_eq!(
        (deleted.deleted, deleted.scheduled_purge),
        (now, tomb.scheduled_purge)
    );
    assert_eq!(
        domain_err(block_on(db.get(&v, SECRET, &gone, None, now))).status(),
        404
    );
    block_on(db.close()).unwrap();
}

/// Every member's current version, or `None` where absent.
fn family_versions(
    store: &impl VaultStore,
    n: &azcipher_wire::ObjectName,
    now: azcipher_store::UnixMillis,
) -> [Option<azcipher_wire::ObjectVersion>; 3] {
    [CERT, KEY, SECRET].map(|kind| {
        block_on(store.get(&vault(), kind, n, None, now))
            .unwrap()
            .ok()
            .map(|view| view.record.version)
    })
}

contract!(a_committed_family_shares_name_and_version_and_links_its_members);
fn a_committed_family_shares_name_and_version_and_links_its_members<S: Contract>(
    make: impl Fn() -> S + Sync,
) {
    let (store, clock, v, n) = (make(), TestClock::at(T0), vault(), name("web"));
    let view = issue(&store, &v, &n, family(1), clock.now());
    assert_eq!(
        family_versions(&store, &n, clock.now()),
        [Some(version(1)), Some(version(1)), Some(version(1))]
    );

    let bundle = view.certificate_bundle(&host()).unwrap();
    let suffix = format!("/web/{}", version(1));
    assert_eq!(
        bundle.kid.unwrap(),
        format!("https://127.0.0.1:10020/keys{suffix}")
    );
    assert_eq!(
        bundle.sid.unwrap(),
        format!("https://127.0.0.1:10020/secrets{suffix}")
    );
    assert!(
        bundle
            .policy
            .unwrap()
            .id
            .unwrap()
            .ends_with("/certificates/web/policy")
    );

    let key = ok(block_on(store.get(&v, KEY, &n, None, clock.now())));
    let key_bundle = key.key_bundle(&host()).unwrap();
    assert_eq!(key_bundle.managed, Some(true));
    assert!(
        key_bundle.key.d.is_none(),
        "responses carry public material only"
    );
    assert_eq!(key.attributes().exportable, Some(true));

    let secret = ok(block_on(store.get(&v, SECRET, &n, None, clock.now())));
    let secret_bundle = secret.secret_bundle(&host(), true);
    assert_eq!(secret_bundle.managed, Some(true));
    assert_eq!(
        secret_bundle.content_type.as_deref(),
        Some("application/x-pkcs12")
    );
    assert_eq!(
        secret_bundle.kid.unwrap(),
        format!("https://127.0.0.1:10020/keys{suffix}")
    );
    assert_eq!(secret_value(&secret), "synthetic-pfx-1");

    issue(&store, &v, &n, family(2), clock.now());
    assert_eq!(
        family_versions(&store, &n, clock.now()),
        [Some(version(2)), Some(version(2)), Some(version(2))]
    );
}

contract!(direct_writes_to_managed_members_are_forbidden_and_change_nothing);
fn direct_writes_to_managed_members_are_forbidden_and_change_nothing<S: Contract>(
    make: impl Fn() -> S + Sync,
) {
    let (store, clock, v, n) = (make(), TestClock::at(T0), vault(), name("guarded"));
    issue(&store, &v, &n, family(1), clock.now());
    let before_key = ok(block_on(store.get(&v, KEY, &n, None, clock.now()))).record;
    let before_secret = ok(block_on(store.get(&v, SECRET, &n, None, clock.now()))).record;
    let disable = || VersionPatch {
        attributes: Some(Attributes {
            enabled: Some(false),
            ..Attributes::default()
        }),
        tags: Some([("x".to_owned(), "y".to_owned())].into()),
        ..VersionPatch::default()
    };

    let secret_errors = [
        (
            domain_err(block_on(store.append(
                &v,
                SECRET,
                &n,
                secret_version(9, "x"),
                clock.now(),
            ))),
            "set",
        ),
        (
            domain_err(block_on(store.update(
                &v,
                SECRET,
                &n,
                None,
                disable(),
                clock.now(),
            ))),
            "update",
        ),
        (
            domain_err(block_on(store.delete(&v, SECRET, &n, clock.now()))),
            "delete",
        ),
        (
            domain_err(block_on(store.backup(&v, SECRET, &n, clock.now()))),
            "backup",
        ),
    ];
    for (error, verb) in secret_errors {
        assert_eq!(
            (error.status(), error.inner()),
            (403, Some(InnerErrorCode::SecretManagedByKeyVault))
        );
        assert!(error.message().starts_with(&format!("Operation \"{verb}\" is not allowed on this secret, since it is associated with a certificate.")));
    }
    let mut import = key_version(9);
    import.verb = "import";
    let key_errors = [
        (
            domain_err(block_on(store.append(
                &v,
                KEY,
                &n,
                key_version(9),
                clock.now(),
            ))),
            "create",
        ),
        (
            domain_err(block_on(store.append(&v, KEY, &n, import, clock.now()))),
            "import",
        ),
        (
            domain_err(block_on(store.update(
                &v,
                KEY,
                &n,
                None,
                disable(),
                clock.now(),
            ))),
            "update",
        ),
        (
            domain_err(block_on(store.delete(&v, KEY, &n, clock.now()))),
            "delete",
        ),
    ];
    for (error, verb) in key_errors {
        assert_eq!(
            (error.status(), error.inner()),
            (403, Some(InnerErrorCode::KeyManagedByKeyVault))
        );
        assert!(
            error
                .message()
                .starts_with(&format!("Operation \"{verb}\" is not allowed on this Key"))
        );
    }
    assert_eq!(
        ok(block_on(store.get(&v, KEY, &n, None, clock.now()))).record,
        before_key
    );
    assert_eq!(
        ok(block_on(store.get(&v, SECRET, &n, None, clock.now()))).record,
        before_secret
    );
}

contract!(certificate_updates_carry_enabled_state_to_the_backing_versions);
fn certificate_updates_carry_enabled_state_to_the_backing_versions<S: Contract>(
    make: impl Fn() -> S + Sync,
) {
    let (store, clock, v, n) = (make(), TestClock::at(T0), vault(), name("toggle"));
    issue(&store, &v, &n, family(1), clock.now());
    let patch = VersionPatch {
        attributes: Some(Attributes {
            enabled: Some(false),
            ..Attributes::default()
        }),
        ..VersionPatch::default()
    };
    ok(block_on(store.update(
        &v,
        CERT,
        &n,
        None,
        patch,
        clock.now(),
    )));
    for kind in [CERT, KEY, SECRET] {
        let view = ok(block_on(store.get(&v, kind, &n, None, clock.now())));
        assert_eq!(view.record.attributes.enabled, Some(false), "{kind:?}");
    }
}

contract!(an_update_stores_attributes_and_policy_together_or_not_at_all);
fn an_update_stores_attributes_and_policy_together_or_not_at_all<S: Contract>(
    make: impl Fn() -> S + Sync,
) {
    let (store, clock, v, n) = (make(), TestClock::at(T0), vault(), name("both"));
    issue(&store, &v, &n, family(1), clock.now());
    let patch = |policy| VersionPatch {
        attributes: Some(Attributes {
            enabled: Some(false),
            ..Attributes::default()
        }),
        policy: Some(policy),
        ..VersionPatch::default()
    };
    let read = || ok(block_on(store.get(&v, CERT, &n, None, clock.now())));
    let policy = Policy::Certificate(Box::new(CertificatePolicy {
        id: Some("changed".to_owned()),
        ..CertificatePolicy::default()
    }));
    let before = read();
    for unfit in [
        store.update(
            &v,
            CERT,
            &n,
            None,
            patch(Policy::KeyRotation(KeyRotationPolicy {
                id: None,
                lifetime_actions: Vec::new(),
                attributes: None,
            })),
            clock.now(),
        ),
        store.update(&v, KEY, &n, None, patch(policy.clone()), clock.now()),
    ] {
        assert!(!matches!(block_on(unfit), Ok(Ok(_))));
        assert_eq!(
            (read().record, read().policy),
            (before.record.clone(), before.policy.clone())
        );
    }
    let updated = ok(block_on(store.update(
        &v,
        CERT,
        &n,
        None,
        patch(policy.clone()),
        clock.now(),
    )));
    assert_eq!(updated.policy, Some(policy.clone()));
    let stored = read();
    assert_eq!(stored.record.attributes.enabled, Some(false));
    assert_eq!(stored.policy, Some(policy));
}
contract!(a_certificate_never_adopts_an_unrelated_key_or_secret);
fn a_certificate_never_adopts_an_unrelated_key_or_secret<S: Contract>(make: impl Fn() -> S + Sync) {
    let (store, clock, v) = (make(), TestClock::at(T0), vault());
    append(&store, &v, KEY, &name("taken"), key_version(1), clock.now());
    let error = domain_err(block_on(store.commit_certificate(
        &v,
        &name("taken"),
        family(2),
        None,
        clock.now(),
    )));
    assert_eq!(error.code(), ErrorCode::Conflict);
    assert_eq!(
        family_versions(&store, &name("taken"), clock.now()),
        [None, Some(version(1)), None]
    );

    append(
        &store,
        &v,
        SECRET,
        &name("deleted-secret"),
        secret_version(1, "s"),
        clock.now(),
    );
    ok(block_on(store.delete(
        &v,
        SECRET,
        &name("deleted-secret"),
        clock.now(),
    )));
    let reserved = domain_err(block_on(store.commit_certificate(
        &v,
        &name("deleted-secret"),
        family(2),
        None,
        clock.now(),
    )));
    assert_eq!(
        reserved.inner(),
        Some(InnerErrorCode::ObjectIsDeletedButRecoverable)
    );
    assert_eq!(
        family_versions(&store, &name("deleted-secret"), clock.now()),
        [None, None, None]
    );
}

contract!(a_failed_family_commit_leaves_all_three_members_unchanged);
fn a_failed_family_commit_leaves_all_three_members_unchanged<S: Contract>(
    make: impl Fn() -> S + Sync,
) {
    let (store, clock, v, n) = (make(), TestClock::at(T0), vault(), name("atomic"));
    issue(&store, &v, &n, family(1), clock.now());
    store.faults().fail_next_commit();
    let failed = block_on(store.commit_certificate(&v, &n, family(2), None, clock.now()));
    assert_eq!(failed.unwrap_err().kind(), StoreErrorKind::CommitFailed);
    assert_eq!(
        family_versions(&store, &n, clock.now()),
        [Some(version(1)), Some(version(1)), Some(version(1))]
    );
}

contract!(concurrent_snapshots_never_see_a_partial_family);
fn concurrent_snapshots_never_see_a_partial_family<S: Contract>(make: impl Fn() -> S + Sync) {
    let (store, clock, v, n) = (make(), TestClock::at(T0), vault(), name("observed"));
    let now = clock.now();
    issue(&store, &v, &n, family(1), now);
    std::thread::scope(|scope| {
        let writer = scope.spawn(|| {
            for seed in 2..=40u8 {
                issue(&store, &v, &n, family(seed), now);
            }
        });
        // A backup is one snapshot of all three members, so restoring it elsewhere must yield
        // a version-aligned family however the writer interleaves.
        while !writer.is_finished() {
            let blob = ok(block_on(store.backup(&v, CERT, &n, now)));
            let target = make();
            let restored = ok(block_on(target.restore(&v, CERT, &blob, now)));
            let current = Some(restored.record.version);
            assert_eq!(
                family_versions(&target, &n, now),
                [current.clone(), current.clone(), current]
            );
        }
    });
}

contract!(delete_recover_and_purge_move_the_whole_family_but_not_contacts_or_issuers);
fn delete_recover_and_purge_move_the_whole_family_but_not_contacts_or_issuers<S: Contract>(
    make: impl Fn() -> S + Sync,
) {
    let (store, clock, v, n) = (make(), TestClock::at(T0), vault(), name("family"));
    let contacts = Contacts {
        id: None,
        contacts: vec![Contact {
            email: "a@example.com".to_owned(),
            name: None,
            phone: None,
        }],
    };
    ok(block_on(store.set_contacts(
        &v,
        contacts.clone(),
        clock.now(),
    )));
    let issuer: IssuerBundle = serde_json::from_value(json!({"provider": "Test"})).unwrap();
    ok(block_on(store.set_issuer(
        &v,
        &name("issuer1"),
        issuer,
        clock.now(),
    )));
    ok(block_on(store.commit_certificate(
        &v,
        &n,
        family(1),
        Some(completed(1, clock.now())),
        clock.now(),
    )));

    ok(block_on(store.delete(&v, CERT, &n, clock.now())));
    assert_eq!(family_versions(&store, &n, clock.now()), [None, None, None]);
    assert_eq!(
        domain_err(block_on(store.get_pending(&v, &n, clock.now()))).code(),
        ErrorCode::PendingCertificateNotFound
    );
    // Backing names stay reserved; their tombstone is the certificate's.
    let key_reuse = domain_err(block_on(store.append(
        &v,
        KEY,
        &n,
        key_version(5),
        clock.now(),
    )));
    assert_eq!(
        key_reuse.inner(),
        Some(InnerErrorCode::ObjectIsDeletedButRecoverable)
    );
    let cert_reuse = domain_err(block_on(store.commit_certificate(
        &v,
        &n,
        family(5),
        None,
        clock.now(),
    )));
    assert_eq!(
        cert_reuse.inner(),
        Some(InnerErrorCode::ObjectIsDeletedButRecoverable)
    );
    assert_eq!(
        domain_err(block_on(store.get_deleted(&v, KEY, &n, clock.now()))).code(),
        ErrorCode::KeyNotFound
    );
    assert_eq!(ok(block_on(store.get_contacts(&v, clock.now()))), contacts);
    ok(block_on(store.get_issuer(
        &v,
        &name("issuer1"),
        clock.now(),
    )));

    ok(block_on(store.recover(&v, CERT, &n, clock.now())));
    assert_eq!(
        family_versions(&store, &n, clock.now()),
        [Some(version(1)), Some(version(1)), Some(version(1))]
    );
    assert_eq!(
        ok(block_on(store.get_pending(&v, &n, clock.now()))).status,
        CertificateOperationStatus::Completed
    );

    ok(block_on(store.delete(&v, CERT, &n, clock.now())));
    ok(block_on(store.purge(&v, CERT, &n, clock.now())));
    append(&store, &v, KEY, &n, key_version(6), clock.now());
    assert_eq!(ok(block_on(store.get_contacts(&v, clock.now()))), contacts);
    assert_eq!(
        ok(block_on(store.list_issuers(
            &v,
            &PageRequest::default(),
            clock.now()
        )))
        .items
        .len(),
        1
    );
}

fn completed(seed: u8, now: azcipher_store::UnixMillis) -> azcipher_store::PendingOperation {
    let mut operation = pending(seed, "self-request", now);
    operation.status = CertificateOperationStatus::Completed;
    operation.private_key = None;
    operation
}

contract!(merge_publishes_only_the_live_uncancelled_request);
fn merge_publishes_only_the_live_uncancelled_request<S: Contract>(make: impl Fn() -> S + Sync) {
    let (store, clock, v, n) = (make(), TestClock::at(T0), vault(), name("csr"));
    issue(&store, &v, &n, family(1), clock.now());
    ok(block_on(store.put_pending(
        &v,
        &n,
        pending(2, "req-a", clock.now()),
        clock.now(),
    )));
    // A pending request does not replace the issued version.
    assert_eq!(
        family_versions(&store, &n, clock.now())[0],
        Some(version(1))
    );

    // Replacing the request makes an old completion stale.
    ok(block_on(store.put_pending(
        &v,
        &n,
        pending(3, "req-b", clock.now()),
        clock.now(),
    )));
    let stale = domain_err(block_on(store.merge_pending(
        &v,
        &n,
        "req-a",
        family(2),
        clock.now(),
    )));
    assert_eq!(stale.code(), ErrorCode::PendingCertificateNotFound);
    let wrong_version = domain_err(block_on(store.merge_pending(
        &v,
        &n,
        "req-b",
        family(2),
        clock.now(),
    )));
    assert_eq!(wrong_version.code(), ErrorCode::PendingCertificateNotFound);

    let merged = ok(block_on(store.merge_pending(
        &v,
        &n,
        "req-b",
        family(3),
        clock.now(),
    )));
    assert_eq!(merged.record.version, version(3));
    assert_eq!(
        family_versions(&store, &n, clock.now()),
        [Some(version(3)), Some(version(3)), Some(version(3))]
    );
    let operation = ok(block_on(store.get_pending(&v, &n, clock.now())));
    assert_eq!(operation.status, CertificateOperationStatus::Completed);
    assert!(operation.private_key.is_none());

    let again = domain_err(block_on(store.merge_pending(
        &v,
        &n,
        "req-b",
        family(3),
        clock.now(),
    )));
    assert_eq!(
        (again.code(), again.message()),
        (ErrorCode::Conflict, "A pending object is already complete.")
    );
}

contract!(cancellation_and_deletion_prevent_publication);
fn cancellation_and_deletion_prevent_publication<S: Contract>(make: impl Fn() -> S + Sync) {
    let (store, clock, v, n) = (make(), TestClock::at(T0), vault(), name("cancel"));
    ok(block_on(store.put_pending(
        &v,
        &n,
        pending(1, "req", clock.now()),
        clock.now(),
    )));
    let cancelled = ok(block_on(store.request_cancellation(&v, &n, clock.now())));
    assert!(cancelled.cancellation_requested);
    assert_eq!(cancelled.status, CertificateOperationStatus::InProgress);
    let blocked = domain_err(block_on(store.merge_pending(
        &v,
        &n,
        "req",
        family(1),
        clock.now(),
    )));
    assert_eq!(blocked.code(), ErrorCode::Conflict);
    assert_eq!(family_versions(&store, &n, clock.now()), [None, None, None]);

    let removed = ok(block_on(store.delete_pending(&v, &n, clock.now())));
    assert!(matches!(removed.private_key.as_ref(), Some(jwk) if jwk.d.is_some()));
    for error in [
        domain_err(block_on(store.get_pending(&v, &n, clock.now()))),
        domain_err(block_on(store.delete_pending(&v, &n, clock.now()))),
        domain_err(block_on(store.merge_pending(
            &v,
            &n,
            "req",
            family(1),
            clock.now(),
        ))),
    ] {
        assert_eq!(error.code(), ErrorCode::PendingCertificateNotFound);
    }
    // A pending-only request never made a certificate.
    assert_eq!(
        domain_err(block_on(store.delete(&v, CERT, &n, clock.now()))).code(),
        ErrorCode::CertificateNotFound
    );
}

contract!(a_new_request_over_a_deleted_certificate_is_rejected);
fn a_new_request_over_a_deleted_certificate_is_rejected<S: Contract>(make: impl Fn() -> S + Sync) {
    let (store, clock, v, n) = (make(), TestClock::at(T0), vault(), name("tomb"));
    issue(&store, &v, &n, family(1), clock.now());
    ok(block_on(store.delete(&v, CERT, &n, clock.now())));
    let error = domain_err(block_on(store.put_pending(
        &v,
        &n,
        pending(2, "req", clock.now()),
        clock.now(),
    )));
    assert_eq!(
        error.message(),
        azcipher_wire::KeyVaultError::deleted_but_recoverable(CERT, "tomb").message()
    );
}

contract!(contacts_and_issuers_follow_their_recorded_lifecycles);
fn contacts_and_issuers_follow_their_recorded_lifecycles<S: Contract>(make: impl Fn() -> S + Sync) {
    let (store, clock, v) = (make(), TestClock::at(T0), vault());
    assert_eq!(
        domain_err(block_on(store.get_contacts(&v, clock.now()))).code(),
        ErrorCode::ContactsNotFound
    );
    ok(block_on(store.set_contacts(
        &v,
        Contacts::default(),
        clock.now(),
    )));
    ok(block_on(store.delete_contacts(&v, clock.now())));
    assert_eq!(
        domain_err(block_on(store.delete_contacts(&v, clock.now()))).code(),
        ErrorCode::ContactsNotFound
    );

    assert!(
        ok(block_on(store.list_issuers(
            &v,
            &PageRequest::default(),
            clock.now()
        )))
        .items
        .is_empty()
    );
    let issuer: IssuerBundle = serde_json::from_value(json!({"provider": "Test"})).unwrap();
    let created = ok(block_on(store.set_issuer(
        &v,
        &name("Iss"),
        issuer.clone(),
        clock.now(),
    )));
    clock.advance_ms(2_000);
    let updated = ok(block_on(store.set_issuer(
        &v,
        &name("iss"),
        issuer,
        clock.now(),
    )));
    let (first, second) = (created.attributes.unwrap(), updated.attributes.unwrap());
    assert_eq!(second.created, first.created);
    assert_eq!(second.updated, Some(first.updated.unwrap() + 2));
    ok(block_on(store.delete_issuer(&v, &name("ISS"), clock.now())));
    assert_eq!(
        domain_err(block_on(store.get_issuer(&v, &name("Iss"), clock.now()))).code(),
        ErrorCode::CertificateIssuerNotFound
    );
}

contract!(managed_secret_payload_is_the_bundle_value);
fn managed_secret_payload_is_the_bundle_value<S: Contract>(make: impl Fn() -> S + Sync) {
    let (store, clock, v, n) = (make(), TestClock::at(T0), vault(), name("payload"));
    issue(&store, &v, &n, family(4), clock.now());
    let certificate = ok(block_on(store.get(&v, CERT, &n, None, clock.now())));
    assert!(matches!(
        certificate.record.payload,
        Payload::Certificate(_)
    ));
    assert!(
        !format!(
            "{:?}",
            ok(block_on(store.get(&v, SECRET, &n, None, clock.now())))
        )
        .contains("synthetic-pfx-4")
    );
}
