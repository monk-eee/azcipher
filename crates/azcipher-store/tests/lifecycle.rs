//! Secret and key history contracts: versions, soft delete, purge deadlines, sweeps, faults,
//! and paging, all driven by a frozen `tick` clock.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "test helpers in this test-only crate should fail loudly"
)]

mod common;

use azcipher_store::{PageRequest, Policy, StoreErrorKind, VersionPatch};
use azcipher_wire::{
    Attributes, ErrorCode, InnerErrorCode, KeyOperation, KeyRotationPolicy, ObjectKind,
    RecoveryLevel,
};
use common::*;

const SECRET: ObjectKind = ObjectKind::Secret;
const KEY: ObjectKind = ObjectKind::Key;

contract!(same_millisecond_versions_keep_insertion_order_and_the_latest_pointer);
fn same_millisecond_versions_keep_insertion_order_and_the_latest_pointer<S: Contract>(
    make: impl Fn() -> S + Sync,
) {
    let (store, clock, v, n) = (make(), TestClock::at(T0), vault(), name("tied"));
    // Version 9 sorts after version 1 lexically; insertion order must still win.
    ok(block_on(store.append(
        &v,
        SECRET,
        &n,
        secret_version(9, "first"),
        clock.now(),
    )));
    ok(block_on(store.append(
        &v,
        SECRET,
        &n,
        secret_version(1, "second"),
        clock.now(),
    )));

    let latest = ok(block_on(store.get(&v, SECRET, &n, None, clock.now())));
    assert_eq!(latest.record.version, version(1));
    assert_eq!(secret_value(&latest), "second");
    let older = ok(block_on(store.get(
        &v,
        SECRET,
        &n,
        Some(&version(9)),
        clock.now(),
    )));
    assert_eq!(secret_value(&older), "first");

    let versions = ok(block_on(store.list_versions(
        &v,
        SECRET,
        &n,
        &PageRequest::default(),
        clock.now(),
    )));
    let ids: Vec<_> = versions
        .items
        .iter()
        .map(|view| view.record.version.clone())
        .collect();
    assert_eq!(ids, [version(9), version(1)]);
    assert!(
        versions
            .items
            .iter()
            .all(|view| view.record.created == clock.now())
    );

    let attributes = latest.attributes();
    assert_eq!(attributes.created, Some(T0 / 1000));
    assert_eq!(
        attributes.recovery_level,
        Some(RecoveryLevel::RecoverablePurgeable)
    );
    assert_eq!(attributes.recoverable_days, Some(90));

    let duplicate = domain_err(block_on(store.append(
        &v,
        SECRET,
        &n,
        secret_version(9, "x"),
        clock.now(),
    )));
    assert_eq!(duplicate.code(), ErrorCode::Conflict);
}

contract!(names_are_case_insensitive_and_missing_objects_are_not_found);
fn names_are_case_insensitive_and_missing_objects_are_not_found<S: Contract>(
    make: impl Fn() -> S + Sync,
) {
    let (store, clock, v) = (make(), TestClock::at(T0), vault());
    ok(block_on(store.append(
        &v,
        SECRET,
        &name("MixedCase"),
        secret_version(1, "a"),
        clock.now(),
    )));
    let view = ok(block_on(store.get(
        &v,
        SECRET,
        &name("mixedcase"),
        None,
        clock.now(),
    )));
    assert_eq!(view.name.as_str(), "MixedCase");

    let missing = domain_err(block_on(store.get(
        &v,
        SECRET,
        &name("nope"),
        None,
        clock.now(),
    )));
    assert_eq!(missing.code(), ErrorCode::SecretNotFound);
    let missing_version = domain_err(block_on(store.get(
        &v,
        SECRET,
        &name("MixedCase"),
        Some(&version(7)),
        clock.now(),
    )));
    assert_eq!(missing_version.code(), ErrorCode::SecretNotFound);
    let other_kind = domain_err(block_on(store.get(
        &v,
        KEY,
        &name("MixedCase"),
        None,
        clock.now(),
    )));
    assert_eq!(other_kind.code(), ErrorCode::KeyNotFound);
}

contract!(update_patches_in_place_without_a_new_version);
fn update_patches_in_place_without_a_new_version<S: Contract>(make: impl Fn() -> S + Sync) {
    let (store, clock, v, n) = (make(), TestClock::at(T0), vault(), name("patched"));
    ok(block_on(store.append(
        &v,
        KEY,
        &n,
        key_version(1),
        clock.now(),
    )));
    clock.advance_ms(5_000);
    let patch = VersionPatch {
        attributes: Some(Attributes {
            enabled: Some(false),
            ..Attributes::default()
        }),
        tags: Some([("a".to_owned(), "b".to_owned())].into()),
        key_ops: Some(vec![KeyOperation::Sign]),
        ..VersionPatch::default()
    };
    let view = ok(block_on(store.update(
        &v,
        KEY,
        &n,
        None,
        patch,
        clock.now(),
    )));
    assert_eq!(view.record.version, version(1));
    assert_eq!(view.record.attributes.enabled, Some(false));
    assert_eq!(view.record.created.get(), T0);
    assert_eq!(view.record.updated.get(), T0 + 5_000);
    let versions = ok(block_on(store.list_versions(
        &v,
        KEY,
        &n,
        &PageRequest::default(),
        clock.now(),
    )));
    assert_eq!(versions.items.len(), 1);

    let bad = block_on(store.update(
        &v,
        SECRET,
        &n,
        None,
        VersionPatch {
            key_ops: Some(vec![]),
            ..VersionPatch::default()
        },
        clock.now(),
    ));
    assert_eq!(bad.unwrap_err().kind(), StoreErrorKind::InvalidCommand);
}

contract!(delete_moves_every_version_and_recover_restores_the_same_history);
fn delete_moves_every_version_and_recover_restores_the_same_history<S: Contract>(
    make: impl Fn() -> S + Sync,
) {
    let (store, clock, v, n) = (make(), TestClock::at(T0), vault(), name("hist"));
    ok(block_on(store.append(
        &v,
        SECRET,
        &n,
        secret_version(1, "one"),
        clock.now(),
    )));
    ok(block_on(store.append(
        &v,
        SECRET,
        &n,
        secret_version(2, "two"),
        clock.now(),
    )));
    clock.advance_ms(1_000);

    let deleted = ok(block_on(store.delete(&v, SECRET, &n, clock.now())));
    assert_eq!(deleted.deleted.get(), T0 + 1_000);
    assert_eq!(deleted.scheduled_purge.get(), T0 + 1_000 + 90 * DAY_MS);
    assert_eq!(deleted.object.record.version, version(2));
    let host = azcipher_wire::VaultHost::parse("team-a.vault.localhost:10020").unwrap();
    assert_eq!(
        deleted.deletion(&host).recovery_id,
        "https://team-a.vault.localhost:10020/deletedsecrets/hist"
    );

    // Hidden immediately, and the name is reserved.
    for probe in [Some(version(1)), Some(version(2)), None] {
        let error = domain_err(block_on(store.get(
            &v,
            SECRET,
            &n,
            probe.as_ref(),
            clock.now(),
        )));
        assert_eq!(error.code(), ErrorCode::SecretNotFound);
    }
    assert!(
        ok(block_on(store.list(
            &v,
            SECRET,
            &PageRequest::default(),
            clock.now()
        )))
        .items
        .is_empty()
    );
    let reuse = domain_err(block_on(store.append(
        &v,
        SECRET,
        &n,
        secret_version(3, "x"),
        clock.now(),
    )));
    assert_eq!(reuse.code(), ErrorCode::Conflict);
    assert_eq!(
        reuse.inner(),
        Some(InnerErrorCode::ObjectIsDeletedButRecoverable)
    );

    let listed = ok(block_on(store.list_deleted(
        &v,
        SECRET,
        &PageRequest::default(),
        clock.now(),
    )));
    assert_eq!(listed.items.len(), 1);
    ok(block_on(store.get_deleted(&v, SECRET, &n, clock.now())));

    let recovered = ok(block_on(store.recover(&v, SECRET, &n, clock.now())));
    assert_eq!(recovered.record.version, version(2));
    let versions = ok(block_on(store.list_versions(
        &v,
        SECRET,
        &n,
        &PageRequest::default(),
        clock.now(),
    )));
    let values: Vec<_> = versions.items.iter().map(secret_value).collect();
    assert_eq!(values, ["one", "two"]);
    assert_eq!(
        domain_err(block_on(store.get_deleted(&v, SECRET, &n, clock.now()))).code(),
        ErrorCode::SecretNotFound
    );
}

contract!(purge_releases_the_name_and_missing_tombstones_are_not_found);
fn purge_releases_the_name_and_missing_tombstones_are_not_found<S: Contract>(
    make: impl Fn() -> S + Sync,
) {
    let (store, clock, v, n) = (make(), TestClock::at(T0), vault(), name("gone"));
    ok(block_on(store.append(
        &v,
        KEY,
        &n,
        key_version(1),
        clock.now(),
    )));
    ok(block_on(store.delete(&v, KEY, &n, clock.now())));
    ok(block_on(store.purge(&v, KEY, &n, clock.now())));
    for error in [
        domain_err(block_on(store.purge(&v, KEY, &n, clock.now()))),
        domain_err(block_on(store.recover(&v, KEY, &n, clock.now()))),
        domain_err(block_on(store.get_deleted(&v, KEY, &n, clock.now()))),
    ] {
        assert_eq!(error.code(), ErrorCode::KeyNotFound);
    }
    let fresh = ok(block_on(store.append(
        &v,
        KEY,
        &n,
        key_version(2),
        clock.now(),
    )));
    assert_eq!(fresh.record.version, version(2));
}

contract!(a_tombstone_is_visible_one_millisecond_before_its_deadline_and_absent_at_it);
fn a_tombstone_is_visible_one_millisecond_before_its_deadline_and_absent_at_it<S: Contract>(
    make: impl Fn() -> S + Sync,
) {
    let (store, clock, v, n) = (make(), TestClock::at(T0), vault(), name("deadline"));
    ok(block_on(store.append(
        &v,
        SECRET,
        &n,
        secret_version(1, "v"),
        clock.now(),
    )));
    let purge_at = ok(block_on(store.delete(&v, SECRET, &n, clock.now()))).scheduled_purge;
    let before = purge_at.checked_add_millis(-1).unwrap();

    ok(block_on(store.get_deleted(&v, SECRET, &n, before)));
    assert_eq!(
        ok(block_on(store.list_deleted(
            &v,
            SECRET,
            &PageRequest::default(),
            before
        )))
        .items
        .len(),
        1
    );
    let reserved = domain_err(block_on(store.append(
        &v,
        SECRET,
        &n,
        secret_version(2, "x"),
        before,
    )));
    assert_eq!(
        reserved.inner(),
        Some(InnerErrorCode::ObjectIsDeletedButRecoverable)
    );

    assert!(
        ok(block_on(store.list_deleted(
            &v,
            SECRET,
            &PageRequest::default(),
            purge_at
        )))
        .items
        .is_empty()
    );
    assert_eq!(
        domain_err(block_on(store.recover(&v, SECRET, &n, purge_at))).code(),
        ErrorCode::SecretNotFound
    );
    // The reserving write reclaims the due tombstone itself.
    ok(block_on(store.append(
        &v,
        SECRET,
        &n,
        secret_version(2, "new"),
        purge_at,
    )));
}

contract!(the_sweep_alone_honours_the_deadline_and_its_bound);
fn the_sweep_alone_honours_the_deadline_and_its_bound<S: Contract>(make: impl Fn() -> S + Sync) {
    let (store, clock, v) = (make(), TestClock::at(T0), vault());
    for raw in ["a", "b", "c"] {
        ok(block_on(store.append(
            &v,
            SECRET,
            &name(raw),
            secret_version(1, raw),
            clock.now(),
        )));
        ok(block_on(store.delete(&v, SECRET, &name(raw), clock.now())));
    }
    let purge_at = clock.now().checked_add_millis(90 * DAY_MS).unwrap();
    let before = purge_at.checked_add_millis(-1).unwrap();
    assert_eq!(block_on(store.sweep_expired(before, 10)).unwrap().purged, 0);

    let first = block_on(store.sweep_expired(purge_at, 2)).unwrap();
    assert_eq!((first.purged, first.more_due), (2, true));
    let second = block_on(store.sweep_expired(purge_at, 2)).unwrap();
    assert_eq!((second.purged, second.more_due), (1, false));
    // Each sweep's `now` is rechecked: an old pass after the deadline finds nothing.
    assert_eq!(
        block_on(store.sweep_expired(purge_at, 2)).unwrap().purged,
        0
    );
}

contract!(sweeps_racing_name_reuse_never_remove_the_winner);
fn sweeps_racing_name_reuse_never_remove_the_winner<S: Contract>(make: impl Fn() -> S + Sync) {
    let (db, v, n, now) = (make(), vault(), name("race"), TestClock::at(T0).now());
    for action in ["restore", "create", "recover"] {
        ok(block_on(db.append(
            &v,
            SECRET,
            &n,
            secret_version(1, "old"),
            now,
        )));
        let backup = ok(block_on(db.backup(&v, SECRET, &n, now)));
        let due = ok(block_on(db.delete(&v, SECRET, &n, now))).scheduled_purge;
        let barrier = std::sync::Barrier::new(2);
        std::thread::scope(|threads| {
            let sweep = threads.spawn(|| {
                barrier.wait();
                block_on(db.sweep_expired(due, 1)).unwrap()
            });
            barrier.wait();
            let acquired = match action {
                "create" => block_on(db.append(&v, SECRET, &n, secret_version(2, "new"), due)),
                "restore" => block_on(db.restore(&v, SECRET, &backup, due)),
                _ => block_on(db.recover(&v, SECRET, &n, now)),
            }
            .unwrap();
            let purged = sweep.join().unwrap().purged;
            let result = block_on(db.get(&v, SECRET, &n, None, due)).unwrap();
            if action == "recover" && purged == 1 {
                assert_eq!(acquired.unwrap_err().status(), 404);
                assert_eq!(result.unwrap_err().status(), 404);
            } else {
                let winner = acquired.unwrap();
                assert_eq!(
                    winner.record.version,
                    version(if action == "create" { 2 } else { 1 })
                );
                assert_eq!(result.unwrap().record, winner.record);
                ok(block_on(db.delete(&v, SECRET, &n, due)));
                ok(block_on(db.purge(&v, SECRET, &n, due)));
            }
        });
    }
}

contract!(stale_sweeps_never_erase_recovered_or_recreated_histories);
fn stale_sweeps_never_erase_recovered_or_recreated_histories<S: Contract>(
    make: impl Fn() -> S + Sync,
) {
    let (store, clock, v, n) = (make(), TestClock::at(T0), vault(), name("race"));
    ok(block_on(store.append(
        &v,
        SECRET,
        &n,
        secret_version(1, "kept"),
        clock.now(),
    )));
    let first_purge = ok(block_on(store.delete(&v, SECRET, &n, clock.now()))).scheduled_purge;

    // Recover wins: a sweep sampled at the old deadline has nothing to remove.
    ok(block_on(store.recover(&v, SECRET, &n, clock.now())));
    assert_eq!(
        block_on(store.sweep_expired(first_purge, 10))
            .unwrap()
            .purged,
        0
    );
    assert_eq!(
        secret_value(&ok(block_on(store.get(&v, SECRET, &n, None, first_purge)))),
        "kept"
    );

    // A recreated-then-deleted history has a later deadline the stale sweep must respect.
    let later = TestClock::at(T0 + DAY_MS);
    let second_purge = ok(block_on(store.delete(&v, SECRET, &n, later.now()))).scheduled_purge;
    assert!(second_purge > first_purge);
    assert_eq!(
        block_on(store.sweep_expired(first_purge, 10))
            .unwrap()
            .purged,
        0
    );
    ok(block_on(store.get_deleted(&v, SECRET, &n, first_purge)));
    assert_eq!(
        block_on(store.sweep_expired(second_purge, 10))
            .unwrap()
            .purged,
        1
    );
}

contract!(object_is_being_deleted_is_only_an_injected_transient_fault);
fn object_is_being_deleted_is_only_an_injected_transient_fault<S: Contract>(
    make: impl Fn() -> S + Sync,
) {
    let (store, clock, v, n) = (make(), TestClock::at(T0), vault(), name("flaky"));
    ok(block_on(store.append(
        &v,
        SECRET,
        &n,
        secret_version(1, "v"),
        clock.now(),
    )));
    ok(block_on(store.delete(&v, SECRET, &n, clock.now())));

    store.faults().set_object_is_being_deleted(true);
    let errors = [
        domain_err(block_on(store.recover(&v, SECRET, &n, clock.now()))),
        domain_err(block_on(store.purge(&v, SECRET, &n, clock.now()))),
        domain_err(block_on(store.get_deleted(&v, SECRET, &n, clock.now()))),
        domain_err(block_on(store.append(
            &v,
            SECRET,
            &n,
            secret_version(2, "x"),
            clock.now(),
        ))),
    ];
    for error in errors {
        assert_eq!(error.code(), ErrorCode::Conflict);
        assert_eq!(error.message(), "Secret flaky is currently being deleted.");
    }

    // Retrying without the fault observes the committed state.
    store.faults().set_object_is_being_deleted(false);
    let reuse = domain_err(block_on(store.append(
        &v,
        SECRET,
        &n,
        secret_version(2, "x"),
        clock.now(),
    )));
    assert_eq!(
        reuse.inner(),
        Some(InnerErrorCode::ObjectIsDeletedButRecoverable)
    );
    ok(block_on(store.recover(&v, SECRET, &n, clock.now())));
}

contract!(an_injected_commit_failure_is_a_store_error_and_changes_nothing);
fn an_injected_commit_failure_is_a_store_error_and_changes_nothing<S: Contract>(
    make: impl Fn() -> S + Sync,
) {
    let (store, clock, v, n) = (make(), TestClock::at(T0), vault(), name("atomic"));
    ok(block_on(store.append(
        &v,
        SECRET,
        &n,
        secret_version(1, "v1"),
        clock.now(),
    )));
    store.faults().fail_next_commit();
    let failed = block_on(store.append(&v, SECRET, &n, secret_version(2, "v2"), clock.now()));
    assert_eq!(failed.unwrap_err().kind(), StoreErrorKind::CommitFailed);
    let current = ok(block_on(store.get(&v, SECRET, &n, None, clock.now())));
    assert_eq!(current.record.version, version(1));
    // The fault is one-shot.
    ok(block_on(store.append(
        &v,
        SECRET,
        &n,
        secret_version(2, "v2"),
        clock.now(),
    )));
}

contract!(concurrent_creates_of_one_name_all_commit_in_some_order);
fn concurrent_creates_of_one_name_all_commit_in_some_order<S: Contract>(
    make: impl Fn() -> S + Sync,
) {
    let (store, clock, v, n) = (make(), TestClock::at(T0), vault(), name("contended"));
    let now = clock.now();
    std::thread::scope(|scope| {
        for seed in 1..=8u8 {
            let (store, v, n) = (&store, &v, &n);
            scope.spawn(move || {
                ok(block_on(store.append(
                    v,
                    SECRET,
                    n,
                    secret_version(seed, "v"),
                    now,
                )))
            });
        }
    });
    let versions = ok(block_on(store.list_versions(
        &v,
        SECRET,
        &n,
        &PageRequest::default(),
        now,
    )));
    assert_eq!(versions.items.len(), 8);
    let latest = ok(block_on(store.get(&v, SECRET, &n, None, now)));
    assert_eq!(
        Some(&latest.record.version),
        versions.items.last().map(|view| &view.record.version)
    );
}

contract!(lists_page_deterministically_and_reject_foreign_tokens);
fn lists_page_deterministically_and_reject_foreign_tokens<S: Contract>(
    make: impl Fn() -> S + Sync,
) {
    let (store, clock, v) = (make(), TestClock::at(T0), vault());
    for raw in ["c", "A", "b"] {
        ok(block_on(store.append(
            &v,
            SECRET,
            &name(raw),
            secret_version(1, raw),
            clock.now(),
        )));
    }
    let request = |token| PageRequest {
        max_results: Some("2".parse().unwrap()),
        token,
    };
    let first = ok(block_on(store.list(
        &v,
        SECRET,
        &request(None),
        clock.now(),
    )));
    let names: Vec<_> = first
        .items
        .iter()
        .map(|view| view.name.to_string())
        .collect();
    assert_eq!(names, ["A", "b"]);
    let token = first.next.unwrap();
    let second = ok(block_on(store.list(
        &v,
        SECRET,
        &request(Some(token.clone())),
        clock.now(),
    )));
    assert_eq!(second.items.len(), 1);
    assert!(second.next.is_none());

    let foreign = domain_err(block_on(store.list(
        &v,
        KEY,
        &request(Some(token.clone())),
        clock.now(),
    )));
    assert_eq!(foreign.message(), "Invalid skip token");
    let deleted = domain_err(block_on(store.list_deleted(
        &v,
        SECRET,
        &request(Some(token)),
        clock.now(),
    )));
    assert_eq!(deleted.message(), "Invalid skip token");
}

contract!(
    vaults_are_isolated_and_retention_is_configurable,
    azcipher_store::RetentionDays::new(7).unwrap()
);
fn vaults_are_isolated_and_retention_is_configurable<S: Contract>(make: impl Fn() -> S + Sync) {
    let store = make();
    let clock = TestClock::at(T0);
    let other: azcipher_wire::VaultName = "team-b".parse().unwrap();
    let n = name("shared");
    ok(block_on(store.append(
        &vault(),
        SECRET,
        &n,
        secret_version(1, "a"),
        clock.now(),
    )));
    ok(block_on(store.append(
        &other,
        SECRET,
        &n,
        secret_version(1, "b"),
        clock.now(),
    )));
    let deleted = ok(block_on(store.delete(&vault(), SECRET, &n, clock.now())));
    assert_eq!(
        deleted.scheduled_purge.get() - deleted.deleted.get(),
        7 * DAY_MS
    );
    assert_eq!(
        deleted.object.attributes().recovery_level,
        Some(RecoveryLevel::CustomizedRecoverablePurgeable)
    );
    assert_eq!(
        secret_value(&ok(block_on(store.get(
            &other,
            SECRET,
            &n,
            None,
            clock.now()
        )))),
        "b"
    );
}

contract!(rotation_policies_are_stored_per_key_name);
fn rotation_policies_are_stored_per_key_name<S: Contract>(make: impl Fn() -> S + Sync) {
    let (store, clock, v, n) = (make(), TestClock::at(T0), vault(), name("rotating"));
    ok(block_on(store.append(
        &v,
        KEY,
        &n,
        key_version(1),
        clock.now(),
    )));
    assert_eq!(
        ok(block_on(store.get_policy(&v, KEY, &n, clock.now()))),
        None
    );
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
    ok(block_on(store.append(
        &v,
        KEY,
        &n,
        key_version(2),
        clock.now(),
    )));
    assert_eq!(
        ok(block_on(store.get_policy(&v, KEY, &n, clock.now()))),
        Some(policy.clone())
    );
    let wrong = block_on(store.set_policy(&v, SECRET, &n, policy, clock.now()));
    assert_eq!(wrong.unwrap_err().kind(), StoreErrorKind::InvalidCommand);
}
