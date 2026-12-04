//! Seeding through the platform `azuniverse-seed` loader and `apply_all` ([ADR-0010]
//! verification 1): bounded file loading, idempotent replay, zero-write rejection, typed
//! mid-apply failures and redacted diagnostics.
//!
//! [ADR-0010]: https://github.com/monk-eee/azcipher/blob/main/docs/adr.d/0010-seeding-fault-injection-and-sdk-matrix.md

use crate::support::*;
use azcipher_server::{ApplyReport, Seed, SeedFailure};
use serde_json::json;
use std::path::PathBuf;

const SENTINEL: &str = "synthetic-seed-sentinel-4f1d";

fn seed_text() -> String {
    format!(
        r#"
[vault]
name = "default"

[[secrets]]
name = "first"
value = "{SENTINEL}"

[[secrets]]
name = "second"
value = "{SENTINEL}-2"

[[keys]]
name = "seeded-ec"
kty = "EC"
curve = "P-256"
"#
    )
}

/// A seed file in the system temporary directory, removed on drop.
struct SeedFile(PathBuf);

impl SeedFile {
    fn new(tag: &str, text: &str) -> Self {
        let path =
            std::env::temp_dir().join(format!("azcipher-seed-{}-{tag}.toml", std::process::id()));
        std::fs::write(&path, text).unwrap();
        Self(path)
    }
}

impl Drop for SeedFile {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

fn apply(harness: &Harness, file: &SeedFile) -> Result<ApplyReport, SeedFailure> {
    let seed = Seed::load(&file.0).map_err(SeedFailure::Invalid)?;
    block_on(harness.service.apply_seed(&seed, harness.now()))
}

fn report(created: usize, unchanged: usize) -> ApplyReport {
    ApplyReport {
        created,
        unchanged,
        skipped: 0,
    }
}

#[test]
fn a_loaded_seed_file_applies_once_and_replays_as_a_noop() {
    let harness = Harness::new();
    let file = SeedFile::new("replay", &seed_text());
    assert_eq!(apply(&harness, &file).unwrap(), report(3, 0));
    let key = harness.send("GET", "/keys/seeded-ec", None);

    let replay = apply(&harness, &file).unwrap();
    assert!(replay.is_noop());
    assert_eq!(replay, report(0, 3));
    let changed = SeedFile::new("changed", &seed_text().replace("P-256", "P-384"));
    assert_eq!(apply(&harness, &changed).unwrap(), report(0, 3));
    let after = harness.send("GET", "/keys/seeded-ec", None);
    assert_eq!(after.version(), key.version());
    assert_eq!(
        after.body["key"]["crv"],
        json!("P-256"),
        "never overwritten"
    );
}

#[test]
fn an_invalid_file_writes_nothing_and_names_no_value() {
    let harness = Harness::new();
    let file = SeedFile::new("invalid", &seed_text().replace("P-256", "P-192"));
    let failure = apply(&harness, &file).unwrap_err();
    assert!(matches!(failure, SeedFailure::Invalid(_)), "{failure}");
    assert!(
        failure.to_string().starts_with("[[keys]][0].curve"),
        "{failure}"
    );
    assert!(!format!("{failure} {failure:?}").contains(SENTINEL));
    assert_eq!(harness.send("GET", "/secrets/first", None).status, 404);
}

#[test]
fn malformed_toml_reports_an_offset_without_the_secret_value() {
    for (tag, text) in [
        (
            "unclosed",
            format!("[vault]\nname = \"default\"\n[[secrets]]\nname = \"a\"\nvalue = \"{SENTINEL}"),
        ),
        (
            "unknown",
            format!(
                "[vault]\nname = \"default\"\n[[secrets]]\nname = \"a\"\nvalue = \"{SENTINEL}\"\nbogus = 1\n"
            ),
        ),
    ] {
        let file = SeedFile::new(tag, &text);
        let message = Seed::load(&file.0).unwrap_err().to_string();
        assert!(
            message.starts_with("invalid azcipher.toml at byte offset"),
            "{message}"
        );
        assert!(!message.contains(SENTINEL), "{message}");
    }
}

#[test]
fn a_mid_apply_store_failure_reports_its_index_and_prior_counts() {
    let harness = Harness::new();
    harness.send(
        "PUT",
        "/secrets/first",
        Some(json!({"value": "operator-owned"})),
    );
    harness.service.store().faults().fail_next_commit();
    let file = SeedFile::new("mid-apply", &seed_text());

    let Err(SeedFailure::Apply(error)) = apply(&harness, &file) else {
        panic!("expected a mid-apply failure");
    };
    assert_eq!(error.index, 1);
    assert_eq!(error.source.at, "[[secrets]][1]");
    assert_eq!(error.completed, report(0, 1));
    let shown = SeedFailure::Apply(error);
    let message = shown.to_string();
    assert!(message.starts_with("[[secrets]][1]:"), "{message}");
    assert!(
        message.contains("created 0, unchanged 1, skipped 0"),
        "{message}"
    );
    assert!(!format!("{message} {shown:?}").contains(SENTINEL));
    assert_eq!(harness.send("GET", "/secrets/second", None).status, 404);
    assert_eq!(harness.send("GET", "/keys/seeded-ec", None).status, 404);

    assert_eq!(
        apply(&harness, &file).unwrap(),
        report(2, 1),
        "restart finishes"
    );
    let first = harness.send("GET", "/secrets/first", None);
    assert_eq!(first.str("/value"), "operator-owned");
}
