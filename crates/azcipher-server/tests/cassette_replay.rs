//! Offline replay of all 17 scrubbed Azure Key Vault cassettes against `VaultService`.
//!
//! Each cassette test drives `VaultService<MemoryVaultStore>` through the recorded scenario
//! with the same `VaultRequest` the HTTP edge will build, then checks every recorded field
//! (status, error and inner codes, message prefixes, top-level members, attribute key sets,
//! identifiers, paging) against the cassette. A cassette passes only when every recorded step
//! was asserted or explicitly excused with a reason. The ADR-0010 modules (`seeding`,
//! `seed_platform`, `faults`, `lifecycle`) drive the same entry point for seeding, fault
//! injection and shared-clock behaviour that no cassette records.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "test helpers in this test-only crate should fail loudly"
)]

/// This driver calls `VaultService::handle` directly; `http_replay` runs the same scenarios
/// over loopback HTTPS.
pub const HTTP_DRIVER: bool = false;

#[path = "cassette_replay/support.rs"]
mod support;

#[path = "cassette_replay/auth.rs"]
mod auth;
#[path = "cassette_replay/certificates.rs"]
mod certificates;
#[path = "cassette_replay/faults.rs"]
mod faults;
#[path = "cassette_replay/keys.rs"]
mod keys;
#[path = "cassette_replay/lifecycle.rs"]
mod lifecycle;
#[path = "cassette_replay/rbac.rs"]
mod rbac;
#[path = "cassette_replay/secrets.rs"]
mod secrets;
#[path = "cassette_replay/seed_platform.rs"]
mod seed_platform;
#[path = "cassette_replay/seeding.rs"]
mod seeding;
