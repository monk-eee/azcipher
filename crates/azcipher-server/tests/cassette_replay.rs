//! Offline replay of all 17 scrubbed Azure Key Vault cassettes against `VaultService`.
//!
//! Each cassette test drives `VaultService<MemoryVaultStore>` through the recorded scenario
//! with the same `VaultRequest` the HTTP edge will build, then checks every recorded field
//! (status, error and inner codes, message prefixes, top-level members, attribute key sets,
//! identifiers, paging) against the cassette. A cassette passes only when every recorded step
//! was asserted or explicitly excused with a reason.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "test helpers in this test-only crate should fail loudly"
)]

#[path = "cassette_replay/support.rs"]
mod support;

#[path = "cassette_replay/auth.rs"]
mod auth;
#[path = "cassette_replay/certificates.rs"]
mod certificates;
#[path = "cassette_replay/keys.rs"]
mod keys;
#[path = "cassette_replay/rbac.rs"]
mod rbac;
#[path = "cassette_replay/secrets.rs"]
mod secrets;
#[path = "cassette_replay/seeding.rs"]
mod seeding;
