//! Loopback HTTP replay of all 17 scrubbed Azure Key Vault cassettes (ADR-0009).
//!
//! Runs the very same scenario modules as `cassette_replay`, but every harness starts the real
//! `arty` + `routerama` edge on `127.0.0.1:0` over HTTPS and sends each step through a socket:
//! request serialization, `Host`-based vault routing, body bounds, the `401` challenge header,
//! `POST /rng`'s `404 text/html` page, JSON omissions and empty `204` bodies are all observed
//! after HTTP parsing. The `edge` module adds the transport-only proofs: `arty` worker thread
//! identity, blocking offload, signed `--auth jwks` tokens and the admin listener.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "test helpers in this test-only crate should fail loudly"
)]

/// Every harness in this crate drives the loopback HTTPS edge.
pub const HTTP_DRIVER: bool = true;

#[path = "cassette_replay/support.rs"]
mod support;

#[path = "cassette_replay/auth.rs"]
mod auth;
#[path = "cassette_replay/certificates.rs"]
mod certificates;
#[path = "http_replay/edge.rs"]
mod edge;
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
