# ADR-0006: Build Azcipher on Microsoft Oxidizer and `arty`

- **Status:** Accepted

## Context

[Azuifer ADR-0078](https://github.com/monk-eee/azuifer/blob/main/docs/adr.d/0078-full-oxidizer-platform-migration.md) established [Microsoft Oxidizer](https://github.com/microsoft/oxidizer) and `arty` as the runtime, observability, outbound HTTP, routing, error-handling, and dependency-injection platform for the `az*` emulator family. Because Azcipher is starting greenfield on [Azuniverse](https://github.com/monk-eee/azuniverse), adopting Oxidizer and `arty` from the first Cargo crate avoids carrying legacy `tokio`/`axum`/`reqwest`/`anyhow` seams that would later need migration.

## Decision and scope

Microsoft Oxidizer and `arty` are non-negotiable platform foundations for every Azcipher crate and for the `azcipher-server` binary:

- **Runtime and task spawning:** Boot the binary with the shared `arty` startup code in `azuniverse-runtime` (`boot`), which also owns `arty_tokio`, the passive socket and timer reactor, until native `arty` network drivers ship. Spawn tasks and blocking crypto work through its `exec` module. SQLite reads use a separate `StorePool` (`arty` and `anyspawn`). Library crates (`azcipher-wire`, `azcipher-crypto`, `azcipher-cert`, `azcipher-store`) must have zero normal dependencies on `tokio`.
- **Allocator, telemetry, and privacy:**
  - Wire `rallocator` (`0.5`) with `rallocator::rallocator!(backend = dynamic, default = system)` so Seismograph allocation telemetry works safely on every target (including non-4-KiB ARM64 Linux hosts) under `#![forbid(unsafe_code)]`.
  - Keep `seismograph` (`0.6`) monitoring disabled by default so the local emulator opens no diagnostics socket.
  - Use `observed` (`0.31`), `observed_destination_stdout` (`0.2`), and dev-only `observed_destination_memory` (`0.1`) for default-redacting structured logging.
  - Use `data_privacy` (`0.13`, `default-features = false`) behind safe `Sensitive` wrapper types for secret values, private keys, PFX passphrases, and bearer tokens (never expanding `data_privacy`'s unsafe classification macro).
- **Time and async testing:** Use `tick` (`0.10`, `SimpleClock` facade via `azuniverse-clock`, `test-util`/`ClockControl` in dev-dependencies) and dev-only `future_assert` (`0.1`).
- **Outbound HTTP and resilience:** Use `fetch` (`0.22`, `default-features = false`) with `fetch_hyper`/`fetch_tls` (`rustls` + `ring`), `seatbelt` (`0.13`), `seatbelt_http` (`0.14`), `recoverable` (`0.3`), `uniflight` (`0.10`), `layered` (`0.3`), and `templated_uri` (`0.7`) for JWKS retrieval and outbound event delivery. Do not add `reqwest` to production `[dependencies]`.
- **HTTP routing, errors, and DI:** Use `routerama` (`0.3`, `#[resolver]` and `FromQuery`), `http_extensions` (`0.16`), and `fundle` (`0.4`) in `azcipher-server` instead of `axum` or manual wiring. Use `ohno` (`0.5`, `app-err`) for CLI, startup, and internal error chains instead of `anyhow`; keep Azure Key Vault wire error enums strictly typed.
- **Health boundary:** Keep `/healthz` and `/readyz` behind a `process_health`-shaped trait boundary until Microsoft publishes `process_health` to crates.io (no git dependencies in `Cargo.toml`, honoring [deny.toml](../../deny.toml)).
- **Linux glibc target requirement:** Because `seismograph 0.6` (required by `arty`) calls `libc::backtrace` and does not compile on Linux `musl`, Linux release archives target `x86_64-unknown-linux-gnu` and `aarch64-unknown-linux-gnu` (built on `rust:1.100.0-bookworm`), and the container runtime targets `mcr.microsoft.com/azurelinux/distroless/base:3.0` (non-root `65532`). Alpine/`musl` is not a supported release target.
- **Safety invariant preserved:** Every crate keeps `unsafe_code = "forbid"`, `clippy::unwrap_used = "deny"`, and `clippy::expect_used = "deny"` outside tests. All required Oxidizer proc-macros (`rallocator!`, `#[arty::main]`, `#[routerama::resolver]`, `#[derive(FromQuery)]`, `#[ohno::error]`, `#[observed::event]`, `#[fundle::bundle]`) were pre-flighted in Azuifer ADR-0078 under `#![forbid(unsafe_code)]` on `rustc 1.100.0`.

## Alternatives and consequences

- **Start on raw `tokio` + `axum` + `reqwest` + `anyhow` and migrate later:** Rejected. Azuifer already paid the migration cost and proved the exact Oxidizer + `arty` crate set, `deny.toml` compatibility, and glibc portability boundary; adopting them from crate one keeps the family uniform and avoids rework.
- **Trade-off:** Static Linux `musl` / Alpine binaries are ruled out while `seismograph` requires `libc::backtrace`, and the Azure Linux container uses `distroless/base:3.0` rather than `distroless/minimal:3.0`.

## Verification criteria

- The [runtime](../../crates/azcipher-server/src/edge/runtime.rs) uses `arty` workers and a separate `StorePool` for blocking store work. The [edge tests](../../crates/azcipher-server/tests/http_replay/edge.rs) check request and blocking thread identities. Inspect direct dependency boundaries with `cargo metadata --locked --no-deps --format-version 1`.
- The [Release dry-run](https://github.com/monk-eee/azcipher/actions/runs/47443158204) built the `arty`/`routerama`/`fundle` binary on six native targets at `4e9c44e`. That build predates live SQLite wiring; it is neither six-target runtime evidence for subsequent changes nor a published image.
- `cargo deny --all-features --locked check` passes with zero license or git-source exceptions under `unsafe_code = "forbid"`.
- Linux builds and release smoke checks target `x86_64-unknown-linux-gnu`, `aarch64-unknown-linux-gnu`, and `mcr.microsoft.com/azurelinux/distroless/base:3.0`.
