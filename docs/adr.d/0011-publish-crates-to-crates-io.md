# ADR-0011: Publish the five Azcipher crates to crates.io

- **Status:** Proposed

## Context

Azcipher v0.1.0 ships native archives, a container image and a Homebrew formula ([release guide](../releases.md)), but every crate had `publish = false`. Rust consumers could not depend on `azcipher-wire` DTOs or the `azcipher-store` backup format, and `cargo install azcipher-server` was unavailable. Azuniverse already publishes its platform crates through a staged, SHA-pinned workflow.

Two packaging constraints apply. `cargo package` rejects `include_str!` paths outside the crate directory; `azcipher-wire` embedded `specs/versions.json` and `azcipher-server` embedded `specs/conformance/*.json` from the repository root. Cargo also bundles neither root licence file for an SPDX `license` expression.

## Decision and scope

- Publish `azcipher-wire`, `azcipher-crypto`, `azcipher-store`, `azcipher-cert` and `azcipher-server` to crates.io at the shared workspace version. Pin intra-workspace dependencies to the exact version (`=0.1.0`) beside their `path`.
- Keep the root `specs/versions.json`, `specs/conformance/*.json`, `LICENSE-MIT` and `LICENSE-APACHE` canonical. Commit byte-identical copies in each crate that needs them, with no symlinks. [audit-docs.py](../../scripts/audit-docs.py) fails if a copy is missing or differs.
- Exclude `tests/**` from `azcipher-wire` and `azcipher-server`; their integration tests replay workspace-root cassettes, which never enter an archive.
- Publish only through the [crates.io workflow](../../.github/workflows/publish-crates.yml), staged as wire → crypto and store → cert → server. Wait for each stage in the sparse index and back off on `429`. Use a scoped bootstrap token once for the first upload, then Trusted Publishing through OIDC.

This record does not change runtime behavior, dependencies, the conformance manifests or the binary release workflow.

## Alternatives and consequences

- **Keep `publish = false`:** Avoids a second distribution channel, but library consumers would need git dependencies, which the [dependency policy](../../deny.toml) forbids elsewhere.
- **Generate the copies in `build.rs`:** Avoids committed duplicates, but adds a build script to every compile, and a crate cannot read outside its directory once packaged.
- **Move the canonical files into the crates:** Avoids duplication, but breaks links and tools that treat `specs/` as the public contract ([ADR-0005](0005-publish-operation-level-conformance.md)).

Committed copies add a small maintenance cost; the audit turns forgetting one into a CI failure. Publication is permanent, so a bad archive can only be yanked.

## Verification criteria

- `cargo package -p <crate> --locked --no-verify --list` for each crate lists `README.md`, `LICENSE-MIT` and `LICENSE-APACHE`, with no cassettes or `..` paths. The `azcipher-wire` and `azcipher-server` archives list their `specs/` copies.
- `cargo publish -p azcipher-wire --dry-run --locked` succeeds.
- A `scripts/test_audits.py` case shows the docs audit rejects a drifted or missing packaged copy.
- A `dry_run: true` dispatch of the crates.io workflow passes before the first live upload.
