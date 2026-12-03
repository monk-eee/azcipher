# Azcipher

[Onboarding](ONBOARDING.md) | [Contributing](CONTRIBUTING.md) | [Engineering rules](AGENTS.md) | [Specification](docs/specs/azcipher.md) | [Decisions](docs/adr.d/README.md)

<p align="center">
  <img src="assets/azcipher_logo.jpg" alt="Azcipher electric eel mascot holding a cube with a keyhole" width="360">
</p>

A fast, single-binary Rust emulator of the Azure Key Vault data plane (Secrets, Keys, and Certificates) for local development and CI, built on [Azuniverse](https://github.com/monk-eee/azuniverse) and verified against sanitized recordings of real Azure.

> Personal open-source project. Not affiliated with, endorsed by, or supported by Microsoft. "Azure" and service names describe compatibility only.
>
> **Never put real secrets or production keys into Azcipher.** It is a local test tool: keys and secret values are stored unencrypted on disk and the cryptography is not hardened against side channels.

## Status

**Repository foundation; no Rust crates, server binary, or published releases yet.** The [v0.1.0-v0.4.0 specification](docs/specs/azcipher.md) describes the delivery target, not working features.

[Azuifer](https://github.com/monk-eee/azuifer) is the model for engineering, conformance, governance, and CI conventions, adapted alongside the sibling [Azuniverse](https://github.com/monk-eee/azuniverse) platform repository. See the [convention adoption record](docs/conventions.md) for what is in place now, what was deliberately adapted, and what remains prerequisite before `v0.1.0` code and releases.

## Intended family

| Repository | Responsibility |
| --- | --- |
| [Azuniverse](https://github.com/monk-eee/azuniverse) | Shared runtime, clock, persistence plumbing, TLS, identity, fault injection, seeding, and testkit |
| [Azuifer](https://github.com/monk-eee/azuifer) | Azure Storage data-plane emulator (Blob, DFS, Files, Queue, Table) |
| [Azcipher](https://github.com/monk-eee/azcipher) | Azure Key Vault data-plane emulator (Secrets, Keys, Certificates) |

Each product remains independently runnable and opts into cross-product scenarios (such as customer-managed keys and Storage client-side encryption) over real Azure REST protocols. Product dependencies on Azuniverse crates will use exact version pins.

## Planned scope and ports

Azcipher targets Key Vault data-plane `api-version=2025-07-01` (also accepting `7.4`, `7.5`, and `7.6`, tracked in [specs/versions.json](specs/versions.json)).

| Port | Purpose |
| --- | --- |
| `10020` | Key Vault data plane over HTTPS (`https://127.0.0.1:10020`; named vaults at `https://<name>.vault.localhost:10020`) |
| `10021` | Admin listener: `/healthz`, `/readyz`, `/status`, `/metrics`, `/ui` |

### SDK challenge resource verification on localhost

Current Azure Key Vault SDKs verify that the `resource` returned in the `401 WWW-Authenticate` Bearer challenge matches the vault host domain. Because `localhost` and `*.vault.localhost` do not match `vault.azure.net`, clients connecting to Azcipher on loopback must disable challenge resource verification:

| SDK | Planned client option (to be confirmed in `v0.1.0` SDK spike) |
| --- | --- |
| .NET | `new SecretClientOptions { DisableChallengeResourceVerification = true }` |
| Python | `SecretClient(..., verify_challenge_resource=False)` |
| JavaScript | `{ disableChallengeResourceVerification: true }` |
| Java | `.disableChallengeResourceVerification()` on the builder |
| Go | `&azsecrets.ClientOptions{DisableChallengeResourceVerification: true}` |

The same setting applies to `KeyClient`, `CryptographyClient`, and `CertificateClient`. See [ADR-0003](docs/adr.d/0003-key-vault-auth-and-challenge-verification.md) for the challenge flow, managed-identity spike, and optional hosts-file mode.

### Roadmap

Prerequisite: Azuniverse `v0.2.0` (TLS, identity, store).

- **`v0.1.0` — Secrets:** Pre-implementation spikes (managed-identity path across all five SDKs, `aws-lc-rs` cross-compilation, confirmed SDK challenge options), server on Azuniverse with TLS and challenge auth, full Secrets lifecycle (set, get, update, list, versions, soft delete, recover, purge, backup, restore), seeding, test clock, and SDK matrix.
- **`v0.2.0` — Keys:** RSA/RSA-HSM and EC/EC-HSM keys, sign/verify/encrypt/decrypt/wrap/unwrap/`rng`, rotation policy, `--sku` and `key_ops` enforcement, and Azuifer CMK/client-side encryption samples.
- **`v0.3.0` — Certificates:** Self-signed and pending-CSR issuance, merge, import, policy, managed backing key/secret, and delete/recover/purge/backup/restore.
- **`v0.4.0` — Hardening and packaging:** `--authz roles`, fault injection scenarios, events, masked vault browser UI, release artifacts (native binaries, SBOM, provenance, GHCR, `cargo-binstall`, Homebrew tap, GitHub setup action), and benchmarks.

## Compatibility evidence

The [conformance manifests](specs/conformance/) currently track **0 of 55 recognized operations implemented**, **0 reviewed Azure cassettes**, **0 matched exchanges**, and **0 pinned wire discrepancies** in the [wire ledger](docs/compatibility/wire-discrepancies.json). No operation may be rated `exact` without sanitized differential evidence recorded against a real Azure Key Vault; see [Azure contracts](docs/compatibility/azure-contracts.md) and [ADR-0005](docs/adr.d/0005-publish-operation-level-conformance.md).

## Working locally

Start with [onboarding](ONBOARDING.md). Current checks require only Python 3.10+ in an isolated environment (`venv` or `uv run`); no Azure account, private package feed, or Rust installation is required yet. See [Contributing](CONTRIBUTING.md#validation) for the validation commands.

The [repository CI workflow](.github/workflows/ci.yml) runs the documentation, wire-ledger, file-size, and unit-test audits on Linux, macOS, and Windows. The [reusable Rust workflow](.github/workflows/rust.yml), [toolchain pin](rust-toolchain.toml), [format settings](rustfmt.toml), and [dependency policy](deny.toml) prepare for the first Rust workspace; there are intentionally no placeholder crates, fake passing Rust jobs, or installation commands before real code exists.

## Project docs

| Start here | What you'll find |
| --- | --- |
| [Onboarding](ONBOARDING.md) | Mental model, planned crate map, and first contribution steps |
| [Product specification](docs/specs/azcipher.md) | Complete `v0.1.0`–`v0.4.0` architecture, schema, crypto, and roadmap |
| [Architecture decision records](docs/adr.d/README.md) | Bounded design choices, alternatives, and verification criteria |
| [Convention adoption record](docs/conventions.md) | How Azuifer and Azuniverse conventions are applied here |
| [Azure contracts](docs/compatibility/azure-contracts.md) | Recording, sanitization, nondeterministic crypto checks, and conformance rules |
| [Releases](docs/releases.md) | Planned native archives, GHCR Azure Linux image, SBOM, and provenance |
| [Contributing](CONTRIBUTING.md) | Workflow, DCO sign-off, validation, and pre-commit hooks |
| [Changelog](CHANGELOG.md) | Unreleased notes and future release history |
| [Code of conduct](CODE_OF_CONDUCT.md) | Community standards and private conduct reporting |
| [Security policy](SECURITY.md) | Private vulnerability reporting and test-tool threat boundary |
| [Agent instructions](AGENTS.md) | Engineering rules for human and automated contributors |

## License and participation

Licensed under either the [MIT License](LICENSE-MIT) or the [Apache License 2.0](LICENSE-APACHE), at your option (`MIT OR Apache-2.0`). Contributions require DCO sign-off; see [Contributing](CONTRIBUTING.md). Participation follows the [Code of Conduct](CODE_OF_CONDUCT.md). Report security issues privately under [Security](SECURITY.md).
