# Azcipher

[![Repository checks](https://github.com/monk-eee/azcipher/actions/workflows/ci.yml/badge.svg?branch=main&event=push)](https://github.com/monk-eee/azcipher/actions/workflows/ci.yml)
[![SDK matrix](https://github.com/monk-eee/azcipher/actions/workflows/sdk-matrix.yml/badge.svg?branch=main&event=push)](https://github.com/monk-eee/azcipher/actions/workflows/sdk-matrix.yml)

<p align="center">
  <img src="assets/azcipher_logo.jpg" alt="Azcipher electric eel mascot holding a cube with a keyhole" width="360">
</p>

**Run Azure Key Vault clients locally.** Azcipher is a Rust emulator for the Azure Key Vault data plane: Secrets, Keys, and Certificates. It builds on [Azuniverse](https://github.com/monk-eee/azuniverse) for shared platform services.

**Wire compatibility is the goal.** The [conformance manifests](specs/conformance/) distinguish implemented operations, known differences, and scenarios matched against real Azure. A matched scenario does not make an entire operation `exact`.

**Never put real secrets or production keys into Azcipher.** It is a local test tool: payloads are stored unencrypted on disk and the cryptography is not hardened against side channels.

**Current status: build from source.** The [locked workspace](Cargo.toml) contains five libraries and the `azcipher` binary:

- [azcipher-wire](crates/azcipher-wire/): Key Vault DTOs, `api-version` policy and wire errors, with Oxidizer `data_privacy` and `ohno`. Its [cassette tests](crates/azcipher-wire/tests/cassettes.rs) check wire types, not server operations.
- [azcipher-crypto](crates/azcipher-crypto/): RSA and EC key generation, JWK import/export, pre-hashed and X.509 message signing, RSA encryption and wrapping, SHA-1 thumbprints and key-use policy checks. `aws-lc-rs` 1.19 supplies native `secp256k1` with `prebuilt-nasm` enabled for the Windows build.
- [azcipher-cert](crates/azcipher-cert/): policy preparation, `Self` issuance, `Unknown` CSR and `MergeCertificate`, and PFX/PEM import/export using `rcgen`, `x509-parser`, `pem`, `p12-keystore` and the crypto library. Certificates reject `P-256K` even though keys support it.
- [azcipher-store](crates/azcipher-store/): `MemoryVaultStore` and `SqliteVaultStore` (`azuniverse-store = "=0.1.0"`), atomic managed certificate families, soft delete, purge sweeps, and local `AZCB` v1 backup/restore.
- [azcipher-server](crates/azcipher-server/): the `azcipher` CLI and HTTP/HTTPS edge on `arty`, `routerama`, `fundle`, and exact Azuniverse `0.1.0` pins. The transport-independent service builds the `401` challenge, checks role-based permissions, and applies `azcipher.toml` seeds.

Use `serve --location ./data` to persist the vault in SQLite across restarts, or `--in-memory` for a disposable vault. Build with Cargo or [Compose](compose.yml); no release tag or container image has been published yet. The [setup action](action.yml) and `cargo-binstall` metadata target tagged archives. The [release workflow](docs/releases.md) also renders a Homebrew formula from the verified checksums; it does not publish a tap. See the [local integration examples](examples/).

[Planned scope](#planned-scope) | [SDK challenge setting](#sdk-challenge-verification) | [Compatibility evidence](#compatibility-evidence) | [Working locally](#working-locally) | [Project docs](#project-docs)

## Planned scope

The data plane defaults to loopback port `10020`, with admin on `10021`. The target API version is `2025-07-01`, also accepting `7.4`, `7.5`, and `7.6` ([specs/versions.json](specs/versions.json)). The roadmap below is not a compatibility claim.

| Area | Planned behavior (`v0.1.0`–`v0.4.0`) |
| --- | --- |
| Secrets (`v0.1.0`) | Set, get (latest or version), update, paged list and versions (`nextLink`), soft delete, get/list deleted, recover, purge, backup, and restore |
| Keys (`v0.2.0`) | `RSA`, `RSA-HSM`, `EC`, and `EC-HSM` create, import, get, update, list, versions, rotate, rotation policy, soft delete/recover/purge, backup/restore; sign, verify, encrypt, decrypt, wrap, and unwrap; `--sku` and `key_ops` enforcement |
| Certificates (`v0.3.0`) | Create (`Self` synchronous, `Unknown` pending CSR), pending operation get/cancel/delete, import, merge, get, update, list, versions, policy get/update, managed backing key and secret, soft delete/recover/purge, backup, and restore |
| Authentication | `401 WWW-Authenticate` Bearer challenge, `--auth off|basic|jwks`, generated local CA/leaf TLS (`--tls-generate`), and optional `--authz roles` (`v0.4.0`). Access policies and Managed HSM are out of scope for `v0.x` |
| Storage | In-memory or SQLite WAL via `azuniverse-store` with unencrypted local payloads, always-on soft delete, and purge sweeps driven by the shared test clock |
| Operations | `serve`, `status`, `doctor`, `reset --yes`, `conformance export`, and `env`; idempotent TOML seeding (`azcipher.toml`); opt-in `--test-clock`, `--fault-injection`, events, and Azuifer integration over Key Vault REST |

## SDK challenge verification

Current Azure Key Vault SDKs check that the `resource` in the `401 WWW-Authenticate` Bearer challenge matches the vault host domain. Because `localhost` and `*.vault.localhost` do not match `vault.azure.net`, clients connecting over loopback must disable challenge resource verification:

| SDK | Loopback client setting (verified in upstream SDK sources) |
| --- | --- |
| .NET | Set `DisableChallengeResourceVerification = true` on `SecretClientOptions`, `KeyClientOptions`, `CryptographyClientOptions`, or `CertificateClientOptions`. |
| Python | Pass `verify_challenge_resource=False` to `SecretClient`, `KeyClient`, `CryptographyClient`, or `CertificateClient`. |
| JavaScript | Pass `{ disableChallengeResourceVerification: true }` as the third constructor argument to the secret, key, remote cryptography, or certificate client. |
| Java | Call `.disableChallengeResourceVerification()` on the secret, key, cryptography, or certificate client builder. |
| Go | Set `DisableChallengeResourceVerification: true` in `azsecrets.ClientOptions`, `azkeys.ClientOptions`, or `azcertificates.ClientOptions`. Crypto uses `azkeys.Client`. |

Use these settings only for a trusted loopback endpoint with test credentials. Leave TLS verification on. All five SDKs obtained local tokens with `--managed-identity` and completed the secrets gate under `--auth jwks` ([ADR-0003](docs/adr.d/0003-key-vault-auth-and-challenge-verification.md)).

## Compatibility evidence

The [conformance manifests](specs/conformance/) record **53 of 55 recognized operations implemented**, **17 reviewed Azure cassettes**, **232 recorded baseline exchanges**, **199 matched exchanges**, and **4 pinned wire discrepancies** in the [wire ledger](docs/compatibility/wire-discrepancies.json).

[Service replay](crates/azcipher-server/tests/cassette_replay.rs) and [loopback HTTPS replay](crates/azcipher-server/tests/http_replay.rs) exercise the same 199 domain exchanges and 33 shared auth/RBAC exchanges. Release Key and Get Random Bytes are unsupported. The [official SDK matrix](tests/sdk/README.md#observed-results) passed 24 of 25 checks: JavaScript failed the pending-only certificate read, and Python required a supplied TLS certificate with an Authority Key Identifier.

## Working locally

Start the native server with generated TLS and disposable vault data:

```sh
cargo run --locked -p azcipher-server --bin azcipher -- serve --in-memory --tls-generate
```

In another terminal, run the same Cargo command with `status --ready` instead of `serve --in-memory --tls-generate`. The CLI also provides `doctor`, `reset --yes`, `conformance export`, and `env`.

Open `http://127.0.0.1:10021/ui` to browse the vault. On the admin listener, `GET /ui` serves the read-only panel and `GET /ui/data.json` returns its masked metadata. Neither endpoint returns secret values or private keys.

The documentation and evidence audits need Python 3.10+ in an isolated environment (`venv` or `uv run`) and require no Azure account or Rust toolchain:

```sh
python scripts/audit-docs.py
python scripts/audit-wire-discrepancies.py
python scripts/audit-file-size.py
python -m unittest discover -s scripts -p "test_*.py"
```

The [repository CI workflow](.github/workflows/ci.yml) runs the audits and calls the [Rust workflow](.github/workflows/rust.yml) on PRs and pushes to `main`. Formatting, Clippy (`-D warnings`), and workspace tests run on Linux, macOS, and Windows; cargo-deny checks dependencies on Linux. [Dependabot](.github/dependabot.yml) checks Cargo weekly and groups minor and patch updates.

The hosted [SDK matrix](.github/workflows/sdk-matrix.yml) runs the five official language suites against the built binary when the Rust workspace, SDK tests, or matrix workflow change. To run a suite locally, see the [SDK runner guide](tests/sdk/README.md).

## Project docs

| Start here | What you'll find |
| --- | --- |
| [Onboarding](ONBOARDING.md) | Mental model, workspace layout, and first contribution steps |
| [Product specification](docs/specs/azcipher.md) | Target scope, storage schema, cryptography, auth, and roadmap |
| [Architecture decision records](docs/adr.d/README.md) | Design choices, alternatives, and verification criteria |
| [Convention adoption](docs/conventions.md) | What was adopted from [Azuifer](https://github.com/monk-eee/azuifer) and [Azuniverse](https://github.com/monk-eee/azuniverse), and what remains pending |
| [Azure contracts](docs/compatibility/azure-contracts.md) | Sanitized recordings, nondeterministic signature checks, and wire discrepancy rules |
| [Releases](docs/releases.md) | Build the container locally; preview six native archives, checksums and SBOM before tagging |
| [Benchmarks](docs/benchmarks.md) | Measure startup, resident memory and Key Vault request latency against a local binary |
| [Contributing](CONTRIBUTING.md) | Design workflow, DCO sign-off, validation commands, and pre-commit hooks |
| [Changelog](CHANGELOG.md) | Unreleased notes and future release history |
| [Code of conduct](CODE_OF_CONDUCT.md) | Community standards and private conduct reporting |
| [Security policy](SECURITY.md) | Test-tool threat boundary and private vulnerability reporting |
| [Agent instructions](AGENTS.md) | Engineering rules for human and automated contributors |

Azcipher is not affiliated with or endorsed by Microsoft. The repository is licensed under either the [MIT License](LICENSE-MIT) or the [Apache License 2.0](LICENSE-APACHE), at your option.
