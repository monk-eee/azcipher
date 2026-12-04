# Azcipher

<p align="center">
  <img src="assets/azcipher_logo.jpg" alt="Azcipher electric eel mascot holding a cube with a keyhole" width="360">
</p>

**Run Azure Key Vault clients locally.** Azcipher is a planned Rust emulator for the Azure Key Vault data plane: Secrets, Keys, and Certificates. It will build on [Azuniverse](https://github.com/monk-eee/azuniverse) for shared runtime, clock, persistence, TLS, identity, and recording plumbing.

**Wire compatibility is the goal.** The [conformance manifests](specs/conformance/) distinguish implemented operations, known differences, and scenarios matched against real Azure. A matched scenario does not make an entire operation `exact`.

**Never put real secrets or production keys into Azcipher.** It is a local test tool: payloads are stored unencrypted on disk and the cryptography is not hardened against side channels.

**Current status: repository foundation.** No Rust crates, server binary, or releases exist yet. This checkout holds the [product specification](docs/specs/azcipher.md), [architecture decisions](docs/adr.d/README.md), [conformance manifests](specs/conformance/), and repository audits.

[Planned scope](#planned-scope) | [SDK challenge setting](#sdk-challenge-verification) | [Compatibility evidence](#compatibility-evidence) | [Working locally](#working-locally) | [Project docs](#project-docs)

## Planned scope

The Key Vault data plane will listen on port `10020` over HTTPS (`https://127.0.0.1:10020`, with named vaults at `https://<name>.vault.localhost:10020`), with health, readiness, status, metrics, and optional UI on admin port `10021`. The target API version is `2025-07-01`, also accepting `7.4`, `7.5`, and `7.6` ([specs/versions.json](specs/versions.json)). Implementation starts after Azuniverse `v0.2.0` provides TLS, identity, and SQLite store crates.

| Area | Planned behavior (`v0.1.0`–`v0.4.0`) |
| --- | --- |
| Secrets (`v0.1.0`) | Set, get (latest or version), update, paged list and versions (`nextLink`), soft delete, get/list deleted, recover, purge, backup, and restore |
| Keys (`v0.2.0`) | `RSA`, `RSA-HSM`, `EC`, and `EC-HSM` create, import, get, update, list, versions, rotate, rotation policy, soft delete/recover/purge, backup/restore; sign, verify, encrypt, decrypt, wrap, unwrap, and `POST /rng`; `--sku` and `key_ops` enforcement |
| Certificates (`v0.3.0`) | Create (`Self` synchronous, `Unknown` pending CSR), pending operation get/cancel/delete, import, merge, get, update, list, versions, policy get/update, managed backing key and secret, soft delete/recover/purge, backup, and restore |
| Authentication | `401 WWW-Authenticate` Bearer challenge, `--auth off|basic|jwks`, generated local CA/leaf TLS (`--tls-generate`), and optional `--authz roles` (`v0.4.0`). Access policies and Managed HSM are out of scope for `v0.x` |
| Storage | In-memory or SQLite WAL via `azuniverse-store` with unencrypted local payloads, always-on soft delete, and purge sweeps driven by the shared test clock |
| Operations | `serve`, `status`, `doctor`, `reset --yes`, `conformance export`, and `env`; idempotent TOML seeding (`azcipher.toml`); opt-in `--test-clock`, `--fault-injection`, events, and Azuifer integration over Key Vault REST |

## SDK challenge verification

Current Azure Key Vault SDKs check that the `resource` in the `401 WWW-Authenticate` Bearer challenge matches the vault host domain. Because `localhost` and `*.vault.localhost` do not match `vault.azure.net`, clients connecting over loopback must disable challenge resource verification:

| SDK | Expected client option (to be confirmed in the `v0.1.0` SDK spike) |
| --- | --- |
| .NET | `new SecretClientOptions { DisableChallengeResourceVerification = true }` |
| Python | `SecretClient(..., verify_challenge_resource=False)` |
| JavaScript | `{ disableChallengeResourceVerification: true }` |
| Java | `.disableChallengeResourceVerification()` on the builder |
| Go | `&azsecrets.ClientOptions{DisableChallengeResourceVerification: true}` |

The same setting applies to `KeyClient`, `CryptographyClient`, and `CertificateClient`. See [ADR-0003](docs/adr.d/0003-key-vault-auth-and-challenge-verification.md) for the challenge flow, the pre-`v0.1.0` managed-identity spike, and the optional hosts-file mode.

## Compatibility evidence

The [conformance manifests](specs/conformance/) currently record **0 of 55 recognized operations implemented**, **13 reviewed Azure cassettes**, **193 recorded baseline exchanges**, **0 matched exchanges**, and **0 pinned wire discrepancies** in the [wire ledger](docs/compatibility/wire-discrepancies.json).

Every endpoint implemented in `v0.1.0` and later will replay against the sanitized baseline cassettes in [tests/contracts/cassettes/](tests/contracts/cassettes/) and run against the five-language SDK matrix (.NET, Python, JavaScript, Java, Go). See [Azure contracts](docs/compatibility/azure-contracts.md) and [ADR-0005](docs/adr.d/0005-publish-operation-level-conformance.md).

## Working locally

Current repository checks need Python 3.10+ in an isolated environment (`venv` or `uv run`) and require no Azure account or Rust toolchain:

```sh
python scripts/audit-docs.py
python scripts/audit-wire-discrepancies.py
python scripts/audit-file-size.py
python -m unittest discover -s scripts -p "test_*.py"
```

The [repository CI workflow](.github/workflows/ci.yml) runs these checks on Linux, macOS, and Windows. The [reusable Rust workflow](.github/workflows/rust.yml), [toolchain pin](rust-toolchain.toml), [format config](rustfmt.toml), and [dependency policy](deny.toml) are in place for when the first Cargo workspace lands; no placeholder crates are committed ahead of real code.

## Project docs

| Start here | What you'll find |
| --- | --- |
| [Onboarding](ONBOARDING.md) | Mental model, planned crate layout, and first contribution steps |
| [Product specification](docs/specs/azcipher.md) | Target scope, storage schema, cryptography, auth, and roadmap |
| [Architecture decision records](docs/adr.d/README.md) | Design choices, alternatives, and verification criteria |
| [Convention adoption](docs/conventions.md) | What was adopted from [Azuifer](https://github.com/monk-eee/azuifer) and [Azuniverse](https://github.com/monk-eee/azuniverse), and what remains pending |
| [Azure contracts](docs/compatibility/azure-contracts.md) | Sanitized recordings, nondeterministic signature checks, and wire discrepancy rules |
| [Releases](docs/releases.md) | Planned native archives, GHCR Azure Linux image, SBOM, and provenance (`v0.4.0`) |
| [Contributing](CONTRIBUTING.md) | Design workflow, DCO sign-off, validation commands, and pre-commit hooks |
| [Changelog](CHANGELOG.md) | Unreleased notes and future release history |
| [Code of conduct](CODE_OF_CONDUCT.md) | Community standards and private conduct reporting |
| [Security policy](SECURITY.md) | Test-tool threat boundary and private vulnerability reporting |
| [Agent instructions](AGENTS.md) | Engineering rules for human and automated contributors |

Azcipher is not affiliated with or endorsed by Microsoft. The repository is licensed under either the [MIT License](LICENSE-MIT) or the [Apache License 2.0](LICENSE-APACHE), at your option.
