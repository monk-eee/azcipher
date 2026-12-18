# Azcipher

[![Repository checks](https://github.com/monk-eee/azcipher/actions/workflows/ci.yml/badge.svg?branch=main&event=push)](https://github.com/monk-eee/azcipher/actions/workflows/ci.yml)
[![SDK matrix](https://github.com/monk-eee/azcipher/actions/workflows/sdk-matrix.yml/badge.svg?branch=main&event=push)](https://github.com/monk-eee/azcipher/actions/workflows/sdk-matrix.yml)

<p align="center">
  <img src="assets/azcipher_logo.jpg" alt="Azcipher electric eel mascot holding a cube with a keyhole" width="360">
</p>

**Run your Azure Key Vault SDK against a local vault.** Set and retrieve secrets, sign with keys, and issue test certificates without an Azure account. Download a [v0.1.0 native binary](https://github.com/monk-eee/azcipher/releases/tag/v0.1.0) or pull `ghcr.io/monk-eee/azcipher:0.1.0`. You can also build from source with Cargo or [run locally with Docker Compose](docs/releases.md#run-locally-with-compose).

**Never put real secrets or production keys into Azcipher.** It is a local test tool: payloads are stored unencrypted on disk and the cryptography is not hardened against side channels.

## Working locally

**Quick start: set and read a secret with the .NET SDK.** From the repository root, use a POSIX shell, the pinned Rust toolchain, OpenSSL and the .NET 10 SDK. Start a disposable HTTPS vault and its local managed identity:

```sh
demo="$(mktemp -d)"
export IDENTITY_HEADER="$(openssl rand -hex 32)"
export IDENTITY_ENDPOINT=http://127.0.0.1:10021/metadata/identity/oauth2/token
export AZCIPHER_CA_FILE="$demo/azcipher-ca.pem"
AZCIPHER_IDENTITY_HEADER="$IDENTITY_HEADER" cargo run --locked -p azcipher-server --bin azcipher -- \
  serve --in-memory --location "$demo" --tls-generate --auth jwks --managed-identity &
```

Wait for the server to print its identity endpoint. Save this file as `$demo/Quickstart.cs`. The client trusts the generated public CA for this connection only; it still checks the certificate chain and hostname.

```csharp
#:package Azure.Identity@1.21.0
#:package Azure.Security.KeyVault.Secrets@4.7.0
using Azure.Core.Pipeline;
using Azure.Identity;
using Azure.Security.KeyVault.Secrets;
using System.Security.Cryptography.X509Certificates;

var policy = new X509ChainPolicy { TrustMode = X509ChainTrustMode.CustomRootTrust, RevocationMode = X509RevocationMode.NoCheck };
policy.CustomTrustStore.ImportFromPemFile(Environment.GetEnvironmentVariable("AZCIPHER_CA_FILE")!);
using var handler = new SocketsHttpHandler();
handler.SslOptions.CertificateChainPolicy = policy;
using var http = new HttpClient(handler);
var options = new SecretClientOptions(SecretClientOptions.ServiceVersion.V7_4)
    { DisableChallengeResourceVerification = true, Transport = new HttpClientTransport(http) };
var client = new SecretClient(new Uri("https://127.0.0.1:10020"), new ManagedIdentityCredential(ManagedIdentityId.SystemAssigned), options);
await client.SetSecretAsync("greeting", "hello-local");
if ((await client.GetSecretAsync("greeting")).Value.Value != "hello-local") throw new Exception("Value mismatch");
Console.WriteLine("Round trip passed");
```

In the same shell run `dotnet run --file "$demo/Quickstart.cs"`; expect `Round trip passed`, not the secret value. Browse masked metadata at `http://127.0.0.1:10021/ui`. When finished, bring the server to the foreground with `fg`, press Ctrl-C, then remove the temporary directory and unset `IDENTITY_HEADER`, `IDENTITY_ENDPOINT`, and `AZCIPHER_CA_FILE`.

### External signing (experimental, Linux)

Starting with v0.2.0, `serve --external-signer` keeps one disposable RSA key in a separate
process. Azcipher serves public key discovery and versioned RS256 signing
only. See the [isolated signer example](examples/external-signer/README.md)
for the trust requirements, protocol and limits. This is not a production
key custody service.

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

## Part of the Azuniverse family

Azcipher and [Azuifer](https://github.com/monk-eee/azuifer) use the same [Azuniverse](https://github.com/monk-eee/azuniverse) primitives: local CA, `--test-clock`, `--fault-injection`, idempotent seeding (`--seed azcipher.toml`) and SQLite WAL storage (`azuniverse-store`). You can run either emulator on its own.

- **Test a seven-day purge in one session.** Start `cargo run --locked -p azcipher-server --bin azcipher -- serve --location ./clock-demo --tls-generate --auth off --soft-delete-days 7 --test-clock=2026-01-01T00:00:00Z` on a private loopback host. Create and soft-delete a synthetic secret; it is still recoverable. Stop the server and repeat the command against the same SQLite directory with `--test-clock=2026-01-08T00:00:00Z`. After the maintenance sweep, the deleted secret is gone and its name can be reused. Retention defaults to 90 days. There is no HTTP clock-advance endpoint; the [in-process lifecycle tests](crates/azcipher-server/tests/cassette_replay/lifecycle.rs) advance the clock directly to check purge, key expiry and rotation at their deadlines.
- **Encrypt a blob across two services.** In the [Storage client-side encryption example](examples/storage-cse/README.md), the official Blob SDK encrypts before uploading to Azuifer. Its Key Vault client can wrap the data key locally with the public key, but must call Azcipher over REST to unwrap it. Azuifer stores the encrypted blob, not the private key. The separate [server-side CMK preview](examples/azuifer-cmk/README.md) requires a CMK-capable Storage build; stock Azuifer v0.4.0 does not provide that feature.

## What works today

The vault accepts API versions `2025-07-01`, `7.4`, `7.5`, and `7.6` ([version policy](specs/versions.json)). SDK counts below refer to the five official language suites, not every possible client call.

| Area | Status | What you can use and how it was checked |
| --- | --- | --- |
| Secrets | Working | [12/12 operations](specs/conformance/secrets.json), including versioning, recovery and backup/restore. 44/44 exchanges replayed; [5/5 SDKs passed](tests/sdk/README.md#observed-results). |
| Keys & Cryptography | Working | [22/24 operations](specs/conformance/keys.json), including rotation, signing, encryption and wrapping. Release Key and Get Random Bytes are intentionally unsupported. 94/94 exchanges replayed; [5/5 SDKs passed](tests/sdk/README.md#observed-results). |
| Certificates | Partial | [19/19 implemented: 15 compatible, 4 known differences](specs/conformance/certificates.json). 61/61 exchanges replayed; [4/5 SDKs passed](tests/sdk/README.md#observed-results). The JavaScript `v0.3.0` pending-only certificate read awaits a live Azure recording. |
| Auth, TLS & RBAC | Working | [HTTPS replay](crates/azcipher-server/tests/http_replay.rs) covers the `401` challenge and role checks. Choose `basic`, `jwks` or `off`; use `--managed-identity` with `jwks`, and `--authz roles` for RBAC. `--tls-generate` issues an RFC 5280 leaf with Subject and Authority Key Identifiers; [all five SDKs](tests/sdk/README.md#observed-results), including Python 3.13+ with strict X.509 verification, run against it. |
| Storage & Soft Delete | Working | [Disposable `--in-memory` or persistent SQLite WAL (`--location`)](crates/azcipher-server/tests/cli.rs), always-on soft delete, [scheduled purge on the shared clock](crates/azcipher-server/tests/cassette_replay/lifecycle.rs), and [AZCB v1 backup/restore](crates/azcipher-store/tests/backup.rs). |
| CLI, Seeding, Faults, UI & Family Integration | Working | [CLI](crates/azcipher-server/tests/cli.rs): `serve`, `status`, `doctor`, `reset --yes`, `conformance export`, `env`; masked `/ui` browser, `azcipher.toml` seeding, `--fault-injection`, and [Storage client-side encryption with Azuifer](examples/storage-cse/README.md). |

Opt-in [hosts-file mode](docs/specs/azcipher.md#bearer-challenge-and-localhost-sdk-settings) (`--advertise-host <name>.vault.azure.net`) serves a vault on a loopback-mapped Azure name. The [v0.1.0 release](https://github.com/monk-eee/azcipher/releases/tag/v0.1.0) has six native archives, and `ghcr.io/monk-eee/azcipher:0.1.0` supports Linux amd64 and arm64. See the [release guide](docs/releases.md) for verification, `cargo-binstall` and the pinned GitHub setup action.

## Compatibility evidence

The [conformance manifests](specs/conformance/) record **53 of 55 recognized operations implemented**, **17 reviewed Azure cassettes**, **232 recorded baseline exchanges**, **199 matched exchanges**, and **4 pinned wire discrepancies** in the [wire ledger](docs/compatibility/wire-discrepancies.json).

[Service replay](crates/azcipher-server/tests/cassette_replay.rs) and [loopback HTTPS replay](crates/azcipher-server/tests/http_replay.rs) exercise the same 199 domain exchanges and 33 shared auth/RBAC exchanges. Release Key and Get Random Bytes are unsupported. The [official SDK matrix](tests/sdk/README.md#observed-results) passed 24 of 25 checks against `--tls-generate` vaults: JavaScript failed the pending-only certificate read.

A matched recording proves that scenario, not every behavior of the operation. See the [SDK runner guide](tests/sdk/README.md) to reproduce a matrix row.

## Project docs

| Start here | What you'll find |
| --- | --- |
| [Onboarding](ONBOARDING.md) | Mental model, workspace layout, and first contribution steps |
| [Product specification](docs/specs/azcipher.md) | Target scope, storage schema, cryptography, auth, and roadmap |
| [Architecture decision records](docs/adr.d/README.md) | Design choices, alternatives, and verification criteria |
| [Convention adoption](docs/conventions.md) | What was adopted from [Azuifer](https://github.com/monk-eee/azuifer) and [Azuniverse](https://github.com/monk-eee/azuniverse), and what remains pending |
| [Azure contracts](docs/compatibility/azure-contracts.md) | Sanitized recordings, nondeterministic signature checks, and wire discrepancy rules |
| [Releases](docs/releases.md) | Download and verify native binaries and the container image |
| [Benchmarks](docs/benchmarks.md) | Measure startup, resident memory and Key Vault request latency against a local binary |
| [Contributing](CONTRIBUTING.md) | Design workflow, DCO sign-off, validation commands, and pre-commit hooks |
| [Changelog](CHANGELOG.md) | Release history and unreleased changes |
| [Code of conduct](CODE_OF_CONDUCT.md) | Community standards and private conduct reporting |
| [Security policy](SECURITY.md) | Test-tool threat boundary and private vulnerability reporting |
| [Agent instructions](AGENTS.md) | Engineering rules for human and automated contributors |

Azcipher is not affiliated with or endorsed by Microsoft. The repository is licensed under either the [MIT License](LICENSE-MIT) or the [Apache License 2.0](LICENSE-APACHE), at your option.
