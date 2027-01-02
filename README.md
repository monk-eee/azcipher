# Azcipher

[![Repository checks](https://github.com/monk-eee/azcipher/actions/workflows/ci.yml/badge.svg?branch=main&event=push)](https://github.com/monk-eee/azcipher/actions/workflows/ci.yml)
[![SDK matrix](https://github.com/monk-eee/azcipher/actions/workflows/sdk-matrix.yml/badge.svg?branch=main&event=push)](https://github.com/monk-eee/azcipher/actions/workflows/sdk-matrix.yml)

<p align="center">
  <img src="assets/azcipher_logo.jpg" alt="Azcipher electric eel mascot holding a cube with a keyhole" width="360">
</p>

**Run your Azure Key Vault SDK against a local vault.** Set and retrieve secrets, sign with keys, and issue test certificates without an Azure account — part of the **[Azuniverse](https://github.com/monk-eee/azuniverse)** `az*` local Azure emulator family. Azcipher runs completely standalone without an Azuniverse host process.

**Never put real secrets or production keys into Azcipher.** It is a local test tool: payloads are stored unencrypted on disk and the cryptography is not hardened against side channels.

[Standalone usage](#working-locally) | [Interoperability & Azuniverse](#interoperability-with-azuniverse) | [GitHub Actions & Azure DevOps CI](#use-in-ci-github-actions--azure-devops) | [SDK challenge verification](#sdk-challenge-verification) | [What works today](#what-works-today) | [Project docs](#project-docs)

## Working locally

### Install & run standalone

Choose any distribution channel (latest release: [`v0.3.0`](https://github.com/monk-eee/azcipher/releases/tag/v0.3.0)):

```sh
# Homebrew (macOS & Linux)
brew install monk-eee/tap/azcipher

# Or crates.io
cargo install azcipher-server --locked

# Start an HTTPS vault with a generated local CA (data on :10020, admin/UI on :10021)
mkdir -p ./vault-data
azcipher serve --in-memory --location ./vault-data --tls-generate --auth off
curl --noproxy 127.0.0.1 --fail http://127.0.0.1:10021/readyz
```

Check what you installed. CI runs these against the build and compares the output ([CONTRIBUTING](CONTRIBUTING.md#replaying-documented-commands)):

<!-- replay -->
```console
$ azcipher --version
azcipher [version]
```

<!-- replay -->
```console
$ azcipher --help
A local Azure Key Vault data-plane emulator (secrets, keys, certificates)

Usage: azcipher [OPTIONS] <COMMAND>

Commands:
  serve        Serve the Key Vault data plane and the admin listener
  status       Show the status of a running instance
  doctor       Diagnose configuration, ports, TLS material and the data directory
  reset        Delete the vault store under the storage location
  conformance  Operation-level conformance manifests (ADR-0005)
  env          Print shell exports for SDKs: the named vault URL and CA trust
  help         Print this message or the help of the given subcommand(s)

Options:
...
```

`serve` prints where it listens and where it wrote the admin token; `/readyz` and `/healthz` on the admin port need no token:

<!-- replay -->
```console
$ azcipher serve --in-memory --tls-generate &
azcipher data plane: https://127.0.0.1:10020
azcipher admin: http://127.0.0.1:10021
azcipher admin token file: [..]/admin-token
$ curl -s http://127.0.0.1:10021/readyz
ready
$ curl -s http://127.0.0.1:10021/healthz
ok
```

On Linux, you can run the multi-arch distroless container from GHCR instead. `--auth off` works only on loopback, so this uses the host's network, and `./vault-data` receives the `azcipher-ca.pem` that clients must trust. On macOS and Windows, use the native binary or [Docker Compose](docs/releases.md#run-locally-with-compose):

```sh
mkdir -p ./vault-data
docker run --rm --network host --user "$(id -u):$(id -g)" \
  -v "$(pwd)/vault-data:/data" \
  ghcr.io/monk-eee/azcipher:0.3.0 \
  serve --in-memory --location /data --tls-generate --auth off
```

See [Releases](docs/releases.md#run-locally-with-compose) for Docker Compose, `cargo-binstall`, and provenance verification.

### Quick start: set and read a secret with the .NET SDK

From the repository root (or replace `cargo run ... --` with `azcipher` if installed), use a POSIX shell, OpenSSL, and the .NET 10 SDK. Start a disposable HTTPS vault and its local managed identity:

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
    { Transport = new HttpClientTransport(http) };
var client = new SecretClient(new Uri("https://default.vault.azcipher.localhost:10020"), new ManagedIdentityCredential(ManagedIdentityId.SystemAssigned), options);
await client.SetSecretAsync("greeting", "hello-local");
if ((await client.GetSecretAsync("greeting")).Value.Value != "hello-local") throw new Exception("Value mismatch");
Console.WriteLine("Round trip passed");
```

In the same shell run `dotnet run --file "$demo/Quickstart.cs"`; expect `Round trip passed`, not the secret value. The masked metadata at `http://127.0.0.1:10021/ui/data.json` needs the admin token from the file `serve` printed: `curl -H "Authorization: Bearer $(cat <file>)" http://127.0.0.1:10021/ui/data.json`. `azcipher status --admin-token-file <file>` summarises the server. When finished, bring the server to the foreground with `fg`, press Ctrl-C, then remove the temporary directory and unset `IDENTITY_HEADER`, `IDENTITY_ENDPOINT`, and `AZCIPHER_CA_FILE`.

### External signing (experimental, Linux)

Starting with v0.2.0, `serve --external-signer` keeps one disposable RSA key in a separate
process. Azcipher serves public key discovery and versioned RS256 signing
only. See the [isolated signer example](examples/external-signer/README.md)
for the trust requirements, protocol and limits. This is not a production
key custody service.

## SDK challenge verification

Current Azure Key Vault SDKs check that the `resource` in the `401 WWW-Authenticate` Bearer challenge shares a domain with the vault host. Azcipher serves each vault at a named local host, `https://<vault>.vault.azcipher.localhost:<port>`, and its challenge names `resource="https://vault.azcipher.localhost:<port>"`, so that check passes and SDKs keep it on. No client setting is needed ([ADR-0013](docs/adr.d/0013-serve-vaults-at-named-local-hosts.md)).

```sh
azcipher serve --in-memory --tls-generate
# Client: vault URL https://default.vault.azcipher.localhost:10020, SDK defaults.
# With --managed-identity, the SDK requests tokens for https://vault.azcipher.localhost:10020.
azcipher env   # exports the named vault URL and the CA trust
```

The generated CA issues a leaf for `*.vault.azcipher.localhost`, chosen by server name; trust the CA as for any other name. Tokens for the vault host's resource are accepted as well as tokens for `https://vault.azure.net`. `--name-suffix <name>.localhost` changes the suffix. A certificate passed with `--tls-cert` or `--tls-pfx` must name `*.vault.<suffix>`.

Names under `localhost` are meant to resolve to the loopback address. Where a resolver doesn't do that, map the vault name to `127.0.0.1` in the hosts file. That is a setting, not a code change; `azcipher doctor` checks it, and ADR-0013 records which platforms were checked. `https://127.0.0.1:<port>` and `https://localhost:<port>` still serve the vault for tools such as curl, but their challenge names the public `vault.azure.net` resource, which an SDK with default settings rejects. See the [SDK matrix results](tests/sdk/README.md#observed-results) for which SDKs have run against the named host with default settings.

## Interoperability with Azuniverse

Azcipher is built on the shared **[Azuniverse](https://github.com/monk-eee/azuniverse)** platform crates (`=0.4.0` — local CA, `--test-clock`, `--fault-injection`, idempotent `--seed azcipher.toml`, and SQLite WAL storage) and composes with every other `az*` emulator over real Azure wire protocols:

- **Entra ID RS256 OAuth + RBAC with [Azguard](https://github.com/monk-eee/azguard):** Point Azcipher at Azguard's live JWKS URL so unmodified Key Vault SDKs using `DefaultAzureCredential` authenticate with real RS256 tokens and auto-refresh across key rotations:

```sh
azcipher serve --in-memory --location ./vault-data --tls-generate \
  --auth jwks --authz roles \
  --jwks-url http://127.0.0.1:10050/contoso.local/discovery/v2.0/keys \
  --jwks-issuer http://127.0.0.1:10050/<tenant-id>/ \
  --jwks-issuer http://127.0.0.1:10050/<tenant-id>/v2.0
```

- **Trust several token sources:** Add a repeatable `--jwks-source url=URL|file=PATH,issuer=ISSUER[,issuer=…]` for each further key set and the issuers it signs for, for example to accept both an Azuniverse host's tokens and Azguard's. A token is checked only against its own issuer's keys, and each issuer belongs to one source ([ADR-0015](docs/adr.d/0015-trust-several-token-sources.md)):

```sh
azcipher serve --in-memory --tls-generate --auth jwks \
  --jwks-url http://127.0.0.1:10011/jwks \
  --jwks-issuer <azuniverse-issuer> \
  --jwks-source url=http://127.0.0.1:10050/contoso.local/discovery/v2.0/keys,issuer=http://127.0.0.1:10050/<tenant-id>/,issuer=http://127.0.0.1:10050/<tenant-id>/v2.0
```

- **Group role assignments from Azguard's directory:** With `--authz roles`, `--directory-url <url> --directory-client-id <id>` (secret in `AZCIPHER_DIRECTORY_CLIENT_SECRET`) lets an `[[rbac]]` entry name a group; Azcipher asks the directory, normally Azguard with `--graph-shim`, for the caller's groups over Microsoft Graph. A failed lookup denies. Off by default ([ADR-0014](docs/adr.d/0014-resolve-groups-through-the-shared-directory.md)).
- **Register with an `azuniverse` host:** When `AZUNIVERSE_ADMIN_URL` names a host, `serve` registers its vault as `https://default.vault.azcipher.localhost:<port>`. Azuniverse 0.4 requires the host's admin token, read from `AZUNIVERSE_ADMIN_TOKEN_FILE` or `AZUNIVERSE_ADMIN_TOKEN`; without it Azcipher warns and runs standalone.
- **Test a seven-day purge in one session.** Start `azcipher serve --location ./clock-demo --tls-generate --auth off --soft-delete-days 7 --test-clock=2026-01-01T00:00:00Z` on a private loopback host. Create and soft-delete a synthetic secret; it is still recoverable. Stop the server and repeat the command against the same SQLite directory with `--test-clock=2026-01-08T00:00:00Z`. After the maintenance sweep, the deleted secret is gone and its name can be reused. Retention defaults to 90 days. There is no HTTP clock-advance endpoint; the [in-process lifecycle tests](crates/azcipher-server/tests/cassette_replay/lifecycle.rs) advance the clock directly to check purge, key expiry and rotation at their deadlines.
- **Encrypt a blob across two services ([Azuifer](https://github.com/monk-eee/azuifer) + Azcipher).** In the [Storage client-side encryption example](examples/storage-cse/README.md), the official Blob SDK encrypts before uploading to Azuifer. Its Key Vault client can wrap the data key locally with the public key, but must call Azcipher over REST to unwrap it. Azuifer stores the encrypted blob, not the private key. The separate [server-side CMK preview](examples/azuifer-cmk/README.md) requires a CMK-capable Storage build; stock Azuifer (through v0.7.0) does not provide that feature.
- **One-command local stack & Workbench UI:** Launch Azcipher alongside Azuifer, Azbus, Azguard, Azcrate, optionally Azforge, and the optional `azuniverse` Workbench UI (`http://127.0.0.1:10010/ui`, with masked click-to-reveal Key Vault Explorer, Fault Studio, and synchronized `TestClock`) via the [Azuniverse local stack guide](https://github.com/monk-eee/azuniverse/blob/main/docs/local-stack.md).

| Product | Azure service | Default ports | Role |
| --- | --- | --- | --- |
| **[Azuniverse](https://github.com/monk-eee/azuniverse)** | — | `10010` admin/UI, `10011` identity | Optional shared host and platform libraries: local CA, `TestClock` fan-out and the Workbench `/ui` |
| **[Azuifer](https://github.com/monk-eee/azuifer)** | Azure Storage | `10000`–`10004` data, `10005` admin | Emulates Blob, Queue, Table, Data Lake Storage Gen2 (DFS) and Azure Files |
| **Azcipher** *(this repo)* | Azure Key Vault | `10020` HTTPS, `10021` admin | Emulates secrets, keys and certificates over HTTPS |
| **[Azbus](https://github.com/monk-eee/azbus)** | Azure Service Bus | `10040` AMQP, `10041` HTTP, `10042` admin | Emulates queues, topics and subscriptions over AMQP 1.0, AtomPub and WebSockets |
| **[Azguard](https://github.com/monk-eee/azguard)** | Microsoft Entra ID | `10050` OIDC, `10051` admin | Issues OIDC, OAuth 2.0 and managed identity tokens that the other emulators validate |
| **[Azcrate](https://github.com/monk-eee/azcrate)** | Azure Container Registry | `10060` HTTPS, `10061` admin | Serves OCI Distribution v2 and the ACR `/acr/v1/*` APIs |
| **[Azforge](https://github.com/monk-eee/azforge)** | GitHub and Azure Repos | `10070` Git and APIs, `10071` admin | Serves Git smart HTTP and the GitHub and Azure Repos REST APIs |
| **[Azredit](https://github.com/monk-eee/azredit)** | Azure Cache for Redis | `6380` TLS | A Redis 6.0.20 fork with Entra sign-in, shipped as the Linux container `ghcr.io/monk-eee/azredit` |

For each product's latest release and the Azuniverse versions it pins, see the [family table](https://github.com/monk-eee/azuniverse#the-az-family).

## Use in CI (GitHub Actions & Azure DevOps)

### GitHub Actions

Install the verified native binary with the bundled [`monk-eee/azcipher`](action.yml) action (Linux, macOS, and Windows), start it with a generated local CA, and point your test suite at the named vault host `https://default.vault.azcipher.localhost:10020`:

```yaml
jobs:
  test:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: monk-eee/azcipher@v0.3.0
        with:
          version: v0.3.0
      - name: Start Azcipher
        run: |
          mkdir -p "$RUNNER_TEMP/vault"
          azcipher serve --in-memory --location "$RUNNER_TEMP/vault" \
            --tls-generate --auth off > "$RUNNER_TEMP/azcipher.log" 2>&1 &
          curl --noproxy 127.0.0.1 --fail --retry 15 --retry-connrefused http://127.0.0.1:10021/readyz
          echo "AZCIPHER_CA_FILE=$RUNNER_TEMP/vault/azcipher-ca.pem" >> "$GITHUB_ENV"
      - name: Run integration tests
        env:
          KEY_VAULT_URL: https://default.vault.azcipher.localhost:10020
        run: dotnet test
```

### Azure DevOps Pipelines

Run the multi-arch GHCR container on Microsoft-hosted Ubuntu agents with a mounted directory so your tests can trust the generated `azcipher-ca.pem` (`azure-pipelines.yml`):

```yaml
trigger:
  - main

pool:
  vmImage: ubuntu-latest

steps:
  - script: |
      set -euo pipefail
      mkdir -p "$(Agent.TempDirectory)/vault"
      docker run -d --rm --name azcipher \
        --network host --user "$(id -u):$(id -g)" \
        -v "$(Agent.TempDirectory)/vault:/data" \
        ghcr.io/monk-eee/azcipher:0.3.0 \
        serve --in-memory --location /data --tls-generate --auth off
      curl --noproxy 127.0.0.1 --fail --retry 15 --retry-connrefused http://127.0.0.1:10021/readyz
    displayName: Start Azcipher container

  - script: dotnet test
    displayName: Run Key Vault integration tests
    env:
      KEY_VAULT_URL: https://default.vault.azcipher.localhost:10020
      AZCIPHER_CA_FILE: $(Agent.TempDirectory)/vault/azcipher-ca.pem

  - script: docker stop azcipher || true
    displayName: Stop Azcipher container
    condition: always()
```

## What works today

The vault accepts API versions `2025-07-01`, `7.4`, `7.5`, and `7.6` ([version policy](specs/versions.json)). SDK counts below refer to the five official language suites, not every possible client call.

| Area | Status | What you can use and how it was checked |
| --- | --- | --- |
| Secrets | Working | [12/12 operations](specs/conformance/secrets.json), including versioning, recovery and backup/restore. 44/44 exchanges replayed; [5/5 SDKs passed](tests/sdk/README.md#observed-results). |
| Keys & Cryptography | Working | [22/24 operations](specs/conformance/keys.json), including rotation, signing, encryption and wrapping. Release Key and Get Random Bytes are intentionally unsupported. 94/94 exchanges replayed; [5/5 SDKs passed](tests/sdk/README.md#observed-results). |
| Certificates | Partial | [19/19 implemented: 15 compatible, 4 known differences](specs/conformance/certificates.json). 61/61 exchanges replayed; [4/5 SDKs passed](tests/sdk/README.md#observed-results). The JavaScript `v0.3.0` pending-only certificate read awaits a live Azure recording. |
| Auth, TLS & RBAC | Working | [HTTPS replay](crates/azcipher-server/tests/http_replay.rs) covers the `401` challenge and role checks. Choose `basic`, `jwks` or `off`; use `--managed-identity` with `jwks`, `--authz roles` for RBAC, and `--directory-url` for group assignments resolved by Azguard. `--tls-generate` issues an RFC 5280 leaf with Subject and Authority Key Identifiers; [all five SDKs](tests/sdk/README.md#observed-results), including Python 3.13+ with strict X.509 verification, run against it. |
| Storage & Soft Delete | Working | [Disposable `--in-memory` or persistent SQLite WAL (`--location`)](crates/azcipher-server/tests/cli.rs), always-on soft delete, [scheduled purge on the shared clock](crates/azcipher-server/tests/cassette_replay/lifecycle.rs), and [AZCB v1 backup/restore](crates/azcipher-store/tests/backup.rs). |
| CLI, Seeding, Faults, UI & Family Integration | Working | [CLI](crates/azcipher-server/tests/cli.rs): `serve`, `status`, `doctor`, `reset --yes`, `conformance export`, `env`; masked `/ui` browser, `azcipher.toml` seeding, `--fault-injection`, and [Storage client-side encryption with Azuifer](examples/storage-cse/README.md). |

Opt-in [hosts-file mode](docs/specs/azcipher.md#bearer-challenge-and-sdk-verification) (`--advertise-host <name>.vault.azure.net`) serves a vault on a loopback-mapped Azure name. The [v0.3.0 release](https://github.com/monk-eee/azcipher/releases/tag/v0.3.0) has six native archives, crates on [crates.io](https://crates.io/crates/azcipher-server), a Homebrew formula (`monk-eee/tap/azcipher`), and `ghcr.io/monk-eee/azcipher:0.3.0` for Linux amd64 and arm64. See the [release guide](docs/releases.md) for verification, `cargo-binstall`, and the pinned GitHub setup action.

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
