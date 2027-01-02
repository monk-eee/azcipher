# Official SDK interoperability matrix

These are client suites for `azcipher serve --in-memory --auth jwks --managed-identity`
over HTTPS. All five have run end to end against the compiled `azcipher` binary
(see [observed results](#observed-results)). A successful restore, compile, or
negative-control fixture alone is not a passing gate. Even a passing gate proves
SDK interoperability, not live-Azure wire conformance
([ADR-0005](../../docs/adr.d/0005-publish-operation-level-conformance.md)).

## Start the vault

`--managed-identity` serves an App Service token endpoint on the admin listener
and makes `--auth jwks` trust the tokens it mints. The token-endpoint header
secret comes from `AZCIPHER_IDENTITY_HEADER`. It is never a flag or log entry.
Read the endpoint lines from standard output; the identity endpoint needs no admin token:

```sh
export IDENTITY_HEADER="$(python -c 'import secrets; print(secrets.token_urlsafe(32))')"
AZCIPHER_IDENTITY_HEADER="$IDENTITY_HEADER" azcipher serve --in-memory --tls-generate \
  --auth jwks --managed-identity --location "$RUNNER_TEMP/vault" \
  --port 0 --admin-port 0 --shutdown-on-stdin-eof
# azcipher data plane: https://127.0.0.1:PORT  -> AZCIPHER_URL=https://default.vault.azcipher.localhost:PORT
# azcipher admin: http://127.0.0.1:ADMIN
# azcipher admin token file: /tmp/azuniverse-admin-XXXX/admin-token
# azcipher identity endpoint: http://127.0.0.1:ADMIN/metadata/identity/oauth2/token
#                                                       -> IDENTITY_ENDPOINT
```

`--tls-generate` exports the public CA as `$RUNNER_TEMP/vault/azcipher-ca.pem`.
The `--tls-generate` server leaf (issued by `azuniverse-tls`) carries RFC 5280 Subject and Authority
Key Identifiers, `extendedKeyUsage=serverAuth` and
`subjectAltName=DNS:localhost,IP:127.0.0.1,IP:::1,DNS:*.vault.localhost`, so
Python 3.13+ `ssl.create_default_context()` and urllib3 2.3+ accept it with
`VERIFY_X509_STRICT` enabled. A client that names a vault host such as
`default.vault.azcipher.localhost` gets a second leaf from the same CA for
`*.vault.azcipher.localhost`, selected by server name
([ADR-0013](../../docs/adr.d/0013-serve-vaults-at-named-local-hosts.md)). Use that CA as `CA`. The driver's own probe keeps
every default verification flag.

## Set up the runner

Use a disposable runner with a fresh in-memory vault, its local JWKS issuer
and its App Service managed-identity endpoint. Restore all packages **before**
blocking non-loopback network traffic at the runner/container boundary. Do
not use an Azure account, a default credential chain, machine-wide trust
changes on a shared host, or a switch that disables TLS verification.

| Environment | Meaning |
| --- | --- |
| `AZCIPHER_URL` | HTTPS named vault origin, e.g. `https://default.vault.azcipher.localhost:10020`, for `positive` and `tls`; the loopback origin, e.g. `https://127.0.0.1:10020`, for `challenge`. Its hostname must resolve to loopback and be in the server certificate. Never use a `vault.azure.net` alias. |
| `IDENTITY_ENDPOINT`, `IDENTITY_HEADER` | Local App Service token endpoint and its test-only header value, supplied by the issuer. Do not echo them, enable request logging, or set other identity selectors. |
| `AZCIPHER_GATE` (optional) | `v0.1.0` (default): two secret versions, read, page, delete, recover, backup, purge and restore. `v0.2.0` adds key creation/import, fetch, rotation, versions, crypto round trips and a forbidden operation. `v0.3.0` also exercises Self issuance, Unknown CSR signing/merge, import and managed key/secret delete/recover. |

Export **only the public development CA** as a PEM file. In the commands below
`CA` is its absolute path. Install the following trust settings for `positive`
and `challenge`. For `tls`, use a fresh test process whose trust includes an
**unrelated valid CA instead**; do not change the vault, its hostname, or `CA`.

| SDK | Trusted settings for the client process |
| --- | --- |
| .NET | `SSL_CERT_FILE="$CA"`: the suite then trusts only those PEM roots for vault TLS (custom root trust; chain and host-name validation still apply). Without it, install the CA in the disposable runner's OS root store. |
| Python | `REQUESTS_CA_BUNDLE="$CA"` for synchronous Requests. |
| Node | `NODE_EXTRA_CA_CERTS="$CA"` **before** starting Node. Its other roots must not include the development CA. |
| Java | `keytool -importcert -noprompt -alias azcipher -file "$CA" -keystore "$STORE" -storetype JKS -storepass:env STORE_PASSWORD` with a temporary store, then `JAVA_TOOL_OPTIONS="-Djavax.net.ssl.trustStore=$STORE -Djavax.net.ssl.trustStoreType=JKS"`. Use a private temporary directory and a store containing only the public CA. |
| Go | `SSL_CERT_FILE="$CA"`; the suite loads that PEM into an explicit root pool so the test also works where OS trust differs. |

## Run a row

Commands below use POSIX shell and run from this directory in a disposable
checkout. Use absolute paths for CA/trust options. `python` must be on PATH;
the certificate gate also needs `openssl` for signing disposable CSRs.
Set `RUNNER_TEMP` to a private temporary directory. Prepare dependencies
with network access (the selected Java test does not contact a vault):

```sh
(cd dotnet && dotnet restore --locked-mode && dotnet build --no-restore)
python -m venv "$RUNNER_TEMP/azcipher-sdk-venv"
VENV_PY="$RUNNER_TEMP/azcipher-sdk-venv/bin/python"
"$VENV_PY" -m pip install -r python/requirements.lock
(cd js && npm ci)
(cd java && mvn -B '-Dtest=MatrixTest#rejectsRemoteEndpoints' test)
(cd go && go mod download && go test -mod=readonly -run '^$' ./...)
```

On Windows the venv interpreter is `Scripts\python.exe`; use the normal
home-directory NuGet proxy config for .NET restores. Run each line below
separately, from a clean identity environment with external traffic blocked.
Use `MODE=positive`, then `MODE=challenge`, then `MODE=tls` with the changed
client trust described above. Keep the **probe** CA argument unchanged in all
three. .NET, Java and Node select vault API `7.4`; Python and Go select `7.5`.

```sh
(cd dotnet && python ../python/run_matrix.py "$MODE" "$CA" -- dotnet bin/Debug/net8.0/Matrix.dll)
(cd python && "$VENV_PY" -B run_matrix.py "$MODE" "$CA" -- "$VENV_PY" -B -m unittest -v test_azcipher_sdk)
(cd js && python ../python/run_matrix.py "$MODE" "$CA" -- node suite.mjs)
(cd java && python ../python/run_matrix.py "$MODE" "$CA" -- mvn -o test)
(cd go && python ../python/run_matrix.py "$MODE" "$CA" -- go test -mod=readonly -count=1 -v ./...)
```

The [driver](python/run_matrix.py) checks for an unauthenticated `401` with a
Bearer authority and the resource the vault host advertises:
`resource="https://vault.azcipher.localhost:PORT"` for a named vault host and
`resource="https://vault.azure.net"` for the loopback origin. It starts the SDK
in a fresh process and forwards identity traffic only when the SDK makes
the App Service `GET` with `api-version=2019-08-01`, that exact resource,
and a matching `X-IDENTITY-HEADER`. The header and token stay in memory.
The positive row needs both a successful token exchange and successful vault
operations under JWKS auth. This is not a test of `--auth basic` or `off`.

Every row leaves challenge resource verification at its SDK default; no suite
sets the SDK's verification override. The positive row passes the SDK's own
check because the named vault host shares its domain with the advertised
resource. The `challenge` row calls the loopback origin, whose recorded
challenge names `vault.azure.net`, and must reject the domain mismatch
**with working CA trust**. The `tls` row must fail chain validation. Neither may acquire a token. A bad
port, a 404 or a timeout is not a passing negative control. See
[ADR-0003](../../docs/adr.d/0003-key-vault-auth-and-challenge-verification.md)
for the SDK option names and
[ADR-0010](../../docs/adr.d/0010-seeding-fault-injection-and-sdk-matrix.md)
for the release gates. Archive only language/runtime, resolved package
versions, vault API version, gate, control and result, never HTTP traces or
fixture material. Destroy the runner and its temporary trust stores afterward.

## Run the matrix

[`run_matrix.py`](run_matrix.py) wraps the steps above for one SDK. It needs
Python 3.10+, `openssl` and the SDK toolchain on `PATH`. For each row it
starts a fresh `azcipher serve --in-memory --tls-generate --auth jwks
--managed-identity` on ephemeral loopback ports with a random
`AZCIPHER_IDENTITY_HEADER` and trusts the CA it exports. It points the
suite at `https://default.vault.azcipher.localhost:PORT`, or at the loopback
origin for the `challenge` row. It configures the
client trust from the tables above and runs the [driver](python/run_matrix.py).
The `tls` row trusts a second, unrelated openssl CA. Then it stops the vault, kills
leftover child processes, and deletes the temporary directory. Child output that
contains the identity header, a JWT or a PEM private key is redacted and fails
the row.

```sh
python run_matrix.py --azcipher ../../target/debug/azcipher --sdk js --prepare-only
python run_matrix.py --azcipher ../../target/debug/azcipher --sdk js --gates v0.1.0,v0.2.0
```

`--gates` (default: all three) and `--controls` (default: `challenge,tls`)
select rows, and an empty value selects none. `--venv DIR` keeps the Python SDK venv
between `--prepare-only` and a test run. `--expect-failure` tracks a known gap:
it succeeds only when every selected row fails, so a fixed gap shows up as a
failure.

[`sdk-matrix.yml`](../../.github/workflows/sdk-matrix.yml) runs this on
`ubuntu-latest` for pull requests and `main` pushes that touch the crates,
the lockfiles or this directory, and on manual dispatch. One job builds the
debug binary. Then one job per SDK restores packages and runs `v0.1.0`,
`v0.2.0`, `v0.3.0`, `challenge` and `tls` as blocking rows against
`--tls-generate` vaults. The toolchains are .NET 8, CPython 3.13 with
`VERIFY_X509_STRICT` enabled (3.12 drives the
other rows), Node 22, Temurin 17 with the runner's Maven, and the Go version
from `go.mod`. JavaScript `v0.3.0` runs as a separate, labeled
`--expect-failure` step for the gap below. It does not change the suite's
assertions.

## Observed results

### Named vault hosts, SDK defaults (ADR-0013)

Run on 2026-12-24 on Windows 11 x64 (build 26300) against a debug build of the
named-vault-hosts change, validated against the Azuniverse ADR-0026 worktree
through a local `[patch]`. Every suite called
`https://default.vault.azcipher.localhost:<port>` and set no
challenge-verification override. Each positive row recorded one App Service token
request for `https://vault.azcipher.localhost:<port>`. The `challenge` row
called the loopback origin, and the SDK refused its `vault.azure.net` challenge.
Both controls recorded no token request. The system resolver answered the vault
host with loopback; no hosts-file entry was used.

| SDK (vault API) | Toolchain | Resolved packages | `v0.1.0` | `v0.2.0` | `v0.3.0` | challenge | tls |
| --- | --- | --- | --- | --- | --- | --- | --- |
| .NET (`7.4`) | .NET 8 (SDK 10.0.405) | Azure.Identity 1.21.0; KeyVault Secrets/Keys/Certificates 4.7.0 | pass | pass | pass | pass | pass |
| Python (`7.5`) | CPython 3.14.11 venv (OpenSSL 3.5.10) | azure-identity 1.27.1; azure-keyvault-secrets/keys/certificates 4.12.0; azure-core 1.41.0; urllib3 2.8.0 | pass | pass | pass | pass | pass |
| JavaScript (`7.4`) | Node 26.13.0 | @azure/identity 4.14.1; keyvault-secrets 4.12.0; keyvault-keys 4.11.0; keyvault-certificates 4.11.0 | pass | pass | fails as tracked | pass | pass |
| Java | not run | No JDK or Maven on this host | | | | | |
| Go | not run | No Go toolchain on this host | | | | | |

JavaScript `v0.3.0` passed its secrets and keys stages and failed only at the
certificates stage, the gap described below. Java and Go run in
[`sdk-matrix.yml`](../../.github/workflows/sdk-matrix.yml) on Linux.

### Loopback with the challenge override (before ADR-0013)

Run on 2026-12-05 against a debug build of this branch, on Windows 11 x64 with
one fresh `--in-memory` vault per language. The Python row was re-run on
2026-12-07 after adopting `azuniverse-*` `=0.2.0`, against `--tls-generate`
vaults with `VERIFY_X509_STRICT` enabled. [`sdk-matrix.yml`](../../.github/workflows/sdk-matrix.yml)
runs every row against `--tls-generate` on Linux. Each row used the driver above:
the `401` probe, the App Service token `GET`, and then the SDK suite. Every
positive row recorded at least one verified token request. Both negative
controls recorded none. Gates are cumulative.

| SDK (vault API) | Toolchain | Resolved packages | `v0.1.0` | `v0.2.0` | `v0.3.0` | challenge | tls |
| --- | --- | --- | --- | --- | --- | --- | --- |
| .NET (`7.4`) | .NET 8 (SDK 10.0.404) | Azure.Identity 1.21.0; KeyVault Secrets/Keys/Certificates 4.7.0 | pass | pass | pass | pass | pass |
| Python (`7.5`) | CPython 3.13.13 and 3.14.10 venvs (OpenSSL 3.5) | azure-identity 1.27.1; azure-keyvault-secrets/keys/certificates 4.12.0; azure-core 1.41.0; urllib3 2.8.0 | pass | pass | pass | pass | pass |
| JavaScript (`7.4`) | Node 26.13.0 | @azure/identity 4.14.1; keyvault-secrets 4.12.0; keyvault-keys 4.11.0; keyvault-certificates 4.11.0 | pass | pass | **fail** | pass | pass |
| Java (`7.4`) | Microsoft JDK 21.0.13, Maven 3.9.16 | azure-identity 1.19.0; keyvault-secrets 4.13.1; keyvault-keys 4.13.0; keyvault-certificates 4.11.1 | pass | pass | pass | pass | pass |
| Go (`7.5`) | Go 1.26.11 | azidentity 1.15.0; azsecrets 1.5.1; azkeys 1.6.0; azcertificates 1.5.0; azcore 1.24.0 | pass | pass | pass | pass | pass |

**JavaScript `v0.3.0` gap:** `CertificateClient.getCertificateOperation`
first sends `GET /certificates/{name}/` while the only version is still
pending (`Unknown` issuer, before merge). Azcipher answers `404
CertificateNotFound`. No recording covers that state yet. Capture a live
recording before Azcipher returns a pending certificate bundle there.

Live runs found and fixed these wire defects:

- `cer` is standard base64, not base64url.
- Empty path segments are ignored, for the .NET certificates SDK's
  `/certificates//{name}/import`.
- Percent-encoded query names are decoded, for JavaScript's `api%2Dversion`.
- `public_exponent: 0`, Java's unset value, selects 65537.

They also found certificate-name collisions in the .NET and Java suites. The
certificate stage reused the keys stage's `{name}-import`.
