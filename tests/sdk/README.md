# Official SDK interoperability matrix

These are client suites for `azcipher serve --in-memory --tls-generate --auth jwks`.
They are intended to run as the `v0.1.0` through `v0.3.0` server features land.
**None of the five suites has run end to end against an Azcipher binary.** A
successful restore, compile, or negative-control fixture is not a passing gate.
Even a passing gate proves SDK interoperability, not live-Azure wire conformance
([ADR-0005](../../docs/adr.d/0005-publish-operation-level-conformance.md)).

## Set up the runner

Use a disposable runner with a fresh in-memory vault, its local JWKS issuer
and its App Service managed-identity endpoint. Restore all packages **before**
blocking non-loopback network traffic at the runner/container boundary. Do
not use an Azure account, a default credential chain, machine-wide trust
changes on a shared host, or a switch that disables TLS verification.

| Environment | Meaning |
| --- | --- |
| `AZCIPHER_URL` | HTTPS loopback vault origin, e.g. `https://127.0.0.1:10020`. Its hostname must be in the server certificate. Use a localhost name or loopback IP, not a `vault.azure.net` alias. |
| `IDENTITY_ENDPOINT`, `IDENTITY_HEADER` | Local App Service token endpoint and its test-only header value, supplied by the issuer. Do not echo them, enable request logging, or set other identity selectors. |
| `AZCIPHER_GATE` (optional) | `v0.1.0` (default): two secret versions, read, page, delete, recover, backup, purge and restore. `v0.2.0` adds key creation/import, fetch, rotation, versions, crypto round trips and a forbidden operation. `v0.3.0` also exercises Self issuance, Unknown CSR signing/merge, import and managed key/secret delete/recover. |

Export **only the public development CA** as a PEM file. In the commands below
`CA` is its absolute path. Install the following trust settings for `positive`
and `challenge`. For `tls`, use a fresh test process whose trust includes an
**unrelated valid CA instead**; do not change the vault, its hostname, or `CA`.

| SDK | Trusted settings for the client process |
| --- | --- |
| .NET | Install the CA in the disposable runner's OS root store. There is no portable .NET CA variable. Run `tls` on a runner that lacks this CA. |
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
Bearer authority and `resource="https://vault.azure.net"`. It starts the SDK
in a fresh process and forwards identity traffic only when the SDK makes
the App Service `GET` with `api-version=2019-08-01`, that exact resource,
and a matching `X-IDENTITY-HEADER`. The header and token stay in memory.
The positive row needs both a successful token exchange and successful vault
operations under JWKS auth. This is not a test of `--auth basic` or `off`.

The `challenge` row uses SDK defaults and must reject the domain mismatch
**with working CA trust**. The `tls` row enables the documented challenge
override but must fail chain validation. Neither may acquire a token. A bad
port, a 404 or a timeout is not a passing negative control. See
[ADR-0003](../../docs/adr.d/0003-key-vault-auth-and-challenge-verification.md)
for the SDK option names and
[ADR-0010](../../docs/adr.d/0010-seeding-fault-injection-and-sdk-matrix.md)
for the release gates. Archive only language/runtime, resolved package
versions, vault API version, gate, control and result, never HTTP traces or
fixture material. Destroy the runner and its temporary trust stores afterward.
