# Changelog

All notable changes to Azcipher are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and releases use [Semantic Versioning](https://semver.org/spec/v2.0.0.html). While the major version is `0`, plain `0.x` versions are published as stable releases; only a version with a hyphen suffix (such as `0.1.0-rc.1`) is marked a prerelease.

## [Unreleased]

### Added

- CI replays the README's `<!-- replay -->` blocks (`azcipher --version`, `azcipher --help`,
  and an in-memory `serve` probed on `/readyz` and `/healthz`) against the build on every
  system the Rust checks run on, with Azuniverse's shared `replay-docs.py` and a new
  [replay.toml](replay.toml); see
  [CONTRIBUTING](CONTRIBUTING.md#replaying-documented-commands) (Azuniverse ADR-0032).
- `azcipher serve --auth jwks` trusts several token sources at once: each repeatable
  `--jwks-source url=URL|file=PATH,issuer=ISSUER[,issuer=…]` pairs a key set with the issuers
  it signs for, next to the existing `--jwks-url` or `--jwks-file` and `--jwks-issuer`. An
  Azcipher can then accept both an Azuniverse host's tokens and Azguard's. A token is checked
  only against its own issuer's keys, and a source that is down refuses only its own tokens
  ([ADR-0015](docs/adr.d/0015-trust-several-token-sources.md)).
- `azcipher.exe` has Windows version details. Its product name, version, description and
  copyright now show in Windows and in code-signing checks; see
  [Running and releasing](docs/releases.md#release-workflow).

### Changed

- Under `--auth jwks`, the `--managed-identity` key signs only for the managed-identity
  issuer, and the `--jwks-file` keys only for the `--jwks-issuer` issuers; before, with both
  flags, either key could sign for any of those issuers. An issuer named for two sources is
  refused at startup.
- `--jwks-issuer` without `--jwks-url` or `--jwks-file` is refused instead of trusting the
  managed-identity key for that issuer.
- Library: `JwksAuth::with_remote` and `JwksAuth::from_file` are removed. Build a validator
  with `JwksAuth::default()` and add sources with `trust`, `trust_keys` or `trust_url`;
  `JwksAuth::new` is unchanged.

## [0.3.0] - 2026-12-31

**Upgrading from 0.2.6:** this release is built on Azuniverse 0.4.0 and changes how you reach
the admin API and the vault. Anything that calls `/status`, `/metrics` or `/ui` must now send the
admin token; with a non-loopback `--bind`, add `--admin-bind same` to publish the admin port; and
if you register with an Azuniverse host, start Azcipher with the host's admin token. Clients that
use the vault URL from `azcipher env` or the host now get a `*.vault.azcipher.localhost` name, and
a certificate passed with `--tls-cert` or `--tls-pfx` must name `*.vault.<suffix>`. New and off by default:
an `[[rbac]]` entry can name a group that Azguard's directory resolves.

### Added

- `azcipher serve --directory-url URL --directory-client-id ID` lets an `[[rbac]]` entry
  name a group. With `--authz roles`, Azcipher asks the directory, normally Azguard with
  `--graph-shim`, for the caller's groups over Microsoft Graph. The client secret comes from
  `AZCIPHER_DIRECTORY_CLIENT_SECRET`. A lookup that fails denies with a named
  `DecisionReason`: `DirectoryTenantUnknown`, `DirectoryCallerUnknown` or
  `DirectoryUnavailable`. Off by default
  ([ADR-0014](docs/adr.d/0014-resolve-groups-through-the-shared-directory.md)).

### Changed

- **Key Vault SDKs now work with their default settings.** Azcipher serves each vault at
  `https://<vault>.vault.azcipher.localhost:<port>`, and its `401` challenge names
  `https://vault.azcipher.localhost:<port>`, so the SDKs' challenge resource check passes
  and clients no longer set `DisableChallengeResourceVerification` or its equivalent
  ([ADR-0013](docs/adr.d/0013-serve-vaults-at-named-local-hosts.md)). `--name-suffix`
  changes the domain. `--tls-generate` adds a `*.vault.azcipher.localhost` leaf, chosen by
  server name.
- **Breaking:** `azcipher env` and the vault URL registered with an Azuniverse host now
  name the vault host instead of `127.0.0.1`. A certificate passed
  with `--tls-cert` or `--tls-pfx` must name `*.vault.<suffix>`. `127.0.0.1` and
  `localhost` still serve the vault, with the recorded `vault.azure.net` challenge.
- An `--external-signer` descriptor may name `default.vault.azcipher.localhost:<port>`
  as its authority, so signing clients keep the SDK check on too.
- **Breaking:** the admin API needs a token ([Azuniverse ADR-0031](https://github.com/monk-eee/azuniverse/blob/main/docs/adr.d/0031-authenticate-the-admin-api.md)).
  `/status`, `/metrics`, `/ui` and `/ui/data.json` answer `401` without
  `Authorization: Bearer <admin token>`; `/healthz`, `/readyz` and the managed-identity
  endpoint stay open. `serve` reads the token from `--admin-token-file`,
  `AZCIPHER_ADMIN_TOKEN_FILE` or `AZCIPHER_ADMIN_TOKEN`, or generates one into
  `<location>/admin-token` (a private temporary folder with `--in-memory`), and prints
  where it is, never the token, after the admin URL. `azcipher status` finds it the same
  way. A browser can't send the header, so opening `/ui` directly now answers `401`.
- **Breaking:** with a non-loopback `--bind`, the admin listener stays on `127.0.0.1`
  unless `--admin-bind same` ([Azuniverse ADR-0018](https://github.com/monk-eee/azuniverse/blob/main/docs/adr.d/0018-give-the-admin-listener-its-own-address.md)).
  The container image keeps its admin API inside the container; `compose.yml` publishes it
  with `--admin-bind same` and a token file named by `AZCIPHER_ADMIN_TOKEN_FILE`.
- Registration with an `azuniverse` host sends the host's token from
  `AZUNIVERSE_ADMIN_TOKEN_FILE` or `AZUNIVERSE_ADMIN_TOKEN` and announces Azcipher's own
  admin token. If the host's token can't be read, Azcipher warns and runs standalone.
- Built on the Azuniverse `0.4.0` platform crates, with `anyspawn` 0.14, `arty` 0.9 and
  `rallocator` 0.6, which they require.

## [0.2.6] - 2026-12-24

### Security

**Keys and the database are now private to you.** You are affected only if other people
have an account on the same computer; on Windows, only if the data folder is outside your
own user folder, for example on `D:`.

- On Windows, those people could read and change everything in such a folder, including
  the private key of the local certificate authority.
- On Linux and macOS, they could read the database, with every stored secret, key and
  certificate, but not change it.

The next start tightens existing files, the database's `-wal` and `-shm` files included.
If it can't, a warning names the file and the reason. A new data folder on Windows is
private too. One that exists stays as it is, but if others can add files to it, a warning
shows the command that stops them.

**If you see "other users of this computer can add and rename files in ...",** stop Azcipher
and run the command in that warning. It appears on standard error, even with `--log-file`. On
Windows you can instead copy the folder into your user profile, use the copy and delete
the old one. Don't move it, because a moved folder keeps its old permissions. If you don't
trust the other users, start with a new, empty data folder there instead, because a copy
keeps anything they changed. Until you have done one of these, someone could put their own
files in the old folder.

**To protect a data folder now, before you update,** stop Azcipher and run one of these.
Other accounts then lose access, except administrators, the system and, on Windows,
accounts that the folder itself names. So don't use it if another user or a container with
another user ID needs the folder.

- Linux and macOS: `chmod 700 <data folder>`
- Windows, PowerShell:

  ```powershell
  icacls "D:\data" /inheritance:r /remove:g "*S-1-1-0" "*S-1-5-11" "*S-1-5-32-545" /grant:r "$env:USERDOMAIN\${env:USERNAME}:(OI)(CI)F" "*S-1-5-18:(OI)(CI)F" "*S-1-5-32-544:(OI)(CI)F"
  ```

**If someone you don't trust could already have read the files,** replace what was in
them:

- Certificate authority: stop Azcipher, delete `local-ca.pem` in the data folder and
  start it again. Remove the old certificate wherever you trusted it, and trust the new
  one. The old one must go: its key can still sign certificates.
- Secrets, keys and certificates stored in Azcipher: create new ones, and change them
  wherever they are real. A new version doesn't remove the old one; delete and purge the
  old object. Or stop Azcipher and run `azcipher reset --yes`, which deletes all of them.
  It doesn't delete the certificate authority, so replace that too, as described above.

**If another user or container reads the database directly on Linux or macOS**, run it as
the same user from now on. Public certificates stay readable there. On Windows, another
account can't read the certificate in a new data folder: create the folder first, or copy
the certificate.

### Fixed

- **Updating a certificate and its policy together is now one step.** Azcipher saved the
  attributes and tags first and the policy second. If the client disconnected or
  Azcipher stopped in between, the policy change was lost and the rest was kept.
- **If the data folder can't be used, Azcipher says why.** It always asked "is another
  azcipher using it?", even if a newer version had written the database, for example.

### Changed

- **A bug that makes one request fail no longer stops Azcipher.** Before, a panic while
  answering a request ended the process, and with `--in-memory` everything in it was
  lost. Now that request gets a 500, or its connection closes, and all others go on. The
  log has an error, `azcipher.request.panicked`, with the place in the code and the same
  ID as the answer's `x-ms-request-id`. `/status` reports `health` as `degraded` with the
  number of panics. Please report it.
- **For users of the azcipher-store crate:** `VersionPatch` has a new field, `policy`. Code
  that lists every field needs it too, or `..Default::default()`.
- Uses azuniverse 0.3.9.

## [0.2.5] - 2026-12-24

### Fixed

- **Making a large key no longer holds up other key and certificate requests.**
  While Azcipher made an RSA-4096 key, signing with another key waited until it was
  done. In our tests that took half a second or more. Now it usually takes under a
  millisecond. Up to 64 such requests run at once; reading secrets was never held up.
  There is a small cost on Linux: while four large keys are being made at once, the
  slowest 1% of secret reads take 2.2 ms instead of 0.2 ms. A typical read takes as long
  as before.

### Changed

- Uses azuniverse 0.3.7.

## [0.2.4] - 2026-12-24

### Fixed

- **Azcipher keeps answering when nobody reads its log (#55).** If its log went
  to a pipe that nobody read, as when a test runner captures the output, every
  request that logged something waited for ever once the pipe was full, and
  Azcipher didn't stop when asked. Now requests never wait for the log. If the
  reader is too slow, lines are dropped, and `azcipher.log.dropped` says how
  many. Lines are written up to 20 ms later, so a killed process can lose the last
  ones.
- **Azcipher recovers from an internal error with `--in-memory`.** After a panic
  while creating or using a key or certificate, it refused every request until it was
  restarted. Now later requests work, and the failed one changes nothing.
- **Closing standard output early no longer stops Azcipher.** With
  `--managed-identity`, it could stop if a script closed standard output after reading
  the first two addresses.

## [0.2.3] - 2026-12-23

### Security

- **The admin listener refuses requests from other websites.** Upgrade if you
  run Azcipher 0.2.2 or earlier, whichever options you use. The admin listener
  includes the `/ui` page, which is on by default and lists the names of your
  secrets, keys and certificates, not their values. The vault listener already
  checked its host name. On loopback, the admin listener answers `localhost`,
  `127.0.0.1` and `[::1]`. On any other address, as in a container, it also
  answers IP addresses, single-label names and private suffixes, so
  `IDENTITY_ENDPOINT=http://azcipher:10021/...` works from another container
  without a new flag. For any other name, use `--allow-admin-host NAME` or a
  comma-separated `AZCIPHER_ALLOW_ADMIN_HOST`. Refusals are JSON with status
  403. `/healthz` and `/readyz` answer any name when the request has no
  `Origin` header.
- **Container names with a dot may need that flag.** `azcipher` and
  `azcipher.my-namespace.svc.cluster.local` work. Shorter forms such as
  `azcipher.my-namespace`, `azcipher.my-namespace.svc` and Docker's
  `container.network` look like public names, so add them.

## [0.2.2] - 2026-12-19

### Fixed

- **Docker release context (`#49`):** Allowed `prebuilt/` in `.dockerignore` so tagged releases assemble multi-arch GHCR images (`ghcr.io/monk-eee/azcipher:0.2.2`) directly from prebuilt native Linux binaries.

## [0.2.1] - 2026-12-19

### Added

- **Opt-in `AZUNIVERSE_ADMIN_URL` host discovery registration (`#47`):** `azcipher serve` automatically registers its `vault` and `admin` endpoints (plus `AZCIPHER_VAULT_URL` and generated `AZCIPHER_CA_FILE`) with a supervising loopback `azuniverse` host on startup and deregisters cleanly on shutdown without ever failing standalone runs.

### Changed

- **Fast multi-arch GHCR image assembly & accepted ADRs (`#44`):** Assembled `ghcr.io/monk-eee/azcipher` directly from prebuilt native Linux binaries (eliminating QEMU arm64 compile bottlenecks) and marked `ADR-0011` and `ADR-0012` `Accepted`.
- **Homebrew `brew audit`-clean formula & docs (`#45`, `#46`):** Updated `packaging/render-homebrew-formula.py` to omit the redundant `version` line and emit `license any_of: ["MIT", "Apache-2.0"]`, and expanded `README.md` with standalone usage, Azuniverse interoperability, and GitHub Actions + Azure DevOps Pipelines CI recipes.

## [0.2.0] - 2026-12-18

### Added

- Linux `serve --external-signer` exposes one disposable RSA key for discovery and versioned RS256 signing without importing it. Linux archives include the [isolated companion and synthetic check](examples/external-signer/README.md). The ordinary vault remains the default.

## [0.1.1] - 2026-12-18

### Added

- **Live-refreshing external JWKS auth (#39):** Added `--jwks-url` auto-refresh backed by `azuniverse-identity::RemoteJwksValidator` so Azcipher validates Entra ID / Azguard RS256 tokens and picks up live JWKS rotations automatically without restart.
- **Crates.io publication metadata (#35):** Shared package metadata, exact intra-workspace pins, per-crate licence copies, and byte-identical bundled `specs/` JSON across all five workspace crates.

### Changed

- **Azuniverse `=0.3.0` & Oxidizer `arty` 0.8 lockstep (#40):** Upgraded all nine pinned `azuniverse-*` crates from `=0.2.0` to `=0.3.0` and migrated `RuntimeBuilder` to the `arty` 0.8 `ThreadPool` API (`arty` 0.8, `arty_tokio` 0.4, `anyspawn` 0.13, `tick` 0.11).
- **Windows setup action zip fallback (#40, #41):** Added portable Python `zipfile` / Windows `bsdtar` fallback in `action.yml` when Git Bash omits `unzip`.

## [0.1.0] - 2026-12-08

### Added

- Accepted ADR-0001 and adopted the [foundation conventions](docs/conventions.md), including the product specification, portable audits, pre-commit hooks and pinned Rust toolchain. [ADR-0007 and ADR-0008](docs/adr.d/README.md) are also accepted, covering vault transactions, backup and managed certificate issuance.
- Added five libraries: `azcipher-wire` for protocol types, `azcipher-crypto` for key operations, `azcipher-cert` for issuance and import, `azcipher-store` for in-memory vault histories, managed families and backup/restore, and `azcipher-server` for the transport-agnostic `VaultService<S: VaultStore>`, `401` challenge, RBAC and `azcipher.toml` seeding. All five forbid unsafe code (`unsafe_code = "forbid"`). [Rust CI](.github/workflows/rust.yml) checks formatting, Clippy and tests on Linux, macOS and Windows, with a separate Linux dependency-policy check.
- Added 17 scrubbed [Azure Key Vault cassettes](tests/contracts/cassettes/) containing 232 exchanges and pinned four [wire discrepancies](docs/compatibility/wire-discrepancies.json). The [conformance manifests](specs/conformance/) now count 53 implemented operations; Release Key and Get Random Bytes remain unsupported.
- Added `SqliteVaultStore` over `azuniverse-store` and the runnable `azcipher` CLI with `serve`, `status`, `doctor`, `reset`, `conformance export`, and `env`. `serve --location` persists vault data across process restarts; `--managed-identity` supplies a local App Service token endpoint for JWKS auth.
- Added [direct](crates/azcipher-server/tests/cassette_replay.rs) and [loopback HTTPS replay](crates/azcipher-server/tests/http_replay.rs) for 199 domain and 33 shared exchanges. The [five-language SDK run](tests/sdk/README.md#observed-results) passed 24/25 checks. JavaScript failed the pending-certificate read.
- Added a [pinned-release setup action](action.yml) and [opt-in integration examples](examples/).
- Added a masked admin vault browser (`GET /ui`, `GET /ui/data.json`) that returns no secret values or private keys, and a [portable loopback benchmark harness](docs/benchmarks.md).
- Added [`cargo-binstall` metadata](crates/azcipher-server/Cargo.toml) for all six native archives. The [release bundle](docs/releases.md) includes a Homebrew formula rendered from verified checksums, not a published tap.
- Published six native archives and the multi-architecture `ghcr.io/monk-eee/azcipher:0.1.0` image. The [Compose service](compose.yml) publishes ports on loopback only.

### Changed

- Pinned all eight `azuniverse-*` platform crates to `=0.2.0`. `--tls-generate` now issues an RFC 5280 leaf with Subject and Authority Key Identifiers, so Python 3.13+ clients pass with `VERIFY_X509_STRICT` enabled. The [SDK matrix](tests/sdk/README.md#run-the-matrix) runs all five SDKs against `--tls-generate` and no longer mints an openssl server identity or clears strict X.509 flags.

### Security

- Raised the `serde_json` floor to `1.0.157` for [RUSTSEC-2026-0649](https://rustsec.org/advisories/RUSTSEC-2026-0649.html) and [RUSTSEC-2026-0650](https://rustsec.org/advisories/RUSTSEC-2026-0650.html). Production builds leave the affected `raw_value` feature off; the [adversarial wire suite](crates/azcipher-wire/tests/adversarial.rs) enables it to show that both advisory payloads are rejected.

[Unreleased]: https://github.com/monk-eee/azcipher/compare/v0.2.0...HEAD
[0.2.0]: https://github.com/monk-eee/azcipher/compare/v0.1.1...v0.2.0
[0.1.1]: https://github.com/monk-eee/azcipher/compare/v0.1.0...v0.1.1
[0.1.0]: https://github.com/monk-eee/azcipher/compare/151abce79c1c6c69a2a67d3d1590bcc5e379a99b...v0.1.0
