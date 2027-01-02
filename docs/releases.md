# Running and releasing Azcipher

The latest release is [Azcipher v0.3.0](https://github.com/monk-eee/azcipher/releases/tag/v0.3.0) (2026-12-31). Each release publishes six native archives, a Cargo SPDX SBOM, `SHA256SUMS`, the rendered Homebrew formula and the `ghcr.io/monk-eee/azcipher:<version>` image for `linux/amd64` and `linux/arm64`; the five crates follow on [crates.io](https://crates.io/crates/azcipher-server) and the formula in the [`monk-eee/homebrew-tap`](https://github.com/monk-eee/homebrew-tap) repository (`brew install monk-eee/tap/azcipher`). The image uses the non-root [Azure Linux 3.0 distroless base](../Dockerfile) and includes a BuildKit SBOM. The first release, [v0.1.0](https://github.com/monk-eee/azcipher/releases/tag/v0.1.0), shipped on 2026-12-08 from commit `ed281e4` ([release run](https://github.com/monk-eee/azcipher/actions/runs/47941924759)). <!-- keep-version 0.1.0: the first release, a historical fact -->

### Download and verify v0.3.0

From an empty directory, download the nine release assets. Check the six archives and Cargo SPDX SBOM against the checksum manifest, then verify GitHub's signed build provenance for the archive you intend to use (Linux x86_64 shown):

```sh
gh release download v0.3.0 --repo monk-eee/azcipher
sha256sum --check SHA256SUMS
gh attestation verify azcipher-0.3.0-x86_64-unknown-linux-gnu.tar.gz --repo monk-eee/azcipher
```

For the container, verify image provenance before pulling the versioned tag:

```sh
gh attestation verify oci://ghcr.io/monk-eee/azcipher:0.3.0 --repo monk-eee/azcipher
docker pull ghcr.io/monk-eee/azcipher:0.3.0
```

To build from crates.io, run `cargo install azcipher-server --locked`. To install a release archive with `cargo-binstall`, use the [server manifest](../crates/azcipher-server/Cargo.toml) from a checkout of `v0.3.0`:

```sh
cargo binstall --manifest-path crates/azcipher-server/Cargo.toml azcipher-server
```

In a GitHub Actions job, pin both the [setup action](../action.yml) and the binary version. For a stricter pin, replace the action's tag with that tag's commit SHA. The action verifies the checksum and, by default, the archive attestation:

```yaml
- uses: monk-eee/azcipher@v0.3.0
  with:
    version: '0.3.0'
```

## Run locally with Compose

Use synthetic data only. Vault payloads, backups and generated CA material are not encrypted at rest. The container runs as `65532:65532` and uses an in-memory vault. Removing the container also discards its generated TLS material.

The CLI defaults to loopback. A container must listen on `0.0.0.0` for Docker port forwarding; `serve` refuses unsigned `basic` or `off` authentication on that address. The bare image CMD therefore needs an auth override. With a non-loopback `--bind`, the admin listener stays on the container's loopback address unless `--admin-bind same` is given ([Azuniverse ADR-0018](https://github.com/monk-eee/azuniverse/blob/main/docs/adr.d/0018-give-the-admin-listener-its-own-address.md)); the image health check still reaches it. Compose supplies the auth override and `--admin-bind same`, and publishes both ports only on `127.0.0.1`. Every admin endpoint except `/healthz` and `/readyz` then needs the admin token ([Azuniverse ADR-0031](https://github.com/monk-eee/azuniverse/blob/main/docs/adr.d/0031-authenticate-the-admin-api.md)), which Compose reads from the file named by `AZCIPHER_ADMIN_TOKEN_FILE`. Supply your local test token issuer's **public** JWKS (readable by UID 65532, never its private signing key) and the exact `iss` it puts in tokens:

```sh
export AZCIPHER_JWKS_FILE=/absolute/path/to/test-public-jwks.json
export AZCIPHER_JWKS_ISSUER=https://your-test-issuer.example
export AZCIPHER_ADMIN_TOKEN_FILE="$PWD/azcipher-admin-token"
(umask 077 && openssl rand -hex 32 > "$AZCIPHER_ADMIN_TOKEN_FILE")
docker compose up --build --wait
docker compose cp azcipher:/data/.azcipher/azcipher-ca.pem ./azcipher-ca.pem
curl --fail http://127.0.0.1:10021/readyz
azcipher status   # reads the token from AZCIPHER_ADMIN_TOKEN_FILE
```

The container reads the token file as UID 65532. On Linux, where the bind mount keeps the private mode, grant that user read access, for example with `setfacl -m u:65532:r "$AZCIPHER_ADMIN_TOKEN_FILE"`.

Trust the copied public CA for the test client and call `https://default.vault.azcipher.localhost:10020`, so SDKs keep their default challenge check; keep TLS verification enabled. See [SDK challenge verification](../README.md#sdk-challenge-verification). Stop and remove the container with `docker compose down`. If you don't have a test issuer, use the [native loopback quick start](../README.md#working-locally) instead.

## Release workflow

Starting with v0.2.0, both Linux archives also include the optional
[external signing companion](../examples/external-signer/README.md) and
its synthetic smoke test. Run `uv run external-signer/smoke.py ./azcipher`
from a verified, unpacked archive. The image contains only the server;
never mount a signing key into it. The setup action installs the CLI only.

1. In one pull request, set the workspace version in `Cargo.toml`, write its section in [CHANGELOG.md](../CHANGELOG.md) and move the docs' image tags, action pins, release links and archive names to the new version. [audit-docs.py](../scripts/audit-docs.py) accepts either the newest `vX.Y.Z` tag before the checked commit or the version `Cargo.toml` prepares, so this pull request passes, and so does the tag pushed on it. A line that names an older release on purpose, such as the first release, ends with `<!-- keep-version X.Y.Z: why -->`; the audit fails if the reason is missing or once the line stops naming that version.
2. Start **Release** by hand on the commit you will tag. This preview runs the Rust checks, builds the six archives, exercises each native executable (`--version`, `doctor`, `conformance export`), builds the container image, and sets and reads a secret in it on both architectures. It publishes nothing and doesn't log into GHCR. The files are in `release-preview` and `image-candidate`. If a job fails, choose **Re-run failed jobs**. After **Re-run all jobs** it's unclear which files were tested, so a tag refuses them.
3. Push a `v*` tag on exactly that commit. It publishes the preview's files and image in a few minutes and needs no Mac. It stops if that commit has no passed preview, if the preview's files have expired (after 90 days) or if the version is already released.

The release page links to the preview, because the signed provenance names the tag's run, which only fetched the files.

[Release dry-run #2](https://github.com/monk-eee/azcipher/actions/runs/47727758728) passed on all six native targets. The Rust checks passed the masked `/ui` inventory test, and the bundle job verified SPDX SBOM coverage and `SHA256SUMS`. Its **Render and check the Homebrew formula** step passed `ruby -c dist/azcipher.rb`. The preview skipped the image and publish jobs; the subsequent v0.1.0 tag run passed all 14 jobs.

| Platform | Native targets | Archive |
| --- | --- | --- |
| Linux glibc (Bookworm build) | `x86_64-unknown-linux-gnu`, `aarch64-unknown-linux-gnu` | `.tar.gz` |
| macOS | `x86_64-apple-darwin`, `aarch64-apple-darwin` | `.tar.gz` |
| Windows MSVC | `x86_64-pc-windows-msvc`, `aarch64-pc-windows-msvc` | `.zip` |

Each archive contains the binary and both licenses. After verifying the bundle checksums, the workflow renders `azcipher.rb` from them and checks its syntax with `ruby -c`. The formula is attached to the release (for example, the [v0.3.0 formula](https://github.com/monk-eee/azcipher/releases/download/v0.3.0/azcipher.rb)). The release workflow does not push it anywhere; a separate pull request copies it into [`monk-eee/homebrew-tap`](https://github.com/monk-eee/homebrew-tap), which serves `brew install monk-eee/tap/azcipher`.

The [release workflow](../.github/workflows/release.yml) requires a `v*` tag matching the workspace version. GitHub build attestations are not Windows Authenticode signatures or macOS notarization. The release page starts with that version's section of [CHANGELOG.md](../CHANGELOG.md), and the workflow, including a preview, stops if the section is missing or empty. The `latest` image tag moves to the newest stable version after its GitHub release is published. There is no Alpine image or musl archive ([ADR-0006](adr.d/0006-adopt-microsoft-oxidizer-and-arty-platform.md)).

`azcipher.exe` carries a Windows version resource, which code signing and Windows security tools read. The [build script](../crates/azcipher-server/build.rs) embeds it for Windows targets only, using [`winresource`](https://crates.io/crates/winresource) and the resource compiler of the Windows SDK. It takes the file and product versions from the crate version and the company and copyright from `crates/azcipher-server/LICENSE-MIT`, so they can't drift. The [`version_resource` test](../crates/azcipher-server/tests/version_resource.rs) reads them back from the built executable in the Windows leg of CI. To check a downloaded executable, run `(Get-Item azcipher.exe).VersionInfo | Format-List` in PowerShell.

### Render the Homebrew formula

The [formula renderer](../packaging/render-homebrew-formula.py) reads the verified bundle's `SHA256SUMS` offline. From the repository root, for a `0.3.0` bundle:

```sh
python packaging/render-homebrew-formula.py --version v0.3.0 --checksums dist/SHA256SUMS --output azcipher.rb
```

The version may include or omit the `v` prefix. The formula pins the release URL and digest for each macOS and Linux architecture; Windows ZIPs and the SBOM are not install targets. Omit `--output` to print the same formula to stdout, or use `--repo owner/repo` for a fork. Rendering does not publish anything.

## Publish crates to crates.io

The five workspace crates are published at the workspace version ([ADR-0011](adr.d/0011-publish-crates-to-crates-io.md)). Wait for the tag's Release run to finish, then start the [crates.io workflow](../.github/workflows/publish-crates.yml) from that tag:

```sh
gh workflow run publish-crates.yml --repo monk-eee/azcipher --ref vX.Y.Z -f dry_run=false
```

It stops unless the tag matches `Cargo.toml`, the commit is on `main` or a `release/*` branch, and a successful Release run was started by pushing that tag. Previews don't count. It doesn't repeat the Rust checks. It then publishes in dependency order, waiting for each stage to appear in the sparse index and backing off on `429` rate limits:

| Stage | Crates |
| --- | --- |
| 1 | `azcipher-wire` |
| 2 | `azcipher-crypto`, `azcipher-store` |
| 3 | `azcipher-cert` |
| 4 | `azcipher-server` |

- `dry_run: true` (the default) can start from any branch. It runs the [Rust checks](../.github/workflows/rust.yml), checks every archive lists `README.md` and both licences, with no cassettes or `..` paths, and runs `cargo publish --dry-run` for stage 1. Later stages cannot dry-run until their dependencies exist on crates.io.
- `auth_mode: oidc` (the default) publishes through crates.io Trusted Publishing, registered for `monk-eee/azcipher`, `publish-crates.yml`, environment `release`, and needs no stored registry token. The [v0.3.0 run](https://github.com/monk-eee/azcipher/actions/runs/52890419547) published this way. `auth_mode: bootstrap_token` and a scoped `CARGO_REGISTRY_TOKEN` were only for the first `0.1.0` upload.

Cargo cannot package files outside a crate, so each crate carries copies of `LICENSE-MIT` and `LICENSE-APACHE`. `azcipher-wire` and `azcipher-server` also carry copies of `specs/versions.json` and `specs/conformance/*.json`. The root files stay canonical; [audit-docs.py](../scripts/audit-docs.py) fails if any copy differs by a byte. The `azcipher-wire` and `azcipher-server` archives exclude their integration tests, which replay the workspace cassettes.

## Release prerequisites

- Require a successful manual preview, including Linux smoke tests on Debian 12, Ubuntu 24.04 and Azure Linux distroless 3.0, complete lockfile coverage in the SBOM, and checksum verification. Three-OS CI alone does not establish six-target crypto portability ([ADR-0004](adr.d/0004-crypto-supply-chain-and-unencrypted-local-storage.md)).
- Verify live `serve --location` restart and rehearse a SQLite upgrade. Exercise the [five official SDK suites](../tests/sdk/README.md) against the running binary. Packaging does not change the conformance manifests.
- The [release-tag ruleset](https://github.com/monk-eee/azcipher/rules) protects `v*` tags.
