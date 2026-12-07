# Running and releasing Azcipher

The CLI, [Dockerfile](../Dockerfile), [Compose service](../compose.yml) and [release workflow](../.github/workflows/release.yml) are in the repository. No release tags, native downloads or published container images exist yet.

## Run locally with Compose

Use synthetic data only. Vault payloads, backups and generated CA material are not encrypted at rest. The container runs as `65532:65532` and uses an in-memory vault. Removing the container also discards its generated TLS material.

The CLI defaults to loopback. A container must listen on `0.0.0.0` for Docker port forwarding; `serve` refuses unsigned `basic` or `off` authentication on that address. The bare image CMD therefore needs an auth override. Compose supplies it and publishes both ports only on `127.0.0.1`. Supply your local test token issuer's **public** JWKS (readable by UID 65532, never its private signing key) and the exact `iss` it puts in tokens:

```sh
export AZCIPHER_JWKS_FILE=/absolute/path/to/test-public-jwks.json
export AZCIPHER_JWKS_ISSUER=https://your-test-issuer.example
docker compose up --build --wait
docker compose cp azcipher:/data/.azcipher/azcipher-ca.pem ./azcipher-ca.pem
curl --fail http://127.0.0.1:10021/readyz
```

Trust the copied public CA for the test client on `https://127.0.0.1:10020`; keep TLS verification enabled. See the [SDK challenge settings](../README.md#sdk-challenge-verification). Stop and remove the container with `docker compose down`. If you don't have a test issuer, use the [native loopback quick start](../README.md#working-locally) instead.

## Release workflow

Dispatch **Release** with `dry_run: true` (the default) to run Rust checks, build the six archives, exercise each native executable (`--version`, `doctor`, `conformance export`), and download `release-bundle` from the run. A preview never publishes a release or logs into GHCR.

[Release dry-run #2](https://github.com/monk-eee/azcipher/actions/runs/47727758728) passed on all six native targets. The Rust checks passed the masked `/ui` inventory test, and the bundle job verified SPDX SBOM coverage and `SHA256SUMS`. Its **Render and check the Homebrew formula** step passed `ruby -c dist/azcipher.rb`. The image and publish jobs were skipped; no `v*` release tag or container image has been published.

| Platform | Native targets | Archive |
| --- | --- | --- |
| Linux glibc (Bookworm build) | `x86_64-unknown-linux-gnu`, `aarch64-unknown-linux-gnu` | `.tar.gz` |
| macOS | `x86_64-apple-darwin`, `aarch64-apple-darwin` | `.tar.gz` |
| Windows MSVC | `x86_64-pc-windows-msvc`, `aarch64-pc-windows-msvc` | `.zip` |

Each archive contains the binary and both licenses. The bundle adds a Cargo SPDX JSON SBOM and `SHA256SUMS` for the six archives and SBOM. Verify those seven files from the download directory with `sha256sum --check SHA256SUMS`. After verifying them, the workflow renders `azcipher.rb` from those checksums and checks its syntax with `ruby -c`. Both the preview bundle and the tagged release assets include the formula; the workflow does not publish it to a tap.

The [server manifest](../crates/azcipher-server/Cargo.toml) defines `[package.metadata.binstall]` for these six archives: `cargo-binstall` looks for the binary at the archive root, with ZIP overrides for both Windows targets. Installation from these URLs requires the first published `v*` release tag and its assets.

A `v*` tag push (or an explicit non-dry dispatch on that tag) must match the workspace version. Publication produces a version-only `ghcr.io/monk-eee/azcipher:<version>` image for `linux/amd64` and `linux/arm64`, with BuildKit SBOM and provenance, and uploads the bundle to GitHub Releases. Verify signed build provenance with `gh attestation verify <archive> --repo monk-eee/azcipher` or `gh attestation verify oci://ghcr.io/monk-eee/azcipher:<version> --repo monk-eee/azcipher`. These attestations are not Windows Authenticode signatures or macOS notarization. There is no `latest` tag, Alpine image or musl archive ([ADR-0006](adr.d/0006-adopt-microsoft-oxidizer-and-arty-platform.md)).

### Render the Homebrew formula

The [formula renderer](../packaging/render-homebrew-formula.py) reads the verified bundle's `SHA256SUMS` offline. From the repository root, for a `0.1.0` bundle:

```sh
python packaging/render-homebrew-formula.py --version v0.1.0 --checksums dist/SHA256SUMS --output azcipher.rb
```

The version may include or omit the `v` prefix. The formula pins the release URL and digest for each macOS and Linux architecture; Windows ZIPs and the SBOM are not install targets. Omit `--output` to print the same formula to stdout, or use `--repo owner/repo` for a fork. Rendering does not publish anything. No `v*` release tag or Homebrew tap formula has been published yet.

## Release prerequisites

- Require a successful manual preview, including Linux smoke tests on Debian 12, Ubuntu 24.04 and Azure Linux distroless 3.0, complete lockfile coverage in the SBOM, and checksum verification. Three-OS CI alone does not establish six-target crypto portability ([ADR-0004](adr.d/0004-crypto-supply-chain-and-unencrypted-local-storage.md)).
- Verify live `serve --location` restart and rehearse a SQLite upgrade. Exercise the [five official SDK suites](../tests/sdk/README.md) against the running binary. Packaging does not change the conformance manifests.
- The [release-tag ruleset](https://github.com/monk-eee/azcipher/rules) protects `v*` tags. Once a tagged archive is published, the [GitHub setup action](../action.yml) can install the pinned binary after checksum verification (and attestation verification by default).
