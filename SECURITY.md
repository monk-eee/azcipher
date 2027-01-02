# Security policy

## Test-tool boundary

**Never put real secrets, production keys, or sensitive certificates into Azcipher.**

This includes the [experimental external signer](examples/external-signer/README.md).
It separates private key storage, not signing authority. Anyone able to use the
socket or mint an authorized token can sign arbitrary SHA-256 digests. Only use
disposable test keys. Never connect it to a live application credential.

Azcipher is a local development and CI emulator, not a production key management service or security boundary:

- Secret values, private keys, and certificate bundles are stored **unencrypted** in SQLite on disk (or in memory under `--in-memory`).
- Cryptographic implementations are not hardened against side-channel attacks and do not provide HSM guarantees, even for `RSA-HSM` / `EC-HSM` key types.
- Azcipher binds to loopback (`127.0.0.1`) by default and is not designed for direct exposure to untrusted networks.
- `--insecure-http` and `--auth basic` exist for local debugging and testing; never rely on them for access control.

## Private reporting

Use [GitHub's private vulnerability reporting form](https://github.com/monk-eee/azcipher/security/advisories/new) for suspected vulnerabilities in Azcipher (for example, arbitrary file read/write, path traversal, unintended secret leakage into logs or recordings, or unsafe memory/dependency issues). Do not disclose a security issue in a public issue or pull request.

Include the affected component or commit, the observed impact, and the minimal synthetic reproduction steps. Remove any real secrets, private keys, tokens, or identifying vault data from attachments.

## Recordings and telemetry hygiene

Recordings, logs, metrics, and error messages must never retain live bearer tokens, secret values, private JWK material, PFX/PEM private keys, or real vault/tenant identifiers. See [Azure contracts](docs/compatibility/azure-contracts.md).

## Scope and releases

Every release, starting with [v0.1.0](https://github.com/monk-eee/azcipher/releases/tag/v0.1.0) and currently [v0.3.0](https://github.com/monk-eee/azcipher/releases/tag/v0.3.0), includes a Cargo SPDX SBOM and `SHA256SUMS`. The release workflow uses the pinned `Cargo.lock` and runs `cargo-deny` advisory and license checks ([deny.toml](deny.toml)). Follow the [release guide](docs/releases.md) to verify signed GitHub build provenance for the native archives and container image. GitHub attestations are not operating-system code signatures. <!-- keep-version 0.1.0: the first release with an SBOM, a historical fact -->
