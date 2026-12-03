# Security policy

## Test-tool boundary

**Never put real secrets, production keys, or sensitive certificates into Azcipher.**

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

Azcipher currently has **no published software releases**. When releases begin, the release workflow will follow the Azuifer/Azuniverse standard: pinned `Cargo.lock`, `cargo-deny` advisory and license checks ([deny.toml](deny.toml)), Cargo SPDX SBOM, `SHA256SUMS`, and signed GitHub build provenance (see [Releases](docs/releases.md)). GitHub attestations are not operating-system code signatures.
