# ADR-0004: Cryptography crate supply chain and unencrypted local storage boundary

- **Status:** Proposed

## Context

Azcipher implements real Key Vault cryptographic operations (`RSA`, `RSA-HSM`, `EC`, `EC-HSM`, sign/verify, encrypt/decrypt, wrap/unwrap, `/rng`, and certificate issuance/PFX/PEM handling). The pure-Rust `rsa` crate carries advisory `RUSTSEC-2023-0071` (Marvin timing attack, with no fixed release), which fails `cargo-deny` advisory checks by default. Separately, Azcipher is a local development and CI emulator that stores secret values, private keys, and certificate bundles unencrypted in SQLite.

## Decision and scope

1. **Crypto crate selection order:**
   - **Preferred:** Use `aws-lc-rs` for RSA keygen, PKCS#1/PSS signing, OAEP and PKCS#1 v1.5 encryption/decryption, and NIST ECDSA (`P-256`, `P-384`, `P-521`), paired with `k256` (`P-256K`), `rcgen`, `x509-parser`, and PFX handling.
   - **Pre-`v0.1.0` cross-compile spike:** Confirm `aws-lc-rs` builds cleanly for all six release targets (Linux glibc `x86_64`/`aarch64`, macOS `x86_64`/`aarch64`, Windows `x86_64`/`aarch64` per [ADR-0006](0006-adopt-microsoft-oxidizer-and-arty-platform.md)) before locking the dependency graph.
   - **Fallback only if the spike fails:** Adopt `rsa` with a narrowly scoped `RUSTSEC-2023-0071` ignore in [deny.toml](../../deny.toml) and a superseding ADR explaining why cross-compilation failed and why the non-security-boundary test-tool posture mitigates the risk.
2. **No Managed HSM or non-Key-Vault key types in `v0.x`:** Exclude `oct`, `oct-HSM`, AES-GCM/AES-KW, and Ed25519; return Azure-recorded unsupported/bad-parameter errors instead.
3. **Explicit unencrypted-at-rest test-tool posture:** Store payloads unencrypted in SQLite (`vault_objects` / `deleted_objects`), never claim production key safety, and enforce three visible safeguards: warning banner in [README.md](../../README.md) and [SECURITY.md](../../SECURITY.md), a startup warning log line, and an `azcipher doctor` check when `--location` points to a shared or world-readable path.

## Alternatives and consequences

- **Encrypt SQLite payloads with a local master key:** Rejected because it creates a false impression of production security while adding key-management complexity for local tests and fixtures.
- **Ignore `RUSTSEC-2023-0071` upfront without spiking `aws-lc-rs`:** Rejected because keeping `cargo-deny` green with zero advisory ignores is the preferred supply-chain baseline.

## Verification criteria

- Cross-compile spike log demonstrates either green builds for all six release targets with `aws-lc-rs` and zero `deny.toml` ignores, or documents concrete toolchain failures that trigger a superseding ADR.
- Property tests verify sign→verify, encrypt→decrypt, and wrap→unwrap round trips across every supported algorithm and key size, and `azcipher doctor` tests verify warning behavior for shared `--location` paths.
