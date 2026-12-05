# ADR-0004: Cryptography crate supply chain and unencrypted local storage boundary

- **Status:** Accepted

## Context

Azcipher will need real RSA and EC operations for Key Vault sign/verify, encrypt/decrypt, wrap/unwrap, and certificate issuance and PFX/PEM handling. The pure-Rust `rsa` crate carries advisory `RUSTSEC-2023-0071` (Marvin timing attack, with no fixed release), which fails `cargo-deny` advisory checks by default. Separately, the planned local SQLite store will hold secret values, private keys, and certificate bundles unencrypted.

## Decision and scope

1. **Crypto crate selection order:**
   - **Selected for the library:** `aws-lc-rs` 1.19 handles RSA keygen, PKCS#1/PSS signing, OAEP and PKCS#1 v1.5 encryption/decryption, and ECDSA (`P-256`, `P-384`, `P-521`, `P-256K`). Its native `secp256k1` support removes the need for `k256`; enable `prebuilt-nasm` for Windows. Certificate formats are a [separate decision](0008-certificate-issuance-and-managed-objects.md).
   - **Pre-`v0.1.0` release gate:** Build the locked graph for all six release targets (Linux glibc `x86_64`/`aarch64`, macOS `x86_64`/`aarch64`, Windows `x86_64`/`aarch64` per [ADR-0006](0006-adopt-microsoft-oxidizer-and-arty-platform.md)).
   - **Fallback only if the spike fails:** Adopt `rsa` with a narrowly scoped `RUSTSEC-2023-0071` ignore in [deny.toml](../../deny.toml) and a superseding ADR explaining why cross-compilation failed and why the non-security-boundary test-tool posture mitigates the risk.
2. **No Managed HSM or non-Key-Vault key types in `v0.x`:** Exclude `oct`, `oct-HSM`, AES-GCM/AES-KW, and Ed25519; return Azure-recorded unsupported/bad-parameter errors instead.
3. **Explicit unencrypted-at-rest test-tool posture:** Store payloads unencrypted in SQLite (`vault_objects` / `deleted_objects`), never claim production key safety, and enforce three visible safeguards: warning banner in [README.md](../../README.md) and [SECURITY.md](../../SECURITY.md), a startup warning log line, and an `azcipher doctor` check when `--location` points to a shared or world-readable path.

## Alternatives and consequences

- **Encrypt SQLite payloads with a local master key:** Rejected because it creates a false impression of production security while adding key-management complexity for local tests and fixtures.
- **Ignore `RUSTSEC-2023-0071` upfront without spiking `aws-lc-rs`:** Rejected because keeping `cargo-deny` green with zero advisory ignores is the preferred supply-chain baseline.

## Verification criteria

[PR #6](https://github.com/monk-eee/azcipher/pull/6) exercised the crypto backend; [PR #8](https://github.com/monk-eee/azcipher/pull/8) added message/X.509 signing and SHA-1 thumbprints. Both passed fmt, Clippy (`-D warnings`) and tests on Linux, macOS and Windows CI runners. The separate Linux cargo-deny job passed on both locked graphs with zero advisory or license ignores in [deny.toml](../../deny.toml).

The [Release dry-run at `4e9c44e`](https://github.com/monk-eee/azcipher/actions/runs/47443158204) built all six native archives and the bundle, including Arm64 Linux and Windows MSVC. These were native builds, not a cross-compiler test; image and publication jobs were skipped. The [CLI tests](../../crates/azcipher-server/tests/cli.rs) exercise the unencrypted-storage warning and shared-location check alongside the [README warning](../../README.md) and [startup warning](../../crates/azcipher-server/src/telemetry.rs).

- Cross-compile spike log demonstrates either green builds for all six release targets with `aws-lc-rs` and zero `deny.toml` ignores, or documents concrete toolchain failures that trigger a superseding ADR.
- Property tests verify sign→verify, encrypt→decrypt, and wrap→unwrap round trips across every supported algorithm and key size, and `azcipher doctor` tests verify warning behavior for shared `--location` paths.
