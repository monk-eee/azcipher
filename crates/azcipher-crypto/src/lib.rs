//! Azure Key Vault key semantics for Azcipher: key generation, private JWK storage and public export,
//! sign/verify on pre-computed digests, RSA encrypt/decrypt and wrap/unwrap, and key policy.
//!
//! The backend is `aws-lc-rs` for every algorithm, including `P-256K` (ADR-0004). Inputs and
//! outputs are `azcipher-wire` DTOs; rejections are [`azcipher_wire::KeyVaultError`]s with the
//! recorded code and message. Private key material is only ever held inside `aws-lc-rs` key
//! objects or [`azcipher_wire::Secret`], so `Debug` and `Display` never print it.
//!
//! This crate has no HTTP, async runtime, or storage dependency.

mod ec;
mod error;
mod jwk;
mod key;
mod policy;
mod rsa;

pub use error::CryptoError;
pub use key::{VaultKey, VaultSku, default_key_ops, sha1_thumbprint};
pub use policy::authorize;
pub use rsa::verify_rsa_digest;
