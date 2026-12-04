//! Encrypt/decrypt and wrap/unwrap round trips plus the recorded rejections.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "test helpers in this test-only crate should fail loudly"
)]

mod common;

use azcipher_crypto::VaultKey;
use azcipher_wire::{
    Base64Url, EncryptionAlgorithm, ErrorCode, InnerErrorCode, KeyOperationParameters, Secret,
};
use common::{ec, rejection, rsa};

const ALGORITHMS: [EncryptionAlgorithm; 3] = [
    EncryptionAlgorithm::RsaOaep,
    EncryptionAlgorithm::RsaOaep256,
    EncryptionAlgorithm::Rsa15,
];

fn params(alg: EncryptionAlgorithm, value: &[u8]) -> KeyOperationParameters {
    KeyOperationParameters {
        alg,
        value: Secret::new(Base64Url::new(value.to_vec())),
    }
}

/// Largest plaintext each padding admits for a `modulus_len`-byte key.
fn max_plaintext(alg: EncryptionAlgorithm, modulus_len: usize) -> usize {
    match alg {
        EncryptionAlgorithm::RsaOaep => modulus_len - 2 * 20 - 2,
        EncryptionAlgorithm::RsaOaep256 => modulus_len - 2 * 32 - 2,
        EncryptionAlgorithm::Rsa15 => modulus_len - 11,
    }
}

fn assert_parameter_incorrect<T: std::fmt::Debug>(result: Result<T, azcipher_crypto::CryptoError>) {
    let error = rejection(result);
    assert_eq!(error.code(), ErrorCode::BadParameter);
    assert_eq!(error.message(), "The parameter is incorrect.\r\n");
}

#[test]
fn encrypt_and_wrap_round_trip_for_every_algorithm_and_size() {
    for bits in [2048, 3072, 4096] {
        let key = rsa(bits);
        let modulus_len = bits as usize / 8;
        for alg in ALGORITHMS {
            for plaintext in [
                &b"k"[..],
                &[0x5a; 32][..],
                &vec![0xa5; max_plaintext(alg, modulus_len)][..],
            ] {
                let ciphertext = key.encrypt(&params(alg, plaintext)).unwrap();
                assert_eq!(ciphertext.as_bytes().len(), modulus_len, "{alg:?}");
                let decrypted = key.decrypt(&params(alg, ciphertext.as_bytes())).unwrap();
                assert_eq!(decrypted.expose().as_bytes(), plaintext, "{alg:?}");

                let wrapped = key.wrap_key(&params(alg, plaintext)).unwrap();
                assert_ne!(wrapped, ciphertext, "{alg:?} encryption is randomized");
                let unwrapped = key.unwrap_key(&params(alg, wrapped.as_bytes())).unwrap();
                assert_eq!(unwrapped.expose().as_bytes(), plaintext, "{alg:?}");
            }
        }
    }
}

#[test]
fn oversized_plaintext_is_rejected_with_the_recorded_message() {
    let key = rsa(2048);
    for alg in ALGORITHMS {
        let oversized = vec![1; max_plaintext(alg, 256) + 1];
        assert_parameter_incorrect(key.encrypt(&params(alg, &oversized)));
        assert_parameter_incorrect(key.wrap_key(&params(alg, &oversized)));
    }
}

#[test]
fn corrupt_or_misdirected_ciphertext_is_rejected_with_the_recorded_message() {
    let key = rsa(2048);
    let other = rsa(2048);
    for alg in ALGORITHMS {
        let ciphertext = key.encrypt(&params(alg, b"payload")).unwrap().into_bytes();
        // A ciphertext at least as large as the modulus is invalid for every padding.
        assert_parameter_incorrect(key.decrypt(&params(alg, &[0xff; 256])));
        assert_parameter_incorrect(key.unwrap_key(&params(alg, &ciphertext[1..])));
    }
    // PKCS#1 v1.5 padding accepts a random block with probability near 2^-16, so bit flips
    // and wrong keys are only asserted for OAEP, where an accidental pass is negligible.
    for alg in [
        EncryptionAlgorithm::RsaOaep,
        EncryptionAlgorithm::RsaOaep256,
    ] {
        let ciphertext = key.encrypt(&params(alg, b"payload")).unwrap().into_bytes();
        let mut corrupt = ciphertext.clone();
        corrupt[128] ^= 0x01;
        assert_parameter_incorrect(key.decrypt(&params(alg, &corrupt)));
        assert_parameter_incorrect(other.decrypt(&params(alg, &ciphertext)));
    }
    let oaep = key
        .encrypt(&params(EncryptionAlgorithm::RsaOaep, b"payload"))
        .unwrap();
    assert_parameter_incorrect(
        key.decrypt(&params(EncryptionAlgorithm::RsaOaep256, oaep.as_bytes())),
    );
}

#[test]
fn ec_keys_refuse_encryption_and_wrapping_as_forbidden_operations() {
    let key: VaultKey = ec("P-256");
    let request = params(EncryptionAlgorithm::RsaOaep, b"payload");
    let cases = [
        (rejection(key.encrypt(&request)), "encrypt"),
        (rejection(key.decrypt(&request)), "decrypt"),
        (rejection(key.wrap_key(&request)), "wrapKey"),
        (rejection(key.unwrap_key(&request)), "unwrapKey"),
    ];
    for (error, operation) in cases {
        assert_eq!(error.code(), ErrorCode::Forbidden);
        assert_eq!(error.inner(), Some(InnerErrorCode::KeyOperationForbidden));
        assert_eq!(
            error.message(),
            format!("Operation {operation} is not permitted on this key.")
        );
    }
}

#[test]
fn decrypted_plaintext_is_redacted() {
    let key = rsa(2048);
    let ciphertext = key
        .encrypt(&params(
            EncryptionAlgorithm::RsaOaep256,
            b"synthetic-plaintext",
        ))
        .unwrap();
    let plaintext = key
        .decrypt(&params(
            EncryptionAlgorithm::RsaOaep256,
            ciphertext.as_bytes(),
        ))
        .unwrap();
    for output in [format!("{plaintext:?}"), plaintext.to_string()] {
        assert!(!output.contains("c3ludGhldGlj"), "{output}");
        assert!(!output.contains("synthetic"), "{output}");
    }
}
