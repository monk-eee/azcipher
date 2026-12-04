//! Sign/verify round trips on pre-computed digests across every algorithm, key size, and
//! curve, cross-checked against standard message-based verification from the public JWK.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "test helpers in this test-only crate should fail loudly"
)]

mod common;

use aws_lc_rs::digest;
use aws_lc_rs::signature::{
    self, RsaParameters, RsaPublicKeyComponents, UnparsedPublicKey, VerificationAlgorithm,
};
use azcipher_crypto::VaultKey;
use azcipher_wire::{
    Base64Url, ErrorCode, KeySignParameters, KeyVerifyParameters, SignatureAlgorithm,
};
use common::{KID, ec, rejection, rsa};

const MESSAGE: &[u8] = b"azcipher synthetic signing payload";

fn digest_for(alg: SignatureAlgorithm, message: &[u8]) -> Vec<u8> {
    let algorithm = match alg.digest_len() {
        32 => &digest::SHA256,
        48 => &digest::SHA384,
        _ => &digest::SHA512,
    };
    digest::digest(algorithm, message).as_ref().to_vec()
}

fn sign(key: &VaultKey, alg: &str, digest: &[u8]) -> Vec<u8> {
    let params = KeySignParameters {
        alg: alg.to_owned(),
        value: Base64Url::new(digest.to_vec()),
    };
    key.sign(KID, &params).unwrap().into_bytes()
}

fn verify(key: &VaultKey, alg: &str, digest: &[u8], signature: &[u8]) -> bool {
    let params = KeyVerifyParameters {
        alg: alg.to_owned(),
        digest: Base64Url::new(digest.to_vec()),
        value: Base64Url::new(signature.to_vec()),
    };
    key.verify(KID, &params).unwrap()
}

fn sign_error(key: &VaultKey, alg: &str, digest_len: usize) -> azcipher_wire::KeyVaultError {
    let params = KeySignParameters {
        alg: alg.to_owned(),
        value: Base64Url::new(vec![7; digest_len]),
    };
    rejection(key.sign(KID, &params))
}

fn wire_alg(alg: SignatureAlgorithm) -> String {
    serde_json::to_value(alg)
        .unwrap()
        .as_str()
        .unwrap()
        .to_owned()
}

/// Signs `digest(MESSAGE)`, checks length, verifies through Azcipher and through a standard
/// message verifier, then flips one signature bit and expects `false`.
fn round_trip(
    key: &VaultKey,
    alg: SignatureAlgorithm,
    signature_len: usize,
    standard: impl Fn(&[u8]) -> bool,
) {
    let name = wire_alg(alg);
    let digest = digest_for(alg, MESSAGE);
    let signature = sign(key, &name, &digest);
    assert_eq!(signature.len(), signature_len, "{name} signature length");
    assert!(verify(key, &name, &digest, &signature), "{name} verifies");
    assert!(
        standard(&signature),
        "{name} verifies as a standard signature over the message"
    );

    let mut tampered = signature.clone();
    tampered[signature_len / 2] ^= 0x01;
    assert!(
        !verify(key, &name, &digest, &tampered),
        "{name} tampered signature"
    );
    let mut other_digest = digest.clone();
    other_digest[0] ^= 0x01;
    assert!(
        !verify(key, &name, &other_digest, &signature),
        "{name} other digest"
    );
    assert!(
        !verify(key, &name, &digest, &signature[1..]),
        "{name} truncated signature"
    );
}

fn rsa_parameters(alg: SignatureAlgorithm) -> &'static RsaParameters {
    match alg {
        SignatureAlgorithm::RS256 => &signature::RSA_PKCS1_2048_8192_SHA256,
        SignatureAlgorithm::RS384 => &signature::RSA_PKCS1_2048_8192_SHA384,
        SignatureAlgorithm::RS512 => &signature::RSA_PKCS1_2048_8192_SHA512,
        SignatureAlgorithm::PS256 => &signature::RSA_PSS_2048_8192_SHA256,
        SignatureAlgorithm::PS384 => &signature::RSA_PSS_2048_8192_SHA384,
        _ => &signature::RSA_PSS_2048_8192_SHA512,
    }
}

const RSA_ALGORITHMS: [SignatureAlgorithm; 6] = [
    SignatureAlgorithm::RS256,
    SignatureAlgorithm::RS384,
    SignatureAlgorithm::RS512,
    SignatureAlgorithm::PS256,
    SignatureAlgorithm::PS384,
    SignatureAlgorithm::PS512,
];

#[test]
fn rsa_signatures_round_trip_for_every_algorithm_and_size() {
    for bits in [2048, 3072, 4096] {
        let key = rsa(bits);
        let jwk = key.public_jwk(KID, vec![]);
        let public = RsaPublicKeyComponents {
            n: jwk.n.as_ref().unwrap().as_bytes(),
            e: jwk.e.as_ref().unwrap().as_bytes(),
        };
        for alg in RSA_ALGORITHMS {
            round_trip(&key, alg, bits as usize / 8, |signature| {
                public
                    .verify(rsa_parameters(alg), MESSAGE, signature)
                    .is_ok()
            });
        }
    }
}

#[test]
fn pkcs1_signatures_are_deterministic_and_pss_signatures_are_not() {
    let key = rsa(2048);
    let digest = digest_for(SignatureAlgorithm::RS256, MESSAGE);
    assert_eq!(sign(&key, "RS256", &digest), sign(&key, "RS256", &digest));
    assert_ne!(sign(&key, "PS256", &digest), sign(&key, "PS256", &digest));
}

#[test]
fn ecdsa_signatures_round_trip_with_fixed_width_p1363_encoding() {
    let cases: [(
        &str,
        SignatureAlgorithm,
        usize,
        &'static dyn VerificationAlgorithm,
    ); 4] = [
        (
            "P-256",
            SignatureAlgorithm::ES256,
            64,
            &signature::ECDSA_P256_SHA256_FIXED,
        ),
        (
            "P-384",
            SignatureAlgorithm::ES384,
            96,
            &signature::ECDSA_P384_SHA384_FIXED,
        ),
        (
            "P-521",
            SignatureAlgorithm::ES512,
            132,
            &signature::ECDSA_P521_SHA512_FIXED,
        ),
        (
            "P-256K",
            SignatureAlgorithm::ES256K,
            64,
            &signature::ECDSA_P256K1_SHA256_FIXED,
        ),
    ];
    for (curve, alg, signature_len, verifier) in cases {
        let key = ec(curve);
        let jwk = key.public_jwk(KID, vec![]);
        let mut point = vec![0x04];
        point.extend_from_slice(jwk.x.as_ref().unwrap().as_bytes());
        point.extend_from_slice(jwk.y.as_ref().unwrap().as_bytes());
        let public = UnparsedPublicKey::new(verifier, point);
        round_trip(&key, alg, signature_len, |signature| {
            public.verify(MESSAGE, signature).is_ok()
        });
    }
}

#[test]
fn wrong_digest_lengths_use_the_recorded_message() {
    assert_eq!(
        sign_error(&rsa(2048), "RS256", 16).message(),
        "Invalid length of 'value': 16 bytes. RS256 requires 32 bytes, encoded with base64url."
    );
    let error = sign_error(&ec("P-256"), "ES256", 48);
    assert_eq!(error.code(), ErrorCode::BadParameter);
    assert_eq!(
        error.message(),
        "Invalid length of 'value': 48 bytes. ES256 requires 32 bytes, encoded with base64url."
    );
    let params = KeyVerifyParameters {
        alg: "PS512".to_owned(),
        digest: Base64Url::new(vec![0; 32]),
        value: Base64Url::new(vec![0; 256]),
    };
    assert_eq!(
        rejection(rsa(2048).verify(KID, &params)).code(),
        ErrorCode::BadParameter
    );
}

#[test]
fn incompatible_algorithms_use_the_recorded_prefix() {
    let rsa_key = rsa(2048);
    let ec_key = ec("P-256");
    for (key, alg, kty) in [
        (&rsa_key, "ES256", "RSA"),
        (&rsa_key, "HS256", "RSA"),
        (&ec_key, "RS256", "EC"),
        (&ec_key, "ES384", "EC"),
        (&ec_key, "ES256K", "EC"),
    ] {
        let error = sign_error(key, alg, 32);
        assert_eq!(error.code(), ErrorCode::BadParameter, "{alg}");
        let prefix = format!(
            "Key and signing algorithm are incompatible. Key {KID} is of type '{kty}', and \
             algorithm '{alg}' can only be used with "
        );
        assert!(error.message().starts_with(&prefix), "{}", error.message());
    }
}

#[test]
fn message_and_x509_signing_round_trip_across_rsa_and_ec() {
    use azcipher_crypto::sha1_thumbprint;
    use azcipher_wire::SignatureAlgorithm::{
        ES256, ES256K, ES384, ES512, PS256, RS256, RS384, RS512,
    };

    let rsa_key = rsa(2048);
    assert_eq!(rsa_key.public_key_der().first(), Some(&0x30));
    for alg in [RS256, RS384, RS512, PS256] {
        let sig = rsa_key.sign_message(alg, MESSAGE).unwrap();
        assert!(rsa_key.verify_message(alg, MESSAGE, &sig).unwrap());
        assert!(!rsa_key.verify_message(alg, b"tampered", &sig).unwrap());
    }
    let x509_rsa = rsa_key.sign_x509_message(RS256, MESSAGE).unwrap();
    assert!(
        rsa_key
            .verify_x509_message(RS256, MESSAGE, &x509_rsa)
            .unwrap()
    );
    assert!(
        !rsa_key
            .verify_x509_message(RS256, b"tampered", &x509_rsa)
            .unwrap()
    );

    for (curve, alg, expected_point_len) in [
        ("P-256", ES256, 65),
        ("P-384", ES384, 97),
        ("P-521", ES512, 133),
        ("P-256K", ES256K, 65),
    ] {
        let key = ec(curve);
        assert_eq!(key.public_key_der().first(), Some(&0x04));
        assert_eq!(key.public_key_der().len(), expected_point_len);

        let native = key.sign_message(alg, MESSAGE).unwrap();
        assert!(key.verify_message(alg, MESSAGE, &native).unwrap());
        assert!(!key.verify_message(alg, b"tampered", &native).unwrap());

        let der = key.sign_x509_message(alg, MESSAGE).unwrap();
        assert_eq!(der.first(), Some(&0x30), "{curve} X.509 sig must be DER");
        assert!(key.verify_x509_message(alg, MESSAGE, &der).unwrap());
        assert!(!key.verify_x509_message(alg, b"tampered", &der).unwrap());
    }

    assert!(rsa_key.sign_x509_message(ES256, MESSAGE).is_err());
    assert!(ec("P-256").sign_x509_message(RS256, MESSAGE).is_err());

    // RFC 3174 SHA-1("abc")
    assert_eq!(
        sha1_thumbprint(b"abc"),
        [
            0xa9, 0x99, 0x3e, 0x36, 0x47, 0x06, 0x81, 0x6a, 0xba, 0x3e, 0x25, 0x71, 0x78, 0x50,
            0xc2, 0x6c, 0x9c, 0xd0, 0xd8, 0x9d,
        ]
    );
}
