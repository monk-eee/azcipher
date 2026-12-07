//! Spec §12 adversarial input for key material and key operations: mutated, truncated,
//! inconsistent, and tiny JWKs, and every sign/verify/encrypt/decrypt/wrap/unwrap algorithm fed
//! wrong digest lengths, oversized plaintexts, and corrupted ciphertexts and signatures.
//!
//! A client-supplied value must yield a working key, a correct result, or a `400`/`403` Key
//! Vault rejection. A `CryptoError::Backend` (an HTTP `500`) or a panic is a bug.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "test-only crate; a failed expectation should abort the case loudly"
)]

mod common;

use azcipher_crypto::{CryptoError, VaultKey, VaultSku};
use azcipher_wire::{
    Base64Url, EncryptionAlgorithm, ErrorCode, InnerErrorCode, JsonWebKey, KeyCurve,
    KeyOperationParameters, KeySignParameters, KeyType, KeyVerifyParameters, Secret,
    SignatureAlgorithm,
};
use common::{KID, ec, import, private_jwk, rsa};

struct Rng(u64);

impl Rng {
    fn new(seed: u64) -> Self {
        Self(seed.max(1))
    }

    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }

    fn below(&mut self, bound: usize) -> usize {
        (self.next() % bound.max(1) as u64) as usize
    }

    fn bytes(&mut self, len: usize) -> Vec<u8> {
        (0..len).map(|_| self.next() as u8).collect()
    }
}

const ALL_SIGNATURES: [SignatureAlgorithm; 10] = [
    SignatureAlgorithm::RS256,
    SignatureAlgorithm::RS384,
    SignatureAlgorithm::RS512,
    SignatureAlgorithm::PS256,
    SignatureAlgorithm::PS384,
    SignatureAlgorithm::PS512,
    SignatureAlgorithm::ES256,
    SignatureAlgorithm::ES384,
    SignatureAlgorithm::ES512,
    SignatureAlgorithm::ES256K,
];

const ALL_ENCRYPTIONS: [EncryptionAlgorithm; 3] = [
    EncryptionAlgorithm::RsaOaep,
    EncryptionAlgorithm::RsaOaep256,
    EncryptionAlgorithm::Rsa15,
];

/// Signature algorithm variants are named exactly as on the wire.
fn wire_name(alg: &SignatureAlgorithm) -> String {
    format!("{alg:?}")
}

/// A client rejection: `400 BadParameter` or a `403` key-operation refusal. Never `Backend`.
fn assert_client_error(error: &CryptoError, context: &str) -> ErrorCode {
    let Some(rejection) = error.rejection() else {
        panic!("{context}: backend failure {error} would surface as an HTTP 500");
    };
    assert!(
        matches!(
            rejection.code(),
            ErrorCode::BadParameter | ErrorCode::Forbidden
        ),
        "{context}: {rejection}"
    );
    rejection.code()
}

fn keys() -> Vec<(&'static str, VaultKey)> {
    vec![
        ("RSA-2048", rsa(2048)),
        ("P-256", ec("P-256")),
        ("P-384", ec("P-384")),
        ("P-521", ec("P-521")),
        ("P-256K", ec("P-256K")),
    ]
}

/// Every member a JWK can carry, for targeted corruption.
#[derive(Clone, Copy, Debug)]
enum Member {
    N,
    E,
    D,
    P,
    Q,
    Dp,
    Dq,
    Qi,
    X,
    Y,
}

const MEMBERS: [Member; 10] = [
    Member::N,
    Member::E,
    Member::D,
    Member::P,
    Member::Q,
    Member::Dp,
    Member::Dq,
    Member::Qi,
    Member::X,
    Member::Y,
];

fn get(jwk: &JsonWebKey, member: Member) -> Option<Vec<u8>> {
    let public = |field: &Option<Base64Url>| field.as_ref().map(|v| v.as_bytes().to_vec());
    let private =
        |field: &Option<Secret<Base64Url>>| field.as_ref().map(|v| v.expose().as_bytes().to_vec());
    match member {
        Member::N => public(&jwk.n),
        Member::E => public(&jwk.e),
        Member::X => public(&jwk.x),
        Member::Y => public(&jwk.y),
        Member::D => private(&jwk.d),
        Member::P => private(&jwk.p),
        Member::Q => private(&jwk.q),
        Member::Dp => private(&jwk.dp),
        Member::Dq => private(&jwk.dq),
        Member::Qi => private(&jwk.qi),
    }
}

fn set(jwk: &mut JsonWebKey, member: Member, value: Option<Vec<u8>>) {
    let public = value.clone().map(Base64Url::new);
    let private = value.map(|bytes| Secret::new(Base64Url::new(bytes)));
    match member {
        Member::N => jwk.n = public,
        Member::E => jwk.e = public,
        Member::X => jwk.x = public,
        Member::Y => jwk.y = public,
        Member::D => jwk.d = private,
        Member::P => jwk.p = private,
        Member::Q => jwk.q = private,
        Member::Dp => jwk.dp = private,
        Member::Dq => jwk.dq = private,
        Member::Qi => jwk.qi = private,
    }
}

/// Imports `jwk` both as a client request and as stored material, and checks the contract:
/// a client import is a working key or a `400`; a stored reload is a working key or `Backend`.
fn check_import(jwk: &JsonWebKey, context: &str) -> bool {
    let imported = import(jwk.clone(), None, VaultSku::Premium);
    let stored = VaultKey::from_stored_jwk(jwk);
    match (&imported, &stored) {
        (Ok(_), Ok(_)) | (Err(_), Err(_)) => {}
        _ => panic!("{context}: import and stored reload disagree"),
    }
    match imported {
        Ok(key) => {
            assert_usable(&key, context);
            true
        }
        Err(error) => {
            assert_eq!(
                assert_client_error(&error, context),
                ErrorCode::BadParameter
            );
            assert_eq!(
                stored.unwrap_err(),
                CryptoError::Backend("invalid stored private JWK"),
                "{context}"
            );
            false
        }
    }
}

/// An accepted key must sign verifiably and (for RSA) decrypt what it encrypts.
fn assert_usable(key: &VaultKey, context: &str) {
    let alg = match key.curve() {
        None => SignatureAlgorithm::PS256,
        Some(KeyCurve::P256) => SignatureAlgorithm::ES256,
        Some(KeyCurve::P384) => SignatureAlgorithm::ES384,
        Some(KeyCurve::P521) => SignatureAlgorithm::ES512,
        Some(KeyCurve::P256K) => SignatureAlgorithm::ES256K,
    };
    let signature = key
        .sign_message(alg, b"adversarial")
        .unwrap_or_else(|error| panic!("{context}: accepted key cannot sign: {error}"));
    assert!(
        key.verify_message(alg, b"adversarial", &signature).unwrap(),
        "{context}: accepted key produced an unverifiable signature"
    );
    if key.curve().is_none() {
        let sealed = key
            .encrypt(&op(EncryptionAlgorithm::RsaOaep256, b"k"))
            .unwrap();
        let opened = key
            .decrypt(&op(EncryptionAlgorithm::RsaOaep256, sealed.as_bytes()))
            .unwrap();
        assert_eq!(opened.expose().as_bytes(), b"k", "{context}");
    }
}

type Seal = fn(&VaultKey, &KeyOperationParameters) -> Result<Base64Url, CryptoError>;
type Open = fn(&VaultKey, &KeyOperationParameters) -> Result<Secret<Base64Url>, CryptoError>;

fn op(alg: EncryptionAlgorithm, value: &[u8]) -> KeyOperationParameters {
    KeyOperationParameters {
        alg,
        value: Secret::new(Base64Url::new(value.to_vec())),
    }
}

fn corruptions(rng: &mut Rng, original: &[u8]) -> Vec<Vec<u8>> {
    let mut flipped = original.to_vec();
    if !flipped.is_empty() {
        let at = rng.below(flipped.len());
        flipped[at] ^= 1 << rng.below(8);
    }
    let mut even = original.to_vec();
    if let Some(last) = even.last_mut() {
        *last &= 0xfe;
    }
    let random_len = rng.below(1100);
    let mut padded = vec![0; 3];
    padded.extend_from_slice(original);
    vec![
        vec![],
        vec![0],
        vec![1],
        vec![0xff; original.len()],
        vec![0; original.len()],
        original[..original.len() / 2].to_vec(),
        original.iter().chain(original).copied().collect(),
        rng.bytes(original.len()),
        rng.bytes(random_len),
        flipped,
        even,
        padded,
    ]
}

#[test]
fn mutated_jwks_are_rejected_or_load_as_working_keys() {
    let mut rng = Rng::new(0x5eed_0101);
    let mut cases = 0;
    for (label, key) in keys() {
        let base = private_jwk(&key);
        assert!(check_import(&base, label), "{label}: baseline must import");
        for member in MEMBERS {
            let Some(original) = get(&base, member) else {
                // Members the key type does not use are ignored.
                let mut extra = base.clone();
                set(&mut extra, member, Some(rng.bytes(32)));
                assert!(check_import(&extra, &format!("{label} extra {member:?}")));
                cases += 1;
                continue;
            };
            let mut missing = base.clone();
            set(&mut missing, member, None);
            assert!(!check_import(
                &missing,
                &format!("{label} missing {member:?}")
            ));
            cases += 1;
            for round in 0..4 {
                for (index, bytes) in corruptions(&mut rng, &original).into_iter().enumerate() {
                    let mut jwk = base.clone();
                    // Leading zeros are canonicalized away, so `padded` may legitimately load.
                    set(&mut jwk, member, Some(bytes));
                    check_import(&jwk, &format!("{label} {member:?} {round}/{index}"));
                    cases += 1;
                }
            }
        }
    }
    assert!(cases > 1_000, "{cases}");
}

#[test]
fn jwk_type_and_curve_confusion_is_rejected() {
    let rsa_jwk = private_jwk(&rsa(2048));
    let ec_jwks: Vec<JsonWebKey> = ["P-256", "P-384", "P-521", "P-256K"]
        .into_iter()
        .map(|curve| private_jwk(&ec(curve)))
        .collect();
    let mut rsa_as_ec = rsa_jwk.clone();
    rsa_as_ec.kty = KeyType::Ec;
    rsa_as_ec.crv = Some(KeyCurve::P256);
    assert!(!check_import(&rsa_as_ec, "RSA members under kty EC"));
    for (index, ec_jwk) in ec_jwks.iter().enumerate() {
        let mut as_rsa = ec_jwk.clone();
        as_rsa.kty = KeyType::Rsa;
        assert!(!check_import(&as_rsa, "EC members under kty RSA"));
        let mut no_curve = ec_jwk.clone();
        no_curve.crv = None;
        assert!(!check_import(&no_curve, "EC without crv"));
        let mut swapped = ec_jwk.clone();
        std::mem::swap(&mut swapped.x, &mut swapped.y);
        assert!(!check_import(&swapped, "EC with x and y swapped"));
        for (other, curve) in [
            KeyCurve::P256,
            KeyCurve::P384,
            KeyCurve::P521,
            KeyCurve::P256K,
        ]
        .into_iter()
        .enumerate()
        {
            if other != index {
                let mut wrong = ec_jwk.clone();
                wrong.crv = Some(curve);
                assert!(!check_import(&wrong, &format!("EC {index} as {curve:?}")));
            }
        }
        let mut mixed = ec_jwk.clone();
        mixed.d = ec_jwks[(index + 1) % ec_jwks.len()].d.clone();
        assert!(!check_import(&mixed, "EC with another key's d"));
    }
    let mut public_only = rsa_jwk.clone();
    for member in [
        Member::D,
        Member::P,
        Member::Q,
        Member::Dp,
        Member::Dq,
        Member::Qi,
    ] {
        set(&mut public_only, member, None);
    }
    assert!(!check_import(&public_only, "RSA public key only"));
    for e in [vec![1], vec![3], vec![2], vec![1, 0, 0], vec![0xff; 9]] {
        let mut jwk = rsa_jwk.clone();
        jwk.e = Some(Base64Url::new(e.clone()));
        assert!(!check_import(&jwk, &format!("RSA e={e:?}")));
    }
}

/// A 64-bit RSA key whose members are all mutually consistent, so only its size is wrong.
#[test]
fn consistent_but_tiny_rsa_keys_are_rejected() {
    fn inverse(value: i128, modulus: i128) -> i128 {
        let (mut old_r, mut r, mut old_s, mut s) = (value, modulus, 1i128, 0i128);
        while r != 0 {
            let quotient = old_r / r;
            (old_r, r) = (r, old_r - quotient * r);
            (old_s, s) = (s, old_s - quotient * s);
        }
        old_s.rem_euclid(modulus)
    }
    fn be(value: i128) -> Vec<u8> {
        let bytes = value.to_be_bytes();
        let start = bytes
            .iter()
            .position(|&b| b != 0)
            .unwrap_or(bytes.len() - 1);
        bytes[start..].to_vec()
    }
    let (p, q, e) = (4_294_967_291i128, 4_294_967_279i128, 65_537i128);
    let d = inverse(e, (p - 1) * (q - 1));
    assert_eq!(e * d % ((p - 1) * (q - 1)), 1);
    let mut jwk = private_jwk(&rsa(2048));
    for (member, value) in [
        (Member::N, p * q),
        (Member::E, e),
        (Member::D, d),
        (Member::P, p),
        (Member::Q, q),
        (Member::Dp, d % (p - 1)),
        (Member::Dq, d % (q - 1)),
        (Member::Qi, inverse(q, p)),
    ] {
        set(&mut jwk, member, Some(be(value)));
    }
    assert!(!check_import(&jwk, "64-bit RSA"));
}

#[test]
fn signing_enforces_algorithm_and_digest_length_for_every_algorithm() {
    let lengths = [0, 1, 20, 31, 32, 33, 47, 48, 49, 63, 64, 65, 128, 4096];
    let mut rng = Rng::new(0x5eed_0102);
    let mut cases = 0;
    for (label, key) in keys() {
        for alg in ALL_SIGNATURES {
            let name = wire_name(&alg);
            for len in lengths {
                let digest = rng.bytes(len);
                let params = KeySignParameters {
                    alg: name.clone(),
                    value: Base64Url::new(digest.clone()),
                };
                let compatible = match key.curve() {
                    None => alg.is_rsa(),
                    Some(curve) => {
                        matches!(
                            (curve, alg),
                            (KeyCurve::P256, SignatureAlgorithm::ES256)
                                | (KeyCurve::P384, SignatureAlgorithm::ES384)
                                | (KeyCurve::P521, SignatureAlgorithm::ES512)
                                | (KeyCurve::P256K, SignatureAlgorithm::ES256K)
                        )
                    }
                };
                cases += 1;
                match key.sign(KID, &params) {
                    Ok(signature) => {
                        assert!(
                            compatible && len == alg.digest_len(),
                            "{label} {name} {len}"
                        );
                        let verify = KeyVerifyParameters {
                            alg: name.clone(),
                            digest: Base64Url::new(digest),
                            value: signature,
                        };
                        assert!(key.verify(KID, &verify).unwrap(), "{label} {name}");
                    }
                    Err(error) => {
                        assert!(
                            !compatible || len != alg.digest_len(),
                            "{label} {name} {len}"
                        );
                        assert_eq!(
                            assert_client_error(&error, &format!("{label} {name} {len}")),
                            ErrorCode::BadParameter
                        );
                    }
                }
            }
        }
        for alg in [
            "", "HS256", "rs256", "RS256\0", " ES256", "ES256K ", "PS1024", "none",
        ] {
            let params = KeySignParameters {
                alg: alg.to_owned(),
                value: Base64Url::new(vec![0; 32]),
            };
            let error = key.sign(KID, &params).unwrap_err();
            assert_client_error(&error, alg);
            cases += 1;
        }
    }
    assert!(cases > 700, "{cases}");
}

#[test]
fn corrupted_signatures_verify_false_instead_of_failing() {
    let mut rng = Rng::new(0x5eed_0103);
    let mut cases = 0;
    for (label, key) in keys() {
        let algs: Vec<SignatureAlgorithm> = ALL_SIGNATURES
            .into_iter()
            .filter(|alg| key.sign_message(*alg, b"m").is_ok())
            .collect();
        assert!(!algs.is_empty(), "{label}");
        for alg in algs {
            let digest = rng.bytes(alg.digest_len());
            let signature = key
                .sign(
                    KID,
                    &KeySignParameters {
                        alg: wire_name(&alg),
                        value: Base64Url::new(digest.clone()),
                    },
                )
                .unwrap()
                .into_bytes();
            let verify = |value: Vec<u8>, digest: &[u8]| {
                key.verify(
                    KID,
                    &KeyVerifyParameters {
                        alg: wire_name(&alg),
                        digest: Base64Url::new(digest.to_vec()),
                        value: Base64Url::new(value),
                    },
                )
            };
            assert!(verify(signature.clone(), &digest).unwrap());
            let mut forged: Vec<Vec<u8>> = (0..signature.len())
                .step_by(7)
                .map(|at| {
                    let mut bad = signature.clone();
                    bad[at] ^= 1 << (at % 8);
                    bad
                })
                .collect();
            forged.extend([
                vec![],
                vec![0],
                signature[..signature.len() - 1].to_vec(),
                [signature.as_slice(), &[0]].concat(),
                [&[0], signature.as_slice()].concat(),
                vec![0; signature.len()],
                vec![0xff; signature.len()],
                rng.bytes(signature.len()),
                rng.bytes(8192),
            ]);
            for bad in forged {
                assert!(!verify(bad, &digest).unwrap(), "{label} {alg:?}");
                cases += 1;
            }
            let mut other = digest.clone();
            other[0] ^= 1;
            assert!(!verify(signature.clone(), &other).unwrap());
            let error = verify(signature, &digest[1..]).unwrap_err();
            assert_eq!(assert_client_error(&error, label), ErrorCode::BadParameter);
            cases += 2;
        }
    }
    assert!(cases > 300, "{cases}");
}

#[test]
fn encryption_bounds_and_corrupted_ciphertexts_are_parameter_errors() {
    let key = rsa(2048);
    let modulus = 256;
    let mut rng = Rng::new(0x5eed_0104);
    let mut cases = 0;
    for alg in ALL_ENCRYPTIONS {
        let max = match alg {
            EncryptionAlgorithm::RsaOaep => modulus - 2 * 20 - 2,
            EncryptionAlgorithm::RsaOaep256 => modulus - 2 * 32 - 2,
            EncryptionAlgorithm::Rsa15 => modulus - 11,
        };
        for len in [
            0,
            1,
            16,
            32,
            max - 1,
            max,
            max + 1,
            max + 2,
            modulus,
            modulus + 1,
            4096,
        ] {
            let plaintext = rng.bytes(len);
            for (seal, open) in [
                (VaultKey::encrypt as Seal, VaultKey::decrypt as Open),
                (VaultKey::wrap_key, VaultKey::unwrap_key),
            ] {
                cases += 1;
                match seal(&key, &op(alg, &plaintext)) {
                    Ok(ciphertext) => {
                        assert!(len <= max, "{alg:?} accepted {len} bytes");
                        assert_eq!(ciphertext.as_bytes().len(), modulus);
                        let opened = open(&key, &op(alg, ciphertext.as_bytes())).unwrap();
                        assert_eq!(opened.expose().as_bytes(), plaintext);
                    }
                    Err(error) => {
                        assert!(len > max, "{alg:?} rejected {len} bytes");
                        assert_eq!(
                            error.rejection().unwrap().message(),
                            "The parameter is incorrect.\r\n"
                        );
                    }
                }
            }
        }
        let ciphertext = key
            .encrypt(&op(alg, b"secret-key-bytes"))
            .unwrap()
            .into_bytes();
        let mut corrupt: Vec<Vec<u8>> = (0..modulus)
            .step_by(5)
            .map(|at| {
                let mut bad = ciphertext.clone();
                bad[at] ^= 0x80 >> (at % 8);
                bad
            })
            .collect();
        corrupt.extend([
            vec![],
            ciphertext[..modulus - 1].to_vec(),
            [ciphertext.as_slice(), &[0]].concat(),
            vec![0; modulus],
            vec![0xff; modulus],
            rng.bytes(modulus),
            rng.bytes(8192),
        ]);
        for other in ALL_ENCRYPTIONS.into_iter().filter(|other| *other != alg) {
            // The right ciphertext under the wrong padding scheme.
            match key.decrypt(&op(other, &ciphertext)) {
                Ok(plain) => assert_ne!(plain.expose().as_bytes(), b"secret-key-bytes"),
                Err(error) => {
                    assert_eq!(
                        assert_client_error(&error, "wrong padding"),
                        ErrorCode::BadParameter
                    );
                }
            }
            cases += 1;
        }
        for bad in corrupt {
            cases += 1;
            match key.unwrap_key(&op(alg, &bad)) {
                // PKCS#1 v1.5 padding can accept a random block by chance; it must never
                // return the original plaintext.
                Ok(plain) => {
                    assert_eq!(
                        alg,
                        EncryptionAlgorithm::Rsa15,
                        "{alg:?} accepted corruption"
                    );
                    assert_ne!(plain.expose().as_bytes(), b"secret-key-bytes");
                }
                Err(error) => {
                    assert_eq!(
                        assert_client_error(&error, "corrupt"),
                        ErrorCode::BadParameter
                    );
                }
            }
        }
    }
    for (label, key) in keys().into_iter().filter(|(_, key)| key.curve().is_some()) {
        for alg in ALL_ENCRYPTIONS {
            for result in [
                key.encrypt(&op(alg, b"x")).map(|_| ()),
                key.decrypt(&op(alg, &[0; 256])).map(|_| ()),
                key.wrap_key(&op(alg, b"x")).map(|_| ()),
                key.unwrap_key(&op(alg, &[0; 256])).map(|_| ()),
            ] {
                let error = result.unwrap_err();
                assert_eq!(assert_client_error(&error, label), ErrorCode::Forbidden);
                assert_eq!(
                    error.rejection().unwrap().inner(),
                    Some(InnerErrorCode::KeyOperationForbidden)
                );
                cases += 1;
            }
        }
    }
    assert!(cases > 250, "{cases}");
}
