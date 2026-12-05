//! Key generation, SKU admission, JWK import and public export, PKCS#8 persistence, and
//! redaction of private material.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "test helpers in this test-only crate should fail loudly"
)]

mod common;

use azcipher_crypto::{VaultKey, VaultSku, default_key_ops};
use azcipher_wire::{
    Base64Url, EncryptionAlgorithm, ErrorCode, InnerErrorCode, KeyCurve, KeyOperation,
    KeyOperationParameters, KeySignParameters, KeyType, KeyVerifyParameters, Secret,
};
use common::{KID, create, ec, import, private_jwk, rejection, rsa};
use serde_json::json;

fn generate(
    body: serde_json::Value,
    sku: VaultSku,
) -> Result<VaultKey, azcipher_crypto::CryptoError> {
    VaultKey::generate(&create(body), sku)
}

fn signs_for(signer: &VaultKey, verifier: &VaultKey, alg: &str) -> bool {
    let digest = vec![
        9;
        match alg {
            "ES384" => 48,
            "ES512" => 64,
            _ => 32,
        }
    ];
    let signature = signer
        .sign(
            KID,
            &KeySignParameters {
                alg: alg.to_owned(),
                value: Base64Url::new(digest.clone()),
            },
        )
        .unwrap();
    let params = KeyVerifyParameters {
        alg: alg.to_owned(),
        digest: Base64Url::new(digest),
        value: signature,
    };
    verifier.verify(KID, &params).unwrap()
}

fn json_keys(value: &serde_json::Value) -> Vec<&str> {
    let mut keys: Vec<&str> = value
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .collect();
    keys.sort_unstable();
    keys
}

fn stored_round_trip(key: &VaultKey, alg: &str) -> VaultKey {
    let ops = vec![KeyOperation::Sign];
    let jwk = key.private_jwk(ops.clone()).unwrap();
    assert_eq!(jwk.kid, None);
    assert_eq!(jwk.kty, key.key_type());
    assert_eq!(jwk.key_ops.as_ref(), Some(&ops));
    let debug = format!("{jwk:?}");
    for member in [&jwk.d, &jwk.p, &jwk.q, &jwk.dp, &jwk.dq, &jwk.qi]
        .into_iter()
        .flatten()
    {
        assert!(!debug.contains(&member.expose().encode()));
        assert!(!debug.contains(&format!("{:?}", member.expose().as_bytes())));
        if jwk.kty.is_rsa() {
            assert!(member.expose().as_bytes().first().is_some_and(|&b| b != 0));
        }
    }
    if let Some(x) = &jwk.x {
        assert_eq!(
            jwk.d.as_ref().unwrap().expose().as_bytes().len(),
            x.as_bytes().len()
        );
    }
    let stored = serde_json::to_vec(&jwk).unwrap();
    let loaded = VaultKey::from_stored_jwk(&serde_json::from_slice(&stored).unwrap()).unwrap();
    assert_eq!(
        key.public_jwk(KID, ops.clone()),
        loaded.public_jwk(KID, ops)
    );
    assert!(signs_for(key, &loaded, alg));
    assert!(signs_for(&loaded, key, alg));
    loaded
}

#[test]
fn stored_rsa_keys_interoperate_at_every_size_and_tier() {
    for kty in ["RSA", "RSA-HSM"] {
        for bits in [2048, 3072, 4096] {
            let key = generate(json!({"kty": kty, "key_size": bits}), VaultSku::Premium).unwrap();
            let loaded = stored_round_trip(&key, "PS256");
            let plaintext = KeyOperationParameters {
                alg: EncryptionAlgorithm::RsaOaep256,
                value: Secret::new(Base64Url::new(b"round trip".to_vec())),
            };
            for (sender, recipient) in [(&key, &loaded), (&loaded, &key)] {
                let ciphertext = KeyOperationParameters {
                    alg: plaintext.alg,
                    value: Secret::new(sender.encrypt(&plaintext).unwrap()),
                };
                assert_eq!(recipient.decrypt(&ciphertext).unwrap(), plaintext.value);
            }
        }
    }
}

#[test]
fn stored_ec_keys_interoperate_on_every_curve_and_tier() {
    for kty in ["EC", "EC-HSM"] {
        for (curve, alg) in [
            ("P-256", "ES256"),
            ("P-384", "ES384"),
            ("P-521", "ES512"),
            ("P-256K", "ES256K"),
        ] {
            let key = generate(json!({"kty": kty, "crv": curve}), VaultSku::Premium).unwrap();
            stored_round_trip(&key, alg);
        }
    }
}

#[test]
fn stored_public_only_and_invalid_private_keys_are_rejected() {
    for key in [rsa(2048), ec("P-256")] {
        let public = key.public_jwk(KID, vec![]);
        assert!(
            VaultKey::from_stored_jwk(&public)
                .unwrap_err()
                .rejection()
                .is_none()
        );
        let mut malformed = key.private_jwk(vec![]).unwrap();
        malformed.d = Some(Secret::new(Base64Url::new(vec![0])));
        assert!(
            VaultKey::from_stored_jwk(&malformed)
                .unwrap_err()
                .rejection()
                .is_none()
        );
    }
}

#[test]
fn generates_every_supported_size_and_curve_with_recorded_public_shapes() {
    for (bits, n_bytes) in [(2048, 256), (3072, 384), (4096, 512)] {
        let key = rsa(bits);
        assert_eq!(
            (key.key_type(), key.rsa_bits(), key.curve()),
            (KeyType::Rsa, Some(bits), None)
        );
        let jwk = key.public_jwk(KID, default_key_ops(KeyType::Rsa));
        assert_eq!(jwk.n.unwrap().as_bytes().len(), n_bytes);
        assert_eq!(jwk.e.unwrap().as_bytes(), [1, 0, 1]);
    }
    for (raw, curve, x_bytes) in [
        ("P-256", KeyCurve::P256, 32),
        ("P-384", KeyCurve::P384, 48),
        ("P-521", KeyCurve::P521, 66),
        ("P-256K", KeyCurve::P256K, 32),
        ("SECP256K1", KeyCurve::P256K, 32),
    ] {
        let key = ec(raw);
        assert_eq!(
            (key.key_type(), key.curve(), key.rsa_bits()),
            (KeyType::Ec, Some(curve), None)
        );
        let jwk = key.public_jwk(KID, default_key_ops(KeyType::Ec));
        assert_eq!(jwk.x.unwrap().as_bytes().len(), x_bytes);
        assert_eq!(jwk.y.unwrap().as_bytes().len(), x_bytes);
    }
    let defaulted = generate(json!({"kty": "RSA"}), VaultSku::Standard).unwrap();
    assert_eq!(defaulted.rsa_bits(), Some(2048));
    let defaulted = generate(json!({"kty": "EC"}), VaultSku::Standard).unwrap();
    assert_eq!(defaulted.curve(), Some(KeyCurve::P256));
}

#[test]
fn default_key_ops_match_the_recorded_creates() {
    use KeyOperation::*;
    assert_eq!(
        default_key_ops(KeyType::RsaHsm),
        [Encrypt, Decrypt, Sign, Verify, WrapKey, UnwrapKey]
    );
    assert_eq!(default_key_ops(KeyType::Ec), [Sign, Verify]);
}

#[test]
fn hsm_keys_need_a_premium_vault() {
    for body in [
        json!({"kty": "RSA-HSM", "key_size": 2048}),
        json!({"kty": "EC-HSM", "crv": "P-384"}),
    ] {
        let error = rejection(generate(body.clone(), VaultSku::Standard));
        assert_eq!(error.code(), ErrorCode::Forbidden);
        assert_eq!(
            error.inner(),
            Some(InnerErrorCode::HardwareKeysNotSupported)
        );
        assert_eq!(
            error.message(),
            "Hardware key operation not allowed on standard vault"
        );
        assert!(
            generate(body, VaultSku::Premium)
                .unwrap()
                .key_type()
                .is_hsm()
        );
    }
}

#[test]
fn unsupported_create_parameters_use_the_recorded_rejections() {
    let size = rejection(generate(
        json!({"kty": "RSA", "key_size": 1024}),
        VaultSku::Premium,
    ));
    assert_eq!(size.inner(), Some(InnerErrorCode::KeySizeNotSupported));
    let curve = rejection(generate(
        json!({"kty": "EC", "crv": "P-192"}),
        VaultSku::Premium,
    ));
    assert!(curve.message().starts_with("Unsupported curve: \"P-192\"."));
    let oct = rejection(generate(json!({"kty": "oct"}), VaultSku::Premium));
    assert_eq!(oct.inner(), Some(InnerErrorCode::KeyTypeNotSupported));
    let okp = rejection(generate(json!({"kty": "OKP"}), VaultSku::Premium));
    assert_eq!(okp.message(), "Property  has invalid value\r\n");
    let exponent = rejection(generate(
        json!({"kty": "RSA", "public_exponent": 3}),
        VaultSku::Premium,
    ));
    assert_eq!(exponent.code(), ErrorCode::BadParameter);
    for exponent in [0, 65537] {
        assert!(
            generate(
                json!({"kty": "RSA", "public_exponent": exponent}),
                VaultSku::Standard
            )
            .is_ok(),
            "{exponent}"
        );
    }
}

#[test]
fn imported_jwks_round_trip_to_the_same_public_key_and_interoperate() {
    for (original, alg) in [
        (rsa(2048), "RS256"),
        (rsa(3072), "PS256"),
        (ec("P-256"), "ES256"),
        (ec("P-384"), "ES384"),
        (ec("P-256K"), "ES256K"),
    ] {
        let imported = import(private_jwk(&original), None, VaultSku::Standard).unwrap();
        assert_eq!(imported.key_type(), original.key_type());
        assert_eq!(
            imported.public_jwk(KID, vec![]),
            original.public_jwk(KID, vec![])
        );
        assert!(
            signs_for(&imported, &original, alg),
            "{alg} imported -> original"
        );
        assert!(
            signs_for(&original, &imported, alg),
            "{alg} original -> imported"
        );
    }
}

#[test]
fn public_jwks_never_carry_private_members() {
    let rsa_key = import(private_jwk(&rsa(2048)), None, VaultSku::Standard).unwrap();
    let written =
        serde_json::to_value(rsa_key.public_jwk(KID, default_key_ops(KeyType::Rsa))).unwrap();
    assert_eq!(json_keys(&written), ["e", "key_ops", "kid", "kty", "n"]);

    let ec_key = import(private_jwk(&ec("P-521")), None, VaultSku::Standard).unwrap();
    let written =
        serde_json::to_value(ec_key.public_jwk(KID, default_key_ops(KeyType::Ec))).unwrap();
    assert_eq!(
        json_keys(&written),
        ["crv", "key_ops", "kid", "kty", "x", "y"]
    );
    assert_eq!(written["crv"], "P-521");
    assert_eq!(written["key_ops"], json!(["sign", "verify"]));
}

#[test]
fn imports_without_private_members_are_rejected() {
    let mut ec_jwk = private_jwk(&ec("P-256"));
    ec_jwk.d = None;
    let error = rejection(import(ec_jwk, None, VaultSku::Standard));
    assert_eq!(error.code(), ErrorCode::BadParameter);
    assert_eq!(
        error.message(),
        "EC key is not valid - cannot instantiate crypto service."
    );

    let mut rsa_jwk = private_jwk(&rsa(2048));
    rsa_jwk.qi = None;
    let error = rejection(import(rsa_jwk, None, VaultSku::Standard));
    assert_eq!(
        error.message(),
        "RSA key is not valid - cannot instantiate crypto service."
    );
}

#[test]
fn inconsistent_jwks_are_rejected() {
    let mut mismatched = private_jwk(&ec("P-256"));
    mismatched.d = private_jwk(&ec("P-256")).d;
    assert_eq!(
        rejection(import(mismatched, None, VaultSku::Standard)).code(),
        ErrorCode::BadParameter
    );

    let mut wrong_curve = private_jwk(&ec("P-256"));
    wrong_curve.crv = Some(KeyCurve::P384);
    assert_eq!(
        rejection(import(wrong_curve, None, VaultSku::Standard)).code(),
        ErrorCode::BadParameter
    );

    let mut rsa_jwk = private_jwk(&rsa(2048));
    rsa_jwk.d = private_jwk(&rsa(2048)).d;
    assert_eq!(
        rejection(import(rsa_jwk, None, VaultSku::Standard)).code(),
        ErrorCode::BadParameter
    );
}

#[test]
fn hsm_imports_follow_the_vault_sku() {
    let jwk = private_jwk(&ec("P-256"));
    let error = rejection(import(jwk.clone(), Some(true), VaultSku::Standard));
    assert_eq!(
        error.inner(),
        Some(InnerErrorCode::HardwareKeysNotSupported)
    );
    let imported = import(jwk, Some(true), VaultSku::Premium).unwrap();
    assert_eq!(imported.key_type(), KeyType::EcHsm);
}

#[test]
fn pkcs8_round_trips_preserve_the_key() {
    for (key, alg) in [
        (rsa(2048), "RS256"),
        (ec("P-521"), "ES512"),
        (ec("P-256K"), "ES256K"),
    ] {
        let der = key.to_pkcs8().unwrap();
        let loaded = VaultKey::from_pkcs8(key.key_type(), key.curve(), der.expose()).unwrap();
        assert_eq!(loaded.public_jwk(KID, vec![]), key.public_jwk(KID, vec![]));
        let digest_len = if alg == "ES512" { 64 } else { 32 };
        let digest = Base64Url::new(vec![3; digest_len]);
        let signature = loaded
            .sign(
                KID,
                &KeySignParameters {
                    alg: alg.to_owned(),
                    value: digest.clone(),
                },
            )
            .unwrap();
        let verify = KeyVerifyParameters {
            alg: alg.to_owned(),
            digest,
            value: signature,
        };
        assert!(key.verify(KID, &verify).unwrap());
    }
    assert!(VaultKey::from_pkcs8(KeyType::Ec, None, b"not der").is_err());
    assert!(
        VaultKey::from_pkcs8(KeyType::Rsa, None, b"not der")
            .unwrap_err()
            .rejection()
            .is_none()
    );
}

#[test]
fn debug_and_display_never_print_private_material() {
    for key in [rsa(2048), ec("P-256")] {
        let jwk = private_jwk(&key);
        let private_d = jwk.d.as_ref().unwrap().expose().encode();
        let der = key.to_pkcs8().unwrap();
        let der_text = Base64Url::new(der.expose().clone()).encode();
        let params = azcipher_wire::KeyImportParameters {
            key: jwk,
            hsm: None,
            attributes: None,
            tags: None,
        };
        for output in [
            format!("{key:?}"),
            format!("{key:#?}"),
            format!("{der:?}"),
            der.to_string(),
            format!("{params:?}"),
        ] {
            assert!(!output.contains(&private_d), "{output}");
            assert!(!output.contains(&der_text[..32]), "{output}");
        }
        assert!(format!("{key:?}").starts_with("VaultKey { kty: "));
    }
}
