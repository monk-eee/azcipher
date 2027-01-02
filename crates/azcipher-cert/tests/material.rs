use azcipher_cert::{CertificateChain, CertificateFormat};
use azcipher_crypto::{VaultKey, VaultSku};
use azcipher_wire::{Base64, KeyCurve, KeyType, Secret};
use p12_keystore::Pkcs12Archive;
use rcgen::{
    BasicConstraints, CertificateParams, DnType, IsCa, Issuer, KeyPair, PKCS_ECDSA_P256_SHA256,
    PKCS_ECDSA_P384_SHA384, PKCS_ECDSA_P521_SHA512, PKCS_RSA_SHA256,
};

fn password() -> Secret<String> {
    Secret::new("test-only-password".into())
}

#[allow(
    clippy::unwrap_used,
    reason = "synthetic CA setup shared only by tests"
)]
fn external_chain(pair: &KeyPair) -> (Vec<String>, Vec<u8>) {
    let ca_key = KeyPair::generate().unwrap();
    let mut ca = CertificateParams::default();
    ca.distinguished_name.push(DnType::CommonName, "Test CA");
    ca.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let root = ca.self_signed(&ca_key).unwrap();
    let subject = CertificateParams::new(vec!["leaf.example".into()]).unwrap();
    let request = subject.serialize_request(pair).unwrap();
    let leaf = subject.signed_by(pair, &Issuer::new(ca, ca_key)).unwrap();
    (
        [leaf.der(), root.der()]
            .map(|d| Base64::new(d.to_vec()).encode())
            .to_vec(),
        request.der().to_vec(),
    )
}

#[test]
fn multi_certificate_round_trips_and_export_controls() {
    for (alg, curve, bits) in [
        (&PKCS_RSA_SHA256, None, Some(rcgen::RsaKeySize::_2048)),
        (&PKCS_RSA_SHA256, None, Some(rcgen::RsaKeySize::_3072)),
        (&PKCS_RSA_SHA256, None, Some(rcgen::RsaKeySize::_4096)),
        (&PKCS_ECDSA_P256_SHA256, Some(KeyCurve::P256), None),
        (&PKCS_ECDSA_P384_SHA384, Some(KeyCurve::P384), None),
        (&PKCS_ECDSA_P521_SHA512, Some(KeyCurve::P521), None),
    ] {
        let pair = match bits {
            Some(size) => KeyPair::generate_rsa_for(alg, size).unwrap(),
            None => KeyPair::generate_for(alg).unwrap(),
        };
        let (x5c, csr) = external_chain(&pair);
        let chain = CertificateChain::from_merge(&x5c, &csr).unwrap();
        let key_type = if curve.is_some() {
            KeyType::Ec
        } else {
            KeyType::Rsa
        };
        let key = VaultKey::from_pkcs8(key_type, curve, &pair.serialize_der()).unwrap();
        let pass = password();
        for format in [CertificateFormat::Pem, CertificateFormat::Pfx] {
            let secret = format.export(&chain, &key, true, &pass).unwrap();
            let imported = format
                .import(&secret, &pass, key_type, VaultSku::Standard)
                .unwrap();
            assert_eq!(chain.certificates(), imported.chain.certificates());
            assert_eq!(
                key.public_jwk("", vec![]),
                imported.key.public_jwk("", vec![])
            );
            let locked = format.export(&chain, &key, false, &pass).unwrap();
            match format {
                CertificateFormat::Pem => {
                    let blocks = pem::parse_many(locked.expose()).unwrap();
                    assert_eq!(blocks.len(), 2);
                    assert!(
                        blocks
                            .iter()
                            .zip(chain.certificates())
                            .all(|(b, c)| b.tag() == "CERTIFICATE" && b.contents() == c)
                    );
                    assert!(!format!("{secret:?} {secret}").contains("PRIVATE KEY"));
                }
                CertificateFormat::Pfx => {
                    let bytes = Base64::decode(locked.expose()).unwrap();
                    let parsed =
                        Pkcs12Archive::from_pkcs12(bytes.as_bytes(), pass.expose()).unwrap();
                    assert!(parsed.keys.is_empty());
                    assert_eq!(parsed.certs.len(), 2);
                    assert!(
                        parsed
                            .certs
                            .iter()
                            .zip(chain.certificates())
                            .all(|(b, c)| b.cert.as_der() == c)
                    );
                }
            }
        }
    }
}

#[test]
fn merge_checks_request_identity_and_consumes_every_der_value() {
    let key = KeyPair::generate().unwrap();
    let (x5c, csr) = external_chain(&key);
    let (_, other) = external_chain(&KeyPair::generate().unwrap());
    assert!(CertificateChain::from_merge(&x5c, &other).is_err());
    let pem_chain = x5c
        .iter()
        .map(|s| pem::Pem::new("CERTIFICATE", Base64::decode(s).unwrap().into_bytes()))
        .collect::<Vec<_>>();
    let encoded = Base64::new(pem::encode_many(&pem_chain).into_bytes()).encode();
    assert_eq!(
        CertificateChain::from_merge(&[encoded], &csr)
            .unwrap()
            .certificates()
            .len(),
        2
    );
    for index in 0..2 {
        let mut bad = x5c.clone();
        let mut der = Base64::decode(&bad[index]).unwrap().into_bytes();
        der.push(0);
        bad[index] = Base64::new(der).encode();
        assert!(CertificateChain::from_merge(&bad, &csr).is_err());
    }
    assert!(CertificateChain::from_merge(&["!".repeat(1024 * 1024 + 1)], &csr).is_err());
    assert!(CertificateChain::from_merge(&vec![x5c[0].clone(); 17], &csr).is_err());
}

#[test]
fn corrupt_pfx_and_wrong_password_use_the_recorded_error() {
    // The leaf key is imported as P-256 below; rcgen's default curve is not stable.
    let pair = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
    let (x5c, csr) = external_chain(&pair);
    let chain = CertificateChain::from_merge(&x5c, &csr).unwrap();
    let key =
        VaultKey::from_pkcs8(KeyType::Ec, Some(KeyCurve::P256), &pair.serialize_der()).unwrap();
    let format = CertificateFormat::Pfx;
    let valid = format.export(&chain, &key, true, &password()).unwrap();
    let wrong = Secret::new("wrong".to_owned());
    for value in [
        valid,
        Secret::new("AAAA".to_owned()),
        Secret::new("A".repeat(1024 * 1024 + 1)),
    ] {
        let error = format
            .import(&value, &wrong, KeyType::Ec, VaultSku::Standard)
            .unwrap_err();
        let rejected = error.rejection().unwrap();
        assert_eq!(rejected.status(), 400);
        assert_eq!(
            rejected.message(),
            "The specified PKCS#12 X.509 certificate content can not be read. Please check if certificate is in valid PKCS#12 format."
        );
    }

    let error = format
        .import(
            &Secret::new(String::new()),
            &wrong,
            KeyType::EcHsm,
            VaultSku::Standard,
        )
        .unwrap_err();
    assert_eq!(
        error.rejection(),
        VaultSku::Standard.admit(KeyType::EcHsm).err().as_ref()
    );
    assert!(!format!("{wrong:?} {wrong}").contains("wrong"));
}

#[test]
fn import_rejects_duplicate_and_unrelated_private_keys() {
    let pair = KeyPair::generate().unwrap();
    let other = KeyPair::generate().unwrap();
    let (x5c, _) = external_chain(&pair);
    let leaf = Base64::decode(&x5c[0]).unwrap().into_bytes();
    for (keys, format) in [
        (vec![&pair, &other], CertificateFormat::Pem),
        (vec![&other], CertificateFormat::Pem),
        (vec![&pair, &other], CertificateFormat::Pfx),
        (vec![&other], CertificateFormat::Pfx),
    ] {
        let value = match format {
            CertificateFormat::Pem => {
                let mut blocks = vec![pem::Pem::new("CERTIFICATE", leaf.clone())];
                blocks.extend(
                    keys.iter()
                        .map(|k| pem::Pem::new("PRIVATE KEY", k.serialize_der())),
                );
                Secret::new(pem::encode_many(&blocks))
            }
            CertificateFormat::Pfx => {
                use p12_keystore::{
                    Certificate, KeyStore, KeyStoreEntry, PrivateKey, PrivateKeyChain,
                };
                let mut store = KeyStore::new();
                for (n, key) in keys.iter().enumerate() {
                    store.add_entry(
                        &n.to_string(),
                        KeyStoreEntry::PrivateKeyChain(PrivateKeyChain::new(
                            n.to_string(),
                            PrivateKey::from_der(&key.serialize_der()).unwrap(),
                            [Certificate::from_der(&leaf).unwrap()],
                        )),
                    );
                }
                Secret::new(
                    Base64::new(store.writer(password().expose()).write().unwrap()).encode(),
                )
            }
        };
        assert!(
            format
                .import(&value, &password(), KeyType::Ec, VaultSku::Standard)
                .is_err()
        );
    }
}
