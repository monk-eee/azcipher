//! Spec §12 adversarial input for certificate material: PFX and PEM import, `MergeCertificate`
//! chains, and issuance policies. Bit flips across every region of valid PFX/PEM/DER, hostile
//! passwords, corrupted armor, and malformed subjects, SANs, EKUs and validity periods must each
//! yield a usable certificate or a `400 BadParameter`; never a panic or a backend failure.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "test-only crate; a failed expectation should abort the case loudly"
)]

use azcipher_cert::{CertificateChain, CertificateFormat, CertificateRequest, PreparedPolicy};
use azcipher_crypto::{CryptoError, VaultKey, VaultSku};
use azcipher_wire::{
    Base64, CertificatePolicy, ErrorCode, IssuerParameters, KeyCreateParameters, KeyCurve,
    KeyProperties, KeyType, ObjectName, Secret, SecretProperties, SignatureAlgorithm,
    SubjectAlternativeNames, VaultHost, X509CertificateProperties,
};
use rcgen::{
    BasicConstraints, CertificateParams, DnType, IsCa, Issuer, KeyPair, PKCS_ECDSA_P256_SHA256,
};

const BAD_PFX: &str = "The specified PKCS#12 X.509 certificate content can not be read. Please check if certificate is in valid PKCS#12 format.";
const NOW: i64 = 1_767_225_600;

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

    fn pick<'a, T>(&mut self, items: &'a [T]) -> &'a T {
        &items[self.below(items.len())]
    }
}

/// One to four random flips, overwrites, insertions, deletions, or truncations.
fn mutate(rng: &mut Rng, input: &[u8]) -> Vec<u8> {
    let mut out = input.to_vec();
    for _ in 0..=rng.below(4) {
        let len = out.len();
        let at = rng.below(len.max(1));
        match rng.below(5) {
            0 if len > 0 => out[at] ^= 1 << rng.below(8),
            1 if len > 0 => out[at] = rng.next() as u8,
            2 => out.insert(rng.below(len + 1), rng.next() as u8),
            3 if len > 0 => {
                out.drain(at..(at + rng.below(24) + 1).min(len));
            }
            _ => out.truncate(rng.below(len + 1)),
        }
    }
    out
}

fn assert_bad_parameter(error: &CryptoError, context: &str) -> String {
    let Some(rejection) = error.rejection() else {
        panic!("{context}: backend failure {error} would surface as an HTTP 500");
    };
    assert_eq!(
        rejection.code(),
        ErrorCode::BadParameter,
        "{context}: {rejection}"
    );
    rejection.message().to_owned()
}

fn password() -> Secret<String> {
    Secret::new("test-only-password".into())
}

/// A synthetic P-256 leaf issued by a throwaway CA, its CSR, and the leaf's key.
struct Fixture {
    x5c: Vec<String>,
    csr: Vec<u8>,
    key: VaultKey,
    chain: CertificateChain,
}

fn fixture() -> Fixture {
    // The leaf key is imported as P-256 below; rcgen's default curve is not stable.
    let pair = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
    let ca_key = KeyPair::generate().unwrap();
    let mut ca = CertificateParams::default();
    ca.distinguished_name.push(DnType::CommonName, "Test CA");
    ca.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let root = ca.self_signed(&ca_key).unwrap();
    let subject = CertificateParams::new(vec!["leaf.example".into()]).unwrap();
    let csr = subject.serialize_request(&pair).unwrap().der().to_vec();
    let leaf = subject.signed_by(&pair, &Issuer::new(ca, ca_key)).unwrap();
    let x5c: Vec<String> = [leaf.der(), root.der()]
        .map(|der| Base64::new(der.to_vec()).encode())
        .to_vec();
    let chain = CertificateChain::from_merge(&x5c, &csr).unwrap();
    let key =
        VaultKey::from_pkcs8(KeyType::Ec, Some(KeyCurve::P256), &pair.serialize_der()).unwrap();
    Fixture {
        x5c,
        csr,
        key,
        chain,
    }
}

/// Imports `value`; success must round-trip the fixture's public key, failure must be a `400`.
fn check_import(
    format: CertificateFormat,
    value: &str,
    pass: &Secret<String>,
    expected: &VaultKey,
    context: &str,
) -> bool {
    match format.import(
        &Secret::new(value.to_owned()),
        pass,
        KeyType::Ec,
        VaultSku::Standard,
    ) {
        Ok(imported) => {
            assert_eq!(
                imported.key.public_jwk("", vec![]),
                expected.public_jwk("", vec![]),
                "{context}"
            );
            assert!(!imported.chain.certificates().is_empty());
            true
        }
        Err(error) => {
            let message = assert_bad_parameter(&error, context);
            if format == CertificateFormat::Pfx {
                assert_eq!(message, BAD_PFX, "{context}");
            }
            false
        }
    }
}

#[test]
fn pfx_bit_flips_truncation_and_hostile_passwords_are_rejected() {
    let fx = fixture();
    let pass = password();
    let value = CertificateFormat::Pfx
        .export(&fx.chain, &fx.key, true, &pass)
        .unwrap();
    let der = Base64::decode(value.expose()).unwrap().into_bytes();
    let encode = |bytes: &[u8]| Base64::new(bytes.to_vec()).encode();
    assert!(check_import(
        CertificateFormat::Pfx,
        value.expose(),
        &pass,
        &fx.key,
        "valid"
    ));
    let mut rng = Rng::new(0x5eed_0201);
    let mut cases = 0;
    let step = (der.len() / 160).max(1);
    for at in (0..der.len()).step_by(step) {
        let mut flipped = der.clone();
        flipped[at] ^= 1 << (at % 8);
        // Every byte is covered by the outer DER framing, the MAC, or the authenticated content.
        assert!(
            !check_import(
                CertificateFormat::Pfx,
                &encode(&flipped),
                &pass,
                &fx.key,
                &format!("flip {at}")
            ),
            "a bit flip at {at} was accepted"
        );
        cases += 1;
    }
    for len in (0..der.len()).step_by(step * 4) {
        assert!(!check_import(
            CertificateFormat::Pfx,
            &encode(&der[..len]),
            &pass,
            &fx.key,
            "truncated"
        ));
        cases += 1;
    }
    for _ in 0..300 {
        let random_len = rng.below(4096) + 1;
        let random = rng.bytes(random_len);
        let mutated = mutate(&mut rng, &der);
        for bytes in [
            random,
            mutated,
            [der.as_slice(), &[0]].concat(),
            [&[0x30], der.as_slice()].concat(),
        ] {
            check_import(
                CertificateFormat::Pfx,
                &encode(&bytes),
                &pass,
                &fx.key,
                "random",
            );
            cases += 1;
        }
    }
    for text in [
        "",
        "=",
        "AAAA",
        "!!!!",
        "MA==",
        "-_-_",
        " MIIB",
        "\0",
        "\u{ff2d}\u{ff29}\u{ff29}",
    ] {
        assert!(!check_import(
            CertificateFormat::Pfx,
            text,
            &pass,
            &fx.key,
            text
        ));
        cases += 1;
    }
    let huge = "p".repeat(1025);
    for wrong in [
        "",
        "wrong",
        "\0",
        "test-only-password\0",
        "TEST-ONLY-PASSWORD",
        "\u{1f512}",
        &huge,
        &huge[..1024],
    ] {
        let wrong = Secret::new(wrong.to_owned());
        assert!(!check_import(
            CertificateFormat::Pfx,
            value.expose(),
            &wrong,
            &fx.key,
            "password"
        ));
        cases += 1;
    }
    assert!(cases > 1_000, "{cases}");
}

#[test]
fn pem_armor_and_body_mutations_are_rejected() {
    let fx = fixture();
    let pass = password();
    let text = CertificateFormat::Pem
        .export(&fx.chain, &fx.key, true, &pass)
        .unwrap()
        .expose()
        .clone();
    assert!(check_import(
        CertificateFormat::Pem,
        &text,
        &pass,
        &fx.key,
        "valid"
    ));
    let mut rng = Rng::new(0x5eed_0202);
    let mut cases = 0;
    for _ in 0..3_000 {
        let mutated = String::from_utf8_lossy(&mutate(&mut rng, text.as_bytes())).into_owned();
        check_import(CertificateFormat::Pem, &mutated, &pass, &fx.key, "mutated");
        cases += 1;
    }
    let blocks = pem::parse_many(&text).unwrap();
    let key_block = pem::encode(&blocks[0]);
    let leaf_block = pem::encode(&blocks[1]);
    let lf = text.replace("\r\n", "\n");
    let many_certs = format!("{key_block}{}", leaf_block.repeat(17));
    let nested = text.replacen("-----END PRIVATE KEY-----", "", 1);
    let rsa_label = text.replace("PRIVATE KEY", "RSA PRIVATE KEY");
    let encrypted = text.replace("PRIVATE KEY", "ENCRYPTED PRIVATE KEY");
    let mismatched = text.replacen("-----END CERTIFICATE-----", "-----END PRIVATE KEY-----", 1);
    let no_newline = lf.replacen(
        "-----BEGIN CERTIFICATE-----\n",
        "-----BEGIN CERTIFICATE-----",
        1,
    );
    let null_body = text.replacen('M', "\0", 1);
    let deep = "-----BEGIN CERTIFICATE-----\n".repeat(10_000);
    let huge = format!(
        "{key_block}-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n",
        "A".repeat(1024 * 1024)
    );
    assert!(check_import(
        CertificateFormat::Pem,
        &lf,
        &pass,
        &fx.key,
        "lf"
    ));
    for (label, value) in [
        ("empty", String::new()),
        ("whitespace", " \r\n\t".to_owned()),
        ("key only", key_block.clone()),
        ("cert only", leaf_block.clone()),
        ("two keys", format!("{key_block}{key_block}{leaf_block}")),
        ("17 certs", many_certs),
        ("nested", nested),
        ("RSA label", rsa_label),
        ("encrypted label", encrypted),
        ("mismatched end", mismatched),
        ("no newline", no_newline),
        ("null body", null_body),
        ("deep", deep),
        ("huge", huge),
        ("leading garbage", format!("garbage{text}")),
        ("trailing garbage", format!("{text}garbage")),
        (
            "invalid utf8 lookalike",
            text.replace("BEGIN", "B\u{0415}GIN"),
        ),
    ] {
        assert!(
            !check_import(CertificateFormat::Pem, &value, &pass, &fx.key, label),
            "{label}"
        );
        cases += 1;
    }
    assert!(cases > 3_000, "{cases}");
}

#[test]
fn merge_chains_with_corrupted_der_are_rejected() {
    let fx = fixture();
    let leaf = Base64::decode(&fx.x5c[0]).unwrap().into_bytes();
    let mut rng = Rng::new(0x5eed_0203);
    let mut cases = 0;
    let mut accepted = 0;
    let mut check = |x5c: &[String], csr: &[u8], context: &str| {
        cases += 1;
        match CertificateChain::from_merge(x5c, csr) {
            Ok(chain) => {
                accepted += 1;
                assert!(!chain.certificates().is_empty(), "{context}");
            }
            Err(error) => assert_eq!(error.code(), ErrorCode::BadParameter, "{context}: {error}"),
        }
    };
    for at in 0..leaf.len() {
        let mut flipped = leaf.clone();
        flipped[at] ^= 1 << (at % 8);
        let x5c = [Base64::new(flipped).encode(), fx.x5c[1].clone()];
        check(&x5c, &fx.csr, &format!("leaf flip {at}"));
    }
    for at in (0..fx.csr.len()).step_by(3) {
        let mut csr = fx.csr.clone();
        csr[at] ^= 0x01;
        check(&fx.x5c, &csr, &format!("csr flip {at}"));
    }
    for len in 0..leaf.len() {
        check(
            &[Base64::new(leaf[..len].to_vec()).encode()],
            &fx.csr,
            "truncated leaf",
        );
    }
    for _ in 0..1_000 {
        let mutated = mutate(&mut rng, &leaf);
        let random_len = rng.below(2048);
        let random = rng.bytes(random_len);
        let pem = pem::encode(&pem::Pem::new("CERTIFICATE", mutate(&mut rng, &leaf)));
        let armored = mutate(&mut rng, pem.as_bytes());
        for bytes in [mutated, random, armored] {
            check(&[Base64::new(bytes).encode()], &fx.csr, "mutated");
        }
        let text = String::from_utf8_lossy(&mutate(&mut rng, fx.x5c[0].as_bytes())).into_owned();
        check(&[text], &fx.csr, "mutated base64");
    }
    let pem_key = pem::encode(&pem::Pem::new("PRIVATE KEY", vec![0x30, 0x00]));
    for x5c in [
        vec![],
        vec![String::new()],
        vec!["!!!!".to_owned()],
        vec![Base64::new(pem_key.into_bytes()).encode()],
        vec![Base64::new(b"-----BEGIN".to_vec()).encode()],
        vec![fx.x5c[1].clone(), fx.x5c[0].clone()],
        vec![fx.x5c[0].clone(); 17],
    ] {
        check(&x5c, &fx.csr, "handcrafted");
    }
    check(&fx.x5c, &[], "empty csr");
    check(&fx.x5c, &rng.bytes(512), "random csr");
    assert!(cases > 4_000, "{cases}");
    assert!(
        accepted > 0,
        "the unmodified signature region should still merge"
    );
}

/// Minimal DER for a hand-built certificate over an arbitrary named curve.
mod der {
    pub const ID_EC_PUBLIC_KEY: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01];
    pub const PRIME256V1: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07];
    pub const SECP256K1: &[u8] = &[0x2b, 0x81, 0x04, 0x00, 0x0a];
    const ECDSA_SHA256: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02];
    const COMMON_NAME: &[u8] = &[0x55, 0x04, 0x03];

    pub fn tlv(tag: u8, body: &[u8]) -> Vec<u8> {
        let mut out = vec![tag];
        if body.len() < 0x80 {
            out.push(body.len() as u8);
        } else {
            let len = body.len().to_be_bytes();
            let start = len.iter().position(|&b| b != 0).unwrap_or(len.len() - 1);
            out.push(0x80 | (len.len() - start) as u8);
            out.extend_from_slice(&len[start..]);
        }
        out.extend_from_slice(body);
        out
    }

    pub fn seq(parts: &[Vec<u8>]) -> Vec<u8> {
        tlv(0x30, &parts.concat())
    }

    fn bits(bytes: &[u8]) -> Vec<u8> {
        tlv(0x03, &[&[0], bytes].concat())
    }

    /// A self-issued certificate for `point` whose TBS is signed by `sign`.
    pub fn certificate(curve: &[u8], point: &[u8], sign: impl Fn(&[u8]) -> Vec<u8>) -> Vec<u8> {
        let name = seq(&[tlv(
            0x31,
            &seq(&[tlv(0x06, COMMON_NAME), tlv(0x0c, b"adversarial")]),
        )]);
        let alg = seq(&[tlv(0x06, ECDSA_SHA256)]);
        let tbs = seq(&[
            tlv(0xa0, &tlv(0x02, &[2])),
            tlv(0x02, &[1]),
            alg.clone(),
            name.clone(),
            seq(&[tlv(0x17, b"250101000000Z"), tlv(0x17, b"350101000000Z")]),
            name,
            seq(&[
                seq(&[tlv(0x06, ID_EC_PUBLIC_KEY), tlv(0x06, curve)]),
                bits(point),
            ]),
        ]);
        let signature = sign(&tbs);
        seq(&[tbs, alg, bits(&signature)])
    }
}

fn ec_key(curve: &str) -> VaultKey {
    let params = KeyCreateParameters {
        kty: "EC".into(),
        key_size: None,
        public_exponent: None,
        key_ops: None,
        attributes: None,
        tags: None,
        crv: Some(curve.into()),
    };
    VaultKey::generate(&params, VaultSku::Standard).unwrap()
}

fn hand_built(curve: &str, oid: &[u8]) -> (VaultKey, String, String) {
    let key = ec_key(curve);
    let alg = if curve == "P-256K" {
        SignatureAlgorithm::ES256K
    } else {
        SignatureAlgorithm::ES256
    };
    let cert = der::certificate(oid, key.public_key_der(), |tbs| {
        key.sign_x509_message(alg, tbs).unwrap()
    });
    let pkcs8 = key.to_pkcs8().unwrap().into_exposed();
    let pem_text = pem::encode_many(&[
        pem::Pem::new("PRIVATE KEY", pkcs8.clone()),
        pem::Pem::new("CERTIFICATE", cert.clone()),
    ]);
    let mut store = p12_keystore::KeyStore::new();
    store.add_entry(
        "key",
        p12_keystore::KeyStoreEntry::PrivateKeyChain(p12_keystore::PrivateKeyChain::new(
            "key",
            p12_keystore::PrivateKey::from_der(&pkcs8).unwrap(),
            [p12_keystore::Certificate::from_der(&cert).unwrap()],
        )),
    );
    let pfx = Base64::new(store.writer(password().expose()).write().unwrap()).encode();
    (key, pem_text, pfx)
}

/// Spec §214: certificates reject `P-256K`, on import as well as on issuance.
#[test]
fn secp256k1_certificates_are_rejected_on_import() {
    let (control, pem_text, pfx) = hand_built("P-256", der::PRIME256V1);
    assert!(check_import(
        CertificateFormat::Pem,
        &pem_text,
        &password(),
        &control,
        "P-256 PEM"
    ));
    assert!(check_import(
        CertificateFormat::Pfx,
        &pfx,
        &password(),
        &control,
        "P-256 PFX"
    ));
    let (_k1, pem_text, pfx) = hand_built("P-256K", der::SECP256K1);
    for kty in [KeyType::Ec, KeyType::EcHsm] {
        for (format, value) in [
            (CertificateFormat::Pem, &pem_text),
            (CertificateFormat::Pfx, &pfx),
        ] {
            let result = format.import(
                &Secret::new(value.clone()),
                &password(),
                kty,
                VaultSku::Premium,
            );
            let error = result.map(|imported| imported.key).unwrap_err();
            assert_bad_parameter(&error, &format!("{format:?} {kty:?}"));
        }
    }
    let mut policy = policy_with("CN=k1", 12);
    policy.key_props.as_mut().unwrap().crv = Some(KeyCurve::P256K);
    let error = PreparedPolicy::new(&policy, NOW, VaultSku::Standard)
        .err()
        .unwrap();
    assert_bad_parameter(&error, "P-256K policy");
}

fn policy_with(subject: &str, months: u32) -> CertificatePolicy {
    CertificatePolicy {
        key_props: Some(KeyProperties {
            kty: Some(KeyType::Ec),
            crv: Some(KeyCurve::P256),
            ..KeyProperties::default()
        }),
        secret_props: Some(SecretProperties {
            content_type: Some("application/x-pem-file".into()),
        }),
        x509_props: Some(X509CertificateProperties {
            subject: Some(subject.to_owned()),
            validity_months: Some(months),
            ..X509CertificateProperties::default()
        }),
        issuer: Some(IssuerParameters {
            name: Some("Self".into()),
            ..IssuerParameters::default()
        }),
        ..CertificatePolicy::default()
    }
}

/// Runs a policy through preparation and self-signed issuance. Only `400`s may fail it.
fn check_policy(policy: &CertificatePolicy, context: &str) -> bool {
    let host = VaultHost::parse("127.0.0.1:10020").unwrap();
    let name: ObjectName = "adversarial".parse().unwrap();
    let version = "0123456789abcdef0123456789abcdef".parse().unwrap();
    match CertificateRequest::create(
        &host,
        &name,
        version,
        "r".into(),
        policy.clone(),
        NOW,
        VaultSku::Standard,
    ) {
        Ok(request) => {
            let family = request.issued().expect("self-signed requests complete");
            let attributes = &family.certificate.attributes;
            assert!(
                attributes.nbf.unwrap() < attributes.exp.unwrap(),
                "{context}"
            );
            assert!(
                family
                    .certificate
                    .cer
                    .as_ref()
                    .is_some_and(|cer| !cer.as_bytes().is_empty())
            );
            true
        }
        Err(error) => {
            assert_bad_parameter(&error, context);
            false
        }
    }
}

#[test]
fn malformed_subjects_sans_ekus_and_validity_are_rejected() {
    let mut rng = Rng::new(0x5eed_0204);
    let subject_parts = [
        "CN=a",
        "O=b",
        "OU=c",
        "C=US",
        "C=USA",
        "C=\u{e9}\u{e9}",
        "L=x",
        "ST=y",
        "CN=",
        "=a",
        "CN",
        "cn=lower",
        "DC=com",
        "E=a@b",
        "CN=a+O=b",
        "CN=\"q\"",
        "CN=a\\,b",
        "CN=\0",
        "CN=\u{202e}rtl",
        " CN = spaced ",
        "",
    ];
    let names = [
        "a.example",
        "",
        "*.example",
        "a..b",
        "-a",
        "\u{e9}.example",
        "a b",
        "\0",
        "a@b",
    ];
    let ekus = [
        "1.3.6.1.5.5.7.3.1",
        "",
        "1",
        "2.999",
        "2.18446744073709551535",
        "3.1",
        "1.40",
        "1..2",
        "x",
        "1.3.-1",
    ];
    let usages = [
        "digitalSignature",
        "keyCertSign",
        "cRLSign",
        "DigitalSignature",
        "",
        "unknown",
    ];
    let months = [0, 1, 11, 12, 13, 1_200, 95_000, 120_000, u32::MAX];
    let mut cases = 0;
    let mut accepted = 0;
    for _ in 0..600 {
        let count = rng.below(4) + 1;
        let subject: Vec<&str> = (0..count).map(|_| *rng.pick(&subject_parts)).collect();
        let mut policy = policy_with(&subject.join(","), *rng.pick(&months));
        let x509 = policy.x509_props.as_mut().unwrap();
        let pick_some = |rng: &mut Rng, items: &[&str]| -> Option<Vec<String>> {
            (rng.below(3) == 0).then(|| {
                (0..rng.below(3) + 1)
                    .map(|_| (*rng.pick(items)).to_owned())
                    .collect()
            })
        };
        x509.sans = Some(SubjectAlternativeNames {
            dns_names: pick_some(&mut rng, &names),
            emails: pick_some(&mut rng, &names),
            upns: pick_some(&mut rng, &names),
        });
        x509.ekus = pick_some(&mut rng, &ekus);
        x509.key_usage = pick_some(&mut rng, &usages);
        if check_policy(&policy, &format!("{policy:?}")) {
            accepted += 1;
        }
        cases += 1;
    }
    for (props, context) in [
        (
            KeyProperties {
                kty: Some(KeyType::Rsa),
                crv: Some(KeyCurve::P256),
                ..KeyProperties::default()
            },
            "RSA with crv",
        ),
        (
            KeyProperties {
                kty: Some(KeyType::Ec),
                key_size: Some(2048),
                ..KeyProperties::default()
            },
            "EC with size",
        ),
        (
            KeyProperties {
                kty: Some(KeyType::Rsa),
                key_size: Some(1024),
                ..KeyProperties::default()
            },
            "RSA 1024",
        ),
        (
            KeyProperties {
                kty: Some(KeyType::Ec),
                crv: Some(KeyCurve::P256K),
                ..KeyProperties::default()
            },
            "P-256K",
        ),
    ] {
        let mut policy = policy_with("CN=a", 12);
        policy.key_props = Some(props);
        assert!(!check_policy(&policy, context), "{context}");
        cases += 1;
    }
    let mut no_x509 = policy_with("CN=a", 12);
    no_x509.x509_props = None;
    let mut bad_issuer = policy_with("CN=a", 12);
    bad_issuer.issuer.as_mut().unwrap().name = Some("DigiCert\0".into());
    let mut bad_type = policy_with("CN=a", 12);
    bad_type.secret_props.as_mut().unwrap().content_type = Some("text/plain".into());
    let long_cn = policy_with(&format!("CN={}", "a".repeat(64 * 1024)), 12);
    for (policy, context) in [
        (no_x509, "no x509"),
        (bad_issuer, "issuer"),
        (bad_type, "content type"),
    ] {
        assert!(!check_policy(&policy, context), "{context}");
        cases += 1;
    }
    check_policy(&long_cn, "64 KiB CN");
    assert!(accepted > 0 && accepted < cases, "{accepted}/{cases}");
}
