use azcipher_cert::CertificateRequest;
use azcipher_crypto::{CryptoError, VaultSku, sha1_thumbprint};
use azcipher_wire::{
    Attributes, Base64, CertificateOperationStatus as Status, CertificatePolicy, IssuerParameters,
    KeyCurve, KeyProperties, KeyType, SecretProperties, SignatureAlgorithm,
    SubjectAlternativeNames, VaultHost, X509CertificateProperties,
};
use rcgen::{CertificateParams, CertificateSigningRequestParams, Issuer, KeyPair};
use x509_parser::prelude::*;

const NOW: i64 = 1706659200; // 2024-01-31 00:00 UTC
const VERSION: &str = "0123456789abcdef0123456789abcdef";

fn policy(
    issuer: Option<&str>,
    kty: KeyType,
    curve: Option<KeyCurve>,
    size: Option<u32>,
) -> CertificatePolicy {
    CertificatePolicy {
        key_props: Some(KeyProperties {
            kty: Some(kty),
            crv: curve,
            key_size: size,
            ..Default::default()
        }),
        x509_props: Some(X509CertificateProperties {
            subject: Some("CN=leaf.example,O=Example".into()),
            validity_months: Some(1),
            sans: Some(SubjectAlternativeNames {
                dns_names: Some(vec!["leaf.example".into()]),
                emails: Some(vec!["leaf@example.invalid".into()]),
                upns: Some(vec!["upn@example.invalid".into()]),
            }),
            key_usage: Some(vec!["digitalSignature".into()]),
            ekus: Some(vec!["1.3.6.1.5.5.7.3.1".into()]),
        }),
        issuer: issuer.map(|name| IssuerParameters {
            name: Some(name.into()),
            ..Default::default()
        }),
        ..Default::default()
    }
}

fn create(policy: CertificatePolicy, sku: VaultSku) -> Result<CertificateRequest, CryptoError> {
    CertificateRequest::create(
        &VaultHost::parse("test.vault.localhost")?,
        &"leaf".parse()?,
        VERSION.parse()?,
        "request-1".into(),
        policy,
        NOW,
        sku,
    )
}

#[test]
fn self_create_returns_initial_csr_and_a_separately_completed_managed_family() {
    for kty in [KeyType::Rsa, KeyType::RsaHsm, KeyType::Ec, KeyType::EcHsm] {
        let cases = if kty.is_rsa() {
            vec![(None, Some(2048)), (None, Some(3072)), (None, Some(4096))]
        } else {
            vec![
                (Some(KeyCurve::P256), None),
                (Some(KeyCurve::P384), None),
                (Some(KeyCurve::P521), None),
            ]
        };
        for (index, (curve, size)) in cases.into_iter().enumerate() {
            for pem in [true, false] {
                let mut policy = policy(Some("Self"), kty, curve, size);
                let exportable = (index == 1) == pem;
                let format = if pem {
                    "application/x-pem-file"
                } else {
                    "application/x-pkcs12"
                };
                policy.secret_props = Some(SecretProperties {
                    content_type: Some(format.into()),
                });
                policy.key_props.as_mut().unwrap().exportable = Some(exportable);
                let mut req = create(policy, VaultSku::Premium).unwrap();
                let op = req.initial();
                assert_eq!(op.status, Status::InProgress);
                assert!(
                    op.status_details.is_some()
                        && op.target.is_none()
                        && !op.cancellation_requested
                );
                let csr = X509CertificationRequest::from_der(op.csr.as_ref().unwrap().as_bytes())
                    .unwrap()
                    .1;
                let done = req.operation();
                assert_eq!(done.status, Status::Completed);
                assert_eq!(op.id, format!("{}/pending", done.target.as_ref().unwrap()));
                assert_eq!(op.csr, done.csr);
                assert_eq!(done.request_id.as_deref(), Some("request-1"));
                assert!(done.status_details.is_none());
                let family = req.issued().unwrap();
                let bundle = &family.certificate;
                let der = bundle.cer.as_ref().unwrap().as_bytes();
                let (rest, cert) = parse_x509_certificate(der).unwrap();
                assert!(rest.is_empty());
                assert_eq!(
                    bundle.x5t.as_ref().unwrap().as_bytes(),
                    sha1_thumbprint(der)
                );
                assert_eq!(cert.subject(), cert.issuer());
                assert_eq!(
                    cert.subject()
                        .iter_common_name()
                        .next()
                        .unwrap()
                        .as_str()
                        .unwrap(),
                    "leaf.example"
                );
                assert_eq!(cert.subject(), &csr.certification_request_info.subject);
                assert_eq!(
                    cert.public_key().raw,
                    csr.certification_request_info.subject_pki.raw
                );
                assert_eq!(
                    cert.public_key().subject_public_key.data.as_ref(),
                    req.key_material().public_key_der()
                );
                assert_eq!(cert.validity().not_before.timestamp(), NOW);
                assert_eq!(cert.validity().not_after.timestamp(), 1709164800);
                assert_eq!(bundle.attributes.nbf, Some(NOW));
                assert_eq!(bundle.attributes.exp, Some(1709164800));
                assert!(cert.key_usage().unwrap().unwrap().value.digital_signature());
                assert!(
                    cert.extended_key_usage()
                        .unwrap()
                        .unwrap()
                        .value
                        .server_auth
                );
                let sans = cert.subject_alternative_name().unwrap().unwrap();
                assert!(
                    matches!(sans.value.general_names.as_slice(), [GeneralName::DNSName("leaf.example"),GeneralName::RFC822Name("leaf@example.invalid"), GeneralName::OtherName(oid,value)] if oid.to_id_string()=="1.3.6.1.4.1.311.20.2.3" && value.ends_with(b"upn@example.invalid"))
                );
                // x509-parser's verifier has no P-521 entry. Verify its parsed TBS encodings
                // with the upstream verifier for that curve, without hashing them first.
                if curve == Some(KeyCurve::P521) {
                    for (tbs, sig) in [
                        (
                            csr.certification_request_info.raw,
                            csr.signature_value.data.as_ref(),
                        ),
                        (
                            cert.tbs_certificate.as_ref(),
                            cert.signature_value.data.as_ref(),
                        ),
                    ] {
                        assert!(
                            req.key_material()
                                .verify_x509_message(SignatureAlgorithm::ES512, tbs, sig)
                                .unwrap()
                        );
                    }
                } else {
                    csr.verify_signature().unwrap();
                    cert.verify_signature(None).unwrap();
                }
                assert_eq!(family.key.managed, Some(true));
                assert_eq!(family.secret.managed, Some(true));
                assert_eq!(family.key.key.kid, bundle.kid);
                assert_eq!(family.secret.kid, bundle.kid);
                assert_eq!(bundle.sid.as_ref(), Some(&family.secret.id));
                assert!(bundle.id.ends_with(VERSION) && family.secret.id.ends_with(VERSION));
                let secret = family.secret.value.as_ref().unwrap().expose();
                let included = if pem {
                    ::pem::parse_many(secret)
                        .unwrap()
                        .iter()
                        .any(|b| b.tag() == "PRIVATE KEY")
                } else {
                    !p12_keystore::Pkcs12Archive::from_pkcs12(
                        Base64::decode(secret).unwrap().as_bytes(),
                        "",
                    )
                    .unwrap()
                    .keys
                    .is_empty()
                };
                assert_eq!(included, exportable && !kty.is_hsm());
                let err = req.merge(&[], NOW).unwrap_err();
                assert_eq!(err.rejection().unwrap().status(), 409);
            }
        }
    }
}

#[test]
fn external_ca_signs_the_pending_request_and_only_matching_merge_completes_it() {
    let ca = KeyPair::generate().unwrap();
    let mut params = CertificateParams::default();
    params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    let root = params.self_signed(&ca).unwrap();
    let issuer = Issuer::new(params, ca);
    for name in [Some("Unknown"), None] {
        let mut policy = policy(name, KeyType::Ec, Some(KeyCurve::P256), None);
        // The external test CA supports DNS SANs; use its actual PKCS#10 reader.
        policy
            .x509_props
            .as_mut()
            .unwrap()
            .sans
            .as_mut()
            .unwrap()
            .upns = None;
        let mut req = create(policy, VaultSku::Standard).unwrap();
        assert_eq!(req.operation().status, Status::InProgress);
        assert_eq!(req.operation().issuer.name.as_deref(), name);
        assert!(req.issued().is_none());
        let csr = req.initial().csr.as_ref().unwrap().as_bytes();
        let parsed = CertificateSigningRequestParams::from_der(&csr.into()).unwrap();
        let leaf = parsed.signed_by(&issuer).unwrap();
        let root64 = Base64::new(root.der().to_vec()).encode();
        for invalid in [root64.clone(), "!bad".into()] {
            assert!(req.merge(&[invalid], NOW).is_err());
            assert!(req.issued().is_none());
            assert_eq!(req.operation().status, Status::InProgress);
        }
        let family = req
            .merge(
                &[Base64::new(leaf.der().to_vec()).encode(), root64],
                NOW + 60,
            )
            .unwrap();
        let cert = &family.certificate;
        assert_eq!(cert.cer.as_ref().unwrap().as_bytes(), leaf.der().as_ref());
        assert_eq!(cert.attributes.created, Some(NOW + 60));
        assert_eq!(
            cert.x5t.as_ref().unwrap().as_bytes(),
            sha1_thumbprint(leaf.der())
        );
        let pfx = Base64::decode(family.secret.value.as_ref().unwrap().expose()).unwrap();
        let archive = p12_keystore::Pkcs12Archive::from_pkcs12(pfx.as_bytes(), "").unwrap();
        assert_eq!(archive.keys.len(), 1);
        assert_eq!(archive.certs.len(), 2);
        assert_eq!(archive.certs[1].cert.as_der(), root.der().as_ref());
        assert_eq!(req.operation().status, Status::Completed);
    }
}

#[test]
fn signing_rejects_disabled_or_out_of_window_keys_and_unsupported_curves() {
    for attrs in [
        Attributes {
            enabled: Some(false),
            ..Default::default()
        },
        Attributes {
            exp: Some(NOW),
            ..Default::default()
        },
        Attributes {
            nbf: Some(NOW + 1),
            ..Default::default()
        },
    ] {
        let mut p = policy(Some("Self"), KeyType::Ec, None, None);
        p.attributes = Some(attrs);
        assert_eq!(
            create(p, VaultSku::Standard)
                .unwrap_err()
                .rejection()
                .unwrap()
                .status(),
            403
        );
    }
    let p = policy(Some("Self"), KeyType::Ec, Some(KeyCurve::P256K), None);
    assert_eq!(
        create(p, VaultSku::Premium)
            .unwrap_err()
            .rejection()
            .unwrap()
            .status(),
        400
    );
}
