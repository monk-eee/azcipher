use azcipher_cert::{CertificateIssuer, PreparedPolicy};
use azcipher_crypto::VaultSku;
use azcipher_wire::{
    CertificatePolicy, IssuerParameters, KeyProperties, KeyType, SubjectAlternativeNames,
    X509CertificateProperties,
};
use rcgen::SanType;

#[test]
fn omitted_issuer_remains_distinct_and_end_of_month_validity_clamps() {
    let policy = CertificatePolicy {
        key_props: Some(KeyProperties {
            kty: Some(KeyType::Ec),
            ..Default::default()
        }),
        x509_props: Some(X509CertificateProperties {
            subject: Some("CN=leaf.example,O=Example".into()),
            validity_months: Some(1),
            sans: Some(SubjectAlternativeNames {
                dns_names: Some(vec!["leaf.example".into()]),
                emails: Some(vec!["test@example.invalid".into()]),
                upns: Some(vec!["test@example.invalid".into()]),
            }),
            ekus: Some(vec!["1.3.6.1.5.5.7.3.1".into()]),
            key_usage: Some(vec!["digitalSignature".into()]),
        }),
        ..Default::default()
    };
    // 2024-01-31 00:00 UTC -> 2024-02-29 00:00 UTC
    let prepared = PreparedPolicy::new(&policy, 1706659200, VaultSku::Standard).unwrap();
    assert_eq!(prepared.issuer, CertificateIssuer::Unspecified);
    assert_eq!(prepared.parameters.not_before.unix_timestamp(), 1706659200);
    assert_eq!(prepared.parameters.not_after.unix_timestamp(), 1709164800);
    assert!(matches!(prepared.parameters.subject_alt_names.as_slice(),
        [SanType::DnsName(_), SanType::Rfc822Name(_), SanType::OtherName((oid,_))]
        if *oid == [1,3,6,1,4,1,311,20,2,3]));
}

#[test]
fn named_issuer_rejection_matches_recording() {
    let policy = CertificatePolicy {
        issuer: Some(IssuerParameters {
            name: Some("DigiCert".into()),
            ..Default::default()
        }),
        ..Default::default()
    };
    let err = PreparedPolicy::new(&policy, 0, VaultSku::Standard)
        .err()
        .unwrap();
    let rejection = err.rejection().unwrap();
    assert_eq!(rejection.status(), 400);
    assert_eq!(
        rejection.message(),
        "Issuer DigiCert as specified in policy was not found"
    );
}
