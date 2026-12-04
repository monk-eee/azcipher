use crate::CertificateFormat;
use azcipher_crypto::{CryptoError, VaultKey, VaultSku, authorize, default_key_ops};
use azcipher_wire::{
    CertificatePolicy, KeyCreateParameters, KeyCurve, KeyOperation, KeyType, KeyVaultError,
};
use rcgen::{
    CertificateParams, DistinguishedName, DnType, DnValue, ExtendedKeyUsagePurpose,
    KeyUsagePurpose, SanType,
};
use x509_parser::prelude::ASN1Time;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CertificateIssuer {
    SelfSigned,
    External,
    Unspecified,
}

/// Policy and fresh key for a create operation. No certificate version has been published.
pub struct PreparedPolicy {
    pub issuer: CertificateIssuer,
    pub key: VaultKey,
    pub parameters: CertificateParams,
    pub format: CertificateFormat,
    pub exportable: bool,
}

impl PreparedPolicy {
    pub fn new(policy: &CertificatePolicy, now: i64, sku: VaultSku) -> Result<Self, CryptoError> {
        let issuer = match policy.issuer.as_ref().and_then(|i| i.name.as_deref()) {
            Some("Self") => CertificateIssuer::SelfSigned,
            Some("Unknown") => CertificateIssuer::External,
            None => CertificateIssuer::Unspecified,
            Some(name) => {
                return Err(KeyVaultError::bad_parameter(format!(
                    "Issuer {name} as specified in policy was not found"
                ))
                .into());
            }
        };
        let props = policy.key_props.clone().unwrap_or_default();
        let kty = props.kty.unwrap_or(KeyType::Rsa);
        sku.admit(kty)?;
        if let Some(attrs) = &policy.attributes {
            authorize(attrs, &default_key_ops(kty), KeyOperation::Sign, now)?;
        }
        if props.crv == Some(KeyCurve::P256K) {
            return Err(bad("The certificate signer does not support P-256K.").into());
        }
        if (kty.is_rsa() && props.crv.is_some()) || (!kty.is_rsa() && props.key_size.is_some()) {
            return Err(bad("Certificate key parameters do not match the key type.").into());
        }
        let format = match policy
            .secret_props
            .as_ref()
            .and_then(|p| p.content_type.as_deref())
        {
            Some("application/x-pkcs12") | None => CertificateFormat::Pfx,
            Some("application/x-pem-file") => CertificateFormat::Pem,
            _ => return Err(bad("Unsupported certificate secret content type.").into()),
        };
        let x509 = policy
            .x509_props
            .as_ref()
            .ok_or_else(|| bad("Missing x509_props."))?;
        let mut parameters = CertificateParams::default();
        parameters.distinguished_name = subject(x509.subject.as_deref().unwrap_or(""))?;
        let start = ASN1Time::from_timestamp(now)
            .map_err(|_| bad("Invalid certificate timestamp."))?
            .to_datetime();
        let months = x509.validity_months.unwrap_or(12);
        let invalid = || bad("Invalid certificate validity.");
        if months == 0 {
            return Err(invalid().into());
        }
        let absolute = i64::from(start.year()) * 12 + i64::from(u8::from(start.month())) - 1
            + i64::from(months);
        let year = i32::try_from(absolute.div_euclid(12)).map_err(|_| invalid())?;
        let month = u8::try_from(absolute.rem_euclid(12) + 1).map_err(|_| invalid())?;
        let first = start
            .replace_day(1)
            .and_then(|d| d.replace_year(year))
            .and_then(|d| d.replace_month(month.try_into()?))
            .map_err(|_| invalid())?;
        parameters.not_before = start;
        parameters.not_after = first
            .replace_day(start.day().min(first.month().length(year)))
            .map_err(|_| invalid())?;
        if let Some(sans) = &x509.sans {
            for dns in sans.dns_names.iter().flatten() {
                parameters.subject_alt_names.push(SanType::DnsName(
                    dns.clone()
                        .try_into()
                        .map_err(|_| bad("Invalid DNS SAN."))?,
                ));
            }
            for mail in sans.emails.iter().flatten() {
                parameters.subject_alt_names.push(SanType::Rfc822Name(
                    mail.clone()
                        .try_into()
                        .map_err(|_| bad("Invalid email SAN."))?,
                ));
            }
            for upn in sans.upns.iter().flatten() {
                parameters.subject_alt_names.push(SanType::OtherName((
                    vec![1, 3, 6, 1, 4, 1, 311, 20, 2, 3],
                    upn.clone().into(),
                )));
            }
        }
        for usage in x509.key_usage.iter().flatten() {
            parameters.key_usages.push(match usage.as_str() {
                "digitalSignature" => KeyUsagePurpose::DigitalSignature,
                "nonRepudiation" => KeyUsagePurpose::ContentCommitment,
                "keyEncipherment" => KeyUsagePurpose::KeyEncipherment,
                "dataEncipherment" => KeyUsagePurpose::DataEncipherment,
                "keyAgreement" => KeyUsagePurpose::KeyAgreement,
                "keyCertSign" => KeyUsagePurpose::KeyCertSign,
                "cRLSign" => KeyUsagePurpose::CrlSign,
                "encipherOnly" => KeyUsagePurpose::EncipherOnly,
                "decipherOnly" => KeyUsagePurpose::DecipherOnly,
                _ => return Err(bad("Unsupported certificate key usage.").into()),
            });
        }
        for eku in x509.ekus.iter().flatten() {
            let oid = eku
                .split('.')
                .map(str::parse::<u64>)
                .collect::<Result<Vec<_>, _>>()
                .map_err(|_| bad("Invalid EKU OID."))?;
            if !(matches!(oid.as_slice(), [0 | 1, 0..=39, ..])
                || matches!(oid.as_slice(), [2, second, ..] if *second < u64::MAX - 80))
            {
                return Err(bad("Invalid EKU OID.").into());
            }
            parameters
                .extended_key_usages
                .push(ExtendedKeyUsagePurpose::Other(oid));
        }
        let key = VaultKey::generate(
            &KeyCreateParameters {
                kty: kty.to_string(),
                key_size: props.key_size,
                crv: props.crv.map(|c| {
                    match c {
                        KeyCurve::P256 => "P-256",
                        KeyCurve::P384 => "P-384",
                        KeyCurve::P521 => "P-521",
                        KeyCurve::P256K => "P-256K",
                    }
                    .to_owned()
                }),
                public_exponent: None,
                attributes: None,
                key_ops: None,
                tags: None,
            },
            sku,
        )?;
        Ok(Self {
            issuer,
            key,
            parameters,
            format,
            exportable: props.exportable.unwrap_or(true) && !kty.is_hsm(),
        })
    }
}

fn bad(message: &'static str) -> KeyVaultError {
    KeyVaultError::bad_parameter(message)
}

fn subject(subject: &str) -> Result<DistinguishedName, KeyVaultError> {
    let invalid = || bad("Invalid or unsupported certificate subject.");
    if subject.contains(['\\', '"', '+']) {
        return Err(invalid());
    }
    let mut name = DistinguishedName::new();
    for rdn in subject.split(',').rev() {
        let (attr, value) = rdn.trim().split_once('=').ok_or_else(invalid)?;
        let ty = match attr.to_ascii_uppercase().as_str() {
            "CN" => DnType::CommonName,
            "O" => DnType::OrganizationName,
            "OU" => DnType::OrganizationalUnitName,
            "C" => DnType::CountryName,
            "L" => DnType::LocalityName,
            "ST" => DnType::StateOrProvinceName,
            _ => return Err(invalid()),
        };
        if name.get(&ty).is_some() || value.is_empty() {
            return Err(invalid());
        }
        if ty == DnType::CountryName {
            if value.len() != 2 {
                return Err(invalid());
            }
            name.push(
                ty,
                DnValue::PrintableString(value.try_into().map_err(|_| invalid())?),
            );
        } else {
            name.push(ty, value);
        }
    }
    Ok(name)
}
