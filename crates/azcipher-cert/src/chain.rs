use azcipher_crypto::VaultKey;
use azcipher_wire::{Base64, KeyCurve, KeyVaultError};
use x509_parser::prelude::*;
use x509_parser::public_key::PublicKey;

pub(crate) const MAX_BYTES: usize = 1024 * 1024;
pub(crate) const MAX_CERTS: usize = 16;

pub(crate) fn invalid_chain() -> KeyVaultError {
    KeyVaultError::bad_parameter("Invalid certificate chain.")
}

/// A leaf-first chain of fully consumed X.509 DER certificates. This is not a trust decision.
#[derive(Debug)]
pub struct CertificateChain {
    pub(crate) der: Vec<Vec<u8>>,
    pub(crate) nbf: i64,
    pub(crate) exp: i64,
}

impl CertificateChain {
    pub(crate) fn new(der: Vec<Vec<u8>>) -> Result<Self, KeyVaultError> {
        if der.len() > MAX_CERTS || der.iter().map(Vec::len).sum::<usize>() > MAX_BYTES {
            return Err(invalid_chain());
        }
        let leaf = parse(der.first().ok_or_else(invalid_chain)?)?;
        let nbf = leaf.validity().not_before.timestamp();
        let exp = leaf.validity().not_after.timestamp();
        for issuer in der.iter().skip(1) {
            parse(issuer)?;
        }
        Ok(Self { der, nbf, exp })
    }

    /// Validate the encoded merge request against the CSR retained by the vault.
    pub fn from_merge(x5c: &[String], csr: &[u8]) -> Result<Self, KeyVaultError> {
        if x5c.is_empty()
            || x5c.len() > MAX_CERTS
            || x5c
                .iter()
                .try_fold(0usize, |n, s| n.checked_add(s.len()))
                .is_none_or(|n| n > MAX_BYTES)
            || csr.len() > MAX_BYTES
        {
            return Err(invalid_chain());
        }
        let mut der = Vec::with_capacity(x5c.len());
        for item in x5c {
            let bytes = Base64::decode(item).ok_or_else(invalid_chain)?.into_bytes();
            if bytes.starts_with(b"-----BEGIN") {
                let mut blocks = crate::encoding::pem_blocks(&bytes, MAX_CERTS - der.len())?;
                for block in blocks.drain(..) {
                    if block.tag() != "CERTIFICATE" {
                        return Err(invalid_chain());
                    }
                    der.push(block.into_contents());
                }
            } else if der.len() < MAX_CERTS {
                der.push(bytes);
            } else {
                return Err(invalid_chain());
            }
        }
        let chain = Self::new(der)?;
        let ([], request) = X509CertificationRequest::from_der(csr).map_err(|_| invalid_chain())?
        else {
            return Err(invalid_chain());
        };
        if chain.leaf()?.public_key().raw != request.certification_request_info.subject_pki.raw {
            return Err(KeyVaultError::bad_parameter(
                "Certificate does not match pending CSR.",
            ));
        }
        Ok(chain)
    }

    pub fn certificates(&self) -> &[Vec<u8>] {
        &self.der
    }

    pub fn validity(&self) -> (i64, i64) {
        (self.nbf, self.exp)
    }

    pub(crate) fn leaf(&self) -> Result<X509Certificate<'_>, KeyVaultError> {
        parse(self.der.first().ok_or_else(invalid_chain)?)
    }

    pub(crate) fn check_key(&self, key: &VaultKey) -> Result<(), KeyVaultError> {
        let leaf = self.leaf()?;
        let spki = leaf.public_key();
        let jwk = key.public_jwk("", vec![]);
        let matches = match spki.parsed().map_err(|_| invalid_chain())? {
            PublicKey::RSA(rsa) if key.key_type().is_rsa() => {
                rsa.modulus.strip_prefix(&[0]).unwrap_or(rsa.modulus)
                    == jwk.n.as_ref().ok_or_else(invalid_chain)?.as_bytes()
                    && rsa.exponent == jwk.e.as_ref().ok_or_else(invalid_chain)?.as_bytes()
            }
            PublicKey::EC(point) if !key.key_type().is_rsa() => {
                let x = jwk.x.as_ref().ok_or_else(invalid_chain)?.as_bytes();
                let y = jwk.y.as_ref().ok_or_else(invalid_chain)?.as_bytes();
                key.curve() == Some(curve(spki)?)
                    && point
                        .data()
                        .strip_prefix(&[4])
                        .and_then(|p| p.strip_prefix(x))
                        == Some(y)
            }
            _ => false,
        };
        if matches && spki.subject_public_key.unused_bits == 0 {
            Ok(())
        } else {
            Err(KeyVaultError::bad_parameter(
                "Certificate does not match private key.",
            ))
        }
    }
}

pub(crate) fn curve(spki: &SubjectPublicKeyInfo<'_>) -> Result<KeyCurve, KeyVaultError> {
    match spki
        .algorithm
        .parameters
        .as_ref()
        .and_then(|p| p.as_oid().ok())
        .ok_or_else(invalid_chain)?
        .to_id_string()
        .as_str()
    {
        "1.2.840.10045.3.1.7" => Ok(KeyCurve::P256),
        "1.3.132.0.34" => Ok(KeyCurve::P384),
        "1.3.132.0.35" => Ok(KeyCurve::P521),
        "1.3.132.0.10" => Ok(KeyCurve::P256K),
        _ => Err(KeyVaultError::bad_parameter(
            "Unsupported certificate curve.",
        )),
    }
}

fn parse(der: &[u8]) -> Result<X509Certificate<'_>, KeyVaultError> {
    match parse_x509_certificate(der) {
        Ok(([], cert)) => Ok(cert),
        _ => Err(invalid_chain()),
    }
}
