//! Private JWK storage and import, and public-only export for key bundles.

use crate::ec::EcKey;
use crate::error::CryptoError;
use crate::key::{Material, VaultKey, VaultSku};
use crate::rsa::RsaKey;
use azcipher_wire::{Base64Url, JsonWebKey, KeyImportParameters, KeyOperation, KeyType, Secret};

impl VaultKey {
    /// Imports a private RSA or EC JWK. `Hsm: true` or an `-HSM` `kty` yields an HSM key,
    /// which a standard vault rejects. A JWK without its private members is rejected.
    pub fn import(params: &KeyImportParameters, sku: VaultSku) -> Result<Self, CryptoError> {
        let kty = if params.hsm == Some(true) {
            hsm(params.key.kty)
        } else {
            params.key.kty
        };
        sku.admit(kty)?;
        Self::load_jwk(&params.key, kty)
    }

    /// Loads an already-admitted private JWK without applying request-level SKU policy.
    pub fn from_stored_jwk(jwk: &JsonWebKey) -> Result<Self, CryptoError> {
        Self::load_jwk(jwk, jwk.kty).map_err(|error| match error {
            CryptoError::Rejected(_) => CryptoError::Backend("invalid stored private JWK"),
            other => other,
        })
    }

    fn load_jwk(jwk: &JsonWebKey, kty: KeyType) -> Result<Self, CryptoError> {
        let material = if kty.is_rsa() {
            Material::Rsa(RsaKey::from_jwk(jwk)?)
        } else {
            Material::Ec(EcKey::from_jwk(jwk)?)
        };
        Ok(Self { kty, material })
    }

    /// The public JWK written in key bundles: `n`/`e` or `crv`/`x`/`y`, never a private member.
    pub fn public_jwk(&self, kid: impl Into<String>, key_ops: Vec<KeyOperation>) -> JsonWebKey {
        let mut jwk = self.jwk_metadata(Some(kid.into()), key_ops);
        match &self.material {
            Material::Rsa(key) => {
                let (n, e) = key.public_components();
                jwk.n = Some(Base64Url::new(n));
                jwk.e = Some(Base64Url::new(e));
            }
            Material::Ec(key) => set_ec_public(&mut jwk, key),
        }
        jwk
    }

    /// Exports the full private JWK for vault storage. Never include it in a public key bundle.
    pub fn private_jwk(&self, key_ops: Vec<KeyOperation>) -> Result<JsonWebKey, CryptoError> {
        let mut jwk = self.jwk_metadata(None, key_ops);
        let der = self.to_pkcs8()?;
        let mut info = der.expose().as_slice();
        let mut info = take_der(&mut info, 0x30)?;
        take_der(&mut info, 0x02)?; // PrivateKeyInfo version
        take_der(&mut info, 0x30)?; // AlgorithmIdentifier
        let mut octets = take_der(&mut info, 0x04)?;
        let mut fields = take_der(&mut octets, 0x30)?;
        take_der(&mut fields, 0x02)?; // RSAPrivateKey or ECPrivateKey version
        match &self.material {
            Material::Rsa(_) => {
                let mut uint = || {
                    let integer = take_der(&mut fields, 0x02)?;
                    let unsigned = integer.strip_prefix(&[0]).unwrap_or(integer);
                    Ok::<_, CryptoError>(Base64Url::new(unsigned.to_vec()))
                };
                jwk.n = Some(uint()?);
                jwk.e = Some(uint()?);
                for member in [
                    &mut jwk.d,
                    &mut jwk.p,
                    &mut jwk.q,
                    &mut jwk.dp,
                    &mut jwk.dq,
                    &mut jwk.qi,
                ] {
                    *member = Some(Secret::new(uint()?));
                }
            }
            Material::Ec(key) => {
                set_ec_public(&mut jwk, key);
                let scalar = take_der(&mut fields, 0x04)?;
                let padded =
                    crate::ec::pad(scalar, crate::ec::field_len(key.curve())).ok_or(INVALID_DER)?;
                jwk.d = Some(Secret::new(Base64Url::new(padded)));
            }
        }
        Ok(jwk)
    }

    fn jwk_metadata(&self, kid: Option<String>, key_ops: Vec<KeyOperation>) -> JsonWebKey {
        JsonWebKey {
            kid,
            kty: self.kty,
            key_ops: Some(key_ops),
            n: None,
            e: None,
            crv: None,
            x: None,
            y: None,
            d: None,
            dp: None,
            dq: None,
            qi: None,
            p: None,
            q: None,
        }
    }
}

fn set_ec_public(jwk: &mut JsonWebKey, key: &EcKey) {
    let (x, y) = key.public_coordinates();
    jwk.crv = Some(key.curve());
    jwk.x = Some(Base64Url::new(x));
    jwk.y = Some(Base64Url::new(y));
}

const INVALID_DER: CryptoError = CryptoError::Backend("unexpected private key DER");

/// Read one definite-length DER field from the backend's PKCS#8 export, borrowing its contents.
fn take_der<'a>(input: &mut &'a [u8], tag: u8) -> Result<&'a [u8], CryptoError> {
    let &[actual, length, ref body @ ..] = *input else {
        return Err(INVALID_DER);
    };
    if actual != tag {
        return Err(INVALID_DER);
    }
    let (len, body) = if length < 128 {
        (usize::from(length), body)
    } else {
        let count = usize::from(length & 0x7f);
        if count == 0 || count > size_of::<usize>() {
            return Err(INVALID_DER);
        }
        let (bytes, body) = body.split_at_checked(count).ok_or(INVALID_DER)?;
        let len = bytes.iter().fold(0usize, |n, &b| (n << 8) | usize::from(b));
        (len, body)
    };
    let (value, rest) = body.split_at_checked(len).ok_or(INVALID_DER)?;
    *input = rest;
    Ok(value)
}

const fn hsm(kty: KeyType) -> KeyType {
    match kty {
        KeyType::Rsa | KeyType::RsaHsm => KeyType::RsaHsm,
        KeyType::Ec | KeyType::EcHsm => KeyType::EcHsm,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn invalid_der_field_is_a_static_backend_error() {
        for mut input in [
            &[][..],
            &[2],
            &[4, 0],
            &[2, 0x80],
            &[2, 0x82, 1],
            &[2, 3, 1],
        ] {
            assert_eq!(take_der(&mut input, 2), Err(INVALID_DER));
        }
    }
}
