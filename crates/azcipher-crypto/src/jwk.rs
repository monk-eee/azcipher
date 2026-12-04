//! JSON Web Key import (`PUT /keys/{name}`) and public export for key bundles.

use crate::ec::EcKey;
use crate::error::CryptoError;
use crate::key::{Material, VaultKey, VaultSku};
use crate::rsa::RsaKey;
use azcipher_wire::{Base64Url, JsonWebKey, KeyImportParameters, KeyOperation, KeyType};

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
        let material = if kty.is_rsa() {
            Material::Rsa(RsaKey::from_jwk(&params.key)?)
        } else {
            Material::Ec(EcKey::from_jwk(&params.key)?)
        };
        Ok(Self { kty, material })
    }

    /// The public JWK written in key bundles: `n`/`e` or `crv`/`x`/`y`, never a private member.
    pub fn public_jwk(&self, kid: impl Into<String>, key_ops: Vec<KeyOperation>) -> JsonWebKey {
        let mut jwk = JsonWebKey {
            kid: Some(kid.into()),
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
        };
        match &self.material {
            Material::Rsa(key) => {
                let (n, e) = key.public_components();
                jwk.n = Some(Base64Url::new(n));
                jwk.e = Some(Base64Url::new(e));
            }
            Material::Ec(key) => {
                let (x, y) = key.public_coordinates();
                jwk.crv = Some(key.curve());
                jwk.x = Some(Base64Url::new(x));
                jwk.y = Some(Base64Url::new(y));
            }
        }
        jwk
    }
}

const fn hsm(kty: KeyType) -> KeyType {
    match kty {
        KeyType::Rsa | KeyType::RsaHsm => KeyType::RsaHsm,
        KeyType::Ec | KeyType::EcHsm => KeyType::EcHsm,
    }
}
