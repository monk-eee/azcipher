use crate::CertificateChain;
use crate::chain::{MAX_BYTES, MAX_CERTS, curve, invalid_chain};
use azcipher_crypto::{CryptoError, VaultKey, VaultSku};
use azcipher_wire::{Base64, KeyType, KeyVaultError, Secret};
use p12_keystore::{
    Certificate, KeyStore, KeyStoreEntry, Pkcs12Archive, PrivateKey, PrivateKeyChain,
};
use x509_parser::der_parser::der::parse_der_sequence;

const BAD_PFX: &str = "The specified PKCS#12 X.509 certificate content can not be read. Please check if certificate is in valid PKCS#12 format.";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CertificateFormat {
    Pfx,
    Pem,
}

impl CertificateFormat {
    pub fn content_type(self) -> &'static str {
        match self {
            Self::Pfx => "application/x-pkcs12",
            Self::Pem => "application/x-pem-file",
        }
    }

    fn invalid(self) -> KeyVaultError {
        KeyVaultError::bad_parameter(match self {
            Self::Pfx => BAD_PFX,
            Self::Pem => "Invalid PEM certificate or private key.",
        })
    }

    /// Decode a wire import value. No certificate-only import can create a backing key.
    pub fn import(
        self,
        value: &Secret<String>,
        password: &Secret<String>,
        kty: KeyType,
        sku: VaultSku,
    ) -> Result<ImportedCertificate, CryptoError> {
        sku.admit(kty)?;
        if value.expose().len() > MAX_BYTES || password.expose().len() > 1024 {
            return Err(self.invalid().into());
        }
        let (key, certs) = match self {
            Self::Pem => {
                let mut key = None;
                let mut certs = Vec::new();
                for block in pem_blocks(value.expose().as_bytes(), MAX_CERTS + 1)? {
                    match block.tag() {
                        "CERTIFICATE" => certs.push(block.into_contents()),
                        "PRIVATE KEY" if key.is_none() => {
                            key = Some(Secret::new(block.into_contents()))
                        }
                        _ => return Err(self.invalid().into()),
                    }
                }
                (key.ok_or_else(|| self.invalid())?, certs)
            }
            Self::Pfx => {
                let bytes =
                    Secret::new(Base64::decode(value.expose()).ok_or_else(|| self.invalid())?);
                let bytes = bytes.expose().as_bytes();
                require_mac(bytes).ok_or_else(|| self.invalid())?;
                // The pinned codec bounds MAC and password KDF iterations before derivation.
                // Use raw bags: the high-level keystore resolves alias collisions by replacement.
                let mut archive = Pkcs12Archive::from_pkcs12(bytes, password.expose())
                    .map_err(|_| self.invalid())?;
                if archive.keys.len() != 1
                    || archive.certs.len() > MAX_CERTS
                    || !archive.secrets.is_empty()
                {
                    return Err(self.invalid().into());
                }
                let bag = archive.keys.pop().ok_or_else(|| self.invalid())?;
                (
                    Secret::new(bag.key.as_der().to_vec()),
                    archive
                        .certs
                        .into_iter()
                        .map(|b| b.cert.as_der().to_vec())
                        .collect(),
                )
            }
        };
        let chain = CertificateChain::new(certs).map_err(|_| self.invalid())?;
        let crv = if kty.is_rsa() {
            None
        } else {
            Some(curve(chain.leaf()?.public_key()).map_err(|_| self.invalid())?)
        };
        let key = VaultKey::from_pkcs8(kty, crv, key.expose()).map_err(|_| self.invalid())?;
        if key
            .rsa_bits()
            .is_some_and(|bits| !matches!(bits, 2048 | 3072 | 4096))
        {
            return Err(self.invalid().into());
        }
        chain.check_key(&key).map_err(|_| self.invalid())?;
        Ok(ImportedCertificate { key, chain })
    }

    /// Encode a managed secret. For a certificate-only download, the key is never serialized.
    pub fn export(
        self,
        chain: &CertificateChain,
        key: &VaultKey,
        exportable: bool,
        password: &Secret<String>,
    ) -> Result<Secret<String>, CryptoError> {
        chain.check_key(key)?;
        let private = if exportable && !key.key_type().is_hsm() {
            Some(key.to_pkcs8()?)
        } else {
            None
        };
        match self {
            Self::Pem => {
                let mut blocks = Vec::new();
                if let Some(private) = private {
                    blocks.push(pem::Pem::new("PRIVATE KEY", private.into_exposed()));
                }
                blocks.extend(
                    chain
                        .der
                        .iter()
                        .map(|der| pem::Pem::new("CERTIFICATE", der.as_slice())),
                );
                Ok(Secret::new(pem::encode_many(&blocks)))
            }
            Self::Pfx => {
                let mut store = KeyStore::new();
                let certs = chain
                    .der
                    .iter()
                    .map(|der| Certificate::from_der(der))
                    .collect::<Result<Vec<_>, _>>()
                    .map_err(|_| invalid_chain())?;
                if let Some(private) = private {
                    let key = PrivateKey::from_der(private.expose())
                        .map_err(|_| CryptoError::Backend("PKCS#8 export"))?;
                    store.add_entry(
                        "key",
                        KeyStoreEntry::PrivateKeyChain(PrivateKeyChain::new("key", key, certs)),
                    );
                } else {
                    for (index, cert) in certs.into_iter().enumerate() {
                        store.add_entry(
                            &format!("cert-{index:02}"),
                            KeyStoreEntry::Certificate(cert),
                        );
                    }
                }
                let bytes = store
                    .writer(password.expose())
                    .write()
                    .map_err(|_| CryptoError::Backend("PKCS#12 export"))?;
                Ok(Secret::new(Base64::new(bytes).encode()))
            }
        }
    }
}

#[derive(Debug)]
pub struct ImportedCertificate {
    pub key: VaultKey,
    pub chain: CertificateChain,
}

fn require_mac(bytes: &[u8]) -> Option<()> {
    let ([], pfx) = parse_der_sequence(bytes).ok()? else {
        return None;
    };
    let [_, _, mac] = pfx.as_sequence().ok()?.as_slice() else {
        return None;
    };
    match mac.as_sequence().ok()?.as_slice() {
        [_, _] => Some(()), // DEFAULT 1
        [_, _, iterations] if (1..=1_000_000).contains(&iterations.as_u32().ok()?) => Some(()),
        _ => None,
    }
}

pub(crate) fn pem_blocks(bytes: &[u8], limit: usize) -> Result<Vec<pem::Pem>, KeyVaultError> {
    let mut text = std::str::from_utf8(bytes)
        .map_err(|_| invalid_chain())?
        .trim_ascii();
    let mut blocks = Vec::new();
    while !text.is_empty() {
        let (label, end) = ["CERTIFICATE", "PRIVATE KEY"]
            .into_iter()
            .find_map(|label| {
                text.strip_prefix(&format!("-----BEGIN {label}-----"))
                    .and_then(|rest| {
                        rest.starts_with(['\r', '\n'])
                            .then(|| (label, format!("-----END {label}-----")))
                    })
            })
            .ok_or_else(invalid_chain)?;
        let end_index = text.find(&end).ok_or_else(invalid_chain)? + end.len();
        if blocks.len() >= limit || text[1..end_index].contains("-----BEGIN") {
            return Err(invalid_chain());
        }
        let block = pem::parse(&text[..end_index]).map_err(|_| invalid_chain())?;
        if block.tag() != label {
            return Err(invalid_chain());
        }
        blocks.push(block);
        text = text[end_index..].trim_ascii_start();
    }
    if blocks.is_empty() {
        return Err(invalid_chain());
    }
    Ok(blocks)
}

#[cfg(test)]
mod tests {
    use super::require_mac;

    #[test]
    fn pfx_preflight_checks_mac_work_before_calling_the_codec() {
        // Only the envelope is inspected here. Authenticating and decoding the
        // contents of these sequences is the responsibility of p12-keystore.
        let mut envelope = [
            0x30, 0x10, 2, 1, 3, 0x30, 0, 0x30, 9, 0x30, 0, 4, 0, 2, 3, 0x0f, 0x42, 0x40,
        ];
        assert_eq!(require_mac(&envelope), Some(())); // 1,000,000
        envelope[17] += 1;
        assert_eq!(require_mac(&envelope), None);
        assert_eq!(require_mac(&[0x30, 5, 2, 1, 3, 0x30, 0]), None);
    }
}
