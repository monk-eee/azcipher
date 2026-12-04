use crate::{
    CertificateChain, CertificateFormat, CertificateIssuer, PreparedPolicy, signer::Signer,
};
use azcipher_crypto::{CryptoError, VaultKey, VaultSku, default_key_ops, sha1_thumbprint};
use azcipher_wire::{
    Attributes, Base64, Base64Url, CertificateBundle, CertificateOperation,
    CertificateOperationStatus as Status, CertificatePolicy, ErrorCode, KeyBundle, KeyVaultError,
    ObjectName, ObjectVersion, PendingReference, Secret, SecretBundle, VaultHost,
};

/// Material to publish together, never as independent writes.
#[derive(Debug)]
pub struct ManagedFamily {
    pub certificate: CertificateBundle,
    pub key: KeyBundle,
    pub secret: SecretBundle,
}

/// Computed locally. The store must recheck request identity and cancellation at commit.
#[derive(Debug)]
pub struct CertificateRequest {
    initial: CertificateOperation,
    key: VaultKey,
    target: String,
    kid: String,
    sid: String,
    version: ObjectVersion,
    policy: CertificatePolicy,
    format: CertificateFormat,
    exportable: bool,
    issued: Option<ManagedFamily>,
}

impl CertificateRequest {
    pub fn create(
        host: &VaultHost,
        name: &ObjectName,
        version: ObjectVersion,
        request_id: String,
        policy: CertificatePolicy,
        now: i64,
        sku: VaultSku,
    ) -> Result<Self, CryptoError> {
        let prepared = PreparedPolicy::new(&policy, now, sku)?;
        let signer = Signer::new(&prepared.key)?;
        let csr = prepared
            .parameters
            .serialize_request(&signer)
            .map_err(|_| CryptoError::Backend("PKCS#10 signing"))?;
        let chain = if prepared.issuer == CertificateIssuer::SelfSigned {
            let cert = prepared
                .parameters
                .self_signed(&signer)
                .map_err(|_| CryptoError::Backend("X.509 signing"))?;
            Some(CertificateChain::new(vec![cert.der().to_vec()])?)
        } else {
            None
        };
        let base = host.base_url();
        let target = format!("{base}/certificates/{name}");
        let initial = CertificateOperation {
            id: format!("{target}/pending"),
            issuer: policy.issuer.clone().unwrap_or_default(),
            csr: Some(Base64::new(csr.der().to_vec())),
            cancellation_requested: false,
            status: Status::InProgress,
            status_details: Some("Pending certificate created.".into()),
            target: None,
            request_id: Some(request_id),
        };
        let mut request = Self {
            initial,
            key: prepared.key,
            kid: format!("{base}/keys/{name}/{version}"),
            sid: format!("{base}/secrets/{name}/{version}"),
            target,
            version,
            policy,
            format: prepared.format,
            exportable: prepared.exportable,
            issued: None,
        };
        if let Some(chain) = chain {
            request.complete(chain, now)?;
        }
        Ok(request)
    }

    /// Create returns this snapshot even if self-signing has already finished.
    pub fn initial(&self) -> &CertificateOperation {
        &self.initial
    }

    pub fn operation(&self) -> CertificateOperation {
        let mut op = self.initial.clone();
        if self.issued.is_some() {
            op.status = Status::Completed;
            op.status_details = None;
            op.target = Some(self.target.clone());
        }
        op
    }

    pub fn issued(&self) -> Option<&ManagedFamily> {
        self.issued.as_ref()
    }

    pub fn key_material(&self) -> &VaultKey {
        &self.key
    }

    pub fn merge(&mut self, x5c: &[String], now: i64) -> Result<&ManagedFamily, CryptoError> {
        if self.issued.is_some() {
            return Err(KeyVaultError::new(
                ErrorCode::Conflict,
                "A pending object is already complete.",
            )
            .into());
        }
        let csr = self
            .initial
            .csr
            .as_ref()
            .ok_or(CryptoError::Backend("missing pending CSR"))?;
        self.complete(CertificateChain::from_merge(x5c, csr.as_bytes())?, now)
    }

    fn complete(
        &mut self,
        chain: CertificateChain,
        now: i64,
    ) -> Result<&ManagedFamily, CryptoError> {
        let der = chain
            .certificates()
            .first()
            .ok_or(CryptoError::Backend("missing leaf"))?;
        let value = self.format.export(
            &chain,
            &self.key,
            self.exportable,
            &Secret::new(String::new()),
        )?;
        let (nbf, exp) = chain.validity();
        let attributes = Attributes {
            nbf: Some(nbf),
            exp: Some(exp),
            enabled: Some(true),
            created: Some(now),
            updated: Some(now),
            ..Attributes::default()
        };
        let certificate = CertificateBundle {
            id: format!("{}/{}", self.target, self.version),
            kid: Some(self.kid.clone()),
            sid: Some(self.sid.clone()),
            x5t: Some(Base64Url::new(sha1_thumbprint(der).to_vec())),
            cer: Some(Base64Url::new(der.clone())),
            policy: Some(self.policy.clone()),
            attributes: attributes.clone(),
            tags: None,
            content_type: None,
            pending: Some(PendingReference {
                id: self.initial.id.clone(),
            }),
        };
        let key = KeyBundle {
            key: self
                .key
                .public_jwk(self.kid.clone(), default_key_ops(self.key.key_type())),
            attributes: attributes.clone(),
            managed: Some(true),
            tags: None,
        };
        let secret = SecretBundle {
            id: self.sid.clone(),
            value: Some(value),
            attributes,
            kid: Some(self.kid.clone()),
            content_type: Some(self.format.content_type().into()),
            managed: Some(true),
            tags: None,
        };
        Ok(self.issued.insert(ManagedFamily {
            certificate,
            key,
            secret,
        }))
    }
}
