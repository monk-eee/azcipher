//! Dedicated signing-only vault. No operation falls through to the emulator store.

use crate::dispatch::{Call, CryptoOp, Route};
use crate::edge::signing::Socket;
use crate::error::{Failure, Outcome};
use crate::request::{self, VaultResponse};
use crate::{CallerIdentity, KeyVaultRole};
use aws_lc_rs::digest::{SHA256, digest};
use aws_lc_rs::rsa::PublicKey;
use azcipher_crypto::verify_rsa_digest;
use azcipher_wire::{
    AdvertisedHost, Attributes, Base64Url, ErrorCode, JsonWebKey, KeyBundle, KeyOperation,
    KeyOperationResult, KeySignParameters, KeyType, KeyVaultError, ObjectKind, ObjectName,
    ObjectVersion, Secret, SignatureAlgorithm, VaultHost, VaultSuffix,
};
use ohno::{AppError, IntoAppError as _, app_err};
use serde::Deserialize;
use std::io::Read as _;
use std::path::{Path, PathBuf};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Descriptor {
    authority: String,
    name: String,
    caller_oid: String,
    socket: PathBuf,
    public_der: Base64Url,
}

pub(crate) struct Signer {
    authority: String,
    name: ObjectName,
    version: ObjectVersion,
    caller_oid: String,
    socket: Socket,
    key: PublicKey,
}

impl Signer {
    /// Loads the descriptor. Its authority must address the default vault: a loopback
    /// address, an `--advertise-host`, or `<default_vault>.vault.<suffix>`, which SDKs call
    /// with challenge verification on (ADR-0013).
    pub(crate) fn load(
        path: &Path,
        advertised: &[AdvertisedHost],
        suffix: &VaultSuffix,
        default_vault: &str,
    ) -> Result<Self, AppError> {
        let mut bytes = Vec::new();
        std::fs::File::open(path)
            .and_then(|file| file.take(4097).read_to_end(&mut bytes))
            .into_app_err("cannot read external signer descriptor")?;
        if bytes.len() > 4096 {
            return Err(app_err!("external signer descriptor exceeds 4 KiB"));
        }
        let config: Descriptor = serde_json::from_slice(&bytes)
            .map_err(|_| app_err!("invalid external signer descriptor"))?;
        let host = VaultHost::resolve_with(&config.authority, advertised, Some(suffix))
            .map_err(|_| app_err!("invalid external signer authority"))?;
        if host
            .vault()
            .is_some_and(|vault| vault.as_str() != default_vault)
            || !config.socket.is_absolute()
            || config.caller_oid.trim().is_empty()
        {
            return Err(app_err!(
                "expected default vault authority, absolute socket path and caller_oid"
            ));
        }
        let key = PublicKey::from_der(config.public_der.as_bytes())
            .map_err(|_| app_err!("invalid external RSA public key"))?;
        let modulus = key.modulus().big_endian_without_leading_zero();
        if !matches!(modulus.len(), 256 | 384 | 512) || modulus[0] < 128 {
            return Err(app_err!("expected RSA-2048, RSA-3072 or RSA-4096"));
        }
        let fingerprint = digest(&SHA256, key.as_ref());
        let version = fingerprint.as_ref()[..16]
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>();
        Ok(Self {
            authority: host.authority().to_owned(),
            name: config
                .name
                .parse()
                .map_err(|_| app_err!("invalid external key name"))?,
            version: version
                .parse()
                .map_err(|_| app_err!("invalid external key version"))?,
            caller_oid: config.caller_oid,
            socket: Socket::new(config.socket),
            key,
        })
    }

    pub(crate) async fn execute(
        &self,
        call: &Call,
        caller: &CallerIdentity,
        route: Route,
        body: &[u8],
    ) -> Outcome<VaultResponse> {
        let denied = || KeyVaultError::new(ErrorCode::Forbidden, "External signer access denied.");
        if call.host.authority() != self.authority
            || caller.object_id.as_deref() != Some(self.caller_oid.as_str())
            || !caller.roles.contains(&KeyVaultRole::CryptoUser)
        {
            return Err(denied().into());
        }
        let (name, version, sign) = match route {
            Route::Get(ObjectKind::Key, name, version) => (name, version, false),
            Route::Crypto(name, Some(version), CryptoOp::Sign) => (name, Some(version), true),
            _ => return Err(denied().into()),
        };
        if !name.as_str().eq_ignore_ascii_case(self.name.as_str())
            || version.is_some_and(|v| v != self.version)
        {
            return Err(KeyVaultError::not_found(ObjectKind::Key, name.as_str()).into());
        }
        let kid = format!("{}/{}", call.url("keys", self.name.as_str()), self.version);
        let n = self.key.modulus().big_endian_without_leading_zero();
        if !sign {
            let e = self.key.exponent().big_endian_without_leading_zero();
            return request::json(
                200,
                &KeyBundle {
                    key: JsonWebKey {
                        kid: Some(kid),
                        kty: KeyType::Rsa,
                        key_ops: Some(vec![KeyOperation::Sign]),
                        n: Some(Base64Url::new(n.to_vec())),
                        e: Some(Base64Url::new(e.to_vec())),
                        crv: None,
                        x: None,
                        y: None,
                        d: None,
                        dp: None,
                        dq: None,
                        qi: None,
                        p: None,
                        q: None,
                    },
                    attributes: Attributes {
                        enabled: Some(true),
                        exportable: Some(false),
                        ..Attributes::default()
                    },
                    tags: None,
                    managed: None,
                },
            );
        }
        let params: KeySignParameters = request::body(body)?;
        if params.alg != "RS256" || params.value.as_bytes().len() != 32 {
            return Err(KeyVaultError::bad_parameter("Expected a 32-byte RS256 digest.").into());
        }
        let hash = params.value.as_bytes();
        let signature = self.socket.sign(hash, n.len()).await?;
        if !verify_rsa_digest(&self.key, SignatureAlgorithm::RS256, hash, &signature)
            .map_err(|_| Failure::Internal("external signature verification failed"))?
        {
            return Err(Failure::Internal("invalid external signature"));
        }
        request::json(
            200,
            &KeyOperationResult {
                kid,
                value: Secret::new(Base64Url::new(signature)),
            },
        )
    }
}
