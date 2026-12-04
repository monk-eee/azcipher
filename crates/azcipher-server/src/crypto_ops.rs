//! `sign`, `verify`, `encrypt`, `decrypt`, `wrapkey`, and `unwrapkey`.
//!
//! Each operation loads the addressed version, enforces `enabled`, `nbf`, `exp`, and `key_ops`
//! at the request's sampled time, then runs on the reloaded material. `kid` in results and in
//! algorithm-incompatibility messages is the versioned identifier for the called host.

use crate::VaultService;
use crate::dispatch::{Call, CryptoOp};
use crate::error::{Failure, Outcome, run};
use crate::keymat;
use crate::request::{self, VaultResponse};
use azcipher_crypto::{VaultKey, authorize};
use azcipher_store::{Payload, VaultStore};
use azcipher_wire::{
    KeyOperationParameters, KeyOperationResult, KeySignParameters, KeyVerifyParameters,
    KeyVerifyResult, ObjectKind, ObjectName, ObjectVersion, Secret,
};

impl<S: VaultStore> VaultService<S> {
    async fn authorized_key(
        &self,
        call: &Call,
        name: &ObjectName,
        version: Option<&ObjectVersion>,
        op: CryptoOp,
    ) -> Outcome<(String, VaultKey)> {
        let view = run(self
            .store
            .get(&call.vault, ObjectKind::Key, name, version, call.now)
            .await)?;
        let Payload::Key(jwk) = &view.record.payload else {
            return Err(Failure::Internal("key version without key material"));
        };
        authorize(
            &view.attributes(),
            &keymat::key_ops(jwk),
            op.operation(),
            call.now_seconds(),
        )?;
        Ok((view.id(&call.host, true), keymat::load(jwk)?))
    }

    pub(crate) async fn crypto(
        &self,
        call: &Call,
        name: &ObjectName,
        version: Option<&ObjectVersion>,
        op: CryptoOp,
        body: &[u8],
    ) -> Outcome<VaultResponse> {
        match op {
            CryptoOp::Sign => {
                let params: KeySignParameters = request::body(body)?;
                let (kid, key) = self.authorized_key(call, name, version, op).await?;
                let value = Secret::new(key.sign(&kid, &params)?);
                request::json(200, &KeyOperationResult { kid, value })
            }
            CryptoOp::Verify => {
                let params: KeyVerifyParameters = request::body(body)?;
                let (kid, key) = self.authorized_key(call, name, version, op).await?;
                let value = key.verify(&kid, &params)?;
                request::json(200, &KeyVerifyResult { value })
            }
            CryptoOp::Encrypt | CryptoOp::Decrypt | CryptoOp::WrapKey | CryptoOp::UnwrapKey => {
                let params: KeyOperationParameters = request::body(body)?;
                let (kid, key) = self.authorized_key(call, name, version, op).await?;
                let value = match op {
                    CryptoOp::Encrypt => Secret::new(key.encrypt(&params)?),
                    CryptoOp::WrapKey => Secret::new(key.wrap_key(&params)?),
                    CryptoOp::Decrypt => key.decrypt(&params)?,
                    _ => key.unwrap_key(&params)?,
                };
                request::json(200, &KeyOperationResult { kid, value })
            }
        }
    }
}
