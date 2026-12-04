//! The Azure Key Vault data-plane protocol engine for Azcipher.
//!
//! [`VaultService`] turns one transport-agnostic [`VaultRequest`] into one [`VaultResponse`]:
//! Bearer challenge, host-based vault routing, `api-version` admission, optional RBAC, and
//! every secret, key, and certificate operation over a [`VaultStore`]. The thin
//! `arty` + `routerama` + `fundle` HTTP edge and the `azuniverse-*` CLI, TLS, identity, and
//! admin plumbing ([ADR-0002], [ADR-0006]) wrap this crate; the offline cassette replay tests
//! drive the very same entry point.
//!
//! Requests are handled inline. Key generation and certificate issuance are CPU-bound, so the
//! edge must run [`VaultService::handle`] on `anyspawn`'s blocking pool, not an I/O worker.
//!
//! Payloads, including private keys, are stored unencrypted ([ADR-0004]). Request and
//! response `Debug` output never prints headers or bodies.
//!
//! [ADR-0002]: https://github.com/monk-eee/azcipher/blob/main/docs/adr.d/0002-build-on-azuniverse-foundation.md
//! [ADR-0004]: https://github.com/monk-eee/azcipher/blob/main/docs/adr.d/0004-crypto-supply-chain-and-unencrypted-local-storage.md
//! [ADR-0006]: https://github.com/monk-eee/azcipher/blob/main/docs/adr.d/0006-adopt-microsoft-oxidizer-and-arty-platform.md

mod auth;
mod certificates;
mod crypto_ops;
mod dispatch;
mod error;
mod issuers;
mod keymat;
mod keys;
mod objects;
mod pending;
mod rbac;
mod request;
mod secrets;
mod seed;
mod seed_apply;

pub use auth::{AuthMode, AuthzMode, BEARER_CHALLENGE, CallerIdentity, KeyVaultRole, UnknownRole};
pub use azcipher_crypto::VaultSku;
pub use rbac::DataAction;
pub use request::{MAX_BODY_BYTES, VaultRequest, VaultResponse};
pub use seed::{
    Seed, SeedCertificate, SeedKey, SeedReport, SeedRoleAssignment, SeedSecret, SeedVault,
};

use crate::error::{Failure, Outcome};
use azcipher_store::VaultStore;
use azcipher_wire::{ApiVersionPolicy, KeyVaultError, VaultHost, VaultName};
use ohno::{AppError, IntoAppError as _, app_err};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::RwLock;

/// Service-wide settings chosen by the CLI (`--sku`, `--auth`, `--authz`, `--vault`).
#[derive(Clone, Debug)]
pub struct ServiceConfig {
    pub sku: VaultSku,
    pub auth: AuthMode,
    pub authz: AuthzMode,
    /// The vault answering on the loopback hosts.
    pub default_vault: String,
    /// Additional vaults addressed as `<name>.vault.localhost`.
    pub vaults: Vec<String>,
}

impl Default for ServiceConfig {
    fn default() -> Self {
        Self {
            sku: VaultSku::Premium,
            auth: AuthMode::default(),
            authz: AuthzMode::default(),
            default_vault: "default".to_owned(),
            vaults: Vec::new(),
        }
    }
}

/// The Key Vault engine over one store.
pub struct VaultService<S> {
    store: S,
    sku: VaultSku,
    auth: AuthMode,
    authz: AuthzMode,
    default_vault: VaultName,
    vaults: BTreeSet<VaultName>,
    versions: ApiVersionPolicy,
    /// `[[rbac]]` role assignments by object id.
    assignments: RwLock<BTreeMap<String, BTreeSet<KeyVaultRole>>>,
}

impl<S> std::fmt::Debug for VaultService<S> {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("VaultService")
            .field("sku", &self.sku)
            .field("auth", &self.auth)
            .field("authz", &self.authz)
            .field("default_vault", &self.default_vault)
            .field("vaults", &self.vaults)
            .finish_non_exhaustive()
    }
}

impl<S: VaultStore> VaultService<S> {
    pub fn new(store: S, config: ServiceConfig) -> Result<Self, AppError> {
        let default_vault: VaultName = config
            .default_vault
            .parse::<VaultName>()
            .into_app_err("invalid default vault name")?;
        let mut vaults = BTreeSet::from([default_vault.clone()]);
        for name in &config.vaults {
            vaults.insert(
                name.parse::<VaultName>()
                    .into_app_err("invalid --vault name")?,
            );
        }
        Ok(Self {
            store,
            sku: config.sku,
            auth: config.auth,
            authz: config.authz,
            default_vault,
            vaults,
            versions: ApiVersionPolicy::bundled()?,
            assignments: RwLock::new(BTreeMap::new()),
        })
    }

    pub fn store(&self) -> &S {
        &self.store
    }

    pub fn sku(&self) -> VaultSku {
        self.sku
    }

    /// The vault a seed or request without a named host addresses.
    pub fn default_vault(&self) -> &VaultName {
        &self.default_vault
    }

    /// Adds `[[rbac]]` roles for an object id; assignments only ever grow. Returns whether any
    /// role was new.
    pub fn assign_roles(
        &self,
        object_id: &str,
        roles: impl IntoIterator<Item = KeyVaultRole>,
    ) -> Result<bool, AppError> {
        let mut assignments = self
            .assignments
            .write()
            .map_err(|_| app_err!("role assignment lock poisoned"))?;
        let assigned = assignments
            .entry(object_id.to_ascii_lowercase())
            .or_default();
        let before = assigned.len();
        assigned.extend(roles);
        Ok(assigned.len() > before)
    }

    /// Answers one request. Every failure becomes a Key Vault error response.
    pub async fn handle(&self, request: VaultRequest) -> VaultResponse {
        match self.dispatch(&request).await {
            Ok(response) => response,
            Err(failure) => request::failure(&failure),
        }
    }

    /// The host clients use to reach `vault`, for identifiers built outside a request.
    pub(crate) fn host_for(&self, vault: &VaultName) -> Outcome<VaultHost> {
        if vault == &self.default_vault {
            Ok(VaultHost::parse("127.0.0.1:10020")?)
        } else {
            Ok(VaultHost::parse(&format!("{vault}.vault.localhost:10020"))?)
        }
    }

    fn vault_for(&self, host: &VaultHost, raw: &str) -> Outcome<VaultName> {
        match host.vault() {
            None => Ok(self.default_vault.clone()),
            Some(name) if self.vaults.contains(name) => Ok(name.clone()),
            // Emulator-chosen: Azure resolves vaults through DNS.
            Some(_) => Err(KeyVaultError::bad_parameter(format!(
                "The request host is not a local vault: {raw}"
            ))
            .into()),
        }
    }

    fn authorize(
        &self,
        caller: &CallerIdentity,
        action: DataAction,
        vault: &VaultName,
    ) -> Outcome<()> {
        if self.authz == AuthzMode::Off {
            return Ok(());
        }
        let assignments = self
            .assignments
            .read()
            .map_err(|_| Failure::Internal("role assignment lock poisoned"))?;
        let assigned = caller
            .object_id
            .as_ref()
            .and_then(|oid| assignments.get(&oid.to_ascii_lowercase()))
            .into_iter()
            .flatten();
        if caller
            .roles
            .iter()
            .chain(assigned)
            .any(|role| role.permits(action))
        {
            Ok(())
        } else {
            Err(rbac::forbidden(caller.object_id.as_deref(), action, vault).into())
        }
    }
}
