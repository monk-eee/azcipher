//! The Azure Key Vault data-plane protocol engine for Azcipher.
//!
//! [`VaultService`] turns one transport-agnostic [`VaultRequest`] into one [`VaultResponse`]:
//! Bearer challenge, host-based vault routing, `api-version` admission, optional RBAC, and
//! every secret, key, and certificate operation over a [`VaultStore`]. The thin
//! `arty` + `routerama` + `fundle` HTTP edge ([`edge`]) and the `azcipher` command line
//! ([`cli`]) wrap this crate with `azuniverse-*` TLS, identity, discovery and admin plumbing
//! ([ADR-0002], [ADR-0006]); the offline cassette replay tests drive the very same entry point
//! in-process and over loopback HTTPS.
//!
//! Time comes from one shared `azuniverse-clock` [`Clock`] ([ADR-0010]): the edge stamps each
//! request with [`VaultService::now`], and bounded maintenance passes (purge sweeps and key
//! rotation) take one sampled instant each. Opt-in fault injection ([`FaultConfig`]) answers
//! admitted data requests from `azuniverse-faults` rules without touching the store.
//!
//! Requests are handled inline. Key generation, private-key operations and certificate
//! issuance are CPU-bound, so the edge runs those requests on `arty`'s blocking pool and the
//! rest on the connection's `arty` worker.
//!
//! Payloads, including private keys, are stored unencrypted ([ADR-0004]). Request and
//! response `Debug` output never prints headers or bodies.
//!
//! [ADR-0002]: https://github.com/monk-eee/azcipher/blob/main/docs/adr.d/0002-build-on-azuniverse-foundation.md
//! [ADR-0004]: https://github.com/monk-eee/azcipher/blob/main/docs/adr.d/0004-crypto-supply-chain-and-unencrypted-local-storage.md
//! [ADR-0006]: https://github.com/monk-eee/azcipher/blob/main/docs/adr.d/0006-adopt-microsoft-oxidizer-and-arty-platform.md
//! [ADR-0010]: https://github.com/monk-eee/azcipher/blob/main/docs/adr.d/0010-seeding-fault-injection-and-sdk-matrix.md

mod auth;
mod certificates;
pub mod cli;
mod crypto_ops;
mod directory;
mod dispatch;
pub mod edge;
mod error;
#[cfg(target_os = "linux")]
mod external;
mod faults;
mod issuers;
mod keymat;
mod keys;
mod maintenance;
mod objects;
mod pending;
mod rbac;
mod request;
mod secrets;
mod seed;
mod seed_apply;
pub mod telemetry;

pub use auth::{AuthMode, AuthzMode, BEARER_CHALLENGE, CallerIdentity, KeyVaultRole, UnknownRole};
pub use azcipher_crypto::VaultSku;
pub use azuniverse_clock::{Clock, SystemClock, TestClock};
pub use azuniverse_faults::RuleSpec as FaultRule;
pub use azuniverse_seed::{ApplyError, ApplyOutcome, ApplyReport};
pub use directory::{Directory, DirectoryDenial, MemberGroups};
pub use faults::{FAULT_SERVICE, FaultConfig, FaultRuleError};
pub use maintenance::{MAX_ROTATIONS_PER_PASS, MAX_SWEEP_PURGES, RotationReport};
pub use rbac::DataAction;
pub use request::{MAX_BODY_BYTES, VaultRequest, VaultResponse};
pub use seed::{Seed, SeedCertificate, SeedKey, SeedRoleAssignment, SeedSecret, SeedVault};
pub use seed_apply::{SeedEntryError, SeedFailure};

use crate::error::Outcome;
use crate::faults::FaultInjector;
use azcipher_store::{UnixMillis, VaultStore};
use azcipher_wire::{
    AdvertisedHost, ApiVersionPolicy, KeyVaultError, VaultHost, VaultName, VaultSuffix,
};
use ohno::{AppError, IntoAppError as _};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, PoisonError, RwLock};

/// Service-wide settings chosen by the CLI (`--sku`, `--auth`, `--authz`, `--vault`,
/// `--advertise-host`, `--fault-injection`, `--fault-seed`).
#[derive(Clone, Debug)]
pub struct ServiceConfig {
    pub sku: VaultSku,
    pub auth: AuthMode,
    pub authz: AuthzMode,
    /// The vault answering on the loopback hosts.
    pub default_vault: String,
    /// Additional vaults addressed as `<name>.vault.localhost`.
    pub vaults: Vec<String>,
    /// Hosts-file mode names. One whose first label names a `--vault` addresses that vault;
    /// any other addresses the default vault.
    pub advertise_hosts: Vec<AdvertisedHost>,
    /// `--name-suffix`: every vault also answers at `<name>.vault.<suffix>`, the host SDKs
    /// use, and the challenge there names `https://vault.<suffix>` (ADR-0013).
    pub vault_suffix: VaultSuffix,
    /// Off unless `--fault-injection` is given.
    pub faults: FaultConfig,
}

impl Default for ServiceConfig {
    fn default() -> Self {
        Self {
            sku: VaultSku::Premium,
            auth: AuthMode::default(),
            authz: AuthzMode::default(),
            default_vault: "default".to_owned(),
            vaults: Vec::new(),
            advertise_hosts: Vec::new(),
            vault_suffix: VaultSuffix::default(),
            faults: FaultConfig::default(),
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
    /// `--advertise-host` names, each routed to a configured vault.
    advertised: Vec<AdvertisedHost>,
    vault_suffix: VaultSuffix,
    versions: ApiVersionPolicy,
    /// `[[rbac]]` role assignments by object id.
    assignments: RwLock<BTreeMap<String, BTreeSet<KeyVaultRole>>>,
    /// The shared platform clock requests and maintenance passes sample.
    clock: Arc<dyn Clock>,
    faults: FaultInjector,
    /// Resolves group assignments when `--directory-url` is set.
    directory: Option<Arc<dyn Directory>>,
    #[cfg(target_os = "linux")]
    external: Option<Arc<external::Signer>>,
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
            .field("advertised", &self.advertised)
            .field("vault_suffix", &self.vault_suffix)
            .field("fault_injection", &self.faults.is_enabled())
            .field("directory", &self.directory.is_some())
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
        let advertised = config
            .advertise_hosts
            .into_iter()
            .map(|host| {
                let vault = host
                    .label()
                    .parse::<VaultName>()
                    .ok()
                    .filter(|name| name != &default_vault && vaults.contains(name));
                host.with_vault(vault)
            })
            .collect();
        Ok(Self {
            store,
            sku: config.sku,
            auth: config.auth,
            authz: config.authz,
            default_vault,
            vaults,
            advertised,
            vault_suffix: config.vault_suffix,
            versions: ApiVersionPolicy::bundled()?,
            assignments: RwLock::new(BTreeMap::new()),
            clock: Arc::new(SystemClock),
            faults: FaultInjector::new(config.faults),
            directory: None,
            #[cfg(target_os = "linux")]
            external: None,
        })
    }

    /// Resolves `[[rbac]]` assignments that name groups through `directory`. Without it, an
    /// assignment matches only the caller's own object id.
    #[must_use]
    pub fn with_directory(mut self, directory: Arc<dyn Directory>) -> Self {
        self.directory = Some(directory);
        self
    }

    /// Replaces the default [`SystemClock`], for example with a shared [`TestClock`] that
    /// `--test-clock` or a test advances explicitly.
    #[must_use]
    pub fn with_clock(mut self, clock: Arc<dyn Clock>) -> Self {
        self.clock = clock;
        self
    }

    /// One sample of the shared clock, for stamping a request or a maintenance pass.
    pub fn now(&self) -> UnixMillis {
        UnixMillis::new(self.clock.now_millis())
    }

    /// The shared clock, for components (token validation, `/status`) that must agree with it.
    pub fn clock(&self) -> Arc<dyn Clock> {
        Arc::clone(&self.clock)
    }

    /// Registers a rule in one of the two ADR-0010 response profiles; rules match in FIFO
    /// order. Fails while `--fault-injection` is off.
    pub fn add_fault_rule(&self, rule: FaultRule) -> Result<u64, FaultRuleError> {
        self.faults.add(rule)
    }

    /// Removes every active rule without rewinding the selection stream.
    pub fn clear_fault_rules(&self) -> Result<(), FaultRuleError> {
        self.faults.clear()
    }

    pub fn store(&self) -> &S {
        &self.store
    }

    /// The store, for an orderly close once nothing else serves requests.
    pub fn into_store(self) -> S {
        self.store
    }

    pub fn sku(&self) -> VaultSku {
        self.sku
    }

    /// The vault a seed or request without a named host addresses.
    pub fn default_vault(&self) -> &VaultName {
        &self.default_vault
    }

    /// Every vault this service answers for, the default included.
    pub fn vaults(&self) -> impl Iterator<Item = &VaultName> {
        self.vaults.iter()
    }

    /// Adds `[[rbac]]` roles for an object id; assignments only ever grow. Returns whether any
    /// role was new.
    pub fn assign_roles(
        &self,
        object_id: &str,
        roles: impl IntoIterator<Item = KeyVaultRole>,
    ) -> Result<bool, AppError> {
        // The caller's iterator runs before the lock is taken, so nothing under it can panic
        // halfway, and a poisoned lock still guards whole assignments.
        let roles: BTreeSet<KeyVaultRole> = roles.into_iter().collect();
        let mut assignments = self
            .assignments
            .write()
            .unwrap_or_else(PoisonError::into_inner);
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

    async fn authorize(
        &self,
        caller: &CallerIdentity,
        action: DataAction,
        vault: &VaultName,
    ) -> Outcome<()> {
        if self.authz == AuthzMode::Off {
            return Ok(());
        }
        let own_id = caller.object_id.as_deref().map(str::to_ascii_lowercase);
        // Object ids, other than the caller's own, whose assignment permits the action. The
        // guard is dropped before the directory is asked.
        let candidates: BTreeSet<String> = {
            let assignments = self
                .assignments
                .read()
                .unwrap_or_else(PoisonError::into_inner);
            let assigned = own_id
                .as_ref()
                .and_then(|oid| assignments.get(oid))
                .into_iter()
                .flatten();
            if caller
                .roles
                .iter()
                .chain(assigned)
                .any(|role| role.permits(action))
            {
                return Ok(());
            }
            if self.directory.is_none() {
                BTreeSet::new()
            } else {
                assignments
                    .iter()
                    .filter(|(id, roles)| {
                        Some(*id) != own_id.as_ref()
                            && roles.iter().any(|role| role.permits(action))
                    })
                    .map(|(id, _)| id.clone())
                    .collect()
            }
        };
        let denial = match &self.directory {
            Some(directory) if !candidates.is_empty() => {
                match (caller.tenant_id.as_deref(), caller.object_id.as_deref()) {
                    (None, _) => Some(DirectoryDenial::TenantUnknown),
                    (_, None) => Some(DirectoryDenial::CallerUnknown),
                    (Some(tenant), Some(oid)) => match directory.member_groups(tenant, oid).await {
                        Ok(groups) if !groups.is_disjoint(&candidates) => return Ok(()),
                        Ok(_) => None,
                        Err(denial) => Some(denial),
                    },
                }
            }
            _ => None,
        };
        if let Some(denial) = denial {
            telemetry::record(telemetry::DirectoryDenied {
                reason: denial.decision_reason(),
            });
        }
        Err(rbac::forbidden(caller.object_id.as_deref(), action, vault, denial).into())
    }
}
