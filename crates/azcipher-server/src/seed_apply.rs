//! The create-only seed applier ([ADR-0010]).
//!
//! The whole seed is validated, every target name is looked up, and every entry to create is
//! checked against this vault's SKU and the certificate policy rules before anything is
//! written. An entry that already exists is `Unchanged` before any material is generated,
//! even if the file now differs; operator changes are never overwritten. Tombstoned, pending,
//! and certificate-owned names are rejected rather than recovered or adopted. The planned
//! entries then run through the platform `azuniverse-seed` [`apply_all`] with a product
//! [`SeedApplier`]: on a store or issuance failure it stops at that entry and reports its index
//! and what it completed; each certificate family commits as a unit.
//!
//! [ADR-0010]: https://github.com/monk-eee/azcipher/blob/main/docs/adr.d/0010-seeding-fault-injection-and-sdk-matrix.md

use crate::VaultService;
use crate::auth::{AuthzMode, KeyVaultRole};
use crate::dispatch::Call;
use crate::error::{Failure, Outcome, run};
use crate::request::is_not_found;
use crate::seed::{Seed, certificate_policy, key_params};
use azcipher_cert::PreparedPolicy;
use azcipher_store::{UnixMillis, VaultStore};
use azcipher_wire::{
    CertificateCreateParameters, Domain, KeyCreateParameters, ObjectKind, ObjectName,
    SecretSetParameters, VaultName,
};
use azuniverse_seed::{ApplyError, ApplyOutcome, ApplyReport, SeedApplier, apply_all};
use ohno::{AppError, app_err, bail};
use std::fmt;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Plan {
    Create,
    Unchanged,
}

impl<S: VaultStore> VaultService<S> {
    async fn exists(
        &self,
        call: &Call,
        kind: ObjectKind,
        name: &ObjectName,
    ) -> Outcome<Option<bool>> {
        match run(self
            .store
            .get(&call.vault, kind, name, None, call.now)
            .await)
        {
            Ok(view) => Ok(Some(view.record.managed)),
            Err(failure) if is_not_found(&failure) => Ok(None),
            Err(failure) => Err(failure),
        }
    }

    async fn deleted(&self, call: &Call, kind: ObjectKind, name: &ObjectName) -> Outcome<bool> {
        match run(self
            .store
            .get_deleted(&call.vault, kind, name, call.now)
            .await)
        {
            Ok(_) => Ok(true),
            Err(failure) if is_not_found(&failure) => Ok(false),
            Err(failure) => Err(failure),
        }
    }

    async fn pending(&self, call: &Call, name: &ObjectName) -> Outcome<bool> {
        match run(self.store.get_pending(&call.vault, name, call.now).await) {
            Ok(_) => Ok(true),
            Err(failure) if is_not_found(&failure) => Ok(false),
            Err(failure) => Err(failure),
        }
    }

    /// A secret or key entry: absent names are created; certificate-owned ones are refused.
    async fn plan_object(
        &self,
        call: &Call,
        kind: ObjectKind,
        name: &ObjectName,
    ) -> Outcome<Result<Plan, &'static str>> {
        Ok(match self.exists(call, kind, name).await? {
            Some(true) => Err("name is owned by a certificate"),
            Some(false) => Ok(Plan::Unchanged),
            None if self.deleted(call, kind, name).await?
                || self.deleted(call, ObjectKind::Certificate, name).await? =>
            {
                Err("name is deleted but recoverable")
            }
            None => Ok(Plan::Create),
        })
    }

    async fn plan_certificate(
        &self,
        call: &Call,
        name: &ObjectName,
    ) -> Outcome<Result<Plan, &'static str>> {
        if self
            .exists(call, ObjectKind::Certificate, name)
            .await?
            .is_some()
        {
            return Ok(Ok(Plan::Unchanged));
        }
        Ok(
            if self.deleted(call, ObjectKind::Certificate, name).await? {
                Err("name is deleted but recoverable")
            } else if self.pending(call, name).await? {
                Err("name has a pending certificate operation")
            } else if self.exists(call, ObjectKind::Key, name).await?.is_some()
                || self.exists(call, ObjectKind::Secret, name).await?.is_some()
            {
                Err("name is used by an existing key or secret")
            } else {
                Ok(Plan::Create)
            },
        )
    }

    /// Validates the whole seed and plans every entry; nothing is written.
    async fn plan_seed(
        &self,
        seed: &Seed,
        now: UnixMillis,
    ) -> Result<(Call, Vec<SeedEntry>), AppError> {
        seed.validate()?;
        if seed.sku()? != self.sku {
            bail!("[vault].sku: does not match the configured vault SKU");
        }
        let vault: VaultName = seed
            .vault
            .name
            .parse()
            .map_err(|_| app_err!("[vault].name: invalid vault name"))?;
        if !self.vaults.contains(&vault) {
            bail!("[vault].name: vault is not configured");
        }
        let call = Call {
            host: self
                .host_for(&vault)
                .map_err(|failure| app_err!("[vault].name: {failure}"))?,
            vault,
            api: self
                .versions
                .target(Domain::Secrets)
                .cloned()
                .ok_or_else(|| app_err!("no target api-version"))?,
            now,
        };
        let store_failure = |at: String| move |failure: Failure| app_err!("{at}: {failure}");

        // Look up every name and check every entry to create; nothing is written yet.
        let mut secrets = Vec::new();
        for (index, entry) in seed.secrets.iter().enumerate() {
            let at = format!("[[secrets]][{index}]");
            let name = parse_name(&at, &entry.name)?;
            let plan = self
                .plan_object(&call, ObjectKind::Secret, &name)
                .await
                .map_err(store_failure(at.clone()))?
                .map_err(|reason| app_err!("{at}.name: {reason}"))?;
            secrets.push((name, plan));
        }
        let mut keys = Vec::new();
        for (index, entry) in seed.keys.iter().enumerate() {
            let at = format!("[[keys]][{index}]");
            let name = parse_name(&at, &entry.name)?;
            let plan = self
                .plan_object(&call, ObjectKind::Key, &name)
                .await
                .map_err(store_failure(at.clone()))?
                .map_err(|reason| app_err!("{at}.name: {reason}"))?;
            if plan == Plan::Create {
                let kty = key_params(entry)
                    .key_type()
                    .map_err(|_| app_err!("{at}.kty: unsupported key type"))?;
                if self.sku.admit(kty).is_err() {
                    bail!("{at}.kty: not allowed on this vault SKU");
                }
            }
            keys.push((name, plan));
        }
        let mut certificates = Vec::new();
        for (index, entry) in seed.certificates.iter().enumerate() {
            let at = format!("[[certificates]][{index}]");
            let name = parse_name(&at, &entry.name)?;
            let plan = self
                .plan_certificate(&call, &name)
                .await
                .map_err(store_failure(at.clone()))?
                .map_err(|reason| app_err!("{at}.name: {reason}"))?;
            if plan == Plan::Create {
                // Subject, SAN, and validity rules live in `azcipher-cert`; this prepares a
                // throwaway key so a later entry cannot fail after earlier ones committed.
                PreparedPolicy::new(&certificate_policy(entry), now.unix_seconds(), self.sku)
                    .map_err(|error| app_err!("{at}: {error}"))?;
            }
            certificates.push((name, plan));
        }

        let mut entries = Vec::new();
        for (index, (entry, (name, plan))) in seed.secrets.iter().zip(secrets).enumerate() {
            let op = match plan {
                Plan::Unchanged => Op::Unchanged,
                Plan::Create => Op::Secret(
                    name,
                    SecretSetParameters {
                        value: entry.value.clone(),
                        content_type: entry.content_type.clone(),
                        attributes: None,
                        tags: entry.tags.clone(),
                    },
                ),
            };
            entries.push(SeedEntry::new(format!("[[secrets]][{index}]"), op));
        }
        for (index, (entry, (name, plan))) in seed.keys.iter().zip(keys).enumerate() {
            let op = match plan {
                Plan::Unchanged => Op::Unchanged,
                Plan::Create => Op::Key(name, key_params(entry)),
            };
            entries.push(SeedEntry::new(format!("[[keys]][{index}]"), op));
        }
        for (index, (entry, (name, plan))) in seed.certificates.iter().zip(certificates).enumerate()
        {
            let op = match plan {
                Plan::Unchanged => Op::Unchanged,
                Plan::Create => Op::Certificate(
                    name,
                    Box::new(CertificateCreateParameters {
                        policy: Some(certificate_policy(entry)),
                        attributes: None,
                        tags: None,
                    }),
                ),
            };
            entries.push(SeedEntry::new(format!("[[certificates]][{index}]"), op));
        }
        for (index, entry) in seed.rbac.iter().enumerate() {
            let op = if self.authz == AuthzMode::Off {
                Op::Skipped
            } else {
                Op::Rbac(entry.oid.clone(), entry.roles()?)
            };
            entries.push(SeedEntry::new(format!("[[rbac]][{index}]"), op));
        }
        Ok((call, entries))
    }

    /// Validates and plans the whole seed, then applies it at `now` in table order through the
    /// platform [`apply_all`], bypassing authentication and RBAC. Call it once, before
    /// readiness, with exclusive access to the store.
    ///
    /// # Errors
    ///
    /// [`SeedFailure::Invalid`] when the file or its targets are rejected (nothing is
    /// written); [`SeedFailure::Apply`] with the failing index and the counts completed
    /// before it when a store or issuance step fails.
    pub async fn apply_seed(
        &self,
        seed: &Seed,
        now: UnixMillis,
    ) -> Result<ApplyReport, SeedFailure> {
        let (call, entries) = self
            .plan_seed(seed, now)
            .await
            .map_err(SeedFailure::Invalid)?;
        let mut applier = SeedRun {
            service: self,
            call,
        };
        apply_all(&mut applier, &entries)
            .await
            .map_err(SeedFailure::Apply)
    }
}

/// One planned write; `Unchanged` entries were found live and generate no material.
enum Op {
    Unchanged,
    Skipped,
    Secret(ObjectName, SecretSetParameters),
    Key(ObjectName, KeyCreateParameters),
    Certificate(ObjectName, Box<CertificateCreateParameters>),
    Rbac(String, Vec<KeyVaultRole>),
}

/// A validated, planned seed entry and the table location its diagnostics name.
pub(crate) struct SeedEntry {
    at: String,
    op: Op,
}

impl SeedEntry {
    fn new(at: String, op: Op) -> Self {
        Self { at, op }
    }
}

/// Why one entry failed: its table location and a typed cause, never a value.
#[derive(Debug)]
pub struct SeedEntryError {
    pub at: String,
    pub cause: String,
}

impl fmt::Display for SeedEntryError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{}: {}", self.at, self.cause)
    }
}

impl std::error::Error for SeedEntryError {}

/// A seed that was rejected before writing, or stopped at its first failing entry.
#[derive(Debug)]
pub enum SeedFailure {
    Invalid(AppError),
    Apply(ApplyError<SeedEntryError>),
}

impl fmt::Display for SeedFailure {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Invalid(error) => error.fmt(formatter),
            Self::Apply(error) => {
                let done = error.completed;
                write!(
                    formatter,
                    "{} (seed entry {}; completed before failure: created {}, unchanged {}, \
                     skipped {})",
                    error.source, error.index, done.created, done.unchanged, done.skipped
                )
            }
        }
    }
}

impl std::error::Error for SeedFailure {}

struct SeedRun<'a, S> {
    service: &'a VaultService<S>,
    call: Call,
}

impl<S: VaultStore> SeedApplier for SeedRun<'_, S> {
    type Entry = SeedEntry;
    type Error = SeedEntryError;

    async fn apply(&mut self, entry: &SeedEntry) -> Result<ApplyOutcome, SeedEntryError> {
        let failed = |cause: String| SeedEntryError {
            at: entry.at.clone(),
            cause,
        };
        let (service, call) = (self.service, &self.call);
        let written = match &entry.op {
            Op::Unchanged => return Ok(ApplyOutcome::Unchanged),
            Op::Skipped => return Ok(ApplyOutcome::Skipped),
            Op::Secret(name, params) => service
                .set_secret(call, name, params.clone())
                .await
                .map(drop),
            Op::Key(name, params) => service.create_key(call, name, params).await.map(drop),
            Op::Certificate(name, params) => service
                .create_certificate(call, name, CertificateCreateParameters::clone(params))
                .await
                .map(drop),
            Op::Rbac(oid, roles) => {
                return match service.assign_roles(oid, roles.iter().copied()) {
                    Ok(true) => Ok(ApplyOutcome::Created),
                    Ok(false) => Ok(ApplyOutcome::Unchanged),
                    Err(error) => Err(failed(error.to_string())),
                };
            }
        };
        written.map_err(|failure| failed(failure.to_string()))?;
        Ok(ApplyOutcome::Created)
    }
}

fn parse_name(at: &str, raw: &str) -> Result<ObjectName, AppError> {
    raw.parse()
        .map_err(|_| app_err!("{at}.name: invalid object name"))
}
