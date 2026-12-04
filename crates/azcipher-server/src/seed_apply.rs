//! The create-only seed applier ([ADR-0010]).
//!
//! The whole seed is validated, every target name is looked up, and every entry to create is
//! checked against this vault's SKU and the certificate policy rules before anything is
//! written. An entry that already exists is `Unchanged` before any material is generated,
//! even if the file now differs; operator changes are never overwritten. Tombstoned, pending,
//! and certificate-owned names are rejected rather than recovered or adopted. On a store or
//! issuance failure the applier stops at that entry and reports what it completed; each
//! certificate family commits as a unit.
//!
//! [ADR-0010]: https://github.com/monk-eee/azcipher/blob/main/docs/adr.d/0010-seeding-fault-injection-and-sdk-matrix.md

use crate::VaultService;
use crate::auth::AuthzMode;
use crate::dispatch::Call;
use crate::error::{Failure, Outcome, run};
use crate::request::is_not_found;
use crate::seed::{Seed, SeedReport, certificate_policy, key_params};
use azcipher_cert::PreparedPolicy;
use azcipher_store::{UnixMillis, VaultStore};
use azcipher_wire::{
    CertificateCreateParameters, Domain, ObjectKind, ObjectName, SecretSetParameters, VaultName,
};
use ohno::{AppError, app_err, bail};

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

    /// Applies `seed` to its vault at `now`, bypassing authentication and RBAC.
    pub async fn apply_seed(&self, seed: &Seed, now: UnixMillis) -> Result<SeedReport, AppError> {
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

        let mut report = SeedReport::default();
        let failed = |at: String, report: SeedReport| {
            move |failure: Failure| {
                app_err!(
                    "{at}: {failure} (completed before failure: created {}, unchanged {}, \
                     skipped {})",
                    report.created,
                    report.unchanged,
                    report.skipped
                )
            }
        };
        for (index, (entry, (name, plan))) in seed.secrets.iter().zip(&secrets).enumerate() {
            if *plan == Plan::Unchanged {
                report.unchanged += 1;
                continue;
            }
            let params = SecretSetParameters {
                value: entry.value.clone(),
                content_type: entry.content_type.clone(),
                attributes: None,
                tags: entry.tags.clone(),
            };
            self.set_secret(&call, name, params)
                .await
                .map_err(failed(format!("[[secrets]][{index}]"), report))?;
            report.created += 1;
        }
        for (index, (entry, (name, plan))) in seed.keys.iter().zip(&keys).enumerate() {
            if *plan == Plan::Unchanged {
                report.unchanged += 1;
                continue;
            }
            self.create_key(&call, name, &key_params(entry))
                .await
                .map_err(failed(format!("[[keys]][{index}]"), report))?;
            report.created += 1;
        }
        for (index, (entry, (name, plan))) in
            seed.certificates.iter().zip(&certificates).enumerate()
        {
            if *plan == Plan::Unchanged {
                report.unchanged += 1;
                continue;
            }
            let params = CertificateCreateParameters {
                policy: Some(certificate_policy(entry)),
                attributes: None,
                tags: None,
            };
            self.create_certificate(&call, name, params)
                .await
                .map_err(failed(format!("[[certificates]][{index}]"), report))?;
            report.created += 1;
        }
        for entry in &seed.rbac {
            if self.authz == AuthzMode::Off {
                report.skipped += 1;
            } else if self.assign_roles(&entry.oid, entry.roles()?)? {
                report.created += 1;
            } else {
                report.unchanged += 1;
            }
        }
        Ok(report)
    }
}

fn parse_name(at: &str, raw: &str) -> Result<ObjectName, AppError> {
    raw.parse()
        .map_err(|_| app_err!("{at}.name: invalid object name"))
}
