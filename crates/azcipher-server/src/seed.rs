//! The `azcipher.toml` seed schema ([ADR-0010]) and whole-file validation.
//!
//! The schema is closed: unknown fields are rejected at every level. Secret values stay inside
//! [`Secret`], and diagnostics name a TOML byte offset or an entry index and field, never a
//! source line or a rejected value. Loading is bounded by the platform `azuniverse-seed`
//! loader; the create-only applier lives in `seed_apply.rs`.
//!
//! [ADR-0010]: https://github.com/monk-eee/azcipher/blob/main/docs/adr.d/0010-seeding-fault-injection-and-sdk-matrix.md

use crate::auth::KeyVaultRole;
use azcipher_crypto::VaultSku;
use azcipher_wire::{
    CertificatePolicy, IssuerParameters, KeyCreateParameters, KeyCurve, KeyOperation,
    KeyProperties, KeyType, ObjectName, RsaKeySize, Secret, SecretProperties,
    SubjectAlternativeNames, Tags, VaultName, X509CertificateProperties,
};
use azuniverse_seed::{DEFAULT_MAX_SEED_FILE_BYTES, SeedError, load_seed_file, parse_seed_str};
use ohno::{AppError, app_err, bail};
use serde::Deserialize;
use std::collections::BTreeMap;
use std::path::Path;

/// Key Vault's tag limit, also enforced on requests.
const MAX_TAGS: usize = 15;

/// A parsed `azcipher.toml`.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Seed {
    pub vault: SeedVault,
    #[serde(default)]
    pub secrets: Vec<SeedSecret>,
    #[serde(default)]
    pub keys: Vec<SeedKey>,
    #[serde(default)]
    pub certificates: Vec<SeedCertificate>,
    #[serde(default)]
    pub rbac: Vec<SeedRoleAssignment>,
}

/// `[vault]`: the vault to seed and the SKU the seed was written for (default `premium`).
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SeedVault {
    pub name: String,
    pub sku: Option<String>,
}

/// `[[secrets]]`.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SeedSecret {
    pub name: String,
    pub value: Secret<String>,
    pub content_type: Option<String>,
    pub tags: Option<Tags>,
}

/// `[[keys]]`: exactly one of `size` (RSA) or `curve` (EC).
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SeedKey {
    pub name: String,
    pub kty: String,
    pub size: Option<u32>,
    pub curve: Option<String>,
    pub ops: Option<Vec<KeyOperation>>,
}

/// `[[certificates]]`: issued by `Self` with the default RSA key and PFX secret.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SeedCertificate {
    pub name: String,
    pub subject: String,
    pub san_dns: Option<Vec<String>>,
    pub validity_months: Option<u32>,
}

/// `[[rbac]]`: role names such as `Key Vault Secrets User` for one object id.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SeedRoleAssignment {
    pub oid: String,
    pub roles: Vec<String>,
}

fn is_uuid(raw: &str) -> bool {
    let groups: Vec<&str> = raw.split('-').collect();
    groups.len() == 5
        && groups
            .iter()
            .zip([8, 4, 4, 4, 12])
            .all(|(group, len)| group.len() == len && group.bytes().all(|b| b.is_ascii_hexdigit()))
}

/// Unique canonical (lowercased) names per table, as `name -> index`.
fn names<'a>(
    table: &str,
    entries: impl Iterator<Item = &'a str>,
) -> Result<BTreeMap<String, usize>, AppError> {
    let mut seen = BTreeMap::new();
    for (index, name) in entries.enumerate() {
        if name.parse::<ObjectName>().is_err() {
            bail!("[[{table}]][{index}].name: invalid object name");
        }
        if let Some(first) = seen.insert(name.to_ascii_lowercase(), index) {
            bail!("[[{table}]][{index}].name: duplicates entry {first}");
        }
    }
    Ok(seen)
}

impl Seed {
    /// Parses a seed. Errors carry only a byte offset, never source text or values.
    pub fn parse(text: &str) -> Result<Self, AppError> {
        parse_seed_str(text).map_err(seed_error)
    }

    /// Reads `--seed <path>`, refusing files over the platform's 16 MiB ceiling.
    pub fn load(path: &Path) -> Result<Self, AppError> {
        load_seed_file(path, DEFAULT_MAX_SEED_FILE_BYTES).map_err(seed_error)
    }

    pub fn sku(&self) -> Result<VaultSku, AppError> {
        match self.vault.sku.as_deref() {
            None | Some("premium") => Ok(VaultSku::Premium),
            Some("standard") => Ok(VaultSku::Standard),
            Some(_) => bail!("[vault].sku: expected standard or premium"),
        }
    }

    /// Checks the whole file, so an invalid seed is rejected before anything is written.
    pub fn validate(&self) -> Result<(), AppError> {
        if self.vault.name.parse::<VaultName>().is_err() {
            bail!("[vault].name: invalid vault name");
        }
        self.sku()?;
        let secrets = names("secrets", self.secrets.iter().map(|e| e.name.as_str()))?;
        let keys = names("keys", self.keys.iter().map(|e| e.name.as_str()))?;
        let certificates = names(
            "certificates",
            self.certificates.iter().map(|e| e.name.as_str()),
        )?;
        for (table, entries) in [("secrets", &secrets), ("keys", &keys)] {
            for (name, index) in entries {
                if let Some(certificate) = certificates.get(name) {
                    bail!(
                        "[[{table}]][{index}].name: collides with the backing object of \
                         [[certificates]][{certificate}]"
                    );
                }
            }
        }
        for (index, entry) in self.secrets.iter().enumerate() {
            if entry
                .tags
                .as_ref()
                .is_some_and(|tags| tags.len() > MAX_TAGS)
            {
                bail!("[[secrets]][{index}].tags: more than {MAX_TAGS} tags");
            }
        }
        for (index, entry) in self.keys.iter().enumerate() {
            validate_key(index, entry)?;
        }
        for (index, entry) in self.certificates.iter().enumerate() {
            if entry.subject.trim().is_empty() {
                bail!("[[certificates]][{index}].subject: empty");
            }
            if entry.validity_months == Some(0) {
                bail!("[[certificates]][{index}].validity_months: must be positive");
            }
            if entry
                .san_dns
                .iter()
                .flatten()
                .any(|dns| dns.trim().is_empty())
            {
                bail!("[[certificates]][{index}].san_dns: empty name");
            }
        }
        let mut oids = BTreeMap::new();
        for (index, entry) in self.rbac.iter().enumerate() {
            if !is_uuid(&entry.oid) {
                bail!("[[rbac]][{index}].oid: not a UUID");
            }
            if let Some(first) = oids.insert(entry.oid.to_ascii_lowercase(), index) {
                bail!("[[rbac]][{index}].oid: duplicates entry {first}");
            }
            let Ok(roles) = entry.roles() else {
                bail!("[[rbac]][{index}].roles: unknown Key Vault role");
            };
            if roles.is_empty() || roles.len() != entry.roles.len() {
                bail!("[[rbac]][{index}].roles: must be a nonempty list of unique roles");
            }
        }
        Ok(())
    }
}

fn seed_error(error: SeedError) -> AppError {
    match error {
        SeedError::Toml { offset } => app_err!("invalid azcipher.toml at byte offset {offset}"),
        other => app_err!("invalid azcipher.toml: {other}"),
    }
}

fn validate_key(index: usize, entry: &SeedKey) -> Result<(), AppError> {
    let Ok(kty) = entry.kty.parse::<KeyType>() else {
        bail!("[[keys]][{index}].kty: expected RSA, RSA-HSM, EC, or EC-HSM");
    };
    match (kty.is_rsa(), entry.size, entry.curve.as_deref()) {
        (true, Some(size), None) => {
            if RsaKeySize::new(size).is_err() {
                bail!("[[keys]][{index}].size: expected 2048, 3072, or 4096");
            }
        }
        (false, None, Some(curve)) => {
            if curve.parse::<KeyCurve>().is_err() {
                bail!("[[keys]][{index}].curve: expected P-256, P-384, P-521, or P-256K");
            }
        }
        _ => bail!("[[keys]][{index}]: RSA keys need size and EC keys need curve, not both"),
    }
    if let Some(ops) = &entry.ops {
        let allowed: &[KeyOperation] = if kty.is_rsa() {
            &[
                KeyOperation::Encrypt,
                KeyOperation::Decrypt,
                KeyOperation::Sign,
                KeyOperation::Verify,
                KeyOperation::WrapKey,
                KeyOperation::UnwrapKey,
            ]
        } else {
            &[KeyOperation::Sign, KeyOperation::Verify]
        };
        let unique = ops.iter().enumerate().all(|(i, op)| !ops[..i].contains(op));
        if !unique || ops.iter().any(|op| !allowed.contains(op)) {
            bail!("[[keys]][{index}].ops: must be unique operations valid for the key type");
        }
    }
    Ok(())
}

impl SeedRoleAssignment {
    /// The distinct parsed roles.
    pub fn roles(&self) -> Result<Vec<KeyVaultRole>, AppError> {
        let mut roles = Vec::new();
        for role in &self.roles {
            let Ok(role) = role.parse::<KeyVaultRole>() else {
                bail!("[[rbac]].roles: unknown Key Vault role");
            };
            if !roles.contains(&role) {
                roles.push(role);
            }
        }
        Ok(roles)
    }
}

pub(crate) fn key_params(entry: &SeedKey) -> KeyCreateParameters {
    KeyCreateParameters {
        kty: entry.kty.clone(),
        key_size: entry.size,
        public_exponent: None,
        key_ops: entry.ops.clone(),
        attributes: None,
        tags: None,
        crv: entry.curve.clone(),
    }
}

pub(crate) fn certificate_policy(entry: &SeedCertificate) -> CertificatePolicy {
    CertificatePolicy {
        key_props: Some(KeyProperties {
            exportable: Some(true),
            kty: Some(KeyType::Rsa),
            key_size: Some(2048),
            reuse_key: Some(false),
            crv: None,
        }),
        secret_props: Some(SecretProperties {
            content_type: Some("application/x-pkcs12".to_owned()),
        }),
        x509_props: Some(X509CertificateProperties {
            subject: Some(entry.subject.clone()),
            sans: entry
                .san_dns
                .clone()
                .map(|dns_names| SubjectAlternativeNames {
                    dns_names: Some(dns_names),
                    ..SubjectAlternativeNames::default()
                }),
            validity_months: Some(entry.validity_months.unwrap_or(12)),
            ..X509CertificateProperties::default()
        }),
        issuer: Some(IssuerParameters {
            name: Some("Self".to_owned()),
            ..IssuerParameters::default()
        }),
        ..CertificatePolicy::default()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const EXAMPLE: &str = r#"
[vault]
name = "default"
sku = "premium"

[[secrets]]
name = "db-password"
value = "local-only-not-a-real-password"
content_type = "text/plain"
tags = { env = "test" }

[[keys]]
name = "cmk"
kty = "RSA"
size = 3072
ops = ["wrapKey", "unwrapKey"]

[[certificates]]
name = "api-tls"
subject = "CN=api.local"
san_dns = ["api.local"]
validity_months = 12

[[rbac]]
oid = "00000000-0000-0000-0000-000000000001"
roles = ["Key Vault Secrets User"]
"#;

    #[test]
    fn the_specification_example_parses_validates_and_redacts_secret_values() {
        let seed = Seed::parse(EXAMPLE).unwrap();
        seed.validate().unwrap();
        assert_eq!(seed.sku().unwrap(), VaultSku::Premium);
        assert_eq!(
            seed.secrets[0].value.expose(),
            "local-only-not-a-real-password"
        );
        assert!(!format!("{seed:?}").contains("local-only-not-a-real-password"));
    }

    #[test]
    fn parse_errors_report_an_offset_never_source_text_or_values() {
        let sentinel = "synthetic-sentinel-value";
        for text in [
            format!(
                "[vault]\nname = \"default\"\n[[secrets]]\nname = \"a\"\nvalue = \"{sentinel}\"\nbogus = 1\n"
            ),
            format!("[vault]\nname = \"default\"\n[[secrets]]\nname = \"a\"\nvalue = \"{sentinel}"),
            format!(
                "[vault]\nname = \"default\"\n[[secrets]]\nname = \"a\"\nvalue = [\"{sentinel}\"]\n"
            ),
            "[[secrets]]\nname = \"a\"\nvalue = \"x\"\n".to_owned(),
        ] {
            let message = Seed::parse(&text).unwrap_err().to_string();
            assert!(message.starts_with("invalid azcipher.toml"), "{message}");
            assert!(
                !message.contains(sentinel) && !message.contains("bogus"),
                "{message}"
            );
        }
    }

    #[test]
    fn validation_rejects_every_invalid_entry_by_index_and_field() {
        let cases = [
            (
                "name = \"db-password\"",
                "name = \"bad_name!\"",
                "[[secrets]][0].name",
            ),
            (
                "[[keys]]",
                "[[secrets]]\nname = \"DB-password\"\nvalue = \"x\"\n\n[[keys]]",
                "[[secrets]][1].name",
            ),
            ("name = \"cmk\"", "name = \"api-tls\"", "[[keys]][0].name"),
            ("size = 3072", "size = 1024", "[[keys]][0].size"),
            (
                "size = 3072",
                "size = 3072\ncurve = \"P-256\"",
                "[[keys]][0]",
            ),
            ("kty = \"RSA\"", "kty = \"oct\"", "[[keys]][0].kty"),
            (
                "[\"wrapKey\", \"unwrapKey\"]",
                "[\"wrapKey\", \"wrapKey\"]",
                "[[keys]][0].ops",
            ),
            (
                "subject = \"CN=api.local\"",
                "subject = \" \"",
                "[[certificates]][0].subject",
            ),
            (
                "validity_months = 12",
                "validity_months = 0",
                "[[certificates]][0].validity_months",
            ),
            (
                "Key Vault Secrets User\"]",
                "Key Vault Reader\"]",
                "[[rbac]][0].roles",
            ),
            (
                "roles = [\"Key Vault Secrets User\"]",
                "roles = []",
                "[[rbac]][0].roles",
            ),
            (
                "oid = \"00000000-0000-0000-0000-000000000001\"",
                "oid = \"me\"",
                "[[rbac]][0].oid",
            ),
            ("name = \"default\"", "name = \"x\"", "[vault].name"),
            ("sku = \"premium\"", "sku = \"gold\"", "[vault].sku"),
        ];
        for (from, to, field) in cases {
            let text = EXAMPLE.replace(from, to);
            let message = Seed::parse(&text)
                .unwrap()
                .validate()
                .unwrap_err()
                .to_string();
            assert!(message.starts_with(field), "{to}: {message}");
        }
        let ec_ops = EXAMPLE
            .replace("size = 3072", "kty2")
            .replace("kty = \"RSA\"\nkty2", "kty = \"EC\"\ncurve = \"P-256\"");
        let message = Seed::parse(&ec_ops)
            .unwrap()
            .validate()
            .unwrap_err()
            .to_string();
        assert!(message.starts_with("[[keys]][0].ops"), "{message}");
    }
}
