//! Data-driven `api-version` admission from `specs/versions.json`.

use crate::error::KeyVaultError;
use ohno::{AppError, IntoAppError as _, bail};
use serde::Deserialize;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

// A packaged copy of the repository-root `specs/versions.json`; `scripts/audit-docs.py` keeps
// them byte-identical so `cargo package` never reaches outside the crate.
const BUNDLED: &str = include_str!("../specs/versions.json");
const SCHEMA_VERSION: u32 = 1;

/// A Key Vault data-plane service family with its own accepted version list.
#[derive(Clone, Copy, Debug, Deserialize, Eq, Hash, Ord, PartialEq, PartialOrd)]
#[serde(rename_all = "lowercase")]
pub enum Domain {
    Secrets,
    Keys,
    Certificates,
}

impl Domain {
    pub const ALL: [Self; 3] = [Self::Secrets, Self::Keys, Self::Certificates];
}

/// An `api-version` admitted by [`ApiVersionPolicy::admit`].
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub struct ApiVersion(String);

impl ApiVersion {
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for ApiVersion {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

#[derive(Deserialize)]
struct Manifest {
    schema_version: u32,
    target: String,
    accepted: Vec<String>,
    domains: BTreeMap<Domain, DomainManifest>,
}

#[derive(Deserialize)]
struct DomainManifest {
    target: String,
    accepted: Vec<String>,
}

#[derive(Clone, Debug)]
struct DomainPolicy {
    target: ApiVersion,
    accepted: BTreeSet<String>,
}

/// Which `api-version` values each domain accepts, and the version named in rejections.
#[derive(Clone, Debug)]
pub struct ApiVersionPolicy {
    domains: BTreeMap<Domain, DomainPolicy>,
    advertised: String,
}

impl ApiVersionPolicy {
    /// The policy compiled from the repository's `specs/versions.json`.
    pub fn bundled() -> Result<Self, AppError> {
        Self::from_json(BUNDLED).into_app_err("specs/versions.json")
    }

    pub fn from_json(text: &str) -> Result<Self, AppError> {
        let manifest: Manifest =
            serde_json::from_str(text).into_app_err("invalid api-version manifest")?;
        if manifest.schema_version != SCHEMA_VERSION {
            bail!(
                "unsupported api-version manifest schema_version {}",
                manifest.schema_version
            );
        }
        let accepted = version_set(&manifest.accepted, "accepted")?;
        if !accepted.contains(&manifest.target) {
            bail!("target {} is not an accepted api-version", manifest.target);
        }
        let mut domains = BTreeMap::new();
        for domain in Domain::ALL {
            let Some(entry) = manifest.domains.get(&domain) else {
                bail!("api-version manifest has no {domain:?} domain");
            };
            let domain_accepted = version_set(&entry.accepted, "domain accepted")?;
            if let Some(extra) = domain_accepted.difference(&accepted).next() {
                bail!("{domain:?} accepts {extra}, which is not accepted globally");
            }
            if !domain_accepted.contains(&entry.target) {
                bail!("{domain:?} target {} is not accepted", entry.target);
            }
            let policy = DomainPolicy {
                target: ApiVersion(entry.target.clone()),
                accepted: domain_accepted,
            };
            domains.insert(domain, policy);
        }
        // Live Key Vault names the newest dotted version (7.6) in its unknown-version message
        // even though it accepts 2025-07-01 (auth-and-versions.json `unknown_api_version`).
        let advertised = accepted
            .iter()
            .filter_map(|version| dotted(version).map(|key| (key, version)))
            .max()
            .map_or_else(|| manifest.target.clone(), |(_, version)| version.clone());
        Ok(Self {
            domains,
            advertised,
        })
    }

    /// Admits the raw `api-version` query value, or returns the recorded `400 BadParameter`.
    pub fn admit(&self, domain: Domain, raw: Option<&str>) -> Result<ApiVersion, KeyVaultError> {
        let Some(raw) = raw else {
            return Err(KeyVaultError::bad_parameter(
                "api-version must be specified",
            ));
        };
        match self.domains.get(&domain) {
            Some(policy) if policy.accepted.contains(raw) => Ok(ApiVersion(raw.to_owned())),
            _ => Err(KeyVaultError::bad_parameter(format!(
                "The specified version ({raw}) is not recognized. Consider using the latest \
                 supported version ({}).",
                self.advertised
            ))),
        }
    }

    /// The version a domain targets for new behavior.
    pub fn target(&self, domain: Domain) -> Option<&ApiVersion> {
        self.domains.get(&domain).map(|policy| &policy.target)
    }
}

fn version_set(versions: &[String], field: &str) -> Result<BTreeSet<String>, AppError> {
    if versions.is_empty() {
        bail!("{field} api-version list is empty");
    }
    let mut set = BTreeSet::new();
    for version in versions {
        if dotted(version).is_none() && !is_date(version) {
            bail!("{field} api-version {version} is not MAJOR.MINOR or YYYY-MM-DD");
        }
        if !set.insert(version.clone()) {
            bail!("{field} api-version {version} is listed twice");
        }
    }
    Ok(set)
}

fn dotted(version: &str) -> Option<(u32, u32)> {
    let (major, minor) = version.split_once('.')?;
    let digits = |part: &str| !part.is_empty() && part.bytes().all(|b| b.is_ascii_digit());
    if !digits(major) || !digits(minor) {
        return None;
    }
    Some((major.parse().ok()?, minor.parse().ok()?))
}

fn is_date(version: &str) -> bool {
    let bytes = version.as_bytes();
    bytes.len() == 10
        && bytes.iter().enumerate().all(|(index, byte)| match index {
            4 | 7 => *byte == b'-',
            _ => byte.is_ascii_digit(),
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::error::ErrorCode;

    fn manifest(domains: &str) -> String {
        format!(
            r#"{{"schema_version":1,"target":"2025-07-01","accepted":["7.4","7.6","2025-07-01"],
                "domains":{{{domains}}}}}"#
        )
    }

    const GOOD_DOMAINS: &str = r#""secrets":{"target":"2025-07-01","accepted":["7.6","2025-07-01"]},
        "keys":{"target":"2025-07-01","accepted":["2025-07-01"]},
        "certificates":{"target":"7.6","accepted":["7.4","7.6"]}"#;

    #[test]
    fn bundled_manifest_admits_every_recorded_version_in_every_domain() {
        let policy = ApiVersionPolicy::bundled().unwrap();
        for domain in Domain::ALL {
            assert_eq!(policy.target(domain).unwrap().as_str(), "2025-07-01");
            for version in ["7.4", "7.5", "7.6", "2025-07-01"] {
                let admitted = policy.admit(domain, Some(version)).unwrap();
                assert_eq!(admitted.to_string(), version);
            }
        }
    }

    #[test]
    fn rejections_use_the_recorded_bad_parameter_messages() {
        let policy = ApiVersionPolicy::bundled().unwrap();
        let missing = policy.admit(Domain::Secrets, None).unwrap_err();
        assert_eq!(missing.code(), ErrorCode::BadParameter);
        assert_eq!(missing.message(), "api-version must be specified");
        let unknown = policy.admit(Domain::Keys, Some("7.3")).unwrap_err();
        assert_eq!(
            unknown.message(),
            "The specified version (7.3) is not recognized. Consider using the latest supported version (7.6)."
        );
    }

    #[test]
    fn domains_are_admitted_independently() {
        let policy = ApiVersionPolicy::from_json(&manifest(GOOD_DOMAINS)).unwrap();
        assert!(policy.admit(Domain::Secrets, Some("7.6")).is_ok());
        assert!(policy.admit(Domain::Keys, Some("7.6")).is_err());
        assert_eq!(policy.target(Domain::Certificates).unwrap().as_str(), "7.6");
    }

    #[test]
    fn invalid_manifests_are_loader_errors() {
        let cases = [
            manifest(GOOD_DOMAINS).replace("\"schema_version\":1", "\"schema_version\":2"),
            manifest(GOOD_DOMAINS).replace(
                "\"target\":\"2025-07-01\",\"accepted\"",
                "\"target\":\"7.5\",\"accepted\"",
            ),
            manifest(r#""secrets":{"target":"7.6","accepted":["7.6"]}"#),
            manifest(&GOOD_DOMAINS.replace(r#"["7.4","7.6"]"#, r#"["7.4","7.6","7.5"]"#)),
            manifest(&GOOD_DOMAINS.replace(
                r#""target":"7.6","accepted":["7.4","7.6"]"#,
                r#""target":"7.6","accepted":["7.4"]"#,
            )),
            manifest(GOOD_DOMAINS).replace(
                r#"["7.4","7.6","2025-07-01"]"#,
                r#"["7.4","7.4","2025-07-01"]"#,
            ),
            manifest(GOOD_DOMAINS)
                .replace(r#"["7.4","7.6","2025-07-01"]"#, r#"["v7","2025-07-01"]"#),
            manifest(&format!(
                r#"{GOOD_DOMAINS},"vaults":{{"target":"7.6","accepted":["7.6"]}}"#
            )),
            "not json".to_owned(),
        ];
        for case in cases {
            assert!(ApiVersionPolicy::from_json(&case).is_err(), "{case}");
        }
    }

    #[test]
    fn version_shapes() {
        assert_eq!(dotted("7.10"), Some((7, 10)));
        assert_eq!(dotted("7."), None);
        assert!(is_date("2025-07-01"));
        assert!(!is_date("2025-7-01"));
    }
}
