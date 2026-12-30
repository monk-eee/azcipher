//! Host-based vault addressing: the default vault answers on `127.0.0.1:10020` (or the other
//! loopback names in the local TLS certificate) and a named vault on
//! `<name>.vault.localhost:10020`. [`VaultSuffix`] names (`<name>.vault.azcipher.localhost`,
//! the hosts SDKs use) and opt-in [`AdvertisedHost`] names (hosts-file mode) address a vault too. Returned `id`, `kid`, and `recoveryId` URLs echo the host the client called.

use crate::error::KeyVaultError;
use crate::names::VaultName;

const NAMED_SUFFIX: &str = ".vault.localhost";
const DEFAULT_HOSTS: [&str; 3] = ["127.0.0.1", "localhost", "[::1]"];
const MAX_DNS_NAME: usize = 253;
const MAX_DNS_LABEL: usize = 63;

/// An extra DNS name (`azcipher serve --advertise-host`) that addresses a vault in hosts-file
/// mode, where for example `<name>.vault.azure.net` maps to loopback so SDK challenge-resource
/// verification passes without an override. The optional port is the one clients dial.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AdvertisedHost {
    host: String,
    port: Option<u16>,
    vault: Option<VaultName>,
}

impl AdvertisedHost {
    /// `host` or `host:port`, case-insensitive. The host must be a DNS name of at least two
    /// labels: no IP literal, scheme, user info, path, or whitespace, and not a name the
    /// loopback or `*.vault.localhost` addressing already owns. Addresses the default vault
    /// until [`Self::with_vault`].
    pub fn parse(raw: &str) -> Result<Self, &'static str> {
        let lowered = raw.to_ascii_lowercase();
        let (host, port) = match lowered.split_once(':') {
            Some((host, port)) => {
                let port = port
                    .bytes()
                    .all(|b| b.is_ascii_digit())
                    .then(|| port.parse::<u16>().ok())
                    .flatten()
                    .filter(|port| *port != 0)
                    .ok_or("expected HOST or HOST:PORT with a port from 1 to 65535")?;
                (host, Some(port))
            }
            None => (lowered.as_str(), None),
        };
        let labels: Vec<&str> = host.split('.').collect();
        let valid_label = |label: &&str| {
            (1..=MAX_DNS_LABEL).contains(&label.len())
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        };
        if host.len() > MAX_DNS_NAME || labels.len() < 2 || !labels.iter().all(valid_label) {
            return Err("expected a DNS name such as myvault.vault.azure.net");
        }
        if labels
            .last()
            .is_some_and(|tld| tld.bytes().all(|b| b.is_ascii_digit()))
        {
            return Err("expected a DNS name, not an IP address");
        }
        if host == NAMED_SUFFIX.trim_start_matches('.') || host.ends_with(NAMED_SUFFIX) {
            return Err("*.vault.localhost names already address vaults");
        }
        Ok(Self {
            host: host.to_owned(),
            port,
            vault: None,
        })
    }

    /// Routes this name to `vault` (`None` is the default vault).
    #[must_use]
    pub fn with_vault(mut self, vault: Option<VaultName>) -> Self {
        self.vault = vault;
        self
    }

    /// The lowercased DNS name, without the port.
    pub fn host(&self) -> &str {
        &self.host
    }

    /// The first DNS label, which names the vault in `<name>.vault.azure.net`.
    pub fn label(&self) -> &str {
        self.host.split('.').next().unwrap_or_default()
    }

    pub fn port(&self) -> Option<u16> {
        self.port
    }

    /// `host[:port]` as configured.
    pub fn authority(&self) -> String {
        match self.port {
            Some(port) => format!("{}:{port}", self.host),
            None => self.host.clone(),
        }
    }

    /// `None` for the default vault.
    pub fn vault(&self) -> Option<&VaultName> {
        self.vault.as_ref()
    }
}

/// The DNS suffix of named vault hosts (`azcipher --name-suffix`), where a vault answers at
/// `<vault>.vault.<suffix>` and the challenge names `https://vault.<suffix>`, so SDK
/// challenge-resource verification passes unmodified ([ADR-0013]).
///
/// [ADR-0013]: https://github.com/monk-eee/azcipher/blob/main/docs/adr.d/0013-serve-vaults-at-named-local-hosts.md
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VaultSuffix(String);

impl VaultSuffix {
    /// The suffix `--name-suffix` defaults to.
    pub const DEFAULT: &'static str = "azcipher.localhost";

    /// A lowercased DNS name strictly under `.localhost`, such as `azcipher.localhost`, so the
    /// local CA never names a real host. The trailing dot is optional.
    pub fn parse(raw: &str) -> Result<Self, &'static str> {
        let lowered = raw.to_ascii_lowercase();
        let suffix = lowered.strip_suffix('.').unwrap_or(&lowered);
        let valid_label = |label: &str| {
            (1..=MAX_DNS_LABEL).contains(&label.len())
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        };
        // Room for `<label>.vault.` in front of the suffix.
        if suffix.len() + MAX_DNS_LABEL + ".vault.".len() > MAX_DNS_NAME
            || !suffix.split('.').all(valid_label)
            || !suffix.ends_with(".localhost")
        {
            return Err("expected a DNS name under .localhost, such as azcipher.localhost");
        }
        Ok(Self(suffix.to_owned()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// `vault.<suffix>`, the host the challenge resource and token audience name.
    pub fn vault_domain(&self) -> String {
        format!("vault.{}", self.0)
    }

    /// `<vault>.vault.<suffix>`, the host clients use for `vault`.
    pub fn vault_host(&self, vault: &str) -> String {
        format!("{vault}.vault.{}", self.0)
    }

    /// `*.vault.<suffix>`, the certificate name covering every vault.
    pub fn wildcard(&self) -> String {
        format!("*.vault.{}", self.0)
    }

    /// `https://vault.<suffix>[:port]` when `authority` is `<vault>.vault.<suffix>[:port]`,
    /// keeping the port the client called because some SDKs compare it.
    pub fn challenge_resource(&self, authority: &str) -> Option<String> {
        let lowered = authority.to_ascii_lowercase();
        let (host, port) = split_port(&lowered)?;
        self.vault_label(host)?;
        Some(match port {
            Some(port) => format!("https://{}:{port}", self.vault_domain()),
            None => format!("https://{}", self.vault_domain()),
        })
    }

    /// Whether a token audience is `https://vault.<suffix>` with an optional port and
    /// trailing slash, case-insensitively.
    pub fn accepts_audience(&self, audience: &str) -> bool {
        let lowered = audience.to_ascii_lowercase();
        let authority = lowered.strip_suffix('/').unwrap_or(&lowered);
        authority
            .strip_prefix("https://")
            .and_then(split_port)
            .is_some_and(|(host, _)| host == self.vault_domain())
    }

    fn vault_label<'a>(&self, host: &'a str) -> Option<&'a str> {
        host.strip_suffix(self.0.as_str())?
            .strip_suffix(".vault.")
            .filter(|label| !label.is_empty() && !label.contains('.'))
    }
}

impl Default for VaultSuffix {
    fn default() -> Self {
        Self(Self::DEFAULT.to_owned())
    }
}

/// `host` and the optional all-digit port of a lowercased `host[:port]`.
fn split_port(authority: &str) -> Option<(&str, Option<u16>)> {
    match authority.rsplit_once(':') {
        Some((host, port)) if !host.is_empty() && !port.contains(']') => {
            // RFC 3986 `port = *DIGIT`; `u16::from_str` alone also accepts a leading `+`,
            // which would then be echoed into every returned identifier.
            if !port.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            Some((host, Some(port.parse::<u16>().ok()?)))
        }
        _ => Some((authority, None)),
    }
}

/// The vault a request addressed, parsed from its `Host` header.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VaultHost {
    vault: Option<VaultName>,
    authority: String,
}

impl VaultHost {
    pub fn parse(raw: &str) -> Result<Self, KeyVaultError> {
        Self::resolve(raw, &[])
    }

    /// Like [`Self::parse`], also admitting the `advertised` names with any port.
    pub fn resolve(raw: &str, advertised: &[AdvertisedHost]) -> Result<Self, KeyVaultError> {
        Self::resolve_with(raw, advertised, None)
    }

    /// Like [`Self::resolve`], also admitting `<vault>.vault.<suffix>` names.
    pub fn resolve_with(
        raw: &str,
        advertised: &[AdvertisedHost],
        suffix: Option<&VaultSuffix>,
    ) -> Result<Self, KeyVaultError> {
        let authority = raw.to_ascii_lowercase();
        let (host, _) = split_port(&authority).ok_or_else(|| unknown_host(raw))?;
        let vault = if DEFAULT_HOSTS.contains(&host) {
            None
        } else if let Some(found) = advertised.iter().find(|found| found.host == host) {
            found.vault.clone()
        } else if let Some(name) = suffix.and_then(|suffix| suffix.vault_label(host)) {
            Some(name.parse::<VaultName>()?)
        } else if let Some(name) = host.strip_suffix(NAMED_SUFFIX) {
            Some(name.parse::<VaultName>()?)
        } else {
            return Err(unknown_host(raw));
        };
        Ok(Self { vault, authority })
    }

    /// `None` for the default vault.
    pub fn vault(&self) -> Option<&VaultName> {
        self.vault.as_ref()
    }

    /// The lowercased `host[:port]` the client called.
    pub fn authority(&self) -> &str {
        &self.authority
    }

    /// `https://<authority>`, the prefix of every object identifier returned to this caller.
    pub fn base_url(&self) -> String {
        format!("https://{}", self.authority)
    }
}

// Emulator-chosen: Azure routes by DNS, so an unknown host never reaches a vault.
fn unknown_host(raw: &str) -> KeyVaultError {
    KeyVaultError::bad_parameter(format!("The request host is not a local vault: {raw}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn loopback_hosts_address_the_default_vault() {
        for raw in [
            "127.0.0.1:10020",
            "localhost:10020",
            "[::1]:10020",
            "127.0.0.1",
        ] {
            let host = VaultHost::parse(raw).unwrap();
            assert_eq!(host.vault(), None, "{raw}");
            assert_eq!(host.base_url(), format!("https://{raw}"));
        }
    }

    #[test]
    fn named_vaults_use_the_vault_localhost_suffix_and_echo_the_called_host() {
        let host = VaultHost::parse("Team-A.vault.localhost:10020").unwrap();
        assert_eq!(host.vault().unwrap().as_str(), "team-a");
        assert_eq!(host.authority(), "team-a.vault.localhost:10020");
        assert_eq!(host.base_url(), "https://team-a.vault.localhost:10020");
    }

    #[test]
    fn rejects_foreign_hosts_bad_ports_and_bad_vault_names() {
        for raw in [
            "example.vault.azure.net",
            "10.0.0.1:10020",
            "127.0.0.1:notaport",
            "127.0.0.1:70000",
            "127.0.0.1:+10020",
            "localhost:+1",
            "a.vault.localhost:10020",
            "x.y.vault.localhost",
            ".vault.localhost",
            "",
        ] {
            assert_eq!(VaultHost::parse(raw).unwrap_err().status(), 400, "{raw}");
        }
    }

    #[test]
    fn advertised_hosts_validate_dns_syntax_and_ports() {
        let host = AdvertisedHost::parse("MyVault.Vault.Azure.NET:10020").unwrap();
        assert_eq!(
            (host.host(), host.port(), host.label()),
            ("myvault.vault.azure.net", Some(10020), "myvault")
        );
        assert_eq!(host.authority(), "myvault.vault.azure.net:10020");
        assert_eq!(host.vault(), None);
        assert_eq!(
            AdvertisedHost::parse("kv.example").unwrap().authority(),
            "kv.example"
        );
        for raw in [
            "",
            "myvault",
            "https://myvault.vault.azure.net",
            "myvault.vault.azure.net/keys",
            "user@myvault.vault.azure.net",
            "my vault.vault.azure.net",
            " myvault.vault.azure.net",
            "myvault.vault.azure.net:",
            "myvault.vault.azure.net:0",
            "myvault.vault.azure.net:70000",
            "myvault.vault.azure.net:+1",
            "myvault.vault.azure.net:1:2",
            "-a.vault.azure.net",
            "a..azure.net",
            "a_b.vault.azure.net",
            "10.0.0.1",
            "[::1]",
            "team-a.vault.localhost",
            "vault.localhost",
            &format!("{}.net", "a".repeat(64)),
            &format!("{}net", "a.".repeat(127)),
        ] {
            assert!(AdvertisedHost::parse(raw).is_err(), "{raw:?}");
        }
    }

    #[test]
    fn advertised_hosts_address_their_vault_with_or_without_a_port() {
        let team: VaultName = "team-a".parse().unwrap();
        let advertised = [
            AdvertisedHost::parse("myvault.vault.azure.net").unwrap(),
            AdvertisedHost::parse("team-a.vault.azure.net:10020")
                .unwrap()
                .with_vault(Some(team.clone())),
        ];
        for raw in ["myvault.vault.azure.net", "MyVault.vault.azure.net:10020"] {
            let host = VaultHost::resolve(raw, &advertised).unwrap();
            assert_eq!(host.vault(), None, "{raw}");
            assert_eq!(
                host.base_url(),
                format!("https://{}", raw.to_ascii_lowercase())
            );
        }
        let host = VaultHost::resolve("team-a.vault.azure.net:443", &advertised).unwrap();
        assert_eq!(host.vault(), Some(&team));
        assert_eq!(host.base_url(), "https://team-a.vault.azure.net:443");
        for raw in ["other.vault.azure.net", "myvault.vault.azure.net:x"] {
            assert!(VaultHost::resolve(raw, &advertised).is_err(), "{raw}");
        }
        // Without configuration the name stays foreign.
        assert!(VaultHost::parse("myvault.vault.azure.net").is_err());
        assert!(VaultHost::resolve("127.0.0.1:10020", &advertised).is_ok());
    }
    #[test]
    fn named_host_mode_routes_one_label_under_the_suffix() {
        let suffix = VaultSuffix::parse("AzCipher.localhost.").unwrap();
        let team: VaultName = "team-a".parse().unwrap();
        let host =
            VaultHost::resolve_with("Team-A.vault.azcipher.localhost:8443", &[], Some(&suffix))
                .unwrap();
        assert_eq!(host.vault(), Some(&team));
        assert_eq!(
            host.base_url(),
            "https://team-a.vault.azcipher.localhost:8443"
        );
        for raw in ["127.0.0.1:1", "team-a.vault.localhost"] {
            assert!(
                VaultHost::resolve_with(raw, &[], Some(&suffix)).is_ok(),
                "{raw}"
            );
        }
        for raw in [
            "vault.azcipher.localhost",
            "a.b.vault.azcipher.localhost",
            "a.vault.xazcipher.localhost",
            "a.vault.azcipher.localhost:+1",
        ] {
            assert!(
                VaultHost::resolve_with(raw, &[], Some(&suffix)).is_err(),
                "{raw}"
            );
        }
        assert!(VaultHost::parse("team-a.vault.azcipher.localhost").is_err());
    }

    #[test]
    fn named_host_challenge_and_audience_name_the_vault_domain_with_the_called_port() {
        let suffix = VaultSuffix::parse(VaultSuffix::DEFAULT).unwrap();
        assert_eq!(suffix.wildcard(), "*.vault.azcipher.localhost");
        assert_eq!(
            suffix
                .challenge_resource("Orders.vault.azcipher.localhost:8443")
                .as_deref(),
            Some("https://vault.azcipher.localhost:8443")
        );
        assert_eq!(
            suffix
                .challenge_resource("orders.vault.azcipher.localhost")
                .as_deref(),
            Some("https://vault.azcipher.localhost")
        );
        for raw in [
            "127.0.0.1:8443",
            "orders.vault.localhost",
            "vault.azcipher.localhost",
        ] {
            assert_eq!(suffix.challenge_resource(raw), None, "{raw}");
        }
        for audience in [
            "https://vault.azcipher.localhost",
            "https://Vault.AzCipher.localhost:8443/",
        ] {
            assert!(suffix.accepts_audience(audience), "{audience}");
        }
        for audience in [
            "http://vault.azcipher.localhost",
            "https://vault.azure.net",
            "https://orders.vault.azcipher.localhost",
            "https://vault.azcipher.localhost:x",
            "https://vault.azcipher.localhost/path",
        ] {
            assert!(!suffix.accepts_audience(audience), "{audience}");
        }
    }

    #[test]
    fn suffixes_must_sit_under_localhost() {
        for raw in [
            "localhost",
            "azcipher.local",
            "vault.azure.net",
            "a..localhost",
            "-a.localhost",
            "a_b.localhost",
            "*.localhost",
            "",
            &format!("{}localhost", "a.".repeat(90)),
        ] {
            assert!(VaultSuffix::parse(raw).is_err(), "{raw:?}");
        }
        assert_eq!(
            VaultSuffix::parse("x.localhost").unwrap().as_str(),
            "x.localhost"
        );
    }
}
