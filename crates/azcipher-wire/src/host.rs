//! Host-based vault addressing: the default vault answers on `127.0.0.1:10020` (or the other
//! loopback names in the local TLS certificate) and a named vault on
//! `<name>.vault.localhost:10020`. Returned `id`, `kid`, and `recoveryId` URLs echo this host.

use crate::error::KeyVaultError;
use crate::names::VaultName;

const NAMED_SUFFIX: &str = ".vault.localhost";
const DEFAULT_HOSTS: [&str; 3] = ["127.0.0.1", "localhost", "[::1]"];

/// The vault a request addressed, parsed from its `Host` header.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VaultHost {
    vault: Option<VaultName>,
    authority: String,
}

impl VaultHost {
    pub fn parse(raw: &str) -> Result<Self, KeyVaultError> {
        let authority = raw.to_ascii_lowercase();
        let host = match authority.rsplit_once(':') {
            Some((host, port)) if !host.is_empty() && !port.contains(']') => {
                // RFC 3986 `port = *DIGIT`; `u16::from_str` alone also accepts a leading `+`,
                // which would then be echoed into every returned identifier.
                if !port.bytes().all(|b| b.is_ascii_digit()) || port.parse::<u16>().is_err() {
                    return Err(unknown_host(raw));
                }
                host
            }
            _ => authority.as_str(),
        };
        let vault = if DEFAULT_HOSTS.contains(&host) {
            None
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
}
