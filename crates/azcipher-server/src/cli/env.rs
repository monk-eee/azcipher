//! `azcipher env`: shell exports for SDK tests ([ADR-0003]).
//!
//! `azuniverse-discovery` renders the announcement and CA trust; Azcipher adds the vault URL
//! SDK samples read, which names a vault host whose challenge SDKs verify unmodified
//! ([ADR-0013]), and the CA variables Python and Node.js honour.
//!
//! [ADR-0003]: https://github.com/monk-eee/azcipher/blob/main/docs/adr.d/0003-key-vault-auth-and-challenge-verification.md
//! [ADR-0013]: https://github.com/monk-eee/azcipher/blob/main/docs/adr.d/0013-serve-vaults-at-named-local-hosts.md

use super::{CA_CERTIFICATE_FILE, Cli, ShellArg};
use crate::ServiceConfig;
use azcipher_wire::VaultSuffix;
use azuniverse_discovery::{
    ConnectionStringEntry, EndpointEntry, EnvironmentOptions, ServiceAnnouncement, ServiceRegistry,
    Shell,
};
use ohno::{AppError, app_err};
use std::process::ExitCode;

const HINTS: &str = "\
Key Vault SDKs check that the challenge resource shares a domain with the vault URL. Call
https://<vault>.vault.{suffix}:<port>, whose challenge passes that check (ADR-0013). If a
client cannot resolve *.localhost names to loopback, map the vault host to 127.0.0.1 in the
hosts file.";

fn hints(suffix: &VaultSuffix) -> String {
    HINTS.replace("{suffix}", suffix.as_str())
}

fn quote(shell: ShellArg, name: &str, value: &str) -> String {
    match shell {
        ShellArg::Bash => format!("export {name}='{}'\n", value.replace('\'', "'\\''")),
        ShellArg::Powershell => format!("$env:{name} = '{}'\n", value.replace('\'', "''")),
    }
}

pub fn run(cli: &Cli, shell: ShellArg) -> Result<ExitCode, AppError> {
    let suffix = cli.vault_suffix();
    let data_url = cli.vault_url(&ServiceConfig::default().default_vault);
    let port = cli.data_addr().port();
    let registry = ServiceRegistry::new();
    registry
        .register(ServiceAnnouncement {
            name: "azcipher".to_owned(),
            admin_url: cli.runtime_config()?.admin_url(),
            endpoints: vec![EndpointEntry {
                name: "keyvault".to_owned(),
                url: data_url.clone(),
                port,
            }],
            connection_strings: vec![ConnectionStringEntry::new(
                "AZCIPHER_CONNECTION_STRING",
                format!("VaultUri={data_url}/"),
            )],
            // Exported variables never carry the admin token (azuniverse ADR-0031).
            admin_token: None,
        })
        .map_err(|error| app_err!("invalid endpoint: {error}"))?;
    let ca = cli.location().join(CA_CERTIFICATE_FILE);
    let ca = (!cli.endpoint.insecure_http && ca.is_file())
        .then(|| std::path::absolute(&ca).unwrap_or(ca))
        .map(|path| path.display().to_string());
    let options = EnvironmentOptions {
        identity: None,
        ca_bundle: ca.clone(),
    };
    let rendered = registry
        .export(
            match shell {
                ShellArg::Bash => Shell::Bash,
                ShellArg::Powershell => Shell::PowerShell,
            },
            &options,
        )
        .map_err(|error| app_err!("could not render the environment: {error}"))?;
    let mut out = rendered.expose().to_owned();
    out.push_str(&quote(shell, "AZURE_KEYVAULT_URL", &format!("{data_url}/")));
    match &ca {
        Some(path) => {
            out.push_str(&quote(shell, "REQUESTS_CA_BUNDLE", path));
            out.push_str(&quote(shell, "NODE_EXTRA_CA_CERTS", path));
        }
        None if !cli.endpoint.insecure_http => out.push_str(
            "# No local CA yet: run `azcipher serve --tls-generate` and re-run `azcipher env`.\n",
        ),
        None => {}
    }
    for line in hints(&suffix).lines() {
        out.push_str("# ");
        out.push_str(line);
        out.push('\n');
    }
    print!("{out}");
    Ok(ExitCode::SUCCESS)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hints_name_the_suffix_and_no_client_override() {
        let text = hints(&VaultSuffix::parse("dev.localhost").unwrap());
        assert!(
            text.contains("https://<vault>.vault.dev.localhost:<port>"),
            "{text}"
        );
        assert!(!text.contains("{suffix}"), "{text}");
        assert!(
            !text.to_ascii_lowercase().contains("verification"),
            "{text}"
        );
    }
    #[test]
    fn values_are_quoted_for_each_shell() {
        assert_eq!(quote(ShellArg::Bash, "A", "it's"), "export A='it'\\''s'\n");
        assert_eq!(
            quote(ShellArg::Powershell, "A", "it's"),
            "$env:A = 'it''s'\n"
        );
    }
}
