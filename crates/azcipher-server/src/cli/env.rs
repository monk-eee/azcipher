//! `azcipher env`: shell exports for SDK tests ([ADR-0003]).
//!
//! `azuniverse-discovery` renders the announcement and CA trust; Azcipher adds the vault URL
//! SDK samples read, the CA variables Python and Node.js honour, and the per-SDK
//! challenge-resource override that a loopback vault host requires.
//!
//! [ADR-0003]: https://github.com/monk-eee/azcipher/blob/main/docs/adr.d/0003-key-vault-auth-and-challenge-verification.md

use super::{CA_CERTIFICATE_FILE, Cli, ShellArg};
use azuniverse_discovery::{
    ConnectionStringEntry, EndpointEntry, EnvironmentOptions, ServiceAnnouncement, ServiceRegistry,
    Shell,
};
use ohno::{AppError, app_err};
use std::process::ExitCode;

const CHALLENGE_HINTS: &str = "\
Key Vault SDKs check that the challenge resource matches the vault host. For 127.0.0.1 or
*.vault.localhost, disable that check (ADR-0003):
  .NET:       DisableChallengeResourceVerification = true on the client options
  Python:     verify_challenge_resource=False on the client constructor
  JavaScript: { disableChallengeResourceVerification: true } as the client options
  Java:       .disableChallengeResourceVerification() on the client builder
  Go:         DisableChallengeResourceVerification: true in the client options";

fn quote(shell: ShellArg, name: &str, value: &str) -> String {
    match shell {
        ShellArg::Bash => format!("export {name}='{}'\n", value.replace('\'', "'\\''")),
        ShellArg::Powershell => format!("$env:{name} = '{}'\n", value.replace('\'', "''")),
    }
}

pub fn run(cli: &Cli, shell: ShellArg) -> Result<ExitCode, AppError> {
    let data_url = cli.data_url();
    let port = cli.data_addr().port();
    let registry = ServiceRegistry::new();
    registry
        .register(ServiceAnnouncement {
            name: "azcipher".to_owned(),
            admin_url: cli.admin_url(),
            endpoints: vec![EndpointEntry {
                name: "keyvault".to_owned(),
                url: data_url.clone(),
                port,
            }],
            connection_strings: vec![ConnectionStringEntry::new(
                "AZCIPHER_CONNECTION_STRING",
                format!("VaultUri={data_url}/"),
            )],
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
    for line in CHALLENGE_HINTS.lines() {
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
    fn values_are_quoted_for_each_shell() {
        assert_eq!(quote(ShellArg::Bash, "A", "it's"), "export A='it'\\''s'\n");
        assert_eq!(
            quote(ShellArg::Powershell, "A", "it's"),
            "$env:A = 'it''s'\n"
        );
    }
}
