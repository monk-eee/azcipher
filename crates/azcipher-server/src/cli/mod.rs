//! The `azcipher` command line ([spec §10]).
//!
//! Shared flags (`--bind`, `--admin-port`, `--location`, `--in-memory`, `--seed`,
//! `--test-clock`, `--fault-injection`, `--fault-seed`, `--log-*`) come from
//! `azuniverse-runtime`'s [`RuntimeArgs`]; the data-plane `--port` and `--insecure-http` are
//! global too, so `status`, `doctor` and `env` describe the same endpoints `serve` binds.
//!
//! [spec §10]: https://github.com/monk-eee/azcipher/blob/main/docs/specs/azcipher.md#10-configuration-and-cli

mod conformance;
mod doctor;
mod env;
mod serve;

use azcipher_wire::VaultSuffix;
use azuniverse_runtime::{
    ConformanceFormat, RuntimeArgs, RuntimeConfig, RuntimeDefaults, StatusArgs, admin_get,
    format_uptime, print_error,
};
use clap::{Args, Parser, Subcommand, ValueEnum};
use ohno::{AppError, IntoAppError as _, app_err};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::process::ExitCode;

pub use doctor::DoctorArgs;
pub use serve::ServeArgs;

/// Default data-plane port (spec §9).
pub const DATA_PORT: u16 = 10020;
/// Default admin port (spec §9).
pub const ADMIN_PORT: u16 = 10021;
/// Data directory when neither `--location` nor `--in-memory` is given.
pub const DEFAULT_LOCATION: &str = ".azcipher";
/// The SQLite store under `--location` (ADR-0007); `reset` removes it and its side files.
pub const STORE_FILE: &str = "azcipher.sqlite3";
/// The public local-CA certificate `--tls-generate` writes for client trust stores.
pub const CA_CERTIFICATE_FILE: &str = "azcipher-ca.pem";

#[derive(Parser, Debug)]
#[command(
    name = "azcipher",
    version,
    about = "A local Azure Key Vault data-plane emulator (secrets, keys, certificates)"
)]
pub struct Cli {
    #[command(flatten)]
    pub runtime: RuntimeArgs,
    #[command(flatten)]
    pub endpoint: EndpointArgs,
    #[command(subcommand)]
    pub command: Command,
}

/// The data-plane endpoint, shared by `serve`, `status`, `doctor` and `env`.
#[derive(Args, Debug, Clone, Default)]
pub struct EndpointArgs {
    /// Data-plane port; 0 picks an ephemeral port.
    #[arg(long, global = true)]
    pub port: Option<u16>,
    /// Serve plain HTTP instead of HTTPS, for curl and debugging; most SDKs refuse it.
    #[arg(long, global = true)]
    pub insecure_http: bool,
    /// DNS suffix, strictly under `.localhost`, of the vault hosts SDKs use: each vault answers
    /// at `<name>.vault.<suffix>` and names `https://vault.<suffix>[:port]` in its challenge, so
    /// SDKs verify the challenge resource unmodified [default: azcipher.localhost].
    #[arg(long, global = true, value_name = "SUFFIX", value_parser = VaultSuffix::parse)]
    pub name_suffix: Option<VaultSuffix>,
}

#[derive(Subcommand, Debug)]
pub enum Command {
    /// Serve the Key Vault data plane and the admin listener.
    Serve(Box<ServeArgs>),
    /// Show the status of a running instance.
    Status(StatusArgs),
    /// Diagnose configuration, ports, TLS material and the data directory.
    Doctor(DoctorArgs),
    /// Delete the vault store under the storage location.
    Reset {
        /// Confirm the deletion.
        #[arg(long)]
        yes: bool,
    },
    /// Operation-level conformance manifests (ADR-0005).
    Conformance {
        #[command(subcommand)]
        command: ConformanceCommand,
    },
    /// Print shell exports for SDKs: the named vault URL and CA trust.
    Env {
        #[arg(long, value_enum, default_value_t = ShellArg::Bash)]
        shell: ShellArg,
    },
}

#[derive(Subcommand, Debug)]
pub enum ConformanceCommand {
    /// Render the manifests, rejecting `exact` ratings without live Azure evidence.
    Export {
        #[arg(long, value_enum, default_value = "json")]
        format: ConformanceFormat,
        /// Read `*.json` manifests from this directory instead of the built-in copies.
        #[arg(long, value_name = "DIR")]
        manifests: Option<PathBuf>,
    },
}

#[derive(ValueEnum, Debug, Clone, Copy, PartialEq, Eq)]
pub enum ShellArg {
    Bash,
    Powershell,
}

impl Cli {
    fn bind(&self) -> IpAddr {
        self.runtime.bind.unwrap_or(IpAddr::V4(Ipv4Addr::LOCALHOST))
    }

    /// The data directory, even under `--in-memory` (it still holds the local CA).
    fn location(&self) -> PathBuf {
        self.runtime
            .location
            .clone()
            .unwrap_or_else(|| PathBuf::from(DEFAULT_LOCATION))
    }

    fn data_addr(&self) -> SocketAddr {
        SocketAddr::new(self.bind(), self.endpoint.port.unwrap_or(DATA_PORT))
    }

    fn runtime_defaults(&self) -> RuntimeDefaults {
        RuntimeDefaults {
            product: "azcipher",
            admin_port: ADMIN_PORT,
            location: self.location(),
        }
    }

    /// The shared settings `serve` uses: the admin address (`--admin-bind`, azuniverse
    /// ADR-0018) and where the admin token comes from (ADR-0031), with `AZCIPHER_ADMIN_BIND`,
    /// `AZCIPHER_ADMIN_TOKEN` and `AZCIPHER_ADMIN_TOKEN_FILE` read once.
    fn runtime_config(&self) -> Result<RuntimeConfig, AppError> {
        self.runtime
            .clone()
            .resolve(&self.runtime_defaults())
            .into_app_err("invalid flags")
    }

    /// The suffix of the vault hosts SDKs use.
    fn vault_suffix(&self) -> VaultSuffix {
        self.endpoint.name_suffix.clone().unwrap_or_default()
    }

    /// The URL clients use for the default vault.
    fn vault_url(&self, default_vault: &str) -> String {
        vault_url(
            !self.endpoint.insecure_http,
            self.data_addr(),
            &self.vault_suffix(),
            default_vault,
        )
    }
}

/// The URL clients use for `vault`: `<vault>.vault.<suffix>:<port>`.
fn vault_url(tls: bool, data: SocketAddr, suffix: &VaultSuffix, vault: &str) -> String {
    let scheme = if tls { "https" } else { "http" };
    format!("{scheme}://{}:{}", suffix.vault_host(vault), data.port())
}

/// Parses the process arguments and runs the command.
pub fn main() -> ExitCode {
    let cli = match Cli::try_parse() {
        Ok(cli) => cli,
        Err(error) => {
            let _ = error.print();
            return if error.use_stderr() {
                ExitCode::from(2)
            } else {
                ExitCode::SUCCESS
            };
        }
    };
    match run(cli) {
        Ok(code) => code,
        Err(error) => {
            print_error(format_args!("azcipher: {error}"));
            ExitCode::FAILURE
        }
    }
}

fn run(cli: Cli) -> Result<ExitCode, AppError> {
    match &cli.command {
        Command::Serve(args) => serve::run(&cli, args).map(|()| ExitCode::SUCCESS),
        Command::Status(args) => status(&cli, args),
        Command::Doctor(args) => doctor::run(&cli, args),
        Command::Reset { yes } => reset(&cli, *yes),
        Command::Conformance {
            command: ConformanceCommand::Export { format, manifests },
        } => conformance::export(*format, manifests.as_deref()),
        Command::Env { shell } => env::run(&cli, *shell),
    }
}

fn status(cli: &Cli, args: &StatusArgs) -> Result<ExitCode, AppError> {
    let config = cli.runtime_config()?;
    let admin_url = args.admin_url.clone().unwrap_or_else(|| config.admin_url());
    if args.ready {
        let ready = admin_get(&admin_url, "/readyz").is_ok_and(|response| response.status == 200);
        return Ok(if ready {
            ExitCode::SUCCESS
        } else {
            ExitCode::FAILURE
        });
    }
    let client = config
        .admin_client_at(admin_url.clone())
        .into_app_err("could not read the admin API token")?;
    let response = client
        .get("/status")
        .map_err(|error| app_err!("no azcipher instance answered at {admin_url}: {error}"))?;
    if response.status != 200 {
        let refusal: serde_json::Value = serde_json::from_str(&response.body).unwrap_or_default();
        let reason = refusal["error_description"]
            .as_str()
            .unwrap_or(response.body.trim());
        return Err(app_err!(
            "{admin_url} answered HTTP {}: {reason}",
            response.status
        ));
    }
    if args.json {
        println!("{}", response.body.trim_end());
        return Ok(ExitCode::SUCCESS);
    }
    let status: serde_json::Value =
        serde_json::from_str(&response.body).into_app_err("malformed /status response")?;
    let field = |name: &str| status.get(name).cloned().unwrap_or_default();
    println!(
        "azcipher {} at {}: {}, up {}",
        field("version").as_str().unwrap_or("?"),
        field("data_url").as_str().unwrap_or("?"),
        if field("ready").as_bool() == Some(true) {
            "ready"
        } else {
            "not ready"
        },
        format_uptime(field("uptime_seconds").as_u64().unwrap_or(0)),
    );
    Ok(ExitCode::SUCCESS)
}

fn reset(cli: &Cli, yes: bool) -> Result<ExitCode, AppError> {
    let location = cli.location();
    if !yes {
        eprintln!(
            "azcipher reset deletes the vault store under {}; pass --yes to confirm",
            location.display()
        );
        return Ok(ExitCode::from(2));
    }
    let mut removed = 0;
    for suffix in ["", "-wal", "-shm"] {
        let path = location.join(format!("{STORE_FILE}{suffix}"));
        match std::fs::remove_file(&path) {
            Ok(()) => removed += 1,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(app_err!("could not remove {}: {error}", path.display())),
        }
    }
    println!(
        "removed {removed} store file(s) under {}",
        location.display()
    );
    Ok(ExitCode::SUCCESS)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(args: &[&str]) -> Cli {
        Cli::try_parse_from(args).unwrap()
    }

    #[test]
    fn global_endpoint_flags_reach_every_command() {
        let cli = parse(&["azcipher", "env", "--port", "1234", "--insecure-http"]);
        assert_eq!(
            cli.vault_url("default"),
            "http://default.vault.azcipher.localhost:1234"
        );
        let cli = parse(&["azcipher", "--admin-port", "9", "doctor"]);
        assert_eq!(
            cli.runtime_config().unwrap().admin_url(),
            "http://127.0.0.1:9"
        );
        assert_eq!(
            cli.vault_url("default"),
            "https://default.vault.azcipher.localhost:10020"
        );
        assert_eq!(cli.location(), PathBuf::from(DEFAULT_LOCATION));
    }

    #[test]
    fn commands_reach_the_admin_listener_where_serve_binds_it() {
        let admin_url = |args: &[&str]| parse(args).runtime_config().unwrap().admin_url();
        assert_eq!(
            admin_url(&["azcipher", "--bind", "10.0.0.5", "status"]),
            "http://127.0.0.1:10021"
        );
        assert_eq!(
            admin_url(&[
                "azcipher",
                "--bind",
                "10.0.0.5",
                "--admin-bind",
                "same",
                "status"
            ]),
            "http://10.0.0.5:10021"
        );
        assert_eq!(
            admin_url(&[
                "azcipher",
                "--bind",
                "0.0.0.0",
                "--admin-bind",
                "same",
                "env"
            ]),
            "http://127.0.0.1:10021"
        );
    }

    #[test]
    fn the_name_suffix_names_the_vault_url_for_every_command() {
        let cli = parse(&["azcipher", "status", "--name-suffix", "Dev.localhost."]);
        assert_eq!(
            cli.vault_url("orders"),
            "https://orders.vault.dev.localhost:10020"
        );
        for suffix in ["example.com", "localhost", "vault.azure.net"] {
            assert!(
                Cli::try_parse_from(["azcipher", "env", "--name-suffix", suffix]).is_err(),
                "{suffix}"
            );
        }
    }

    #[test]
    fn serve_flags_parse_and_validate_ranges() {
        let cli = parse(&[
            "azcipher",
            "serve",
            "--in-memory",
            "--sku",
            "standard",
            "--soft-delete-days",
            "7",
            "--auth",
            "off",
            "--authz",
            "roles",
            "--vault",
            "team-a",
            "--vault",
            "team-b",
            "--advertise-host",
            "MyVault.vault.azure.net:443",
            "--tls-generate",
            "--monitor",
        ]);
        let Command::Serve(args) = cli.command else {
            panic!("expected serve");
        };
        assert_eq!(args.vaults, ["team-a", "team-b"]);
        assert_eq!(
            args.advertise_hosts[0].authority(),
            "myvault.vault.azure.net:443"
        );
        assert!(args.monitor && args.tls_generate);
        for bad in [
            &["azcipher", "serve", "--soft-delete-days", "6"][..],
            &["azcipher", "serve", "--soft-delete-days", "91"],
            &["azcipher", "serve", "--sku", "gold"],
            &["azcipher", "serve", "--auth", "token"],
            &[
                "azcipher",
                "serve",
                "--advertise-host",
                "https://kv.example",
            ],
            &["azcipher", "doctor", "--advertise-host", "kv.example:0"],
            &["azcipher", "env", "--shell", "fish"],
        ] {
            assert!(Cli::try_parse_from(bad).is_err(), "{bad:?}");
        }
    }
}
