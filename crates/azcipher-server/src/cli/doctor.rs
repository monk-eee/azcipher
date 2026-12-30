//! `azcipher doctor`: configuration, ports, TLS material and the data directory ([ADR-0004]).
//!
//! Always repeats the unencrypted-at-rest warning, and flags a `--location` that is shared
//! (system temporary or public directories) or readable by other users.
//!
//! [ADR-0004]: https://github.com/monk-eee/azcipher/blob/main/docs/adr.d/0004-crypto-supply-chain-and-unencrypted-local-storage.md

use super::{CA_CERTIFICATE_FILE, Cli, STORE_FILE};
use crate::ServiceConfig;
use crate::telemetry::UNENCRYPTED_AT_REST_WARNING;
use azcipher_wire::AdvertisedHost;
use clap::Args;
use ohno::AppError;
use std::net::{SocketAddr, TcpListener, ToSocketAddrs as _};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

#[derive(Args, Debug, Clone, Default)]
pub struct DoctorArgs {
    /// Check that a hosts-file mode name (`serve --advertise-host`) resolves to loopback;
    /// repeatable.
    #[arg(long = "advertise-host", value_name = "HOST[:PORT]", value_parser = AdvertisedHost::parse)]
    pub advertise_hosts: Vec<AdvertisedHost>,
}

/// Whether `name` reaches this machine, as hosts-file mode and named vault hosts need.
fn loopback_resolution(name: &str, port: u16) -> Result<String, String> {
    match (name, port).to_socket_addrs() {
        Ok(found) => {
            let found: Vec<SocketAddr> = found.collect();
            if !found.is_empty() && found.iter().all(|address| address.ip().is_loopback()) {
                Ok(format!("{name} resolves to loopback"))
            } else {
                let ips: Vec<String> = found.iter().map(|a| a.ip().to_string()).collect();
                Err(format!(
                    "{name} resolves to [{}], not loopback; map it to 127.0.0.1 in the hosts file",
                    ips.join(", ")
                ))
            }
        }
        Err(_) => Err(format!(
            "{name} does not resolve; map it to 127.0.0.1 in the hosts file"
        )),
    }
}

/// Directories other local users can usually read or write.
fn shared_roots() -> Vec<PathBuf> {
    let mut roots = vec![std::env::temp_dir()];
    for name in ["PUBLIC", "ALLUSERSPROFILE"] {
        if let Some(path) = std::env::var_os(name) {
            roots.push(PathBuf::from(path));
        }
    }
    if cfg!(unix) {
        roots.extend(["/tmp", "/var/tmp", "/dev/shm"].map(PathBuf::from));
    }
    roots.into_iter().map(|root| resolve(&root)).collect()
}

/// Canonicalizes the nearest existing ancestor and re-appends the rest, so a location that does
/// not exist yet compares like the canonical roots.
fn resolve(path: &Path) -> PathBuf {
    let absolute = std::path::absolute(path).unwrap_or_else(|_| path.to_path_buf());
    for ancestor in absolute.ancestors() {
        if let Ok(canonical) = ancestor.canonicalize() {
            let rest = absolute.strip_prefix(ancestor).unwrap_or(Path::new(""));
            return canonical.join(rest);
        }
    }
    absolute
}

/// Why `location` is unsafe for unencrypted keys, if it is.
pub(crate) fn location_exposure(location: &Path) -> Vec<String> {
    let resolved = resolve(location);
    let mut problems: Vec<String> = shared_roots()
        .into_iter()
        .filter(|root| resolved.starts_with(root))
        .map(|root| format!("it is inside the shared directory {}", root.display()))
        .collect();
    problems.extend(permission_problems(&resolved));
    problems
}

#[cfg(unix)]
fn permission_problems(path: &Path) -> Vec<String> {
    use std::os::unix::fs::PermissionsExt as _;
    match std::fs::metadata(path) {
        Ok(metadata) if metadata.permissions().mode() & 0o077 != 0 => vec![format!(
            "its mode {:o} lets other users read or write it (use chmod 700)",
            metadata.permissions().mode() & 0o777
        )],
        _ => Vec::new(),
    }
}

#[cfg(not(unix))]
fn permission_problems(_path: &Path) -> Vec<String> {
    // Windows ACLs are not inspected; the shared-directory check above still applies.
    Vec::new()
}

fn port(address: SocketAddr) -> String {
    match TcpListener::bind(address) {
        Ok(_) => format!("{address} is free"),
        Err(error) => format!("{address} is unavailable ({error}); is azcipher already running?"),
    }
}

pub fn run(cli: &Cli, args: &DoctorArgs) -> Result<ExitCode, AppError> {
    println!("azcipher {}", env!("CARGO_PKG_VERSION"));
    println!("WARNING: {UNENCRYPTED_AT_REST_WARNING}");
    let location = cli.location();
    let in_memory = cli.runtime.in_memory.unwrap_or(false);
    let store = location.join(STORE_FILE);
    println!(
        "storage: {} (location {})",
        if in_memory {
            "in memory".to_owned()
        } else if store.is_file() {
            format!("SQLite at {}", store.display())
        } else {
            format!("SQLite at {} (not created yet)", store.display())
        },
        location.display()
    );
    let mut warnings = 0;
    if location.exists() || cli.runtime.location.is_some() {
        for problem in location_exposure(&location) {
            warnings += 1;
            println!(
                "WARNING: --location {} is shared or world-readable: {problem}",
                location.display()
            );
        }
    }
    println!("data plane: {}", port(cli.data_addr()));
    println!("admin: {}", port(cli.runtime_config()?.admin_addr));
    let ca = location.join(CA_CERTIFICATE_FILE);
    if cli.endpoint.insecure_http {
        println!("tls: off (--insecure-http); most Key Vault SDKs refuse plain HTTP");
    } else if ca.is_file() {
        println!("tls: local CA certificate at {}", ca.display());
    } else {
        println!("tls: no local CA yet; `azcipher serve --tls-generate` creates one");
    }
    if !cli.bind().is_loopback() {
        warnings += 1;
        println!(
            "WARNING: --bind {} is not loopback; direct exposure to untrusted networks is unsupported",
            cli.bind()
        );
    }
    println!("{warnings} location/bind warning(s)");
    if args.advertise_hosts.is_empty() {
        println!("hosts-file mode: off (see `serve --advertise-host`)");
    }
    for host in &args.advertise_hosts {
        match loopback_resolution(host.host(), host.port().unwrap_or(cli.data_addr().port())) {
            Ok(line) => println!("hosts-file mode: {line}"),
            Err(problem) => println!("WARNING: hosts-file mode: {problem}"),
        }
    }
    // Most SDKs resolve through the same system resolver as this check.
    match loopback_resolution(
        &cli.vault_suffix()
            .vault_host(&ServiceConfig::default().default_vault),
        cli.data_addr().port(),
    ) {
        Ok(line) => println!("named vault hosts: {line}"),
        Err(problem) => println!("WARNING: named vault hosts: {problem}"),
    }
    Ok(ExitCode::SUCCESS)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn temporary_directories_are_flagged_as_shared() {
        let problems = location_exposure(&std::env::temp_dir().join("azcipher-doctor"));
        assert!(
            problems
                .iter()
                .any(|problem| problem.contains("shared directory")),
            "{problems:?}"
        );
    }
}
