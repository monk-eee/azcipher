//! `azcipher serve`: one [`VaultService`] behind the `arty` data-plane and admin listeners.

use super::{CA_CERTIFICATE_FILE, Cli, STORE_FILE};
use crate::edge::directory::{DIRECTORY_SECRET_ENV, GraphDirectory};
use crate::edge::host_reg::{self, HostRegistration};
use crate::edge::identity::{JwksAuth, KeySource, TokenSource};
use crate::edge::msi::{MANAGED_IDENTITY_PATH, ManagedIdentity};
use crate::edge::runtime::{self, RuntimeOptions, StorePool};
use crate::edge::store::STORE_READERS;
use crate::edge::{self, EdgeConfig, EdgeService, EdgeStore, Platform, Shutdown};
use crate::telemetry::{self, LineProcessor};
use crate::{
    AuthMode, AuthzMode, Clock, FaultConfig, Seed, ServiceConfig, SystemClock, VaultService,
    VaultSku,
};
use azcipher_store::{MemoryVaultStore, RetentionDays};
use azcipher_wire::{AdvertisedHost, VaultSuffix};
use azuniverse_runtime::{
    AdminAccess, AdminAccessArgs, AdminAuth, AdminToken, DroppedLines, LogSettings, LogWriter,
    RuntimeConfig, prepare_data_dir, shutdown_on_signal, write_public_file,
};
use azuniverse_tls::{HostCertificates, LocalCa, Settings, TlsOptions};
use clap::{Args, ValueEnum};
use ohno::{AppError, IntoAppError as _, app_err};
use serde_json::{Map, Value, json};
use std::io::Write as _;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime};
use tokio_rustls::rustls::ServerConfig;

/// How often deleted objects are purged and due rotations run (spec §7).
const MAINTENANCE_INTERVAL: Duration = Duration::from_secs(30);

#[derive(Args, Debug, Clone)]
pub struct ServeArgs {
    /// Linux only: serve one externally held RS256 key using a public JSON descriptor.
    #[cfg(target_os = "linux")]
    #[arg(long, value_name = "PATH")]
    pub external_signer: Option<PathBuf>,
    /// `standard` rejects `-HSM` key types.
    #[arg(long, value_enum, default_value_t = SkuArg::Premium)]
    pub sku: SkuArg,
    /// Soft-delete retention before scheduled purge.
    #[arg(long, default_value_t = 90, value_parser = clap::value_parser!(u32).range(7..=90))]
    pub soft_delete_days: u32,
    /// Purge returns 403 until retention ends (not implemented yet; refused at startup).
    #[arg(long)]
    pub purge_protection: bool,
    /// Bearer token validation.
    #[arg(long, value_enum, default_value_t = AuthArg::Basic)]
    pub auth: AuthArg,
    /// JWKS document that signs tokens from the `--jwks-issuer` issuers (`--auth jwks`).
    #[arg(long, value_name = "PATH", conflicts_with = "jwks_url")]
    pub jwks_file: Option<PathBuf>,
    /// Live JWKS URL, fetched on first use and refreshed when keys rotate, that signs tokens from
    /// the `--jwks-issuer` issuers (`--auth jwks`; HTTPS or loopback HTTP).
    #[arg(long, value_name = "URL", conflicts_with = "jwks_file")]
    pub jwks_url: Option<String>,
    /// Token issuer signed by `--jwks-file` or `--jwks-url` (`--auth jwks`); repeatable.
    #[arg(long = "jwks-issuer", value_name = "URL")]
    pub jwks_issuers: Vec<String>,
    /// Another token source: a JWKS URL (HTTPS or loopback HTTP) or file and the issuers whose
    /// tokens it signs, for example `url=https://login.example/keys,issuer=https://login.example/t/`
    /// (`--auth jwks`). A token is checked only against the keys of its own issuer's source, and
    /// each issuer belongs to one source. Repeatable.
    #[arg(
        long = "jwks-source",
        value_name = "url=URL|file=PATH,issuer=ISSUER[,issuer=ISSUER]",
        value_parser = TokenSource::parse
    )]
    pub jwks_sources: Vec<TokenSource>,
    /// Serve an App Service managed-identity endpoint on the admin listener and trust its
    /// tokens (`--auth jwks`). Callers present the `AZCIPHER_IDENTITY_HEADER` value as
    /// `X-IDENTITY-HEADER`.
    #[arg(long)]
    pub managed_identity: bool,
    /// Optional Key Vault RBAC from token roles and `[[rbac]]` seed entries.
    #[arg(long, value_enum, default_value_t = AuthzArg::Off)]
    pub authz: AuthzArg,
    /// Resolve `[[rbac]]` entries that name groups through the Microsoft Graph v1.0 directory
    /// at this URL, for example Azguard (`--authz roles`; HTTPS or loopback HTTP). Off by default.
    #[arg(long, value_name = "URL")]
    pub directory_url: Option<String>,
    /// The app this vault uses to call `--directory-url`. Its secret comes from
    /// `AZCIPHER_DIRECTORY_CLIENT_SECRET`.
    #[arg(long, value_name = "CLIENT_ID")]
    pub directory_client_id: Option<String>,
    /// Additional vault addressed as `<name>.vault.localhost`; repeatable.
    #[arg(long = "vault", value_name = "NAME")]
    pub vaults: Vec<String>,
    /// Hosts-file mode: also answer on this DNS name (for example
    /// `myvault.vault.azure.net`, mapped to loopback in the hosts file) and add it to the
    /// `--tls-generate` certificate. A first label naming a `--vault` addresses that vault;
    /// any other addresses the default vault. Repeatable.
    #[arg(long = "advertise-host", value_name = "HOST[:PORT]", value_parser = AdvertisedHost::parse)]
    pub advertise_hosts: Vec<AdvertisedHost>,
    /// Issue the HTTPS identity from the local CA under the location.
    #[arg(long)]
    pub tls_generate: bool,
    /// PEM certificate chain for HTTPS.
    #[arg(long, value_name = "PATH")]
    pub tls_cert: Option<PathBuf>,
    /// PEM private key for HTTPS.
    #[arg(long, value_name = "PATH")]
    pub tls_key: Option<PathBuf>,
    /// PKCS#12 identity for HTTPS.
    #[arg(long, value_name = "PATH")]
    pub tls_pfx: Option<PathBuf>,
    /// Password for `--tls-pfx`.
    #[arg(long, value_name = "PASSWORD")]
    pub tls_pfx_password: Option<String>,
    /// Open the Seismograph runtime monitor (off by default; no diagnostics socket otherwise).
    #[arg(long)]
    pub monitor: bool,
    #[command(flatten)]
    pub access: AdminAccessArgs,
    /// Gracefully stop when the supervising process closes standard input.
    #[arg(long)]
    pub shutdown_on_stdin_eof: bool,
}

#[derive(ValueEnum, Debug, Clone, Copy, PartialEq, Eq)]
pub enum SkuArg {
    Standard,
    Premium,
}

#[derive(ValueEnum, Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthArg {
    Off,
    Basic,
    Jwks,
}

#[derive(ValueEnum, Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthzArg {
    Off,
    Roles,
}

/// Environment variable holding the `--managed-identity` header secret (never a flag, so it
/// stays out of process listings).
pub const IDENTITY_HEADER_ENV: &str = "AZCIPHER_IDENTITY_HEADER";

/// Comma-separated names added to `--allow-admin-host`.
const ALLOW_ADMIN_HOST_ENV: &str = "AZCIPHER_ALLOW_ADMIN_HOST";

/// Everything `serve` resolved before the runtime starts.
struct Plan {
    #[cfg(target_os = "linux")]
    external: Option<Arc<crate::external::Signer>>,
    config: RuntimeConfig,
    service: ServiceConfig,
    retention: RetentionDays,
    clock: Arc<dyn Clock>,
    tls: Option<Settings>,
    location: PathBuf,
    /// The SQLite store directory; `None` is `--in-memory`.
    storage: Option<PathBuf>,
    jwks: Option<Jwks>,
    directory: Option<DirectoryPlan>,
    seed: Option<Seed>,
    /// Optional supervising `azuniverse` host admin URL (`AZUNIVERSE_ADMIN_URL`).
    host_admin_url: Option<String>,
    /// The host's admin token for registration, or why it couldn't be read.
    host_token: Result<Option<AdminToken>, String>,
    access: AdminAccess,
    /// The admin API token; for `--in-memory` it also owns the temporary token folder.
    admin_auth: AdminAuth,
}

/// `--auth jwks` trust: every token source and the local managed identity.
struct Jwks {
    sources: Vec<TokenSource>,
    identity: Option<Arc<ManagedIdentity>>,
}

/// `--directory-url`: where group assignments are resolved and the app that asks.
struct DirectoryPlan {
    url: String,
    client_id: String,
    client_secret: String,
}

fn plan(cli: &Cli, args: &ServeArgs) -> Result<Plan, AppError> {
    let config = cli.runtime_config()?;
    // `resolve` checked the admin listener; the data plane shares the bind address.
    azuniverse_runtime::validate_bind_safety(
        &[cli.data_addr().ip(), config.admin_addr.ip()],
        config.test_clock.is_enabled(),
        config.fault_injection,
    )
    .into_app_err("invalid serve flags")?;
    // `off` and `basic` trust unsigned claims (and `off` admits anonymous callers).
    if args.auth != AuthArg::Jwks && !config.bind.is_loopback() {
        return Err(app_err!(
            "--auth off and --auth basic do not verify token signatures and require a loopback \
             --bind; use --auth jwks"
        ));
    }
    if args.purge_protection {
        return Err(app_err!(
            "--purge-protection is not implemented yet; purge is always allowed after delete"
        ));
    }
    let tls = Settings::resolve(
        TlsOptions {
            cert: args.tls_cert.clone(),
            key: args.tls_key.clone(),
            pfx: args.tls_pfx.clone(),
            pfx_password: args.tls_pfx_password.clone(),
            generate: Some(args.tls_generate),
        },
        TlsOptions::default(),
    )
    .into_app_err("invalid TLS flags")?;
    match (&tls, cli.endpoint.insecure_http) {
        (Some(_), true) => return Err(app_err!("--insecure-http conflicts with --tls-* flags")),
        (None, false) => {
            return Err(app_err!(
                "choose HTTPS (--tls-generate, --tls-cert/--tls-key or --tls-pfx) or --insecure-http"
            ));
        }
        _ => {}
    }
    let vault_suffix = cli.vault_suffix();
    let domain = vault_suffix.vault_domain();
    if let Some(host) = args
        .advertise_hosts
        .iter()
        .find(|host| host.host() == domain || host.host().ends_with(&format!(".{domain}")))
    {
        return Err(app_err!(
            "--advertise-host {} is under {domain}, which the named vault hosts already use",
            host.host()
        ));
    }
    let clock: Arc<dyn Clock> = match config.test_clock.to_clock() {
        Some(clock) => Arc::new(clock),
        None => Arc::new(SystemClock),
    };
    let jwks = match args.auth {
        AuthArg::Jwks => {
            let identity = if args.managed_identity {
                let header = std::env::var(IDENTITY_HEADER_ENV).map_err(|_| {
                    app_err!("--managed-identity requires {IDENTITY_HEADER_ENV} in the environment")
                })?;
                let base_url = format!("http://{}", config.admin_addr);
                Some(Arc::new(ManagedIdentity::new(
                    &base_url,
                    &header,
                    Arc::clone(&clock),
                )?))
            } else {
                None
            };
            if args.jwks_file.is_some() && args.jwks_url.is_some() {
                return Err(app_err!(
                    "--jwks-file and --jwks-url cannot be used together"
                ));
            }
            let keys = match (&args.jwks_file, &args.jwks_url) {
                (Some(file), _) => Some(KeySource::File(file.clone())),
                (None, Some(url)) => Some(KeySource::Url(JwksAuth::parse_url(url)?)),
                (None, None) => None,
            };
            let mut sources = Vec::new();
            match keys {
                Some(_) if args.jwks_issuers.is_empty() => {
                    return Err(app_err!(
                        "--jwks-file and --jwks-url require at least one --jwks-issuer"
                    ));
                }
                Some(keys) => sources.push(TokenSource {
                    keys,
                    issuers: args.jwks_issuers.clone(),
                }),
                None if !args.jwks_issuers.is_empty() => {
                    return Err(app_err!(
                        "--jwks-issuer requires --jwks-file or --jwks-url; use --jwks-source to \
                         pair other issuers with their keys"
                    ));
                }
                None => {}
            }
            sources.extend(args.jwks_sources.iter().cloned());
            if sources.is_empty() && identity.is_none() {
                return Err(app_err!(
                    "--auth jwks requires --jwks-file, --jwks-url, --jwks-source, or \
                     --managed-identity"
                ));
            }
            Some(Jwks { sources, identity })
        }
        _ if args.managed_identity => {
            return Err(app_err!("--managed-identity requires --auth jwks"));
        }
        _ => None,
    };
    #[cfg(target_os = "linux")]
    let external = if let Some(path) = &args.external_signer {
        if !cli.data_addr().ip().is_loopback()
            || !config.admin_addr.ip().is_loopback()
            || tls.is_none()
            || args.auth != AuthArg::Jwks
            || args.authz != AuthzArg::Roles
            || args.jwks_file.is_none()
            || args.jwks_issuers.len() != 1
            || !args.jwks_sources.is_empty()
            || args.managed_identity
            || args.monitor
            || !args.vaults.is_empty()
            || config.location.is_some()
            || config.seed.is_some()
            || config.test_clock.is_enabled()
            || config.fault_injection
        {
            return Err(app_err!(
                "--external-signer requires loopback HTTPS, --in-memory, --auth jwks, \
                 --jwks-file, one --jwks-issuer and --authz roles; no managed identity, \
                 extra vaults, seed, monitor, test clock or faults"
            ));
        }
        Some(Arc::new(crate::external::Signer::load(
            path,
            &args.advertise_hosts,
            &vault_suffix,
            &ServiceConfig::default().default_vault,
        )?))
    } else {
        None
    };
    let seed = config.seed.as_deref().map(Seed::load).transpose()?;
    let directory = match (&args.directory_url, &args.directory_client_id) {
        (Some(url), Some(client_id)) => {
            if args.authz != AuthzArg::Roles {
                return Err(app_err!("--directory-url requires --authz roles"));
            }
            let url = GraphDirectory::parse_url(url)?;
            let client_secret = std::env::var(DIRECTORY_SECRET_ENV).map_err(|_| {
                app_err!("--directory-url requires {DIRECTORY_SECRET_ENV} in the environment")
            })?;
            Some(DirectoryPlan {
                url,
                client_id: client_id.clone(),
                client_secret,
            })
        }
        (None, None) => None,
        _ => {
            return Err(app_err!(
                "--directory-url and --directory-client-id must be given together"
            ));
        }
    };
    let service = ServiceConfig {
        sku: match args.sku {
            SkuArg::Standard => VaultSku::Standard,
            SkuArg::Premium => VaultSku::Premium,
        },
        auth: match args.auth {
            AuthArg::Off => AuthMode::Off,
            AuthArg::Basic => AuthMode::Basic,
            AuthArg::Jwks => AuthMode::Jwks,
        },
        authz: match args.authz {
            AuthzArg::Off => AuthzMode::Off,
            AuthzArg::Roles => AuthzMode::Roles,
        },
        vaults: args.vaults.clone(),
        advertise_hosts: args.advertise_hosts.clone(),
        vault_suffix,
        faults: FaultConfig {
            enabled: config.fault_injection,
            seed: config.fault_seed,
        },
        ..ServiceConfig::default()
    };
    let access = args
        .access
        .clone()
        .resolve(std::env::var(ALLOW_ADMIN_HOST_ENV).ok().as_deref())
        .into_app_err("invalid AZCIPHER_ALLOW_ADMIN_HOST")?;
    let host_admin_url = std::env::var(host_reg::ADMIN_URL_ENV)
        .ok()
        .map(|value| value.trim().to_owned())
        .filter(|value| !value.is_empty());
    let host_token = host_reg::host_token(
        std::env::var(host_reg::HOST_TOKEN_ENV).ok().as_deref(),
        std::env::var_os(host_reg::HOST_TOKEN_FILE_ENV).as_deref(),
    );
    // Last, so a refused start leaves no generated token behind.
    let admin_auth = config
        .load_admin_token()
        .into_app_err("could not load the admin API token")?;
    Ok(Plan {
        #[cfg(target_os = "linux")]
        external,
        retention: RetentionDays::new(args.soft_delete_days)
            .ok_or_else(|| app_err!("--soft-delete-days must be 7 to 90"))?,
        storage: config.location.clone(),
        config,
        service,
        clock,
        tls,
        location: cli.location(),
        jwks,
        directory,
        seed,
        host_admin_url,
        host_token,
        access,
        admin_auth,
    })
}

/// Requests never wait for whoever reads the log. Drain the writer before the process ends.
fn install_logging(settings: &LogSettings) -> Result<LogWriter, AppError> {
    let format = settings.format;
    let notice = move |dropped: &DroppedLines| telemetry::dropped_line(format, dropped);
    let log = match &settings.file {
        Some(path) => LogWriter::start_file(
            std::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(path)
                .into_app_err("could not open --log-file")?,
            notice,
        ),
        None => LogWriter::start(std::io::stderr(), notice),
    }
    .into_app_err("could not start the log writer")?;
    if settings.file.is_none() {
        log.catch_panics();
    } else {
        telemetry::write_panics_at_once(log.clone());
    }
    telemetry::install(telemetry::build_sink(LineProcessor::new(
        format,
        Box::new(log.clone()),
    )));
    Ok(log)
}

struct PreparedTls {
    config: ServerConfig,
    ca_file: Option<PathBuf>,
}

/// Loads or issues the HTTPS identity and exports the public CA certificate (file I/O and
/// key generation: run on the blocking pool).
///
/// A generated identity selects its leaf by server name: the local CA issues one for
/// `*.vault.<suffix>`, the hosts SDKs use, and every other client, including one that connects
/// by IP address, gets the loopback leaf, which also names every `*.vault.localhost` vault and
/// `--advertise-host`. A supplied certificate is used as given but must name every
/// `<vault>.vault.<suffix>` host.
fn prepare_tls(
    settings: &Settings,
    location: &Path,
    service: &ServiceConfig,
) -> Result<PreparedTls, AppError> {
    prepare_data_dir(location).into_app_err("could not create the data directory")?;
    let suffix = &service.vault_suffix;
    if let Settings::Pem { .. } | Settings::Pfx { .. } = settings {
        let names = settings
            .certificate_names()
            .into_app_err("could not read the TLS certificate")?;
        if let Some(host) = uncovered_vault_host(&names, suffix, service) {
            return Err(app_err!(
                "Azcipher serves {host}, which the TLS certificate doesn't name; \
                 add {} to its subject alternative names",
                suffix.wildcard()
            ));
        }
    }
    let mut sans = vec!["*.vault.localhost".to_owned()];
    sans.extend(
        service
            .vaults
            .iter()
            .map(|vault| format!("{vault}.vault.localhost")),
    );
    sans.extend(
        service
            .advertise_hosts
            .iter()
            .map(|host| host.host().to_owned()),
    );
    let sans: Vec<&str> = sans.iter().map(String::as_str).collect();
    let prepared = match settings {
        Settings::Generate => named_hosts_tls(location, &sans, suffix)?,
        _ => settings
            .build(location, &sans, SystemTime::now())
            .into_app_err("could not prepare TLS")?,
    };
    let ca_file = match prepared.ca_certificate_pem {
        Some(pem) => {
            let path = location.join(CA_CERTIFICATE_FILE);
            write_public_file(&path, pem.as_bytes())
                .into_app_err("could not export the local CA certificate")?;
            telemetry::record(telemetry::LocalCaExported {
                path: path.display().to_string(),
            });
            Some(std::path::absolute(&path).unwrap_or(path))
        }
        None => None,
    };
    Ok(PreparedTls {
        config: prepared.config,
        ca_file,
    })
}

/// The local CA's leaf for `*.vault.<suffix>`, chosen by server name, with the loopback leaf
/// naming `sans` for every other client.
fn named_hosts_tls(
    location: &Path,
    sans: &[&str],
    suffix: &VaultSuffix,
) -> Result<azuniverse_tls::PreparedTls, AppError> {
    let now = SystemTime::now();
    let ca = LocalCa::load_or_create(location, now).into_app_err("could not load the local CA")?;
    let loopback = ca
        .issue_server(sans, now)
        .into_app_err("could not issue the loopback certificate")?;
    let ca_certificate_pem = Some(ca.certificate_pem().to_owned());
    // Leaves are reissued while serving, so they need the wall clock, never --test-clock.
    let config = HostCertificates::new(ca, &[&suffix.wildcard()], Box::new(SystemTime::now))
        .and_then(|hosts| hosts.with_fallback(&loopback))
        .and_then(HostCertificates::server_config)
        .into_app_err("could not prepare TLS for named vault hosts")?;
    Ok(azuniverse_tls::PreparedTls {
        config,
        ca_certificate_pem,
    })
}

/// The first vault host under `suffix` that no certificate name covers, exactly or by a
/// one-label wildcard.
fn uncovered_vault_host(
    names: &[String],
    suffix: &VaultSuffix,
    service: &ServiceConfig,
) -> Option<String> {
    let covers = |name: &str, host: &str| {
        name.eq_ignore_ascii_case(host)
            || name.strip_prefix("*.").is_some_and(|parent| {
                host.split_once('.')
                    .is_some_and(|(_, rest)| rest.eq_ignore_ascii_case(parent))
            })
    };
    std::iter::once(&service.default_vault)
        .chain(&service.vaults)
        .map(|vault| suffix.vault_host(vault))
        .find(|host| !names.iter().any(|name| covers(name, host)))
}

fn status_fields(plan: &Plan, storage: &str) -> Map<String, Value> {
    let mut fields = Map::new();
    let mut vaults = vec![Value::from(plan.service.default_vault.clone())];
    vaults.extend(plan.service.vaults.iter().cloned().map(Value::from));
    fields.insert("vaults".into(), vaults.into());
    let advertised: Vec<Value> = plan
        .service
        .advertise_hosts
        .iter()
        .map(|host| host.authority().into())
        .collect();
    fields.insert("advertise_hosts".into(), advertised.into());
    fields.insert(
        "addressing".into(),
        json!({ "suffix": plan.service.vault_suffix.as_str() }),
    );
    fields.insert(
        "sku".into(),
        format!("{:?}", plan.service.sku).to_lowercase().into(),
    );
    fields.insert(
        "auth".into(),
        format!("{:?}", plan.service.auth).to_lowercase().into(),
    );
    fields.insert(
        "authz".into(),
        format!("{:?}", plan.service.authz).to_lowercase().into(),
    );
    fields.insert("storage".into(), storage.into());
    fields.insert(
        "managed_identity".into(),
        plan.jwks
            .as_ref()
            .is_some_and(|jwks| jwks.identity.is_some())
            .into(),
    );
    fields.insert("encrypted_at_rest".into(), false.into());
    fields.insert("directory".into(), plan.directory.is_some().into());
    fields.insert("tls".into(), plan.tls.is_some().into());
    fields.insert("fault_injection".into(), plan.config.fault_injection.into());
    fields.insert(
        "test_clock".into(),
        plan.config.test_clock.is_enabled().into(),
    );
    fields
}

/// The `--auth jwks` validator over every token source and the managed identity's key.
fn jwks_auth(
    jwks: &Jwks,
    clock: Arc<dyn Clock>,
    vault_suffix: VaultSuffix,
) -> Result<JwksAuth, AppError> {
    let mut auth = JwksAuth::default().with_vault_suffix(vault_suffix);
    for source in &jwks.sources {
        auth = auth.trust(source, Arc::clone(&clock))?;
    }
    if let Some(identity) = &jwks.identity {
        auth = auth.trust_keys(
            identity.jwks().to_string().as_bytes(),
            vec![identity.issuer()],
            clock,
        )?;
    }
    Ok(auth)
}

pub fn run(cli: &Cli, args: &ServeArgs) -> Result<(), AppError> {
    let plan = plan(cli, args)?;
    let log = install_logging(&plan.config.log)?;
    let served = run_plan(cli, args, plan);
    telemetry::drain(&log);
    served
}

fn run_plan(cli: &Cli, args: &ServeArgs, plan: Plan) -> Result<(), AppError> {
    let identity = plan.jwks.as_ref().and_then(|jwks| jwks.identity.clone());
    let options = RuntimeOptions {
        monitor: args.monitor,
        ..RuntimeOptions::default()
    };
    let data = cli.data_addr();
    let admin = plan.config.admin_addr;
    let stdin_eof = args.shutdown_on_stdin_eof;
    let pool = match plan.storage {
        Some(_) => Some(StorePool::start("azcipher-store", STORE_READERS + 1)?),
        None => None,
    };
    let store_pool = pool.as_ref();
    let result = runtime::block_on(options, move || async move {
        let jwks = match &plan.jwks {
            Some(jwks) => Some(Arc::new(jwks_auth(
                jwks,
                Arc::clone(&plan.clock),
                plan.service.vault_suffix.clone(),
            )?)),
            None => None,
        };
        let store = match (&plan.storage, store_pool) {
            (Some(directory), Some(pool)) => {
                EdgeStore::open_sqlite(directory, STORE_FILE, plan.retention, pool).await?
            }
            _ => EdgeStore::from(MemoryVaultStore::new(plan.retention)),
        };
        telemetry::record(telemetry::UnencryptedAtRest {
            storage: store.kind().to_owned(),
        });
        let service =
            VaultService::new(store, plan.service.clone())?.with_clock(Arc::clone(&plan.clock));
        let service = match &plan.directory {
            Some(directory) => service.with_directory(Arc::new(GraphDirectory::new(
                &directory.url,
                directory.client_id.clone(),
                directory.client_secret.clone(),
            )?)),
            None => service,
        };
        #[cfg(target_os = "linux")]
        let service = VaultService {
            external: plan.external.clone(),
            ..service
        };
        let service = Arc::new(service);
        let served = serve(
            &plan,
            Arc::clone(&service),
            jwks,
            identity,
            data,
            admin,
            stdin_eof,
        )
        .await;
        // Every listener has drained; release the SQLite lock unless a straggler holds the
        // service (each committed write is already durable).
        if let Ok(service) = Arc::try_unwrap(service) {
            service
                .into_store()
                .close()
                .await
                .map_err(|error| app_err!("could not close the vault store: {error}"))?;
        }
        served
    });
    if let Some(pool) = pool {
        pool.stop()?;
    }
    result?
}

async fn serve(
    plan: &Plan,
    service: Arc<EdgeService>,
    jwks: Option<Arc<JwksAuth>>,
    identity: Option<Arc<ManagedIdentity>>,
    data: SocketAddr,
    admin: SocketAddr,
    stdin_eof: bool,
) -> Result<(), AppError> {
    let platform = Platform::assemble(service, jwks);
    if let Some(seed) = plan.seed.clone() {
        let service = Arc::clone(platform.service());
        let report = runtime::spawn_blocking(move || {
            runtime::wait(service.apply_seed(&seed, service.now()))
                .map_err(|failure| app_err!("seed failed: {failure}"))
        })
        .await
        .into_app_err("seed task failed")??;
        telemetry::record(telemetry::SeedApplied {
            created: report.created as u64,
            unchanged: report.unchanged as u64,
        });
    }
    let (tls, ca_file) = match plan.tls.as_ref() {
        Some(settings) => {
            let (settings, location, service) = (
                clone_settings(settings),
                plan.location.clone(),
                plan.service.clone(),
            );
            let prepared =
                runtime::spawn_blocking(move || prepare_tls(&settings, &location, &service))
                    .await
                    .into_app_err("TLS task failed")??;
            (Some(prepared.config), prepared.ca_file)
        }
        None => (None, None),
    };
    let is_tls = tls.is_some();
    let shutdown = Shutdown::new();
    let config = EdgeConfig {
        data: Some(data),
        admin: Some(admin),
        tls,
        status: status_fields(plan, platform.service().store().kind()),
        identity: identity.clone(),
        access: plan.access.clone(),
        admin_auth: Some(plan.admin_auth.clone()),
    };
    let started = edge::start(&platform, config, &shutdown).await?;
    for (listener, url) in [("data", &started.data_url), ("admin", &started.admin_url)] {
        telemetry::record(telemetry::Listening {
            listener,
            url: url.clone(),
        });
    }
    let token_file = plan.admin_auth.file().map(|path| {
        std::path::absolute(path)
            .unwrap_or_else(|_| path.to_owned())
            .display()
            .to_string()
    });
    match &token_file {
        Some(path) => telemetry::record(telemetry::AdminTokenFile { path: path.clone() }),
        None => telemetry::record(telemetry::AdminTokenVariable {
            variable: "AZCIPHER_ADMIN_TOKEN".to_owned(),
        }),
    }
    if plan.config.admin_moved_by_default() {
        telemetry::record(telemetry::AdminOnLoopback {
            admin_addr: started.admin_addr.to_string(),
            bind: plan.config.bind.to_string(),
        });
    }
    platform.readiness().set_ready(true);
    let host_reg = match &plan.host_admin_url {
        Some(url) => {
            let vault_url = super::vault_url(
                is_tls,
                started.data_addr,
                &plan.service.vault_suffix,
                &plan.service.default_vault,
            );
            HostRegistration::register(
                url,
                &plan.host_token,
                plan.admin_auth.token(),
                started.admin_addr,
                &vault_url,
                started.data_addr.port(),
                ca_file.as_deref(),
            )
            .await
        }
        None => None,
    };
    // Scripts read these lines to find ephemeral ports. One may close standard output once it
    // has what it needs, which must not end the server as `println!` would.
    let mut out = std::io::stdout();
    let _ = writeln!(out, "azcipher data plane: {}", started.data_url);
    let _ = writeln!(out, "azcipher admin: {}", started.admin_url);
    match &token_file {
        Some(path) => {
            let _ = writeln!(out, "azcipher admin token file: {path}");
        }
        None => {
            let _ = writeln!(out, "azcipher admin token variable: AZCIPHER_ADMIN_TOKEN");
        }
    }
    if identity.is_some() {
        let _ = writeln!(
            out,
            "azcipher identity endpoint: {}{MANAGED_IDENTITY_PATH}",
            started.admin_url
        );
    }
    let maintained = runtime::spawn(maintenance(
        Arc::clone(platform.service()),
        shutdown.clone(),
    ));
    let signals = shutdown.clone();
    drop(runtime::spawn(async move {
        let _ = shutdown_on_signal(signals, stdin_eof).await;
    }));
    let joined = started.join().await;
    if let Some(registration) = host_reg {
        registration.deregister().await;
    }
    let _ = maintained.await;
    telemetry::record(telemetry::Stopped);
    joined
}

/// `Settings` holds a zeroizing password and is not `Clone`; rebuild it for the blocking task.
fn clone_settings(settings: &Settings) -> Settings {
    match settings {
        Settings::Pem { cert, key } => Settings::Pem {
            cert: cert.clone(),
            key: key.clone(),
        },
        Settings::Pfx { path, password } => Settings::Pfx {
            path: path.clone(),
            password: password.clone(),
        },
        Settings::Generate => Settings::Generate,
    }
}

/// Purge sweeps and due key rotations on the shared clock, each pass on the blocking pool.
async fn maintenance(service: Arc<EdgeService>, shutdown: Shutdown) {
    loop {
        tokio::select! {
            () = tokio::time::sleep(MAINTENANCE_INTERVAL) => {}
            () = shutdown.wait() => return,
        }
        let service = Arc::clone(&service);
        let pass = runtime::spawn_blocking(move || runtime::wait(service.run_maintenance()));
        let failure = match pass.await {
            Ok(Ok(_)) => continue,
            Ok(Err(error)) => error.to_string(),
            Err(error) => error.to_string(),
        };
        telemetry::record(telemetry::MaintenanceFailed { error: failure });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_supplied_certificate_must_name_every_named_vault_host() {
        let suffix = VaultSuffix::parse("dev.localhost").unwrap();
        let service = ServiceConfig {
            vaults: vec!["orders".to_owned()],
            ..ServiceConfig::default()
        };
        let names = |list: &[&str]| list.iter().map(|&name| name.to_owned()).collect::<Vec<_>>();
        let uncovered = |list: &[&str]| uncovered_vault_host(&names(list), &suffix, &service);

        assert_eq!(uncovered(&["*.Vault.Dev.localhost"]), None);
        assert_eq!(
            uncovered(&["default.vault.dev.localhost", "ORDERS.vault.dev.localhost"]),
            None
        );
        assert_eq!(
            uncovered(&["default.vault.dev.localhost"]).as_deref(),
            Some("orders.vault.dev.localhost")
        );
        for list in [
            &["localhost", "*.vault.localhost"][..],
            &["*.dev.localhost"],
            &["*.vault.azcipher.localhost"],
        ] {
            assert_eq!(
                uncovered(list).as_deref(),
                Some("default.vault.dev.localhost"),
                "{list:?}"
            );
        }
    }
}
