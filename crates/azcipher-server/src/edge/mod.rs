//! The HTTP and HTTPS edge around [`VaultService`] ([ADR-0006], [ADR-0009]).
//!
//! [`Platform`] is the `fundle` bundle of shared services every listener is built from. [`start`]
//! binds the data-plane and admin listeners on the current `arty` runtime and serves them until
//! the [`Shutdown`] latch triggers. [`BackgroundServer`] runs the same edge on its own runtime
//! thread, for embedding and loopback tests.
//!
//! [ADR-0006]: https://github.com/monk-eee/azcipher/blob/main/docs/adr.d/0006-adopt-microsoft-oxidizer-and-arty-platform.md
//! [ADR-0009]: https://github.com/monk-eee/azcipher/blob/main/docs/adr.d/0009-server-routing-auth-and-replay-harness.md

pub mod admin;
pub mod data;
pub mod directory;
pub mod host_reg;
pub mod identity;
pub mod msi;
mod outbound;
pub mod runtime;
pub mod serve;
#[cfg(target_os = "linux")]
pub(crate) mod signing;
pub mod store;
mod ui;

use crate::{Clock, telemetry};
use admin::AdminPlane;
use azuniverse_runtime::PanicGuard;
pub use azuniverse_runtime::{
    AdminAccess, AdminAuth, AdminToken, HealthRegistry, Readiness, Shutdown,
};
use data::{DataPlane, EdgeMetrics};
use identity::JwksAuth;
use msi::ManagedIdentity;
use ohno::{AppError, IntoAppError as _, app_err};
use runtime::{JoinHandle, RuntimeOptions};
use serde_json::{Map, Value};
use serve::Listener;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::mpsc;
use tokio_rustls::rustls::ServerConfig;

pub use store::{EdgeService, EdgeStore};

/// Shared services, built in dependency order and checked at compile time by `fundle`.
#[fundle::bundle]
pub struct Platform {
    clock: Arc<dyn Clock>,
    service: Arc<EdgeService>,
    jwks: Option<Arc<JwksAuth>>,
    metrics: Arc<EdgeMetrics>,
    readiness: Readiness,
    health: HealthRegistry,
}

impl Platform {
    pub fn service(&self) -> &Arc<EdgeService> {
        &self.service
    }

    pub fn readiness(&self) -> &Readiness {
        &self.readiness
    }

    /// A platform around `service`, sharing its clock, with `--auth jwks` validation if given.
    pub fn assemble(service: Arc<EdgeService>, jwks: Option<Arc<JwksAuth>>) -> Self {
        Self::builder()
            .service(|_| Arc::clone(&service))
            .clock(|x| x.service().clock())
            .jwks(|_| jwks.clone())
            .metrics(|_| Arc::new(EdgeMetrics::default()))
            .readiness(|_| Readiness::new())
            .health(|_| HealthRegistry::new())
            .build()
    }
}

/// Where and how to listen.
#[derive(Debug, Default)]
pub struct EdgeConfig {
    pub data: Option<SocketAddr>,
    pub admin: Option<SocketAddr>,
    /// HTTPS identity for the data plane; `None` is `--insecure-http`.
    pub tls: Option<ServerConfig>,
    /// Extra `/status` fields; never secrets.
    pub status: Map<String, Value>,
    /// `--managed-identity`: served on the admin listener.
    pub identity: Option<Arc<ManagedIdentity>>,
    /// Who may call the admin listener.
    pub access: AdminAccess,
    /// The bearer token every admin route except `/healthz` and `/readyz` requires
    /// (azuniverse ADR-0031). Without one, [`start`] generates a random token, so the admin API
    /// is never open.
    pub admin_auth: Option<AdminAuth>,
}

/// Bound listeners and their serving tasks.
pub struct Started {
    pub data_url: String,
    pub admin_url: String,
    pub data_addr: SocketAddr,
    pub admin_addr: SocketAddr,
    tasks: Vec<JoinHandle<Result<(), AppError>>>,
}

impl Started {
    /// Waits for both listeners to drain after shutdown.
    pub async fn join(self) -> Result<(), AppError> {
        for task in self.tasks {
            task.await.into_app_err("listener task failed")??;
        }
        Ok(())
    }
}

fn loopback(port: u16) -> SocketAddr {
    SocketAddr::from(([127, 0, 0, 1], port))
}

/// Binds the data and admin listeners and serves them on `arty` workers until `shutdown`.
/// Call on a runtime started by [`runtime::block_on`]. Readiness is left to the caller.
pub async fn start(
    platform: &Platform,
    config: EdgeConfig,
    shutdown: &Shutdown,
) -> Result<Started, AppError> {
    let data = Listener::bind(config.data.unwrap_or(loopback(10020)), config.tls).await?;
    let admin = Listener::bind(config.admin.unwrap_or(loopback(10021)), None).await?;
    let (data_addr, admin_addr) = (data.local_addr()?, admin.local_addr()?);
    let (data_url, admin_url) = (data.url()?, admin.url()?);
    // Every change is one transaction and no lock stays poisoned, so a panic ends only its own
    // request (azuniverse ADR-0019).
    let panics = PanicGuard::new(telemetry::request_panicked);
    platform.health.register(Arc::new(panics.clone()));
    let mut status = config.status;
    status.insert("data_url".into(), data_url.clone().into());
    let admin_auth = match config.admin_auth {
        Some(auth) => auth,
        None => AdminAuth::new(
            "azcipher",
            AdminToken::generate().into_app_err("could not generate an admin API token")?,
        ),
    };
    let admin_plane = AdminPlane::new(
        platform.readiness.clone(),
        platform.health.clone(),
        Arc::clone(&platform.metrics),
        Arc::clone(&platform.clock),
        status,
        admin_auth,
    );
    let admin_plane = admin_plane
        .with_access(config.access.for_listener(admin_addr))
        .with_identity(config.identity)
        .with_inventory(Arc::clone(&platform.service))
        .with_panics(panics.clone());
    admin_plane.set_admin_url(admin_url.clone());
    let data_plane = DataPlane::new(
        Arc::clone(&platform.service),
        platform.jwks.clone(),
        Arc::clone(&platform.metrics),
    )
    .with_panics(panics);
    platform.health.register_bound("data-plane");
    platform.health.register_bound("admin");
    let tasks = vec![
        runtime::spawn(serve::serve(data, Arc::new(data_plane), shutdown.clone())),
        runtime::spawn(serve::serve(admin, Arc::new(admin_plane), shutdown.clone())),
    ];
    Ok(Started {
        data_url,
        admin_url,
        data_addr,
        admin_addr,
        tasks,
    })
}

/// An edge running on its own `arty` runtime thread; dropping it shuts the edge down.
pub struct BackgroundServer {
    pub data_url: String,
    pub admin_url: String,
    shutdown: Shutdown,
    thread: Option<std::thread::JoinHandle<Result<(), AppError>>>,
}

impl BackgroundServer {
    /// Starts `platform` with `config` and returns once both listeners are bound and ready.
    pub fn start(
        options: RuntimeOptions,
        platform: Platform,
        config: EdgeConfig,
    ) -> Result<Self, AppError> {
        let shutdown = Shutdown::new();
        let (bound, urls) = mpsc::channel();
        let stop = shutdown.clone();
        let thread = std::thread::Builder::new()
            .name("azcipher-edge".into())
            .spawn(move || {
                runtime::block_on(options, move || async move {
                    let started = match start(&platform, config, &stop).await {
                        Ok(started) => started,
                        Err(error) => {
                            let _ = bound.send(Err(error.to_string()));
                            return Ok(());
                        }
                    };
                    platform.readiness.set_ready(true);
                    let _ = bound.send(Ok((started.data_url.clone(), started.admin_url.clone())));
                    started.join().await
                })?
            })
            .into_app_err("could not start the edge thread")?;
        let (data_url, admin_url) = urls
            .recv()
            .into_app_err("the edge thread stopped before binding")?
            .map_err(|error| app_err!("{error}"))?;
        Ok(Self {
            data_url,
            admin_url,
            shutdown,
            thread: Some(thread),
        })
    }

    /// Stops accepting, drains connections and joins the runtime thread.
    pub fn stop(mut self) -> Result<(), AppError> {
        self.halt()
    }

    fn halt(&mut self) -> Result<(), AppError> {
        self.shutdown.trigger();
        match self.thread.take() {
            Some(thread) => thread
                .join()
                .map_err(|_| app_err!("the edge thread panicked"))?,
            None => Ok(()),
        }
    }
}

impl Drop for BackgroundServer {
    fn drop(&mut self) {
        let _ = self.halt();
    }
}
