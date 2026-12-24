//! The accept seam: Tokio sockets and `tokio-rustls`, with every connection
//! served by `hyper` on an `arty` worker ([ADR-0006]).
//!
//! The loop accepts on the reactor, spreads connections across workers, bounds open
//! connections and header-read time, and shuts down gracefully: it stops accepting, lets
//! in-flight requests finish, and waits up to a drain deadline for connections to close.
//!
//! [ADR-0006]: https://github.com/monk-eee/azcipher/blob/main/docs/adr.d/0006-adopt-microsoft-oxidizer-and-arty-platform.md

use super::runtime;
use azuniverse_runtime::{PanicGuard, Shutdown};
use http_body_util::Full;
use hyper::body::{Bytes, Incoming};
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{Request, Response};
use hyper_util::rt::{TokioIo, TokioTimer};
use ohno::{AppError, IntoAppError as _};
use std::convert::Infallible;
use std::future::Future;
use std::io::ErrorKind;
use std::net::SocketAddr;
use std::pin::pin;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpListener;
use tokio::sync::{Semaphore, watch};
use tokio_rustls::TlsAcceptor;
use tokio_rustls::rustls::ServerConfig;

/// Response bodies are always fully buffered: Key Vault responses are small JSON documents.
pub type Body = Full<Bytes>;

/// Open connections per listener; further clients wait in the accept backlog.
pub const MAX_CONNECTIONS: usize = 512;
const HEADER_READ_TIMEOUT: Duration = Duration::from_secs(30);
const TLS_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
/// How long shutdown waits for in-flight requests before the runtime cancels them.
const DRAIN_TIMEOUT: Duration = Duration::from_secs(30);
/// Back-off after an accept error that is not about one connection (such as `EMFILE`).
const ACCEPT_BACKOFF: Duration = Duration::from_secs(1);

/// Answers one HTTP request. Implementations decode once and must not block the worker.
pub trait Handler: Send + Sync + 'static {
    fn call(
        self: Arc<Self>,
        request: Request<Incoming>,
    ) -> impl Future<Output = Response<Body>> + Send;

    /// Keeps a panic in one connection from ending the process. A handler that returns one
    /// uses it for each request too, so that the client gets a 500.
    fn panics(&self) -> Option<&PanicGuard> {
        None
    }
}

/// A bound TCP listener, optionally terminating TLS.
pub struct Listener {
    tcp: TcpListener,
    tls: Option<TlsAcceptor>,
}

impl Listener {
    /// Binds `address` on the current reactor. `tls` selects HTTPS; ALPN is set to HTTP/1.1.
    pub async fn bind(address: SocketAddr, tls: Option<ServerConfig>) -> Result<Self, AppError> {
        let tcp = TcpListener::bind(address)
            .await
            .into_app_err(format!("could not bind {address}"))?;
        let tls = tls.map(|mut config| {
            config.alpn_protocols = vec![b"http/1.1".to_vec()];
            TlsAcceptor::from(Arc::new(config))
        });
        Ok(Self { tcp, tls })
    }

    pub fn local_addr(&self) -> Result<SocketAddr, AppError> {
        self.tcp
            .local_addr()
            .into_app_err("listener has no address")
    }

    /// `https://addr` or `http://addr`.
    pub fn url(&self) -> Result<String, AppError> {
        let scheme = if self.tls.is_some() { "https" } else { "http" };
        Ok(format!("{scheme}://{}", self.local_addr()?))
    }
}

/// Serves `handler` on `listener` until `shutdown` triggers and every connection has closed.
pub async fn serve<H: Handler>(
    listener: Listener,
    handler: Arc<H>,
    shutdown: Shutdown,
) -> Result<(), AppError> {
    let Listener { tcp, tls } = listener;
    let permits = Arc::new(Semaphore::new(MAX_CONNECTIONS));
    let (closed, open) = watch::channel(());
    loop {
        let permit = tokio::select! {
            permit = Arc::clone(&permits).acquire_owned() => permit.into_app_err("connection limiter closed")?,
            () = shutdown.wait() => break,
        };
        let (stream, _) = tokio::select! {
            accepted = tcp.accept() => match accepted {
                Ok(accepted) => accepted,
                // A client that resets before accept completes is not a server failure.
                Err(error) if matches!(
                    error.kind(),
                    ErrorKind::ConnectionAborted | ErrorKind::ConnectionReset | ErrorKind::Interrupted
                ) => continue,
                // Resource exhaustion persists; retrying at once would spin the worker.
                Err(_) => {
                    tokio::select! {
                        () = tokio::time::sleep(ACCEPT_BACKOFF) => continue,
                        () = shutdown.wait() => break,
                    }
                }
            },
            () = shutdown.wait() => break,
        };
        let (handler, shutdown, open, tls) = (
            Arc::clone(&handler),
            shutdown.clone(),
            open.clone(),
            tls.clone(),
        );
        let panics = handler.panics().cloned();
        let work = async move {
            let _permit = permit;
            match tls {
                Some(acceptor) => {
                    let handshake =
                        tokio::time::timeout(TLS_HANDSHAKE_TIMEOUT, acceptor.accept(stream)).await;
                    if let Ok(Ok(stream)) = handshake {
                        connection(stream, handler, shutdown).await;
                    }
                }
                None => connection(stream, handler, shutdown).await,
            }
            drop(open);
        };
        drop(runtime::spawn_balanced(async move {
            match panics {
                // It's already in the log, and the connection is closed by now.
                Some(panics) => drop(panics.run(work).await),
                None => work.await,
            }
        }));
    }
    drop(open);
    drop(tcp);
    // A client stalled mid-request must not hold shutdown forever; the runtime cancels it.
    let _ = tokio::time::timeout(DRAIN_TIMEOUT, closed.closed()).await;
    Ok(())
}

async fn connection<IO, H>(io: IO, handler: Arc<H>, shutdown: Shutdown)
where
    IO: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    H: Handler,
{
    let service = service_fn(move |request| {
        let handler = Arc::clone(&handler);
        async move { Ok::<_, Infallible>(handler.call(request).await) }
    });
    let mut builder = http1::Builder::new();
    builder
        .timer(TokioTimer::new())
        .header_read_timeout(HEADER_READ_TIMEOUT);
    let mut connection = pin!(builder.serve_connection(TokioIo::new(io), service));
    let mut stopping = pin!(shutdown.wait());
    let mut draining = false;
    loop {
        tokio::select! {
            // A client error ends only its own connection.
            _ = connection.as_mut() => break,
            () = &mut stopping, if !draining => {
                draining = true;
                connection.as_mut().graceful_shutdown();
            }
        }
    }
}
