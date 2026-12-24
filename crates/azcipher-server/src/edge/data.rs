//! The Key Vault data plane over HTTP ([ADR-0009]).
//!
//! Each request is decoded once: method, `Host`, raw path and query, headers and a body read
//! to at most [`MAX_BODY_BYTES`] + 1 bytes (the service applies the recorded rejection to an
//! oversized body). Under `--auth jwks` the edge verifies the bearer token; the service still
//! decides the challenge and RBAC. A `routerama` resolver picks the CPU-heavy operations (key
//! generation, private-key operations, certificate signing) that run on `arty`'s blocking pool;
//! everything else runs on the connection's worker. The service's status, headers and body are
//! written verbatim, plus an `x-ms-request-id`. A panic becomes a `500` with the ID that is in
//! the log.
//!
//! [ADR-0009]: https://github.com/monk-eee/azcipher/blob/main/docs/adr.d/0009-server-routing-auth-and-replay-harness.md

use super::identity::JwksAuth;
use super::runtime;
use super::serve::{Body, Handler};
use crate::error::Failure;
use crate::{MAX_BODY_BYTES, VaultRequest, VaultResponse, VaultService, request};
use azcipher_store::{UnixMillis, VaultStore};
use azuniverse_runtime::{PanicGuard, set_request_id};
use http_body_util::{BodyExt as _, Full};
use http_extensions::HeaderMapExt as _;
use hyper::body::{Bytes, Incoming};
use hyper::header::{AUTHORIZATION, HOST};
use hyper::{Request, Response};
use std::future::Future;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;
use tokio::sync::Semaphore;

/// How long a client may take to send a request body.
const BODY_READ_TIMEOUT: Duration = Duration::from_secs(60);

/// The transport-independent engine the edge calls; [`VaultService`] in production.
pub trait Dispatch: Send + Sync + 'static {
    /// One sample of the shared clock, stamped on the request.
    fn now(&self) -> UnixMillis;
    fn dispatch(&self, request: VaultRequest) -> impl Future<Output = VaultResponse> + Send;
}

impl<S: VaultStore + 'static> Dispatch for VaultService<S> {
    fn now(&self) -> UnixMillis {
        VaultService::now(self)
    }

    fn dispatch(&self, request: VaultRequest) -> impl Future<Output = VaultResponse> + Send {
        self.handle(request)
    }
}

/// CPU-heavy operations. The captures are only matched here; `VaultService` validates them.
mod offload {
    #![allow(
        dead_code,
        clippy::redundant_field_names,
        reason = "captures are validated by VaultService, not the edge; the routerama \
                  expansion initializes each capture as `name: name`"
    )]

    #[routerama::resolver]
    pub(super) enum Offload<'p> {
        #[route(POST, "/keys/{name}/create")]
        CreateKey { name: &'p str },
        #[route(POST, "/keys/{name}/rotate")]
        RotateKey { name: &'p str },
        #[route(PUT, "/keys/{name}")]
        ImportKey { name: &'p str },
        #[route(POST, "/keys/{name}/{version}/sign")]
        Sign { name: &'p str, version: &'p str },
        #[route(POST, "/keys/{name}/{version}/decrypt")]
        Decrypt { name: &'p str, version: &'p str },
        #[route(POST, "/keys/{name}/{version}/unwrapkey")]
        UnwrapKey { name: &'p str, version: &'p str },
        #[route(POST, "/certificates/{name}/create")]
        CreateCertificate { name: &'p str },
        #[route(POST, "/certificates/{name}/import")]
        ImportCertificate { name: &'p str },
        #[route(POST, "/certificates/{name}/pending/merge")]
        MergeCertificate { name: &'p str },
        // Restores load every private key in the blob before anything is written.
        #[route(POST, "/keys/restore")]
        RestoreKey,
        #[route(POST, "/certificates/restore")]
        RestoreCertificate,
    }
}

/// Whether `method path` runs on the blocking pool.
pub fn offloaded(method: &str, path: &str) -> bool {
    offload::Offload::resolver().resolve(method, path).is_ok()
}

/// Request and offload counters for `/metrics`.
#[derive(Debug, Default)]
pub struct EdgeMetrics {
    requests: AtomicU64,
    offloaded: AtomicU64,
    /// `1xx`..`5xx` response counts.
    statuses: [AtomicU64; 5],
}

impl EdgeMetrics {
    fn observe(&self, status: u16, offloaded: bool) {
        self.requests.fetch_add(1, Ordering::Relaxed);
        if offloaded {
            self.offloaded.fetch_add(1, Ordering::Relaxed);
        }
        if let Some(class) = self
            .statuses
            .get(usize::from(status / 100).saturating_sub(1))
        {
            class.fetch_add(1, Ordering::Relaxed);
        }
    }

    /// Prometheus text exposition.
    pub fn render(&self, uptime_seconds: u64) -> String {
        let mut text = format!(
            "# TYPE azcipher_uptime_seconds gauge\nazcipher_uptime_seconds {uptime_seconds}\n\
             # TYPE azcipher_requests_total counter\nazcipher_requests_total {}\n\
             # TYPE azcipher_offloaded_requests_total counter\nazcipher_offloaded_requests_total {}\n\
             # TYPE azcipher_responses_total counter\n",
            self.requests.load(Ordering::Relaxed),
            self.offloaded.load(Ordering::Relaxed),
        );
        for (index, count) in self.statuses.iter().enumerate() {
            text.push_str(&format!(
                "azcipher_responses_total{{class=\"{}xx\"}} {}\n",
                index + 1,
                count.load(Ordering::Relaxed)
            ));
        }
        text
    }
}

/// The data-plane [`Handler`].
pub struct DataPlane<D> {
    dispatch: Arc<D>,
    jwks: Option<Arc<JwksAuth>>,
    metrics: Arc<EdgeMetrics>,
    /// Bounds queued blocking work to the pool size.
    offloads: Arc<Semaphore>,
    panics: Option<PanicGuard>,
}

impl<D: Dispatch> DataPlane<D> {
    pub fn new(dispatch: Arc<D>, jwks: Option<Arc<JwksAuth>>, metrics: Arc<EdgeMetrics>) -> Self {
        Self {
            dispatch,
            jwks,
            metrics,
            offloads: Arc::new(Semaphore::new(runtime::BLOCKING_THREADS)),
            panics: None,
        }
    }

    /// Answers `500` to a request that panics. Without this, a panic ends the process.
    #[must_use]
    pub fn with_panics(mut self, panics: PanicGuard) -> Self {
        self.panics = Some(panics);
        self
    }

    async fn answer(&self, request: VaultRequest, offload: bool) -> VaultResponse {
        if !offload {
            return self.dispatch.dispatch(request).await;
        }
        let Ok(permit) = Arc::clone(&self.offloads).acquire_owned().await else {
            return request::failure(&Failure::Internal("offload limiter closed"));
        };
        let dispatch = Arc::clone(&self.dispatch);
        let work = runtime::spawn_blocking(move || {
            let _permit = permit;
            runtime::wait(dispatch.dispatch(request))
        });
        work.await
            .unwrap_or_else(|_| request::failure(&Failure::Internal("offloaded request failed")))
    }
}

/// Reads at most `MAX_BODY_BYTES + 1` bytes; the extra byte lets the service reject the body.
async fn bounded_body(mut body: Incoming) -> Result<Vec<u8>, hyper::Error> {
    let mut bytes = Vec::new();
    while let Some(frame) = body.frame().await {
        if let Ok(data) = frame?.into_data() {
            let room = (MAX_BODY_BYTES + 1).saturating_sub(bytes.len());
            bytes.extend_from_slice(&data[..data.len().min(room)]);
            if bytes.len() > MAX_BODY_BYTES {
                break;
            }
        }
    }
    Ok(bytes)
}

/// A random UUID v4 for `x-ms-request-id`.
fn request_id() -> String {
    let mut bytes = [0_u8; 16];
    if aws_lc_rs::rand::fill(&mut bytes).is_err() {
        return "00000000-0000-4000-8000-000000000000".to_owned();
    }
    bytes[6] = (bytes[6] & 0x0f) | 0x40;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    let hex: String = bytes.iter().map(|byte| format!("{byte:02x}")).collect();
    format!(
        "{}-{}-{}-{}-{}",
        &hex[0..8],
        &hex[8..12],
        &hex[12..16],
        &hex[16..20],
        &hex[20..32]
    )
}

fn encode(response: VaultResponse, request_id: &str) -> Response<Body> {
    let mut builder = Response::builder().status(response.status);
    for (name, value) in &response.headers {
        builder = builder.header(name.as_str(), value.as_str());
    }
    if response.header("x-ms-request-id").is_none() {
        builder = builder.header("x-ms-request-id", request_id);
    }
    builder
        .body(Full::new(Bytes::from(response.body)))
        .unwrap_or_else(|_| {
            let mut fallback = Response::new(Full::new(Bytes::new()));
            *fallback.status_mut() = hyper::StatusCode::INTERNAL_SERVER_ERROR;
            fallback
        })
}

impl<D: Dispatch> Handler for DataPlane<D> {
    async fn call(self: Arc<Self>, http: Request<Incoming>) -> Response<Body> {
        let id = request_id();
        let Some(panics) = &self.panics else {
            return self.respond(http, &id).await;
        };
        let work = async {
            set_request_id(id.as_str());
            self.respond(http, &id).await
        };
        panics.run(work).await.unwrap_or_else(|_| {
            self.metrics.observe(500, false);
            encode(
                request::failure(&Failure::Internal("the request panicked")),
                &id,
            )
        })
    }

    fn panics(&self) -> Option<&PanicGuard> {
        self.panics.as_ref()
    }
}

impl<D: Dispatch> DataPlane<D> {
    async fn respond(&self, http: Request<Incoming>, request_id: &str) -> Response<Body> {
        let (parts, body) = http.into_parts();
        let method = parts.method.as_str().to_owned();
        let path = parts.uri.path().to_owned();
        let target = parts
            .uri
            .path_and_query()
            .map_or_else(|| path.clone(), |target| target.as_str().to_owned());
        let host = parts
            .headers
            .get_str_value(HOST)
            .map(str::to_owned)
            .or_else(|| {
                parts
                    .uri
                    .authority()
                    .map(|authority| authority.as_str().to_owned())
            })
            .unwrap_or_default();
        let caller = match &self.jwks {
            Some(jwks) => {
                jwks.caller(parts.headers.get_str_value(AUTHORIZATION))
                    .await
            }
            None => None,
        };
        let headers = parts
            .headers
            .iter()
            .filter_map(|(name, value)| {
                Some((name.as_str().to_owned(), value.to_str().ok()?.to_owned()))
            })
            .collect();
        let body = tokio::time::timeout(BODY_READ_TIMEOUT, bounded_body(body)).await;
        let Ok(Ok(body)) = body else {
            // The client stalled, went away or sent a malformed body; nothing reaches the
            // service.
            let mut response = Response::new(Full::new(Bytes::new()));
            *response.status_mut() = hyper::StatusCode::BAD_REQUEST;
            return response;
        };
        let mut vault_request =
            VaultRequest::new(&method, &host, &target, self.dispatch.now()).with_body(body);
        vault_request.headers = headers;
        vault_request.caller = caller;
        let offload = offloaded(&method, &path);
        let response = self.answer(vault_request, offload).await;
        self.metrics.observe(response.status, offload);
        encode(response, request_id)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_cpu_heavy_operations_are_offloaded() {
        for (method, path) in [
            ("POST", "/keys/k/create"),
            ("POST", "/keys/k/rotate"),
            ("PUT", "/keys/k"),
            ("POST", "/keys/k/0123/sign"),
            ("POST", "/keys/k/0123/unwrapkey"),
            ("POST", "/certificates/c/create"),
            ("POST", "/certificates/c/pending/merge"),
            ("POST", "/keys/restore"),
            ("POST", "/certificates/restore"),
        ] {
            assert!(offloaded(method, path), "{method} {path}");
        }
        for (method, path) in [
            ("GET", "/keys/k"),
            ("PUT", "/secrets/s"),
            ("POST", "/secrets/restore"),
            ("POST", "/keys/k/0123/verify"),
            ("GET", "/certificates/c/pending"),
            ("POST", "/rng"),
        ] {
            assert!(!offloaded(method, path), "{method} {path}");
        }
    }

    #[test]
    fn request_ids_are_uuid_v4() {
        let id = request_id();
        assert_eq!(id.len(), 36);
        assert_eq!(&id[14..15], "4");
        assert_ne!(id, request_id());
    }

    #[test]
    fn metrics_count_requests_offloads_and_status_classes() {
        let metrics = EdgeMetrics::default();
        metrics.observe(200, true);
        metrics.observe(401, false);
        let text = metrics.render(5);
        assert!(text.contains("azcipher_requests_total 2\n"), "{text}");
        assert!(
            text.contains("azcipher_offloaded_requests_total 1\n"),
            "{text}"
        );
        assert!(
            text.contains("azcipher_responses_total{class=\"4xx\"} 1\n"),
            "{text}"
        );
    }
}
