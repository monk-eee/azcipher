//! The admin listener: `/healthz`, `/readyz`, `/status` and `/metrics` ([spec §9]), plus the
//! `--managed-identity` token endpoint.
//!
//! Health and readiness use `azuniverse-runtime`'s [`HealthRegistry`] and [`Readiness`] (the
//! `process_health`-shaped boundary of [ADR-0006]) and keep its response contract. The
//! platform's own admin server is `axum`-based and spawns on Tokio, so the routes are resolved
//! with `routerama` and served by the same `arty` accept loop as the data plane.
//!
//! [spec §9]: https://github.com/monk-eee/azcipher/blob/main/docs/specs/azcipher.md#9-endpoints-tls-and-authentication
//! [ADR-0006]: https://github.com/monk-eee/azcipher/blob/main/docs/adr.d/0006-adopt-microsoft-oxidizer-and-arty-platform.md

use super::data::EdgeMetrics;
use super::msi::{MANAGED_IDENTITY_PATH, ManagedIdentity};
use super::serve::{Body, Handler};
use crate::Clock;
use azuniverse_runtime::{HealthRegistry, Readiness};
use http_body_util::Full;
use hyper::body::{Bytes, Incoming};
use hyper::{Request, Response, StatusCode};
use serde_json::{Map, Value};
use std::sync::{Arc, OnceLock};
use std::time::Instant;

const PROMETHEUS: &str = "text/plain; version=0.0.4; charset=utf-8";
const TEXT: &str = "text/plain; charset=utf-8";

#[routerama::resolver]
enum AdminRoute {
    #[route(GET, "/healthz")]
    Healthz,
    #[route(GET, "/readyz")]
    Readyz,
    #[route(GET, "/status")]
    Status,
    #[route(GET, "/metrics")]
    Metrics,
}

/// The admin [`Handler`].
pub struct AdminPlane {
    readiness: Readiness,
    health: HealthRegistry,
    metrics: Arc<EdgeMetrics>,
    clock: Arc<dyn Clock>,
    started: Instant,
    /// Product fields for `/status` (version, URLs, vaults, modes); never secrets.
    status: Map<String, Value>,
    /// Set once the listener is bound.
    admin_url: OnceLock<String>,
    /// `--managed-identity`: the App Service token endpoint.
    identity: Option<Arc<ManagedIdentity>>,
}

impl AdminPlane {
    pub fn new(
        readiness: Readiness,
        health: HealthRegistry,
        metrics: Arc<EdgeMetrics>,
        clock: Arc<dyn Clock>,
        status: Map<String, Value>,
    ) -> Self {
        Self {
            readiness,
            health,
            metrics,
            clock,
            started: Instant::now(),
            status,
            admin_url: OnceLock::new(),
            identity: None,
        }
    }

    /// Also serves `GET` [`MANAGED_IDENTITY_PATH`] for `identity`.
    #[must_use]
    pub fn with_identity(mut self, identity: Option<Arc<ManagedIdentity>>) -> Self {
        self.identity = identity;
        self
    }

    pub fn set_admin_url(&self, url: String) {
        let _ = self.admin_url.set(url);
    }

    fn ready(&self) -> bool {
        self.readiness.is_ready() && self.health.readiness().status.is_serving()
    }

    fn status_body(&self) -> String {
        let mut body = self.status.clone();
        body.insert("product".into(), "azcipher".into());
        body.insert("version".into(), env!("CARGO_PKG_VERSION").into());
        if let Some(url) = self.admin_url.get() {
            body.insert("admin_url".into(), url.clone().into());
        }
        body.insert("ready".into(), self.ready().into());
        body.insert(
            "uptime_seconds".into(),
            self.started.elapsed().as_secs().into(),
        );
        body.insert("clock_unix_ms".into(), self.clock.now_millis().into());
        body.insert("health".into(), self.health.readiness().to_json());
        Value::Object(body).to_string()
    }

    fn route(&self, method: &str, path: &str) -> (StatusCode, &'static str, String) {
        match AdminRoute::resolver().resolve(method, path) {
            Ok(AdminRoute::Healthz) if self.health.liveness().status.is_serving() => {
                (StatusCode::OK, TEXT, "ok\n".to_owned())
            }
            Ok(AdminRoute::Healthz) => (
                StatusCode::SERVICE_UNAVAILABLE,
                TEXT,
                "unhealthy\n".to_owned(),
            ),
            Ok(AdminRoute::Readyz) if self.ready() => (StatusCode::OK, TEXT, "ready\n".to_owned()),
            Ok(AdminRoute::Readyz) => (
                StatusCode::SERVICE_UNAVAILABLE,
                TEXT,
                "not ready\n".to_owned(),
            ),
            Ok(AdminRoute::Status) => (StatusCode::OK, "application/json", self.status_body()),
            Ok(AdminRoute::Metrics) => (
                StatusCode::OK,
                PROMETHEUS,
                self.metrics.render(self.started.elapsed().as_secs()),
            ),
            Err(_) => (StatusCode::NOT_FOUND, TEXT, "not found\n".to_owned()),
        }
    }
}

impl Handler for AdminPlane {
    async fn call(self: Arc<Self>, request: Request<Incoming>) -> Response<Body> {
        let (method, uri) = (request.method(), request.uri());
        if let Some(identity) = &self.identity
            && method == hyper::Method::GET
            && uri.path() == MANAGED_IDENTITY_PATH
        {
            let header = request
                .headers()
                .get("x-identity-header")
                .and_then(|value| value.to_str().ok());
            let (status, body) = identity.answer(uri.query(), header);
            let mut response = respond(status, "application/json", body);
            response.headers_mut().insert(
                hyper::header::CACHE_CONTROL,
                hyper::header::HeaderValue::from_static("no-store"),
            );
            return response;
        }
        let (status, content_type, body) = self.route(method.as_str(), uri.path());
        respond(status, content_type, body)
    }
}

fn respond(status: StatusCode, content_type: &'static str, body: String) -> Response<Body> {
    let mut response = Response::new(Full::new(Bytes::from(body)));
    *response.status_mut() = status;
    response.headers_mut().insert(
        hyper::header::CONTENT_TYPE,
        hyper::header::HeaderValue::from_static(content_type),
    );
    response
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::TestClock;
    use azuniverse_runtime::ComponentReport;
    use std::time::{Duration, UNIX_EPOCH};

    struct Down;
    impl azuniverse_runtime::HealthProbe for Down {
        fn check(&self) -> ComponentReport {
            ComponentReport::unhealthy("store", "unavailable")
        }
    }

    #[test]
    fn readiness_health_status_and_metrics_follow_the_platform_contract() {
        let clock = TestClock::frozen(UNIX_EPOCH + Duration::from_millis(1_000));
        let mut fields = Map::new();
        fields.insert("data_url".into(), "https://127.0.0.1:10020".into());
        let admin = AdminPlane::new(
            Readiness::new(),
            HealthRegistry::new(),
            Arc::new(EdgeMetrics::default()),
            Arc::new(clock),
            fields,
        );
        assert_eq!(admin.route("GET", "/healthz").0, StatusCode::OK);
        assert_eq!(
            admin.route("GET", "/readyz").0,
            StatusCode::SERVICE_UNAVAILABLE
        );
        admin.readiness.set_ready(true);
        assert_eq!(admin.route("GET", "/readyz").2, "ready\n");

        let status: Value = serde_json::from_str(&admin.route("GET", "/status").2).unwrap();
        assert_eq!(status["product"], "azcipher");
        assert_eq!(status["data_url"], "https://127.0.0.1:10020");
        assert_eq!(status["clock_unix_ms"], 1_000);
        assert_eq!(status["ready"], true);

        assert!(
            admin
                .route("GET", "/metrics")
                .2
                .contains("azcipher_requests_total 0")
        );
        assert_eq!(admin.route("GET", "/ui").0, StatusCode::NOT_FOUND);
        assert_eq!(admin.route("POST", "/status").0, StatusCode::NOT_FOUND);

        admin.health.register(Arc::new(Down));
        assert_eq!(
            admin.route("GET", "/healthz").0,
            StatusCode::SERVICE_UNAVAILABLE
        );
        assert_eq!(
            admin.route("GET", "/readyz").0,
            StatusCode::SERVICE_UNAVAILABLE
        );
    }
}
