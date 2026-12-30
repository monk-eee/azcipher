//! The admin listener: `/healthz`, `/readyz`, `/status`, `/metrics` and the masked `/ui` vault
//! browser ([spec §9]), plus the `--managed-identity` token endpoint.
//!
//! Health and readiness use `azuniverse-runtime`'s [`HealthRegistry`] and [`Readiness`] (the
//! `process_health`-shaped boundary of [ADR-0006]) and keep its response contract. The
//! platform's own admin server is `axum`-based and spawns on Tokio, so the routes are resolved
//! with `routerama` and served by the same `arty` accept loop as the data plane.
//!
//! Every request passes [`AdminAccess`] (`Host` and `Origin`, 403) first. The managed-identity
//! endpoint is an Azure wire endpoint with its own `X-IDENTITY-HEADER` check, not an admin
//! route. Every other path, known or not, needs the admin bearer token ([`AdminAuth`], 401)
//! except `/healthz` and `/readyz` (azuniverse ADR-0031).
//!
//! [spec §9]: https://github.com/monk-eee/azcipher/blob/main/docs/specs/azcipher.md#9-endpoints-tls-and-authentication
//! [ADR-0006]: https://github.com/monk-eee/azcipher/blob/main/docs/adr.d/0006-adopt-microsoft-oxidizer-and-arty-platform.md

use super::data::EdgeMetrics;
use super::msi::{MANAGED_IDENTITY_PATH, ManagedIdentity};
use super::serve::{Body, Handler};
use super::store::EdgeService;
use super::ui;
use crate::Clock;
use azuniverse_runtime::{AdminAccess, AdminAuth, HealthRegistry, PanicGuard, Readiness};
use http_body_util::Full;
use hyper::body::{Bytes, Incoming};
use hyper::header::{self, HeaderValue};
use hyper::{Request, Response, StatusCode};
use serde_json::{Map, Value};
use std::sync::{Arc, OnceLock};
use std::time::Instant;

const PROMETHEUS: &str = "text/plain; version=0.0.4; charset=utf-8";
const TEXT: &str = "text/plain; charset=utf-8";
const HTML: &str = "text/html; charset=utf-8";
const JSON: &str = "application/json";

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
    #[route(GET, "/ui")]
    Ui,
    #[route(GET, "/ui/data.json")]
    UiData,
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
    /// The service `/ui` summarizes; without it `/ui` is not served.
    inventory: Option<Arc<EdgeService>>,
    /// Which `Host` and `Origin` this listener answers.
    access: AdminAccess,
    /// The bearer token admin routes require.
    auth: AdminAuth,
    panics: Option<PanicGuard>,
}

impl AdminPlane {
    pub fn new(
        readiness: Readiness,
        health: HealthRegistry,
        metrics: Arc<EdgeMetrics>,
        clock: Arc<dyn Clock>,
        status: Map<String, Value>,
        auth: AdminAuth,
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
            inventory: None,
            access: AdminAccess::new(),
            auth,
            panics: None,
        }
    }

    /// Also serves `GET` [`MANAGED_IDENTITY_PATH`] for `identity`.
    #[must_use]
    pub fn with_identity(mut self, identity: Option<Arc<ManagedIdentity>>) -> Self {
        self.identity = identity;
        self
    }

    /// Also serves the masked `/ui` vault browser over `service`.
    #[must_use]
    pub fn with_inventory(mut self, service: Arc<EdgeService>) -> Self {
        self.inventory = Some(service);
        self
    }

    /// Replaces the default policy, which answers loopback names only.
    #[must_use]
    pub fn with_access(mut self, access: AdminAccess) -> Self {
        self.access = access;
        self
    }

    /// Answers `500` to a request that panics. Without this, a panic ends the process.
    #[must_use]
    pub fn with_panics(mut self, panics: PanicGuard) -> Self {
        self.panics = Some(panics);
        self
    }

    pub fn set_admin_url(&self, url: String) {
        let _ = self.admin_url.set(url);
    }

    fn ready(&self) -> bool {
        self.readiness.is_ready() && self.health.readiness().status.is_serving()
    }

    fn status_value(&self) -> Value {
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
        Value::Object(body)
    }

    /// The synchronous routes; `/ui` is answered by [`Self::ui`].
    fn answer(&self, route: Option<AdminRoute>) -> (StatusCode, &'static str, String) {
        match route {
            Some(AdminRoute::Healthz) if self.health.liveness().status.is_serving() => {
                (StatusCode::OK, TEXT, "ok\n".to_owned())
            }
            Some(AdminRoute::Healthz) => (
                StatusCode::SERVICE_UNAVAILABLE,
                TEXT,
                "unhealthy\n".to_owned(),
            ),
            Some(AdminRoute::Readyz) if self.ready() => {
                (StatusCode::OK, TEXT, "ready\n".to_owned())
            }
            Some(AdminRoute::Readyz) => (
                StatusCode::SERVICE_UNAVAILABLE,
                TEXT,
                "not ready\n".to_owned(),
            ),
            Some(AdminRoute::Status) => (StatusCode::OK, JSON, self.status_value().to_string()),
            Some(AdminRoute::Metrics) => (
                StatusCode::OK,
                PROMETHEUS,
                self.metrics.render(self.started.elapsed().as_secs()),
            ),
            Some(AdminRoute::Ui | AdminRoute::UiData) | None => {
                (StatusCode::NOT_FOUND, TEXT, "not found\n".to_owned())
            }
        }
    }

    /// The masked vault browser: the HTML page, or its data as JSON.
    async fn ui(&self, data: bool) -> Response<Body> {
        let Some(service) = &self.inventory else {
            return respond(StatusCode::NOT_FOUND, TEXT, "not found\n".to_owned());
        };
        let (status, inventory) = (self.status_value(), ui::inventory(service).await);
        let mut response = if data {
            let body = serde_json::json!({ "status": status, "inventory": inventory });
            respond(StatusCode::OK, JSON, body.to_string())
        } else {
            let mut page = respond(StatusCode::OK, HTML, ui::render(&status, &inventory));
            page.headers_mut().insert(
                header::CONTENT_SECURITY_POLICY,
                HeaderValue::from_static(ui::CSP),
            );
            page
        };
        let headers = response.headers_mut();
        headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
        headers.insert(
            header::X_CONTENT_TYPE_OPTIONS,
            HeaderValue::from_static("nosniff"),
        );
        headers.insert(
            header::REFERRER_POLICY,
            HeaderValue::from_static("no-referrer"),
        );
        response
    }
}

impl Handler for AdminPlane {
    async fn call(self: Arc<Self>, request: Request<Incoming>) -> Response<Body> {
        let work = self.respond(request);
        match &self.panics {
            Some(panics) => panics.run(work).await.unwrap_or_else(|_| {
                let body = "internal error\n".to_owned();
                respond(StatusCode::INTERNAL_SERVER_ERROR, TEXT, body)
            }),
            None => work.await,
        }
    }

    fn panics(&self) -> Option<&PanicGuard> {
        self.panics.as_ref()
    }
}

impl AdminPlane {
    async fn respond(&self, request: Request<Incoming>) -> Response<Body> {
        let (method, uri) = (request.method(), request.uri());
        if let Err(refusal) = self.access.check(uri, request.headers()) {
            return respond(StatusCode::FORBIDDEN, JSON, refusal.to_json());
        }
        if let Some(identity) = &self.identity
            && method == hyper::Method::GET
            && uri.path() == MANAGED_IDENTITY_PATH
        {
            let identity_header = request
                .headers()
                .get("x-identity-header")
                .and_then(|value| value.to_str().ok());
            let (status, body) = identity.answer(uri.query(), identity_header);
            let mut response = respond(status, JSON, body);
            response
                .headers_mut()
                .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
            return response;
        }
        if let Err(refused) = self.auth.check(uri.path(), request.headers()) {
            return refused
                .into_response()
                .map(|body| Full::new(Bytes::from(body)));
        }
        match AdminRoute::resolver().resolve(method.as_str(), uri.path()) {
            Ok(AdminRoute::Ui) => self.ui(false).await,
            Ok(AdminRoute::UiData) => self.ui(true).await,
            route => {
                let (status, content_type, body) = self.answer(route.ok());
                respond(status, content_type, body)
            }
        }
    }
}

fn respond(status: StatusCode, content_type: &'static str, body: String) -> Response<Body> {
    let mut response = Response::new(Full::new(Bytes::from(body)));
    *response.status_mut() = status;
    response
        .headers_mut()
        .insert(header::CONTENT_TYPE, HeaderValue::from_static(content_type));
    response
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::TestClock;
    use azuniverse_runtime::ComponentReport;
    use std::time::{Duration, UNIX_EPOCH};

    fn route(admin: &AdminPlane, method: &str, path: &str) -> (StatusCode, &'static str, String) {
        admin.answer(AdminRoute::resolver().resolve(method, path).ok())
    }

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
            AdminAuth::new(
                "azcipher",
                azuniverse_runtime::AdminToken::generate().unwrap(),
            ),
        );
        assert_eq!(route(&admin, "GET", "/healthz").0, StatusCode::OK);
        assert_eq!(
            route(&admin, "GET", "/readyz").0,
            StatusCode::SERVICE_UNAVAILABLE
        );
        admin.readiness.set_ready(true);
        assert_eq!(route(&admin, "GET", "/readyz").2, "ready\n");

        let status: Value = serde_json::from_str(&route(&admin, "GET", "/status").2).unwrap();
        assert_eq!(status["product"], "azcipher");
        assert_eq!(status["data_url"], "https://127.0.0.1:10020");
        assert_eq!(status["clock_unix_ms"], 1_000);
        assert_eq!(status["ready"], true);

        assert!(
            route(&admin, "GET", "/metrics")
                .2
                .contains("azcipher_requests_total 0")
        );
        assert_eq!(route(&admin, "GET", "/ui/other").0, StatusCode::NOT_FOUND);
        assert_eq!(route(&admin, "POST", "/status").0, StatusCode::NOT_FOUND);

        admin.health.register(Arc::new(Down));
        assert_eq!(
            route(&admin, "GET", "/healthz").0,
            StatusCode::SERVICE_UNAVAILABLE
        );
        assert_eq!(
            route(&admin, "GET", "/readyz").0,
            StatusCode::SERVICE_UNAVAILABLE
        );
    }
}
