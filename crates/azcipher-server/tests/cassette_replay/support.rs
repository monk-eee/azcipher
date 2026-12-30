//! Replay harness: a frozen-clock service, request helpers, and cassette expectations.
//!
//! Two drivers share every scenario (ADR-0009). With `crate::HTTP_DRIVER` off, requests go
//! straight to `VaultService::handle`. With it on, each harness also starts the real `arty`
//! edge over loopback HTTPS around the same service, and every request is serialized onto a
//! socket and every response parsed back from HTTP.

use azcipher_server::edge::runtime::RuntimeOptions;
use azcipher_server::edge::{
    AdminAuth, AdminToken, BackgroundServer, EdgeConfig, EdgeService, EdgeStore, Platform,
};
use azcipher_server::{ServiceConfig, TestClock, VaultRequest, VaultResponse, VaultService};
use azcipher_store::{MemoryVaultStore, RetentionDays, UnixMillis};
use azcipher_wire::{Base64, Base64Url};
use serde_json::{Value, json};
use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};
use std::future::Future;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::pin::pin;
use std::sync::{Arc, OnceLock};
use std::task::{Context, Poll, Waker};
use std::time::{Duration, UNIX_EPOCH};
use tick::ClockControl;
use tokio_rustls::rustls;

pub const HOST: &str = "127.0.0.1:10020";
pub const BASE: &str = "https://127.0.0.1:10020";
pub const API: &str = "2025-07-01";
/// 2026-01-01T00:00:00.123Z.
pub const T0: i64 = 1_767_225_600_123;
pub const DAY: i64 = 86_400;
/// The admin API token of every edge the HTTP driver starts.
pub const ADMIN_TOKEN: &str = "replay-admin-token-0123456789abcdef01234567";

/// Store and service futures never wait, so a no-op waker drives them.
pub fn block_on<F: Future>(future: F) -> F::Output {
    let mut future = pin!(future);
    match future
        .as_mut()
        .poll(&mut Context::from_waker(Waker::noop()))
    {
        Poll::Ready(output) => output,
        Poll::Pending => panic!("service futures never wait"),
    }
}

/// A synthetic, unsigned bearer token; `--auth basic` checks structure only.
pub fn bearer(claims: &Value) -> String {
    let segment = |value: &Value| Base64Url::new(value.to_string().into_bytes()).encode();
    format!(
        "Bearer {}.{}.c3ludGhldGlj",
        segment(&json!({"alg": "RS256", "typ": "JWT"})),
        segment(claims)
    )
}

pub struct Harness {
    pub service: Arc<EdgeService>,
    control: ClockControl,
    /// The shared platform clock the service samples, running on `control`'s time.
    pub clock: TestClock,
    pub authorization: Option<String>,
    /// The loopback edge, under the HTTP driver.
    pub http: Option<HttpDriver>,
}

impl Harness {
    pub fn new() -> Self {
        Self::with(ServiceConfig::default())
    }

    /// Seven-day retention, as in every recording (`recoverableDays: 7`).
    pub fn with(config: ServiceConfig) -> Self {
        let store = EdgeStore::from(MemoryVaultStore::new(RetentionDays::new(7).unwrap()));
        let control = ClockControl::new_at(UNIX_EPOCH + Duration::from_millis(T0 as u64));
        let clock = TestClock::controlled(&control);
        let service = Arc::new(
            VaultService::new(store, config)
                .unwrap()
                .with_clock(Arc::new(clock.clone())),
        );
        let http = crate::HTTP_DRIVER.then(|| HttpDriver::start(Arc::clone(&service)));
        Self {
            service,
            control,
            clock,
            authorization: Some(bearer(
                &json!({"oid": "00000000-0000-0000-0000-0000000000aa"}),
            )),
            http,
        }
    }

    pub fn now(&self) -> UnixMillis {
        self.service.now()
    }

    pub fn now_seconds(&self) -> i64 {
        self.now().unix_seconds()
    }

    pub fn advance_secs(&self, seconds: u64) {
        self.control.advance_millis(seconds * 1000);
    }

    /// A request with the default `api-version` (unless the path names one) and the
    /// harness credentials.
    pub fn request(&self, method: &str, path: &str) -> VaultRequest {
        let path = if path.contains("api-version=") {
            path.to_owned()
        } else if path.contains('?') {
            format!("{path}&api-version={API}")
        } else {
            format!("{path}?api-version={API}")
        };
        let request = VaultRequest::new(method, HOST, &path, self.now());
        match &self.authorization {
            Some(token) => request.with_header("Authorization", token),
            None => request,
        }
    }

    pub fn send(&self, method: &str, path: &str, body: Option<Value>) -> Reply {
        let mut request = self.request(method, path);
        if let Some(body) = body {
            request = request.with_body(body.to_string());
        }
        self.send_raw(request)
    }

    pub fn send_raw(&self, request: VaultRequest) -> Reply {
        match &self.http {
            Some(http) => Reply::from(http.send(&request)),
            None => Reply::from(block_on(self.service.handle(request))),
        }
    }
}

/// A self-signed loopback identity shared by every HTTP-driver harness in the process.
fn tls_identity() -> &'static (rustls::ServerConfig, Arc<rustls::ClientConfig>) {
    static IDENTITY: OnceLock<(rustls::ServerConfig, Arc<rustls::ClientConfig>)> = OnceLock::new();
    IDENTITY.get_or_init(|| {
        let names = vec!["localhost".to_owned(), "127.0.0.1".to_owned()];
        let certified = rcgen::generate_simple_self_signed(names).unwrap();
        let (cert, key) = (certified.cert.pem(), certified.signing_key.serialize_pem());
        let server = azuniverse_tls::Identity::from_pem(cert.as_bytes(), key.as_bytes())
            .unwrap()
            .server_config()
            .unwrap();
        let mut roots = rustls::RootCertStore::empty();
        roots.add(certified.cert.der().clone()).unwrap();
        #[allow(
            deprecated,
            reason = "the edge's azuniverse-tls identity uses the same ring provider"
        )]
        let provider = rustls::crypto::ring::default_provider();
        let client = rustls::ClientConfig::builder_with_provider(Arc::new(provider))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        (server, Arc::new(client))
    })
}

/// The real `arty` edge over loopback HTTPS, and a minimal blocking HTTP/1.1 client.
pub struct HttpDriver {
    #[allow(dead_code, reason = "read by http_replay's edge proofs only")]
    pub server: BackgroundServer,
    address: SocketAddr,
    tls: Option<Arc<rustls::ClientConfig>>,
}

impl HttpDriver {
    pub fn start(service: Arc<EdgeService>) -> Self {
        let (server_tls, client_tls) = tls_identity();
        Self::start_with(
            Platform::assemble(service, None),
            Some(server_tls.clone()),
            Some(Arc::clone(client_tls)),
        )
    }

    pub fn start_with(
        platform: Platform,
        server_tls: Option<rustls::ServerConfig>,
        client_tls: Option<Arc<rustls::ClientConfig>>,
    ) -> Self {
        let options = RuntimeOptions {
            name: "replay",
            monitor: false,
        };
        let config = EdgeConfig {
            data: Some(SocketAddr::from(([127, 0, 0, 1], 0))),
            admin: Some(SocketAddr::from(([127, 0, 0, 1], 0))),
            tls: server_tls,
            admin_auth: Some(AdminAuth::new(
                "azcipher",
                AdminToken::parse(ADMIN_TOKEN).unwrap(),
            )),
            ..EdgeConfig::default()
        };
        let server = BackgroundServer::start(options, platform, config).unwrap();
        let address = server
            .data_url
            .rsplit("//")
            .next()
            .unwrap()
            .parse()
            .unwrap();
        Self {
            server,
            address,
            tls: client_tls,
        }
    }

    /// Sends `request` verbatim (method, `Host`, target, headers, body) on a new connection.
    /// An edge-verified caller cannot cross a socket; use a signed token instead.
    pub fn send(&self, request: &VaultRequest) -> VaultResponse {
        assert!(
            request.caller.is_none(),
            "the HTTP driver cannot carry an edge-verified identity"
        );
        let mut head = format!(
            "{} {} HTTP/1.1\r\nhost: {}\r\nconnection: close\r\ncontent-length: {}\r\n",
            request.method,
            request.path_and_query,
            request.host,
            request.body.len()
        );
        for (name, value) in &request.headers {
            head.push_str(&format!("{name}: {value}\r\n"));
        }
        head.push_str("\r\n");
        let mut wire = head.into_bytes();
        wire.extend_from_slice(&request.body);
        let raw = exchange(self.address, self.tls.as_ref(), &wire);
        parse_response(&raw)
    }
}

/// One request/response exchange over plain TCP or TLS, reading until the server closes.
pub fn exchange(
    address: SocketAddr,
    tls: Option<&Arc<rustls::ClientConfig>>,
    wire: &[u8],
) -> Vec<u8> {
    let mut tcp = TcpStream::connect(address).unwrap();
    tcp.set_read_timeout(Some(Duration::from_secs(60))).unwrap();
    let mut raw = Vec::new();
    match tls {
        Some(config) => {
            let name = rustls::pki_types::ServerName::IpAddress(address.ip().into());
            let connection = rustls::ClientConnection::new(Arc::clone(config), name).unwrap();
            let mut stream = rustls::StreamOwned::new(connection, tcp);
            stream.write_all(wire).unwrap();
            // A peer that closes without `close_notify` still delivered a complete response.
            if let Err(error) = stream.read_to_end(&mut raw) {
                assert_eq!(error.kind(), std::io::ErrorKind::UnexpectedEof, "{error}");
            }
        }
        None => {
            tcp.write_all(wire).unwrap();
            tcp.read_to_end(&mut raw).unwrap();
        }
    }
    raw
}

/// Parses an HTTP/1.1 response with a `content-length` body.
pub fn parse_response(raw: &[u8]) -> VaultResponse {
    let split = raw
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
        .unwrap_or_else(|| panic!("no header terminator in {:?}", String::from_utf8_lossy(raw)));
    let head = std::str::from_utf8(&raw[..split]).unwrap();
    let mut lines = head.split("\r\n");
    let status = lines
        .next()
        .unwrap()
        .split(' ')
        .nth(1)
        .unwrap()
        .parse()
        .unwrap();
    let headers: Vec<(String, String)> = lines
        .map(|line| {
            let (name, value) = line.split_once(':').unwrap();
            (name.trim().to_ascii_lowercase(), value.trim().to_owned())
        })
        .collect();
    let mut body = raw[split + 4..].to_vec();
    if let Some((_, length)) = headers.iter().find(|(name, _)| name == "content-length") {
        body.truncate(length.parse().unwrap());
    }
    VaultResponse {
        status,
        headers,
        body,
    }
}

#[derive(Debug)]
pub struct Reply {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub raw: Vec<u8>,
    pub body: Value,
}

impl From<VaultResponse> for Reply {
    fn from(response: VaultResponse) -> Self {
        Self {
            status: response.status,
            body: response.json().unwrap_or(Value::Null),
            headers: response.headers,
            raw: response.body,
        }
    }
}

impl Reply {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(key, _)| key.eq_ignore_ascii_case(name))
            .map(|(_, value)| value.as_str())
    }

    pub fn str(&self, pointer: &str) -> &str {
        self.body
            .pointer(pointer)
            .and_then(Value::as_str)
            .unwrap_or_else(|| panic!("{pointer} missing from {}", self.body))
    }

    /// The version of a bundle: the last segment of `id`, or of `key.kid`.
    pub fn version(&self) -> String {
        let id = self
            .body
            .get("id")
            .or_else(|| self.body.pointer("/key/kid"))
            .and_then(Value::as_str)
            .unwrap_or_else(|| panic!("no identifier in {}", self.body));
        id.rsplit('/').next().unwrap().to_owned()
    }

    pub fn error_code(&self) -> Option<&str> {
        self.body.pointer("/error/code").and_then(Value::as_str)
    }
}

pub fn b64url(raw: &str) -> Vec<u8> {
    Base64Url::decode(raw).unwrap().into_bytes()
}

pub fn b64url_len(value: &Value) -> Option<usize> {
    value.as_str().map(|raw| b64url(raw).len())
}

pub fn b64(raw: &str) -> Vec<u8> {
    Base64::decode(raw).unwrap().into_bytes()
}

pub fn sorted_keys(value: &Value) -> Vec<String> {
    let mut keys: Vec<String> = value
        .as_object()
        .map(|map| map.keys().cloned().collect())
        .unwrap_or_default();
    keys.sort();
    keys
}

pub fn strings(value: &Value) -> Vec<String> {
    let mut items: Vec<String> = value
        .as_array()
        .unwrap_or_else(|| panic!("expected an array, got {value}"))
        .iter()
        .map(|item| item.as_str().unwrap().to_owned())
        .collect();
    items.sort();
    items
}

/// Replaces our host with the recordings' placeholder, version identifiers with `<version>`,
/// and `$skiptoken` values with `<token>`.
pub fn normalize(text: &str) -> String {
    let text = text
        .replace(BASE, "https://vault.example")
        .replace("https://vault.example:443", "https://vault.example");
    let mut out = String::new();
    let bytes = text.as_bytes();
    let mut index = 0;
    while index < bytes.len() {
        let run = bytes[index..]
            .iter()
            .take_while(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(b))
            .count();
        let boundary = index == 0 || !bytes[index - 1].is_ascii_alphanumeric();
        let after = bytes
            .get(index + run)
            .is_none_or(|b| !b.is_ascii_alphanumeric());
        if run == 32 && boundary && after {
            out.push_str("<version>");
            index += run;
        } else {
            out.push(bytes[index] as char);
            index += 1;
        }
    }
    match out.split_once("$skiptoken=") {
        Some((head, tail)) => {
            let rest = tail.find('&').map_or("", |at| &tail[at..]);
            format!("{head}$skiptoken=<token>{rest}")
        }
        None => out,
    }
}

/// Recorded fields that only the scenario can check (it knows the request it sent).
const SCENARIO_FIELDS: [&str; 11] = [
    "value_matches",
    "roundtrip_matches",
    "verified",
    "signature_bytes",
    "version_changed",
    "alg",
    "sign_keys",
    "verify_keys",
    "ciphertext_bytes",
    "wrapped_bytes",
    "length",
];

pub struct Cassette {
    name: String,
    exchanges: BTreeMap<String, Value>,
    checked: RefCell<BTreeSet<String>>,
}

impl Cassette {
    pub fn load(name: &str) -> Self {
        let path = format!(
            "{}/../../tests/contracts/cassettes/{name}.json",
            env!("CARGO_MANIFEST_DIR")
        );
        let text = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{path}: {e}"));
        let cassette: Value = serde_json::from_str(&text).unwrap();
        let mut exchanges = BTreeMap::new();
        for exchange in cassette["exchanges"].as_array().unwrap() {
            let step = exchange["step"].as_str().unwrap().to_owned();
            let duplicate = exchanges.insert(step.clone(), exchange.clone());
            assert!(duplicate.is_none(), "{name}: step {step} is recorded twice");
        }
        Self {
            name: name.to_owned(),
            exchanges,
            checked: RefCell::new(BTreeSet::new()),
        }
    }

    pub fn exchange(&self, step: &str) -> &Value {
        self.exchanges
            .get(step)
            .unwrap_or_else(|| panic!("{}: no step {step}", self.name))
    }

    /// Asserts every generic recorded field, including the error message prefix.
    pub fn check(&self, step: &str, reply: &Reply) -> &Value {
        self.check_except(step, reply, &[], true)
    }

    /// As [`Cassette::check`], but without the message: used where the recorded message
    /// quotes a full Azure URL or a sanitizer-renamed object.
    pub fn check_status_and_shape(&self, step: &str, reply: &Reply) -> &Value {
        self.check_except(step, reply, &[], false)
    }

    /// As [`Cassette::check`], ignoring the `tolerated` top-level members on both sides (each
    /// call site explains the divergence).
    pub fn check_except(
        &self,
        step: &str,
        reply: &Reply,
        tolerated: &[&str],
        message: bool,
    ) -> &Value {
        let exchange = self.exchange(step);
        let context = format!("{}#{step}", self.name);
        self.checked.borrow_mut().insert(step.to_owned());
        assert_eq!(
            u64::from(reply.status),
            exchange["status"].as_u64().unwrap(),
            "{context}: status, body {}",
            reply.body
        );
        let headers = &exchange["headers"];
        if let Some(expected) = headers.get("www-authenticate").and_then(Value::as_str) {
            assert_eq!(
                reply.header("www-authenticate"),
                Some(expected),
                "{context}"
            );
        }
        if reply.status != 204
            && let Some(expected) = headers.get("content-type").and_then(Value::as_str)
        {
            assert_eq!(reply.header("content-type"), Some(expected), "{context}");
        }
        let body = &exchange["body"];
        for (key, expected) in body.as_object().unwrap() {
            check_field(&context, key, expected, reply, tolerated, message);
        }
        body
    }

    /// Marks a composite or scenario-only step as asserted by the caller.
    pub fn asserted(&self, step: &str) -> &Value {
        self.checked.borrow_mut().insert(step.to_owned());
        self.exchange(step)
    }

    /// Every recorded step must have been asserted.
    pub fn finish(self) {
        let checked = self.checked.borrow();
        let missing: Vec<&String> = self
            .exchanges
            .keys()
            .filter(|step| !checked.contains(*step))
            .collect();
        assert!(
            missing.is_empty(),
            "{}: unreplayed steps {missing:?}",
            self.name
        );
    }
}

fn check_field(
    context: &str,
    key: &str,
    expected: &Value,
    reply: &Reply,
    tolerated: &[&str],
    message: bool,
) {
    let body = &reply.body;
    let context = format!("{context}.{key}");
    let pattern = |actual: Option<&Value>| {
        let actual = actual
            .and_then(Value::as_str)
            .unwrap_or_else(|| panic!("{context}: missing"));
        assert_eq!(
            normalize(actual),
            normalize(expected.as_str().unwrap()),
            "{context}"
        );
    };
    match key {
        "kind" | "has_message" => {}
        k if SCENARIO_FIELDS.contains(&k) => {}
        "top_keys" => {
            let mut wanted = strings(expected);
            wanted.retain(|key| !tolerated.contains(&key.as_str()));
            let mut actual = sorted_keys(body);
            actual.retain(|key| !tolerated.contains(&key.as_str()));
            assert_eq!(actual, wanted, "{context}: {body}");
        }
        "code" => match expected.as_str() {
            Some(code) => assert_eq!(reply.error_code(), Some(code), "{context}: {body}"),
            None => assert!(body.get("error").is_none(), "{context}: {body}"),
        },
        "innererror_code" => assert_eq!(
            body.pointer("/error/innererror/code"),
            Some(expected),
            "{context}"
        ),
        "message_sample" => {
            let sample = normalize(expected.as_str().unwrap());
            if message && !sample.is_empty() {
                let ours = normalize(
                    reply
                        .body
                        .pointer("/error/message")
                        .and_then(Value::as_str)
                        .unwrap_or(""),
                );
                // Samples are truncated; Azcipher omits Azure's trailing help links.
                let related =
                    ours.starts_with(&sample) || (ours.len() >= 40 && sample.starts_with(&ours));
                assert!(
                    related,
                    "{context}:\n ours:   {ours:?}\n sample: {sample:?}"
                );
            }
        }
        "attributes" => check_attributes(&context, expected, &body["attributes"]),
        "kty" => assert_eq!(body.pointer("/key/kty"), Some(expected), "{context}"),
        "crv" => assert_eq!(
            body.pointer("/key/crv").unwrap_or(&Value::Null),
            expected,
            "{context}"
        ),
        "key_ops" => assert_eq!(
            body.pointer("/key/key_ops").unwrap_or(&Value::Null),
            expected,
            "{context}"
        ),
        "n_bytes" => assert_eq!(
            body.pointer("/key/n")
                .and_then(b64url_len)
                .map(|n| n as u64),
            expected.as_u64(),
            "{context}"
        ),
        "x_bytes" => assert_eq!(
            body.pointer("/key/x")
                .and_then(b64url_len)
                .map(|n| n as u64),
            expected.as_u64(),
            "{context}"
        ),
        "key_keys" => assert_eq!(sorted_keys(&body["key"]), strings(expected), "{context}"),
        "has_d_in_response" => assert_eq!(
            body["key"].get("d").is_some(),
            expected.as_bool().unwrap(),
            "{context}"
        ),
        "private_fields_present" => {
            let present: Vec<&str> = ["d", "dp", "dq", "qi", "p", "q"]
                .into_iter()
                .filter(|field| body["key"].get(*field).is_some())
                .collect();
            assert_eq!(json!(present), *expected, "{context}");
        }
        "contentType"
        | "tags"
        | "managed"
        | "status"
        | "issuer"
        | "provider"
        | "contacts"
        | "cancellation_requested"
        | "secret_props"
        | "lifetime_actions"
        | "lifetimeActions"
        | "value" => {
            assert_eq!(
                body.get(key).unwrap_or(&Value::Null),
                expected,
                "{context}: {body}"
            );
        }
        "expiryTime" => assert_eq!(
            body.pointer("/attributes/expiryTime"),
            Some(expected),
            "{context}"
        ),
        "has_csr" => assert_eq!(
            body.get("csr")
                .and_then(Value::as_str)
                .is_some_and(|c| !c.is_empty()),
            expected.as_bool().unwrap(),
            "{context}"
        ),
        "csr_der_bytes_gt_0" => assert!(!b64(reply.str("/csr")).is_empty(), "{context}"),
        "has_cer" | "has_x5t" | "has_deleted_date" | "has_scheduled_purge_date" => {
            let member = match key {
                "has_cer" => "cer",
                "has_x5t" => "x5t",
                "has_deleted_date" => "deletedDate",
                _ => "scheduledPurgeDate",
            };
            assert_eq!(
                body.get(member).is_some(),
                expected.as_bool().unwrap(),
                "{context}"
            );
        }
        "has_value" => {
            let present = body
                .get("value")
                .is_some_and(|v| v.as_str().is_none_or(|s| !s.is_empty()));
            assert_eq!(present, expected.as_bool().unwrap(), "{context}: {body}");
        }
        "value_is_empty" => assert_eq!(body.get("value"), Some(&json!("")), "{context}"),
        "value_is_list" => assert!(body["value"].is_array(), "{context}"),
        "item_count" => assert_eq!(
            body["value"].as_array().map(Vec::len).map(|n| n as u64),
            expected.as_u64(),
            "{context}: {body}"
        ),
        "item_count_gte_1" => assert!(!body["value"].as_array().unwrap().is_empty(), "{context}"),
        "item_keys" => assert_eq!(
            sorted_keys(&body["value"][0]),
            strings(expected),
            "{context}: {body}"
        ),
        "has_next_link" => assert_eq!(
            body["nextLink"].is_string(),
            expected.as_bool().unwrap(),
            "{context}: {body}"
        ),
        "next_link_pattern" => pattern(body.get("nextLink")),
        "id_pattern" => pattern(body.get("id")),
        "kid_pattern" => pattern(body.get("kid").or_else(|| body.pointer("/key/kid"))),
        "sid_pattern" => pattern(body.get("sid")),
        "recovery_id_pattern" => pattern(body.get("recoveryId")),
        "target_pattern" => pattern(body.get("target")),
        "version_hex_len" => assert_eq!(
            reply.version().len() as u64,
            expected.as_u64().unwrap(),
            "{context}"
        ),
        "policy_keys" => assert_eq!(sorted_keys(&body["policy"]), strings(expected), "{context}"),
        "empty" => assert!(reply.raw.is_empty(), "{context}"),
        "content_type" => assert_eq!(reply.header("content-type"), expected.as_str(), "{context}"),
        "title" => {
            let html = String::from_utf8(reply.raw.clone()).unwrap();
            let title = format!("<title>{}</title>", expected.as_str().unwrap());
            assert!(html.contains(&title), "{context}");
        }
        other => panic!("{context}: unhandled recorded field {other}"),
    }
}

fn check_attributes(context: &str, expected: &Value, actual: &Value) {
    for (key, value) in expected.as_object().unwrap() {
        match key.as_str() {
            "keys" => assert_eq!(sorted_keys(actual), strings(value), "{context}: {actual}"),
            flag if flag.starts_with("has_") => {
                let member = &flag[4..];
                assert_eq!(
                    actual.get(member).is_some(),
                    value.as_bool().unwrap(),
                    "{context}.{flag}"
                );
            }
            _ => assert_eq!(actual.get(key), Some(value), "{context}.{key}: {actual}"),
        }
    }
}
