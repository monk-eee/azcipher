//! A panic ends only its own request, on both listeners and inside a SQLite write. The log
//! names it once, as an error.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "test-only crate; a failed expectation should abort the case loudly"
)]

use azcipher_server::edge::runtime::{self, RuntimeOptions, StorePool};
use azcipher_server::edge::{
    AdminAuth, AdminToken, BackgroundServer, EdgeConfig, EdgeStore, Platform,
};
use azcipher_server::telemetry::{self, LineProcessor};
use azcipher_server::{AuthMode, Clock, ServiceConfig, VaultService};
use azcipher_store::RetentionDays;
use azuniverse_runtime::LogFormat;
use serde_json::{Value, json};
use std::io::{Read as _, Write};
use std::net::{SocketAddr, TcpStream};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// Panics the next time a request asks for the time.
#[derive(Default)]
struct BrokenClock(AtomicBool);

impl Clock for BrokenClock {
    fn now(&self) -> SystemTime {
        if self.0.swap(false, Ordering::SeqCst) {
            let user = String::from("synthetic-user");
            panic!("the clock of {user} is broken");
        }
        UNIX_EPOCH + Duration::from_secs(1_767_225_600)
    }
}

#[derive(Clone, Default)]
struct Log(Arc<Mutex<Vec<u8>>>);

impl Write for Log {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

struct Answer {
    status: u16,
    request_id: String,
    body: Value,
}

fn connect(address: &str) -> TcpStream {
    let stream = TcpStream::connect(address.rsplit('/').next().unwrap()).unwrap();
    let limit = Some(Duration::from_secs(60));
    stream.set_read_timeout(limit).unwrap();
    stream
}

/// The admin API token of the server under test.
const ADMIN_TOKEN: &str = "panics-admin-token-0123456789abcdef01234567";

fn ask(stream: TcpStream, method: &str, path: &str, body: &Value) -> Answer {
    ask_with(stream, method, path, body, "")
}

fn ask_with(
    mut stream: TcpStream,
    method: &str,
    path: &str,
    body: &Value,
    headers: &str,
) -> Answer {
    let body = if body.is_null() {
        String::new()
    } else {
        body.to_string()
    };
    write!(
        stream,
        "{method} {path}?api-version=7.6 HTTP/1.1\r\nhost: 127.0.0.1\r\n{headers}connection: close\r\n\
         content-type: application/json\r\ncontent-length: {}\r\n\r\n{body}",
        body.len()
    )
    .unwrap();
    let mut answer = String::new();
    stream.read_to_string(&mut answer).unwrap();
    let (head, body) = answer.split_once("\r\n\r\n").expect("a complete answer");
    Answer {
        status: head[9..12].parse().unwrap(),
        request_id: head
            .lines()
            .find_map(|line| line.strip_prefix("x-ms-request-id: "))
            .unwrap_or_default()
            .to_owned(),
        body: serde_json::from_str(body).unwrap_or_default(),
    }
}

#[test]
fn a_panic_ends_only_its_own_request_and_is_logged_once() {
    let log = Log::default();
    telemetry::install(telemetry::build_sink(LineProcessor::new(
        LogFormat::Json,
        Box::new(log.clone()),
    )));
    let directory = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("survive-panics-{}", std::process::id()));
    std::fs::create_dir_all(&directory).unwrap();
    let pool = StorePool::start("panics-store", 3).unwrap();
    let open = || async {
        let retention = RetentionDays::new(7).unwrap();
        EdgeStore::open_sqlite(&directory, "vaults.db", retention, &pool).await
    };
    let store = runtime::block_on(RuntimeOptions::default(), open)
        .unwrap()
        .unwrap();
    let config = ServiceConfig {
        auth: AuthMode::Off,
        ..ServiceConfig::default()
    };
    let clock = Arc::new(BrokenClock::default());
    let shared: Arc<dyn Clock> = clock.clone();
    let service = Arc::new(VaultService::new(store, config).unwrap().with_clock(shared));
    let server = BackgroundServer::start(
        RuntimeOptions::default(),
        Platform::assemble(Arc::clone(&service), None),
        EdgeConfig {
            data: Some(SocketAddr::from(([127, 0, 0, 1], 0))),
            admin: Some(SocketAddr::from(([127, 0, 0, 1], 0))),
            admin_auth: Some(AdminAuth::new(
                "azcipher",
                AdminToken::parse(ADMIN_TOKEN).unwrap(),
            )),
            ..EdgeConfig::default()
        },
    )
    .unwrap();
    let data =
        |method: &str, path: &str, body: Value| ask(connect(&server.data_url), method, path, &body);
    let bearer = format!("authorization: Bearer {ADMIN_TOKEN}\r\n");
    let admin = |path: &str| {
        ask_with(
            connect(&server.admin_url),
            "GET",
            path,
            &Value::Null,
            &bearer,
        )
    };
    let faults = service.store().faults();

    assert_eq!(
        data("PUT", "/secrets/s", json!({"value": "one"})).status,
        200
    );
    assert_eq!(admin("/status").body["health"]["status"], "healthy");
    let waiting = (connect(&server.data_url), connect(&server.admin_url));
    let mut failed = Vec::new();

    // Inside a SQLite write, for a secret and for work on the blocking pool.
    for (method, path, body) in [
        ("PUT", "/secrets/s", json!({"value": "two"})),
        ("POST", "/keys/k/create", json!({"kty": "EC"})),
    ] {
        faults.panic_next_commit();
        failed.push(data(method, path, body).request_id);
        assert_eq!(data("GET", "/secrets/s", Value::Null).body["value"], "one");
        let versions = data("GET", "/secrets/s/versions", Value::Null).body;
        assert_eq!(versions["value"].as_array().unwrap().len(), 1);
        assert_eq!(data("GET", "/keys/k", Value::Null).status, 404);
    }
    // In the request itself, on either listener.
    clock.0.store(true, Ordering::SeqCst);
    let broken = data("GET", "/secrets/s", Value::Null);
    assert_eq!(broken.status, 500);
    assert_eq!(broken.body["error"]["code"], "InternalServerError");
    failed.push(broken.request_id);
    clock.0.store(true, Ordering::SeqCst);
    let broken = admin("/status");
    assert_eq!(broken.status, 500);
    failed.push(broken.request_id);

    // One of many at the same time.
    faults.panic_next_commit();
    let mut statuses: Vec<_> = std::thread::scope(|scope| {
        let put = |n| data("PUT", &format!("/secrets/many{n}"), json!({"value": "x"}));
        let threads: Vec<_> = (0..8).map(|n| scope.spawn(move || put(n))).collect();
        threads
            .into_iter()
            .map(|thread| thread.join().unwrap())
            .collect()
    });
    statuses.sort_by_key(|answer| answer.status);
    let last = statuses.pop().unwrap();
    assert_eq!(last.status, 500);
    assert!(statuses.iter().all(|answer| answer.status == 200));
    failed.push(last.request_id);

    let (open_data, open_admin) = waiting;
    let write = json!({"value": "two"});
    assert_eq!(ask(open_data, "PUT", "/secrets/s", &write).status, 200);
    let status = ask_with(open_admin, "GET", "/status", &Value::Null, &bearer).body;
    assert_eq!(status["health"]["status"], "degraded", "{status}");
    assert!(
        status["health"].to_string().contains("5 requests"),
        "{status}"
    );
    assert_eq!(admin("/readyz").status, 200);
    assert_eq!(
        data("POST", "/keys/k/create", json!({"kty": "EC"})).status,
        200
    );
    server.stop().unwrap();
    drop(service);
    pool.stop().unwrap();
    std::fs::remove_dir_all(&directory).unwrap();

    let log = String::from_utf8(log.0.lock().unwrap().clone()).unwrap();
    let errors: Vec<Value> = log
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .filter(|line: &Value| line["level"] == "ERROR")
        .collect();
    let ids: Vec<_> = errors
        .iter()
        .map(|line| line["request_id"].as_str().unwrap())
        .collect();
    assert_eq!(ids, failed, "{log}");
    assert!(
        failed
            .iter()
            .enumerate()
            .all(|(n, id)| id.is_empty() == (n == 3))
    );
    for error in &errors {
        assert_eq!(error["event"], "azcipher.request.panicked");
        assert!(
            error["location"].as_str().unwrap().contains(".rs:"),
            "{error}"
        );
    }
    assert!(!log.contains("synthetic-user"), "{log}");
}
