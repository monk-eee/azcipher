//! Transport-only proofs for the loopback edge: `arty` thread identity, blocking offload,
//! signed `--auth jwks` tokens, body bounds and the admin listener.

use crate::support::*;
use azcipher_server::edge::data::{DataPlane, Dispatch, EdgeMetrics};
use azcipher_server::edge::identity::{JwksAuth, KEY_VAULT_AUDIENCES};
use azcipher_server::edge::runtime::{self, RuntimeOptions};
use azcipher_server::edge::serve::{Listener, serve};
use azcipher_server::edge::{EdgeStore, Platform, Shutdown};
use azcipher_server::{
    AuthMode, AuthzMode, MAX_BODY_BYTES, ServiceConfig, TestClock, VaultRequest, VaultResponse,
    VaultService,
};
use azcipher_store::{MemoryVaultStore, RetentionDays, UnixMillis};
use azuniverse_identity::{ClientPolicy, IssuerConfig, LocalIssuer, MintRequest, SigningKey};
use serde_json::{Value, json};
use std::collections::BTreeSet;
use std::net::{SocketAddr, TcpStream};
use std::sync::{Arc, Mutex, mpsc};
use std::thread::JoinHandle;
use std::time::{Duration, SystemTime};

/// Answers every request with the name of the thread that ran the dispatch.
struct ThreadProbe;

impl Dispatch for ThreadProbe {
    fn now(&self) -> UnixMillis {
        UnixMillis::new(0)
    }

    async fn dispatch(&self, _request: VaultRequest) -> VaultResponse {
        let thread = std::thread::current();
        VaultResponse {
            status: 200,
            headers: vec![("content-type".to_owned(), "text/plain".to_owned())],
            body: thread.name().unwrap_or_default().as_bytes().to_vec(),
        }
    }
}

fn get(address: SocketAddr, method: &str, path: &str) -> VaultResponse {
    let wire = format!(
        "{method} {path} HTTP/1.1\r\nhost: 127.0.0.1\r\nconnection: close\r\ncontent-length: 0\r\n\r\n"
    );
    parse_response(&exchange(address, None, wire.as_bytes()))
}

fn admin_get(address: SocketAddr, path: &str) -> VaultResponse {
    let wire = format!(
        "GET {path} HTTP/1.1\r\nhost: 127.0.0.1\r\nauthorization: Bearer {ADMIN_TOKEN}\r\n\
         connection: close\r\ncontent-length: 0\r\n\r\n"
    );
    parse_response(&exchange(address, None, wire.as_bytes()))
}

/// Holds each request for the key `slow` until `release` can be received from.
struct SlowProbe {
    started: mpsc::Sender<()>,
    release: Mutex<mpsc::Receiver<()>>,
}

impl Dispatch for SlowProbe {
    fn now(&self) -> UnixMillis {
        UnixMillis::new(0)
    }

    async fn dispatch(&self, request: VaultRequest) -> VaultResponse {
        if request.path_and_query.starts_with("/keys/slow/") {
            self.started.send(()).unwrap();
            let _ = self.release.lock().unwrap().recv();
        }
        ThreadProbe.dispatch(request).await
    }
}

/// Serves `dispatch` until the returned shutdown triggers.
fn probe(dispatch: impl Dispatch) -> (SocketAddr, Shutdown, JoinHandle<()>) {
    let (bound, address) = mpsc::channel();
    let shutdown = Shutdown::new();
    let stop = shutdown.clone();
    let server = std::thread::spawn(move || {
        let options = RuntimeOptions {
            name: "probe",
            monitor: false,
        };
        runtime::block_on(options, move || async move {
            let listener = Listener::bind(SocketAddr::from(([127, 0, 0, 1], 0)), None)
                .await
                .unwrap();
            bound.send(listener.local_addr().unwrap()).unwrap();
            let plane = DataPlane::new(Arc::new(dispatch), None, Arc::new(EdgeMetrics::default()));
            serve(listener, Arc::new(plane), stop).await.unwrap();
        })
        .unwrap();
    });
    (address.recv().unwrap(), shutdown, server)
}

#[test]
fn a_slow_operation_holds_up_no_other_one() {
    let (started, running) = mpsc::channel();
    let (release, released) = mpsc::channel();
    let (address, shutdown, server) = probe(SlowProbe {
        started,
        release: Mutex::new(released),
    });
    let slow = std::thread::spawn(move || get(address, "POST", "/keys/slow/create").status);
    running.recv().unwrap();

    let (answered, answer) = mpsc::channel();
    std::thread::spawn(move || {
        let _ = answered.send(get(address, "POST", "/keys/quick/0123/sign").status);
    });
    let quick = answer.recv_timeout(Duration::from_secs(10));
    drop(release);
    assert_eq!(slow.join().unwrap(), 200);
    shutdown.trigger();
    server.join().unwrap();
    assert_eq!(quick, Ok(200), "signing waited for the slow request");
}

/// Panics on requests for the key `broken`.
struct BrokenProbe;

impl Dispatch for BrokenProbe {
    fn now(&self) -> UnixMillis {
        UnixMillis::new(0)
    }

    async fn dispatch(&self, request: VaultRequest) -> VaultResponse {
        if request.path_and_query.starts_with("/keys/broken/") {
            std::panic::resume_unwind(Box::new("expected"));
        }
        ThreadProbe.dispatch(request).await
    }
}

#[test]
fn an_operation_that_panics_gives_its_place_to_the_next_one() {
    let (address, shutdown, server) = probe(BrokenProbe);
    for _ in 0..=runtime::BLOCKING_THREADS {
        assert_eq!(get(address, "POST", "/keys/broken/create").status, 500);
    }
    assert_eq!(get(address, "POST", "/keys/k/create").status, 200);
    shutdown.trigger();
    server.join().unwrap();
}
#[test]
fn requests_run_on_arty_workers_and_heavy_operations_on_the_blocking_pool() {
    let (address, shutdown, server) = probe(ThreadProbe);
    let name = |response: VaultResponse| String::from_utf8(response.body).unwrap();

    let inline: BTreeSet<String> = (0..6)
        .map(|_| name(get(address, "GET", "/secrets/s?api-version=7.6")))
        .collect();
    let workers = std::thread::available_parallelism().unwrap().get();
    assert_eq!(
        inline.len(),
        workers.min(6),
        "connections take turns: {inline:?}"
    );
    for thread in &inline {
        assert!(thread.starts_with("probe-async-"), "{thread}");
    }
    for (method, path) in [
        ("POST", "/keys/k/create"),
        ("POST", "/keys/k/0123/sign"),
        ("POST", "/certificates/c/create"),
    ] {
        let thread = name(get(address, method, path));
        assert!(
            thread.starts_with("probe-blocking-"),
            "{method} {path}: {thread}"
        );
    }

    shutdown.trigger();
    server.join().unwrap();
    assert!(TcpStream::connect(address).is_err(), "the listener closed");
}

#[test]
fn key_generation_is_offloaded_and_the_admin_listener_reports_it() {
    let harness = Harness::new();
    let reply = harness.send("POST", "/keys/offloaded/create", Some(json!({"kty": "EC"})));
    assert_eq!(reply.status, 200, "{}", reply.body);
    assert!(reply.header("x-ms-request-id").is_some());
    assert_eq!(harness.send("GET", "/keys/offloaded", None).status, 200);

    let admin: SocketAddr = harness.http.as_ref().unwrap().server.admin_url["http://".len()..]
        .parse()
        .unwrap();
    assert_eq!(
        get(admin, "GET", "/metrics").status,
        401,
        "the admin API needs its token"
    );
    let metrics = String::from_utf8(admin_get(admin, "/metrics").body).unwrap();
    assert!(metrics.contains("azcipher_requests_total 2\n"), "{metrics}");
    assert!(
        metrics.contains("azcipher_offloaded_requests_total 1\n"),
        "{metrics}"
    );
    assert_eq!(get(admin, "GET", "/readyz").body, b"ready\n");
    let status: Value = serde_json::from_slice(&admin_get(admin, "/status").body).unwrap();
    assert_eq!(status["ready"], true);
    assert!(
        status["data_url"]
            .as_str()
            .unwrap()
            .starts_with("https://127.0.0.1:")
    );
    assert_eq!(admin_get(admin, "/nothing").status, 404);
}

#[test]
fn over_https_a_panic_ends_only_its_own_request() {
    let harness = Harness::new();
    let put = |value| harness.send("PUT", "/secrets/s", Some(json!({ "value": value })));
    assert_eq!(put("one").status, 200);
    harness.service.store().faults().panic_next_commit();
    let reply = put("two");
    assert_eq!(reply.status, 500, "{}", reply.body);
    assert!(reply.header("x-ms-request-id").is_some());
    assert_eq!(harness.send("GET", "/secrets/s", None).body["value"], "one");
    assert_eq!(put("two").status, 200);
}

#[test]
fn oversized_bodies_reach_the_service_bounded_and_get_the_recorded_rejection() {
    let harness = Harness::new();
    let request = harness
        .request("PUT", "/secrets/huge")
        .with_body(vec![b' '; MAX_BODY_BYTES + 4096]);
    let reply = harness.send_raw(request);
    assert_eq!(reply.status, 400);
    assert_eq!(reply.error_code(), Some("BadParameter"));
    assert_eq!(harness.send("GET", "/secrets/huge", None).status, 404);
}

fn mint(issuer: &LocalIssuer, audience: &str, roles: &[&str]) -> String {
    let token = issuer
        .mint(&MintRequest {
            audience: audience.to_owned(),
            object_id: "00000000-0000-0000-0000-0000000000bb".to_owned(),
            app_id: None,
            roles: roles.iter().map(|role| (*role).to_owned()).collect(),
            extra: serde_json::Map::new(),
        })
        .unwrap();
    format!("Bearer {}", token.access_token)
}

#[test]
fn jwks_mode_accepts_only_signed_tokens_and_rbac_uses_their_verified_roles() {
    let clock = TestClock::frozen(SystemTime::now());
    let (key, _) = SigningKey::generate().unwrap();
    let issuer = LocalIssuer::new(
        key,
        IssuerConfig {
            base_url: "http://127.0.0.1:10011".to_owned(),
            tenant: "00000000-0000-0000-0000-000000000000".to_owned(),
            token_ttl: Duration::from_secs(3600),
            clients: ClientPolicy::AnyClient,
            managed_identity: None,
        },
        Arc::new(clock.clone()),
    );
    let jwks = JwksAuth::new(
        issuer.jwks().to_string().as_bytes(),
        vec![issuer.issuer()],
        Arc::new(clock.clone()),
    )
    .unwrap();
    let service = VaultService::new(
        EdgeStore::from(MemoryVaultStore::new(RetentionDays::new(7).unwrap())),
        ServiceConfig {
            auth: AuthMode::Jwks,
            authz: AuthzMode::Roles,
            ..ServiceConfig::default()
        },
    )
    .unwrap()
    .with_clock(Arc::new(clock));
    let mut harness = Harness::new();
    harness.http = Some(HttpDriver::start_with(
        Platform::assemble(Arc::new(service), Some(Arc::new(jwks))),
        None,
        None,
    ));

    harness.authorization = None;
    let challenge = harness.send("GET", "/secrets", None);
    assert_eq!(challenge.status, 401);
    assert!(
        challenge
            .header("www-authenticate")
            .unwrap()
            .starts_with("Bearer authorization=")
    );

    let officer = ["Key Vault Secrets Officer"];
    harness.authorization = Some(mint(&issuer, KEY_VAULT_AUDIENCES[0], &officer));
    let written = harness.send("PUT", "/secrets/signed", Some(json!({"value": "v"})));
    assert_eq!(written.status, 200, "{}", written.body);

    let user = ["Key Vault Secrets User"];
    harness.authorization = Some(mint(&issuer, KEY_VAULT_AUDIENCES[0], &user));
    let denied = harness.send("PUT", "/secrets/signed", Some(json!({"value": "w"})));
    assert_eq!(denied.status, 403);
    assert_eq!(
        denied.body.pointer("/error/innererror/code"),
        Some(&json!("ForbiddenByRbac"))
    );
    assert_eq!(harness.send("GET", "/secrets/signed", None).status, 200);

    // A structurally valid but unsigned token passes `--auth basic`, never `--auth jwks`.
    let admin = ["Key Vault Administrator"];
    harness.authorization = Some(bearer(&json!({"roles": admin})));
    assert_eq!(harness.send("GET", "/secrets", None).status, 401);
    harness.authorization = Some(mint(&issuer, "https://storage.azure.com", &admin));
    assert_eq!(harness.send("GET", "/secrets", None).status, 401);
}
