//! Spec §12 adversarial input at the protocol boundary: `VaultService::handle` and
//! `Target::parse` fed hostile paths, query strings, methods, `Host` and `Authorization`
//! headers, and mutated JSON bodies for every body-carrying operation. Every response must be a
//! structured Key Vault error (or the recorded IIS 404 page, or a success), never a `500` or a
//! panic, and never echo the caller's bearer token or another object's secret value.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "test-only crate; a failed expectation should abort the case loudly"
)]

use azcipher_crypto::{VaultKey, VaultSku};
use azcipher_server::{
    AuthMode, BEARER_CHALLENGE, ServiceConfig, VaultRequest, VaultResponse, VaultService,
};
use azcipher_store::{MemoryVaultStore, RetentionDays, UnixMillis};
use azcipher_wire::{Base64Url, KeyCreateParameters};
use serde_json::{Value, json};
use std::future::Future;
use std::pin::pin;
use std::task::{Context, Poll, Waker};

const HOST: &str = "127.0.0.1:10020";
const API: &str = "api-version=7.6";
const T0: i64 = 1_767_225_600_123;
const SENTINEL: &str = "synthetic-secret-sentinel";

struct Rng(u64);

impl Rng {
    fn new(seed: u64) -> Self {
        Self(seed.max(1))
    }

    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }

    fn below(&mut self, bound: usize) -> usize {
        (self.next() % bound.max(1) as u64) as usize
    }

    fn bytes(&mut self, len: usize) -> Vec<u8> {
        (0..len).map(|_| self.next() as u8).collect()
    }

    fn pick<'a, T>(&mut self, items: &'a [T]) -> &'a T {
        &items[self.below(items.len())]
    }
}

const INTERESTING: &[u8] = b"\0\x01\x7f\x80\xff\xc3{}[]\":,\\/%?&=#+-_.~ \t\r\n0Aaz";

fn mutate(rng: &mut Rng, input: &[u8]) -> Vec<u8> {
    let mut out = input.to_vec();
    for _ in 0..=rng.below(4) {
        let len = out.len();
        let at = rng.below(len.max(1));
        match rng.below(6) {
            0 if len > 0 => out[at] ^= 1 << rng.below(8),
            1 if len > 0 => out[at] = *rng.pick(INTERESTING),
            2 => out.insert(rng.below(len + 1), *rng.pick(INTERESTING)),
            3 if len > 0 => {
                out.drain(at..(at + rng.below(16) + 1).min(len));
            }
            4 if len > 0 => {
                let end = (at + rng.below(24) + 1).min(len);
                let chunk = out[at..end].to_vec();
                let to = rng.below(out.len() + 1);
                out.splice(to..to, chunk);
            }
            _ => out.truncate(rng.below(len + 1)),
        }
    }
    out
}

/// Store and service futures never wait, so a no-op waker drives them.
fn block_on<F: Future>(future: F) -> F::Output {
    let mut future = pin!(future);
    match future
        .as_mut()
        .poll(&mut Context::from_waker(Waker::noop()))
    {
        Poll::Ready(output) => output,
        Poll::Pending => panic!("service futures never wait"),
    }
}

fn token(claims: &Value) -> String {
    let segment = |value: &Value| Base64Url::new(value.to_string().into_bytes()).encode();
    format!(
        "Bearer {}.{}.c3ludGhldGlj",
        segment(&json!({"alg": "RS256", "typ": "JWT"})),
        segment(claims)
    )
}

struct Fixture {
    service: VaultService<MemoryVaultStore>,
    token: String,
}

impl Fixture {
    fn new(auth: AuthMode) -> Self {
        Self::with_config(ServiceConfig {
            auth,
            ..ServiceConfig::default()
        })
    }

    fn with_config(config: ServiceConfig) -> Self {
        let store = MemoryVaultStore::new(RetentionDays::new(7).unwrap());
        let fixture = Self {
            service: VaultService::new(store, config).unwrap(),
            token: token(&json!({"oid": "00000000-0000-0000-0000-0000000000aa", "tok": "zz"})),
        };
        fixture.seed();
        fixture
    }

    fn request(&self, method: &str, path: &str) -> VaultRequest {
        VaultRequest::new(method, HOST, path, UnixMillis::new(T0))
            .with_header("Authorization", &self.token)
    }

    fn send(&self, request: VaultRequest, context: &str) -> VaultResponse {
        let response = block_on(self.service.handle(request));
        check(&response, &self.token, context);
        response
    }

    fn call(&self, method: &str, path: &str, body: Option<&Value>) -> VaultResponse {
        let separator = if path.contains('?') { '&' } else { '?' };
        let mut request = self.request(method, &format!("{path}{separator}{API}"));
        if let Some(body) = body {
            request = request.with_body(body.to_string());
        }
        self.send(request, path)
    }

    fn json(&self, method: &str, path: &str, body: Option<&Value>) -> Value {
        let response = self.call(method, path, body);
        assert!(
            response.status < 300,
            "{method} {path}: {}",
            response.status
        );
        response.json().unwrap()
    }

    fn seed(&self) {
        self.json("PUT", "/secrets/s", Some(&json!({"value": SENTINEL})));
        self.json("POST", "/keys/rsa/create", Some(&json!({"kty": "RSA"})));
        self.json("POST", "/keys/ec/create", Some(&json!({"kty": "EC"})));
        self.json(
            "POST",
            "/certificates/c/create",
            Some(&certificate_policy("Self")),
        );
        self.json(
            "POST",
            "/certificates/p/create",
            Some(&certificate_policy("Unknown")),
        );
    }
}

fn certificate_policy(issuer: &str) -> Value {
    json!({"policy": {
        "key_props": {"kty": "EC", "crv": "P-256", "exportable": true},
        "secret_props": {"contentType": "application/x-pem-file"},
        "x509_props": {"subject": "CN=adversarial", "validity_months": 12},
        "issuer": {"name": issuer}
    }})
}

/// The response contract for any input.
fn check(response: &VaultResponse, token: &str, context: &str) {
    assert_ne!(response.status, 500, "{context}: {:?}", response.json());
    assert!(
        matches!(response.status, 200..=204 | 400 | 401 | 403 | 404 | 409),
        "{context}: unexpected status {}",
        response.status
    );
    let body = String::from_utf8_lossy(&response.body);
    let bearer = token.trim_start_matches("Bearer ");
    assert!(
        bearer.len() < 16 || !body.contains(bearer),
        "{context}: token echoed"
    );
    if response.status >= 300 {
        assert!(
            !body.contains(SENTINEL),
            "{context}: error leaked a secret value"
        );
        if response.header("content-type") == Some("text/html") {
            assert_eq!(response.status, 404, "{context}");
            return;
        }
        let error = response
            .json()
            .unwrap_or_else(|| panic!("{context}: non-JSON error"));
        assert!(error["error"]["code"].is_string(), "{context}: {error}");
        assert!(error["error"]["message"].is_string(), "{context}: {error}");
    }
    if response.status == 401 {
        assert_eq!(response.header("www-authenticate"), Some(BEARER_CHALLENGE));
        assert_eq!(response.json().unwrap()["error"]["code"], "Unauthorized");
    }
}

#[test]
fn hostile_paths_queries_and_methods_get_structured_answers() {
    let fx = Fixture::new(AuthMode::Basic);
    let version = fx.json("GET", "/keys/rsa", None)["key"]["kid"]
        .as_str()
        .unwrap()
        .rsplit('/')
        .next()
        .unwrap()
        .to_owned();
    let corpus = [
        format!("/secrets?{API}"),
        format!("/secrets/s?{API}"),
        format!("/secrets/s/versions?{API}&maxresults=1"),
        format!("/keys/rsa/{version}?{API}"),
        format!("/keys/rsa/{version}/sign?{API}"),
        format!("/deletedsecrets?{API}&$skiptoken=YQ"),
        format!("/certificates/c/pending?{API}"),
        format!("/certificates/issuers/i?{API}"),
        format!("/certificates/contacts?{API}"),
    ];
    let methods = [
        "GET", "PUT", "POST", "PATCH", "DELETE", "get", "HEAD", "OPTIONS", "", "G\0T", "GÉT",
    ];
    let mut rng = Rng::new(0x5eed_0401);
    let mut cases = 0;
    for _ in 0..6_000 {
        let seed = rng.pick(&corpus).clone();
        let path = String::from_utf8_lossy(&mutate(&mut rng, seed.as_bytes())).into_owned();
        // Reads only, so the fixture stays intact; writes are fuzzed by body tests below.
        let method = *rng.pick(&["GET", "get", "HEAD", "OPTIONS", "", "G\0T", "GÉT"]);
        fx.send(fx.request(method, &path), &format!("{method} {path:?}"));
        cases += 1;
    }
    let huge = "a".repeat(100_000);
    let skip = "A".repeat(5_000);
    let amps = "&".repeat(10_000);
    let repeated = format!("api-version=7.6&{}", "maxresults=1&".repeat(5_000));
    let handcrafted = [
        format!("//secrets//s//?{API}"),
        format!("/secrets%2Fs?{API}"),
        format!("/secrets/s%00?{API}"),
        format!("/secrets/s\0?{API}"),
        format!("/secrets/\u{1}\u{7f}?{API}"),
        format!("/secrets/{huge}?{API}"),
        format!("/secrets/s/{huge}?{API}"),
        format!("/secrets/s?{API}&api-version=bogus"),
        format!("/secrets/s?api-version=bogus&{API}"),
        format!("/secrets/s?{API}&{API}"),
        format!("/secrets/s?{repeated}"),
        format!("?{API}"),
        String::new(),
        "/".to_owned(),
        "*".to_owned(),
        format!("https://evil.example/secrets/s?{API}"),
        "/secrets/s?api-version=%".to_owned(),
        "/secrets/s?api-version=%G0".to_owned(),
        "/secrets/s?api-version=%C3%28".to_owned(),
        "/secrets/s?api-version=7%2E6".to_owned(),
        "/secrets/s?api%2Dversion=7.6&api-version=%00".to_owned(),
        format!("/secrets?{API}&maxresults=0"),
        format!("/secrets?{API}&maxresults=99999999999"),
        format!("/secrets?{API}&maxresults=%2B1"),
        format!("/secrets?{API}&$skiptoken={skip}"),
        format!("/secrets?{API}&$skiptoken=%00"),
        format!("/secrets?{API}&%24skiptoken=%FF"),
        format!("/secrets/s/../../keys/rsa?{API}"),
        format!("/SECRETS/S?{API}"),
        format!("/secrets/s/versions/extra/more?{API}"),
        format!("/keys/rsa/{version}/SIGN?{API}"),
        format!("/keys/rsa/{}/sign?{API}", version.to_uppercase()),
        format!("/rng?{API}"),
        format!("/secrets/s?{amps}"),
        "/secrets/s?=&=&==".to_owned(),
        format!("/secrets/s#frag?{API}"),
        format!("/secrets/s\u{202e}?{API}"),
        format!("/secrets/\u{0455}?{API}"),
    ];
    for path in &handcrafted {
        for method in methods {
            let context = format!("{method} {:.80}", path.escape_debug());
            let response = fx.send(fx.request(method, path), &context);
            if method == "DELETE" && response.status < 300 {
                // Put back anything a handcrafted alias deleted.
                fx.call("PUT", "/secrets/s", Some(&json!({"value": SENTINEL})));
            }
            cases += 1;
        }
    }
    assert!(cases > 6_000, "{cases}");
}

#[test]
fn hostile_authorization_and_host_headers_are_challenged_or_rejected() {
    let fx = Fixture::new(AuthMode::Basic);
    let segment = |raw: &[u8]| Base64Url::new(raw.to_vec()).encode();
    let header = segment(br#"{"alg":"RS256"}"#);
    let deep = format!("{}{}", "[".repeat(100_000), "]".repeat(100_000));
    let oversized = format!("Bearer {header}.{}.c2ln", "A".repeat(20_000));
    let mut headers: Vec<String> = vec![
        String::new(),
        "Bearer".into(),
        "Bearer ".into(),
        "Bearer a".into(),
        "Bearer a.b".into(),
        "Bearer ..".into(),
        "Bearer a.b.c.d".into(),
        "Basic dXNlcjpwYXNz".into(),
        "Bearer\u{a0}x.y.z".into(),
        "Bearer \u{4e2d}.\u{6587}.\u{5b57}".into(),
        "Bearer \0.\0.\0".into(),
        format!("Bearer {header}.{}.!!", segment(b"{}")),
        format!("Bearer {header}.{}.", segment(b"[1]")),
        format!("Bearer {header}.{}.", segment(b"null")),
        format!("Bearer {header}.{}.", segment(deep.as_bytes())),
        format!("Bearer {header}.{}.", segment(&[0xff, 0xfe])),
        format!("Bearer {}.{}.", segment(b"{\"a\":"), segment(b"{}")),
        oversized,
        format!(
            "Bearer {header}.{}.sig",
            segment(br#"{"roles":[1,null,{"a":[]}],"oid":7}"#)
        ),
    ];
    let mut rng = Rng::new(0x5eed_0402);
    for _ in 0..3_000 {
        headers.push(String::from_utf8_lossy(&mutate(&mut rng, fx.token.as_bytes())).into_owned());
    }
    let mut cases = 0;
    for value in &headers {
        let request = VaultRequest::new(
            "GET",
            HOST,
            &format!("/secrets/s?{API}"),
            UnixMillis::new(T0),
        )
        .with_header("Authorization", value);
        let response = block_on(fx.service.handle(request));
        check(&response, value, &format!("{value:.64}"));
        cases += 1;
    }
    let path = format!("/secrets/s?{API}");
    let mut hosts: Vec<String> = [
        "",
        "evil.example",
        "127.0.0.1:+10020",
        "127.0.0.1:99999",
        "[::1",
        "localhost:10020:1",
        "other.vault.localhost:10020",
        "a.vault.localhost",
        "\u{ff4c}ocalhost",
        "localhost\0",
    ]
    .map(str::to_owned)
    .to_vec();
    for _ in 0..2_000 {
        hosts.push(String::from_utf8_lossy(&mutate(&mut rng, HOST.as_bytes())).into_owned());
    }
    for host in &hosts {
        let request = VaultRequest::new("GET", host, &path, UnixMillis::new(T0))
            .with_header("Authorization", &fx.token);
        let response = fx.send(request, &format!("host {host:?}"));
        if response.status == 200 {
            assert!(
                host.starts_with("127.0.0.1")
                    || host.starts_with("localhost")
                    || host.starts_with("[::1]"),
                "{host:?}"
            );
        }
        cases += 1;
    }
    assert!(cases > 5_000, "{cases}");
}

#[test]
fn mutated_bodies_for_every_operation_get_structured_answers() {
    let fx = Fixture::new(AuthMode::Basic);
    let ec_key = VaultKey::generate(
        &KeyCreateParameters {
            kty: "EC".into(),
            key_size: None,
            public_exponent: None,
            key_ops: None,
            attributes: None,
            tags: None,
            crv: Some("P-256".into()),
        },
        VaultSku::Standard,
    )
    .unwrap();
    let jwk = serde_json::to_value(ec_key.private_jwk(vec![]).unwrap()).unwrap();
    let digest = Base64Url::new(vec![7; 32]).encode();
    let signature = fx.json(
        "POST",
        "/keys/rsa/sign",
        Some(&json!({"alg": "RS256", "value": digest})),
    )["value"]
        .clone();
    let ciphertext = fx.json(
        "POST",
        "/keys/rsa/encrypt",
        Some(&json!({"alg": "RSA-OAEP", "value": "AQID"})),
    )["value"]
        .clone();
    let pem = fx.json("GET", "/secrets/c", None)["value"].clone();
    let csr = fx.json("GET", "/certificates/p/pending", None)["csr"].clone();
    let backups: Vec<(String, Value)> = [("secrets", "s"), ("keys", "ec"), ("certificates", "c")]
        .into_iter()
        .map(|(collection, name)| {
            let blob = fx.json("POST", &format!("/{collection}/{name}/backup"), None);
            (format!("/{collection}/restore"), blob)
        })
        .collect();
    let mut seeds: Vec<(&str, String, Value)> = vec![
        (
            "PUT",
            "/secrets/s2".into(),
            json!({"value": "x", "contentType": "t", "tags": {"a": "b"}}),
        ),
        (
            "PATCH",
            "/secrets/s".into(),
            json!({"contentType": "x", "attributes": {"enabled": true, "exp": 4102444800i64}}),
        ),
        (
            "POST",
            "/keys/k2/create".into(),
            json!({"kty": "EC", "crv": "P-384", "key_ops": ["sign"]}),
        ),
        (
            "PUT",
            "/keys/imported".into(),
            json!({"key": jwk, "Hsm": false}),
        ),
        (
            "PATCH",
            "/keys/ec".into(),
            json!({"key_ops": ["sign", "verify"], "tags": {"t": "1"}}),
        ),
        (
            "POST",
            "/keys/rsa/sign".into(),
            json!({"alg": "PS256", "value": digest}),
        ),
        (
            "POST",
            "/keys/ec/sign".into(),
            json!({"alg": "ES256", "value": digest}),
        ),
        (
            "POST",
            "/keys/rsa/verify".into(),
            json!({"alg": "RS256", "digest": digest, "value": signature}),
        ),
        (
            "POST",
            "/keys/rsa/encrypt".into(),
            json!({"alg": "RSA-OAEP-256", "value": "AQID"}),
        ),
        (
            "POST",
            "/keys/rsa/decrypt".into(),
            json!({"alg": "RSA-OAEP", "value": ciphertext}),
        ),
        (
            "POST",
            "/keys/rsa/wrapkey".into(),
            json!({"alg": "RSA1_5", "value": "AQID"}),
        ),
        (
            "POST",
            "/keys/rsa/unwrapkey".into(),
            json!({"alg": "RSA-OAEP", "value": ciphertext}),
        ),
        (
            "PUT",
            "/keys/ec/rotationpolicy".into(),
            json!({"lifetimeActions": [{"trigger": {"timeBeforeExpiry": "P30D"}, "action": {"type": "Notify"}}], "attributes": {"expiryTime": "P90D"}}),
        ),
        (
            "POST",
            "/certificates/c2/create".into(),
            certificate_policy("Self"),
        ),
        (
            "POST",
            "/certificates/i/import".into(),
            json!({"value": pem, "policy": {"secret_props": {"contentType": "application/x-pem-file"}}}),
        ),
        (
            "PATCH",
            "/certificates/c".into(),
            json!({"tags": {"a": "b"}, "attributes": {"enabled": true}}),
        ),
        (
            "PATCH",
            "/certificates/c/policy".into(),
            json!({"x509_props": {"subject": "CN=b", "validity_months": 6}}),
        ),
        (
            "POST",
            "/certificates/p/pending/merge".into(),
            json!({"x5c": [csr]}),
        ),
        (
            "PUT",
            "/certificates/contacts".into(),
            json!({"contacts": [{"email": "a@example.com", "name": "a"}]}),
        ),
        (
            "PUT",
            "/certificates/issuers/i1".into(),
            json!({"provider": "Test", "credentials": {"account_id": "a", "pwd": SENTINEL}}),
        ),
        (
            "PATCH",
            "/certificates/issuers/i1".into(),
            json!({"provider": "Test"}),
        ),
    ];
    for (path, blob) in backups {
        seeds.push(("POST", path, blob));
    }
    for (method, path, body) in &seeds {
        fx.call(method, path, Some(body));
    }
    let mut rng = Rng::new(0x5eed_0403);
    let mut cases = 0;
    for round in 0..2_500 {
        let (method, path, body) = rng.pick(&seeds).clone();
        let bytes = if round % 10 == 0 {
            let len = rng.below(512);
            rng.bytes(len)
        } else {
            mutate(&mut rng, body.to_string().as_bytes())
        };
        let request = fx
            .request(method, &format!("{path}?{API}"))
            .with_body(bytes);
        fx.send(request, &format!("{method} {path}"));
        cases += 1;
    }
    let deep = format!(
        "{{\"value\":{}{}}}",
        "[".repeat(100_000),
        "]".repeat(100_000)
    );
    let oversized = format!("{{\"value\":\"{}\"}}", "a".repeat(1024 * 1024));
    for (method, path, _) in &seeds {
        for body in [
            Vec::new(),
            b"null".to_vec(),
            b"[]".to_vec(),
            b"{}".to_vec(),
            b"{\"value\":1e400}".to_vec(),
            b"{\"value\":\"\\ud800\"}".to_vec(),
            vec![0xff, 0xfe, 0x00],
            deep.clone().into_bytes(),
            oversized.clone().into_bytes(),
        ] {
            let request = fx.request(method, &format!("{path}?{API}")).with_body(body);
            fx.send(request, &format!("{method} {path} handcrafted"));
            cases += 1;
        }
    }
    assert!(cases > 2_500, "{cases}");
}

/// A labelled corruption of a stored private JWK.
type JwkEdit = (&'static str, fn(&mut Value));

/// Re-frames an `AZCB` v1 payload with a valid digest, as a forger would (ADR-0007: the
/// digest detects damage, not forgery).
fn reframe(bytes: &[u8], edit: impl FnOnce(&mut Value)) -> String {
    use aws_lc_rs::digest::{SHA256, digest};
    let mut payload: Value = serde_json::from_slice(&bytes[10..bytes.len() - 32]).unwrap();
    edit(&mut payload);
    let json = serde_json::to_vec(&payload).unwrap();
    let mut framed = bytes[..6].to_vec();
    framed.extend(u32::try_from(json.len()).unwrap().to_be_bytes());
    framed.extend(json);
    let checksum = digest(&SHA256, &framed);
    framed.extend_from_slice(checksum.as_ref());
    Base64Url::new(framed).encode()
}

/// A forged key backup whose private JWK cannot load must be rejected at restore, not
/// accepted and then answered with `500` on every later key operation.
#[test]
fn forged_key_backups_with_unusable_material_are_malformed() {
    let fx = Fixture::new(AuthMode::Basic);
    let mut cases = 0;
    for (source, alg) in [("rsa", "RS256"), ("ec", "ES256")] {
        let blob = fx.json("POST", &format!("/keys/{source}/backup"), None)["value"].clone();
        let bytes = Base64Url::decode(blob.as_str().unwrap())
            .unwrap()
            .into_bytes();
        let edits: [JwkEdit; 6] = [
            ("garbage d", |jwk| jwk["d"] = json!("AQID")),
            ("no d", |jwk| {
                jwk.as_object_mut().unwrap().remove("d");
            }),
            ("swapped kty", |jwk| {
                jwk["kty"] = json!(if jwk["kty"] == "RSA" { "EC" } else { "RSA" });
            }),
            ("flipped public", |jwk| {
                let member = if jwk["kty"] == "RSA" { "n" } else { "x" };
                let mut raw = Base64Url::decode(jwk[member].as_str().unwrap())
                    .unwrap()
                    .into_bytes();
                raw[3] ^= 1;
                jwk[member] = json!(Base64Url::new(raw).encode());
            }),
            ("wrong curve or exponent", |jwk| {
                if jwk["kty"] == "RSA" {
                    jwk["e"] = json!("Aw");
                } else {
                    jwk["crv"] = json!("P-384");
                }
            }),
            ("empty", |jwk| *jwk = json!({"kty": "RSA"})),
        ];
        for (index, (label, edit)) in edits.into_iter().enumerate() {
            let name = format!("forged-{source}-{index}");
            let value = reframe(&bytes, |payload| {
                payload["name"] = json!(name);
                for record in payload["history"]["versions"].as_array_mut().unwrap() {
                    edit(&mut record["payload"]["key"]);
                }
            });
            let restored = fx.call("POST", "/keys/restore", Some(&json!({"value": value})));
            assert_eq!(
                restored.status,
                400,
                "{source} {label}: {:?}",
                restored.json()
            );
            assert_eq!(
                restored.json().unwrap()["error"]["code"],
                "Malformed backup blob"
            );
            let sign = json!({"alg": alg, "value": Base64Url::new(vec![1; 32]).encode()});
            let answer = fx.call("POST", &format!("/keys/{name}/sign"), Some(&sign));
            assert_eq!(answer.status, 404, "{source} {label}: nothing was restored");
            cases += 1;
        }
        // The untouched blob, renamed, still restores and signs.
        let value = reframe(&bytes, |payload| {
            payload["name"] = json!(format!("copy-{source}"))
        });
        assert_eq!(
            fx.call("POST", "/keys/restore", Some(&json!({"value": value})))
                .status,
            200
        );
        let sign = json!({"alg": alg, "value": Base64Url::new(vec![1; 32]).encode()});
        assert_eq!(
            fx.call("POST", &format!("/keys/copy-{source}/sign"), Some(&sign))
                .status,
            200
        );
    }
    let blob = fx.json("POST", "/certificates/c/backup", None)["value"].clone();
    let bytes = Base64Url::decode(blob.as_str().unwrap())
        .unwrap()
        .into_bytes();
    let forged = reframe(&bytes, |payload| {
        payload["name"] = json!("forged-cert");
        for record in payload["family"]["key"]["versions"].as_array_mut().unwrap() {
            record["payload"]["key"]["d"] = json!("AQID");
        }
    });
    let restored = fx.call(
        "POST",
        "/certificates/restore",
        Some(&json!({"value": forged})),
    );
    assert_eq!(restored.status, 400, "{:?}", restored.json());
    assert_eq!(
        fx.call("GET", "/certificates/forged-cert", None).status,
        404
    );
    let renamed = reframe(&bytes, |payload| payload["name"] = json!("copy-cert"));
    assert_eq!(
        fx.call(
            "POST",
            "/certificates/restore",
            Some(&json!({"value": renamed}))
        )
        .status,
        200
    );
    assert_eq!(cases, 12);
}

fn sku_fixture(sku: VaultSku) -> Fixture {
    Fixture::with_config(ServiceConfig {
        sku,
        auth: AuthMode::Basic,
        ..ServiceConfig::default()
    })
}

fn hsm_certificate_policy(issuer: &str) -> Value {
    json!({"policy": {
        "key_props": {"kty": "RSA-HSM", "key_size": 2048, "exportable": false},
        "secret_props": {"contentType": "application/x-pkcs12"},
        "x509_props": {"subject": "CN=hsm", "validity_months": 12},
        "issuer": {"name": issuer}
    }})
}

/// A standard vault refuses a key or certificate backup holding any `-HSM` key version (older
/// versions, a certificate's managed key and its pending CSR key included) with the recorded
/// `403 HardwareKeysNotSupported`, writing no part of the family; premium restores them all.
#[test]
fn standard_vaults_refuse_hsm_backups_atomically_and_premium_vaults_restore_them() {
    let source = sku_fixture(VaultSku::Premium);
    for (name, body) in [
        ("older-hsm", json!({"kty": "RSA-HSM"})),
        ("older-hsm", json!({"kty": "RSA"})),
        ("ec-hsm", json!({"kty": "EC-HSM", "crv": "P-256"})),
    ] {
        source.json("POST", &format!("/keys/{name}/create"), Some(&body));
    }
    source.json(
        "POST",
        "/certificates/hsm-cert/create",
        Some(&hsm_certificate_policy("Self")),
    );
    // A software certificate whose only `-HSM` key is a pending re-issue's CSR key.
    for policy in [
        certificate_policy("Self"),
        hsm_certificate_policy("Unknown"),
    ] {
        source.json("POST", "/certificates/hsm-pending/create", Some(&policy));
    }
    let backups: Vec<(&str, &str, Value)> = [
        ("keys", "older-hsm"),
        ("keys", "ec-hsm"),
        ("certificates", "hsm-cert"),
        ("certificates", "hsm-pending"),
    ]
    .into_iter()
    .map(|(collection, name)| {
        let blob = source.json("POST", &format!("/{collection}/{name}/backup"), None);
        (collection, name, blob)
    })
    .collect();

    let standard = sku_fixture(VaultSku::Standard);
    for (collection, name, blob) in &backups {
        let restored = standard.call("POST", &format!("/{collection}/restore"), Some(blob));
        let error = restored.json().unwrap();
        assert_eq!(restored.status, 403, "{name}: {error}");
        assert_eq!(error["error"]["code"], "Forbidden", "{name}");
        assert_eq!(
            error["error"]["innererror"]["code"], "HardwareKeysNotSupported",
            "{name}"
        );
        for family in ["keys", "secrets", "certificates"] {
            let answer = standard.call("GET", &format!("/{family}/{name}"), None);
            assert_eq!(answer.status, 404, "{family}/{name} was partly restored");
        }
    }
    // Software material still restores into the standard vault.
    let bytes = Base64Url::decode(
        source.json("POST", "/keys/rsa/backup", None)["value"]
            .as_str()
            .unwrap(),
    )
    .unwrap()
    .into_bytes();
    let renamed = reframe(&bytes, |payload| payload["name"] = json!("software"));
    let restored = standard.call("POST", "/keys/restore", Some(&json!({"value": renamed})));
    assert_eq!(restored.status, 200, "{:?}", restored.json());

    let premium = sku_fixture(VaultSku::Premium);
    for (collection, name, blob) in &backups {
        let restored = premium.call("POST", &format!("/{collection}/restore"), Some(blob));
        assert_eq!(restored.status, 200, "{name}: {:?}", restored.json());
    }
    for path in [
        "/keys/older-hsm",
        "/keys/ec-hsm",
        "/certificates/hsm-cert",
        "/certificates/hsm-pending/pending",
    ] {
        assert_eq!(premium.call("GET", path, None).status, 200, "{path}");
    }
    assert_eq!(
        standard
            .call("GET", "/certificates/hsm-pending/pending", None)
            .status,
        404
    );
    let versions = premium.json("GET", "/keys/older-hsm/versions", None);
    assert_eq!(versions["value"].as_array().unwrap().len(), 2, "{versions}");
}

#[test]
fn named_vault_hosts_challenge_with_the_vault_domain_and_serve_the_vault() {
    let fx = Fixture::with_config(ServiceConfig {
        auth: AuthMode::Basic,
        ..ServiceConfig::default()
    });
    let host = "default.vault.azcipher.localhost:8443";
    let path = format!("/secrets/s?{API}");

    let anonymous =
        block_on(
            fx.service
                .handle(VaultRequest::new("GET", host, &path, UnixMillis::new(T0))),
        );
    assert_eq!(anonymous.status, 401);
    assert_eq!(
        anonymous.header("www-authenticate"),
        Some(
            "Bearer authorization=\"https://login.microsoftonline.com/00000000-0000-0000-0000-000000000000\", resource=\"https://vault.azcipher.localhost:8443\""
        )
    );

    let named = fx.send(
        VaultRequest::new("GET", host, &path, UnixMillis::new(T0))
            .with_header("Authorization", &fx.token),
        "named host",
    );
    assert_eq!(named.status, 200, "{:?}", named.json());

    // The loopback address keeps the recorded challenge, for curl and tools that don't verify it.
    let loopback =
        block_on(
            fx.service
                .handle(VaultRequest::new("GET", HOST, &path, UnixMillis::new(T0))),
        );
    assert_eq!(loopback.header("www-authenticate"), Some(BEARER_CHALLENGE));
}
