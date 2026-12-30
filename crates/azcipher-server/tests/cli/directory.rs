//! `serve --directory-url`: `[[rbac]]` entries naming groups, resolved through Microsoft Graph
//! v1.0 on a stub directory that answers the way Azguard does (ADR-0014). The stub stands in
//! for the Azguard binary, which lives in a separate workspace.

use super::{Server, azcipher, request, scratch, stderr, stdout};
use azcipher_wire::Base64Url;
use serde_json::json;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener};
use std::sync::{Arc, Mutex};

const CONTOSO: &str = "72f988bf-86f1-41af-91ab-2d7cd011db47";
const CLIENT_ID: &str = "5c2b7e1a-0d1f-4c51-9d0e-1f2a3b4c5d6e";
const CLIENT_SECRET: &str = "vault-consumer-secret";
const ALICE: &str = "33333333-3333-3333-3333-333333333333";
const BOB: &str = "44444444-4444-4444-4444-444444444444";
const ENG: &str = "aaaaaaaa-0000-0000-0000-00000000e001";
const OPS: &str = "aaaaaaaa-0000-0000-0000-00000000e002";
const APP_TOKEN: &str = "stub-graph-app-token";

/// A directory holding tenant `CONTOSO`, the vault's app, and Alice in groups `ENG` and `OPS`.
/// Records each request line.
struct StubDirectory {
    address: SocketAddr,
    seen: Arc<Mutex<Vec<String>>>,
}

impl StubDirectory {
    fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let seen = Arc::new(Mutex::new(Vec::new()));
        let log = Arc::clone(&seen);
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(stream) = stream else { return };
                let log = Arc::clone(&log);
                std::thread::spawn(move || {
                    let _ = serve_one(stream, &log);
                });
            }
        });
        Self { address, seen }
    }

    fn url(&self) -> String {
        format!("http://{}", self.address)
    }

    fn seen(&self) -> Vec<String> {
        self.seen.lock().unwrap().clone()
    }
}

fn serve_one(stream: std::net::TcpStream, log: &Mutex<Vec<String>>) -> std::io::Result<()> {
    let mut reader = BufReader::new(stream.try_clone()?);
    let mut line = String::new();
    reader.read_line(&mut line)?;
    let mut parts = line.split_whitespace();
    let (method, path) = (
        parts.next().unwrap_or_default().to_owned(),
        parts.next().unwrap_or_default().to_owned(),
    );
    let (mut length, mut authorization) = (0, String::new());
    loop {
        let mut header = String::new();
        reader.read_line(&mut header)?;
        let header = header.trim_end();
        if header.is_empty() {
            break;
        }
        if let Some((name, value)) = header.split_once(':') {
            match name.trim().to_ascii_lowercase().as_str() {
                "content-length" => length = value.trim().parse().unwrap_or(0),
                "authorization" => value.trim().clone_into(&mut authorization),
                _ => {}
            }
        }
    }
    let mut body = vec![0; length];
    reader.read_exact(&mut body)?;
    let body = String::from_utf8_lossy(&body).into_owned();
    log.lock().unwrap().push(format!("{method} {path}"));
    let (status, reply) = answer(&method, &path, &authorization, &body);
    let reply = reply.to_string();
    let mut stream = stream;
    write!(
        stream,
        "HTTP/1.1 {status}\r\ncontent-type: application/json\r\ncontent-length: {}\r\n\
         connection: close\r\n\r\n{reply}",
        reply.len()
    )?;
    stream.flush()
}

fn graph_error(code: &str, message: &str) -> serde_json::Value {
    json!({"error": {"code": code, "message": message}})
}

fn answer(
    method: &str,
    path: &str,
    authorization: &str,
    body: &str,
) -> (&'static str, serde_json::Value) {
    if method == "POST" && path.ends_with("/oauth2/v2.0/token") {
        let tenant = path
            .trim_start_matches('/')
            .split('/')
            .next()
            .unwrap_or_default();
        if tenant != CONTOSO {
            return (
                "400 Bad Request",
                json!({"error": "invalid_request", "error_description": "AADSTS90002: Tenant not found."}),
            );
        }
        let form: Vec<&str> = body.split('&').collect();
        let wanted = [
            "grant_type=client_credentials".to_owned(),
            format!("client_id={CLIENT_ID}"),
            format!("client_secret={CLIENT_SECRET}"),
            "scope=https%3A%2F%2Fgraph.microsoft.com%2F.default".to_owned(),
        ];
        if !wanted.iter().all(|field| form.contains(&field.as_str())) {
            return (
                "401 Unauthorized",
                json!({"error": "invalid_client", "error_description": "AADSTS7000215"}),
            );
        }
        return (
            "200 OK",
            json!({"token_type": "Bearer", "expires_in": 3599, "access_token": APP_TOKEN}),
        );
    }
    if authorization != format!("Bearer {APP_TOKEN}") {
        return (
            "401 Unauthorized",
            graph_error(
                "InvalidAuthenticationToken",
                "Access token validation failure.",
            ),
        );
    }
    let Some(object) = path
        .strip_prefix("/v1.0/directoryObjects/")
        .and_then(|rest| rest.strip_suffix("/getMemberGroups"))
    else {
        return (
            "400 Bad Request",
            graph_error("BadRequest", "Unsupported request."),
        );
    };
    if method != "POST"
        || serde_json::from_str::<serde_json::Value>(body).ok()
            != Some(json!({"securityEnabledOnly": false}))
    {
        return (
            "400 Bad Request",
            graph_error("Request_BadRequest", "Invalid request body."),
        );
    }
    if object != ALICE {
        return (
            "404 Not Found",
            graph_error(
                "Request_ResourceNotFound",
                &format!(
                    "Resource '{object}' does not exist or one of its queried reference-property objects are not present."
                ),
            ),
        );
    }
    (
        "200 OK",
        json!({
            "@odata.context": "https://graph.microsoft.com/v1.0/$metadata#Collection(Edm.String)",
            "value": [ENG.to_uppercase(), OPS],
        }),
    )
}

/// An unsigned `--auth basic` token with these claims.
fn token(claims: &serde_json::Value) -> String {
    let segment =
        |value: &serde_json::Value| Base64Url::new(value.to_string().into_bytes()).encode();
    format!(
        "Bearer {}.{}.c2ln",
        segment(&json!({"alg": "RS256", "typ": "JWT"})),
        segment(claims)
    )
}

fn get_secret(server: &Server, claims: &serde_json::Value) -> String {
    request(
        server.data,
        None,
        &format!(
            "GET /secrets/shared?api-version=7.6 HTTP/1.1\r\nhost: 127.0.0.1:10020\r\n\
             authorization: {}\r\nconnection: close\r\n\r\n",
            token(claims)
        ),
    )
}

fn seed() -> std::path::PathBuf {
    let seed = scratch("directory").join("azcipher.toml");
    std::fs::write(
        &seed,
        format!(
            "[vault]\nname = \"default\"\n\n[[secrets]]\nname = \"shared\"\nvalue = \"group-visible\"\n\n\
             [[rbac]]\noid = \"{ENG}\"\nroles = [\"Key Vault Secrets User\"]\n"
        ),
    )
    .unwrap();
    seed
}

fn start(directory_url: &str, seed: &std::path::Path) -> Server {
    Server::spawn_with_env(
        &["--in-memory"],
        &[
            "--insecure-http",
            "--authz",
            "roles",
            "--directory-url",
            directory_url,
            "--directory-client-id",
            CLIENT_ID,
            "--seed",
            seed.to_str().unwrap(),
        ],
        &[("AZCIPHER_DIRECTORY_CLIENT_SECRET", CLIENT_SECRET)],
    )
}

fn assert_denied(response: &str, reason: &str) {
    assert!(response.starts_with("HTTP/1.1 403"), "{response}");
    assert!(response.contains("ForbiddenByRbac"), "{response}");
    assert!(
        response.contains(&format!("DecisionReason: '{reason}'")),
        "{response}"
    );
}

#[test]
fn group_assignments_resolve_through_the_directory_and_every_failure_denies() {
    let directory = StubDirectory::start();
    let seed = seed();
    let server = start(&directory.url(), &seed);
    let admin_args = server.admin_args();
    let status = azcipher(
        &[
            &["status", "--json"][..],
            &admin_args.iter().map(String::as_str).collect::<Vec<_>>(),
        ]
        .concat(),
    );
    let status: serde_json::Value = serde_json::from_str(&stdout(&status)).unwrap();
    assert_eq!(status["directory"], true, "{status}");

    let alice = get_secret(&server, &json!({"oid": ALICE, "tid": CONTOSO}));
    assert!(alice.starts_with("HTTP/1.1 200"), "{alice}");
    assert!(alice.contains("group-visible"), "{alice}");
    assert!(
        directory.seen().contains(&format!(
            "POST /v1.0/directoryObjects/{ALICE}/getMemberGroups"
        )),
        "{:?}",
        directory.seen()
    );

    assert_denied(
        &get_secret(&server, &json!({"oid": BOB, "tid": CONTOSO})),
        "DirectoryCallerUnknown",
    );
    assert_denied(
        &get_secret(
            &server,
            &json!({"oid": ALICE, "tid": "8a0c1f43-1111-2222-3333-444444444444"}),
        ),
        "DirectoryTenantUnknown",
    );
    assert_denied(
        &get_secret(&server, &json!({"oid": ALICE})),
        "DirectoryTenantUnknown",
    );
    assert_denied(
        &get_secret(&server, &json!({"oid": "../users", "tid": CONTOSO})),
        "DirectoryCallerUnknown",
    );

    // No assignment permits setting a secret, so the directory isn't asked.
    let asked = directory.seen().len();
    let body = r#"{"value":"x"}"#;
    let set = request(
        server.data,
        None,
        &format!(
            "PUT /secrets/shared?api-version=7.6 HTTP/1.1\r\nhost: 127.0.0.1:10020\r\n\
             authorization: {}\r\ncontent-type: application/json\r\ncontent-length: {}\r\n\
             connection: close\r\n\r\n{body}",
            token(&json!({"oid": ALICE, "tid": CONTOSO})),
            body.len()
        ),
    );
    assert_denied(&set, "DeniedWithNoValidRBAC");
    assert_eq!(directory.seen().len(), asked);

    let (success, log) = server.stop();
    assert!(success, "{log}");
    assert!(log.contains("azcipher.directory.denied"), "{log}");
    for secret in [CLIENT_SECRET, APP_TOKEN] {
        assert!(!log.contains(secret), "{log}");
    }
}

#[test]
fn an_unreachable_directory_denies_with_a_named_reason() {
    let closed = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}", closed.local_addr().unwrap());
    drop(closed);
    let server = start(&url, &seed());
    assert_denied(
        &get_secret(&server, &json!({"oid": ALICE, "tid": CONTOSO})),
        "DirectoryUnavailable",
    );
    let (success, log) = server.stop();
    assert!(success, "{log}");
}

#[test]
fn serve_refuses_an_incomplete_directory_configuration() {
    let base = [
        "serve",
        "--in-memory",
        "--insecure-http",
        "--port",
        "0",
        "--admin-port",
        "0",
    ];
    for (extra, message) in [
        (
            &[
                "--directory-url",
                "http://127.0.0.1:1",
                "--directory-client-id",
                CLIENT_ID,
            ][..],
            "--directory-url requires --authz roles",
        ),
        (
            &["--authz", "roles", "--directory-url", "http://127.0.0.1:1"][..],
            "must be given together",
        ),
        (
            &[
                "--authz",
                "roles",
                "--directory-url",
                "http://127.0.0.1:1",
                "--directory-client-id",
                CLIENT_ID,
            ][..],
            "AZCIPHER_DIRECTORY_CLIENT_SECRET",
        ),
        (
            &[
                "--authz",
                "roles",
                "--directory-url",
                "http://login.example.test",
                "--directory-client-id",
                CLIENT_ID,
            ][..],
            "https://",
        ),
    ] {
        let output = std::process::Command::new(super::BIN)
            .args(base)
            .args(extra)
            .env_remove("AZCIPHER_DIRECTORY_CLIENT_SECRET")
            .output()
            .unwrap();
        assert!(!output.status.success(), "{extra:?}");
        assert!(
            stderr(&output).contains(message),
            "{extra:?}: {}",
            stderr(&output)
        );
    }
}
