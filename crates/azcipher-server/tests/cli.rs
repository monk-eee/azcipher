//! Drives the built `azcipher` binary: `doctor`, `conformance export`, `env`, `reset`, serve
//! refusals, `serve` readiness, health and data-plane answers over HTTP and HTTPS, the masked
//! `/ui` vault browser, and SQLite persistence across two `serve` processes.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "test helpers in this test-only crate should fail loudly"
)]

use serde_json::Value;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, Command, Output, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc::Sender;
use std::time::{Duration, Instant};
use tokio_rustls::rustls;

const BIN: &str = env!("CARGO_BIN_EXE_azcipher");

/// Hosts-file mode (`--advertise-host`) through the built binary.
#[path = "cli/advertise.rs"]
mod advertise;

#[cfg(target_os = "linux")]
#[path = "cli/external.rs"]
mod external;

/// Opt-in `AZUNIVERSE_ADMIN_URL` discovery registration through the built binary.
#[path = "cli/host_reg.rs"]
mod host_reg;

#[cfg(windows)]
#[path = "cli/private_files.rs"]
mod private_files;

/// Named vault hosts (ADR-0013) through the built binary.
#[path = "cli/named_hosts.rs"]
mod named_hosts;

/// A server whose output nobody reads.
#[path = "cli/unread_log.rs"]
mod unread_log;

/// Opt-in `--directory-url` group resolution against a stub Graph directory.
#[path = "cli/directory.rs"]
mod directory;

fn azcipher(args: &[&str]) -> Output {
    Command::new(BIN).args(args).output().unwrap()
}

fn stdout(output: &Output) -> String {
    String::from_utf8(output.stdout.clone()).unwrap()
}

fn stderr(output: &Output) -> String {
    String::from_utf8(output.stderr.clone()).unwrap()
}

/// A fresh directory under Cargo's per-target temporary directory, unique to this call. Tests run
/// in parallel and some share a helper that names its directory, so the name alone would let one
/// test empty another's directory while it is in use.
fn scratch(name: &str) -> PathBuf {
    static CALLS: AtomicUsize = AtomicUsize::new(0);
    let call = CALLS.fetch_add(1, Ordering::Relaxed);
    let path = Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("azcipher-cli-{name}-{}-{call}", std::process::id()));
    let _ = std::fs::remove_dir_all(&path);
    std::fs::create_dir_all(&path).unwrap();
    path
}

#[test]
fn doctor_repeats_the_storage_warning_and_flags_shared_locations() {
    let shared = std::env::temp_dir().join(format!("azcipher-doctor-{}", std::process::id()));
    let output = azcipher(&["doctor", "--location", shared.to_str().unwrap()]);
    assert!(output.status.success(), "{}", stderr(&output));
    let text = stdout(&output);
    assert!(
        text.contains("WARNING: Azcipher stores secret values and private keys unencrypted"),
        "{text}"
    );
    assert!(text.contains("is shared or world-readable"), "{text}");
    assert!(text.contains("data plane: 127.0.0.1:10020"), "{text}");
}

#[test]
fn conformance_export_renders_json_and_markdown_and_rejects_unverified_exact() {
    let json = azcipher(&["conformance", "export", "--format", "json"]);
    assert!(json.status.success(), "{}", stderr(&json));
    let document: Value = serde_json::from_str(&stdout(&json)).unwrap();
    let services: Vec<&str> = document["services"]
        .as_array()
        .unwrap()
        .iter()
        .map(|service| service["service"].as_str().unwrap())
        .collect();
    assert_eq!(services, ["certificates", "keys", "secrets"]);

    let markdown = azcipher(&["conformance", "export", "--format", "markdown"]);
    assert!(markdown.status.success());
    assert!(stdout(&markdown).starts_with("# Azcipher conformance\n"));

    let manifests = scratch("manifests");
    std::fs::write(
        manifests.join("secrets.json"),
        r#"{"service":"secrets","api_version":"2025-07-01",
            "live_azure_evidence":{"cassettes":4,"matched_exchanges":0,
                                   "target_exchanges":44,"wire_discrepancies":0},
            "operations":[{"name":"Get Secret","state":"exact"}]}"#,
    )
    .unwrap();
    let rejected = azcipher(&[
        "conformance",
        "export",
        "--manifests",
        manifests.to_str().unwrap(),
    ]);
    assert!(!rejected.status.success());
    assert!(
        stderr(&rejected).contains("rated exact without matched live Azure exchanges"),
        "{}",
        stderr(&rejected)
    );
    assert!(stdout(&rejected).is_empty());
}

#[test]
fn env_prints_the_named_vault_url_and_ca_trust_without_a_client_override() {
    let location = scratch("env");
    let bash = azcipher(&["env", "--location", location.to_str().unwrap()]);
    assert!(bash.status.success(), "{}", stderr(&bash));
    let text = stdout(&bash);
    assert!(
        text.contains(
            "export AZURE_KEYVAULT_URL='https://default.vault.azcipher.localhost:10020/'"
        ),
        "{text}"
    );
    assert!(
        text.contains(
            "export AZCIPHER_CONNECTION_STRING='VaultUri=https://default.vault.azcipher.localhost:10020/'"
        ),
        "{text}"
    );
    assert!(text.contains("# No local CA yet"), "{text}");

    std::fs::write(location.join("azcipher-ca.pem"), "public certificate").unwrap();
    let powershell = azcipher(&[
        "env",
        "--shell",
        "powershell",
        "--port",
        "10029",
        "--name-suffix",
        "dev.localhost",
        "--location",
        location.to_str().unwrap(),
    ]);
    let text = stdout(&powershell);
    assert!(
        text.contains("$env:AZURE_KEYVAULT_URL = 'https://default.vault.dev.localhost:10029/'"),
        "{text}"
    );
    for variable in ["SSL_CERT_FILE", "REQUESTS_CA_BUNDLE", "NODE_EXTRA_CA_CERTS"] {
        assert!(text.contains(&format!("$env:{variable} = '")), "{text}");
    }
    for text in [stdout(&bash), text] {
        let lowered = text.to_ascii_lowercase();
        assert!(!lowered.contains("challengeresourceverification"), "{text}");
        assert!(!lowered.contains("verify_challenge_resource"), "{text}");
    }
}

#[test]
fn reset_requires_confirmation_and_removes_only_the_store_files() {
    let location = scratch("reset");
    for name in ["azcipher.sqlite3", "azcipher.sqlite3-wal", "keep.txt"] {
        std::fs::write(location.join(name), "x").unwrap();
    }
    let unconfirmed = azcipher(&["reset", "--location", location.to_str().unwrap()]);
    assert_eq!(unconfirmed.status.code(), Some(2));
    assert!(location.join("azcipher.sqlite3").exists());

    let confirmed = azcipher(&["reset", "--yes", "--location", location.to_str().unwrap()]);
    assert!(confirmed.status.success());
    assert!(stdout(&confirmed).contains("removed 2 store file(s)"));
    assert!(!location.join("azcipher.sqlite3").exists());
    assert!(location.join("keep.txt").exists());
}

#[test]
fn serve_refuses_unsafe_or_unsupported_configurations() {
    for (args, message) in [
        (&["serve", "--in-memory"][..], "choose HTTPS"),
        (
            &["serve", "--in-memory", "--insecure-http", "--tls-generate"],
            "conflicts",
        ),
        (
            &[
                "serve",
                "--in-memory",
                "--insecure-http",
                "--auth",
                "off",
                "--fault-injection",
                "--bind",
                "0.0.0.0",
            ],
            "--fault-injection requires loopback",
        ),
        (
            &[
                "serve",
                "--in-memory",
                "--insecure-http",
                "--bind",
                "0.0.0.0",
            ],
            "do not verify token signatures and require a loopback",
        ),
        (
            &[
                "serve",
                "--in-memory",
                "--insecure-http",
                "--auth",
                "off",
                "--bind",
                "0.0.0.0",
            ],
            "do not verify token signatures and require a loopback",
        ),
        (
            &[
                "serve",
                "--in-memory",
                "--insecure-http",
                "--purge-protection",
            ],
            "--purge-protection is not implemented",
        ),
        (
            &[
                "serve",
                "--in-memory",
                "--insecure-http",
                "--managed-identity",
            ],
            "--managed-identity requires --auth jwks",
        ),
        (
            &["serve", "--in-memory", "--insecure-http", "--auth", "jwks"],
            "--auth jwks requires --jwks-file",
        ),
    ] {
        let output = azcipher(args);
        assert!(!output.status.success(), "{args:?}");
        assert!(
            stderr(&output).contains(message),
            "{args:?}: {}",
            stderr(&output)
        );
    }
}

/// A running `azcipher serve` that stops when its standard input closes.
struct Server {
    child: Child,
    stdin: Option<ChildStdin>,
    data: SocketAddr,
    admin_url: String,
    /// Where `serve` said its admin token is, unless it came from `AZCIPHER_ADMIN_TOKEN`.
    admin_token_file: Option<PathBuf>,
    admin_token: String,
    stderr: std::thread::JoinHandle<String>,
    /// While this is held, nobody reads standard error.
    unread: Option<Sender<()>>,
}

impl Server {
    fn start(extra: &[&str]) -> Self {
        Self::spawn(&["--in-memory"], extra)
    }

    fn spawn(storage: &[&str], extra: &[&str]) -> Self {
        Self::spawn_with_env(storage, extra, &[])
    }

    fn spawn_with_env(storage: &[&str], extra: &[&str], envs: &[(&str, &str)]) -> Self {
        let mut server = Self::spawn_unread(storage, extra, envs);
        server.unread = None;
        server
    }

    /// Leaves standard error unread until `unread` is dropped or the server has stopped.
    fn spawn_unread(storage: &[&str], extra: &[&str], envs: &[(&str, &str)]) -> Self {
        let mut command = Command::new(BIN);
        command
            .arg("serve")
            .args(storage)
            .args([
                "--port",
                "0",
                "--admin-port",
                "0",
                "--shutdown-on-stdin-eof",
                "--log-format",
                "text",
            ])
            .args(extra)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        for (key, value) in envs {
            command.env(key, value);
        }
        let mut child = command.spawn().unwrap();
        let stdin = child.stdin.take();
        let mut errors = child.stderr.take().unwrap();
        let (unread, start_reading) = std::sync::mpsc::channel::<()>();
        let stderr = std::thread::spawn(move || {
            let _ = start_reading.recv();
            let mut text = String::new();
            let _ = errors.read_to_string(&mut text);
            text
        });
        let mut lines = BufReader::new(child.stdout.take().unwrap()).lines();
        let mut url = |prefix: &str| {
            let line = lines.next().unwrap().unwrap();
            line.strip_prefix(prefix)
                .unwrap_or_else(|| panic!("unexpected line {line}"))
                .to_owned()
        };
        let data_url = url("azcipher data plane: ");
        let admin_url = url("azcipher admin: ");
        let token_line = lines.next().unwrap().unwrap();
        let (admin_token_file, admin_token) =
            if let Some(path) = token_line.strip_prefix("azcipher admin token file: ") {
                let path = PathBuf::from(path);
                assert!(path.is_absolute(), "{token_line}");
                let token = std::fs::read_to_string(&path).unwrap().trim().to_owned();
                (Some(path), token)
            } else {
                assert_eq!(
                    token_line, "azcipher admin token variable: AZCIPHER_ADMIN_TOKEN",
                    "unexpected line"
                );
                let token = envs
                    .iter()
                    .find(|(key, _)| *key == "AZCIPHER_ADMIN_TOKEN")
                    .map(|(_, value)| value.trim().to_owned())
                    .expect("the token variable is set");
                (None, token)
            };
        let data = data_url.rsplit("//").next().unwrap().parse().unwrap();
        Self {
            child,
            stdin,
            data,
            admin_url,
            admin_token_file,
            admin_token,
            stderr,
            unread: Some(unread),
        }
    }

    /// `--admin-url` and the token for commands such as `status` to reach this server.
    fn admin_args(&self) -> Vec<String> {
        let mut args = vec!["--admin-url".to_owned(), self.admin_url.clone()];
        if let Some(path) = &self.admin_token_file {
            args.extend(["--admin-token-file".to_owned(), path.display().to_string()]);
        }
        args
    }

    /// The `Authorization` header line the admin API accepts.
    fn bearer(&self) -> String {
        format!("authorization: Bearer {}\r\n", self.admin_token)
    }

    /// Closes standard input and returns the exit success and standard error.
    fn stop(mut self) -> (bool, String) {
        drop(self.stdin.take());
        let deadline = Instant::now() + Duration::from_secs(30);
        loop {
            if let Some(status) = self.child.try_wait().unwrap() {
                drop(self.unread.take());
                return (status.success(), self.stderr.join().unwrap());
            }
            assert!(Instant::now() < deadline, "serve did not stop on stdin EOF");
            std::thread::sleep(Duration::from_millis(50));
        }
    }
}

fn request(address: SocketAddr, tls: Option<Arc<rustls::ClientConfig>>, wire: &str) -> String {
    let name = rustls::pki_types::ServerName::IpAddress(address.ip().into());
    exchange(address, tls.map(|config| (config, name)), wire)
}

/// One HTTP/1.1 exchange, over TLS to `name` when given.
fn exchange(
    address: SocketAddr,
    tls: Option<(
        Arc<rustls::ClientConfig>,
        rustls::pki_types::ServerName<'static>,
    )>,
    wire: &str,
) -> String {
    let mut tcp = TcpStream::connect(address).unwrap();
    tcp.set_read_timeout(Some(Duration::from_secs(30))).unwrap();
    let mut raw = Vec::new();
    match tls {
        Some((config, name)) => {
            let connection = rustls::ClientConnection::new(config, name).unwrap();
            let mut stream = rustls::StreamOwned::new(connection, tcp);
            stream.write_all(wire.as_bytes()).unwrap();
            if let Err(error) = stream.read_to_end(&mut raw) {
                assert_eq!(error.kind(), std::io::ErrorKind::UnexpectedEof, "{error}");
            }
        }
        None => {
            tcp.write_all(wire.as_bytes()).unwrap();
            tcp.read_to_end(&mut raw).unwrap();
        }
    }
    String::from_utf8(raw).unwrap()
}

/// An unsigned synthetic token `--auth basic` accepts.
const TOKEN: &str = "Bearer eyJhbGciOiJSUzI1NiJ9.eyJvaWQiOiJ4In0.c2ln";

#[test]
fn serve_over_http_answers_health_status_and_the_data_plane_then_stops_on_stdin_eof() {
    let seed = scratch("seed").join("azcipher.toml");
    std::fs::write(
        &seed,
        "[vault]\nname = \"default\"\n\n[[secrets]]\nname = \"seeded\"\nvalue = \"seed-only-value\"\n\n\
         [[keys]]\nname = \"seeded-key\"\nkty = \"EC\"\ncurve = \"P-256\"\n",
    )
    .unwrap();
    let server = Server::start(&[
        "--insecure-http",
        "--vault",
        "team-a",
        "--seed",
        seed.to_str().unwrap(),
    ]);
    let admin_args = server.admin_args();
    let admin_token = server.admin_token.clone();
    let admin: Vec<&str> = admin_args.iter().map(String::as_str).collect();
    let ready = azcipher(&[&["status", "--ready"][..], &admin[..]].concat());
    assert!(ready.status.success(), "{}", stderr(&ready));
    let status = azcipher(&[&["status", "--json"][..], &admin[..]].concat());
    let status: Value = serde_json::from_str(&stdout(&status)).unwrap();
    assert_eq!(status["ready"], true);
    assert_eq!(status["encrypted_at_rest"], false);
    assert_eq!(status["directory"], false);
    assert_eq!(status["vaults"], serde_json::json!(["default", "team-a"]));
    assert_eq!(status["advertise_hosts"], serde_json::json!([]));
    let foreign = vault_at(&server, "myvault.vault.azure.net", "GET", "/secrets", None);
    assert!(foreign.starts_with("HTTP/1.1 400"), "{foreign}");
    let summary = stdout(&azcipher(&[&["status"][..], &admin[..]].concat()));
    assert!(summary.contains(": ready, up "), "{summary}");
    let refused = azcipher(&["status", "--admin-url", &server.admin_url]);
    assert!(!refused.status.success());
    assert!(
        stderr(&refused).contains("HTTP 401"),
        "{}",
        stderr(&refused)
    );

    let challenge = request(
        server.data,
        None,
        "GET /secrets?api-version=7.6 HTTP/1.1\r\nhost: 127.0.0.1:10020\r\nconnection: close\r\n\r\n",
    );
    assert!(challenge.starts_with("HTTP/1.1 401"), "{challenge}");
    assert!(
        challenge.contains("www-authenticate: Bearer authorization="),
        "{challenge}"
    );
    assert!(challenge.contains("x-ms-request-id: "), "{challenge}");

    let body = r#"{"value":"from-the-binary"}"#;
    let set = request(
        server.data,
        None,
        &format!(
            "PUT /secrets/cli?api-version=7.6 HTTP/1.1\r\nhost: team-a.vault.localhost:10020\r\n\
             authorization: {TOKEN}\r\ncontent-type: application/json\r\n\
             content-length: {}\r\nconnection: close\r\n\r\n{body}",
            body.len()
        ),
    );
    assert!(set.starts_with("HTTP/1.1 200"), "{set}");
    assert!(
        set.contains("\"id\":\"https://team-a.vault.localhost:10020/secrets/cli/"),
        "{set}"
    );

    let rng = request(
        server.data,
        None,
        &format!(
            "POST /rng?api-version=7.6 HTTP/1.1\r\nhost: 127.0.0.1:10020\r\nauthorization: {TOKEN}\r\n\
             content-length: 0\r\nconnection: close\r\n\r\n"
        ),
    );
    assert!(rng.starts_with("HTTP/1.1 404"), "{rng}");
    assert!(rng.contains("content-type: text/html"), "{rng}");

    let seeded = request(
        server.data,
        None,
        &format!(
            "GET /secrets/seeded?api-version=7.6 HTTP/1.1\r\nhost: 127.0.0.1:10020\r\n\
             authorization: {TOKEN}\r\nconnection: close\r\n\r\n"
        ),
    );
    assert!(seeded.starts_with("HTTP/1.1 200"), "{seeded}");
    assert!(seeded.contains("\"value\":\"seed-only-value\""), "{seeded}");

    let (success, log) = server.stop();
    assert!(success, "{log}");
    assert!(log.contains("WARN azcipher.storage.unencrypted"), "{log}");
    assert!(log.contains("seed applied created=2 unchanged=0"), "{log}");
    for secret in [
        "from-the-binary",
        "seed-only-value",
        "c2ln",
        admin_token.as_str(),
    ] {
        assert!(!log.contains(secret), "{log}");
    }
    assert!(
        !azcipher(&[&["status", "--ready"][..], &admin[..]].concat())
            .status
            .success()
    );
}

/// A client that trusts only the local CA `--tls-generate` exported under `location`.
fn trusting_local_ca(location: &Path) -> Arc<rustls::ClientConfig> {
    let ca = std::fs::read(location.join("azcipher-ca.pem")).unwrap();
    let mut roots = rustls::RootCertStore::empty();
    for certificate in rustls::pki_types::pem::PemObject::pem_slice_iter(&ca) {
        let certificate: rustls::pki_types::CertificateDer<'static> = certificate.unwrap();
        roots.add(certificate).unwrap();
    }
    #[allow(
        deprecated,
        reason = "the server's azuniverse-tls identity uses the same ring provider"
    )]
    let provider = rustls::crypto::ring::default_provider();
    Arc::new(
        rustls::ClientConfig::builder_with_provider(Arc::new(provider))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth(),
    )
}

#[test]
fn serve_with_tls_generate_exports_the_local_ca_and_answers_https() {
    let location = scratch("tls");
    let server = Server::start(&["--tls-generate", "--location", location.to_str().unwrap()]);
    let challenge = request(
        server.data,
        Some(trusting_local_ca(&location)),
        "GET /keys?api-version=2025-07-01 HTTP/1.1\r\nhost: 127.0.0.1:10020\r\nconnection: close\r\n\r\n",
    );
    assert!(challenge.starts_with("HTTP/1.1 401"), "{challenge}");

    let env = stdout(&azcipher(&[
        "env",
        "--location",
        location.to_str().unwrap(),
    ]));
    assert!(env.contains("export SSL_CERT_FILE='"), "{env}");
    let (success, log) = server.stop();
    assert!(success, "{log}");
    assert!(log.contains("azcipher.tls.ca"), "{log}");
}

/// One authorized `--auth basic` request to `server`'s default vault over plain HTTP.
fn vault(server: &Server, method: &str, path: &str, body: Option<&str>) -> String {
    vault_at(server, "127.0.0.1:10020", method, path, body)
}

/// Like [`vault`], addressed to `host`; `path` may carry its own query.
fn vault_at(server: &Server, host: &str, method: &str, path: &str, body: Option<&str>) -> String {
    let body = body.unwrap_or_default();
    let separator = if path.contains('?') { '&' } else { '?' };
    request(
        server.data,
        None,
        &format!(
            "{method} {path}{separator}api-version=7.6 HTTP/1.1\r\nhost: {host}\r\n\
             authorization: {TOKEN}\r\ncontent-type: application/json\r\n\
             content-length: {}\r\nconnection: close\r\n\r\n{body}",
            body.len()
        ),
    )
}

fn json_body(response: &str) -> Value {
    serde_json::from_str(response.split("\r\n\r\n").nth(1).unwrap()).unwrap()
}

#[test]
fn serve_with_location_persists_vault_state_across_processes_without_reseeding() {
    let location = scratch("persist");
    let seed = location.join("azcipher.toml");
    std::fs::write(
        &seed,
        "[vault]\nname = \"default\"\n\n[[secrets]]\nname = \"seeded\"\nvalue = \"seed-value\"\n\n\
         [[keys]]\nname = \"seeded-key\"\nkty = \"EC\"\ncurve = \"P-256\"\n\n\
         [[certificates]]\nname = \"seeded-cert\"\nsubject = \"CN=seeded.local\"\n",
    )
    .unwrap();
    let storage = [
        "--location",
        location.to_str().unwrap(),
        "--seed",
        seed.to_str().unwrap(),
    ];
    let persisted = [
        "/secrets/seeded",
        "/keys/seeded-key",
        "/certificates/seeded-cert",
        "/secrets/runtime",
        "/certificates/made",
        "/keys/made",
        "/secrets/made",
        "/deletedsecrets/doomed",
    ];

    let first = Server::spawn(&storage, &["--insecure-http"]);
    let put = vault(
        &first,
        "PUT",
        "/secrets/runtime",
        Some(r#"{"value":"runtime-value"}"#),
    );
    assert!(put.starts_with("HTTP/1.1 200"), "{put}");
    let policy = r#"{"policy":{"issuer":{"name":"Self"},"x509_props":{"subject":"CN=made"}}}"#;
    let created = vault(&first, "POST", "/certificates/made/create", Some(policy));
    assert!(created.starts_with("HTTP/1.1 202"), "{created}");
    for (method, body) in [
        ("PUT", Some(r#"{"value":"doomed-value"}"#)),
        ("DELETE", None),
    ] {
        let response = vault(&first, method, "/secrets/doomed", body);
        assert!(response.starts_with("HTTP/1.1 200"), "{response}");
    }
    let before: Vec<Value> = persisted
        .iter()
        .map(|path| {
            let response = vault(&first, "GET", path, None);
            assert!(response.starts_with("HTTP/1.1 200"), "{path}: {response}");
            json_body(&response)
        })
        .collect();
    let first_token = (first.admin_token_file.clone(), first.admin_token.clone());
    let (success, log) = first.stop();
    assert!(success, "{log}");
    assert!(log.contains("seed applied created=3 unchanged=0"), "{log}");
    assert!(location.join("azcipher.sqlite3").is_file());
    assert_eq!(first_token.0, Some(location.join("admin-token")));

    let second = Server::spawn(&storage, &["--insecure-http"]);
    assert_eq!(second.admin_token, first_token.1, "the token persists");
    let busy = azcipher(
        &[
            &[
                "serve",
                "--insecure-http",
                "--port",
                "0",
                "--admin-port",
                "0",
            ][..],
            &storage,
        ]
        .concat(),
    );
    assert!(!busy.status.success());
    assert!(
        stderr(&busy).contains("is another azcipher using it?"),
        "{}",
        stderr(&busy)
    );
    for (path, earlier) in persisted.iter().zip(&before) {
        let response = vault(&second, "GET", path, None);
        assert!(response.starts_with("HTTP/1.1 200"), "{path}: {response}");
        assert_eq!(&json_body(&response), earlier, "{path}");
    }
    let versions = json_body(&vault(&second, "GET", "/secrets/seeded/versions", None));
    assert_eq!(versions["value"].as_array().unwrap().len(), 1, "{versions}");
    let status: Value = serde_json::from_str(&stdout(&azcipher(&[
        "status",
        "--json",
        "--admin-url",
        &second.admin_url,
        "--location",
        location.to_str().unwrap(),
    ])))
    .unwrap();
    assert_eq!(status["storage"], "sqlite");
    let (success, log) = second.stop();
    assert!(success, "{log}");
    assert!(log.contains("seed applied created=0 unchanged=3"), "{log}");
    for secret in ["seed-value", "runtime-value", "doomed-value"] {
        assert!(!log.contains(secret), "{log}");
    }

    let doctor = stdout(&azcipher(&[
        "doctor",
        "--location",
        location.to_str().unwrap(),
    ]));
    assert!(doctor.contains("storage: SQLite at "), "{doctor}");
    assert!(!doctor.contains("not created yet"), "{doctor}");
}

#[test]
fn serve_says_why_the_store_does_not_open() {
    let folder = scratch("not-a-file");
    std::fs::create_dir(folder.join("azcipher.sqlite3")).unwrap();
    let text = scratch("not-a-database");
    std::fs::write(text.join("azcipher.sqlite3"), "text ".repeat(1000)).unwrap();
    for (location, reason) in [
        (folder, "must be a regular file"),
        (text, "file is not a database"),
    ] {
        let refused = azcipher(&[
            "serve",
            "--insecure-http",
            "--port",
            "0",
            "--admin-port",
            "0",
            "--location",
            location.to_str().unwrap(),
        ]);
        assert!(!refused.status.success());
        let message = stderr(&refused);
        assert!(message.contains(reason), "{message}");
        assert!(!message.contains("another azcipher"), "{message}");
    }
}

/// Fails if any object in `value` carries a secret value or a private JWK member.
fn assert_no_secret_fields(value: &Value) {
    match value {
        Value::Object(fields) => {
            for (field, inner) in fields {
                assert!(
                    !["value", "d", "p", "q", "dp", "dq", "qi", "k"].contains(&field.as_str()),
                    "{field} in {value}"
                );
                assert_no_secret_fields(inner);
            }
        }
        Value::Array(items) => items.iter().for_each(assert_no_secret_fields),
        _ => {}
    }
}

#[test]
fn ui_lists_masked_vault_inventory_without_secret_values_or_private_material() {
    let seed = scratch("ui").join("azcipher.toml");
    std::fs::write(
        &seed,
        "[vault]\nname = \"default\"\n\n[[secrets]]\nname = \"ui-secret\"\n\
         value = \"ui-only-secret-value-7f3a\"\n\n\
         [[keys]]\nname = \"ui-key\"\nkty = \"EC\"\ncurve = \"P-256\"\n\n\
         [[certificates]]\nname = \"ui-cert\"\nsubject = \"CN=ui.local\"\n",
    )
    .unwrap();
    let server = Server::start(&["--insecure-http", "--seed", seed.to_str().unwrap()]);
    for (method, body) in [
        ("PUT", Some(r#"{"value":"ui-doomed-value-4c1e"}"#)),
        ("DELETE", None),
    ] {
        let response = vault(&server, method, "/secrets/ui-doomed", body);
        assert!(response.starts_with("HTTP/1.1 200"), "{response}");
    }
    // The certificate's managed secret holds its private key (PKCS#12).
    let bundle = json_body(&vault(&server, "GET", "/secrets/ui-cert", None));
    let bundle = bundle["value"].as_str().unwrap().to_owned();
    assert!(bundle.len() > 64, "{bundle}");
    let certificate = json_body(&vault(&server, "GET", "/certificates/ui-cert", None));
    // Read through the named vault host, the links name that host and port.
    let named = format!("default.vault.azcipher.localhost:{}", server.data.port());
    let via_named = json_body(&vault_at(
        &server,
        &named,
        "GET",
        "/certificates/ui-cert",
        None,
    ));
    for (field, kind) in [("kid", "keys"), ("sid", "secrets")] {
        let link = via_named[field].as_str().unwrap();
        assert!(
            link.starts_with(&format!("https://{named}/{kind}/ui-cert/")),
            "{link}"
        );
    }

    let admin: SocketAddr = server
        .admin_url
        .trim_start_matches("http://")
        .parse()
        .unwrap();
    let bearer = server.bearer();
    let get = |path: &str| {
        request(
            admin,
            None,
            &format!("GET {path} HTTP/1.1\r\nhost: 127.0.0.1\r\n{bearer}connection: close\r\n\r\n"),
        )
    };
    let page = get("/ui");
    let (head, html) = page.split_once("\r\n\r\n").unwrap();
    assert!(head.starts_with("HTTP/1.1 200"), "{head}");
    assert!(head.contains("content-type: text/html"), "{head}");
    assert!(head.contains("cache-control: no-store"), "{head}");
    assert!(
        head.contains("content-security-policy: default-src 'none'; style-src 'unsafe-inline';"),
        "{head}"
    );
    assert!(!head.contains("script-src"), "{head}");
    for shown in [
        "ui-secret",
        "ui-key",
        "ui-cert",
        "ui-doomed",
        "CN=ui.local",
        "P-256",
    ] {
        assert!(html.contains(shown), "{shown} missing from {html}");
    }
    assert!(!html.contains("<script"), "{html}");

    let data = get("/ui/data.json");
    let (head, json) = data.split_once("\r\n\r\n").unwrap();
    assert!(head.starts_with("HTTP/1.1 200"), "{head}");
    assert!(head.contains("cache-control: no-store"), "{head}");
    let data: Value = serde_json::from_str(json).unwrap();
    assert_no_secret_fields(&data);
    let vault = &data["inventory"]["vaults"][0];
    assert_eq!(vault["name"], "default");
    let find = |kind: &str, name: &str| {
        vault[kind]["items"]
            .as_array()
            .unwrap()
            .iter()
            .find(|item| item["name"] == name)
            .unwrap_or_else(|| panic!("{kind}/{name} missing from {vault}"))
            .clone()
    };
    assert_eq!(find("secrets", "ui-secret")["enabled"], true);
    assert_eq!(find("secrets", "ui-doomed")["deleted"], true);
    assert_eq!(vault["secrets"]["deleted"], 1);
    let key = find("keys", "ui-key");
    assert_eq!((&key["kty"], &key["crv"]), (&"EC".into(), &"P-256".into()));
    let cert = find("certificates", "ui-cert");
    assert_eq!(cert["subject"], "CN=ui.local");
    assert_eq!(cert["x5t"], certificate["x5t"]);
    assert!(find("secrets", "ui-cert")["managed"] == true);

    let (success, log) = server.stop();
    assert!(success, "{log}");
    for response in [&page, &data.to_string()] {
        for secret in [
            "ui-only-secret-value-7f3a",
            "ui-doomed-value-4c1e",
            &bundle[..64],
            "PRIVATE KEY",
            "c2ln",
        ] {
            assert!(!response.contains(secret), "{secret} leaked into /ui");
        }
    }
}

#[test]
fn the_admin_listener_refuses_other_names_and_websites() {
    let server = Server::spawn_with_env(
        &["--in-memory"],
        &["--insecure-http", "--allow-admin-host", "azcipher"],
        &[("AZCIPHER_ALLOW_ADMIN_HOST", "vault.example.test")],
    );
    let authority = server.admin_url.trim_start_matches("http://").to_owned();
    let admin: SocketAddr = authority.parse().unwrap();
    let bearer = server.bearer();
    let get = |path: &str, headers: &str| {
        let wire = format!("GET {path} HTTP/1.1\r\n{headers}{bearer}connection: close\r\n\r\n");
        request(admin, None, &wire)
    };
    let status = |path: &str, headers: &str| get(path, headers)[9..12].to_owned();
    let own = format!("host: {authority}\r\n");
    let same_page = format!("{own}origin: http://{authority}\r\n");
    for headers in [
        own.as_str(),
        &same_page,
        "host: azcipher:10021\r\n",
        "host: vault.example.test\r\n",
    ] {
        assert_eq!(status("/ui/data.json", headers), "200", "{headers}");
    }
    let other_site = format!("{own}origin: https://other.example.test\r\n");
    for path in ["/status", "/metrics", "/ui", "/ui/data.json", "/missing"] {
        for headers in ["host: other.example.test\r\n", &other_site] {
            assert_eq!(status(path, headers), "403", "{path} {headers}");
        }
    }
    let refusal = json_body(&get("/status", &other_site));
    assert_eq!(refusal["error"], "forbidden");
    // Service names are for listeners that other containers can reach.
    assert_eq!(status("/status", "host: vault:10021\r\n"), "403");
    assert_eq!(status("/readyz", "host: probe.example.test\r\n"), "200");
    assert!(server.stop().0);
}

/// The admin API answers only with the token (azuniverse ADR-0031), here from
/// `AZCIPHER_ADMIN_TOKEN`; health probes and the managed-identity endpoint stay open.
#[test]
fn the_admin_api_requires_its_token_except_for_probes() {
    const ADMIN_TOKEN: &str = "cli-admin-token-0123456789abcdef0123456789";
    let server = Server::spawn_with_env(
        &["--in-memory"],
        &["--insecure-http", "--auth", "jwks", "--managed-identity"],
        &[
            ("AZCIPHER_ADMIN_TOKEN", ADMIN_TOKEN),
            ("AZCIPHER_IDENTITY_HEADER", "synthetic-header"),
        ],
    );
    assert_eq!(server.admin_token_file, None);
    let admin: SocketAddr = server
        .admin_url
        .trim_start_matches("http://")
        .parse()
        .unwrap();
    let get = |path: &str, headers: &str| {
        let wire =
            format!("GET {path} HTTP/1.1\r\nhost: 127.0.0.1\r\n{headers}connection: close\r\n\r\n");
        request(admin, None, &wire)
    };
    for path in ["/status", "/metrics", "/ui", "/ui/data.json", "/missing"] {
        let anonymous = get(path, "");
        assert!(anonymous.starts_with("HTTP/1.1 401"), "{path}: {anonymous}");
        assert!(
            anonymous.contains("www-authenticate: Bearer"),
            "{path}: {anonymous}"
        );
        let wrong = get(
            path,
            "authorization: Bearer wrong-token-0123456789abcdef0123456789ab\r\n",
        );
        assert!(wrong.starts_with("HTTP/1.1 401"), "{path}: {wrong}");
        assert!(wrong.contains("error=\"invalid_token\""), "{path}: {wrong}");
    }
    let authorized = get("/status", &server.bearer());
    assert!(authorized.starts_with("HTTP/1.1 200"), "{authorized}");
    for open in ["/healthz", "/readyz"] {
        let response = get(open, "");
        assert!(response.starts_with("HTTP/1.1 200"), "{open}: {response}");
    }
    let identity = get(
        "/metadata/identity/oauth2/token?api-version=2019-08-01&resource=https://vault.azure.net",
        "x-identity-header: synthetic-header\r\n",
    );
    assert!(identity.starts_with("HTTP/1.1 200"), "{identity}");

    let status = Command::new(BIN)
        .args(["status", "--json", "--admin-url", &server.admin_url])
        .env("AZCIPHER_ADMIN_TOKEN", ADMIN_TOKEN)
        .output()
        .unwrap();
    assert!(status.status.success(), "{}", stderr(&status));
    assert_eq!(
        serde_json::from_str::<Value>(&stdout(&status)).unwrap()["ready"],
        true
    );

    let (success, log) = server.stop();
    assert!(success, "{log}");
    assert!(!log.contains(ADMIN_TOKEN), "{log}");
    assert!(log.contains("AZCIPHER_ADMIN_TOKEN"), "{log}");
}
