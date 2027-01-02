use super::*;
use azcipher_server::TestClock;
use azuniverse_identity::{ClientPolicy, IssuerConfig, LocalIssuer, MintRequest, SigningKey};
use std::net::TcpListener;
use std::time::SystemTime;

/// A local issuer at `base_url` signing with the PKCS#8 key `der`.
fn issuer(der: &[u8], base_url: &str) -> LocalIssuer {
    LocalIssuer::new(
        SigningKey::from_pkcs8(der).unwrap(),
        IssuerConfig {
            base_url: base_url.to_owned(),
            tenant: "00000000-0000-0000-0000-000000000000".to_owned(),
            token_ttl: Duration::from_secs(3600),
            clients: ClientPolicy::AnyClient,
            managed_identity: None,
        },
        Arc::new(TestClock::frozen(SystemTime::now())),
    )
}

fn key() -> Vec<u8> {
    SigningKey::generate().unwrap().1
}

/// Serves `jwks` at every path over loopback HTTP for the rest of the test process.
fn serve_jwks(jwks: String) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    std::thread::spawn(move || {
        for mut stream in listener.incoming().flatten() {
            let mut request = [0u8; 2048];
            let _ = stream.read(&mut request);
            let _ = write!(
                stream,
                "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\n\
                 connection: close\r\n\r\n{jwks}",
                jwks.len()
            );
        }
    });
    address
}

/// The status line of listing secrets with `token`.
fn list_secrets(server: &Server, token: &str) -> String {
    let response = request(
        server.data,
        None,
        &format!(
            "GET /secrets?api-version=7.6 HTTP/1.1\r\nhost: 127.0.0.1:10020\r\n\
             authorization: Bearer {token}\r\nconnection: close\r\n\r\n"
        ),
    );
    response.lines().next().unwrap_or_default().to_owned()
}

fn mint(issuer: &LocalIssuer) -> String {
    issuer
        .mint(&MintRequest {
            audience: "https://vault.azure.net".to_owned(),
            object_id: "00000000-0000-0000-0000-0000000000cc".to_owned(),
            app_id: None,
            roles: Vec::new(),
            extra: serde_json::Map::new(),
        })
        .unwrap()
        .access_token
}

#[test]
fn serve_trusts_each_token_source_only_for_its_own_issuers() {
    let location = scratch("jwks-sources");
    let (host_key, guard_key, down_key) = (key(), key(), key());
    let host = issuer(&host_key, "http://127.0.0.1:10011");
    let guard = issuer(&guard_key, "http://127.0.0.1:10050");
    let guard_v1 = issuer(&guard_key, "http://127.0.0.1:10050/v1");
    let down = issuer(&down_key, "http://127.0.0.1:10060");
    let host_signs_for_guard = issuer(&host_key, "http://127.0.0.1:10050");
    let guard_signs_for_host = issuer(&guard_key, "http://127.0.0.1:10011");

    let host_jwks = location.join("host-jwks.json");
    std::fs::write(&host_jwks, host.jwks().to_string()).unwrap();
    let guard_url = serve_jwks(guard.jwks().to_string());
    let closed = TcpListener::bind("127.0.0.1:0").unwrap();
    let down_url = closed.local_addr().unwrap();
    drop(closed);

    let guard_source = format!(
        "--jwks-source=url=http://{guard_url}/keys,issuer={},issuer={}",
        guard.issuer(),
        guard_v1.issuer()
    );
    let down_source = format!(
        "--jwks-source=url=http://{down_url}/keys,issuer={}",
        down.issuer()
    );
    let host_issuer = host.issuer();
    let server = Server::start(&[
        "--insecure-http",
        "--auth",
        "jwks",
        "--jwks-file",
        host_jwks.to_str().unwrap(),
        "--jwks-issuer",
        &host_issuer,
        &guard_source,
        &down_source,
    ]);

    for (name, token, status) in [
        ("host", mint(&host), "200"),
        ("guard", mint(&guard), "200"),
        ("guard v1", mint(&guard_v1), "200"),
        ("down source", mint(&down), "401"),
        ("host key for guard", mint(&host_signs_for_guard), "401"),
        ("guard key for host", mint(&guard_signs_for_host), "401"),
    ] {
        let line = list_secrets(&server, &token);
        assert!(line.contains(status), "{name}: {line}");
    }
    let (stopped, _) = server.stop();
    assert!(stopped);
}

#[test]
fn serve_refuses_incomplete_or_overlapping_token_sources() {
    let jwks = scratch("jwks-sources-refused").join("jwks.json");
    std::fs::write(
        &jwks,
        issuer(&key(), "http://127.0.0.1:10011").jwks().to_string(),
    )
    .unwrap();
    let file = jwks.to_str().unwrap();
    let both = format!("--jwks-source=file={file},issuer=https://issuer.test/");
    for (args, message) in [
        (
            vec!["--jwks-source=url=http://127.0.0.1:1/keys"],
            "give at least one issuer=",
        ),
        (
            vec!["--jwks-source=url=http://example.com/keys,issuer=https://issuer.test"],
            "--jwks-source url= must use https://",
        ),
        (
            vec!["--jwks-source=path=keys.json,issuer=https://issuer.test"],
            "unknown field `path`",
        ),
        (
            vec!["--jwks-issuer=https://issuer.test"],
            "--jwks-issuer requires --jwks-file or --jwks-url",
        ),
        (
            vec![
                "--jwks-file",
                file,
                "--jwks-issuer=https://issuer.test",
                &both,
            ],
            "is given for two token sources",
        ),
    ] {
        let mut full = vec!["serve", "--in-memory", "--insecure-http", "--auth", "jwks"];
        full.extend(args.iter().copied());
        let output = azcipher(&full);
        assert!(!output.status.success(), "{args:?}");
        assert!(
            stderr(&output).contains(message),
            "{args:?}: {}",
            stderr(&output)
        );
    }
}
