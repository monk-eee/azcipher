//! Named vault hosts: the local CA's leaf is chosen by server name for
//! `<vault>.vault.<suffix>`, every other client keeps the loopback leaf, and a supplied
//! certificate that doesn't name the vault hosts is refused ([ADR-0013]).
//!
//! [ADR-0013]: ../../../../docs/adr.d/0013-serve-vaults-at-named-local-hosts.md

use super::{
    Server, azcipher, exchange, request, rustls, scratch, stderr, stdout, trusting_local_ca,
};
use std::io::Write as _;
use std::net::TcpStream;
use std::time::Duration;

const NAMED: &str = "default.vault.azcipher.localhost";

fn server_name(name: &str) -> rustls::pki_types::ServerName<'static> {
    rustls::pki_types::ServerName::try_from(name.to_owned()).unwrap()
}

/// Whether a TLS handshake for `name` completes against `server` trusting only its local CA.
fn handshake_succeeds(server: &Server, location: &std::path::Path, name: &str) -> bool {
    let mut tcp = TcpStream::connect(server.data).unwrap();
    tcp.set_read_timeout(Some(Duration::from_secs(30))).unwrap();
    let mut connection =
        rustls::ClientConnection::new(trusting_local_ca(location), server_name(name)).unwrap();
    while connection.is_handshaking() {
        if connection.complete_io(&mut tcp).is_err() {
            return false;
        }
    }
    connection.writer().flush().is_ok()
}

#[test]
fn serve_selects_the_vault_leaf_by_server_name_and_keeps_loopback_clients() {
    let location = scratch("named-hosts");
    let server = Server::start(&["--tls-generate", "--location", location.to_str().unwrap()]);
    let port = server.data.port();

    // The vault host gets a leaf the client accepts, and the challenge names the vault domain.
    let challenge = exchange(
        server.data,
        Some((trusting_local_ca(&location), server_name(NAMED))),
        &format!(
            "GET /keys?api-version=7.6 HTTP/1.1\r\nhost: {NAMED}:{port}\r\nconnection: close\r\n\r\n"
        ),
    );
    assert!(challenge.starts_with("HTTP/1.1 401"), "{challenge}");
    assert!(
        challenge.contains(&format!(
            "resource=\"https://vault.azcipher.localhost:{port}\""
        )),
        "{challenge}"
    );
    assert!(handshake_succeeds(
        &server,
        &location,
        "orders.vault.azcipher.localhost"
    ));

    // Clients without a vault host name keep the loopback leaf and the recorded challenge.
    let loopback = request(
        server.data,
        Some(trusting_local_ca(&location)),
        "GET /keys?api-version=7.6 HTTP/1.1\r\nhost: 127.0.0.1:10020\r\nconnection: close\r\n\r\n",
    );
    assert!(loopback.starts_with("HTTP/1.1 401"), "{loopback}");
    assert!(
        loopback.contains("resource=\"https://vault.azure.net\""),
        "{loopback}"
    );
    for name in ["localhost", "team.vault.localhost"] {
        assert!(handshake_succeeds(&server, &location, name), "{name}");
    }

    // Neither leaf names hosts outside the configured patterns.
    for name in [
        "a.b.vault.azcipher.localhost",
        "orders.vault.other.localhost",
    ] {
        assert!(!handshake_succeeds(&server, &location, name), "{name}");
    }
    let (success, log) = server.stop();
    assert!(success, "{log}");
}

#[test]
fn serve_refuses_a_supplied_certificate_without_the_vault_hosts() {
    let location = scratch("named-hosts-pem");
    let issued = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()]).unwrap();
    let cert = location.join("cert.pem");
    let key = location.join("key.pem");
    std::fs::write(&cert, issued.cert.pem()).unwrap();
    std::fs::write(&key, issued.signing_key.serialize_pem()).unwrap();
    let output = azcipher(&[
        "serve",
        "--in-memory",
        "--port",
        "0",
        "--admin-port",
        "0",
        "--shutdown-on-stdin-eof",
        "--vault",
        "orders",
        "--tls-cert",
        cert.to_str().unwrap(),
        "--tls-key",
        key.to_str().unwrap(),
    ]);
    let error = stderr(&output);
    assert!(!output.status.success(), "{error}");
    assert!(
        error.contains("default.vault.azcipher.localhost")
            && error.contains("*.vault.azcipher.localhost"),
        "{error}"
    );
}

#[test]
fn doctor_reports_named_vault_host_resolution() {
    let output = azcipher(&["doctor", "--name-suffix", "doctor.localhost"]);
    assert!(output.status.success(), "{}", stderr(&output));
    let text = stdout(&output);
    // Whether this machine resolves names under `localhost` varies; either line names the host.
    assert!(
        text.contains("named vault hosts: default.vault.doctor.localhost resolves to loopback")
            || text.contains("WARNING: named vault hosts: default.vault.doctor.localhost"),
        "{text}"
    );
}
