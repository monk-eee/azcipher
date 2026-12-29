//! `AZUNIVERSE_ADMIN_URL` host discovery registration and graceful deregistration on
//! `azcipher serve --shutdown-on-stdin-eof`.

use super::{Server, Value, azcipher, scratch, stderr};
use serde_json::json;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener};
use std::time::Duration;

fn read_request(listener: &TcpListener, status_line: &str) -> (String, String) {
    let (mut stream, _) = listener.accept().unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    let header_end = loop {
        let n = stream.read(&mut chunk).unwrap();
        assert!(n > 0, "unexpected EOF before HTTP headers");
        buf.extend_from_slice(&chunk[..n]);
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos;
        }
    };
    let headers = String::from_utf8(buf[..header_end].to_vec()).unwrap();
    let content_length = headers
        .lines()
        .find_map(|line| {
            let (name, value) = line.split_once(':')?;
            name.eq_ignore_ascii_case("content-length")
                .then(|| value.trim().parse::<usize>().ok())?
        })
        .unwrap_or(0);
    let body_start = header_end + 4;
    while buf.len() - body_start < content_length {
        let n = stream.read(&mut chunk).unwrap();
        assert!(n > 0, "unexpected EOF before HTTP body completed");
        buf.extend_from_slice(&chunk[..n]);
    }
    let body = String::from_utf8(buf[body_start..body_start + content_length].to_vec()).unwrap();
    let response =
        format!("HTTP/1.1 {status_line}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
    stream.write_all(response.as_bytes()).unwrap();
    (headers, body)
}

#[test]
fn serve_registers_and_deregisters_over_http_with_azuniverse_host() {
    let listener = TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], 0))).unwrap();
    let host_addr = listener.local_addr().unwrap();
    let stub = std::thread::spawn(move || {
        let post = read_request(&listener, "200 OK");
        let delete = read_request(&listener, "204 No Content");
        (post, delete)
    });

    let host_url = format!("http://{host_addr}");
    let server = Server::spawn_with_env(
        &["--in-memory"],
        &["--insecure-http"],
        &[("AZUNIVERSE_ADMIN_URL", &host_url)],
    );
    let expected_vault_url = format!(
        "http://default.vault.azcipher.localhost:{}",
        server.data.port()
    );
    let expected_port = server.data.port();
    let expected_admin_url = server.admin_url.clone();

    let (success, log) = server.stop();
    assert!(success, "{log}");

    let ((post_headers, post_body), (del_headers, del_body)) = stub.join().unwrap();
    assert!(
        post_headers.starts_with("POST /discovery/register HTTP/1.1\r\n"),
        "{post_headers}"
    );
    assert!(
        post_headers
            .lines()
            .any(|line| line.eq_ignore_ascii_case("x-azuniverse-ui: 1")),
        "{post_headers}"
    );
    let payload: Value = serde_json::from_str(&post_body).unwrap();
    assert_eq!(
        payload,
        json!({
            "name": "azcipher",
            "admin_url": expected_admin_url,
            "endpoints": [
                {
                    "name": "vault",
                    "url": expected_vault_url,
                    "port": expected_port,
                }
            ],
            "connection_strings": [
                {
                    "env": "AZCIPHER_VAULT_URL",
                    "value": expected_vault_url,
                }
            ],
        })
    );

    assert!(
        del_headers.starts_with("DELETE /discovery/register/azcipher HTTP/1.1\r\n"),
        "{del_headers}"
    );
    assert!(
        del_headers
            .lines()
            .any(|line| line.eq_ignore_ascii_case("x-azuniverse-ui: 1")),
        "{del_headers}"
    );
    assert!(del_body.is_empty(), "{del_body}");
}

#[test]
fn serve_registers_tls_endpoint_and_ca_file_with_azuniverse_host() {
    let listener = TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], 0))).unwrap();
    let host_addr = listener.local_addr().unwrap();
    let stub = std::thread::spawn(move || {
        let post = read_request(&listener, "200 OK");
        let delete = read_request(&listener, "204 No Content");
        (post, delete)
    });

    let location = scratch("host-reg-tls");
    let host_url = format!("http://{host_addr}");
    let server = Server::spawn_with_env(
        &["--in-memory"],
        &["--tls-generate", "--location", location.to_str().unwrap()],
        &[("AZUNIVERSE_ADMIN_URL", &host_url)],
    );
    let expected_vault_url = format!(
        "https://default.vault.azcipher.localhost:{}",
        server.data.port()
    );
    let expected_port = server.data.port();
    let expected_admin_url = server.admin_url.clone();
    let expected_ca = std::path::absolute(location.join("azcipher-ca.pem"))
        .unwrap()
        .display()
        .to_string();

    let (success, log) = server.stop();
    assert!(success, "{log}");

    let ((post_headers, post_body), (del_headers, _)) = stub.join().unwrap();
    assert!(
        post_headers.starts_with("POST /discovery/register HTTP/1.1\r\n"),
        "{post_headers}"
    );
    let payload: Value = serde_json::from_str(&post_body).unwrap();
    assert_eq!(
        payload,
        json!({
            "name": "azcipher",
            "admin_url": expected_admin_url,
            "endpoints": [
                {
                    "name": "vault",
                    "url": expected_vault_url,
                    "port": expected_port,
                }
            ],
            "connection_strings": [
                {
                    "env": "AZCIPHER_VAULT_URL",
                    "value": expected_vault_url,
                },
                {
                    "env": "AZCIPHER_CA_FILE",
                    "value": expected_ca,
                }
            ],
        })
    );
    assert!(
        del_headers.starts_with("DELETE /discovery/register/azcipher HTTP/1.1\r\n"),
        "{del_headers}"
    );
}

#[test]
fn serve_continues_standalone_when_host_admin_url_is_invalid_or_unreachable() {
    let unused = TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], 0))).unwrap();
    let closed_url = format!("http://{}", unused.local_addr().unwrap());
    drop(unused);

    for bad_url in [
        "https://127.0.0.1:10010",
        "http://10.0.0.5:10010",
        "http://user:pass@127.0.0.1:10010",
        closed_url.as_str(),
    ] {
        let server = Server::spawn_with_env(
            &["--in-memory"],
            &["--insecure-http"],
            &[("AZUNIVERSE_ADMIN_URL", bad_url)],
        );
        let ready = azcipher(&["status", "--ready", "--admin-url", &server.admin_url]);
        assert!(ready.status.success(), "{bad_url}: {}", stderr(&ready));
        let (success, log) = server.stop();
        assert!(success, "{bad_url}: {log}");
        assert!(
            log.contains("WARN azcipher.discovery.registration_failed"),
            "{bad_url}: {log}"
        );
        // Never leak userinfo credentials from a rejected URL into logs.
        assert!(!log.contains("user:pass"), "{bad_url}: {log}");
    }
}
