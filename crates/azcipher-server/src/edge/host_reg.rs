//! Opt-in service registration with a supervising `azuniverse` host (`AZUNIVERSE_ADMIN_URL`).
//!
//! When `azcipher serve` is launched by `azuniverse up --with azcipher`, the host sets
//! `AZUNIVERSE_ADMIN_URL` (for example `http://127.0.0.1:10010`). Azcipher registers its
//! vault endpoint at `POST /discovery/register` and deregisters at
//! `DELETE /discovery/register/azcipher` on graceful shutdown. Only loopback `http://`
//! host URLs are contacted; registration failures warn and leave `azcipher` running standalone.

use crate::telemetry;
use serde_json::json;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::Path;
use std::time::Duration;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::TcpStream;

/// Environment variable set by `azuniverse up` pointing to its loopback admin API.
pub const ADMIN_URL_ENV: &str = "AZUNIVERSE_ADMIN_URL";
/// Required header for mutating `azuniverse` host admin endpoints (`azuniverse_ui::MUTATION_HEADER`).
const MUTATION_HEADER: &str = "x-azuniverse-ui";
const HOST_IO_TIMEOUT: Duration = Duration::from_secs(2);
const SERVICE_NAME: &str = "azcipher";

/// Active registration handle held by `azcipher serve` to deregister on graceful shutdown.
#[derive(Debug, Clone)]
pub struct HostRegistration {
    host_addr: SocketAddr,
    host_header: String,
    service_name: String,
}

impl HostRegistration {
    /// Registers `azcipher` with a loopback `azuniverse` host at `host_admin_url`.
    ///
    /// Returns `None` (without failing startup) if `host_admin_url` is not a valid loopback
    /// `http://` URL, if the host rejects the registration, or if the host is unreachable.
    pub async fn register(
        host_admin_url: &str,
        admin_addr: SocketAddr,
        vault_addr: SocketAddr,
        is_tls: bool,
        ca_file: Option<&Path>,
    ) -> Option<Self> {
        let Some((host_addr, host_header)) = parse_loopback_http(host_admin_url) else {
            telemetry::record(telemetry::HostRegistrationFailed {
                reason: "AZUNIVERSE_ADMIN_URL must be a loopback http:// URL without userinfo"
                    .to_owned(),
            });
            return None;
        };

        let scheme = if is_tls { "https" } else { "http" };
        let vault_url = format!("{scheme}://{vault_addr}");
        let mut connection_strings = vec![json!({
            "env": "AZCIPHER_VAULT_URL",
            "value": vault_url,
        })];
        if let Some(ca_path) = ca_file {
            connection_strings.push(json!({
                "env": "AZCIPHER_CA_FILE",
                "value": ca_path.display().to_string(),
            }));
        }
        let payload = json!({
            "name": SERVICE_NAME,
            "admin_url": format!("http://{admin_addr}"),
            "endpoints": [
                {
                    "name": "vault",
                    "url": vault_url,
                    "port": vault_addr.port(),
                }
            ],
            "connection_strings": connection_strings,
        })
        .to_string();

        match send_host_request(
            host_addr,
            &host_header,
            "POST",
            "/discovery/register",
            Some(&payload),
        )
        .await
        {
            Ok(status) if (200..300).contains(&status) => Some(Self {
                host_addr,
                host_header,
                service_name: SERVICE_NAME.to_owned(),
            }),
            Ok(status) => {
                telemetry::record(telemetry::HostRegistrationFailed {
                    reason: format!("host http://{host_header} returned HTTP {status}"),
                });
                None
            }
            Err(err) => {
                telemetry::record(telemetry::HostRegistrationFailed {
                    reason: format!("could not reach host http://{host_header}: {err}"),
                });
                None
            }
        }
    }

    /// Best-effort deregistration called during graceful shutdown.
    pub async fn deregister(&self) {
        let path = format!("/discovery/register/{}", self.service_name);
        let _ = send_host_request(self.host_addr, &self.host_header, "DELETE", &path, None).await;
    }
}

/// Parses a loopback `http://` URL into `(SocketAddr, host_header)`.
///
/// Refuses non-loopback hosts, `https://`, userinfo (`@`), and port `0`.
pub(crate) fn parse_loopback_http(url: &str) -> Option<(SocketAddr, String)> {
    let rest = url.trim().strip_prefix("http://")?;
    let authority = rest.split('/').next()?.trim();
    if authority.is_empty() || authority.contains('@') {
        return None;
    }
    if let Ok(addr) = authority.parse::<SocketAddr>() {
        return (addr.ip().is_loopback() && addr.port() != 0).then(|| (addr, authority.to_owned()));
    }
    if let Some((host, port_raw)) = authority.rsplit_once(':')
        && host.eq_ignore_ascii_case("localhost")
        && let Ok(port) = port_raw.parse::<u16>()
        && port != 0
    {
        let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port);
        return Some((addr, authority.to_owned()));
    }
    None
}

async fn send_host_request(
    addr: SocketAddr,
    host_header: &str,
    method: &str,
    path: &str,
    json_body: Option<&str>,
) -> Result<u16, String> {
    let fut = async {
        let mut stream = TcpStream::connect(addr).await.map_err(|e| e.to_string())?;
        let body = json_body.unwrap_or("");
        let mut req = format!(
            "{method} {path} HTTP/1.1\r\nHost: {host_header}\r\n{MUTATION_HEADER}: 1\r\nConnection: close\r\nContent-Length: {}\r\n",
            body.len()
        );
        if json_body.is_some() {
            req.push_str("Content-Type: application/json\r\n");
        }
        req.push_str("\r\n");
        req.push_str(body);
        stream
            .write_all(req.as_bytes())
            .await
            .map_err(|e| e.to_string())?;
        let mut buf = [0u8; 4096];
        let mut total = 0;
        while total < buf.len() {
            let n = stream
                .read(&mut buf[total..])
                .await
                .map_err(|e| e.to_string())?;
            if n == 0 {
                break;
            }
            total += n;
            if buf[..total].windows(2).any(|w| w == b"\r\n") {
                break;
            }
        }
        let head = String::from_utf8_lossy(&buf[..total]);
        let status = head
            .lines()
            .next()
            .and_then(|l| l.split_whitespace().nth(1))
            .and_then(|s| s.parse::<u16>().ok())
            .ok_or_else(|| "malformed HTTP status from azuniverse host".to_owned())?;
        Ok(status)
    };
    tokio::time::timeout(HOST_IO_TIMEOUT, fut)
        .await
        .map_err(|_| "azuniverse host request timed out".to_owned())?
}

#[cfg(test)]
mod tests {
    use super::*;
    use azuniverse_discovery::ServiceAnnouncement;
    use serde_json::Value;
    use tokio::net::TcpListener;

    async fn read_http_request(listener: &TcpListener, status_line: &str) -> (String, String) {
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut buf = Vec::new();
        let mut chunk = [0u8; 4096];
        let header_end = loop {
            let n = stream.read(&mut chunk).await.unwrap();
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
            let n = stream.read(&mut chunk).await.unwrap();
            assert!(n > 0, "unexpected EOF before HTTP body completed");
            buf.extend_from_slice(&chunk[..n]);
        }
        let body =
            String::from_utf8(buf[body_start..body_start + content_length].to_vec()).unwrap();
        let response =
            format!("HTTP/1.1 {status_line}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
        stream.write_all(response.as_bytes()).await.unwrap();
        (headers, body)
    }

    #[test]
    fn accepts_only_loopback_http_admin_urls() {
        assert_eq!(
            parse_loopback_http("http://127.0.0.1:10010"),
            Some((
                SocketAddr::from(([127, 0, 0, 1], 10010)),
                "127.0.0.1:10010".to_owned()
            ))
        );
        assert_eq!(
            parse_loopback_http("http://127.0.0.1:10010/"),
            Some((
                SocketAddr::from(([127, 0, 0, 1], 10010)),
                "127.0.0.1:10010".to_owned()
            ))
        );
        assert!(parse_loopback_http("http://[::1]:10010").is_some());
        assert!(parse_loopback_http("http://localhost:10010").is_some());
        assert!(parse_loopback_http("http://LOCALHOST:10010").is_some());
        for rejected in [
            "",
            "http://10.0.0.5:10010",
            "http://0.0.0.0:10010",
            "http://example.com:10010",
            "https://127.0.0.1:10010",
            "http://user:pass@127.0.0.1:10010",
            "http://127.0.0.1:10010@evil.example",
            "http://127.0.0.1:0",
            "http://localhost:0",
            "http://127.0.0.1",
            "127.0.0.1:10010",
        ] {
            assert!(
                parse_loopback_http(rejected).is_none(),
                "expected refusal for {rejected:?}"
            );
        }
    }

    #[tokio::test]
    async fn registers_tls_with_ca_file_and_deregisters_against_loopback_stub() {
        let listener = TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], 0)))
            .await
            .unwrap();
        let host_addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let post = read_http_request(&listener, "200 OK").await;
            let delete = read_http_request(&listener, "204 No Content").await;
            (post, delete)
        });

        let admin_addr = SocketAddr::from(([127, 0, 0, 1], 10021));
        let vault_addr = SocketAddr::from(([127, 0, 0, 1], 10020));
        let ca_path = Path::new("/local/azcipher-ca.pem");
        let reg = HostRegistration::register(
            &format!("http://{host_addr}"),
            admin_addr,
            vault_addr,
            true,
            Some(ca_path),
        )
        .await
        .expect("registration should succeed against stub");
        reg.deregister().await;

        let ((post_headers, post_body), (del_headers, del_body)) = server.await.unwrap();
        assert!(
            post_headers.starts_with("POST /discovery/register HTTP/1.1\r\n"),
            "{post_headers}"
        );
        assert!(
            post_headers
                .lines()
                .any(|l| l.eq_ignore_ascii_case("x-azuniverse-ui: 1")),
            "{post_headers}"
        );
        assert!(
            post_headers
                .lines()
                .any(|l| l.eq_ignore_ascii_case("content-type: application/json")),
            "{post_headers}"
        );

        let payload: Value = serde_json::from_str(&post_body).unwrap();
        assert_eq!(
            payload,
            json!({
                "name": "azcipher",
                "admin_url": "http://127.0.0.1:10021",
                "endpoints": [
                    {
                        "name": "vault",
                        "url": "https://127.0.0.1:10020",
                        "port": 10020,
                    }
                ],
                "connection_strings": [
                    {
                        "env": "AZCIPHER_VAULT_URL",
                        "value": "https://127.0.0.1:10020",
                    },
                    {
                        "env": "AZCIPHER_CA_FILE",
                        "value": ca_path.display().to_string(),
                    }
                ],
            })
        );
        // Confirm JSON wire shape matches `azuniverse_discovery::ServiceAnnouncement`.
        let announcement: ServiceAnnouncement = serde_json::from_str(&post_body).unwrap();
        assert_eq!(announcement.name, "azcipher");
        assert_eq!(announcement.endpoints.len(), 1);
        assert_eq!(announcement.connection_strings.len(), 2);

        assert!(
            del_headers.starts_with("DELETE /discovery/register/azcipher HTTP/1.1\r\n"),
            "{del_headers}"
        );
        assert!(
            del_headers
                .lines()
                .any(|l| l.eq_ignore_ascii_case("x-azuniverse-ui: 1")),
            "{del_headers}"
        );
        assert!(del_body.is_empty(), "{del_body}");
    }

    #[tokio::test]
    async fn registers_http_without_ca_file() {
        let listener = TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], 0)))
            .await
            .unwrap();
        let host_addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move { read_http_request(&listener, "201 Created").await });

        let reg = HostRegistration::register(
            &format!("http://{host_addr}"),
            SocketAddr::from(([127, 0, 0, 1], 19021)),
            SocketAddr::from(([127, 0, 0, 1], 19020)),
            false,
            None,
        )
        .await;
        assert!(reg.is_some());

        let (_, body) = server.await.unwrap();
        let payload: Value = serde_json::from_str(&body).unwrap();
        assert_eq!(payload["endpoints"][0]["url"], "http://127.0.0.1:19020");
        assert_eq!(payload["endpoints"][0]["port"], 19020);
        assert_eq!(
            payload["connection_strings"],
            json!([
                {
                    "env": "AZCIPHER_VAULT_URL",
                    "value": "http://127.0.0.1:19020",
                }
            ])
        );
    }

    #[tokio::test]
    async fn non_loopback_rejected_or_unreachable_host_returns_none() {
        let admin = SocketAddr::from(([127, 0, 0, 1], 10021));
        let vault = SocketAddr::from(([127, 0, 0, 1], 10020));

        assert!(
            HostRegistration::register("https://127.0.0.1:10010", admin, vault, false, None)
                .await
                .is_none()
        );
        assert!(
            HostRegistration::register("http://10.0.0.5:10010", admin, vault, false, None)
                .await
                .is_none()
        );

        let listener = TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], 0)))
            .await
            .unwrap();
        let host_addr = listener.local_addr().unwrap();
        let server =
            tokio::spawn(
                async move { read_http_request(&listener, "500 Internal Server Error").await },
            );
        assert!(
            HostRegistration::register(&format!("http://{host_addr}"), admin, vault, false, None)
                .await
                .is_none()
        );
        let _ = server.await.unwrap();

        let unused = TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], 0)))
            .await
            .unwrap();
        let closed_addr = unused.local_addr().unwrap();
        drop(unused);
        assert!(
            HostRegistration::register(&format!("http://{closed_addr}"), admin, vault, false, None)
                .await
                .is_none()
        );
    }
}
