//! Opt-in service registration with a supervising `azuniverse` host (`AZUNIVERSE_ADMIN_URL`).
//!
//! When `azcipher serve` is launched by `azuniverse up --with azcipher`, the host sets
//! `AZUNIVERSE_ADMIN_URL` (for example `http://127.0.0.1:10010`) and its admin token in
//! `AZUNIVERSE_ADMIN_TOKEN_FILE` or `AZUNIVERSE_ADMIN_TOKEN`. Azcipher registers its vault
//! endpoint at `POST /discovery/register` and deregisters at
//! `DELETE /discovery/register/azcipher` on graceful shutdown, sending the host's token as a
//! bearer and its own admin token in the registration body, so the host can call Azcipher's
//! admin API (azuniverse ADR-0031). Neither token is logged. Only loopback `http://` host URLs
//! are contacted; registration failures warn and leave `azcipher` running standalone.

use crate::telemetry;
use azuniverse_runtime::AdminToken;
use serde_json::json;
use std::ffi::OsStr;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::Path;
use std::time::Duration;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::TcpStream;

/// Environment variable set by `azuniverse up` pointing to its loopback admin API.
pub const ADMIN_URL_ENV: &str = "AZUNIVERSE_ADMIN_URL";
/// The host's admin token, as `azuniverse up` passes it when the token isn't in a file.
pub const HOST_TOKEN_ENV: &str = "AZUNIVERSE_ADMIN_TOKEN";
/// The file holding the host's admin token, as `azuniverse up` passes it.
pub const HOST_TOKEN_FILE_ENV: &str = "AZUNIVERSE_ADMIN_TOKEN_FILE";
/// Required header for mutating `azuniverse` host admin endpoints (`azuniverse_ui::MUTATION_HEADER`).
const MUTATION_HEADER: &str = "x-azuniverse-ui";
const HOST_IO_TIMEOUT: Duration = Duration::from_secs(2);
const SERVICE_NAME: &str = "azcipher";

/// Active registration handle held by `azcipher serve` to deregister on graceful shutdown.
#[derive(Debug, Clone)]
pub struct HostRegistration {
    host_addr: SocketAddr,
    host_header: String,
    host_token: Option<AdminToken>,
    service_name: String,
}

/// The host's admin token from `AZUNIVERSE_ADMIN_TOKEN` or `AZUNIVERSE_ADMIN_TOKEN_FILE`;
/// `Ok(None)` when neither is set.
///
/// # Errors
///
/// Both set, an invalid value, or a file that can't be read or holds no token. The reason
/// names the variable or file, never the value.
pub fn host_token(value: Option<&str>, file: Option<&OsStr>) -> Result<Option<AdminToken>, String> {
    match (value, file) {
        (Some(_), Some(_)) => Err(format!(
            "set {HOST_TOKEN_ENV} or {HOST_TOKEN_FILE_ENV}, not both"
        )),
        (Some(value), None) => AdminToken::parse(value)
            .map(Some)
            .map_err(|_| format!("{HOST_TOKEN_ENV} is not a valid admin token")),
        (None, Some(path)) => AdminToken::read_file(Path::new(path))
            .map(Some)
            .map_err(|error| format!("{HOST_TOKEN_FILE_ENV}: {error}")),
        (None, None) => Ok(None),
    }
}

impl HostRegistration {
    /// Registers `azcipher` with a loopback `azuniverse` host at `host_admin_url`, announcing
    /// `vault_url`, the named vault host SDKs use.
    ///
    /// Returns `None` (without failing startup) if `host_admin_url` is not a valid loopback
    /// `http://` URL, if the host's token can't be used, if the host rejects the registration,
    /// or if the host is unreachable.
    pub async fn register(
        host_admin_url: &str,
        host_token: &Result<Option<AdminToken>, String>,
        admin_token: &AdminToken,
        admin_addr: SocketAddr,
        vault_url: &str,
        vault_port: u16,
        ca_file: Option<&Path>,
    ) -> Option<Self> {
        let Some((host_addr, host_header)) = parse_loopback_http(host_admin_url) else {
            telemetry::record(telemetry::HostRegistrationFailed {
                reason: "AZUNIVERSE_ADMIN_URL must be a loopback http:// URL without userinfo"
                    .to_owned(),
            });
            return None;
        };
        let host_token = match host_token {
            Ok(token) => token.clone(),
            Err(reason) => {
                telemetry::record(telemetry::HostRegistrationFailed {
                    reason: reason.clone(),
                });
                return None;
            }
        };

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
                    "port": vault_port,
                }
            ],
            "connection_strings": connection_strings,
            "admin_token": admin_token.expose(),
        })
        .to_string();

        match send_host_request(
            host_addr,
            &host_header,
            host_token.as_ref(),
            "POST",
            "/discovery/register",
            Some(&payload),
        )
        .await
        {
            Ok(status) if (200..300).contains(&status) => Some(Self {
                host_addr,
                host_header,
                host_token,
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
        let _ = send_host_request(
            self.host_addr,
            &self.host_header,
            self.host_token.as_ref(),
            "DELETE",
            &path,
            None,
        )
        .await;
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
    host_token: Option<&AdminToken>,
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
        if let Some(token) = host_token {
            req.push_str(&format!("Authorization: {}\r\n", token.bearer()));
        }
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

    const HOST_TOKEN: &str = "host-token-0123456789abcdef0123456789abcdef";
    const OWN_TOKEN: &str = "azcipher-token-0123456789abcdef0123456789ab";

    fn tokens() -> (Result<Option<AdminToken>, String>, AdminToken) {
        (
            Ok(Some(AdminToken::parse(HOST_TOKEN).unwrap())),
            AdminToken::parse(OWN_TOKEN).unwrap(),
        )
    }

    fn has_header(headers: &str, expected: &str) -> bool {
        headers.lines().any(|l| l.eq_ignore_ascii_case(expected))
    }

    #[test]
    fn host_token_comes_from_exactly_one_variable() {
        assert!(host_token(None, None).unwrap().is_none());
        let token = host_token(Some(HOST_TOKEN), None).unwrap().unwrap();
        assert_eq!(token.expose(), HOST_TOKEN);

        let both = host_token(Some(HOST_TOKEN), Some(OsStr::new("token"))).unwrap_err();
        assert!(both.contains("not both"), "{both}");
        let invalid = host_token(Some("short"), None).unwrap_err();
        assert!(invalid.contains(HOST_TOKEN_ENV), "{invalid}");
        assert!(!invalid.contains("short"), "{invalid}");

        let dir = std::env::temp_dir().join(format!("azcipher-host-token-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("host-token");
        std::fs::write(&path, format!("{HOST_TOKEN}\n")).unwrap();
        let token = host_token(None, Some(path.as_os_str())).unwrap().unwrap();
        assert_eq!(token.expose(), HOST_TOKEN);
        let missing = host_token(None, Some(dir.join("absent").as_os_str())).unwrap_err();
        assert!(missing.contains(HOST_TOKEN_FILE_ENV), "{missing}");
        std::fs::remove_dir_all(&dir).unwrap();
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

        let (host, own) = tokens();
        let admin_addr = SocketAddr::from(([127, 0, 0, 1], 10021));
        let ca_path = Path::new("/local/azcipher-ca.pem");
        let reg = HostRegistration::register(
            &format!("http://{host_addr}"),
            &host,
            &own,
            admin_addr,
            "https://default.vault.azcipher.localhost:10020",
            10020,
            Some(ca_path),
        )
        .await
        .expect("registration should succeed against stub");
        assert!(!format!("{reg:?}").contains(HOST_TOKEN));
        reg.deregister().await;

        let ((post_headers, post_body), (del_headers, del_body)) = server.await.unwrap();
        assert!(
            post_headers.starts_with("POST /discovery/register HTTP/1.1\r\n"),
            "{post_headers}"
        );
        let bearer = format!("authorization: Bearer {HOST_TOKEN}");
        for expected in [
            "x-azuniverse-ui: 1",
            "content-type: application/json",
            bearer.as_str(),
        ] {
            assert!(has_header(&post_headers, expected), "{post_headers}");
        }

        let payload: Value = serde_json::from_str(&post_body).unwrap();
        assert_eq!(
            payload,
            json!({
                "name": "azcipher",
                "admin_url": "http://127.0.0.1:10021",
                "endpoints": [
                    {
                        "name": "vault",
                        "url": "https://default.vault.azcipher.localhost:10020",
                        "port": 10020,
                    }
                ],
                "connection_strings": [
                    {
                        "env": "AZCIPHER_VAULT_URL",
                        "value": "https://default.vault.azcipher.localhost:10020",
                    },
                    {
                        "env": "AZCIPHER_CA_FILE",
                        "value": ca_path.display().to_string(),
                    }
                ],
                "admin_token": OWN_TOKEN,
            })
        );
        // Confirm JSON wire shape matches `azuniverse_discovery::ServiceAnnouncement`.
        let announcement: ServiceAnnouncement = serde_json::from_str(&post_body).unwrap();
        assert_eq!(announcement.name, "azcipher");
        assert_eq!(announcement.endpoints.len(), 1);
        assert_eq!(announcement.connection_strings.len(), 2);
        assert_eq!(
            announcement.admin_token.as_ref().map(|t| t.expose()),
            Some(OWN_TOKEN)
        );

        assert!(
            del_headers.starts_with("DELETE /discovery/register/azcipher HTTP/1.1\r\n"),
            "{del_headers}"
        );
        assert!(
            has_header(&del_headers, "x-azuniverse-ui: 1"),
            "{del_headers}"
        );
        assert!(has_header(&del_headers, &bearer), "{del_headers}");
        assert!(del_body.is_empty(), "{del_body}");
    }

    #[tokio::test]
    async fn registers_http_without_ca_file_or_host_token() {
        let listener = TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], 0)))
            .await
            .unwrap();
        let host_addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move { read_http_request(&listener, "201 Created").await });

        let (_, own) = tokens();
        let reg = HostRegistration::register(
            &format!("http://{host_addr}"),
            &Ok(None),
            &own,
            SocketAddr::from(([127, 0, 0, 1], 19021)),
            "http://127.0.0.1:19020",
            19020,
            None,
        )
        .await;
        assert!(reg.is_some());

        let (headers, body) = server.await.unwrap();
        assert!(
            !headers.to_ascii_lowercase().contains("authorization:"),
            "{headers}"
        );
        let payload: Value = serde_json::from_str(&body).unwrap();
        assert_eq!(payload["endpoints"][0]["url"], "http://127.0.0.1:19020");
        assert_eq!(payload["endpoints"][0]["port"], 19020);
        assert_eq!(payload["admin_token"], OWN_TOKEN);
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
    async fn non_loopback_bad_token_rejected_or_unreachable_host_returns_none() {
        let admin = SocketAddr::from(([127, 0, 0, 1], 10021));
        let vault = "http://127.0.0.1:10020";
        let (host, own) = tokens();
        let register = |url: String, host: Result<Option<AdminToken>, String>| {
            let own = own.clone();
            async move { HostRegistration::register(&url, &host, &own, admin, vault, 10020, None).await }
        };

        assert!(
            register("https://127.0.0.1:10010".to_owned(), host.clone())
                .await
                .is_none()
        );
        assert!(
            register("http://10.0.0.5:10010".to_owned(), host.clone())
                .await
                .is_none()
        );

        // An unusable host token stops registration before the host is contacted.
        let unused = TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], 0)))
            .await
            .unwrap();
        let unused_addr = unused.local_addr().unwrap();
        assert!(
            register(format!("http://{unused_addr}"), Err("bad token".to_owned()))
                .await
                .is_none()
        );
        let no_connection = tokio::time::timeout(Duration::from_millis(100), unused.accept()).await;
        assert!(no_connection.is_err(), "host was contacted");

        let listener = TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], 0)))
            .await
            .unwrap();
        let host_addr = listener.local_addr().unwrap();
        let server =
            tokio::spawn(async move { read_http_request(&listener, "401 Unauthorized").await });
        assert!(
            register(format!("http://{host_addr}"), host.clone())
                .await
                .is_none()
        );
        let _ = server.await.unwrap();

        drop(unused);
        assert!(
            register(format!("http://{unused_addr}"), host)
                .await
                .is_none()
        );
    }
}
