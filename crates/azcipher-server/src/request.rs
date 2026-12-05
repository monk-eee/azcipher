//! Transport-agnostic request and response types.
//!
//! The HTTP edge ([`crate::edge::data`]) and the offline replay tests build the same
//! [`VaultRequest`] and read the same [`VaultResponse`], so both exercise one code path.

use crate::auth::CallerIdentity;
use crate::error::{Failure, Outcome};
use azcipher_store::{PageRequest, UnixMillis};
use azcipher_wire::{ContinuationToken, KeyVaultError, MaxResults};
use serde::Serialize;
use serde::de::DeserializeOwned;
use std::fmt;

/// Upper bound on a request body; Key Vault secrets are at most 25 KiB and PFX imports are
/// bounded by `azcipher-cert`, so 1 MiB leaves room for every recorded operation.
pub const MAX_BODY_BYTES: usize = 1024 * 1024;

/// One data-plane request as the HTTP edge received it.
pub struct VaultRequest {
    /// The `Host` header, including any port (`127.0.0.1:10020`, `team-a.vault.localhost`).
    pub host: String,
    pub method: String,
    /// The request target, such as `/secrets/name?api-version=2025-07-01`.
    pub path_and_query: String,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
    /// An identity the edge already verified (required for [`crate::AuthMode::Jwks`]).
    pub caller: Option<CallerIdentity>,
    /// The command time, sampled once from the shared clock.
    pub now: UnixMillis,
}

impl VaultRequest {
    pub fn new(method: &str, host: &str, path_and_query: &str, now: UnixMillis) -> Self {
        Self {
            host: host.to_owned(),
            method: method.to_owned(),
            path_and_query: path_and_query.to_owned(),
            headers: Vec::new(),
            body: Vec::new(),
            caller: None,
            now,
        }
    }

    #[must_use]
    pub fn with_header(mut self, name: &str, value: &str) -> Self {
        self.headers.push((name.to_owned(), value.to_owned()));
        self
    }

    #[must_use]
    pub fn with_body(mut self, body: impl Into<Vec<u8>>) -> Self {
        self.body = body.into();
        self
    }

    #[must_use]
    pub fn with_caller(mut self, caller: CallerIdentity) -> Self {
        self.caller = Some(caller);
        self
    }

    pub(crate) fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(key, _)| key.eq_ignore_ascii_case(name))
            .map(|(_, value)| value.as_str())
    }
}

/// Headers and body may hold bearer tokens and secret values, so neither is printed.
impl fmt::Debug for VaultRequest {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("VaultRequest")
            .field("host", &self.host)
            .field("method", &self.method)
            .field("path_and_query", &self.path_and_query)
            .field("headers", &self.headers.len())
            .field("body_bytes", &self.body.len())
            .field("caller", &self.caller)
            .field("now", &self.now)
            .finish()
    }
}

/// The response the HTTP edge writes verbatim.
#[derive(Clone)]
pub struct VaultResponse {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl VaultResponse {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(key, _)| key.eq_ignore_ascii_case(name))
            .map(|(_, value)| value.as_str())
    }

    /// The body as JSON, or `None` for empty and non-JSON bodies.
    pub fn json(&self) -> Option<serde_json::Value> {
        serde_json::from_slice(&self.body).ok()
    }

    pub(crate) fn with_header(mut self, name: &str, value: impl Into<String>) -> Self {
        self.headers.push((name.to_owned(), value.into()));
        self
    }
}

/// The body may hold secret values or key material, so only its length is printed.
impl fmt::Debug for VaultResponse {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("VaultResponse")
            .field("status", &self.status)
            .field("headers", &self.headers)
            .field("body_bytes", &self.body.len())
            .finish()
    }
}

const JSON: &str = "application/json; charset=utf-8";

fn no_cache() -> Vec<(String, String)> {
    [
        ("cache-control", "no-cache"),
        ("pragma", "no-cache"),
        ("expires", "-1"),
    ]
    .into_iter()
    .map(|(key, value)| (key.to_owned(), value.to_owned()))
    .collect()
}

pub(crate) fn json<T: Serialize>(status: u16, body: &T) -> Outcome<VaultResponse> {
    let body = serde_json::to_vec(body).map_err(|_| Failure::Internal("response serialization"))?;
    let mut headers = vec![("content-type".to_owned(), JSON.to_owned())];
    headers.extend(no_cache());
    Ok(VaultResponse {
        status,
        headers,
        body,
    })
}

pub(crate) fn no_content() -> VaultResponse {
    VaultResponse {
        status: 204,
        headers: no_cache(),
        body: Vec::new(),
    }
}

/// Writes a failure; serialization of the fixed error envelope cannot fail.
pub(crate) fn failure(failure: &Failure) -> VaultResponse {
    let (status, body) = match failure {
        Failure::Wire(error) => (
            error.status(),
            serde_json::to_value(error.to_response()).unwrap_or_default(),
        ),
        Failure::Store(error) => (500, internal_body(error.message())),
        Failure::Internal(context) => (500, internal_body(context)),
    };
    let mut headers = vec![("content-type".to_owned(), JSON.to_owned())];
    headers.extend(no_cache());
    VaultResponse {
        status,
        headers,
        body: serde_json::to_vec(&body).unwrap_or_default(),
    }
}

// Emulator-chosen: Key Vault's own 500 body has not been recorded.
fn internal_body(message: &str) -> serde_json::Value {
    serde_json::json!({"error": {"code": "InternalServerError", "message": message}})
}

/// IIS's static `404.0` page, recorded for `POST /rng` on a vault (`keys-crypto-ops.json`)
/// and reused for every unrecognized route.
pub(crate) fn not_found_html() -> VaultResponse {
    const PAGE: &str = concat!(
        "<!DOCTYPE html PUBLIC \"-//W3C//DTD XHTML 1.0 Strict//EN\" ",
        "\"http://www.w3.org/TR/xhtml1/DTD/xhtml1-strict.dtd\">\r\n",
        "<html xmlns=\"http://www.w3.org/1999/xhtml\">\r\n<head>\r\n",
        "<meta http-equiv=\"Content-Type\" content=\"text/html; charset=iso-8859-1\"/>\r\n",
        "<title>404 - File or directory not found.</title>\r\n",
        "<style type=\"text/css\">\r\n<!--\r\n",
        "body{margin:0;font-size:.7em;font-family:Verdana, Arial, Helvetica, sans-serif;",
        "background:#EEEEEE;}\r\n",
        "fieldset{padding:0 15px 10px 15px;} \r\n",
        "h1{font-size:2.4em;margin:0;color:#FFF;}\r\n",
        "h2{font-size:1.7em;margin:0;color:#CC0000;} \r\n",
        "h3{font-size:1.2em;margin:10px 0 0 0;color:#000000;} \r\n",
        "#header{width:96%;margin:0 0 0 0;padding:6px 2% 6px 2%;font-family:\"trebuchet MS\", ",
        "Verdana, sans-serif;color:#FFF;\r\nbackground-color:#555555;}\r\n",
        "#content{margin:0 0 0 2%;position:relative;}\r\n",
        ".content-container{background:#FFF;width:96%;margin-top:8px;padding:10px;",
        "position:relative;}\r\n-->\r\n</style>\r\n</head>\r\n<body>\r\n",
        "<div id=\"header\"><h1>Server Error</h1></div>\r\n",
        "<div id=\"content\">\r\n <div class=\"content-container\"><fieldset>\r\n",
        "  <h2>404 - File or directory not found.</h2>\r\n",
        "  <h3>The resource you are looking for might have been removed, had its name changed, ",
        "or is temporarily unavailable.</h3>\r\n",
        " </fieldset></div>\r\n</div>\r\n</body>\r\n</html>\r\n",
    );
    VaultResponse {
        status: 404,
        headers: vec![("content-type".to_owned(), "text/html".to_owned())],
        body: PAGE.as_bytes().to_vec(),
    }
}

/// The recorded generic body rejection: not JSON, too large, or the wrong shape.
pub(crate) fn body<T: DeserializeOwned>(bytes: &[u8]) -> Outcome<T> {
    if bytes.len() > MAX_BODY_BYTES {
        return Err(KeyVaultError::invalid_property("").into());
    }
    serde_json::from_slice(bytes).map_err(|_| KeyVaultError::invalid_property("").into())
}

/// The path split into segments and the query parameters Key Vault reads. Empty segments are
/// dropped, as Key Vault does: a trailing `/` addresses the latest version, and the .NET
/// certificates SDK imports via `/certificates//{name}/import`.
#[derive(Debug, Default)]
pub(crate) struct Target {
    pub segments: Vec<String>,
    pub api_version: Option<String>,
    pub max_results: Option<String>,
    pub skip_token: Option<String>,
}

impl Target {
    pub fn parse(path_and_query: &str) -> Self {
        let (path, query) = path_and_query
            .split_once('?')
            .unwrap_or((path_and_query, ""));
        let segments: Vec<String> = path
            .split('/')
            .filter(|segment| !segment.is_empty())
            .map(str::to_owned)
            .collect();
        let mut target = Self {
            segments,
            ..Self::default()
        };
        for pair in query.split('&').filter(|pair| !pair.is_empty()) {
            let (key, value) = pair.split_once('=').unwrap_or((pair, ""));
            // The JavaScript SDK sends `api%2Dversion`; undecodable text is kept verbatim.
            let decoded = |text: &str| percent_decode(text).unwrap_or_else(|| text.to_owned());
            let value = Some(decoded(value));
            match decoded(key).as_str() {
                "api-version" => target.api_version = value,
                "maxresults" => target.max_results = value,
                "$skiptoken" => target.skip_token = value,
                _ => {}
            }
        }
        target
    }

    pub fn page(&self) -> Outcome<PageRequest> {
        Ok(PageRequest {
            max_results: self
                .max_results
                .as_deref()
                .map(str::parse::<MaxResults>)
                .transpose()?,
            token: self
                .skip_token
                .as_deref()
                .map(str::parse::<ContinuationToken>)
                .transpose()?,
        })
    }
}

/// Decodes `%XX` escapes in a URL query component; `None` if an escape or the UTF-8 is invalid.
pub(crate) fn percent_decode(text: &str) -> Option<String> {
    let mut bytes = Vec::with_capacity(text.len());
    let mut input = text.bytes();
    while let Some(byte) = input.next() {
        bytes.push(match byte {
            b'%' => {
                let high = char::from(input.next()?).to_digit(16)?;
                let low = char::from(input.next()?).to_digit(16)?;
                u8::try_from(high * 16 + low).ok()?
            }
            other => other,
        });
    }
    String::from_utf8(bytes).ok()
}

/// `true` when a failure is a Key Vault not-found error (object, pending operation, issuer).
pub(crate) fn is_not_found(failure: &Failure) -> bool {
    matches!(failure, Failure::Wire(error) if error.status() == 404)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn targets_drop_a_trailing_slash_and_read_only_key_vault_parameters() {
        let target = Target::parse("/secrets/a/?api-version=7.6&maxresults=2&x=y&$skiptoken=YQ");
        assert_eq!(target.segments, ["secrets", "a"]);
        assert_eq!(target.api_version.as_deref(), Some("7.6"));
        assert_eq!(target.max_results.as_deref(), Some("2"));
        assert_eq!(target.skip_token.as_deref(), Some("YQ"));
        assert!(Target::parse("/").segments.is_empty());
        assert_eq!(
            Target::parse("/certificates//c/import?api-version=7.4").segments,
            ["certificates", "c", "import"]
        );
        let encoded = Target::parse("/secrets/a?api%2Dversion=7.4&maxresults=%32");
        assert_eq!(encoded.api_version.as_deref(), Some("7.4"));
        assert_eq!(encoded.max_results.as_deref(), Some("2"));
        assert_eq!(
            Target::parse("/secrets?api-version=%zz")
                .api_version
                .as_deref(),
            Some("%zz")
        );
    }

    #[test]
    fn debug_output_never_prints_bodies_or_headers() {
        let request = VaultRequest::new("PUT", "127.0.0.1", "/secrets/s", UnixMillis::new(0))
            .with_header("authorization", "Bearer synthetic-token")
            .with_body(r#"{"value":"synthetic-secret"}"#);
        let response = VaultResponse {
            status: 200,
            headers: Vec::new(),
            body: b"synthetic-secret".to_vec(),
        };
        for text in [format!("{request:?}"), format!("{response:?}")] {
            assert!(!text.contains("synthetic"), "{text}");
        }
    }

    #[test]
    fn oversized_and_malformed_bodies_are_the_recorded_rejection() {
        for bytes in [b"{".to_vec(), vec![b' '; MAX_BODY_BYTES + 1]] {
            let Err(Failure::Wire(error)) = body::<serde_json::Value>(&bytes) else {
                panic!("expected a wire rejection");
            };
            assert_eq!(error.message(), "Property  has invalid value\r\n");
        }
    }
}
