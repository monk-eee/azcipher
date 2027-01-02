//! `--directory-url`: group resolution through Microsoft Graph v1.0 on the directory that
//! owns the tenant, for example Azguard ([ADR-0014]).
//!
//! For each decision that needs it, the edge acquires an app token with client credentials
//! in the caller's tenant, then asks `POST /v1.0/directoryObjects/{oid}/getMemberGroups`.
//! Nothing is cached, every call is bounded, and every failure denies with a named
//! [`DirectoryDenial`]. Tokens and the client secret are never logged.
//!
//! [ADR-0014]: https://github.com/monk-eee/azcipher/blob/main/docs/adr.d/0014-resolve-groups-through-the-shared-directory.md

use crate::{Directory, DirectoryDenial, MemberGroups};
use azuniverse_http::{HttpClient, HttpResponse, Uri};
use http_body_util::{BodyExt as _, Limited};
use ohno::{AppError, IntoAppError as _, app_err};
use serde_json::Value;
use std::collections::BTreeSet;
use std::future::Future;
use std::pin::Pin;
use std::time::Duration;

/// The scope a Graph app token is requested for.
pub const GRAPH_SCOPE: &str = "https://graph.microsoft.com/.default";
/// Environment variable holding the `--directory-client-id` secret (never a flag, so it stays
/// out of process listings).
pub const DIRECTORY_SECRET_ENV: &str = "AZCIPHER_DIRECTORY_CLIENT_SECRET";

const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
/// The whole lookup, token and Graph call together.
const LOOKUP_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_TOKEN_BYTES: usize = 16 * 1024;
const MAX_GROUPS_BYTES: usize = 256 * 1024;
/// Longest tenant or object id sent to the directory.
const MAX_ID_LEN: usize = 128;

/// A Graph directory reached over HTTP(S).
pub struct GraphDirectory {
    client: HttpClient,
    base: String,
    client_id: String,
    client_secret: String,
}

impl std::fmt::Debug for GraphDirectory {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("GraphDirectory")
            .field("base", &self.base)
            .field("client_id", &self.client_id)
            .finish_non_exhaustive()
    }
}

impl GraphDirectory {
    /// A directory at `base` (checked by [`Self::parse_url`]) that this vault reaches as the
    /// app `client_id`. Build it inside the Tokio runtime.
    pub fn new(base: &str, client_id: String, client_secret: String) -> Result<Self, AppError> {
        let client = azuniverse_http::client(&tick::Clock::new_tokio(), CONNECT_TIMEOUT)
            .into_app_err("could not build outbound HTTP client for --directory-url")?;
        Ok(Self {
            client,
            base: Self::parse_url(base)?,
            client_id,
            client_secret,
        })
    }

    /// Validates `--directory-url`: `https://` unless pointing at loopback, no query or
    /// fragment. Returns it without a trailing `/`.
    pub fn parse_url(raw: &str) -> Result<String, AppError> {
        let parsed = super::outbound::https_unless_loopback(raw, "--directory-url")?;
        let http =
            hyper::Uri::try_from(parsed).into_app_err("--directory-url is not a valid URL")?;
        // HTTP URI parsing drops fragments, so reject their literal delimiter before using the URL.
        if http.query().is_some() || raw.contains('#') {
            return Err(app_err!(
                "--directory-url must not have a query or fragment"
            ));
        }
        Ok(raw.trim_end_matches('/').to_owned())
    }

    async fn lookup(&self, tenant_id: &str, object_id: &str) -> MemberGroups {
        if !is_id(tenant_id) {
            return Err(DirectoryDenial::TenantUnknown);
        }
        if !is_id(object_id) {
            return Err(DirectoryDenial::CallerUnknown);
        }
        let token = self.app_token(tenant_id).await?;
        let uri = self.uri(&format!(
            "/v1.0/directoryObjects/{object_id}/getMemberGroups"
        ))?;
        let response = self
            .client
            .post(uri)
            .header("authorization", format!("Bearer {token}"))
            .header("accept", "application/json")
            .header("content-type", "application/json")
            .bytes(br#"{"securityEnabledOnly":false}"#.to_vec())
            .fetch()
            .await
            .map_err(|_| DirectoryDenial::Unavailable)?;
        match response.status().as_u16() {
            200 => {}
            // Graph rejects a token whose tenant the directory doesn't hold.
            401 => return Err(DirectoryDenial::TenantUnknown),
            404 => return Err(DirectoryDenial::CallerUnknown),
            _ => return Err(DirectoryDenial::Unavailable),
        }
        let body = read_json(response, MAX_GROUPS_BYTES).await?;
        body.get("value")
            .and_then(Value::as_array)
            .ok_or(DirectoryDenial::Unavailable)?
            .iter()
            .map(|group| {
                group
                    .as_str()
                    .map(str::to_ascii_lowercase)
                    .ok_or(DirectoryDenial::Unavailable)
            })
            .collect::<Result<BTreeSet<_>, _>>()
    }

    async fn app_token(&self, tenant_id: &str) -> Result<String, DirectoryDenial> {
        let uri = self.uri(&format!("/{tenant_id}/oauth2/v2.0/token"))?;
        let form = format!(
            "grant_type=client_credentials&client_id={}&client_secret={}&scope={}",
            form_encode(&self.client_id),
            form_encode(&self.client_secret),
            form_encode(GRAPH_SCOPE),
        );
        let response = self
            .client
            .post(uri)
            .header("content-type", "application/x-www-form-urlencoded")
            .header("accept", "application/json")
            .bytes(form.into_bytes())
            .fetch()
            .await
            .map_err(|_| DirectoryDenial::Unavailable)?;
        match response.status().as_u16() {
            200 => {}
            // The directory doesn't hold the tenant, or this vault's app isn't registered in it.
            400 | 401 => return Err(DirectoryDenial::TenantUnknown),
            _ => return Err(DirectoryDenial::Unavailable),
        }
        read_json(response, MAX_TOKEN_BYTES)
            .await?
            .get("access_token")
            .and_then(Value::as_str)
            .filter(|token| !token.is_empty())
            .map(str::to_owned)
            .ok_or(DirectoryDenial::Unavailable)
    }

    fn uri(&self, path: &str) -> Result<Uri, DirectoryDenial> {
        Uri::try_from(format!("{}{path}", self.base).as_str())
            .map_err(|_| DirectoryDenial::Unavailable)
    }
}

impl Directory for GraphDirectory {
    fn member_groups<'a>(
        &'a self,
        tenant_id: &'a str,
        object_id: &'a str,
    ) -> Pin<Box<dyn Future<Output = MemberGroups> + Send + 'a>> {
        Box::pin(async move {
            tokio::time::timeout(LOOKUP_TIMEOUT, self.lookup(tenant_id, object_id))
                .await
                .unwrap_or(Err(DirectoryDenial::Unavailable))
        })
    }
}

/// A tenant or object id safe to put in a path segment: a GUID or a domain name.
fn is_id(raw: &str) -> bool {
    !raw.is_empty()
        && raw.len() <= MAX_ID_LEN
        && raw
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.'))
        && !raw.starts_with('.')
}

fn form_encode(raw: &str) -> String {
    use std::fmt::Write as _;
    let mut encoded = String::with_capacity(raw.len());
    for byte in raw.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~') {
            encoded.push(char::from(byte));
        } else {
            let _ = write!(encoded, "%{byte:02X}");
        }
    }
    encoded
}

async fn read_json(response: HttpResponse, max_bytes: usize) -> Result<Value, DirectoryDenial> {
    let bytes = Limited::new(response.into_body(), max_bytes)
        .collect()
        .await
        .map_err(|_| DirectoryDenial::Unavailable)?
        .to_bytes();
    serde_json::from_slice(&bytes).map_err(|_| DirectoryDenial::Unavailable)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn directory_urls_need_https_unless_loopback() {
        assert_eq!(
            GraphDirectory::parse_url("http://127.0.0.1:10030/").unwrap(),
            "http://127.0.0.1:10030"
        );
        GraphDirectory::parse_url("http://localhost:10030").unwrap();
        GraphDirectory::parse_url("https://login.example.test").unwrap();
        for bad in [
            "http://login.example.test",
            "ftp://127.0.0.1",
            "127.0.0.1:10030",
        ] {
            assert!(GraphDirectory::parse_url(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn directory_base_has_a_path_but_no_query_or_fragment() {
        for suffix in ["/base", "/base%3Fpart"] {
            let url = format!("https://directory.example.test{suffix}");
            assert_eq!(GraphDirectory::parse_url(&url).unwrap(), url);
        }
        for suffix in ["/base?x=1", "/base?", "/base#fragment", "/base#"] {
            let url = format!("https://directory.example.test{suffix}");
            assert!(GraphDirectory::parse_url(&url).is_err(), "{url}");
        }
    }

    #[test]
    fn ids_must_be_a_single_path_segment() {
        assert!(is_id("72f988bf-86f1-41af-91ab-2d7cd011db47"));
        assert!(is_id("contoso.onmicrosoft.com"));
        for bad in [
            "",
            "..",
            "a/b",
            "a?b",
            "a%2Fb",
            "alice@contoso.com",
            &"a".repeat(129),
        ] {
            assert!(!is_id(bad), "{bad}");
        }
    }

    #[test]
    fn form_values_are_percent_encoded() {
        assert_eq!(form_encode("a b&c=d/é"), "a%20b%26c%3Dd%2F%C3%A9");
        assert_eq!(
            form_encode(GRAPH_SCOPE),
            "https%3A%2F%2Fgraph.microsoft.com%2F.default"
        );
    }
}
