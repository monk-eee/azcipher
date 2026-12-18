//! `--managed-identity`: an App Service-style managed-identity endpoint on the admin listener
//! ([ADR-0003], [ADR-0010]).
//!
//! Official SDKs reach it through `IDENTITY_ENDPOINT` and `IDENTITY_HEADER`, exactly as on App
//! Service. Tokens come from an `azuniverse-identity` [`LocalIssuer`] with a per-process
//! signing key, and `--auth jwks` trusts that issuer. The endpoint answers only
//! `GET ?api-version=2019-08-01&resource=...` with a matching `X-IDENTITY-HEADER`. Neither the
//! header nor a token is ever logged.
//!
//! [ADR-0003]: https://github.com/monk-eee/azcipher/blob/main/docs/adr.d/0003-key-vault-auth-and-challenge-verification.md
//! [ADR-0010]: https://github.com/monk-eee/azcipher/blob/main/docs/adr.d/0010-seeding-fault-injection-and-sdk-matrix.md

use crate::Clock;
use crate::request::percent_decode;
use azuniverse_identity::{
    ClientPolicy, IssuerConfig, LocalIssuer, MANAGED_IDENTITY_API_VERSION, ManagedIdentityConfig,
    MintRequest, Secret, SigningKey,
};
use hyper::StatusCode;
use ohno::{AppError, app_err};
use serde_json::{Value, json};
use std::fmt;
use std::sync::Arc;
use std::time::Duration;

pub use azuniverse_identity::MANAGED_IDENTITY_PATH;

/// Shortest accepted `X-IDENTITY-HEADER` secret.
pub const MIN_HEADER_BYTES: usize = 16;
/// The managed identity's object id (`oid`), for `[[rbac]]` seed entries.
pub const OBJECT_ID: &str = "a2c1f3e0-5a2b-4e0f-9c11-000000000001";
/// The managed identity's application id (`appid`, `client_id`).
pub const CLIENT_ID: &str = "a2c1f3e0-5a2b-4e0f-9c11-000000000002";
const TENANT: &str = "00000000-0000-0000-0000-000000000000";
const TOKEN_TTL: Duration = Duration::from_secs(3600);

/// The local identity: its issuer and the header secret callers present.
pub struct ManagedIdentity {
    issuer: LocalIssuer,
    header: Secret,
}

impl fmt::Debug for ManagedIdentity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ManagedIdentity")
            .field("issuer", &self.issuer.issuer())
            .finish_non_exhaustive()
    }
}

impl ManagedIdentity {
    /// An identity whose tokens carry `iss = {base_url}/{tenant}/v2.0`.
    pub fn new(base_url: &str, header: &str, clock: Arc<dyn Clock>) -> Result<Self, AppError> {
        if header.len() < MIN_HEADER_BYTES {
            return Err(app_err!(
                "the managed-identity header must be at least {MIN_HEADER_BYTES} bytes"
            ));
        }
        let (key, _) =
            SigningKey::generate().map_err(|_| app_err!("could not create the identity key"))?;
        let header = Secret::new(header);
        let config = IssuerConfig {
            base_url: base_url.trim_end_matches('/').to_owned(),
            tenant: TENANT.to_owned(),
            token_ttl: TOKEN_TTL,
            clients: ClientPolicy::Registered(Vec::new()),
            managed_identity: Some(ManagedIdentityConfig {
                header_secret: header.clone(),
                client_id: CLIENT_ID.to_owned(),
                object_id: OBJECT_ID.to_owned(),
                roles: Vec::new(),
            }),
        };
        Ok(Self {
            issuer: LocalIssuer::new(key, config, clock),
            header,
        })
    }

    /// The `iss` claim `--auth jwks` must accept.
    pub fn issuer(&self) -> String {
        self.issuer.issuer()
    }

    /// The public JWKS of the signing key.
    pub fn jwks(&self) -> Value {
        self.issuer.jwks()
    }

    /// Status and JSON body for `GET MANAGED_IDENTITY_PATH?query` with `X-IDENTITY-HEADER`.
    pub fn answer(&self, query: Option<&str>, header: Option<&str>) -> (StatusCode, String) {
        let Some(presented) = header else {
            return error(StatusCode::UNAUTHORIZED, "X-IDENTITY-HEADER is required");
        };
        if !self.header.matches(presented) {
            return error(StatusCode::FORBIDDEN, "X-IDENTITY-HEADER does not match");
        }
        let (mut api_version, mut resource) = (None, None);
        for pair in query.unwrap_or_default().split('&') {
            let (name, value) = pair.split_once('=').unwrap_or((pair, ""));
            let slot = match name {
                "api-version" => &mut api_version,
                "resource" => &mut resource,
                _ => continue,
            };
            if slot.replace(percent_decode(value)).is_some() {
                return error(StatusCode::BAD_REQUEST, "repeated query parameter");
            }
        }
        if api_version.flatten().as_deref() != Some(MANAGED_IDENTITY_API_VERSION) {
            return error(StatusCode::BAD_REQUEST, "api-version must be 2019-08-01");
        }
        let Some(resource) = resource.flatten().filter(|resource| !resource.is_empty()) else {
            return error(StatusCode::BAD_REQUEST, "resource is required");
        };
        let request = MintRequest {
            audience: resource.trim_end_matches("/.default").to_owned(),
            object_id: OBJECT_ID.to_owned(),
            app_id: Some(CLIENT_ID.to_owned()),
            ..MintRequest::default()
        };
        match self.issuer.mint(&request) {
            Ok(minted) => (
                StatusCode::OK,
                json!({
                    "access_token": minted.access_token,
                    "expires_on": minted.expires_on.to_string(),
                    "resource": resource,
                    "token_type": "Bearer",
                    "client_id": CLIENT_ID,
                })
                .to_string(),
            ),
            Err(_) => error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "could not sign the token",
            ),
        }
    }
}

fn error(status: StatusCode, description: &str) -> (StatusCode, String) {
    let code = if status.is_server_error() {
        "server_error"
    } else {
        "invalid_request"
    };
    let body = json!({ "error": code, "error_description": description });
    (status, body.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::TestClock;
    use crate::edge::identity::{JwksAuth, KEY_VAULT_AUDIENCES};
    use std::time::SystemTime;

    const HEADER: &str = "test-only-identity-header";
    const QUERY: &str = "api-version=2019-08-01&resource=https%3A%2F%2Fvault.azure.net";

    #[test]
    fn tokens_need_the_header_and_api_version_and_verify_under_jwks_auth() {
        let clock: Arc<dyn Clock> = Arc::new(TestClock::frozen(SystemTime::now()));
        let identity = ManagedIdentity::new("http://127.0.0.1:1/", HEADER, clock.clone()).unwrap();
        assert!(ManagedIdentity::new("http://x", "short", clock.clone()).is_err());

        for (query, header, status) in [
            (Some(QUERY), None, StatusCode::UNAUTHORIZED),
            (
                Some(QUERY),
                Some("test-only-identity-heade"),
                StatusCode::FORBIDDEN,
            ),
            (
                Some("resource=https://vault.azure.net"),
                Some(HEADER),
                StatusCode::BAD_REQUEST,
            ),
            (
                Some("api-version=2019-08-01"),
                Some(HEADER),
                StatusCode::BAD_REQUEST,
            ),
            (
                Some("api-version=2019-08-01&resource=%zz"),
                Some(HEADER),
                StatusCode::BAD_REQUEST,
            ),
            (
                Some(&format!("{QUERY}&resource=x")),
                Some(HEADER),
                StatusCode::BAD_REQUEST,
            ),
        ] {
            assert_eq!(identity.answer(query, header).0, status, "{query:?}");
        }

        let (status, body) = identity.answer(Some(QUERY), Some(HEADER));
        assert_eq!(status, StatusCode::OK);
        let body: Value = serde_json::from_str(&body).unwrap();
        assert_eq!(body["resource"], KEY_VAULT_AUDIENCES[0]);
        assert_eq!(body["client_id"], CLIENT_ID);
        assert!(body["expires_on"].as_str().unwrap().parse::<i64>().is_ok());

        let auth = JwksAuth::new(
            identity.jwks().to_string().as_bytes(),
            vec![identity.issuer()],
            clock,
        )
        .unwrap();
        let bearer = format!("Bearer {}", body["access_token"].as_str().unwrap());
        let rt = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        let caller = rt.block_on(auth.caller(Some(&bearer))).unwrap();
        assert_eq!(caller.object_id.as_deref(), Some(OBJECT_ID));
    }
}
