//! `--auth jwks`: bearer tokens verified by `azuniverse-identity` at the edge ([ADR-0003]).
//!
//! The edge validates the signature, issuer, audience and time window, then hands
//! [`VaultService`](crate::VaultService) only the verified claims. A rejected token yields no
//! identity, so the service answers with its recorded `401` challenge. Roles come only from a
//! verified token. Tokens are never logged; only the rejection reason is.
//!
//! [ADR-0003]: https://github.com/monk-eee/azcipher/blob/main/docs/adr.d/0003-key-vault-auth-and-challenge-verification.md

use crate::telemetry::{self, TokenRejected};
use crate::{CallerIdentity, Clock};
use azcipher_wire::VaultSuffix;
use azuniverse_http::Uri;
use azuniverse_identity::{
    JwksCache, KeySet, Principal, RemoteJwksOptions, RemoteJwksValidator, ValidationMode,
    Validator, ValidatorConfig, bearer,
};
use ohno::{AppError, IntoAppError as _, app_err};
use std::path::Path;
use std::sync::Arc;

/// Audiences a Key Vault data-plane token carries: the resource and its first-party app id.
pub const KEY_VAULT_AUDIENCES: [&str; 2] = [
    "https://vault.azure.net",
    "cfa8b339-82a2-471a-a3c9-0fc0be7a4093",
];

/// Largest JWKS document read from `--jwks-file`.
const MAX_JWKS_FILE_BYTES: u64 = 1024 * 1024;

#[derive(Debug)]
pub struct JwksAuth {
    static_validator: Option<Validator>,
    remote_validator: Option<RemoteJwksValidator>,
    vault_suffix: VaultSuffix,
}

impl JwksAuth {
    /// A validator for tokens from `issuers` signed by a key in `jwks` (a JWKS JSON document).
    pub fn new(jwks: &[u8], issuers: Vec<String>, clock: Arc<dyn Clock>) -> Result<Self, AppError> {
        let keys = KeySet::from_jwks(jwks).map_err(|reason| app_err!("invalid JWKS: {reason}"))?;
        let config = ValidatorConfig {
            mode: ValidationMode::Jwks,
            issuers,
            audiences: KEY_VAULT_AUDIENCES.map(str::to_owned).to_vec(),
            ..ValidatorConfig::default()
        };
        let validator = Validator::new(config, keys, clock).into_app_err("invalid --auth jwks")?;
        Ok(Self {
            static_validator: Some(validator),
            remote_validator: None,
            vault_suffix: VaultSuffix::default(),
        })
    }

    /// A validator backed by a live remote JWKS URL (`--jwks-url`) that auto-refreshes on startup
    /// and unknown key ids, optionally paired with a static/local key set (e.g. `--managed-identity`).
    pub fn with_remote(
        uri: Uri,
        remote_issuers: Vec<String>,
        static_keys: Option<(&[u8], Vec<String>)>,
        clock: Arc<dyn Clock>,
        remote_options: RemoteJwksOptions,
    ) -> Result<Self, AppError> {
        let static_validator = match static_keys {
            Some((jwks, issuers)) => {
                let keys =
                    KeySet::from_jwks(jwks).map_err(|reason| app_err!("invalid JWKS: {reason}"))?;
                let config = ValidatorConfig {
                    mode: ValidationMode::Jwks,
                    issuers,
                    audiences: KEY_VAULT_AUDIENCES.map(str::to_owned).to_vec(),
                    ..ValidatorConfig::default()
                };
                Some(
                    Validator::new(config, keys, Arc::clone(&clock))
                        .into_app_err("invalid --auth jwks")?,
                )
            }
            None => None,
        };
        let http_clock = tick::Clock::new_tokio();
        let client = azuniverse_http::client(&http_clock, remote_options.attempt_timeout)
            .into_app_err("could not build outbound HTTP client for --jwks-url")?;
        let cache = Arc::new(
            JwksCache::new(client, uri, http_clock, remote_options)
                .into_app_err("invalid --jwks-url cache configuration")?,
        );
        let remote_config = ValidatorConfig {
            mode: ValidationMode::Jwks,
            issuers: remote_issuers,
            audiences: KEY_VAULT_AUDIENCES.map(str::to_owned).to_vec(),
            ..ValidatorConfig::default()
        };
        let remote_validator = RemoteJwksValidator::new(remote_config, cache, clock)
            .into_app_err("invalid --jwks-url validator")?;
        Ok(Self {
            static_validator,
            remote_validator: Some(remote_validator),
            vault_suffix: VaultSuffix::default(),
        })
    }

    /// Accepts the `https://vault.<suffix>[:port]` audience of the named vault hosts for
    /// `suffix` instead of the default suffix's.
    #[must_use]
    pub fn with_vault_suffix(mut self, suffix: VaultSuffix) -> Self {
        self.vault_suffix = suffix;
        self
    }

    fn accepts_audience(&self, audience: &str) -> bool {
        let audience = audience.strip_suffix('/').unwrap_or(audience);
        KEY_VAULT_AUDIENCES
            .iter()
            .any(|accepted| accepted.eq_ignore_ascii_case(audience))
            || self.vault_suffix.accepts_audience(audience)
    }

    /// Reads the JWKS from a local file (bounded), for example one `azuniverse` issued.
    pub fn from_file(
        path: &Path,
        issuers: Vec<String>,
        clock: Arc<dyn Clock>,
    ) -> Result<Self, AppError> {
        Self::new(&Self::read_file(path)?, issuers, clock)
    }

    /// The raw `--jwks-file` document, at most 1 MiB.
    pub fn read_file(path: &Path) -> Result<Vec<u8>, AppError> {
        use std::io::Read as _;
        let file = std::fs::File::open(path).into_app_err("could not open --jwks-file")?;
        let mut document = Vec::new();
        file.take(MAX_JWKS_FILE_BYTES + 1)
            .read_to_end(&mut document)
            .into_app_err("could not read --jwks-file")?;
        if document.len() as u64 > MAX_JWKS_FILE_BYTES {
            return Err(app_err!("--jwks-file is larger than 1 MiB"));
        }
        Ok(document)
    }

    /// Validates `--jwks-url`: requires `https://` unless pointing at loopback (`localhost`,
    /// `127.0.0.1`, `[::1]`).
    pub fn parse_url(raw: &str) -> Result<Uri, AppError> {
        let parsed = raw
            .parse::<hyper::Uri>()
            .into_app_err("--jwks-url is not a valid URL")?;
        let scheme = parsed
            .scheme_str()
            .ok_or_else(|| app_err!("--jwks-url must include http:// or https://"))?;
        let host = parsed
            .host()
            .filter(|host| !host.is_empty())
            .ok_or_else(|| app_err!("--jwks-url must include a host"))?;
        let loopback = host.eq_ignore_ascii_case("localhost")
            || host
                .trim_matches(['[', ']'])
                .parse::<std::net::IpAddr>()
                .is_ok_and(|address| address.is_loopback());
        if !scheme.eq_ignore_ascii_case("https")
            && !(scheme.eq_ignore_ascii_case("http") && loopback)
        {
            return Err(app_err!(
                "--jwks-url must use https:// unless it points at loopback"
            ));
        }
        Uri::try_from(raw).into_app_err("--jwks-url is not a valid URL")
    }

    /// The verified caller for an `Authorization` header, or `None` to challenge.
    pub async fn caller(&self, authorization: Option<&str>) -> Option<CallerIdentity> {
        let token = authorization.and_then(bearer)?;
        let accept = |audience: &str| self.accepts_audience(audience);
        let outcome = match (&self.remote_validator, &self.static_validator) {
            (Some(remote), Some(local)) => match remote.validate_with(token, accept).await {
                Ok(principal) => Ok(principal),
                Err(remote_err) => local.validate_with(token, accept).map_err(|_| remote_err),
            },
            (Some(remote), None) => remote.validate_with(token, accept).await,
            (None, Some(local)) => local.validate_with(token, accept),
            (None, None) => return None,
        };
        match outcome {
            Ok(principal) => Some(caller_from(principal)),
            Err(rejected) => {
                telemetry::record(TokenRejected {
                    reason: rejected.reason(),
                });
                None
            }
        }
    }
}

fn caller_from(principal: Principal) -> CallerIdentity {
    let roles = principal
        .trusted_roles()
        .unwrap_or_default()
        .iter()
        .filter_map(|role| role.parse().ok());
    CallerIdentity::with_roles(principal.oid.as_deref(), roles)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{KeyVaultRole, TestClock};
    use azuniverse_identity::{
        ClientPolicy, IssuerConfig, LocalIssuer, MintRequest, SigningKey, unsigned_token,
    };
    use std::time::{Duration, SystemTime};

    fn issuer(clock: &TestClock) -> LocalIssuer {
        let (key, _) = SigningKey::generate().unwrap();
        LocalIssuer::new(
            key,
            IssuerConfig {
                base_url: "http://127.0.0.1:10011".to_owned(),
                tenant: "00000000-0000-0000-0000-000000000000".to_owned(),
                token_ttl: Duration::from_secs(3600),
                clients: ClientPolicy::AnyClient,
                managed_identity: None,
            },
            Arc::new(clock.clone()),
        )
    }

    fn mint(issuer: &LocalIssuer, audience: &str, roles: &[&str]) -> String {
        let token = issuer
            .mint(&MintRequest {
                audience: audience.to_owned(),
                object_id: "00000000-0000-0000-0000-0000000000aa".to_owned(),
                app_id: None,
                roles: roles.iter().map(|role| (*role).to_owned()).collect(),
                extra: serde_json::Map::new(),
            })
            .unwrap();
        format!("Bearer {}", token.access_token)
    }

    #[tokio::test]
    async fn verified_tokens_carry_oid_and_roles_and_everything_else_is_challenged() {
        let clock = TestClock::frozen(SystemTime::now());
        let local = issuer(&clock);
        let jwks = local.jwks().to_string();
        let auth = JwksAuth::new(
            jwks.as_bytes(),
            vec![local.issuer()],
            Arc::new(clock.clone()),
        )
        .unwrap();

        let token = mint(&local, KEY_VAULT_AUDIENCES[0], &["Key Vault Secrets User"]);
        let caller = auth.caller(Some(&token)).await.unwrap();
        assert_eq!(
            caller.object_id.as_deref(),
            Some("00000000-0000-0000-0000-0000000000aa")
        );
        assert_eq!(
            caller.roles.into_iter().collect::<Vec<_>>(),
            [KeyVaultRole::SecretsUser]
        );

        let storage = mint(&local, "https://storage.azure.com", &[]);
        let unsigned = format!(
            "Bearer {}",
            unsigned_token(
                &serde_json::json!({"iss": local.issuer(), "aud": KEY_VAULT_AUDIENCES[0]})
            )
        );
        for header in [
            storage.as_str(),
            unsigned.as_str(),
            "Bearer x.y.z",
            "Basic abc",
        ] {
            assert_eq!(auth.caller(Some(header)).await, None, "{header}");
        }
        assert_eq!(auth.caller(None).await, None);
        clock.advance(Duration::from_secs(7200));
        assert_eq!(auth.caller(Some(&token)).await, None, "expired");
    }

    #[tokio::test]
    async fn named_vault_hosts_add_the_vault_domain_audience_for_their_suffix() {
        let clock = TestClock::frozen(SystemTime::now());
        let local = issuer(&clock);
        let jwks = local.jwks().to_string();
        let new = || {
            JwksAuth::new(
                jwks.as_bytes(),
                vec![local.issuer()],
                Arc::new(clock.clone()),
            )
            .unwrap()
        };
        let default = new();
        let custom = new().with_vault_suffix(VaultSuffix::parse("dev.localhost").unwrap());
        let token = mint(&local, "https://vault.azcipher.localhost:8443", &[]);
        assert!(default.caller(Some(&token)).await.is_some());
        assert_eq!(custom.caller(Some(&token)).await, None);
        let token = mint(&local, "https://vault.dev.localhost:8443", &[]);
        assert!(custom.caller(Some(&token)).await.is_some());
        for audience in KEY_VAULT_AUDIENCES {
            assert!(
                default
                    .caller(Some(&mint(&local, audience, &[])))
                    .await
                    .is_some()
            );
        }
        for audience in ["https://vault.other.localhost", "https://storage.azure.com"] {
            assert_eq!(
                default.caller(Some(&mint(&local, audience, &[]))).await,
                None
            );
        }
    }

    #[tokio::test]
    async fn remote_jwks_url_auto_refreshes_across_key_rotation() {
        use std::sync::RwLock;
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

        let clock = TestClock::frozen(SystemTime::now());
        let key1 = issuer(&clock);
        let key2 = issuer(&clock);
        let stranger = issuer(&clock);

        let active_jwks = Arc::new(RwLock::new(key1.jwks().to_string()));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server_jwks = Arc::clone(&active_jwks);
        let server = tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let mut req_buf = [0u8; 1024];
                let _ = stream.read(&mut req_buf).await;
                let body = server_jwks.read().unwrap().clone();
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = stream.write_all(resp.as_bytes()).await;
            }
        });

        let uri = JwksAuth::parse_url(&format!("http://{addr}/keys")).unwrap();
        assert!(JwksAuth::parse_url("http://example.com/keys").is_err());
        assert!(JwksAuth::parse_url("https://example.com/keys").is_ok());

        let auth = JwksAuth::with_remote(
            uri,
            vec![key1.issuer()],
            None,
            Arc::new(clock.clone()),
            RemoteJwksOptions {
                miss_interval: Duration::ZERO,
                retry_delay: Duration::ZERO,
                retry_max_delay: Duration::ZERO,
                ..RemoteJwksOptions::default()
            },
        )
        .unwrap();

        let tok1 = mint(
            &key1,
            KEY_VAULT_AUDIENCES[0],
            &["Key Vault Secrets Officer"],
        );
        let caller1 = auth.caller(Some(&tok1)).await.unwrap();
        assert_eq!(
            caller1.roles.into_iter().collect::<Vec<_>>(),
            [KeyVaultRole::SecretsOfficer]
        );

        // Rotate upstream JWKS to key2 (simulating Azguard restart or key rotation).
        *active_jwks.write().unwrap() = key2.jwks().to_string();

        let tok2 = mint(&key2, KEY_VAULT_AUDIENCES[1], &["Key Vault Secrets User"]);
        let caller2 = auth.caller(Some(&tok2)).await.unwrap();
        assert_eq!(
            caller2.roles.into_iter().collect::<Vec<_>>(),
            [KeyVaultRole::SecretsUser]
        );

        let bad = mint(
            &stranger,
            KEY_VAULT_AUDIENCES[0],
            &["Key Vault Administrator"],
        );
        assert_eq!(auth.caller(Some(&bad)).await, None);

        server.abort();
    }
}
