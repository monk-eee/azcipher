//! `--auth jwks`: bearer tokens verified by `azuniverse-identity` at the edge ([ADR-0003]).
//!
//! The edge validates the signature, issuer, audience and time window, then hands
//! [`VaultService`](crate::VaultService) only the verified claims. A rejected token yields no
//! identity, so the service answers with its recorded `401` challenge. Roles come only from a
//! verified token. Tokens are never logged; only the rejection reason is.
//!
//! Several token sources may be trusted at once ([ADR-0015]). Each pairs one key set, a file or
//! a live URL, with the issuers it signs for, and a token is verified only against the key set
//! of the issuer it names. One source's keys therefore never accept a token claiming another
//! source's issuer, and a source that is down affects only its own issuers' tokens.
//!
//! [ADR-0003]: https://github.com/monk-eee/azcipher/blob/main/docs/adr.d/0003-key-vault-auth-and-challenge-verification.md
//! [ADR-0015]: https://github.com/monk-eee/azcipher/blob/main/docs/adr.d/0015-trust-several-token-sources.md

use crate::telemetry::{self, TokenRejected};
use crate::{CallerIdentity, Clock};
use azcipher_wire::{Base64Url, VaultSuffix};
use azuniverse_http::Uri;
use azuniverse_identity::{
    Claims, JwksCache, JwtError, KeySet, MAX_TOKEN_BYTES, Principal, Rejected, RemoteJwksOptions,
    RemoteJwksValidator, ValidationMode, Validator, ValidatorConfig, bearer,
};
use ohno::{AppError, IntoAppError as _, app_err};
use std::path::{Path, PathBuf};
use std::sync::Arc;

/// Audiences a Key Vault data-plane token carries: the resource and its first-party app id.
pub const KEY_VAULT_AUDIENCES: [&str; 2] = [
    "https://vault.azure.net",
    "cfa8b339-82a2-471a-a3c9-0fc0be7a4093",
];

/// Largest JWKS document read from a file.
const MAX_JWKS_FILE_BYTES: u64 = 1024 * 1024;

/// Where a token source's keys come from.
#[derive(Debug, Clone)]
pub enum KeySource {
    /// A JWKS document read once at startup, for example one `azuniverse` issued.
    File(PathBuf),
    /// A live JWKS URL, fetched on the first unknown key id and refreshed on key rotation.
    Url(Uri),
}

/// One trusted token source: a key set and the issuers whose tokens it signs.
#[derive(Debug, Clone)]
pub struct TokenSource {
    pub keys: KeySource,
    pub issuers: Vec<String>,
}

impl TokenSource {
    /// Parses a `--jwks-source` value: `url=<URL>` or `file=<PATH>` and one or more
    /// `issuer=<ISSUER>`, separated by commas. Values can't contain a comma.
    pub fn parse(spec: &str) -> Result<Self, String> {
        let mut keys = None;
        let mut issuers = Vec::new();
        for part in spec.split(',') {
            let (name, value) = part
                .split_once('=')
                .ok_or_else(|| format!("`{part}` is not `name=value`"))?;
            let value = value.trim();
            if value.is_empty() {
                return Err(format!("`{name}` has no value"));
            }
            let source = match name.trim() {
                "issuer" => {
                    issuers.push(value.to_owned());
                    continue;
                }
                "url" => KeySource::Url(
                    super::outbound::https_unless_loopback(value, "--jwks-source url=")
                        .map_err(|error| error.to_string())?,
                ),
                "file" => KeySource::File(PathBuf::from(value)),
                other => {
                    return Err(format!(
                        "unknown field `{other}`; use url=, file= and issuer="
                    ));
                }
            };
            if keys.replace(source).is_some() {
                return Err("give exactly one url= or file=".to_owned());
            }
        }
        let keys = keys.ok_or("give exactly one url= or file=")?;
        if issuers.is_empty() {
            return Err("give at least one issuer=".to_owned());
        }
        Ok(Self { keys, issuers })
    }
}

/// A source's issuers and the validator holding its keys.
#[derive(Debug)]
struct Trusted {
    issuers: Vec<String>,
    keys: TrustedKeys,
}

#[derive(Debug)]
enum TrustedKeys {
    Fixed(Validator),
    Live(RemoteJwksValidator),
}

impl Trusted {
    fn signs_for(&self, issuer: &str) -> bool {
        self.issuers.iter().any(|own| same_issuer(own, issuer))
    }

    async fn validate(
        &self,
        token: &str,
        accept: impl Fn(&str) -> bool,
    ) -> Result<Principal, Rejected> {
        match &self.keys {
            TrustedKeys::Fixed(validator) => validator.validate_with(token, accept),
            TrustedKeys::Live(validator) => validator.validate_with(token, accept).await,
        }
    }
}

/// Issuers compare as the validator compares them: exactly, ignoring trailing slashes.
fn same_issuer(left: &str, right: &str) -> bool {
    left.trim_end_matches('/') == right.trim_end_matches('/')
}

/// The unverified `iss` claim, read only to choose the source that must verify the token.
fn claimed_issuer(token: &str) -> Result<Option<String>, Rejected> {
    let malformed = Rejected::Jwt(JwtError::Malformed);
    if token.len() > MAX_TOKEN_BYTES {
        return Err(malformed);
    }
    let payload = token.split('.').nth(1).ok_or(malformed)?;
    let payload = Base64Url::decode(payload).ok_or(malformed)?;
    let claims: Claims = serde_json::from_slice(payload.as_bytes()).map_err(|_| malformed)?;
    Ok(claims.iss)
}

fn config(issuers: Vec<String>) -> ValidatorConfig {
    ValidatorConfig {
        mode: ValidationMode::Jwks,
        issuers,
        audiences: KEY_VAULT_AUDIENCES.map(str::to_owned).to_vec(),
        ..ValidatorConfig::default()
    }
}

/// `--auth jwks` validation over every trusted token source.
#[derive(Debug, Default)]
pub struct JwksAuth {
    sources: Vec<Trusted>,
    vault_suffix: VaultSuffix,
}

impl JwksAuth {
    /// A validator for tokens from `issuers` signed by a key in `jwks` (a JWKS JSON document).
    pub fn new(jwks: &[u8], issuers: Vec<String>, clock: Arc<dyn Clock>) -> Result<Self, AppError> {
        Self::default().trust_keys(jwks, issuers, clock)
    }

    /// Also trusts `source`, reading a file source now.
    pub fn trust(self, source: &TokenSource, clock: Arc<dyn Clock>) -> Result<Self, AppError> {
        match &source.keys {
            KeySource::File(path) => {
                let document = Self::read_file(path)?;
                let keys = KeySet::from_jwks(&document)
                    .map_err(|reason| app_err!("invalid JWKS in {}: {reason}", path.display()))?;
                self.trust_key_set(keys, source.issuers.clone(), clock)
            }
            KeySource::Url(uri) => self.trust_url(
                uri.clone(),
                source.issuers.clone(),
                clock,
                RemoteJwksOptions::default(),
            ),
        }
    }

    /// Also trusts tokens from `issuers` signed by a key in `jwks` (a JWKS JSON document).
    pub fn trust_keys(
        self,
        jwks: &[u8],
        issuers: Vec<String>,
        clock: Arc<dyn Clock>,
    ) -> Result<Self, AppError> {
        let keys = KeySet::from_jwks(jwks).map_err(|reason| app_err!("invalid JWKS: {reason}"))?;
        self.trust_key_set(keys, issuers, clock)
    }

    fn trust_key_set(
        self,
        keys: KeySet,
        issuers: Vec<String>,
        clock: Arc<dyn Clock>,
    ) -> Result<Self, AppError> {
        let validator = Validator::new(config(issuers.clone()), keys, clock)
            .into_app_err("invalid --auth jwks")?;
        self.push(issuers, TrustedKeys::Fixed(validator))
    }

    /// Also trusts tokens from `issuers` signed by a key at the live JWKS URL `uri`, fetched on
    /// the first unknown key id and refreshed, with back-off, when keys rotate.
    pub fn trust_url(
        self,
        uri: Uri,
        issuers: Vec<String>,
        clock: Arc<dyn Clock>,
        options: RemoteJwksOptions,
    ) -> Result<Self, AppError> {
        let http_clock = tick::Clock::new_tokio();
        let client = azuniverse_http::client(&http_clock, options.attempt_timeout)
            .into_app_err("could not build outbound HTTP client for a JWKS URL")?;
        let cache = Arc::new(
            JwksCache::new(client, uri, http_clock, options)
                .into_app_err("invalid JWKS URL cache configuration")?,
        );
        let validator = RemoteJwksValidator::new(config(issuers.clone()), cache, clock)
            .into_app_err("invalid JWKS URL validator")?;
        self.push(issuers, TrustedKeys::Live(validator))
    }

    /// Adds a source unless another one already signs for one of its issuers, which would let
    /// either key set mint that issuer's tokens.
    fn push(mut self, issuers: Vec<String>, keys: TrustedKeys) -> Result<Self, AppError> {
        if let Some(issuer) = issuers
            .iter()
            .find(|issuer| self.sources.iter().any(|source| source.signs_for(issuer)))
        {
            return Err(app_err!(
                "token issuer {issuer} is given for two token sources; each issuer needs exactly one"
            ));
        }
        self.sources.push(Trusted { issuers, keys });
        Ok(self)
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

    /// The raw JWKS document at `path`, at most 1 MiB.
    pub fn read_file(path: &Path) -> Result<Vec<u8>, AppError> {
        use std::io::Read as _;
        let shown = path.display();
        let file = std::fs::File::open(path)
            .into_app_err_with(|| format!("could not open JWKS file {shown}"))?;
        let mut document = Vec::new();
        file.take(MAX_JWKS_FILE_BYTES + 1)
            .read_to_end(&mut document)
            .into_app_err_with(|| format!("could not read JWKS file {shown}"))?;
        if document.len() as u64 > MAX_JWKS_FILE_BYTES {
            return Err(app_err!("JWKS file {shown} is larger than 1 MiB"));
        }
        Ok(document)
    }

    /// Validates a JWKS URL: requires `https://` unless pointing at loopback (`localhost`,
    /// `127.0.0.1`, `[::1]`).
    pub fn parse_url(raw: &str) -> Result<Uri, AppError> {
        super::outbound::https_unless_loopback(raw, "--jwks-url")
    }

    /// The verified caller for an `Authorization` header, or `None` to challenge.
    pub async fn caller(&self, authorization: Option<&str>) -> Option<CallerIdentity> {
        let token = authorization.and_then(bearer)?;
        let accept = |audience: &str| self.accepts_audience(audience);
        let outcome = match claimed_issuer(token) {
            Ok(Some(issuer)) => {
                match self.sources.iter().find(|source| source.signs_for(&issuer)) {
                    Some(source) => source.validate(token, accept).await,
                    None => Err(Rejected::InvalidIssuer),
                }
            }
            Ok(None) => Err(Rejected::InvalidIssuer),
            Err(rejected) => Err(rejected),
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
    CallerIdentity::with_roles(principal.oid.as_deref(), roles).in_tenant(principal.tid.as_deref())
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
        issuer_at(key, "http://127.0.0.1:10011", clock)
    }

    /// An issuer at `base_url` signing with `key`; two issuers may share a key.
    fn issuer_at(key: SigningKey, base_url: &str, clock: &TestClock) -> LocalIssuer {
        LocalIssuer::new(
            key,
            IssuerConfig {
                base_url: base_url.to_owned(),
                tenant: "00000000-0000-0000-0000-000000000000".to_owned(),
                token_ttl: Duration::from_secs(3600),
                clients: ClientPolicy::AnyClient,
                managed_identity: None,
            },
            Arc::new(clock.clone()),
        )
    }

    /// Serves each `(path, JWKS)` pair over loopback HTTP until aborted.
    async fn serve_jwks(
        documents: Vec<(&'static str, Arc<std::sync::RwLock<String>>)>,
    ) -> (std::net::SocketAddr, tokio::task::JoinHandle<()>) {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let mut request = [0u8; 1024];
                let read = stream.read(&mut request).await.unwrap_or(0);
                let request = String::from_utf8_lossy(&request[..read]);
                let path = request.split_whitespace().nth(1).unwrap_or_default();
                let body = documents
                    .iter()
                    .find(|(served, _)| *served == path)
                    .map(|(_, document)| document.read().unwrap().clone());
                let response = match body {
                    Some(body) => format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    ),
                    None => {
                        "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                            .to_owned()
                    }
                };
                let _ = stream.write_all(response.as_bytes()).await;
            }
        });
        (addr, server)
    }

    fn quick() -> RemoteJwksOptions {
        RemoteJwksOptions {
            miss_interval: Duration::ZERO,
            retry_delay: Duration::ZERO,
            retry_max_delay: Duration::ZERO,
            ..RemoteJwksOptions::default()
        }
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
            caller.tenant_id.as_deref(),
            Some("00000000-0000-0000-0000-000000000000"),
            "the directory resolves a verified caller in its token's tenant"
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

        let clock = TestClock::frozen(SystemTime::now());
        let key1 = issuer(&clock);
        let key2 = issuer(&clock);
        let stranger = issuer(&clock);

        let active_jwks = Arc::new(RwLock::new(key1.jwks().to_string()));
        let (addr, server) = serve_jwks(vec![("/keys", Arc::clone(&active_jwks))]).await;

        let uri = JwksAuth::parse_url(&format!("http://{addr}/keys")).unwrap();
        assert!(JwksAuth::parse_url("http://example.com/keys").is_err());
        assert!(JwksAuth::parse_url("https://example.com/keys").is_ok());

        let auth = JwksAuth::default()
            .trust_url(uri, vec![key1.issuer()], Arc::new(clock.clone()), quick())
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

    fn secrets_user(issuer: &LocalIssuer) -> String {
        mint(issuer, KEY_VAULT_AUDIENCES[0], &["Key Vault Secrets User"])
    }

    #[tokio::test]
    async fn each_source_vouches_only_for_its_own_issuers() {
        use std::sync::RwLock;
        let clock = TestClock::frozen(SystemTime::now());
        let (key_a, der_a) = SigningKey::generate().unwrap();
        let (key_b, der_b) = SigningKey::generate().unwrap();
        let host = issuer_at(key_a, "http://127.0.0.1:10011", &clock);
        let guard = issuer_at(key_b, "http://127.0.0.1:10050", &clock);
        let guard_v1 = issuer_at(
            SigningKey::from_pkcs8(&der_b).unwrap(),
            "http://127.0.0.1:10050/v1",
            &clock,
        );
        let forged_for_guard = issuer_at(
            SigningKey::from_pkcs8(&der_a).unwrap(),
            "http://127.0.0.1:10050",
            &clock,
        );
        let forged_for_host = issuer_at(
            SigningKey::from_pkcs8(&der_b).unwrap(),
            "http://127.0.0.1:10011",
            &clock,
        );

        let guard_jwks = Arc::new(RwLock::new(guard.jwks().to_string()));
        let (addr, server) = serve_jwks(vec![("/keys", guard_jwks)]).await;
        let guard_source = TokenSource::parse(&format!(
            "url=http://{addr}/keys,issuer={},issuer={}/",
            guard.issuer(),
            guard_v1.issuer()
        ))
        .unwrap();

        let auth = JwksAuth::new(
            host.jwks().to_string().as_bytes(),
            vec![host.issuer()],
            Arc::new(clock.clone()),
        )
        .unwrap()
        .trust(&guard_source, Arc::new(clock.clone()))
        .unwrap();

        assert!(auth.caller(Some(&secrets_user(&host))).await.is_some());
        assert!(auth.caller(Some(&secrets_user(&guard))).await.is_some());
        assert!(auth.caller(Some(&secrets_user(&guard_v1))).await.is_some());
        assert_eq!(
            auth.caller(Some(&secrets_user(&forged_for_guard))).await,
            None
        );
        assert_eq!(
            auth.caller(Some(&secrets_user(&forged_for_host))).await,
            None
        );

        server.abort();
    }

    #[tokio::test]
    async fn a_source_that_is_down_refuses_only_its_own_issuers() {
        let clock = TestClock::frozen(SystemTime::now());
        let host = issuer(&clock);
        let (key, _) = SigningKey::generate().unwrap();
        let absent = issuer_at(key, "http://127.0.0.1:10050", &clock);
        let closed = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = closed.local_addr().unwrap();
        drop(closed);

        let auth = JwksAuth::new(
            host.jwks().to_string().as_bytes(),
            vec![host.issuer()],
            Arc::new(clock.clone()),
        )
        .unwrap()
        .trust_url(
            JwksAuth::parse_url(&format!("http://{addr}/keys")).unwrap(),
            vec![absent.issuer()],
            Arc::new(clock.clone()),
            quick(),
        )
        .unwrap();

        assert_eq!(auth.caller(Some(&secrets_user(&absent))).await, None);
        assert!(auth.caller(Some(&secrets_user(&host))).await.is_some());
    }

    #[test]
    fn an_issuer_belongs_to_exactly_one_source() {
        let clock = TestClock::frozen(SystemTime::now());
        let first = issuer(&clock);
        let second = issuer(&clock);
        let error = JwksAuth::new(
            first.jwks().to_string().as_bytes(),
            vec![first.issuer()],
            Arc::new(clock.clone()),
        )
        .unwrap()
        .trust_keys(
            second.jwks().to_string().as_bytes(),
            vec![format!("{}/", first.issuer())],
            Arc::new(clock.clone()),
        )
        .unwrap_err();
        assert!(error.to_string().contains("two token sources"), "{error}");
    }

    #[test]
    fn token_source_specs_name_one_key_set_and_its_issuers() {
        let source = TokenSource::parse(
            "url=http://127.0.0.1:10050/keys,issuer=https://a/,issuer=https://b",
        )
        .unwrap();
        assert_eq!(source.issuers, ["https://a/", "https://b"]);
        assert!(matches!(source.keys, KeySource::Url(_)));
        let source = TokenSource::parse("file=keys.json,issuer=https://a").unwrap();
        assert!(matches!(source.keys, KeySource::File(path) if path == Path::new("keys.json")));
        assert_eq!(source.issuers, ["https://a"]);
        for bad in [
            "url=http://127.0.0.1/keys",
            "issuer=https://a",
            "url=http://127.0.0.1/keys,file=keys.json,issuer=https://a",
            "url=http://127.0.0.1/keys,url=http://127.0.0.1/other,issuer=https://a",
            "url=http://127.0.0.1/keys,issuer=",
            "url=http://127.0.0.1/keys,tenant=x,issuer=https://a",
            "url=http://example.com/keys,issuer=https://a",
            "url=http://127.0.0.1/keys,https://a",
            "",
        ] {
            assert!(TokenSource::parse(bad).is_err(), "{bad} should be refused");
        }
    }
}
