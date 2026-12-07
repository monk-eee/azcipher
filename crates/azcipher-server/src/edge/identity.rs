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
use azuniverse_identity::{KeySet, ValidationMode, Validator, ValidatorConfig, bearer};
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
    validator: Validator,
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
        Ok(Self { validator })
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

    /// The verified caller for an `Authorization` header, or `None` to challenge.
    pub fn caller(&self, authorization: Option<&str>) -> Option<CallerIdentity> {
        let token = authorization.and_then(bearer)?;
        match self.validator.validate(token) {
            Ok(principal) => {
                let roles = principal
                    .trusted_roles()
                    .unwrap_or_default()
                    .iter()
                    .filter_map(|role| role.parse().ok());
                Some(CallerIdentity::with_roles(principal.oid.as_deref(), roles))
            }
            Err(rejected) => {
                telemetry::record(TokenRejected {
                    reason: rejected.reason(),
                });
                None
            }
        }
    }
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

    #[test]
    fn verified_tokens_carry_oid_and_roles_and_everything_else_is_challenged() {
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
        let caller = auth.caller(Some(&token)).unwrap();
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
            assert_eq!(auth.caller(Some(header)), None, "{header}");
        }
        assert_eq!(auth.caller(None), None);
        clock.advance(Duration::from_secs(7200));
        assert_eq!(auth.caller(Some(&token)), None, "expired");
    }
}
