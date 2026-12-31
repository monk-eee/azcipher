//! Bearer authentication, the recorded challenge, and caller identities ([ADR-0003]).
//!
//! Token *validation* belongs to `azuniverse-identity`. This module only decides whether a
//! request carries an identity: in [`AuthMode::Jwks`] the edge must supply one it verified;
//! in [`AuthMode::Basic`] any structurally well-formed JWT is accepted. Tokens are never
//! logged, stored, or echoed.
//!
//! [ADR-0003]: https://github.com/monk-eee/azcipher/blob/main/docs/adr.d/0003-key-vault-auth-and-challenge-verification.md

use azcipher_wire::Base64Url;
use std::collections::BTreeSet;
use std::fmt;
use std::str::FromStr;

/// `WWW-Authenticate` on every `401`, as recorded in `auth-and-versions.json`.
pub const BEARER_CHALLENGE: &str = "Bearer authorization=\"https://login.microsoftonline.com/00000000-0000-0000-0000-000000000000\", resource=\"https://vault.azure.net\"";

/// [`BEARER_CHALLENGE`] naming another resource, for the named vault hosts ([ADR-0013]).
///
/// [ADR-0013]: https://github.com/monk-eee/azcipher/blob/main/docs/adr.d/0013-serve-vaults-at-named-local-hosts.md
pub fn bearer_challenge(resource: &str) -> String {
    format!(
        "Bearer authorization=\"https://login.microsoftonline.com/00000000-0000-0000-0000-000000000000\", resource=\"{resource}\""
    )
}

/// Upper bound on a bearer token, so hostile headers are not decoded.
const MAX_TOKEN_LEN: usize = 16 * 1024;

/// `--auth off|basic|jwks`.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum AuthMode {
    /// No token required.
    Off,
    /// Any structurally well-formed JWT.
    #[default]
    Basic,
    /// Only identities the edge verified against the configured JWKS.
    Jwks,
}

/// `--authz off|roles`.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum AuthzMode {
    #[default]
    Off,
    /// Minimal Key Vault RBAC from token `roles` claims and `[[rbac]]` seed entries.
    Roles,
}

/// The built-in Key Vault data-plane roles Azcipher emulates.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub enum KeyVaultRole {
    SecretsUser,
    SecretsOfficer,
    CryptoUser,
    CryptoOfficer,
    CertificatesOfficer,
    Administrator,
}

impl KeyVaultRole {
    pub const ALL: [Self; 6] = [
        Self::SecretsUser,
        Self::SecretsOfficer,
        Self::CryptoUser,
        Self::CryptoOfficer,
        Self::CertificatesOfficer,
        Self::Administrator,
    ];

    /// The Azure role name, as written in `[[rbac]]` and token `roles` claims.
    pub const fn name(self) -> &'static str {
        match self {
            Self::SecretsUser => "Key Vault Secrets User",
            Self::SecretsOfficer => "Key Vault Secrets Officer",
            Self::CryptoUser => "Key Vault Crypto User",
            Self::CryptoOfficer => "Key Vault Crypto Officer",
            Self::CertificatesOfficer => "Key Vault Certificates Officer",
            Self::Administrator => "Key Vault Administrator",
        }
    }
}

impl fmt::Display for KeyVaultRole {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.name())
    }
}

/// An unknown role name.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct UnknownRole(pub String);

impl fmt::Display for UnknownRole {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "unknown Key Vault role: {}", self.0)
    }
}

impl std::error::Error for UnknownRole {}

impl FromStr for KeyVaultRole {
    type Err = UnknownRole;

    fn from_str(raw: &str) -> Result<Self, Self::Err> {
        Self::ALL
            .into_iter()
            .find(|role| role.name().eq_ignore_ascii_case(raw.trim()))
            .ok_or_else(|| UnknownRole(raw.to_owned()))
    }
}

/// Who is calling. Holds claims only, never the token.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct CallerIdentity {
    pub authenticated: bool,
    /// The `oid` claim (or `sub`), matched against `[[rbac]]` entries.
    pub object_id: Option<String>,
    /// The `tid` claim, the tenant a directory resolves the caller in.
    pub tenant_id: Option<String>,
    pub roles: BTreeSet<KeyVaultRole>,
}

impl CallerIdentity {
    /// An authenticated caller with no claims, used when `--auth off`.
    pub fn anonymous() -> Self {
        Self {
            authenticated: true,
            ..Self::default()
        }
    }

    pub fn with_roles(
        object_id: Option<&str>,
        roles: impl IntoIterator<Item = KeyVaultRole>,
    ) -> Self {
        Self {
            authenticated: true,
            object_id: object_id.map(str::to_owned),
            tenant_id: None,
            roles: roles.into_iter().collect(),
        }
    }

    /// The same caller, resolved in tenant `tenant_id`.
    #[must_use]
    pub fn in_tenant(mut self, tenant_id: Option<&str>) -> Self {
        self.tenant_id = tenant_id.map(str::to_owned);
        self
    }

    /// Reads a structurally well-formed `Authorization: Bearer <jwt>` header: three segments,
    /// a JSON object header and payload, and a base64url signature. The signature is not
    /// verified. Unknown role names in the `roles` claim are ignored.
    pub fn from_bearer(authorization: &str) -> Option<Self> {
        let (scheme, token) = authorization.trim().split_once(' ')?;
        let token = token.trim();
        if !scheme.eq_ignore_ascii_case("bearer") || token.len() > MAX_TOKEN_LEN {
            return None;
        }
        let mut parts = token.split('.');
        let (Some(header), Some(payload), Some(signature), None) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            return None;
        };
        object(header)?;
        let claims = object(payload)?;
        if !signature.is_empty() {
            Base64Url::decode(signature)?;
        }
        let claim = |name: &str| claims.get(name).and_then(serde_json::Value::as_str);
        let roles = claims
            .get("roles")
            .and_then(serde_json::Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(serde_json::Value::as_str)
            .filter_map(|role| role.parse().ok())
            .collect();
        Some(Self {
            authenticated: true,
            object_id: claim("oid").or_else(|| claim("sub")).map(str::to_owned),
            tenant_id: claim("tid").map(str::to_owned),
            roles,
        })
    }
}

fn object(segment: &str) -> Option<serde_json::Map<String, serde_json::Value>> {
    if segment.is_empty() {
        return None;
    }
    let bytes = Base64Url::decode(segment)?;
    match serde_json::from_slice(bytes.as_bytes()).ok()? {
        serde_json::Value::Object(map) => Some(map),
        _ => None,
    }
}

/// Decides who is calling under `mode`, or `None` for the `401` challenge.
pub(crate) fn authenticate(
    mode: AuthMode,
    verified: Option<&CallerIdentity>,
    authorization: Option<&str>,
) -> Option<CallerIdentity> {
    let verified = verified.filter(|caller| caller.authenticated).cloned();
    let bearer = || authorization.and_then(CallerIdentity::from_bearer);
    match mode {
        AuthMode::Off => Some(
            verified
                .or_else(bearer)
                .unwrap_or_else(CallerIdentity::anonymous),
        ),
        AuthMode::Basic => verified.or_else(bearer),
        AuthMode::Jwks => verified,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn segment(json: &str) -> String {
        Base64Url::new(json.as_bytes().to_vec()).encode()
    }

    fn token(payload: &str) -> String {
        format!(
            "Bearer {}.{}.c2ln",
            segment(r#"{"alg":"RS256"}"#),
            segment(payload)
        )
    }

    #[test]
    fn basic_mode_accepts_well_formed_jwts_and_reads_oid_and_roles() {
        let header = token(
            r#"{"oid":"00000000-0000-0000-0000-000000000001","roles":["Key Vault Secrets User","Reader"]}"#,
        );
        let caller = authenticate(AuthMode::Basic, None, Some(&header)).unwrap();
        assert_eq!(
            caller.object_id.as_deref(),
            Some("00000000-0000-0000-0000-000000000001")
        );
        assert_eq!(caller.roles, BTreeSet::from([KeyVaultRole::SecretsUser]));
        assert!(format!("{caller:?}").find("c2ln").is_none());
    }

    #[test]
    fn malformed_tokens_are_challenged() {
        for header in [
            "Basic abc".to_owned(),
            "Bearer".to_owned(),
            "Bearer a.b".to_owned(),
            format!("Bearer {}.{}.c2ln.x", segment("{}"), segment("{}")),
            format!("Bearer {}.{}.!!", segment("{}"), segment("{}")),
            format!("Bearer {}.{}.", segment("{}"), segment("[1]")),
            format!("Bearer .{}.", segment("{}")),
        ] {
            assert_eq!(
                authenticate(AuthMode::Basic, None, Some(&header)),
                None,
                "{header}"
            );
        }
        assert_eq!(authenticate(AuthMode::Basic, None, None), None);
    }

    #[test]
    fn jwks_mode_requires_an_edge_verified_identity_and_off_mode_never_challenges() {
        let header = token(r#"{"oid":"x"}"#);
        assert_eq!(authenticate(AuthMode::Jwks, None, Some(&header)), None);
        let verified = CallerIdentity::with_roles(Some("x"), [KeyVaultRole::Administrator]);
        assert_eq!(
            authenticate(AuthMode::Jwks, Some(&verified), None),
            Some(verified.clone())
        );
        assert_eq!(
            authenticate(AuthMode::Off, None, None),
            Some(CallerIdentity::anonymous())
        );
        assert_eq!(
            authenticate(AuthMode::Off, Some(&verified), None),
            Some(verified)
        );
    }

    #[test]
    fn the_challenge_names_the_given_resource_in_the_recorded_shape() {
        assert_eq!(
            bearer_challenge("https://vault.azure.net"),
            BEARER_CHALLENGE
        );
        assert!(
            bearer_challenge("https://vault.azcipher.localhost:8443")
                .ends_with(", resource=\"https://vault.azcipher.localhost:8443\"")
        );
    }

    #[test]
    fn role_names_round_trip_case_insensitively() {
        for role in KeyVaultRole::ALL {
            assert_eq!(role.name().to_uppercase().parse::<KeyVaultRole>(), Ok(role));
            assert_eq!(role.to_string(), role.name());
        }
        assert!("Key Vault Reader".parse::<KeyVaultRole>().is_err());
    }
}
