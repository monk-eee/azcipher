//! Paged list envelopes, `maxresults`, and opaque `$skiptoken` continuation tokens.

use crate::bytes::Base64Url;
use crate::error::KeyVaultError;
use crate::host::VaultHost;
use crate::versions::ApiVersion;
use serde::{Deserialize, Serialize};
use std::str::FromStr;

/// The `{"value":[...],"nextLink":...}` envelope. `nextLink` is always written, as `null` on
/// the last page, because every recorded list response carries the key.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct Page<T> {
    pub value: Vec<T>,
    #[serde(rename = "nextLink")]
    pub next_link: Option<String>,
}

/// The `maxresults` query parameter: 1 to 25 inclusive.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct MaxResults(u32);

impl MaxResults {
    pub const LIMIT: u32 = 25;
    /// Used when a list request omits `maxresults`.
    pub const DEFAULT: Self = Self(Self::LIMIT);

    pub const fn get(self) -> u32 {
        self.0
    }
}

impl FromStr for MaxResults {
    type Err = KeyVaultError;

    fn from_str(raw: &str) -> Result<Self, Self::Err> {
        match raw.parse::<u32>() {
            Ok(count) if (1..=Self::LIMIT).contains(&count) => Ok(Self(count)),
            _ => Err(KeyVaultError::invalid_max_results()),
        }
    }
}

/// An opaque `$skiptoken`. Azcipher encodes a store-defined resume marker as base64url, so
/// clients see an opaque value and tampered or foreign tokens are rejected.
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub struct ContinuationToken {
    marker: String,
    encoded: String,
}

impl ContinuationToken {
    /// Upper bound on an incoming encoded token, so hostile query strings are not decoded.
    pub const MAX_ENCODED_LEN: usize = 1024;

    pub fn from_marker(marker: &str) -> Self {
        Self {
            marker: marker.to_owned(),
            encoded: Base64Url::new(marker.as_bytes().to_vec()).encode(),
        }
    }

    /// The store-defined position to resume from.
    pub fn marker(&self) -> &str {
        &self.marker
    }

    /// The opaque value written into `nextLink`.
    pub fn as_str(&self) -> &str {
        &self.encoded
    }
}

impl FromStr for ContinuationToken {
    type Err = KeyVaultError;

    fn from_str(raw: &str) -> Result<Self, Self::Err> {
        if raw.is_empty() || raw.len() > Self::MAX_ENCODED_LEN {
            return Err(KeyVaultError::invalid_skip_token());
        }
        Base64Url::decode(raw)
            .and_then(|bytes| String::from_utf8(bytes.into_bytes()).ok())
            .filter(|marker| !marker.is_empty())
            .map(|marker| Self::from_marker(&marker))
            .ok_or_else(KeyVaultError::invalid_skip_token)
    }
}

/// Builds `nextLink` in the recorded shape:
/// `https://<host><path>?api-version=<v>&$skiptoken=<token>&maxresults=<n>`.
pub fn next_link(
    host: &VaultHost,
    path: &str,
    api_version: &ApiVersion,
    token: &ContinuationToken,
    max_results: Option<MaxResults>,
) -> String {
    let mut link = format!(
        "{}{path}?api-version={api_version}&$skiptoken={}",
        host.base_url(),
        token.as_str()
    );
    if let Some(max) = max_results {
        link.push_str(&format!("&maxresults={}", max.get()));
    }
    link
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::versions::{ApiVersionPolicy, Domain};

    #[test]
    fn max_results_matches_the_recorded_bounds() {
        assert_eq!("1".parse::<MaxResults>().unwrap().get(), 1);
        assert_eq!("25".parse::<MaxResults>().unwrap().get(), 25);
        for bad in ["0", "26", "abc", "-1", ""] {
            let error = bad.parse::<MaxResults>().unwrap_err();
            assert_eq!(error.message(), "invalid maxresults", "{bad}");
        }
    }

    #[test]
    fn continuation_tokens_round_trip_and_reject_tampering() {
        let token = ContinuationToken::from_marker("rec-sec-alpha");
        let parsed: ContinuationToken = token.as_str().parse().unwrap();
        assert_eq!(parsed.marker(), "rec-sec-alpha");
        assert_eq!(parsed, token);
        for bad in [
            "",
            "!!!",
            "_w",
            &"A".repeat(ContinuationToken::MAX_ENCODED_LEN + 1),
        ] {
            let error = bad.parse::<ContinuationToken>().unwrap_err();
            assert_eq!(error.message(), "Invalid skip token", "{bad}");
        }
    }

    #[test]
    fn next_link_echoes_the_called_host_and_query_shape() {
        let policy = ApiVersionPolicy::bundled().unwrap();
        let version = policy.admit(Domain::Secrets, Some("2025-07-01")).unwrap();
        let host = VaultHost::parse("team-a.vault.localhost:10020").unwrap();
        let token = ContinuationToken::from_marker("b");
        let link = next_link(&host, "/secrets", &version, &token, "1".parse().ok());
        assert_eq!(
            link,
            "https://team-a.vault.localhost:10020/secrets?api-version=2025-07-01&$skiptoken=Yg&maxresults=1"
        );
    }

    #[test]
    fn the_last_page_writes_next_link_as_null() {
        let page: Page<u8> = Page {
            value: vec![],
            next_link: None,
        };
        assert_eq!(
            serde_json::to_string(&page).unwrap(),
            r#"{"value":[],"nextLink":null}"#
        );
    }
}
