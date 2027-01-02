//! Checks shared by every outbound URL flag (`--jwks-url`, `--jwks-source`, `--directory-url`).

use azuniverse_http::Uri;
use ohno::{AppError, IntoAppError as _, app_err};

/// Validates the URL given to `flag`: `https://`, or plain `http://` only when it points at
/// loopback (`localhost`, `127.0.0.1`, `[::1]`).
pub fn https_unless_loopback(raw: &str, flag: &str) -> Result<Uri, AppError> {
    let parsed = raw
        .parse::<hyper::Uri>()
        .into_app_err(format!("{flag} is not a valid URL"))?;
    let scheme = parsed
        .scheme_str()
        .ok_or_else(|| app_err!("{flag} must include http:// or https://"))?;
    let host = parsed
        .host()
        .filter(|host| !host.is_empty())
        .ok_or_else(|| app_err!("{flag} must include a host"))?;
    let loopback = host.eq_ignore_ascii_case("localhost")
        || host
            .trim_matches(['[', ']'])
            .parse::<std::net::IpAddr>()
            .is_ok_and(|address| address.is_loopback());
    if !scheme.eq_ignore_ascii_case("https") && !(scheme.eq_ignore_ascii_case("http") && loopback) {
        return Err(app_err!(
            "{flag} must use https:// unless it points at loopback"
        ));
    }
    Uri::try_from(raw).into_app_err(format!("{flag} is not a valid URL"))
}
