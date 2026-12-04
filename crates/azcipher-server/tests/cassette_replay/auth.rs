//! `auth-and-versions.json` plus host routing and transport edges.

use crate::support::*;
use azcipher_server::{AuthMode, CallerIdentity, KeyVaultRole, ServiceConfig, VaultRequest};
use serde_json::json;

#[test]
fn auth_and_versions() {
    let cassette = Cassette::load("auth-and-versions");
    let mut harness = Harness::new();
    for name in ["probe-a", "probe-b"] {
        let reply = harness.send(
            "PUT",
            &format!("/secrets/{name}"),
            Some(json!({"value": "x"})),
        );
        assert_eq!(reply.status, 200);
    }

    let token = harness.authorization.take();
    let reply = harness.send("GET", "/secrets/probe", None);
    cassette.check("unauthenticated_challenge", &reply);
    harness.authorization = token;

    let missing = VaultRequest::new("GET", HOST, "/secrets", harness.now())
        .with_header("authorization", harness.authorization.as_deref().unwrap());
    cassette.check("missing_api_version", &harness.send_raw(missing));
    for (step, version) in [
        ("unknown_api_version", "2099-01-01"),
        ("malformed_api_version", "not-a-version"),
    ] {
        let path = format!("/secrets?api-version={version}");
        cassette.check(step, &harness.send("GET", &path, None));
    }
    for (step, version) in [
        ("list_secrets_v_7_4", "7.4"),
        ("list_secrets_v_7_5", "7.5"),
        ("list_secrets_v_7_6", "7.6"),
        ("list_secrets_v_2025_07_01", "2025-07-01"),
    ] {
        let path = format!("/secrets?maxresults=1&api-version={version}");
        let reply = harness.send("GET", &path, None);
        cassette.check(step, &reply);
        assert!(
            reply
                .str("/nextLink")
                .contains(&format!("api-version={version}"))
        );
    }

    let malformed = harness
        .request("PUT", "/secrets/bad-json")
        .with_body("{not json");
    cassette.check("malformed_json_body", &harness.send_raw(malformed));
    cassette.finish();
}

#[test]
fn jwks_mode_trusts_only_edge_verified_identities_and_off_mode_never_challenges() {
    let jwks = Harness::with(ServiceConfig {
        auth: AuthMode::Jwks,
        ..ServiceConfig::default()
    });
    assert_eq!(jwks.send("GET", "/secrets", None).status, 401);
    // An edge-verified caller cannot cross a socket; `http_replay` signs real tokens instead.
    if !crate::HTTP_DRIVER {
        let verified = jwks
            .request("GET", "/secrets")
            .with_caller(CallerIdentity::with_roles(
                None,
                [KeyVaultRole::SecretsUser],
            ));
        assert_eq!(jwks.send_raw(verified).status, 200);
    }

    let mut off = Harness::with(ServiceConfig {
        auth: AuthMode::Off,
        ..ServiceConfig::default()
    });
    off.authorization = None;
    assert_eq!(off.send("GET", "/secrets", None).status, 200);
}

#[test]
fn named_vaults_are_isolated_and_identifiers_echo_the_called_host_and_port() {
    let harness = Harness::with(ServiceConfig {
        vaults: vec!["team-a".to_owned()],
        ..ServiceConfig::default()
    });
    let host = "team-a.vault.localhost:10020";
    let send = |host: &str, method: &str, path: &str, body: Option<serde_json::Value>| {
        let mut request = harness.request(method, path);
        request.host = host.to_owned();
        if let Some(body) = body {
            request = request.with_body(body.to_string());
        }
        harness.send_raw(request)
    };
    for name in ["a", "b"] {
        let reply = send(
            host,
            "PUT",
            &format!("/secrets/{name}"),
            Some(json!({"value": "v"})),
        );
        assert!(
            reply
                .str("/id")
                .starts_with("https://team-a.vault.localhost:10020/secrets/")
        );
    }
    let page = send(host, "GET", "/secrets?maxresults=1", None);
    assert!(page.str("/nextLink").starts_with(
        "https://team-a.vault.localhost:10020/secrets?api-version=2025-07-01&$skiptoken="
    ));
    let default_vault = send(HOST, "GET", "/secrets/a", None);
    assert_eq!(default_vault.error_code(), Some("SecretNotFound"));
    for foreign in ["team-b.vault.localhost:10020", "example.vault.azure.net"] {
        let reply = send(foreign, "GET", "/secrets", None);
        assert_eq!(reply.status, 400, "{foreign}");
        assert_eq!(reply.error_code(), Some("BadParameter"));
    }
}

#[test]
fn unrouted_paths_get_the_static_not_found_page() {
    let harness = Harness::new();
    for (method, path) in [("GET", "/vaults"), ("PUT", "/secrets"), ("GET", "/")] {
        let reply = harness.send(method, path, None);
        assert_eq!(reply.status, 404, "{method} {path}");
        assert_eq!(reply.header("content-type"), Some("text/html"));
    }
}
