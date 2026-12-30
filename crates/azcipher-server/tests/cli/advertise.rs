//! `serve --advertise-host` (hosts-file mode): startup validation, routing and identifiers for
//! advertised names, the `--tls-generate` SAN, `/status`, and `doctor` resolution checks.

use super::{
    Server, Value, azcipher, exchange, json_body, rustls, scratch, stderr, stdout,
    trusting_local_ca, vault, vault_at,
};

#[test]
fn serve_refuses_invalid_advertise_hosts_before_starting() {
    for host in [
        "https://myvault.vault.azure.net",
        "myvault.vault.azure.net/keys",
        "my vault.vault.azure.net",
        "myvault.vault.azure.net:0",
        "127.0.0.1",
        "myvault",
        "team-a.vault.localhost",
    ] {
        // Standard input is closed, so a wrongly accepted host still exits promptly.
        let output = azcipher(&[
            "serve",
            "--in-memory",
            "--insecure-http",
            "--port",
            "0",
            "--admin-port",
            "0",
            "--shutdown-on-stdin-eof",
            "--advertise-host",
            host,
        ]);
        assert_eq!(output.status.code(), Some(2), "{host}: {}", stderr(&output));
        assert!(stderr(&output).contains("--advertise-host"), "{host}");
        assert!(stdout(&output).is_empty(), "{host}");
    }
}

#[test]
fn serve_with_advertise_host_routes_and_echoes_the_advertised_names() {
    let server = Server::start(&[
        "--insecure-http",
        "--vault",
        "team-a",
        "--advertise-host",
        "MyVault.vault.azure.net",
        "--advertise-host",
        "team-a.vault.azure.net:10020",
    ]);
    let advertised = "myvault.vault.azure.net";
    for name in ["hf-1", "hf-2"] {
        let set = vault_at(
            &server,
            advertised,
            "PUT",
            &format!("/secrets/{name}"),
            Some(r#"{"value":"hosts-file-value"}"#),
        );
        assert!(set.starts_with("HTTP/1.1 200"), "{set}");
        let id = json_body(&set)["id"].as_str().unwrap().to_owned();
        assert!(
            id.starts_with(&format!("https://{advertised}/secrets/{name}/")),
            "{id}"
        );
    }
    let key = json_body(&vault_at(
        &server,
        "myvault.vault.azure.net:10020",
        "POST",
        "/keys/hf-key/create",
        Some(r#"{"kty":"EC"}"#),
    ));
    let kid = key["key"]["kid"].as_str().unwrap();
    assert!(
        kid.starts_with("https://myvault.vault.azure.net:10020/keys/hf-key/"),
        "{kid}"
    );
    let page = json_body(&vault_at(
        &server,
        advertised,
        "GET",
        "/secrets?maxresults=1",
        None,
    ));
    let next = page["nextLink"].as_str().unwrap();
    assert!(
        next.starts_with(&format!("https://{advertised}/secrets?")),
        "{next}"
    );

    // The advertised name is the default vault; loopback callers still see loopback ids.
    let loopback = json_body(&vault(&server, "GET", "/secrets/hf-1", None));
    let id = loopback["id"].as_str().unwrap();
    assert!(
        id.starts_with("https://127.0.0.1:10020/secrets/hf-1/"),
        "{id}"
    );

    // A first label naming a `--vault` addresses that vault.
    let team = vault_at(
        &server,
        "team-a.vault.azure.net",
        "PUT",
        "/secrets/team-only",
        Some(r#"{"value":"team-value"}"#),
    );
    assert!(team.starts_with("HTTP/1.1 200"), "{team}");
    let read = vault_at(
        &server,
        "team-a.vault.localhost:10020",
        "GET",
        "/secrets/team-only",
        None,
    );
    assert!(read.starts_with("HTTP/1.1 200"), "{read}");
    let missing = vault(&server, "GET", "/secrets/team-only", None);
    assert!(missing.starts_with("HTTP/1.1 404"), "{missing}");
    let foreign = vault_at(&server, "other.vault.azure.net", "GET", "/secrets", None);
    assert!(foreign.starts_with("HTTP/1.1 400"), "{foreign}");

    let admin_args = server.admin_args();
    let status: Value = serde_json::from_str(&stdout(&azcipher(
        &[
            &["status", "--json"][..],
            &admin_args.iter().map(String::as_str).collect::<Vec<_>>(),
        ]
        .concat(),
    )))
    .unwrap();
    assert_eq!(
        status["advertise_hosts"],
        serde_json::json!(["myvault.vault.azure.net", "team-a.vault.azure.net:10020"])
    );
    let (success, log) = server.stop();
    assert!(success, "{log}");
    assert!(!log.contains("hosts-file-value"), "{log}");
}

#[test]
fn tls_generate_adds_the_advertised_host_to_the_leaf_certificate() {
    let location = scratch("tls-advertise");
    let server = Server::start(&[
        "--tls-generate",
        "--location",
        location.to_str().unwrap(),
        "--advertise-host",
        "myvault.vault.azure.net:10020",
    ]);
    let name = rustls::pki_types::ServerName::try_from("myvault.vault.azure.net").unwrap();
    let challenge = exchange(
        server.data,
        Some((trusting_local_ca(&location), name)),
        "GET /keys?api-version=7.6 HTTP/1.1\r\nhost: myvault.vault.azure.net:10020\r\n\
         connection: close\r\n\r\n",
    );
    assert!(challenge.starts_with("HTTP/1.1 401"), "{challenge}");
    let (success, log) = server.stop();
    assert!(success, "{log}");
}

#[test]
fn doctor_reports_hosts_file_mode_resolution() {
    let location = scratch("doctor-hosts");
    let off = stdout(&azcipher(&[
        "doctor",
        "--location",
        location.to_str().unwrap(),
    ]));
    assert!(off.contains("hosts-file mode: off"), "{off}");
    // RFC 6761: `.invalid` never resolves.
    let output = azcipher(&[
        "doctor",
        "--location",
        location.to_str().unwrap(),
        "--advertise-host",
        "azcipher-doctor.invalid",
    ]);
    assert!(output.status.success(), "{}", stderr(&output));
    let text = stdout(&output);
    assert!(
        text.contains("WARNING: hosts-file mode: azcipher-doctor.invalid does not resolve"),
        "{text}"
    );
    let invalid = azcipher(&["doctor", "--advertise-host", "http://x.example"]);
    assert_eq!(invalid.status.code(), Some(2));
}
