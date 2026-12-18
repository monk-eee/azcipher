use super::*;
use aws_lc_rs::digest::{SHA256, digest};
use aws_lc_rs::rsa::{KeyPair, KeySize};
use aws_lc_rs::signature::{
    KeyPair as _, RSA_PKCS1_2048_8192_SHA256, RSA_PKCS1_SHA256, UnparsedPublicKey,
};
use azcipher_server::TestClock;
use azcipher_wire::Base64Url;
use azuniverse_identity::{ClientPolicy, IssuerConfig, LocalIssuer, MintRequest, SigningKey};
use serde_json::json;
use std::os::unix::net::UnixListener;
use std::time::SystemTime;

const OID: &str = "00000000-0000-0000-0000-0000000000bb";
const ROLE: &str = "Key Vault Crypto User";

#[test]
fn external_requires_private_authenticated_configuration() {
    for flag in [
        "--test-clock",
        "--fault-injection",
        "--bind=0.0.0.0",
        "--vault=another",
        "--seed=missing",
    ] {
        let result = azcipher(&[
            "serve",
            "--external-signer",
            "missing",
            "--tls-generate",
            "--in-memory",
            "--auth",
            "jwks",
            "--authz",
            "roles",
            "--jwks-file",
            "missing",
            "--jwks-issuer",
            "https://issuer.invalid",
            flag,
        ]);
        assert!(!result.status.success());
        assert!(
            stderr(&result).contains("--external-signer requires"),
            "{}",
            stderr(&result)
        );
    }
}

#[test]
fn pinned_external_key_over_https() {
    let location = scratch("external");
    let socket = location.join("sign.sock");
    let descriptor = location.join("descriptor.json");
    let jwks = location.join("jwks.json");
    let issuer = LocalIssuer::new(
        SigningKey::generate().unwrap().0,
        IssuerConfig {
            base_url: "http://127.0.0.1:10011".to_owned(),
            tenant: "00000000-0000-0000-0000-000000000000".to_owned(),
            token_ttl: Duration::from_secs(3600),
            clients: ClientPolicy::AnyClient,
            managed_identity: None,
        },
        Arc::new(TestClock::frozen(SystemTime::now())),
    );
    std::fs::write(&jwks, issuer.jwks().to_string()).unwrap();
    let mint = |oid: &str, role: &str| {
        issuer
            .mint(&MintRequest {
                audience: "https://vault.azure.net".to_owned(),
                object_id: oid.to_owned(),
                app_id: None,
                roles: vec![role.to_owned()],
                extra: serde_json::Map::new(),
            })
            .unwrap()
            .access_token
    };
    let token = mint(OID, ROLE);
    let key = KeyPair::generate(KeySize::Rsa2048).unwrap();
    let public = key.public_key().as_ref();
    std::fs::write(
        &descriptor,
        json!({
            "authority":"127.0.0.1:10020", "name":"demo", "caller_oid":OID,
            "public_der":Base64Url::new(public.to_vec()), "socket":socket,
        })
        .to_string(),
    )
    .unwrap();
    let server = Server::start(&[
        "--tls-generate",
        "--location",
        location.to_str().unwrap(),
        "--external-signer",
        descriptor.to_str().unwrap(),
        "--auth",
        "jwks",
        "--authz",
        "roles",
        "--jwks-file",
        jwks.to_str().unwrap(),
        "--jwks-issuer",
        &issuer.issuer(),
    ]);
    let tls = trusting_local_ca(&location);
    let alternate = request(
        server.data,
        Some(tls.clone()),
        &format!(
            "GET /keys/demo?api-version=7.6 HTTP/1.1\r\nhost: localhost:10020\r\n\
         authorization: Bearer {token}\r\nconnection: close\r\n\r\n"
        ),
    );
    assert!(alternate.starts_with("HTTP/1.1 403"));
    let send = |method: &str, path: &str, auth: &str, body: &str| {
        request(
            server.data,
            Some(tls.clone()),
            &format!(
                "{method} {path}?api-version=7.6 HTTP/1.1\r\nhost: 127.0.0.1:10020\r\n\
             authorization: Bearer {auth}\r\ncontent-type: application/json\r\n\
             content-length: {}\r\nconnection: close\r\n\r\n{body}",
                body.len()
            ),
        )
    };
    let get = send("GET", "/keys/demo", &token, "");
    assert!(get.starts_with("HTTP/1.1 200"), "{get}");
    let bundle = json_body(&get);
    let jwk = &bundle["key"];
    assert_eq!(jwk["key_ops"], json!(["sign"]));
    assert_eq!(jwk["kty"], "RSA");
    assert_eq!(jwk["e"], "AQAB");
    assert_eq!(jwk.as_object().unwrap().len(), 5);
    assert_eq!(
        jwk["n"],
        json!(Base64Url::new(
            key.public_key()
                .modulus()
                .big_endian_without_leading_zero()
                .to_vec()
        ))
    );
    let kid = jwk["kid"].as_str().unwrap();
    let path = kid.strip_prefix("https://127.0.0.1:10020").unwrap();
    assert_eq!(json_body(&send("GET", path, &token, "")), bundle);
    let sign = format!("{path}/sign");
    let hash = digest(&SHA256, b"synthetic");
    let encoded = Base64Url::new(hash.as_ref().to_vec()).encode();
    let body = json!({"alg":"RS256","value":encoded}).to_string();
    for bad in [
        mint("00000000-0000-0000-0000-0000000000cc", ROLE),
        mint(OID, "Key Vault Administrator"),
    ] {
        assert!(send("POST", &sign, &bad, &body).starts_with("HTTP/1.1 403"));
    }
    for (method, url, expected) in [
        ("GET", "/keys", 403),
        ("GET", "/keys/other", 404),
        (
            "POST",
            "/keys/demo/00000000000000000000000000000000/sign",
            404,
        ),
        ("POST", "/keys/demo/sign", 403),
        ("DELETE", "/keys/demo", 403),
    ] {
        let reply = send(method, url, &token, &body);
        assert!(
            reply.starts_with(&format!("HTTP/1.1 {expected}")),
            "{url}: {reply}"
        );
    }
    for invalid in [body.replace("RS256", "PS256"), body.replace(&encoded, "AA")] {
        assert!(send("POST", &sign, &token, &invalid).starts_with("HTTP/1.1 400"));
    }
    assert!(send("POST", &sign, &token, &body).starts_with("HTTP/1.1 500"));
    let listener = UnixListener::bind(socket).unwrap();
    let mut signature = vec![0; 256];
    key.sign_digest(&RSA_PKCS1_SHA256, &hash, &mut signature)
        .unwrap();
    let backend = std::thread::spawn(move || {
        let mut extra = signature.clone();
        extra.push(0);
        let wrong_key = KeyPair::generate(KeySize::Rsa2048).unwrap();
        let mut wrong = vec![0; 256];
        wrong_key
            .sign_digest(&RSA_PKCS1_SHA256, &hash, &mut wrong)
            .unwrap();
        for reply in [signature.clone(), wrong, vec![0; 255], extra, vec![]] {
            let (mut client, _) = listener.accept().unwrap();
            let mut bytes = Vec::new();
            client.read_to_end(&mut bytes).unwrap();
            assert_eq!(bytes, hash.as_ref());
            if reply.is_empty() {
                std::thread::sleep(Duration::from_secs(4));
                // A valid but late signature must never become a successful response.
                let _ = client.write_all(&signature);
            } else {
                client.write_all(&reply).unwrap();
            }
        }
    });
    let signed = send("POST", &sign, &token, &body);
    assert!(signed.starts_with("HTTP/1.1 200"), "{signed}");
    let result = json_body(&signed);
    assert_eq!(result["kid"], kid);
    let value = result["value"].as_str().unwrap();
    UnparsedPublicKey::new(&RSA_PKCS1_2048_8192_SHA256, public)
        .verify(b"synthetic", Base64Url::decode(value).unwrap().as_bytes())
        .unwrap();
    for _ in 0..4 {
        let reply = send("POST", &sign, &token, &body);
        assert!(reply.starts_with("HTTP/1.1 500"), "{reply}");
        assert!(json_body(&reply).get("value").is_none());
    }
    backend.join().unwrap();
    let (success, log) = server.stop();
    assert!(success);
    for sensitive in [token.as_str(), &encoded, value] {
        assert!(!log.contains(sensitive));
    }
}
