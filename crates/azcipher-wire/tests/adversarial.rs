//! Spec §12 adversarial input: deterministic mutation fuzzing and property checks for every
//! wire parser a client reaches before authentication or storage — `$skiptoken`, names,
//! versions, `api-version`, the `Host` header, base64 fields, and JSON request bodies.
//!
//! Every input must either parse into a value that satisfies the type's invariant or fail
//! with a structured `400 BadParameter`; nothing may panic or overflow the stack.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "test-only crate; a failed expectation should abort the case loudly"
)]

use azcipher_wire::{
    ApiVersionPolicy, BackupBlob, Base64, Base64Url, CertificateCreateParameters,
    CertificateImportParameters, CertificateMergeParameters, CertificateOperationUpdateParameter,
    CertificatePolicy, Contacts, ContinuationToken, Domain, ErrorCode, IssuerBundle,
    KeyCreateParameters, KeyImportParameters, KeyOperationParameters, KeyRotationPolicy,
    KeySignParameters, KeyUpdateParameters, KeyVaultError, KeyVerifyParameters, MaxResults,
    ObjectName, ObjectVersion, SecretSetParameters, SecretUpdateParameters, VaultHost, VaultName,
};
use serde::de::DeserializeOwned;

/// xorshift64: deterministic, dependency-free, and good enough to explore input shapes.
struct Rng(u64);

impl Rng {
    fn new(seed: u64) -> Self {
        Self(seed.max(1))
    }

    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }

    fn below(&mut self, bound: usize) -> usize {
        (self.next() % bound.max(1) as u64) as usize
    }

    fn bytes(&mut self, len: usize) -> Vec<u8> {
        (0..len).map(|_| self.next() as u8).collect()
    }

    /// Up to max - 1 random bytes.
    fn bytes_upto(&mut self, max: usize) -> Vec<u8> {
        let len = self.below(max);
        self.bytes(len)
    }

    fn lossy(&mut self, max: usize) -> String {
        String::from_utf8_lossy(&self.bytes_upto(max)).into_owned()
    }

    fn pick<'a, T>(&mut self, items: &'a [T]) -> &'a T {
        &items[self.below(items.len())]
    }

    fn string_from(&mut self, alphabet: &[char], len: usize) -> String {
        (0..len).map(|_| *self.pick(alphabet)).collect()
    }
}

/// Bytes that tend to break parsers: delimiters, escapes, NUL, high bit, and UTF-8 lead bytes.
const INTERESTING: &[u8] = b"\0\x01\x7f\x80\xff\xc3\xe2\xf0{}[]\":,\\/%=+-_.~ \t\r\n0Aaz";

/// One random structural mutation: flip, overwrite, insert, delete, duplicate, or truncate.
fn mutate(rng: &mut Rng, input: &[u8]) -> Vec<u8> {
    let mut out = input.to_vec();
    for _ in 0..=rng.below(4) {
        let len = out.len();
        match rng.below(7) {
            0 if len > 0 => {
                let at = rng.below(len);
                out[at] ^= 1 << rng.below(8);
            }
            1 if len > 0 => {
                let at = rng.below(len);
                out[at] = *rng.pick(INTERESTING);
            }
            2 => {
                let at = rng.below(len + 1);
                out.insert(at, *rng.pick(INTERESTING));
            }
            3 if len > 0 => {
                let start = rng.below(len);
                let end = (start + rng.below(16) + 1).min(len);
                out.drain(start..end);
            }
            4 if len > 0 => {
                let start = rng.below(len);
                let end = (start + rng.below(32) + 1).min(len);
                let chunk = out[start..end].to_vec();
                let at = rng.below(out.len() + 1);
                out.splice(at..at, chunk);
            }
            5 => out.truncate(rng.below(len + 1)),
            _ => {
                let at = rng.below(len + 1);
                let noise = rng.bytes_upto(9);
                out.splice(at..at, noise);
            }
        }
    }
    out
}

fn assert_bad_parameter(error: &KeyVaultError, context: &str) {
    assert_eq!(error.code(), ErrorCode::BadParameter, "{context:?}");
    assert_eq!(error.status(), 400, "{context:?}");
    let body = serde_json::to_value(error.to_response()).unwrap();
    assert_eq!(body["error"]["code"], "BadParameter", "{context:?}");
}

const BASE64URL: &[char] = &[
    'A', 'B', 'Q', 'Z', 'a', 'g', 'w', 'z', '0', '9', '-', '_', '=', '+', '/', '.', '%', ' ',
];

#[test]
fn skip_tokens_reject_hostile_text_and_never_panic() {
    let valid = ContinuationToken::from_marker("rec-sec-alpha");
    let mut rng = Rng::new(0x5eed_0001);
    let mut accepted = 0;
    for case in 0..20_000 {
        let raw = match case % 4 {
            0 => rng.lossy(64),
            1 => {
                let len = rng.below(ContinuationToken::MAX_ENCODED_LEN + 64);
                rng.string_from(BASE64URL, len)
            }
            2 => String::from_utf8_lossy(&mutate(&mut rng, valid.as_str().as_bytes())).into_owned(),
            _ => {
                let marker = String::from_utf8_lossy(&rng.bytes_upto(48)).into_owned() + "m";
                ContinuationToken::from_marker(&marker).as_str().to_owned()
            }
        };
        match raw.parse::<ContinuationToken>() {
            Ok(token) => {
                accepted += 1;
                assert!(!raw.is_empty() && raw.len() <= ContinuationToken::MAX_ENCODED_LEN);
                assert!(!token.marker().is_empty(), "{raw:?}");
                let again: ContinuationToken = token.as_str().parse().unwrap();
                assert_eq!(again.marker(), token.marker(), "{raw:?}");
            }
            Err(error) => {
                assert_bad_parameter(&error, &raw);
                assert_eq!(error.message(), "Invalid skip token");
            }
        }
    }
    assert!(accepted > 1_000, "the corpus should reach the success path");

    let oversized = "A".repeat(ContinuationToken::MAX_ENCODED_LEN + 1);
    let nested = format!("{{\"marker\":{}}}", "[".repeat(10_000));
    for raw in [
        "",
        "\0",
        "YQ\0",
        "%00",
        "Y",
        "_w",
        "/w",
        "  ",
        "\u{ff39}\u{ff31}",
        oversized.as_str(),
        &Base64Url::new(vec![0xc3, 0x28]).encode(),
        &Base64Url::new(vec![0xed, 0xa0, 0x80]).encode(),
        &Base64Url::new(nested.into_bytes()).encode(),
    ] {
        if let Ok(token) = raw.parse::<ContinuationToken>() {
            // A crafted but well-formed token is only an opaque marker; it must stay one.
            assert!(raw.len() <= ContinuationToken::MAX_ENCODED_LEN, "{raw:?}");
            assert!(!token.marker().is_empty());
        } else {
            assert_bad_parameter(&raw.parse::<ContinuationToken>().unwrap_err(), raw);
        }
    }
    assert_eq!("YQ==".parse::<ContinuationToken>().unwrap().marker(), "a");
}

#[test]
fn skip_tokens_round_trip_every_store_marker_shape() {
    let alphabet: Vec<char> = "abcXYZ019-_.:/|\0\u{7f}\u{e9}\u{4e2d}\u{1f512}"
        .chars()
        .collect();
    let mut rng = Rng::new(0x5eed_0002);
    for _ in 0..5_000 {
        let len = rng.below(24) + 1;
        let vault = rng.string_from(&alphabet, len);
        let offset = rng.next();
        let version = format!(
            "{:032x}",
            u128::from(rng.next()) << 64 | u128::from(rng.next())
        );
        let marker = format!("{vault}|{offset}|{version}");
        let token = ContinuationToken::from_marker(&marker);
        let parsed = token.as_str().parse::<ContinuationToken>();
        if token.as_str().len() <= ContinuationToken::MAX_ENCODED_LEN {
            let parsed = parsed.unwrap();
            assert_eq!(parsed.marker(), marker);
            assert_eq!(parsed, token);
        } else {
            assert_bad_parameter(&parsed.unwrap_err(), &marker);
        }
    }
    let longest = "m".repeat(ContinuationToken::MAX_ENCODED_LEN / 4 * 3);
    let at_limit = ContinuationToken::from_marker(&longest);
    assert_eq!(at_limit.as_str().len(), ContinuationToken::MAX_ENCODED_LEN);
    assert!(at_limit.as_str().parse::<ContinuationToken>().is_ok());
    let over = ContinuationToken::from_marker(&format!("{longest}m"));
    assert!(over.as_str().parse::<ContinuationToken>().is_err());
}

#[test]
fn max_results_accepts_exactly_one_through_twenty_five() {
    let mut rng = Rng::new(0x5eed_0003);
    for case in 0..5_000 {
        let raw = match case % 3 {
            0 => rng.below(64).to_string(),
            1 => rng.lossy(12),
            _ => format!(
                "{}{}",
                rng.pick(&["+", "-", " ", "0", "", "\0"]),
                rng.below(40)
            ),
        };
        match raw.parse::<MaxResults>() {
            Ok(max) => {
                assert!((1..=MaxResults::LIMIT).contains(&max.get()), "{raw:?}");
                assert_eq!(
                    raw.trim_start_matches(['+', '0']).parse::<u32>().ok(),
                    Some(max.get())
                );
            }
            Err(error) => assert_bad_parameter(&error, &raw),
        }
    }
    for raw in [
        "4294967296",
        "99999999999999999999",
        "1e1",
        "0x10",
        "\u{0661}",
    ] {
        assert_bad_parameter(&raw.parse::<MaxResults>().unwrap_err(), raw);
    }
}

const BOUNDARY_LENGTHS: [usize; 10] = [0, 1, 2, 3, 24, 25, 32, 127, 128, 1024];

/// Lookalike and invisible characters a hostile URI could use to impersonate a name.
const LOOKALIKES: &[&str] = &[
    "\u{0455}ecret",
    "s\u{0435}cret",
    "\u{ff53}ecret",
    "se\u{200b}cret",
    "secret\u{0301}",
    "\u{2010}secret",
    "secret\u{2212}a",
    "secr\u{0435}t\u{feff}",
    "\u{212a}ey",
    "s\u{0131}gn",
];

fn vault_oracle(raw: &str) -> bool {
    let bytes = raw.as_bytes();
    (3..=24).contains(&bytes.len())
        && bytes[0].is_ascii_alphabetic()
        && bytes[bytes.len() - 1].is_ascii_alphanumeric()
        && bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || *b == b'-')
        && !raw.contains("--")
}

fn object_oracle(raw: &str) -> bool {
    (1..=ObjectName::MAX_LEN).contains(&raw.len())
        && raw.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
}

fn version_oracle(raw: &str) -> bool {
    raw.len() == ObjectVersion::LEN && raw.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn check_names(raw: &str) {
    match raw.parse::<VaultName>() {
        Ok(name) => {
            assert!(vault_oracle(raw), "{raw:?}");
            assert_eq!(name.as_str(), raw.to_ascii_lowercase());
        }
        Err(error) => {
            assert!(!vault_oracle(raw), "{raw:?}");
            assert_bad_parameter(&error, raw);
        }
    }
    match raw.parse::<ObjectName>() {
        Ok(name) => {
            assert!(object_oracle(raw), "{raw:?}");
            assert_eq!(name.as_str(), raw);
        }
        Err(error) => {
            assert!(!object_oracle(raw), "{raw:?}");
            assert_bad_parameter(&error, raw);
            assert!(
                error
                    .message()
                    .starts_with("The request URI contains an invalid name: ")
            );
        }
    }
    match raw.parse::<ObjectVersion>() {
        Ok(version) => {
            assert!(version_oracle(raw), "{raw:?}");
            assert_eq!(version.as_str(), raw);
        }
        Err(error) => {
            assert!(!version_oracle(raw), "{raw:?}");
            assert_bad_parameter(&error, raw);
        }
    }
}

#[test]
fn names_and_versions_match_their_grammar_at_every_boundary() {
    for len in BOUNDARY_LENGTHS {
        for fill in ["a", "A", "0", "f", "-", "a-", "\0", "\u{e9}"] {
            let raw: String = fill.repeat(len).chars().take(len).collect();
            check_names(&raw);
            check_names(&format!("v{raw}"));
            check_names(&format!("v{raw}1"));
        }
    }
    // Every single byte, alone and embedded, including controls and the UTF-8 lead bytes.
    for code in 0..=0x2ffu32 {
        let Some(ch) = char::from_u32(code) else {
            continue;
        };
        for raw in [
            ch.to_string(),
            format!("abc{ch}"),
            format!("ab{ch}cd"),
            format!("{ch}abc"),
        ] {
            check_names(&raw);
        }
    }
    for lookalike in LOOKALIKES {
        check_names(lookalike);
        assert!(lookalike.parse::<ObjectName>().is_err(), "{lookalike:?}");
        assert!(lookalike.parse::<VaultName>().is_err(), "{lookalike:?}");
    }
    let alphabet: Vec<char> = "abzAZ09-_.%/\\ \0\t\u{e9}\u{0430}\u{ff41}"
        .chars()
        .collect();
    let mut rng = Rng::new(0x5eed_0004);
    for _ in 0..20_000 {
        let len = *rng.pick(&BOUNDARY_LENGTHS) + rng.below(3);
        check_names(&rng.string_from(&alphabet, len));
    }
}

#[test]
fn api_versions_admit_only_the_manifest_values() {
    let policy = ApiVersionPolicy::bundled().unwrap();
    let accepted = ["7.4", "7.5", "7.6", "2025-07-01"];
    let mut rng = Rng::new(0x5eed_0005);
    let alphabet: Vec<char> = "0124567.-  \0\u{ff17}vV".chars().collect();
    for case in 0..10_000 {
        let raw = match case % 3 {
            0 => {
                let len = rng.below(12);
                rng.string_from(&alphabet, len)
            }
            1 => String::from_utf8_lossy(&mutate_one(&mut rng, &accepted)).into_owned(),
            _ => rng.lossy(32),
        };
        for domain in Domain::ALL {
            match policy.admit(domain, Some(&raw)) {
                Ok(version) => {
                    assert!(accepted.contains(&raw.as_str()), "{raw:?}");
                    assert_eq!(version.as_str(), raw);
                }
                Err(error) => assert_bad_parameter(&error, &raw),
            }
        }
    }
    let huge = "7".repeat(64 * 1024);
    assert_bad_parameter(
        &policy.admit(Domain::Keys, Some(&huge)).unwrap_err(),
        "huge",
    );
    assert_bad_parameter(&policy.admit(Domain::Keys, None).unwrap_err(), "missing");
}

fn mutate_one(rng: &mut Rng, corpus: &[&str]) -> Vec<u8> {
    let seed = *rng.pick(corpus);
    mutate(rng, seed.as_bytes())
}

#[test]
fn hosts_route_only_loopback_or_named_vaults() {
    let corpus = [
        "127.0.0.1:10020",
        "localhost",
        "[::1]:10020",
        "team-a.vault.localhost:10020",
    ];
    let mut rng = Rng::new(0x5eed_0006);
    for case in 0..20_000 {
        let raw = match case % 2 {
            0 => String::from_utf8_lossy(&mutate_one(&mut rng, &corpus)).into_owned(),
            _ => rng.lossy(40),
        };
        check_host(&raw);
    }
    for raw in [
        "",
        ":",
        ":10020",
        "127.0.0.1:",
        "127.0.0.1::10020",
        "localhost:65536",
        "localhost:-1",
        "localhost:+10020",
        "localhost: 10020",
        "localhost:10020\0",
        "[::1",
        "::1]",
        "[::1]:",
        "[::1]]:10020",
        "\u{ff4c}ocalhost",
        "localhost\u{200b}",
        "LOCALHOST.:10020",
        "a.b.vault.localhost",
        "-a.vault.localhost",
        "team--a.vault.localhost",
        "team-a.VAULT.localhost.evil.example",
        "team-a.vault.localhost@evil.example",
        "evil.example#team-a.vault.localhost",
        &format!("{}.vault.localhost", "a".repeat(1024)),
    ] {
        check_host(raw);
    }
}

fn check_host(raw: &str) {
    match VaultHost::parse(raw) {
        Ok(host) => {
            assert_eq!(host.authority(), raw.to_ascii_lowercase(), "{raw:?}");
            assert_eq!(host.base_url(), format!("https://{}", host.authority()));
            // The echoed authority is a loopback name or a valid vault label plus an optional
            // all-digit port, so it can never smuggle a path, credentials, or another host.
            let bare = match host.authority().rsplit_once(':') {
                Some((name, port)) if !port.contains(']') => {
                    assert!(
                        !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit()),
                        "{raw:?}"
                    );
                    assert!(port.parse::<u16>().is_ok(), "{raw:?}");
                    name
                }
                _ => host.authority(),
            };
            match host.vault() {
                None => assert!(
                    ["127.0.0.1", "localhost", "[::1]"].contains(&bare),
                    "{raw:?}"
                ),
                Some(vault) => assert_eq!(format!("{vault}.vault.localhost"), bare),
            }
        }
        Err(error) => assert_bad_parameter(&error, raw),
    }
}

#[test]
fn base64_fields_round_trip_and_reject_foreign_alphabets() {
    let mut rng = Rng::new(0x5eed_0007);
    for len in (0..64).chain([127, 128, 255, 256, 1023, 1024, 1025]) {
        let bytes = rng.bytes(len);
        let url = Base64Url::new(bytes.clone());
        assert_eq!(Base64Url::decode(&url.encode()).unwrap().as_bytes(), bytes);
        assert!(!url.encode().contains(['+', '/', '=']));
        let std = Base64::new(bytes.clone());
        assert_eq!(Base64::decode(&std.encode()).unwrap().as_bytes(), bytes);
        let json = serde_json::to_string(&url).unwrap();
        assert_eq!(serde_json::from_str::<Base64Url>(&json).unwrap(), url);
    }
    let alphabet: Vec<char> = "AQgw09+/-_= \n\0\u{e9}".chars().collect();
    for _ in 0..20_000 {
        let len = rng.below(48);
        let text = rng.string_from(&alphabet, len);
        if let Some(decoded) = Base64Url::decode(&text) {
            assert!(!text.contains(['+', '/', ' ', '\n', '\0']), "{text:?}");
            let again = Base64Url::decode(&decoded.encode()).unwrap();
            assert_eq!(again, decoded);
        }
        if let Some(decoded) = Base64::decode(&text) {
            assert!(!text.contains(['-', '_', ' ', '\n', '\0']), "{text:?}");
            assert_eq!(Base64::decode(&decoded.encode()).unwrap(), decoded);
        }
        let quoted = serde_json::to_string(&text).unwrap();
        let _ = serde_json::from_str::<Base64Url>(&quoted);
        let _ = serde_json::from_str::<Base64>(&quoted);
    }
}

const SENTINEL: &str = "synthetic-secret-sentinel";

/// One valid seed body per request type a client can send.
fn seeds() -> Vec<String> {
    [
        format!(r#"{{"value":"{SENTINEL}","contentType":"text/plain","attributes":{{"enabled":true,"exp":4102444800}},"tags":{{"a":"b"}}}}"#),
        r#"{"contentType":"x","attributes":{"enabled":false,"nbf":1}}"#.to_owned(),
        r#"{"kty":"RSA","key_size":2048,"public_exponent":65537,"key_ops":["sign","verify"],"crv":"P-256"}"#.to_owned(),
        r#"{"key":{"kty":"EC","crv":"P-256","x":"AQ","y":"Ag","d":"Aw","key_ops":["sign"]},"Hsm":false}"#.to_owned(),
        r#"{"key_ops":["encrypt"],"attributes":{"enabled":true}}"#.to_owned(),
        r#"{"lifetimeActions":[{"trigger":{"timeBeforeExpiry":"P30D"},"action":{"type":"Rotate"}}],"attributes":{"expiryTime":"P90D"}}"#.to_owned(),
        r#"{"alg":"RS256","value":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}"#.to_owned(),
        r#"{"alg":"ES256","digest":"AAAA","value":"AQID"}"#.to_owned(),
        format!(r#"{{"alg":"RSA-OAEP-256","value":"{}"}}"#, Base64Url::new(SENTINEL.into()).encode()),
        r#"{"policy":{"key_props":{"kty":"RSA","key_size":2048,"exportable":true},"secret_props":{"contentType":"application/x-pkcs12"},"x509_props":{"subject":"CN=a","sans":{"dns_names":["a.example"]},"validity_months":12},"issuer":{"name":"Self"}}}"#.to_owned(),
        format!(r#"{{"value":"{SENTINEL}","pwd":"{SENTINEL}","policy":{{"secret_props":{{"contentType":"application/x-pem-file"}}}}}}"#),
        r#"{"x5c":["MAA=","MAEC"],"attributes":{"enabled":true}}"#.to_owned(),
        r#"{"cancellation_requested":true}"#.to_owned(),
        r#"{"contacts":[{"email":"a@example.com","name":"a","phone":"1"}]}"#.to_owned(),
        r#"{"provider":"Test","credentials":{"account_id":"a","pwd":"p"},"attributes":{"enabled":true}}"#.to_owned(),
        format!(r#"{{"value":"{}"}}"#, Base64Url::new(SENTINEL.into()).encode()),
    ]
    .into()
}

/// Parses `bytes` as `T`; a successfully parsed value must never print a secret sentinel.
fn parse_as<T: DeserializeOwned + std::fmt::Debug>(bytes: &[u8]) -> bool {
    match serde_json::from_slice::<T>(bytes) {
        Ok(value) => {
            assert!(
                !format!("{value:?}").contains(SENTINEL),
                "Debug leaked a secret"
            );
            true
        }
        Err(_) => false,
    }
}

fn parse_every_body(bytes: &[u8]) -> usize {
    [
        parse_as::<SecretSetParameters>(bytes),
        parse_as::<SecretUpdateParameters>(bytes),
        parse_as::<KeyCreateParameters>(bytes),
        parse_as::<KeyImportParameters>(bytes),
        parse_as::<KeyUpdateParameters>(bytes),
        parse_as::<KeyRotationPolicy>(bytes),
        parse_as::<KeySignParameters>(bytes),
        parse_as::<KeyVerifyParameters>(bytes),
        parse_as::<KeyOperationParameters>(bytes),
        parse_as::<CertificateCreateParameters>(bytes),
        parse_as::<CertificateImportParameters>(bytes),
        parse_as::<CertificateMergeParameters>(bytes),
        parse_as::<CertificateOperationUpdateParameter>(bytes),
        parse_as::<CertificatePolicy>(bytes),
        parse_as::<Contacts>(bytes),
        parse_as::<IssuerBundle>(bytes),
        parse_as::<BackupBlob>(bytes),
    ]
    .into_iter()
    .filter(|parsed| *parsed)
    .count()
}

#[test]
fn request_bodies_survive_mutation_without_panics_or_leaks() {
    let seeds = seeds();
    for seed in &seeds {
        assert!(
            parse_every_body(seed.as_bytes()) > 0,
            "seed must parse: {seed}"
        );
    }
    let mut rng = Rng::new(0x5eed_0008);
    let mut parsed = 0;
    for _ in 0..4_000 {
        let seed = rng.pick(&seeds).clone();
        parsed += parse_every_body(&mutate(&mut rng, seed.as_bytes()));
    }
    assert!(parsed > 0, "some mutations should still parse");
}

#[test]
fn type_confused_truncated_and_deeply_nested_bodies_are_rejected() {
    let depth = 100_000;
    let deep_array = format!(r#"{{"value":{}{}}}"#, "[".repeat(depth), "]".repeat(depth));
    let deep_object = format!(r#"{{"tags":{}"#, r#"{"a":"#.repeat(depth));
    let deep_policy = format!(r#"{{"policy":{}}}"#, r#"{"x":["#.repeat(depth / 8));
    let long_string = format!(r#"{{"value":"{}"}}"#, "\\u0000".repeat(depth));
    for body in [
        deep_array.as_str(),
        deep_object.as_str(),
        deep_policy.as_str(),
        "",
        "null",
        "[]",
        "\"value\"",
        "{",
        r#"{"value":"\ud800"}"#,
        r#"{"value":"\udc00\ud800"}"#,
        r#"{"value":1e400}"#,
        r#"{"value":-0}"#,
        r#"{"value":true}"#,
        r#"{"value":["a"]}"#,
        r#"{"value":{"a":1}}"#,
        r#"{"value":"a","value":"b"}"#,
        r#"{"kty":["RSA"]}"#,
        r#"{"kty":"RSA","key_size":-1}"#,
        r#"{"kty":"RSA","key_size":4294967296}"#,
        r#"{"kty":"RSA","key_ops":["sign",1]}"#,
        r#"{"alg":"RS256","value":"!!!"}"#,
        r#"{"alg":"RS256","value":null}"#,
        r#"{"alg":"RSA-OAEP","value":"+/+/"}"#,
        r#"{"x5c":"MAA="}"#,
        r#"{"x5c":[null]}"#,
        r#"{"cancellation_requested":"true"}"#,
        "\u{feff}{}",
        "{\"value\":\"a\"}\0",
        "{\"value\":\"a\"} {}",
    ] {
        parse_every_body(body.as_bytes());
    }
    assert!(serde_json::from_str::<SecretSetParameters>(&deep_array).is_err());
    assert!(serde_json::from_str::<SecretSetParameters>(&long_string).is_ok());
    for (body, ok) in [
        (r#"{"value":"\ud800"}"#, false),
        (r#"{"value":"a","value":"b"}"#, false),
        (r#"{"value":1e400}"#, false),
        ("{\"value\":\"a\"} {}", false),
    ] {
        assert_eq!(
            serde_json::from_str::<SecretSetParameters>(body).is_ok(),
            ok,
            "{body}"
        );
    }
}

/// The private token serde_json uses to smuggle a `RawValue` through a `Map`.
const RAW_VALUE_TOKEN: &str = "$serde_json::private::RawValue";

/// RUSTSEC-2026-0650: each layer hides the next inside an escaped JSON string under the
/// `RawValue` token, so vulnerable releases re-parse it with a fresh 128-level budget per
/// layer and overflow the stack. Patched releases must answer within bounded depth.
fn raw_value_layers(layers: usize) -> String {
    let mut nested = "1".to_owned();
    for _ in 0..layers {
        let text = format!("{}{nested}{}", "[".repeat(120), "]".repeat(120))
            .replace('\\', "\\u005c")
            .replace('"', "\\u0022");
        nested = format!(r#"{{"{RAW_VALUE_TOKEN}":"{text}"}}"#);
    }
    nested
}

#[test]
fn raw_value_token_nesting_cannot_bypass_the_recursion_limit() {
    let direct = format!(
        "{}null{}",
        format!(r#"{{"{RAW_VALUE_TOKEN}":["#).repeat(256),
        "]}".repeat(256)
    );
    for body in [raw_value_layers(400), direct] {
        assert!(serde_json::from_slice::<serde_json::Value>(body.as_bytes()).is_err());
        for wrapped in [
            format!(r#"{{"value":"v","tags":{body}}}"#),
            format!(r#"{{"kty":"RSA","tags":{body}}}"#),
            format!(r#"{{"policy":{body}}}"#),
            format!(r#"{{"key":{body}}}"#),
        ] {
            parse_every_body(wrapped.as_bytes());
        }
    }
}

/// RUSTSEC-2026-0649: a `RawValue` taken from an untrusted `Map` must hold exactly one valid
/// JSON value, never a fragment that injects sibling fields when re-embedded.
#[test]
fn raw_value_from_untrusted_map_rejects_injected_fragments() {
    use serde::Deserialize;
    use serde_json::value::RawValue;

    let input = format!(r#"{{"{RAW_VALUE_TOKEN}":"1,\"role\":\"admin\""}}"#);
    let map: serde_json::Map<String, serde_json::Value> = serde_json::from_str(&input).unwrap();
    assert!(<&RawValue>::deserialize(&map).is_err());
}
