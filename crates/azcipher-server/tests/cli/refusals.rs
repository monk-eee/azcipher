use super::*;

#[test]
fn serve_refuses_unsafe_or_unsupported_configurations() {
    for (args, message) in [
        (&["serve", "--in-memory"][..], "choose HTTPS"),
        (
            &["serve", "--in-memory", "--insecure-http", "--tls-generate"],
            "conflicts",
        ),
        (
            &[
                "serve",
                "--in-memory",
                "--insecure-http",
                "--auth",
                "off",
                "--fault-injection",
                "--bind",
                "0.0.0.0",
            ],
            "--fault-injection requires loopback",
        ),
        (
            &[
                "serve",
                "--in-memory",
                "--insecure-http",
                "--bind",
                "0.0.0.0",
            ],
            "do not verify token signatures and require a loopback",
        ),
        (
            &[
                "serve",
                "--in-memory",
                "--insecure-http",
                "--auth",
                "off",
                "--bind",
                "0.0.0.0",
            ],
            "do not verify token signatures and require a loopback",
        ),
        (
            &[
                "serve",
                "--in-memory",
                "--insecure-http",
                "--purge-protection",
            ],
            "--purge-protection is not implemented",
        ),
        (
            &[
                "serve",
                "--in-memory",
                "--insecure-http",
                "--managed-identity",
            ],
            "--managed-identity requires --auth jwks",
        ),
        (
            &["serve", "--in-memory", "--insecure-http", "--auth", "jwks"],
            "--auth jwks requires --jwks-file",
        ),
    ] {
        let output = azcipher(args);
        assert!(!output.status.success(), "{args:?}");
        assert!(
            stderr(&output).contains(message),
            "{args:?}: {}",
            stderr(&output)
        );
    }
}
