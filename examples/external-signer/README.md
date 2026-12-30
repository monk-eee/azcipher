# External signing with a disposable RSA key

This experimental Linux mode replaces the entire data plane with one public
key and one signing operation. Without `--external-signer` nothing changes.
See [ADR-0012](../../docs/adr.d/0012-external-signing.md).

**Socket access is signing authority.** The example cannot distinguish an
intended message from any other digest. Use a throwaway key, not a real app
credential. Never share the issuer's token mint, admin listeners or socket
with unrelated clients. Run on isolated loopback without published ports.

## Check a Linux archive

From the unpacked archive run `uv run external-signer/smoke.py ./azcipher`.
From source use `podman build --target linux-binary --output type=local,dest=bin .`
and `uv run examples/external-signer/smoke.py bin/azcipher`. A binary built
on a newer Linux host may require a newer glibc than Bookworm provides.
Python 3.10+ also works without uv or extra packages. Use Podman or set
`CONTAINER_ENGINE=docker`. The engine needs the pinned Rust Bookworm image.
The check runs two networkless containers as UID 65532 after setup, with a
temporary volume for the socket and public DER. The signer generates its own
key in tmpfs. A local test client generates a separate issuer, checks HTTPS
authentication and denial of secret access, then verifies the version and
signature with OpenSSL (`Verified OK`). No input credentials are needed.

## Configure manually

1. Generate a disposable key on a private temporary filesystem outside the
   checkout. Export only the public bytes for the descriptor:

   ```sh
   umask 077
   openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out test.pem
   openssl rsa -in test.pem -RSAPublicKey_out -outform DER |
     openssl base64 -A | tr '+/' '-_' | tr -d '='
   ```

2. In a networkless signer container with Python 3.10+ and OpenSSL 3, mount
   the owner-only PEM read-only at `/run/secrets/test.pem`. Give the signer
   a fresh writable directory `/run/signing` (mode 0700). Supply the two
   path variables from [signer.env.example](signer.env.example) and run
   `python3 signer.py`. Wait for `ready`. Use the same non-root UID in both
   containers. Mount **only the socket directory** read-only into Azcipher;
   never share the key directory. Use separate mount and PID namespaces.

3. Mount the following public descriptor (maximum 4096 bytes) and a trusted
   test issuer's static JWKS read-only into Azcipher. Replace `PUBLIC_DER`
   with the unpadded base64url output above and set the actual test caller
   object ID. Match the exact HTTP authority, including any port.

   ```json
   {
     "authority": "127.0.0.1:10020",
     "name": "demo",
     "caller_oid": "00000000-0000-0000-0000-0000000000bb",
     "socket": "/run/signing/sign.sock",
     "public_der": "PUBLIC_DER"
   }
   ```

   ```sh
   azcipher serve --in-memory --tls-generate --port 10020 \
     --auth jwks --jwks-file /config/jwks.json --jwks-issuer "$TEST_ISSUER" \
     --authz roles --external-signer /config/signer.json
   ```

   Trust the generated CA in the test client. SDKs keep challenge
   verification on when they call the default vault's named host: set the
   descriptor authority to `default.vault.azcipher.localhost:10020` and use
   `https://default.vault.azcipher.localhost:10020` as the vault URL
   ([ADR-0013](../../docs/adr.d/0013-serve-vaults-at-named-local-hosts.md)).
   The token audience is then `https://vault.azcipher.localhost:10020`.
   `127.0.0.1:10020` and an `--advertise-host` name also work as authorities,
   but only the one the descriptor names reaches the signer. The verified Key Vault audience token
   must carry the pinned `oid` and `Key Vault Crypto User` role. No seed,
   additional vaults, built-in identity, remote JWKS, persistent storage,
   monitor, test clock or fault injection is allowed.

4. GET `/keys/demo?api-version=7.6` returns public RSA components and a
   versioned `kid`. POST `{"alg":"RS256","value":"BASE64URL_SHA256"}`
   to `{kid}/sign?api-version=7.6`. Each Unix stream carries exactly 32
   digest bytes followed by a write half-close. The response must be exactly
   one PKCS#1 v1.5 signature (256, 384 or 512 bytes) followed by EOF. Four
   concurrent exchanges maximum, three seconds total per exchange. Azcipher
   verifies each signature against the pin. Unavailable, slow or invalid
   backends fail the request without fallback. Discovery is not a health
   check for signing.

5. Stop both containers and discard the private temporary filesystem and
   socket directory. For rotation, reprovision both processes with a new key
   and descriptor. The version is the first 16 bytes of SHA-256 of the
   PKCS#1 public DER in lowercase hex. Old versions are not retained; refresh
   clients that cache a `kid`.

Run `cargo test --locked -p azcipher-server --test cli external::` on Linux
for the binary HTTPS tests with a disposable in-test socket peer.
