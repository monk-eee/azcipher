# /// script
# requires-python = ">=3.10"
# dependencies = []
# ///
"""Exercise a Linux azcipher binary with an isolated disposable signer."""

import base64
import hashlib
import http.client
import json
import os
from pathlib import Path
import ssl
import subprocess
import sys
import time
import uuid

IMAGE = "docker.io/library/rust:1.100.0-bookworm@sha256:75d26c23c24cc6ea1cdabf0714a6bff8fd7bf3248716043fd7ae86dac7f41b94"
SOCKET = "/shared/private/sign.sock"


def isolated(binary: Path) -> None:
    engine = os.environ.get("CONTAINER_ENGINE", "podman")
    name = "azcipher-test-" + uuid.uuid4().hex
    here = Path(__file__).resolve().parent
    run = [engine, "run", "--network=none", "--read-only", "--tmpfs", "/tmp:mode=1777"]
    user = ["setpriv", "--reuid=65532", "--regid=65532", "--clear-groups"]
    subprocess.run([engine, "volume", "create", name], check=True, stdout=subprocess.DEVNULL)
    try:
        subprocess.run([
            *run, "--name", name, "-d", "-v", f"{name}:/shared",
            "-v", f"{here / 'signer.py'}:/signer.py:ro",
            "-e", "SIGNER_KEY_FILE=/tmp/key.pem", "-e", f"SIGNER_SOCKET={SOCKET}",
            IMAGE, "sh", "-ec",
            'install -d -o 65532 -g 65532 -m 700 /shared/private; exec "$@"',
            "init", *user, "sh", "-ec",
            "umask 077; openssl genpkey -quiet -algorithm RSA -out /tmp/key.pem; "
            "openssl rsa -in /tmp/key.pem -RSAPublicKey_out -outform DER "
            "-out /shared/private/public.der; exec python3 /signer.py",
        ], check=True, stdout=subprocess.DEVNULL)
        try:
            subprocess.run([
                *run, "--rm", "--user=65532:65532", "-w", "/tmp",
                "-v", f"{name}:/shared:ro", "-v", f"{binary.resolve(strict=True)}:/azcipher:ro",
                "-v", f"{here / 'smoke.py'}:/smoke.py:ro", IMAGE, "python3", "/smoke.py",
            ], check=True)
        finally:
            subprocess.run([engine, "rm", "-f", name], check=True, stdout=subprocess.DEVNULL)
    finally:
        subprocess.run([engine, "volume", "rm", name], check=True, stdout=subprocess.DEVNULL)


def encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode().rstrip("=")


def verify() -> None:
    for _ in range(100):
        if Path(SOCKET).is_socket():
            break
        time.sleep(0.1)
    else:
        sys.exit("signer not ready")
    public = Path("/shared/private/public.der")
    der = public.read_bytes()
    oid = "00000000-0000-0000-0000-0000000000bb"
    issuer = "https://issuer.invalid"
    Path("descriptor").write_text(json.dumps(dict(
        authority="127.0.0.1:10020", name="demo", caller_oid=oid,
        socket=SOCKET, public_der=encode(der),
    )))
    # This separate throwaway issuer exists only in the test client.
    key = subprocess.check_output(["openssl", "genpkey", "-quiet", "-algorithm", "RSA"])
    modulus = subprocess.check_output(["openssl", "rsa", "-modulus", "-noout"], input=key)
    n = encode(bytes.fromhex(modulus.decode().split("=")[1]))
    Path("jwks").write_text(json.dumps({"keys": [
        dict(kid="test", kty="RSA", alg="RS256", use="sig", n=n, e="AQAB")
    ]}))
    now = int(time.time())
    claims = dict(iss=issuer, aud="https://vault.azure.net", oid=oid, iat=now,
                  nbf=now - 5, exp=now + 120, roles=["Key Vault Crypto User"])
    header = dict(alg="RS256", kid="test", typ="JWT")
    unsigned = ".".join(encode(json.dumps(part).encode()) for part in (header, claims))
    Path("token-input").write_bytes(unsigned.encode())
    sig = subprocess.check_output(
        ["openssl", "dgst", "-sha256", "-sign", "/dev/stdin", "token-input"], input=key
    )
    auth = {"Authorization": f"Bearer {unsigned}.{encode(sig)}", "Content-Type": "application/json"}
    with subprocess.Popen([
        "/azcipher", "serve", "--in-memory", "--location", "/tmp/vault", "--tls-generate",
        "--auth", "jwks", "--jwks-file", "jwks", "--jwks-issuer", issuer,
        "--authz", "roles", "--external-signer", "descriptor", "--port", "10020",
    ], stdout=subprocess.PIPE, text=True) as server:
        try:
            if not any("azcipher data plane:" in line for line in server.stdout):
                sys.exit("vault failed to start")
            tls = ssl.create_default_context(cafile="/tmp/vault/azcipher-ca.pem")

            def call(path, status, body=None, headers=auth):
                conn = http.client.HTTPSConnection("127.0.0.1", 10020, context=tls, timeout=6)
                try:
                    conn.request("GET" if body is None else "POST", path + "?api-version=7.6",
                                 body, headers)
                    response = conn.getresponse()
                    if response.status != status:
                        sys.exit(f"{path}: expected {status}, got {response.status}")
                    return json.load(response) if status == 200 else None
                finally:
                    conn.close()

            call("/keys/demo", 401, headers={})
            call("/secrets", 403)
            kid = call("/keys/demo", 200)["key"]["kid"]
            path = "/keys/demo/" + hashlib.sha256(der).hexdigest()[:32]
            if kid != "https://127.0.0.1:10020" + path:
                sys.exit("unexpected public key version")
            message = b"synthetic signing check"
            body = json.dumps(dict(alg="RS256", value=encode(hashlib.sha256(message).digest())))
            result = call(path + "/sign", 200, body)
            if result["kid"] != kid:
                sys.exit("unexpected signing key")
            Path("signature").write_bytes(base64.urlsafe_b64decode(result["value"] + "=="))
            subprocess.run(["openssl", "dgst", "-sha256", "-keyform", "DER", "-verify", public,
                            "-signature", "signature"], input=message, check=True)
        finally:
            server.terminate()
            server.wait(timeout=10)


if __name__ == "__main__":
    if len(sys.argv) == 2:
        isolated(Path(sys.argv[1]))
    elif __file__ == "/smoke.py":
        verify()
    else:
        sys.exit("usage: smoke.py PATH_TO_LINUX_AZCIPHER")
