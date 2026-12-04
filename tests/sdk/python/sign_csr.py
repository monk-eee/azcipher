"""Sign one synthetic DER CSR with a disposable issuer; output only the DER leaf."""

import secrets
import subprocess
import sys
import tempfile
from pathlib import Path


def sign(csr):
    with tempfile.TemporaryDirectory() as directory:
        key = str(Path(directory, "issuer.key"))
        ca = str(Path(directory, "issuer.pem"))
        subprocess.run(
            ["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
             "-subj", "/CN=Azcipher SDK test issuer", "-keyout", key, "-out", ca],
            check=True, stderr=subprocess.DEVNULL,
        )
        return subprocess.run(
            ["openssl", "x509", "-req", "-inform", "DER", "-outform", "DER",
             "-CA", ca, "-CAkey", key, "-set_serial", str(secrets.randbits(128) + 1),
             "-days", "1"], input=csr, capture_output=True, check=True,
        ).stdout


if __name__ == "__main__":
    sys.stdout.buffer.write(sign(sys.stdin.buffer.read()))
