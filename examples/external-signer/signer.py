# /// script
# requires-python = ">=3.10"
# dependencies = []
# ///
"""Linux example for disposable keys only. Socket access grants signing authority."""

import os
import socket
import stat
import subprocess
import sys
import time
from pathlib import Path


def serve_one(client: socket.socket, key: Path) -> None:
    deadline = time.monotonic() + 1
    digest = bytearray()
    while len(digest) <= 32:
        client.settimeout(max(0, deadline - time.monotonic()))
        chunk = client.recv(33 - len(digest))
        if not chunk:
            break
        digest.extend(chunk)
    if len(digest) != 32:
        raise ValueError("invalid frame")
    result = subprocess.run(
        ["openssl", "pkeyutl", "-sign", "-inkey", key, "-passin", "pass:",
         "-pkeyopt", "rsa_padding_mode:pkcs1", "-pkeyopt", "digest:sha256"],
        input=digest, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
        timeout=1, check=True,
    )
    client.settimeout(0.5)
    client.sendall(result.stdout)


def main() -> None:
    key = Path(os.environ["SIGNER_KEY_FILE"])
    path = Path(os.environ["SIGNER_SOCKET"])
    if not key.is_absolute() or not path.is_absolute():
        sys.exit("absolute paths required")
    for item, kind in ((key, stat.S_ISREG), (path.parent, stat.S_ISDIR)):
        info = item.lstat()
        if not kind(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o077:
            sys.exit("private owner-only key and socket directory required")
    os.umask(0o177)
    with socket.socket(socket.AF_UNIX) as listener:
        listener.bind(str(path))
        listener.listen(4)
        print("ready", flush=True)
        while True:
            client, _ = listener.accept()
            with client:
                try:
                    serve_one(client, key)
                except (OSError, ValueError, subprocess.SubprocessError):
                    print("signing request failed", file=sys.stderr)


if __name__ == "__main__":
    main()
