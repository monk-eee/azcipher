"""Verify Azguard-issued tokens and live Graph group RBAC against both product binaries."""

import argparse
import contextlib
import json
import os
import queue
import secrets
import subprocess
import tempfile
import threading
from pathlib import Path
from urllib.error import HTTPError
from urllib.request import ProxyHandler, Request, build_opener

TENANT = "72f988bf-86f1-41af-91ab-2d7cd011db47"
CLIENT = "5c2b7e1a-0f3d-4a8e-9b6c-2d1e4f7a8b90"
CALLER = "33333333-3333-4333-8333-333333333333"
GROUP = "0f8fad5b-d9cb-469f-a165-70867728950e"
AUDIENCE = "https://vault.azure.net"
HTTP = build_opener(ProxyHandler({}))


@contextlib.contextmanager
def serve(binary, workdir, options, environment=None):
    env = {
        key: value for key, value in os.environ.items()
        if not key.upper().startswith(("AZGUARD_", "AZCIPHER_", "AZUNIVERSE_"))
    }
    env.update(environment or {})
    command = [
        str(binary), "serve", "--in-memory", "--bind", "127.0.0.1",
        "--port", "0", "--admin-port", "0", "--shutdown-on-stdin-eof", *options,
    ]
    with subprocess.Popen(command, cwd=workdir, env=env, stdin=subprocess.PIPE,
                          stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                          text=True, encoding="utf-8", errors="replace") as process:
        ready = queue.Queue(maxsize=1)

        def watch():
            found = False
            for line in process.stdout:
                if found:
                    continue
                if line.startswith("azcipher data plane: "):
                    ready.put((line.split(": ", 1)[1].strip(), None))
                    found = True
                elif line.startswith("{"):
                    try:
                        fields = json.loads(line).get("fields", {})
                    except json.JSONDecodeError:
                        continue
                    if fields.get("message") == "Azguard listening":
                        ready.put((fields["entra_url"], fields["admin_url"]))
                        found = True
            if not found:
                ready.put(None)

        reader = threading.Thread(target=watch, daemon=True)
        reader.start()
        completed = False
        try:
            try:
                endpoints = ready.get(timeout=60)
            except queue.Empty:
                raise RuntimeError(f"{binary.name} did not report readiness") from None
            if endpoints is None:
                raise RuntimeError(f"{binary.name} exited before readiness")
            yield endpoints
            completed = True
        finally:
            process.stdin.close()
            try:
                exit_code = process.wait(timeout=15)
                if exit_code and completed:
                    raise RuntimeError(f"{binary.name} exited with code {exit_code}")
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()
                raise RuntimeError(f"{binary.name} did not stop after stdin closed") from None
            finally:
                reader.join(timeout=5)


def request(base, path, status, *, data=None, token=None):
    headers = {"Content-Type": "application/json"} if data is not None else {}
    if token is not None:
        headers["Authorization"] = f"Bearer {token}"
    payload = json.dumps(data).encode() if data is not None else None
    try:
        response = HTTP.open(Request(base + path, data=payload, headers=headers), timeout=15)
    except HTTPError as error:
        response = error
    with response:
        if response.status != status:
            raise AssertionError(f"{path}: expected HTTP {status}, got {response.status}")
        return json.load(response)


def check(azguard, azcipher, workdir):
    secret = secrets.token_urlsafe(24)
    directory_seed = workdir / "directory.toml"
    directory_seed.write_text(f"""
[[tenants]]
id = "{TENANT}"
name = "shared-local"
domain = "shared.local"

[[apps]]
tenant = "shared-local"
client_id = "{CLIENT}"
display_name = "vault-consumer"
client_secret = "{secret}"
""", encoding="ascii")
    vault_seed = workdir / "vault.toml"
    vault_seed.write_text(f"""
[vault]
name = "default"

[[secrets]]
name = "shared"
value = "directory-member"

[[rbac]]
oid = "{GROUP}"
roles = ["Key Vault Secrets User"]
""", encoding="ascii")

    guard_options = ["--graph-shim", "--seed", str(directory_seed), "--log-format", "json"]
    with serve(azguard, workdir, guard_options, {"RUST_LOG": "info"}) as (guard, admin):
        user = {"tenant": TENANT, "oid": CALLER, "upn": "caller@shared.local",
                "display_name": "Shared Directory Caller"}
        request(admin, "/admin/users", 201, data={**user, "groups": []})
        token = request(admin, "/admin/tokens/mint", 200, data={
            "tenant": TENANT, "oid": CALLER, "upn": user["upn"], "audience": AUDIENCE,
        })["access_token"]
        graph_token = request(admin, "/admin/tokens/mint", 200, data={
            "tenant": TENANT, "oid": CALLER, "upn": user["upn"],
            "audience": "https://graph.microsoft.com",
        })["access_token"]
        oidc = request(guard, f"/{TENANT}/v2.0/.well-known/openid-configuration", 200)
        vault_options = [
            "--insecure-http", "--auth", "jwks", "--jwks-url", oidc["jwks_uri"],
            "--jwks-issuer", oidc["issuer"], "--authz", "roles", "--directory-url", guard,
            "--directory-client-id", CLIENT, "--seed", str(vault_seed),
        ]
        with serve(azcipher, workdir, vault_options,
                   {"AZCIPHER_DIRECTORY_CLIENT_SECRET": secret}) as (vault, _):
            path = "/secrets/shared?api-version=7.6"
            for groups, status in [([], 403), ([GROUP], 200), ([], 403)]:
                request(admin, "/admin/users", 201, data={**user, "groups": groups})
                result = request(vault, path, status, token=token)
                if status == 200:
                    if result["value"] != "directory-member":
                        raise AssertionError("Group member did not read the seeded secret")
                    request(vault, path, 401, token=graph_token)
                else:
                    error = result["error"]
                    if (error["innererror"]["code"] != "ForbiddenByRbac"
                            or "DecisionReason: 'DeniedWithNoValidRBAC'" not in error["message"]):
                        raise AssertionError("Expected an RBAC denial after a successful lookup")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--azguard", type=Path, required=True)
    parser.add_argument("--azcipher", type=Path, required=True)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="az-shared-directory-") as directory:
        check(args.azguard.resolve(strict=True), args.azcipher.resolve(strict=True), Path(directory))
    print("Azguard-issued token and live directory RBAC passed")
