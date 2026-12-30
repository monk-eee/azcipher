"""Run one prebuilt SDK suite against an isolated loopback vault and identity."""

import argparse
import hmac
import http.client
import ipaddress
import os
import re
import socket
import ssl
import subprocess
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit


RESOURCE = "https://vault.azure.net"
GATES = ("v0.1.0", "v0.2.0", "v0.3.0")
NAMED_HOST = re.compile(r"[a-z0-9-]+\.vault\.((?:[a-z0-9-]+\.)+localhost)")


def vault_resource(url):
    """The challenge resource the vault at `url` advertises: named vault hosts
    name `https://vault.<suffix>[:port]`, every other origin the public Key Vault resource."""
    url = urlsplit(url)
    named = NAMED_HOST.fullmatch(url.hostname or "")
    if not named:
        return RESOURCE
    port = f":{url.port}" if url.port else ""
    return f"https://vault.{named.group(1)}{port}"


def endpoint(value, schemes):
    url = urlsplit(value)
    if (url.scheme not in schemes or not url.hostname or url.username is not None
            or url.password is not None or url.query or url.fragment):
        raise ValueError("Expected a loopback endpoint without credentials, query or fragment")
    host = url.hostname
    if host != "localhost" and not host.endswith(".localhost"):
        if not ipaddress.ip_address(host).is_loopback:
            raise ValueError("Expected a loopback address")
    if not all(ipaddress.ip_address(a[4][0]).is_loopback
               for a in socket.getaddrinfo(host, url.port, type=socket.SOCK_STREAM)):
        raise ValueError("Endpoint resolved outside loopback")
    return url


def connection(url, context):
    if url.scheme == "https":
        return http.client.HTTPSConnection(url.hostname, url.port, timeout=15, context=context)
    return http.client.HTTPConnection(url.hostname, url.port, timeout=15)


def check_challenge(vault, resource, context):
    conn = connection(vault, context)
    try:
        conn.request("GET", "/secrets/azcipher-sdk-probe?api-version=7.5")
        response = conn.getresponse()
        header = response.getheader("WWW-Authenticate", "")
        if (response.status != 401 or not header.lower().startswith("bearer ")
                or not re.search(r'(?:\s|,)resource="' + re.escape(resource) + r'"(?:,|\s|$)', header)
                or not re.search(r'(?:\s|,)authorization="https?://[^"]+"', header)):
            raise RuntimeError("Expected a 401 vault Bearer challenge with authority and vault resource")
    finally:
        conn.close()


def run(mode, ca_file, command):
    env = os.environ.copy()
    vault = endpoint(env["AZCIPHER_URL"], {"https"})
    upstream = endpoint(env["IDENTITY_ENDPOINT"], {"https", "http"})
    header = env["IDENTITY_HEADER"]
    if not header or vault.path not in ("", "/") or env.get("AZCIPHER_GATE", GATES[0]) not in GATES:
        raise ValueError("Invalid vault origin, identity configuration or release gate")
    for key in ("IDENTITY_SERVER_THUMBPRINT", "MSI_ENDPOINT", "MSI_SECRET", "IMDS_ENDPOINT",
                "AZURE_POD_IDENTITY_AUTHORITY_HOST", "AZURE_CLIENT_ID", "AZURE_TENANT_ID",
                "AZURE_CLIENT_SECRET", "AZURE_FEDERATED_TOKEN_FILE", "AZURE_TOKEN_CREDENTIALS",
                "AZURE_LOG_LEVEL", "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY"):
        env.pop(key, None)
        env.pop(key.lower(), None)
    env.update(NO_PROXY="*", no_proxy="*", AZCIPHER_CONTROL=mode, PYTHONDONTWRITEBYTECODE="1")
    resource = vault_resource(env["AZCIPHER_URL"])
    context = ssl.create_default_context(cafile=ca_file)
    check_challenge(vault, resource, context)
    accepted = []

    class IdentityObserver(BaseHTTPRequestHandler):
        def log_message(self, *_):
            pass  # Identity request details must not reach runner logs.

        def do_GET(self):
            path = urlsplit(self.path)
            valid = (path.path == (upstream.path or "/")
                     and parse_qs(path.query, keep_blank_values=True) ==
                     {"resource": [resource], "api-version": ["2019-08-01"]}
                     and hmac.compare_digest(self.headers.get("X-IDENTITY-HEADER", ""), header))
            if not valid or mode != "positive":
                accepted.append(False)
                self.send_error(403)
                return
            conn = connection(upstream, context)
            try:
                conn.request("GET", self.path, headers={"X-IDENTITY-HEADER": header})
                response = conn.getresponse()
                body = response.read(65537)
                if len(body) > 65536:
                    raise ValueError("Oversized identity response")
                accepted.append(response.status == 200)
                self.send_response(response.status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
            finally:
                conn.close()

    with HTTPServer(("127.0.0.1", 0), IdentityObserver) as observer:
        env["IDENTITY_ENDPOINT"] = f"http://127.0.0.1:{observer.server_port}{upstream.path or '/'}"
        thread = threading.Thread(target=observer.serve_forever)
        thread.start()
        try:
            subprocess.run(command, env=env, check=True, timeout=600)
        finally:
            observer.shutdown()
            thread.join()
    if (mode == "positive" and not accepted) or not all(accepted):
        raise RuntimeError("App Service identity request sequence did not match the selected control")
    print(f"{mode}: passed ({len(accepted)} verified App Service token requests)")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=("positive", "challenge", "tls"))
    parser.add_argument("ca", help="Exported public development CA used by the independent challenge probe")
    parser.add_argument("command", nargs="+", help="Prebuilt SDK test command (use -- before it)")
    args = parser.parse_args()
    run(args.mode, args.ca, args.command)
