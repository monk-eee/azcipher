# /// script
# requires-python = ">=3.10"
# dependencies = []
# ///
"""Record sanitized Azure Key Vault data-plane wire cassettes against disposable vaults.

Stdlib-only Python (plus ``az`` CLI for Bearer token acquisition and ``openssl``
for ephemeral synthetic test JWK/CSR/PFX generation). Never writes bearer tokens,
vault hostnames, tenant/subscription IDs, private keys, or live secret values to disk.

Usage:
    python scripts/record-azure-keyvault.py \
        --premium-vault <name> --standard-vault <name> \
        [--api-version 2025-07-01] [--out tests/contracts/cassettes]
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import time
import urllib.error
import urllib.request

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_OUT = ROOT / "tests" / "contracts" / "cassettes"
GUID_RE = re.compile(
    r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}"
)
VERSION_RE = re.compile(r"/[0-9a-f]{32}(?=[/?#\"']|$)")
SKIPTOKEN_RE = re.compile(r"(\$skiptoken=)[^&\"']+")
PEM_PRIV_RE = re.compile(r"BEGIN [A-Z ]*PRIVATE KEY")


def b64u_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def b64u_decode(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * ((4 - len(text) % 4) % 4))


def parse_json(raw: bytes) -> dict:
    if not raw:
        return {}
    try:
        return json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        return {"_non_json": True, "text": raw.decode("utf-8", errors="replace")}


def get_access_token() -> str:
    az = shutil.which("az") or shutil.which("az.cmd")
    if not az:
        raise RuntimeError("az CLI not found on PATH")
    res = subprocess.run(
        [az, "account", "get-access-token", "--resource", "https://vault.azure.net", "--query", "accessToken", "-o", "tsv"],
        capture_output=True,
        text=True,
        check=True,
    )
    token = res.stdout.strip()
    if not token:
        raise RuntimeError("empty access token from az CLI")
    return token


class VaultClient:
    def __init__(self, vault_name: str, token: str, api_version: str = "2025-07-01") -> None:
        self.vault_name = vault_name
        self.host = f"{vault_name}.vault.azure.net"
        self.base_url = f"https://{self.host}"
        self.token = token
        self.api_version = api_version
        self._sensitive_markers = [vault_name.lower(), token]

    def raw_request(
        self,
        method: str,
        path_or_url: str,
        *,
        body: dict | list | bytes | None = None,
        api_version: str | None = ...,  # type: ignore[assignment]
        auth: bool = True,
        content_type: str = "application/json",
    ) -> tuple[int, dict[str, str], bytes]:
        if path_or_url.startswith("https://"):
            url = path_or_url
        else:
            ver = self.api_version if api_version is ... else api_version
            sep = "&" if "?" in path_or_url else "?"
            url = f"{self.base_url}{path_or_url}" + (f"{sep}api-version={ver}" if ver is not None else "")
        headers: dict[str, str] = {"Accept": "application/json"}
        if auth:
            headers["Authorization"] = f"Bearer {self.token}"
        data = None if body is None else (body if isinstance(body, bytes) else json.dumps(body).encode("utf-8"))
        if data is not None:
            headers["Content-Type"] = content_type
        req = urllib.request.Request(url, data=data, headers=headers, method=method)
        try:
            with urllib.request.urlopen(req, timeout=60) as resp:
                return resp.status, {k.lower(): v for k, v in resp.headers.items()}, resp.read()
        except urllib.error.HTTPError as err:
            return err.code, {k.lower(): v for k, v in err.headers.items()}, err.read()

    def sanitize_str(self, value: str) -> str:
        out = value.replace(self.base_url, "https://vault.example").replace(self.host, "vault.example")
        out = re.sub(re.escape(self.vault_name), "vault-placeholder", out, flags=re.I)
        out = VERSION_RE.sub("/<version>", out)
        out = SKIPTOKEN_RE.sub(r"\1<token>", out)
        return GUID_RE.sub("00000000-0000-0000-0000-000000000000", out)

    def project_headers(self, headers: dict[str, str]) -> dict[str, object]:
        out: dict[str, object] = {k: headers[k] for k in ("content-type", "cache-control", "pragma", "expires") if k in headers}
        out["has_request_id"] = "x-ms-request-id" in headers
        out["has_service_version"] = "x-ms-keyvault-service-version" in headers
        out["has_region"] = "x-ms-keyvault-region" in headers
        if "www-authenticate" in headers:
            out["www-authenticate"] = self.sanitize_str(headers["www-authenticate"])
        return out

    def project_error(self, data: dict, headers: dict[str, str] | None = None) -> dict[str, object]:
        if isinstance(data, dict) and data.get("_non_json"):
            text = self.sanitize_str(str(data.get("text", "")))
            title = re.search(r"<title>(.*?)</title>", text, re.I | re.S)
            return {
                "kind": "non_json_error",
                "content_type": (headers or {}).get("content-type"),
                "title": title.group(1).strip() if title else None,
                "length": len(text),
            }
        err = data.get("error", {}) if isinstance(data, dict) else {}
        inner = err.get("innererror")
        proj: dict[str, object] = {
            "kind": "error",
            "top_keys": sorted(data.keys()) if isinstance(data, dict) else [],
            "code": err.get("code"),
            "has_message": isinstance(err.get("message"), str) and bool(err.get("message")),
            "message_sample": self.sanitize_str(str(err.get("message", "")))[:180],
        }
        if isinstance(inner, dict):
            proj["innererror_code"] = inner.get("code")
            if isinstance(inner.get("innererror"), dict):
                proj["innererror_nested_code"] = inner["innererror"].get("code")
        return proj

    def project_attributes(self, attrs: dict | None) -> dict[str, object]:
        if not isinstance(attrs, dict):
            return {}
        out: dict[str, object] = {"keys": sorted(attrs.keys())}
        for key in ("enabled", "recoveryLevel", "recoverableDays", "exportable"):
            if key in attrs:
                out[key] = attrs[key]
        for ts in ("created", "updated", "nbf", "exp"):
            if ts in attrs:
                out[f"has_{ts}"] = isinstance(attrs[ts], int)
        return out

    def assert_sanitized(self, text: str) -> None:
        lower = text.lower()
        for marker in self._sensitive_markers:
            if marker.lower() in lower:
                raise RuntimeError("Refusing to write cassette: sensitive marker detected in output")
        if PEM_PRIV_RE.search(text):
            raise RuntimeError("Refusing to write cassette: private key PEM detected in output")


def add_step(
    ex: list[dict[str, object]],
    client: VaultClient,
    step: str,
    method: str,
    path: str,
    status: int,
    headers: dict[str, str],
    body: dict[str, object],
    **extra: object,
) -> None:
    item: dict[str, object] = {"step": step, "method": method, "path": path, "status": status}
    item.update(extra)
    item["headers"] = client.project_headers(headers)
    item["body"] = body
    ex.append(item)


def wait_for_rbac(client: VaultClient) -> None:
    for attempt in range(36):
        status, _, _ = client.raw_request("GET", "/secrets?maxresults=1")
        if status == 200:
            return
        if attempt == 0:
            print(f"Waiting for RBAC propagation on {client.vault_name} (status={status})...")
        time.sleep(5)
    raise RuntimeError(f"RBAC did not propagate on {client.vault_name} within 180s")


def wait_until(fn, *, timeout: float = 90.0, interval: float = 2.0, desc: str = "condition"):
    deadline = time.time() + timeout
    last = None
    while time.time() < deadline:
        ok, last = fn()
        if ok:
            return last
        time.sleep(interval)
    raise RuntimeError(f"Timed out waiting for {desc}: last={last}")


def generate_synthetic_crypto_inputs(tmp: Path) -> tuple[dict, Path, Path]:
    openssl = shutil.which("openssl")
    if not openssl:
        raise RuntimeError("openssl not found on PATH")
    ec_pem = tmp / "ec.pem"
    subprocess.run([openssl, "ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", str(ec_pem)], check=True, capture_output=True)
    txt = subprocess.run([openssl, "ec", "-in", str(ec_pem), "-text", "-noout"], check=True, capture_output=True, text=True).stdout

    def extract_hex(section: str) -> bytes:
        match = re.search(rf"{section}:\s*((?:[0-9a-fA-F]{{2}}:?\s*)+)", txt)
        if not match:
            raise RuntimeError(f"Could not parse {section} from openssl ec output")
        return bytes.fromhex(re.sub(r"[^0-9a-fA-F]", "", match.group(1)))

    priv = extract_hex("priv")[-32:].rjust(32, b"\x00")
    pub = extract_hex("pub")
    if pub[0] != 0x04 or len(pub) != 65:
        raise RuntimeError("Unexpected uncompressed EC point length")
    jwk = {"kty": "EC", "crv": "P-256", "x": b64u_encode(pub[1:33]), "y": b64u_encode(pub[33:65]), "d": b64u_encode(priv), "key_ops": ["sign", "verify"]}
    ca_key, ca_crt = tmp / "ca.key", tmp / "ca.crt"
    subprocess.run(
        [openssl, "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", str(ca_key), "-out", str(ca_crt), "-days", "1", "-subj", "/CN=Azcipher Synthetic Test CA"],
        check=True,
        capture_output=True,
    )
    return jwk, ca_key, ca_crt


def sign_csr_with_ca(tmp: Path, csr_der: bytes, ca_key: Path, ca_crt: Path) -> bytes:
    openssl = shutil.which("openssl")
    assert openssl is not None
    csr_path, crt_der = tmp / "req.der", tmp / "signed.der"
    csr_path.write_bytes(csr_der)
    subprocess.run(
        [openssl, "x509", "-req", "-inform", "DER", "-in", str(csr_path), "-CA", str(ca_crt), "-CAkey", str(ca_key), "-CAcreateserial", "-outform", "DER", "-out", str(crt_der), "-days", "1"],
        check=True,
        capture_output=True,
    )
    return crt_der.read_bytes()


def create_synthetic_pfx(tmp: Path) -> str:
    openssl = shutil.which("openssl")
    assert openssl is not None
    leaf_key, leaf_crt, pfx = tmp / "import.key", tmp / "import.crt", tmp / "import.pfx"
    subprocess.run([openssl, "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", str(leaf_key), "-out", str(leaf_crt), "-days", "1", "-subj", "/CN=import.synthetic.local"], check=True, capture_output=True)
    subprocess.run([openssl, "pkcs12", "-export", "-out", str(pfx), "-inkey", str(leaf_key), "-in", str(leaf_crt), "-passout", "pass:"], check=True, capture_output=True)
    return base64.b64encode(pfx.read_bytes()).decode("ascii")


def write_cassette(
    out_dir: Path,
    client: VaultClient,
    case: str,
    domain: str,
    api_version: str,
    exchanges: list[dict[str, object]],
    *,
    extra_clients: list[VaultClient] | None = None,
) -> Path:
    payload = {"schema_version": 1, "source": "azure", "domain": domain, "case": case, "api_version": api_version, "exchanges": exchanges}
    text = json.dumps(payload, indent=2) + "\n"
    client.assert_sanitized(text)
    for other in extra_clients or []:
        other.assert_sanitized(text)
    path = out_dir / f"{case}.json"
    path.write_text(text, encoding="utf-8")
    print(f"Wrote {path.name} ({len(exchanges)} exchanges)")
    return path


def record_auth_and_versions(c: VaultClient, out_dir: Path) -> None:
    ex: list[dict[str, object]] = []
    for step, method, path, ver, auth, body in (
        ("unauthenticated_challenge", "GET", "/secrets/probe", c.api_version, False, None),
        ("missing_api_version", "GET", "/secrets", None, True, None),
        ("unknown_api_version", "GET", "/secrets", "2099-01-01", True, None),
        ("malformed_api_version", "GET", "/secrets", "not-a-version", True, None),
    ):
        st, hdrs, raw = c.raw_request(method, path, api_version=ver, auth=auth, body=body)
        add_step(ex, c, step, method, path, st, hdrs, c.project_error(parse_json(raw), hdrs), api_version=ver)

    for ver in ("7.4", "7.5", "7.6", "2025-07-01"):
        st, hdrs, raw = c.raw_request("GET", "/secrets?maxresults=1", api_version=ver)
        data = parse_json(raw)
        add_step(
            ex, c, f"list_secrets_v_{ver.replace('.', '_').replace('-', '_')}",
            "GET", "/secrets?maxresults=1", st, hdrs,
            {"kind": "list", "top_keys": sorted(data.keys()), "value_is_list": isinstance(data.get("value"), list)},
            api_version=ver,
        )

    st, hdrs, raw = c.raw_request("PUT", "/secrets/bad-json", body=b"{not-json")
    add_step(ex, c, "malformed_json_body", "PUT", "/secrets/bad-json", st, hdrs, c.project_error(parse_json(raw), hdrs), api_version=c.api_version)
    write_cassette(out_dir, c, "auth-and-versions", "shared", c.api_version, ex)


def record_secrets(c: VaultClient, out_dir: Path) -> None:
    ex_life: list[dict[str, object]] = []
    n1, n2 = "rec-sec-alpha", "rec-sec-beta"

    st, hdrs, raw = c.raw_request(
        "PUT", f"/secrets/{n1}",
        body={"value": "synthetic-v1", "contentType": "text/plain", "tags": {"env": "test", "step": "v1"}, "attributes": {"enabled": True, "nbf": 1700000000, "exp": 1900000000}},
    )
    d = parse_json(raw)
    v1_ver = d["id"].rsplit("/", 1)[-1]
    add_step(ex_life, c, "set_secret_v1", "PUT", f"/secrets/{n1}", st, hdrs, {
        "kind": "secret_bundle", "top_keys": sorted(d.keys()), "id_pattern": c.sanitize_str(d["id"]),
        "version_hex_len": len(v1_ver), "value_matches": d.get("value") == "synthetic-v1",
        "contentType": d.get("contentType"), "tags": d.get("tags"), "attributes": c.project_attributes(d.get("attributes")),
    })

    for step, path in (("get_secret_latest", f"/secrets/{n1}"), ("get_secret_version", f"/secrets/{n1}/{v1_ver}")):
        st, hdrs, raw = c.raw_request("GET", path)
        d = parse_json(raw)
        add_step(ex_life, c, step, "GET", c.sanitize_str(path), st, hdrs, {
            "kind": "secret_bundle", "top_keys": sorted(d.keys()), "id_pattern": c.sanitize_str(d.get("id", "")),
            "value_matches": d.get("value") == "synthetic-v1", "contentType": d.get("contentType"),
            "tags": d.get("tags"), "attributes": c.project_attributes(d.get("attributes")),
        })

    st, hdrs, raw = c.raw_request("PUT", f"/secrets/{n1}", body={"value": "synthetic-v2"})
    d2 = parse_json(raw)
    v2_ver = d2["id"].rsplit("/", 1)[-1]
    add_step(ex_life, c, "set_secret_v2", "PUT", f"/secrets/{n1}", st, hdrs, {
        "kind": "secret_bundle", "version_changed": v2_ver != v1_ver, "value_matches": d2.get("value") == "synthetic-v2",
        "attributes": c.project_attributes(d2.get("attributes")),
    })
    c.raw_request("PUT", f"/secrets/{n2}", body={"value": "synthetic-beta"})

    st, hdrs, raw = c.raw_request("GET", "/secrets?maxresults=1")
    p1 = parse_json(raw)
    next_link = p1.get("nextLink")
    add_step(ex_life, c, "list_secrets_page_1", "GET", "/secrets?maxresults=1", st, hdrs, {
        "kind": "secret_list", "top_keys": sorted(p1.keys()), "item_count": len(p1.get("value", [])),
        "item_keys": sorted(p1["value"][0].keys()) if p1.get("value") else [],
        "has_next_link": bool(next_link), "next_link_pattern": c.sanitize_str(next_link) if next_link else None,
    })
    if next_link:
        st, hdrs, raw = c.raw_request("GET", next_link)
        p2 = parse_json(raw)
        add_step(ex_life, c, "list_secrets_page_2", "GET", "/secrets?$skiptoken=<token>", st, hdrs, {
            "kind": "secret_list", "item_count": len(p2.get("value", [])), "has_next_link": bool(p2.get("nextLink")),
        })

    st, hdrs, raw = c.raw_request("GET", f"/secrets/{n1}/versions?maxresults=1")
    vp1 = parse_json(raw)
    add_step(ex_life, c, "list_secret_versions_page_1", "GET", f"/secrets/{n1}/versions?maxresults=1", st, hdrs, {
        "kind": "secret_list", "item_count": len(vp1.get("value", [])),
        "item_keys": sorted(vp1["value"][0].keys()) if vp1.get("value") else [], "has_next_link": bool(vp1.get("nextLink")),
    })

    st, hdrs, raw = c.raw_request("PATCH", f"/secrets/{n1}/{v2_ver}", body={"contentType": "application/json", "tags": {"updated": "yes"}, "attributes": {"enabled": False}})
    ud = parse_json(raw)
    add_step(ex_life, c, "update_secret_disable", "PATCH", f"/secrets/{n1}/<version>", st, hdrs, {
        "kind": "secret_item", "top_keys": sorted(ud.keys()), "has_value": "value" in ud,
        "contentType": ud.get("contentType"), "tags": ud.get("tags"), "attributes": c.project_attributes(ud.get("attributes")),
    })
    st, hdrs, raw = c.raw_request("GET", f"/secrets/{n1}/{v2_ver}")
    add_step(ex_life, c, "get_disabled_secret", "GET", f"/secrets/{n1}/<version>", st, hdrs, c.project_error(parse_json(raw), hdrs))
    c.raw_request("PATCH", f"/secrets/{n1}/{v2_ver}", body={"attributes": {"enabled": True}})

    st, hdrs, raw = c.raw_request("GET", "/secrets/does-not-exist-999")
    add_step(ex_life, c, "get_missing_secret", "GET", "/secrets/does-not-exist-999", st, hdrs, c.project_error(parse_json(raw), hdrs))
    st, hdrs, raw = c.raw_request("PUT", "/secrets/bad_name!", body={"value": "x"})
    add_step(ex_life, c, "set_invalid_secret_name", "PUT", "/secrets/bad_name!", st, hdrs, c.project_error(parse_json(raw), hdrs))
    write_cassette(out_dir, c, "secrets-lifecycle", "secrets", c.api_version, ex_life)

    ex_sd: list[dict[str, object]] = []
    st, hdrs, raw = c.raw_request("POST", f"/secrets/{n1}/backup")
    bk = parse_json(raw)
    backup_val = bk.get("value", "")
    add_step(ex_sd, c, "backup_secret", "POST", f"/secrets/{n1}/backup", st, hdrs, {"kind": "backup", "top_keys": sorted(bk.keys()), "has_value": bool(backup_val)})

    st, hdrs, raw = c.raw_request("DELETE", f"/secrets/{n1}")
    dd = parse_json(raw)
    add_step(ex_sd, c, "delete_secret", "DELETE", f"/secrets/{n1}", st, hdrs, {
        "kind": "deleted_secret", "top_keys": sorted(dd.keys()), "recovery_id_pattern": c.sanitize_str(dd.get("recoveryId", "")),
        "has_deleted_date": isinstance(dd.get("deletedDate"), int), "has_scheduled_purge_date": isinstance(dd.get("scheduledPurgeDate"), int),
        "attributes": c.project_attributes(dd.get("attributes")),
    })
    st, hdrs, raw = wait_until(lambda: ((r := c.raw_request("GET", f"/deletedsecrets/{n1}"))[0] == 200, r), desc="deleted secret")
    gds = parse_json(raw)
    add_step(ex_sd, c, "get_deleted_secret", "GET", f"/deletedsecrets/{n1}", st, hdrs, {
        "kind": "deleted_secret", "top_keys": sorted(gds.keys()), "recovery_id_pattern": c.sanitize_str(gds.get("recoveryId", "")),
        "attributes": c.project_attributes(gds.get("attributes")),
    })

    st, hdrs, raw = c.raw_request("PUT", f"/secrets/{n1}", body={"value": "conflict"})
    add_step(ex_sd, c, "set_secret_conflict_while_deleted", "PUT", f"/secrets/{n1}", st, hdrs, c.project_error(parse_json(raw), hdrs))

    st, hdrs, raw = c.raw_request("GET", "/deletedsecrets?maxresults=5")
    lds = parse_json(raw)
    add_step(ex_sd, c, "list_deleted_secrets", "GET", "/deletedsecrets?maxresults=5", st, hdrs, {
        "kind": "deleted_secret_list", "top_keys": sorted(lds.keys()), "item_count_gte_1": len(lds.get("value", [])) >= 1,
        "item_keys": sorted(lds["value"][0].keys()) if lds.get("value") else [],
    })

    st, hdrs, raw = c.raw_request("POST", f"/deletedsecrets/{n1}/recover")
    rec = parse_json(raw)
    add_step(ex_sd, c, "recover_deleted_secret", "POST", f"/deletedsecrets/{n1}/recover", st, hdrs, {
        "kind": "secret_bundle", "top_keys": sorted(rec.keys()), "id_pattern": c.sanitize_str(rec.get("id", "")),
        "attributes": c.project_attributes(rec.get("attributes")),
    })
    wait_until(lambda: (c.raw_request("GET", f"/secrets/{n1}")[0] == 200, None), desc="recovered secret")

    c.raw_request("DELETE", f"/secrets/{n1}")
    wait_until(lambda: (c.raw_request("GET", f"/deletedsecrets/{n1}")[0] == 200, None), desc="deleted secret before purge")
    st, hdrs, raw = c.raw_request("DELETE", f"/deletedsecrets/{n1}")
    add_step(ex_sd, c, "purge_deleted_secret", "DELETE", f"/deletedsecrets/{n1}", st, hdrs, {"kind": "empty", "empty": len(raw) == 0})
    wait_until(lambda: (c.raw_request("GET", f"/deletedsecrets/{n1}")[0] == 404, None), desc="secret purge completion")

    st, hdrs, raw = c.raw_request("GET", f"/deletedsecrets/{n1}")
    add_step(ex_sd, c, "get_purged_secret", "GET", f"/deletedsecrets/{n1}", st, hdrs, c.project_error(parse_json(raw), hdrs))

    st, hdrs, raw = c.raw_request("POST", "/secrets/restore", body={"value": backup_val})
    rst = parse_json(raw)
    add_step(ex_sd, c, "restore_secret", "POST", "/secrets/restore", st, hdrs, {
        "kind": "secret_bundle", "top_keys": sorted(rst.keys()), "id_pattern": c.sanitize_str(rst.get("id", "")),
        "has_value": "value" in rst, "attributes": c.project_attributes(rst.get("attributes")),
    })
    write_cassette(out_dir, c, "secrets-soft-delete-and-backup", "secrets", c.api_version, ex_sd)


def record_keys(c: VaultClient, std_c: VaultClient, out_dir: Path, ec_jwk: dict) -> None:
    ex_life: list[dict[str, object]] = []
    created: dict[str, tuple[str, str]] = {}
    for name, body in (
        ("rec-rsa-2048", {"kty": "RSA", "key_size": 2048}),
        ("rec-rsa-3072", {"kty": "RSA", "key_size": 3072}),
        ("rec-rsahsm-2048", {"kty": "RSA-HSM", "key_size": 2048}),
        ("rec-ec-p256", {"kty": "EC", "crv": "P-256"}),
        ("rec-ec-p384", {"kty": "EC", "crv": "P-384"}),
        ("rec-ec-p521", {"kty": "EC", "crv": "P-521"}),
        ("rec-ec-p256k", {"kty": "EC", "crv": "P-256K"}),
        ("rec-echsm-p256", {"kty": "EC-HSM", "crv": "P-256"}),
    ):
        st, hdrs, raw = c.raw_request("POST", f"/keys/{name}/create", body=body)
        d = parse_json(raw)
        key = d.get("key", {})
        kid = key.get("kid", "")
        ver = kid.rsplit("/", 1)[-1] if kid else ""
        created[name] = (kid, ver)
        add_step(ex_life, c, f"create_{name.replace('-', '_')}", "POST", f"/keys/{name}/create", st, hdrs, {
            "kind": "key_bundle", "top_keys": sorted(d.keys()), "kid_pattern": c.sanitize_str(kid),
            "version_hex_len": len(ver), "kty": key.get("kty"), "crv": key.get("crv"), "key_ops": key.get("key_ops"),
            "n_bytes": len(b64u_decode(key["n"])) if "n" in key else None,
            "x_bytes": len(b64u_decode(key["x"])) if "x" in key else None,
            "attributes": c.project_attributes(d.get("attributes")),
        })

    st, hdrs, raw = c.raw_request("PUT", "/keys/rec-ec-imported", body={"key": ec_jwk, "Hsm": False})
    imp = parse_json(raw)
    add_step(ex_life, c, "import_ec_key", "PUT", "/keys/rec-ec-imported", st, hdrs, {
        "kind": "key_bundle", "top_keys": sorted(imp.keys()), "kty": imp.get("key", {}).get("kty"),
        "crv": imp.get("key", {}).get("crv"), "has_d_in_response": "d" in imp.get("key", {}),
        "attributes": c.project_attributes(imp.get("attributes")),
    })

    _, rsa_ver = created["rec-rsa-2048"]
    for step, path in (("get_key_latest", "/keys/rec-rsa-2048"), ("get_key_version", f"/keys/rec-rsa-2048/{rsa_ver}")):
        st, hdrs, raw = c.raw_request("GET", path)
        d = parse_json(raw)
        add_step(ex_life, c, step, "GET", c.sanitize_str(path), st, hdrs, {
            "kind": "key_bundle", "top_keys": sorted(d.keys()), "kty": d.get("key", {}).get("kty"),
            "attributes": c.project_attributes(d.get("attributes")),
        })

    st, hdrs, raw = c.raw_request("PATCH", f"/keys/rec-rsa-3072/{created['rec-rsa-3072'][1]}", body={"key_ops": ["verify"], "tags": {"role": "verify-only"}})
    ud = parse_json(raw)
    add_step(ex_life, c, "update_key_ops_and_tags", "PATCH", "/keys/rec-rsa-3072/<version>", st, hdrs, {
        "kind": "key_bundle", "key_ops": ud.get("key", {}).get("key_ops"), "tags": ud.get("tags"),
        "attributes": c.project_attributes(ud.get("attributes")),
    })

    st, hdrs, raw = c.raw_request("GET", "/keys?maxresults=2")
    lk = parse_json(raw)
    add_step(ex_life, c, "list_keys_page_1", "GET", "/keys?maxresults=2", st, hdrs, {
        "kind": "key_list", "top_keys": sorted(lk.keys()), "item_count": len(lk.get("value", [])),
        "item_keys": sorted(lk["value"][0].keys()) if lk.get("value") else [], "has_next_link": bool(lk.get("nextLink")),
    })

    st, hdrs, raw = c.raw_request("POST", "/keys/rec-rsa-2048/rotate", body={})
    rot = parse_json(raw)
    rot_ver = rot.get("key", {}).get("kid", "").rsplit("/", 1)[-1]
    add_step(ex_life, c, "rotate_key", "POST", "/keys/rec-rsa-2048/rotate", st, hdrs, {
        "kind": "key_bundle", "version_changed": rot_ver != rsa_ver, "kty": rot.get("key", {}).get("kty"),
        "attributes": c.project_attributes(rot.get("attributes")),
    })

    st, hdrs, raw = c.raw_request("GET", "/keys/rec-rsa-2048/versions?maxresults=1")
    kv = parse_json(raw)
    add_step(ex_life, c, "list_key_versions_page_1", "GET", "/keys/rec-rsa-2048/versions?maxresults=1", st, hdrs, {
        "kind": "key_list", "item_count": len(kv.get("value", [])), "has_next_link": bool(kv.get("nextLink")),
    })

    st, hdrs, raw = c.raw_request("GET", "/keys/rec-rsa-2048/rotationpolicy")
    rp0 = parse_json(raw)
    add_step(ex_life, c, "get_default_rotation_policy", "GET", "/keys/rec-rsa-2048/rotationpolicy", st, hdrs, {
        "kind": "rotation_policy", "top_keys": sorted(rp0.keys()), "lifetimeActions": rp0.get("lifetimeActions"),
    })

    st, hdrs, raw = c.raw_request(
        "PUT", "/keys/rec-rsa-2048/rotationpolicy",
        body={"lifetimeActions": [{"trigger": {"timeBeforeExpiry": "P30D"}, "action": {"type": "Notify"}}, {"trigger": {"timeAfterCreate": "P90D"}, "action": {"type": "Rotate"}}], "attributes": {"expiryTime": "P180D"}},
    )
    rp1 = parse_json(raw)
    add_step(ex_life, c, "update_rotation_policy", "PUT", "/keys/rec-rsa-2048/rotationpolicy", st, hdrs, {
        "kind": "rotation_policy", "top_keys": sorted(rp1.keys()), "id_pattern": c.sanitize_str(rp1.get("id", "")),
        "lifetimeActions": rp1.get("lifetimeActions"), "expiryTime": rp1.get("attributes", {}).get("expiryTime"),
    })

    st, hdrs, raw = c.raw_request("POST", f"/keys/rec-rsa-2048/{rot_ver}/release", body={"target": "synthetic-attestation-token"})
    add_step(ex_life, c, "release_non_exportable_key", "POST", "/keys/rec-rsa-2048/<version>/release", st, hdrs, c.project_error(parse_json(raw), hdrs))

    st, hdrs, raw = c.raw_request("GET", "/keys/does-not-exist-999")
    add_step(ex_life, c, "get_missing_key", "GET", "/keys/does-not-exist-999", st, hdrs, c.project_error(parse_json(raw), hdrs))
    write_cassette(out_dir, c, "keys-lifecycle", "keys", c.api_version, ex_life)

    ex_cry: list[dict[str, object]] = []
    digests = {
        256: b64u_encode(hashlib.sha256(b"azcipher-contract-payload").digest()),
        384: b64u_encode(hashlib.sha384(b"azcipher-contract-payload").digest()),
        512: b64u_encode(hashlib.sha512(b"azcipher-contract-payload").digest()),
    }
    tampered_256 = b64u_encode(hashlib.sha256(b"azcipher-tampered").digest())

    for key_name, ver, alg, bits in (
        ("rec-rsa-2048", rot_ver, "RS256", 256), ("rec-rsa-2048", rot_ver, "RS384", 384), ("rec-rsa-2048", rot_ver, "RS512", 512),
        ("rec-rsa-2048", rot_ver, "PS256", 256), ("rec-rsa-2048", rot_ver, "PS384", 384), ("rec-rsa-2048", rot_ver, "PS512", 512),
        ("rec-ec-p256", created["rec-ec-p256"][1], "ES256", 256), ("rec-ec-p384", created["rec-ec-p384"][1], "ES384", 384),
        ("rec-ec-p521", created["rec-ec-p521"][1], "ES512", 512), ("rec-ec-p256k", created["rec-ec-p256k"][1], "ES256K", 256),
    ):
        st_s, hdrs_s, raw_s = c.raw_request("POST", f"/keys/{key_name}/{ver}/sign", body={"alg": alg, "value": digests[bits]})
        sd = parse_json(raw_s)
        sig = sd.get("value", "")
        st_v, _, raw_v = c.raw_request("POST", f"/keys/{key_name}/{ver}/verify", body={"alg": alg, "digest": digests[bits], "value": sig})
        vd = parse_json(raw_v)
        add_step(ex_cry, c, f"sign_verify_{alg.lower()}", "POST", f"/keys/{key_name}/<version>/sign+verify", st_s, hdrs_s, {
            "kind": "sign_verify", "alg": alg, "sign_keys": sorted(sd.keys()),
            "signature_bytes": len(b64u_decode(sig)) if sig else 0, "verify_keys": sorted(vd.keys()), "verified": vd.get("value"),
        }, verify_status=st_v)
        if alg == "ES256":
            st_b, hdrs_b, raw_b = c.raw_request("POST", f"/keys/{key_name}/{ver}/verify", body={"alg": alg, "digest": tampered_256, "value": sig})
            add_step(ex_cry, c, "verify_tampered_es256", "POST", f"/keys/{key_name}/<version>/verify", st_b, hdrs_b, {"kind": "verify", "value": parse_json(raw_b).get("value")})

    plaintext_b64 = b64u_encode(b"azcipher-synthetic-plaintext-32b")
    for alg in ("RSA-OAEP", "RSA-OAEP-256", "RSA1_5"):
        slug = alg.lower().replace("-", "_")
        st_e, hdrs_e, raw_e = c.raw_request("POST", f"/keys/rec-rsa-2048/{rot_ver}/encrypt", body={"alg": alg, "value": plaintext_b64})
        ct = parse_json(raw_e).get("value", "")
        st_d, _, raw_d = c.raw_request("POST", f"/keys/rec-rsa-2048/{rot_ver}/decrypt", body={"alg": alg, "value": ct})
        add_step(ex_cry, c, f"encrypt_decrypt_{slug}", "POST", "/keys/rec-rsa-2048/<version>/encrypt+decrypt", st_e, hdrs_e, {
            "kind": "encrypt_decrypt", "alg": alg, "ciphertext_bytes": len(b64u_decode(ct)) if ct else 0,
            "roundtrip_matches": parse_json(raw_d).get("value") == plaintext_b64,
        }, decrypt_status=st_d)

        st_w, hdrs_w, raw_w = c.raw_request("POST", f"/keys/rec-rsa-2048/{rot_ver}/wrapkey", body={"alg": alg, "value": plaintext_b64})
        wrapped = parse_json(raw_w).get("value", "")
        st_u, _, raw_u = c.raw_request("POST", f"/keys/rec-rsa-2048/{rot_ver}/unwrapkey", body={"alg": alg, "value": wrapped})
        add_step(ex_cry, c, f"wrap_unwrap_{slug}", "POST", "/keys/rec-rsa-2048/<version>/wrapkey+unwrapkey", st_w, hdrs_w, {
            "kind": "wrap_unwrap", "alg": alg, "wrapped_bytes": len(b64u_decode(wrapped)) if wrapped else 0,
            "roundtrip_matches": parse_json(raw_u).get("value") == plaintext_b64,
        }, unwrap_status=st_u)

    st, hdrs, raw = c.raw_request("POST", f"/keys/rec-rsa-3072/{created['rec-rsa-3072'][1]}/sign", body={"alg": "RS256", "value": digests[256]})
    add_step(ex_cry, c, "sign_disallowed_by_key_ops", "POST", "/keys/rec-rsa-3072/<version>/sign", st, hdrs, c.project_error(parse_json(raw), hdrs))
    c.raw_request("PATCH", f"/keys/rec-rsa-3072/{created['rec-rsa-3072'][1]}", body={"attributes": {"enabled": False}})
    st, hdrs, raw = c.raw_request("POST", f"/keys/rec-rsa-3072/{created['rec-rsa-3072'][1]}/verify", body={"alg": "RS256", "digest": digests[256], "value": b64u_encode(b"\x00" * 384)})
    add_step(ex_cry, c, "verify_disabled_key", "POST", "/keys/rec-rsa-3072/<version>/verify", st, hdrs, c.project_error(parse_json(raw), hdrs))

    for count in (1, 32, 128, 0, 129):
        st, hdrs, raw = c.raw_request("POST", "/rng", body={"count": count})
        d = parse_json(raw)
        body_proj = {"kind": "rng", "top_keys": sorted(d.keys()), "random_bytes_len": len(b64u_decode(d["value"])) if "value" in d else 0} if st == 200 else c.project_error(d, hdrs)
        add_step(ex_cry, c, f"rng_count_{count}", "POST", "/rng", st, hdrs, body_proj)
    write_cassette(out_dir, c, "keys-crypto-ops", "keys", c.api_version, ex_cry)

    ex_sd: list[dict[str, object]] = []
    target_key = "rec-ec-p256"
    st, hdrs, raw = c.raw_request("POST", f"/keys/{target_key}/backup")
    bk = parse_json(raw)
    backup_val = bk.get("value", "")
    add_step(ex_sd, c, "backup_key", "POST", f"/keys/{target_key}/backup", st, hdrs, {"kind": "backup", "top_keys": sorted(bk.keys()), "has_value": bool(backup_val)})

    st, hdrs, raw = c.raw_request("DELETE", f"/keys/{target_key}")
    dk = parse_json(raw)
    add_step(ex_sd, c, "delete_key", "DELETE", f"/keys/{target_key}", st, hdrs, {
        "kind": "deleted_key", "top_keys": sorted(dk.keys()), "recovery_id_pattern": c.sanitize_str(dk.get("recoveryId", "")),
        "attributes": c.project_attributes(dk.get("attributes")),
    })
    st, hdrs, raw = wait_until(lambda: ((r := c.raw_request("GET", f"/deletedkeys/{target_key}"))[0] == 200, r), desc="deleted key")
    add_step(ex_sd, c, "get_deleted_key", "GET", f"/deletedkeys/{target_key}", st, hdrs, {
        "kind": "deleted_key", "top_keys": sorted(parse_json(raw).keys()), "recovery_id_pattern": c.sanitize_str(parse_json(raw).get("recoveryId", "")),
    })

    st, hdrs, raw = c.raw_request("POST", f"/keys/{target_key}/create", body={"kty": "EC", "crv": "P-256"})
    add_step(ex_sd, c, "create_key_conflict_while_deleted", "POST", f"/keys/{target_key}/create", st, hdrs, c.project_error(parse_json(raw), hdrs))

    st, hdrs, raw = c.raw_request("GET", "/deletedkeys?maxresults=5")
    ldk = parse_json(raw)
    add_step(ex_sd, c, "list_deleted_keys", "GET", "/deletedkeys?maxresults=5", st, hdrs, {
        "kind": "deleted_key_list", "item_count_gte_1": len(ldk.get("value", [])) >= 1,
        "item_keys": sorted(ldk["value"][0].keys()) if ldk.get("value") else [],
    })

    st, hdrs, raw = c.raw_request("POST", f"/deletedkeys/{target_key}/recover")
    add_step(ex_sd, c, "recover_deleted_key", "POST", f"/deletedkeys/{target_key}/recover", st, hdrs, {"kind": "key_bundle", "top_keys": sorted(parse_json(raw).keys())})
    wait_until(lambda: (c.raw_request("GET", f"/keys/{target_key}")[0] == 200, None), desc="recovered key")

    c.raw_request("DELETE", f"/keys/{target_key}")
    wait_until(lambda: (c.raw_request("GET", f"/deletedkeys/{target_key}")[0] == 200, None), desc="deleted key before purge")
    st, hdrs, raw = c.raw_request("DELETE", f"/deletedkeys/{target_key}")
    add_step(ex_sd, c, "purge_deleted_key", "DELETE", f"/deletedkeys/{target_key}", st, hdrs, {"kind": "empty", "empty": len(raw) == 0})
    wait_until(lambda: (c.raw_request("GET", f"/deletedkeys/{target_key}")[0] == 404, None), desc="key purge completion")

    st, hdrs, raw = c.raw_request("POST", "/keys/restore", body={"value": backup_val})
    rk = parse_json(raw)
    add_step(ex_sd, c, "restore_key", "POST", "/keys/restore", st, hdrs, {
        "kind": "key_bundle", "top_keys": sorted(rk.keys()), "kty": rk.get("key", {}).get("kty"), "crv": rk.get("key", {}).get("crv"),
    })

    for kty, body in (("RSA-HSM", {"kty": "RSA-HSM", "key_size": 2048}), ("EC-HSM", {"kty": "EC-HSM", "crv": "P-256"})):
        st, hdrs, raw = std_c.raw_request("POST", f"/keys/std-reject-{kty.lower()}/create", body=body)
        add_step(ex_sd, std_c, f"standard_sku_reject_{kty.lower().replace('-', '_')}", "POST", f"/keys/std-reject-{kty.lower()}/create", st, hdrs, std_c.project_error(parse_json(raw), hdrs))

    for kty, body in (("oct", {"kty": "oct", "key_size": 256}), ("OKP", {"kty": "OKP", "crv": "Ed25519"})):
        st, hdrs, raw = c.raw_request("POST", f"/keys/unsupported-{kty.lower()}/create", body=body)
        add_step(ex_sd, c, f"reject_unsupported_kty_{kty.lower()}", "POST", f"/keys/unsupported-{kty.lower()}/create", st, hdrs, c.project_error(parse_json(raw), hdrs))

    write_cassette(out_dir, c, "keys-soft-delete-backup-and-sku", "keys", c.api_version, ex_sd, extra_clients=[std_c])


def record_certificates(c: VaultClient, out_dir: Path, tmp: Path, ca_key: Path, ca_crt: Path) -> None:
    ex_life: list[dict[str, object]] = []
    self_pfx, self_pem, unk_cancel, unk_merge, imp_name = (
        "rec-cert-self-pfx", "rec-cert-self-pem", "rec-cert-unk-cancel", "rec-cert-unk-merge", "rec-cert-imported",
    )

    for name, ctype in ((self_pfx, "application/x-pkcs12"), (self_pem, "application/x-pem-file")):
        st, hdrs, raw = c.raw_request(
            "POST", f"/certificates/{name}/create",
            body={"policy": {"key_props": {"exportable": True, "kty": "RSA", "key_size": 2048, "reuse_key": False}, "secret_props": {"contentType": ctype}, "x509_props": {"subject": "CN=synthetic.local", "sans": {"dns_names": ["synthetic.local"]}, "validity_months": 12}, "issuer": {"name": "Self"}}},
        )
        op = parse_json(raw)
        add_step(ex_life, c, f"create_{name.replace('-', '_')}", "POST", f"/certificates/{name}/create", st, hdrs, {
            "kind": "cert_operation", "top_keys": sorted(op.keys()), "id_pattern": c.sanitize_str(op.get("id", "")),
            "status": op.get("status"), "issuer": op.get("issuer"), "has_csr": bool(op.get("csr")),
        })

    def poll_completed(name: str):
        s, h, r = c.raw_request("GET", f"/certificates/{name}/pending")
        d = parse_json(r)
        return s == 200 and d.get("status") == "completed", (s, h, d)

    st, hdrs, op_done = wait_until(lambda: poll_completed(self_pfx), desc="self-signed pfx cert")
    wait_until(lambda: poll_completed(self_pem), desc="self-signed pem cert")
    add_step(ex_life, c, "get_cert_operation_completed", "GET", f"/certificates/{self_pfx}/pending", st, hdrs, {
        "kind": "cert_operation", "top_keys": sorted(op_done.keys()), "status": op_done.get("status"),
        "target_pattern": c.sanitize_str(op_done.get("target", "")),
    })

    st, hdrs, raw = c.raw_request("GET", f"/certificates/{self_pfx}")
    cert = parse_json(raw)
    cert_ver = cert["id"].rsplit("/", 1)[-1]
    add_step(ex_life, c, "get_certificate_latest", "GET", f"/certificates/{self_pfx}", st, hdrs, {
        "kind": "cert_bundle", "top_keys": sorted(cert.keys()), "id_pattern": c.sanitize_str(cert.get("id", "")),
        "kid_pattern": c.sanitize_str(cert.get("kid", "")), "sid_pattern": c.sanitize_str(cert.get("sid", "")),
        "has_cer": bool(cert.get("cer")), "has_x5t": bool(cert.get("x5t")), "attributes": c.project_attributes(cert.get("attributes")),
    })

    for step, name in (("get_managed_secret_pfx", self_pfx), ("get_managed_secret_pem", self_pem)):
        st, hdrs, raw = c.raw_request("GET", f"/secrets/{name}")
        ms = parse_json(raw)
        add_step(ex_life, c, step, "GET", f"/secrets/{name}", st, hdrs, {
            "kind": "managed_secret", "managed": ms.get("managed"), "contentType": ms.get("contentType"), "has_value": bool(ms.get("value")),
        })

    st, hdrs, raw = c.raw_request("GET", f"/keys/{self_pfx}")
    mk = parse_json(raw)
    add_step(ex_life, c, "get_managed_key", "GET", f"/keys/{self_pfx}", st, hdrs, {"kind": "managed_key", "managed": mk.get("managed"), "kty": mk.get("key", {}).get("kty")})

    st, hdrs, raw = c.raw_request("DELETE", f"/secrets/{self_pfx}")
    add_step(ex_life, c, "delete_managed_secret_rejected", "DELETE", f"/secrets/{self_pfx}", st, hdrs, c.project_error(parse_json(raw), hdrs))

    st, hdrs, raw = c.raw_request("PATCH", f"/certificates/{self_pfx}/{cert_ver}", body={"tags": {"tier": "local"}})
    add_step(ex_life, c, "update_certificate", "PATCH", f"/certificates/{self_pfx}/<version>", st, hdrs, {"kind": "cert_bundle", "tags": parse_json(raw).get("tags")})

    st, hdrs, raw = c.raw_request("GET", "/certificates?maxresults=1")
    lc = parse_json(raw)
    add_step(ex_life, c, "list_certificates_page_1", "GET", "/certificates?maxresults=1", st, hdrs, {
        "kind": "cert_list", "item_count": len(lc.get("value", [])),
        "item_keys": sorted(lc["value"][0].keys()) if lc.get("value") else [], "has_next_link": bool(lc.get("nextLink")),
    })

    st, hdrs, raw = c.raw_request("GET", f"/certificates/{self_pfx}/versions")
    add_step(ex_life, c, "list_certificate_versions", "GET", f"/certificates/{self_pfx}/versions", st, hdrs, {"kind": "cert_list", "item_count": len(parse_json(raw).get("value", []))})

    st, hdrs, raw = c.raw_request("GET", f"/certificates/{self_pfx}/policy")
    pol = parse_json(raw)
    add_step(ex_life, c, "get_certificate_policy", "GET", f"/certificates/{self_pfx}/policy", st, hdrs, {
        "kind": "cert_policy", "top_keys": sorted(pol.keys()), "issuer": pol.get("issuer"), "secret_props": pol.get("secret_props"),
    })

    st, hdrs, raw = c.raw_request("PATCH", f"/certificates/{self_pfx}/policy", body={"lifetime_actions": [{"trigger": {"days_before_expiry": 30}, "action": {"action_type": "EmailContacts"}}]})
    add_step(ex_life, c, "update_certificate_policy", "PATCH", f"/certificates/{self_pfx}/policy", st, hdrs, {"kind": "cert_policy", "lifetime_actions": parse_json(raw).get("lifetime_actions")})

    unk_policy = lambda subj: {"policy": {"key_props": {"exportable": True, "kty": "RSA", "key_size": 2048, "reuse_key": False}, "secret_props": {"contentType": "application/x-pkcs12"}, "x509_props": {"subject": subj, "validity_months": 12}, "issuer": {"name": "Unknown"}}}
    c.raw_request("POST", f"/certificates/{unk_cancel}/create", body=unk_policy("CN=cancel.synthetic.local"))
    st, hdrs, raw = c.raw_request("PATCH", f"/certificates/{unk_cancel}/pending", body={"cancellation_requested": True})
    add_step(ex_life, c, "cancel_cert_operation", "PATCH", f"/certificates/{unk_cancel}/pending", st, hdrs, {
        "kind": "cert_operation", "status": parse_json(raw).get("status"), "cancellation_requested": parse_json(raw).get("cancellation_requested"),
    })
    st, hdrs, raw = c.raw_request("DELETE", f"/certificates/{unk_cancel}/pending")
    add_step(ex_life, c, "delete_cert_operation", "DELETE", f"/certificates/{unk_cancel}/pending", st, hdrs, {"kind": "cert_operation", "top_keys": sorted(parse_json(raw).keys())})

    st, hdrs, raw = c.raw_request("POST", f"/certificates/{unk_merge}/create", body=unk_policy("CN=merge.synthetic.local"))
    op_unk = parse_json(raw)
    csr_b64 = op_unk.get("csr") or wait_until(lambda: (bool((d := parse_json(c.raw_request("GET", f"/certificates/{unk_merge}/pending")[2])).get("csr")), d), desc="pending CSR")["csr"]
    add_step(ex_life, c, "create_cert_unknown_issuer_pending_csr", "POST", f"/certificates/{unk_merge}/create", st, hdrs, {
        "kind": "cert_operation", "status": op_unk.get("status"), "has_csr": bool(csr_b64), "csr_der_bytes_gt_0": len(base64.b64decode(csr_b64)) > 0,
    })

    signed_der = sign_csr_with_ca(tmp, base64.b64decode(csr_b64), ca_key, ca_crt)
    st, hdrs, raw = c.raw_request("POST", f"/certificates/{unk_merge}/pending/merge", body={"x5c": [base64.b64encode(signed_der).decode("ascii")]})
    merged = parse_json(raw)
    add_step(ex_life, c, "merge_certificate", "POST", f"/certificates/{unk_merge}/pending/merge", st, hdrs, {
        "kind": "cert_bundle", "top_keys": sorted(merged.keys()), "has_cer": bool(merged.get("cer")), "attributes": c.project_attributes(merged.get("attributes")),
    })

    st, hdrs, raw = c.raw_request("POST", f"/certificates/{imp_name}/import", body={"value": create_synthetic_pfx(tmp)})
    imp = parse_json(raw)
    add_step(ex_life, c, "import_certificate_pfx", "POST", f"/certificates/{imp_name}/import", st, hdrs, {
        "kind": "cert_bundle", "top_keys": sorted(imp.keys()), "has_cer": bool(imp.get("cer")), "attributes": c.project_attributes(imp.get("attributes")),
    })

    st, hdrs, raw = c.raw_request("POST", "/certificates/rec-cert-unconfigured-issuer/create", body={"policy": {"x509_props": {"subject": "CN=bad.synthetic.local", "validity_months": 12}, "issuer": {"name": "DigiCert"}}})
    add_step(ex_life, c, "create_cert_unconfigured_issuer", "POST", "/certificates/rec-cert-unconfigured-issuer/create", st, hdrs, c.project_error(parse_json(raw), hdrs))
    write_cassette(out_dir, c, "certificates-lifecycle", "certificates", c.api_version, ex_life)

    ex_sd: list[dict[str, object]] = []
    st, hdrs, raw = c.raw_request("POST", f"/certificates/{self_pfx}/backup")
    bk = parse_json(raw)
    backup_val = bk.get("value", "")
    add_step(ex_sd, c, "backup_certificate", "POST", f"/certificates/{self_pfx}/backup", st, hdrs, {"kind": "backup", "top_keys": sorted(bk.keys()), "has_value": bool(backup_val)})

    st, hdrs, raw = c.raw_request("DELETE", f"/certificates/{self_pfx}")
    dc = parse_json(raw)
    add_step(ex_sd, c, "delete_certificate", "DELETE", f"/certificates/{self_pfx}", st, hdrs, {
        "kind": "deleted_cert", "top_keys": sorted(dc.keys()), "recovery_id_pattern": c.sanitize_str(dc.get("recoveryId", "")),
    })
    st, hdrs, raw = wait_until(lambda: ((r := c.raw_request("GET", f"/deletedcertificates/{self_pfx}"))[0] == 200, r), desc="deleted certificate")
    add_step(ex_sd, c, "get_deleted_certificate", "GET", f"/deletedcertificates/{self_pfx}", st, hdrs, {"kind": "deleted_cert", "top_keys": sorted(parse_json(raw).keys())})

    st, hdrs, raw = c.raw_request("GET", "/deletedcertificates?maxresults=5")
    ldc = parse_json(raw)
    add_step(ex_sd, c, "list_deleted_certificates", "GET", "/deletedcertificates?maxresults=5", st, hdrs, {
        "kind": "deleted_cert_list", "item_count_gte_1": len(ldc.get("value", [])) >= 1,
        "item_keys": sorted(ldc["value"][0].keys()) if ldc.get("value") else [],
    })

    st, hdrs, raw = c.raw_request("POST", f"/deletedcertificates/{self_pfx}/recover")
    add_step(ex_sd, c, "recover_deleted_certificate", "POST", f"/deletedcertificates/{self_pfx}/recover", st, hdrs, {"kind": "cert_bundle", "top_keys": sorted(parse_json(raw).keys())})
    wait_until(lambda: (c.raw_request("GET", f"/certificates/{self_pfx}")[0] == 200, None), desc="recovered cert")

    c.raw_request("DELETE", f"/certificates/{self_pfx}")
    wait_until(lambda: (c.raw_request("GET", f"/deletedcertificates/{self_pfx}")[0] == 200, None), desc="deleted cert before purge")
    st, hdrs, raw = c.raw_request("DELETE", f"/deletedcertificates/{self_pfx}")
    add_step(ex_sd, c, "purge_deleted_certificate", "DELETE", f"/deletedcertificates/{self_pfx}", st, hdrs, {"kind": "empty", "empty": len(raw) == 0})
    wait_until(lambda: (c.raw_request("GET", f"/deletedcertificates/{self_pfx}")[0] == 404, None), desc="cert purge completion")

    st, hdrs, raw = c.raw_request("POST", "/certificates/restore", body={"value": backup_val})
    add_step(ex_sd, c, "restore_certificate", "POST", "/certificates/restore", st, hdrs, {"kind": "cert_bundle", "top_keys": sorted(parse_json(raw).keys())})
    write_cassette(out_dir, c, "certificates-soft-delete-and-backup", "certificates", c.api_version, ex_sd)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--premium-vault", required=True, help="Disposable Premium Key Vault name")
    parser.add_argument("--standard-vault", required=True, help="Disposable Standard Key Vault name")
    parser.add_argument("--api-version", default="2025-07-01", help="Target Key Vault API version")
    parser.add_argument("--out", type=Path, default=DEFAULT_OUT, help="Cassette output directory")
    args = parser.parse_args(argv)

    args.out.mkdir(parents=True, exist_ok=True)
    token = get_access_token()
    prem = VaultClient(args.premium_vault, token, args.api_version)
    std = VaultClient(args.standard_vault, token, args.api_version)
    wait_for_rbac(prem)
    wait_for_rbac(std)

    tmp = Path(tempfile.mkdtemp(prefix="azcipher-rec-"))
    try:
        ec_jwk, ca_key, ca_crt = generate_synthetic_crypto_inputs(tmp)
        record_auth_and_versions(prem, args.out)
        record_secrets(prem, args.out)
        record_keys(prem, std, args.out, ec_jwk)
        record_certificates(prem, args.out, tmp, ca_key, ca_crt)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
