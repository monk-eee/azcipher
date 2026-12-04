# /// script
# requires-python = ">=3.10"
# dependencies = []
# ///
"""Record Wave 3 sanitized Azure Key Vault cassettes:
- Certificates 7.4/7.5/7.6/2025-07-01 schema comparison, paging & restore conflict
- RSA-2048 private JWK import, Key paging bounds & restore conflict
- Secret restore name conflict & immediate post-delete ObjectIsBeingDeleted probe
- RBAC role matrix (Secrets Officer, Crypto Officer, Crypto User, Certificates Officer)

Stdlib-only Python (plus ``az`` CLI and ``openssl``). Reuses VaultClient and
sanitization helpers from ``scripts/record-azure-keyvault.py``.
"""

from __future__ import annotations

import argparse
import hashlib
import importlib.util
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import time

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_OUT = ROOT / "tests" / "contracts" / "cassettes"


def load_base():
    spec = importlib.util.spec_from_file_location(
        "record_kv_base", ROOT / "scripts" / "record-azure-keyvault.py"
    )
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


base = load_base()
VaultClient = base.VaultClient
add_step = base.add_step
b64u_decode = base.b64u_decode
b64u_encode = base.b64u_encode
get_access_token = base.get_access_token
parse_json = base.parse_json
wait_until = base.wait_until
write_cassette = base.write_cassette


def wait_for_rbac_path(client: VaultClient, probe_path: str) -> None:
    for attempt in range(48):
        status, _, _ = client.raw_request("GET", probe_path)
        if status == 200:
            return
        if attempt == 0:
            print(f"Waiting for RBAC propagation on {client.vault_name} ({probe_path}, status={status})...")
        time.sleep(5)
    raise RuntimeError(f"RBAC did not propagate on {client.vault_name} ({probe_path}) within 240s")


def _extract_rsa_field(text: str, label: str) -> bytes:
    """Extract a hex multi-line integer block from ``openssl rsa -text -noout``."""
    pattern = re.compile(rf"^{re.escape(label)}:\s*\n((?:\s+[0-9a-f:]+\n)+)", re.M)
    m = pattern.search(text)
    if not m:
        raise RuntimeError(f"Could not find RSA component {label!r} in openssl output")
    hex_str = re.sub(r"[^0-9a-fA-F]", "", m.group(1))
    raw = bytes.fromhex(hex_str)
    # Strip ASN.1 leading sign zero byte if present
    while len(raw) > 1 and raw[0] == 0:
        raw = raw[1:]
    return raw


def generate_ephemeral_rsa_jwk() -> dict[str, object]:
    openssl = shutil.which("openssl")
    if not openssl:
        raise RuntimeError("openssl not found on PATH")
    with tempfile.TemporaryDirectory(prefix="azcipher-w3-rsa-") as tmp:
        pem = Path(tmp) / "rsa.pem"
        subprocess.run(
            [openssl, "genrsa", "-traditional", "-out", str(pem), "2048"],
            check=True,
            capture_output=True,
        )
        res = subprocess.run(
            [openssl, "rsa", "-in", str(pem), "-text", "-noout"],
            check=True,
            capture_output=True,
            text=True,
        )
        text = res.stdout
    exp_m = re.search(r"^publicExponent:\s*(\d+)\b", text, re.M)
    if not exp_m:
        raise RuntimeError("Could not parse RSA publicExponent")
    e_int = int(exp_m.group(1))
    e_bytes = e_int.to_bytes((e_int.bit_length() + 7) // 8, "big")
    return {
        "kty": "RSA",
        "key_ops": ["sign", "verify", "encrypt", "decrypt", "wrapKey", "unwrapKey"],
        "n": b64u_encode(_extract_rsa_field(text, "modulus")),
        "e": b64u_encode(e_bytes),
        "d": b64u_encode(_extract_rsa_field(text, "privateExponent")),
        "p": b64u_encode(_extract_rsa_field(text, "prime1")),
        "q": b64u_encode(_extract_rsa_field(text, "prime2")),
        "dp": b64u_encode(_extract_rsa_field(text, "exponent1")),
        "dq": b64u_encode(_extract_rsa_field(text, "exponent2")),
        "qi": b64u_encode(_extract_rsa_field(text, "coefficient")),
    }


def record_certificates_versions_and_paging(c: VaultClient, out_dir: Path) -> None:
    ex: list[dict[str, object]] = []
    for name in ("w3-cert-a", "w3-cert-b"):
        c.raw_request(
            "POST",
            f"/certificates/{name}/create",
            body={
                "policy": {
                    "key_props": {"exportable": True, "kty": "RSA", "key_size": 2048, "reuse_key": False},
                    "secret_props": {"contentType": "application/x-pkcs12"},
                    "x509_props": {"subject": f"CN={name}.synthetic.local", "validity_months": 12},
                    "issuer": {"name": "Self"},
                }
            },
        )
    for name in ("w3-cert-a", "w3-cert-b"):
        wait_until(
            lambda n=name: (parse_json(c.raw_request("GET", f"/certificates/{n}/pending")[2]).get("status") == "completed", None),
            desc=f"cert {name}",
        )

    # 1. Cross-version GET /certificates/w3-cert-a schema comparison
    for ver in ("7.4", "7.5", "7.6", "2025-07-01"):
        st, hdrs, raw = c.raw_request("GET", "/certificates/w3-cert-a", api_version=ver)
        d = parse_json(raw)
        add_step(
            ex,
            c,
            f"get_cert_schema_v_{ver.replace('.', '_').replace('-', '_')}",
            "GET",
            "/certificates/w3-cert-a",
            st,
            hdrs,
            {
                "kind": "cert_bundle",
                "top_keys": sorted(d.keys()),
                "has_cer": isinstance(d.get("cer"), str) and bool(d.get("cer")),
                "policy_keys": sorted(d.get("policy", {}).keys()) if isinstance(d.get("policy"), dict) else [],
                "attributes": c.project_attributes(d.get("attributes")),
            },
            api_version=ver,
        )

    # 2. Multi-page listing + paging bounds
    st1, hdrs1, raw1 = c.raw_request("GET", "/certificates?maxresults=1")
    d1 = parse_json(raw1)
    next_link = d1.get("nextLink")
    add_step(
        ex,
        c,
        "w3_list_certificates_page_1",
        "GET",
        "/certificates?maxresults=1",
        st1,
        hdrs1,
        {
            "kind": "cert_list",
            "top_keys": sorted(d1.keys()),
            "item_count": len(d1.get("value", [])),
            "has_next_link": bool(next_link),
            "next_link_pattern": c.sanitize_str(next_link) if isinstance(next_link, str) else None,
        },
    )
    if isinstance(next_link, str) and next_link:
        st2, hdrs2, raw2 = c.raw_request("GET", next_link)
        d2 = parse_json(raw2)
        add_step(
            ex,
            c,
            "w3_list_certificates_page_2",
            "GET",
            "/certificates?maxresults=1&$skiptoken=<token>",
            st2,
            hdrs2,
            {
                "kind": "cert_list",
                "top_keys": sorted(d2.keys()),
                "item_count": len(d2.get("value", [])),
                "has_next_link": bool(d2.get("nextLink")),
            },
        )

    for step, path in (
        ("list_certificates_maxresults_0", "/certificates?maxresults=0"),
        ("list_certificates_maxresults_26", "/certificates?maxresults=26"),
        ("list_certificates_maxresults_alpha", "/certificates?maxresults=abc"),
        ("list_certificates_invalid_skiptoken", "/certificates?$skiptoken=not-a-valid-token"),
    ):
        st, hdrs, raw = c.raw_request("GET", path)
        add_step(ex, c, step, "GET", path, st, hdrs, c.project_error(parse_json(raw), hdrs))

    # 3. Restore certificate while active name still exists -> 409 conflict
    st_b, _, raw_b = c.raw_request("POST", "/certificates/w3-cert-a/backup")
    backup_val = parse_json(raw_b).get("value", "")
    if st_b == 200 and backup_val:
        st, hdrs, raw = c.raw_request("POST", "/certificates/restore", body={"value": backup_val})
        add_step(
            ex,
            c,
            "restore_certificate_conflict_active",
            "POST",
            "/certificates/restore",
            st,
            hdrs,
            c.project_error(parse_json(raw), hdrs),
        )

    write_cassette(out_dir, c, "certificates-versions-and-paging", "certificates", c.api_version, ex)


def record_keys_rsa_import_and_paging(c: VaultClient, out_dir: Path) -> None:
    ex: list[dict[str, object]] = []
    rsa_jwk = generate_ephemeral_rsa_jwk()
    st, hdrs, raw = c.raw_request("PUT", "/keys/w3-rsa-import", body={"key": rsa_jwk})
    d = parse_json(raw)
    key_obj = d.get("key", {}) if isinstance(d, dict) else {}
    ver = str(key_obj.get("kid", "")).rsplit("/", 1)[-1]
    private_fields_present = [f for f in ("d", "p", "q", "dp", "dq", "qi") if f in key_obj]
    add_step(
        ex,
        c,
        "import_rsa_2048_jwk",
        "PUT",
        "/keys/w3-rsa-import",
        st,
        hdrs,
        {
            "kind": "key_bundle",
            "top_keys": sorted(d.keys()),
            "key_keys": sorted(key_obj.keys()),
            "kty": key_obj.get("kty"),
            "n_bytes": len(b64u_decode(key_obj["n"])) if isinstance(key_obj.get("n"), str) else 0,
            "private_fields_present": private_fields_present,
            "attributes": c.project_attributes(d.get("attributes")),
        },
    )

    if st == 200 and ver:
        digest = b64u_encode(hashlib.sha256(b"azcipher-w3-rsa-import").digest())
        st_s, hdrs_s, raw_s = c.raw_request(
            "POST", f"/keys/w3-rsa-import/{ver}/sign", body={"alg": "RS256", "value": digest}
        )
        sig = parse_json(raw_s).get("value", "")
        st_v, _, raw_v = c.raw_request(
            "POST",
            f"/keys/w3-rsa-import/{ver}/verify",
            body={"alg": "RS256", "digest": digest, "value": sig},
        )
        add_step(
            ex,
            c,
            "imported_rsa_sign_verify_rs256",
            "POST",
            "/keys/w3-rsa-import/<version>/sign+verify",
            st_s,
            hdrs_s,
            {
                "kind": "sign_verify",
                "alg": "RS256",
                "signature_bytes": len(b64u_decode(sig)) if sig else 0,
                "verified": parse_json(raw_v).get("value"),
            },
            verify_status=st_v,
        )

    # Create a second key for paging
    c.raw_request("POST", "/keys/w3-key-b/create", body={"kty": "EC", "crv": "P-256"})
    st1, hdrs1, raw1 = c.raw_request("GET", "/keys?maxresults=1")
    d1 = parse_json(raw1)
    next_link = d1.get("nextLink")
    add_step(
        ex,
        c,
        "w3_list_keys_page_1",
        "GET",
        "/keys?maxresults=1",
        st1,
        hdrs1,
        {
            "kind": "key_list",
            "top_keys": sorted(d1.keys()),
            "item_count": len(d1.get("value", [])),
            "has_next_link": bool(next_link),
            "next_link_pattern": c.sanitize_str(next_link) if isinstance(next_link, str) else None,
        },
    )
    if isinstance(next_link, str) and next_link:
        st2, hdrs2, raw2 = c.raw_request("GET", next_link)
        d2 = parse_json(raw2)
        add_step(
            ex,
            c,
            "w3_list_keys_page_2",
            "GET",
            "/keys?maxresults=1&$skiptoken=<token>",
            st2,
            hdrs2,
            {
                "kind": "key_list",
                "top_keys": sorted(d2.keys()),
                "item_count": len(d2.get("value", [])),
                "has_next_link": bool(d2.get("nextLink")),
            },
        )

    for step, path in (
        ("list_keys_maxresults_26", "/keys?maxresults=26"),
        ("list_keys_maxresults_alpha", "/keys?maxresults=abc"),
        ("list_keys_invalid_skiptoken", "/keys?$skiptoken=not-a-valid-token"),
    ):
        st, hdrs, raw = c.raw_request("GET", path)
        add_step(ex, c, step, "GET", path, st, hdrs, c.project_error(parse_json(raw), hdrs))

    # Restore key while active name still exists -> 409 conflict
    st_b, _, raw_b = c.raw_request("POST", "/keys/w3-rsa-import/backup")
    backup_val = parse_json(raw_b).get("value", "")
    if st_b == 200 and backup_val:
        st, hdrs, raw = c.raw_request("POST", "/keys/restore", body={"value": backup_val})
        add_step(
            ex,
            c,
            "restore_key_conflict_active",
            "POST",
            "/keys/restore",
            st,
            hdrs,
            c.project_error(parse_json(raw), hdrs),
        )

    write_cassette(out_dir, c, "keys-rsa-import-and-paging", "keys", c.api_version, ex)


def record_secrets_transitions_and_conflicts(c: VaultClient, out_dir: Path) -> None:
    ex: list[dict[str, object]] = []

    # 1. Restore secret while active secret with same name exists -> 409 conflict
    c.raw_request("PUT", "/secrets/w3-sec-restore", body={"value": "restore-active-test"})
    st_b, _, raw_b = c.raw_request("POST", "/secrets/w3-sec-restore/backup")
    backup_val = parse_json(raw_b).get("value", "")
    if st_b == 200 and backup_val:
        st, hdrs, raw = c.raw_request("POST", "/secrets/restore", body={"value": backup_val})
        add_step(
            ex,
            c,
            "restore_secret_conflict_active",
            "POST",
            "/secrets/restore",
            st,
            hdrs,
            c.project_error(parse_json(raw), hdrs),
        )

    # 2. Immediate post-delete ObjectIsBeingDeleted probe (up to 3 attempts)
    caught_set = None
    caught_recover = None
    for idx in range(1, 4):
        name = f"w3-sec-del-{idx}"
        c.raw_request("PUT", f"/secrets/{name}", body={"value": "transition-probe"})
        c.raw_request("DELETE", f"/secrets/{name}")
        st_put, hdrs_put, raw_put = c.raw_request("PUT", f"/secrets/{name}", body={"value": "race"})
        d_put = parse_json(raw_put)
        err_inner = (d_put.get("error", {}) or {}).get("innererror", {}) if isinstance(d_put, dict) else {}
        if caught_set is None or (isinstance(err_inner, dict) and err_inner.get("code") == "ObjectIsBeingDeleted"):
            caught_set = (st_put, hdrs_put, d_put)
        st_rec, hdrs_rec, raw_rec = c.raw_request("POST", f"/deletedsecrets/{name}/recover")
        d_rec = parse_json(raw_rec)
        rec_inner = (d_rec.get("error", {}) or {}).get("innererror", {}) if isinstance(d_rec, dict) else {}
        if caught_recover is None or (isinstance(rec_inner, dict) and rec_inner.get("code") == "ObjectIsBeingDeleted"):
            caught_recover = (st_rec, hdrs_rec, d_rec)
        if (
            isinstance(err_inner, dict)
            and err_inner.get("code") == "ObjectIsBeingDeleted"
            and isinstance(rec_inner, dict)
            and rec_inner.get("code") == "ObjectIsBeingDeleted"
        ):
            break

    if caught_set is not None:
        st, hdrs, d = caught_set
        add_step(
            ex,
            c,
            "set_secret_immediately_after_delete",
            "PUT",
            "/secrets/w3-sec-del-probe",
            st,
            hdrs,
            c.project_error(d, hdrs),
        )
    if caught_recover is not None:
        st, hdrs, d = caught_recover
        add_step(
            ex,
            c,
            "recover_secret_immediately_after_delete",
            "POST",
            "/deletedsecrets/w3-sec-del-probe/recover",
            st,
            hdrs,
            ({"kind": "secret_bundle", "top_keys": sorted(d.keys())} if st == 200 else c.project_error(d, hdrs)),
        )

    write_cassette(out_dir, c, "secrets-transitions-and-conflicts", "secrets", c.api_version, ex)


def record_rbac_roles_matrix(
    so: VaultClient,
    co: VaultClient,
    cf: VaultClient,
    cu: VaultClient,
    out_dir: Path,
) -> None:
    ex: list[dict[str, object]] = []

    # 1. Key Vault Secrets Officer: set + delete allowed, purge denied, keys denied
    st, hdrs, raw = so.raw_request("PUT", "/secrets/rbac-so-sec", body={"value": "so-test"})
    add_step(ex, so, "secrets_officer_set_secret_allowed", "PUT", "/secrets/rbac-so-sec", st, hdrs, {
        "kind": "secret_bundle", "top_keys": sorted(parse_json(raw).keys()),
    })
    st, hdrs, raw = so.raw_request("DELETE", "/secrets/rbac-so-sec")
    add_step(ex, so, "secrets_officer_delete_secret_allowed", "DELETE", "/secrets/rbac-so-sec", st, hdrs, {
        "kind": "deleted_secret", "top_keys": sorted(parse_json(raw).keys()),
    })
    wait_until(lambda: (so.raw_request("GET", "/deletedsecrets/rbac-so-sec")[0] == 200, None), desc="so deleted secret")
    st, hdrs, raw = so.raw_request("DELETE", "/deletedsecrets/rbac-so-sec")
    add_step(ex, so, "secrets_officer_purge_secret_allowed", "DELETE", "/deletedsecrets/rbac-so-sec", st, hdrs, (
        {"kind": "no_content"} if st == 204 else so.project_error(parse_json(raw), hdrs)
    ))
    st, hdrs, raw = so.raw_request("GET", "/keys?maxresults=1")
    add_step(ex, so, "secrets_officer_list_keys_denied", "GET", "/keys?maxresults=1", st, hdrs, so.project_error(parse_json(raw), hdrs))

    # 2. Key Vault Crypto Officer: create + sign + delete allowed, purge denied, secrets denied
    st, hdrs, raw = co.raw_request("POST", "/keys/rbac-co-key/create", body={"kty": "EC", "crv": "P-256"})
    d = parse_json(raw)
    ver = str(d.get("key", {}).get("kid", "")).rsplit("/", 1)[-1]
    add_step(ex, co, "crypto_officer_create_key_allowed", "POST", "/keys/rbac-co-key/create", st, hdrs, {
        "kind": "key_bundle", "top_keys": sorted(d.keys()),
    })
    if st == 200 and ver:
        digest = b64u_encode(hashlib.sha256(b"azcipher-co").digest())
        st_s, hdrs_s, raw_s = co.raw_request("POST", f"/keys/rbac-co-key/{ver}/sign", body={"alg": "ES256", "value": digest})
        add_step(ex, co, "crypto_officer_sign_allowed", "POST", "/keys/rbac-co-key/<version>/sign", st_s, hdrs_s, {
            "kind": "sign_result", "top_keys": sorted(parse_json(raw_s).keys()),
        })
    st, hdrs, raw = co.raw_request("DELETE", "/keys/rbac-co-key")
    add_step(ex, co, "crypto_officer_delete_key_allowed", "DELETE", "/keys/rbac-co-key", st, hdrs, {
        "kind": "deleted_key", "top_keys": sorted(parse_json(raw).keys()),
    })
    wait_until(lambda: (co.raw_request("GET", "/deletedkeys/rbac-co-key")[0] == 200, None), desc="co deleted key")
    st, hdrs, raw = co.raw_request("DELETE", "/deletedkeys/rbac-co-key")
    add_step(ex, co, "crypto_officer_purge_key_allowed", "DELETE", "/deletedkeys/rbac-co-key", st, hdrs, (
        {"kind": "no_content"} if st == 204 else co.project_error(parse_json(raw), hdrs)
    ))
    st, hdrs, raw = co.raw_request("GET", "/secrets?maxresults=1")
    add_step(ex, co, "crypto_officer_list_secrets_denied", "GET", "/secrets?maxresults=1", st, hdrs, co.project_error(parse_json(raw), hdrs))

    # 3. Key Vault Certificates Officer: create + delete allowed, purge denied, secrets denied
    st, hdrs, raw = cf.raw_request(
        "POST",
        "/certificates/rbac-cf-cert/create",
        body={
            "policy": {
                "x509_props": {"subject": "CN=rbac-cf.synthetic.local", "validity_months": 12},
                "issuer": {"name": "Self"},
            }
        },
    )
    add_step(ex, cf, "certificates_officer_create_cert_allowed", "POST", "/certificates/rbac-cf-cert/create", st, hdrs, {
        "kind": "cert_operation", "top_keys": sorted(parse_json(raw).keys()),
    })
    wait_until(
        lambda: (parse_json(cf.raw_request("GET", "/certificates/rbac-cf-cert/pending")[2]).get("status") == "completed", None),
        desc="cf cert completed",
    )
    st, hdrs, raw = cf.raw_request("DELETE", "/certificates/rbac-cf-cert")
    add_step(ex, cf, "certificates_officer_delete_cert_allowed", "DELETE", "/certificates/rbac-cf-cert", st, hdrs, {
        "kind": "deleted_cert", "top_keys": sorted(parse_json(raw).keys()),
    })
    wait_until(lambda: (cf.raw_request("GET", "/deletedcertificates/rbac-cf-cert")[0] == 200, None), desc="cf deleted cert")
    st, hdrs, raw = cf.raw_request("DELETE", "/deletedcertificates/rbac-cf-cert")
    add_step(ex, cf, "certificates_officer_purge_cert_allowed", "DELETE", "/deletedcertificates/rbac-cf-cert", st, hdrs, (
        {"kind": "no_content"} if st == 204 else cf.project_error(parse_json(raw), hdrs)
    ))
    st, hdrs, raw = cf.raw_request("GET", "/secrets?maxresults=1")
    add_step(ex, cf, "certificates_officer_list_secrets_denied", "GET", "/secrets?maxresults=1", st, hdrs, cf.project_error(parse_json(raw), hdrs))

    # 4. Key Vault Crypto User: list keys allowed, create/delete key denied, secrets denied
    st, hdrs, raw = cu.raw_request("GET", "/keys?maxresults=1")
    d = parse_json(raw)
    add_step(ex, cu, "crypto_user_list_keys_allowed", "GET", "/keys?maxresults=1", st, hdrs, {
        "kind": "key_list", "top_keys": sorted(d.keys()), "value_is_list": isinstance(d.get("value"), list),
    })
    for step, method, path, body in (
        ("crypto_user_create_key_denied", "POST", "/keys/cu-denied/create", {"kty": "EC", "crv": "P-256"}),
        ("crypto_user_delete_key_denied", "DELETE", "/keys/cu-denied", None),
        ("crypto_user_list_secrets_denied", "GET", "/secrets?maxresults=1", None),
    ):
        st, hdrs, raw = cu.raw_request(method, path, body=body)
        add_step(ex, cu, step, method, path, st, hdrs, cu.project_error(parse_json(raw), hdrs))

    # Sanitize with all 4 vault clients' markers checked
    text = (out_dir / "rbac-roles-matrix.json")
    write_cassette(out_dir, so, "rbac-roles-matrix", "shared", so.api_version, ex)
    written = text.read_text(encoding="utf-8")
    for client in (so, co, cf, cu):
        client.assert_sanitized(written)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--main-vault", required=True)
    parser.add_argument("--so-vault", required=True)
    parser.add_argument("--co-vault", required=True)
    parser.add_argument("--cf-vault", required=True)
    parser.add_argument("--cu-vault", required=True)
    parser.add_argument("--api-version", default="2025-07-01")
    parser.add_argument("--out", type=Path, default=DEFAULT_OUT)
    args = parser.parse_args(argv)

    args.out.mkdir(parents=True, exist_ok=True)
    token = get_access_token()
    main_c = VaultClient(args.main_vault, token, args.api_version)
    so_c = VaultClient(args.so_vault, token, args.api_version)
    co_c = VaultClient(args.co_vault, token, args.api_version)
    cf_c = VaultClient(args.cf_vault, token, args.api_version)
    cu_c = VaultClient(args.cu_vault, token, args.api_version)

    wait_for_rbac_path(main_c, "/secrets?maxresults=1")
    wait_for_rbac_path(so_c, "/secrets?maxresults=1")
    wait_for_rbac_path(co_c, "/keys?maxresults=1")
    wait_for_rbac_path(cf_c, "/certificates?maxresults=1")
    wait_for_rbac_path(cu_c, "/keys?maxresults=1")

    record_certificates_versions_and_paging(main_c, args.out)
    record_keys_rsa_import_and_paging(main_c, args.out)
    record_secrets_transitions_and_conflicts(main_c, args.out)
    record_rbac_roles_matrix(so_c, co_c, cf_c, cu_c, args.out)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
