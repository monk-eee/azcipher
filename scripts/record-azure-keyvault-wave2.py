# /// script
# requires-python = ">=3.10"
# dependencies = []
# ///
"""Record Wave 2 sanitized Azure Key Vault cassettes: RBAC denials, edge cases,
time windows (nbf/exp), crypto validation errors, API version diffs, managed-object
guards, and certificate contacts/issuers.

Reuses VaultClient and sanitization helpers from ``scripts/record-azure-keyvault.py``.
"""

from __future__ import annotations

import argparse
import hashlib
import importlib.util
from pathlib import Path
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
wait_for_rbac = base.wait_for_rbac
wait_until = base.wait_until
write_cassette = base.write_cassette


def record_rbac_denials(rbac: VaultClient, out_dir: Path) -> None:
    ex: list[dict[str, object]] = []
    # Confirmed allowed for Key Vault Secrets User:
    st, hdrs, raw = rbac.raw_request("GET", "/secrets?maxresults=1")
    d = parse_json(raw)
    add_step(ex, rbac, "secrets_user_list_secrets_allowed", "GET", "/secrets?maxresults=1", st, hdrs, {
        "kind": "secret_list", "top_keys": sorted(d.keys()), "value_is_list": isinstance(d.get("value"), list),
    })

    # Denied operations for Key Vault Secrets User:
    for step, method, path, body in (
        ("secrets_user_set_secret_denied", "PUT", "/secrets/denied-write", {"value": "x"}),
        ("secrets_user_delete_secret_denied", "DELETE", "/secrets/denied-delete", None),
        ("secrets_user_list_deleted_secrets_denied", "GET", "/deletedsecrets?maxresults=1", None),
        ("secrets_user_list_keys_denied", "GET", "/keys?maxresults=1", None),
        ("secrets_user_create_key_denied", "POST", "/keys/denied-key/create", {"kty": "RSA", "key_size": 2048}),
        ("secrets_user_list_certificates_denied", "GET", "/certificates?maxresults=1", None),
    ):
        st, hdrs, raw = rbac.raw_request(method, path, body=body)
        add_step(ex, rbac, step, method, path, st, hdrs, rbac.project_error(parse_json(raw), hdrs))

    write_cassette(out_dir, rbac, "rbac-denials", "shared", rbac.api_version, ex)


def record_secrets_edge_cases(c: VaultClient, out_dir: Path) -> None:
    ex: list[dict[str, object]] = []
    now = int(time.time())
    past = now - 3600
    future = now + 86400 * 30

    # 1. Expired secret (exp in past) -> read back
    st, hdrs, raw = c.raw_request("PUT", "/secrets/edge-sec-expired", body={"value": "expired-val", "attributes": {"enabled": True, "exp": past}})
    add_step(ex, c, "set_expired_secret", "PUT", "/secrets/edge-sec-expired", st, hdrs, {
        "kind": "secret_bundle", "attributes": c.project_attributes(parse_json(raw).get("attributes")),
    })
    st, hdrs, raw = c.raw_request("GET", "/secrets/edge-sec-expired")
    d = parse_json(raw)
    add_step(ex, c, "get_expired_secret", "GET", "/secrets/edge-sec-expired", st, hdrs, (
        {"kind": "secret_bundle", "value_matches": d.get("value") == "expired-val", "attributes": c.project_attributes(d.get("attributes"))}
        if st == 200 else c.project_error(d, hdrs)
    ))

    # 2. Not-yet-valid secret (nbf in future) -> read back
    st, hdrs, raw = c.raw_request("PUT", "/secrets/edge-sec-nbf-future", body={"value": "future-val", "attributes": {"enabled": True, "nbf": future}})
    add_step(ex, c, "set_future_nbf_secret", "PUT", "/secrets/edge-sec-nbf-future", st, hdrs, {
        "kind": "secret_bundle", "attributes": c.project_attributes(parse_json(raw).get("attributes")),
    })
    st, hdrs, raw = c.raw_request("GET", "/secrets/edge-sec-nbf-future")
    d = parse_json(raw)
    add_step(ex, c, "get_future_nbf_secret", "GET", "/secrets/edge-sec-nbf-future", st, hdrs, (
        {"kind": "secret_bundle", "value_matches": d.get("value") == "future-val", "attributes": c.project_attributes(d.get("attributes"))}
        if st == 200 else c.project_error(d, hdrs)
    ))

    # 3. Inverted window (nbf > exp)
    st, hdrs, raw = c.raw_request("PUT", "/secrets/edge-sec-bad-window", body={"value": "x", "attributes": {"nbf": future, "exp": past}})
    d = parse_json(raw)
    add_step(ex, c, "set_secret_nbf_gt_exp", "PUT", "/secrets/edge-sec-bad-window", st, hdrs, (
        {"kind": "secret_bundle", "attributes": c.project_attributes(d.get("attributes"))} if st == 200 else c.project_error(d, hdrs)
    ))

    # 4. Empty string value, missing value field, >15 tags
    st, hdrs, raw = c.raw_request("PUT", "/secrets/edge-sec-empty", body={"value": ""})
    d = parse_json(raw)
    add_step(ex, c, "set_secret_empty_value", "PUT", "/secrets/edge-sec-empty", st, hdrs, (
        {"kind": "secret_bundle", "value_is_empty": d.get("value") == ""} if st == 200 else c.project_error(d, hdrs)
    ))
    st, hdrs, raw = c.raw_request("PUT", "/secrets/edge-sec-no-val", body={"contentType": "text/plain"})
    add_step(ex, c, "set_secret_missing_value", "PUT", "/secrets/edge-sec-no-val", st, hdrs, c.project_error(parse_json(raw), hdrs))
    too_many_tags = {f"k{i}": f"v{i}" for i in range(16)}
    st, hdrs, raw = c.raw_request("PUT", "/secrets/edge-sec-16-tags", body={"value": "x", "tags": too_many_tags})
    add_step(ex, c, "set_secret_16_tags", "PUT", "/secrets/edge-sec-16-tags", st, hdrs, c.project_error(parse_json(raw), hdrs))

    # 5. Paging bounds & malformed skiptoken
    for step, path in (
        ("list_secrets_maxresults_0", "/secrets?maxresults=0"),
        ("list_secrets_maxresults_26", "/secrets?maxresults=26"),
        ("list_secrets_maxresults_alpha", "/secrets?maxresults=abc"),
        ("list_secrets_invalid_skiptoken", "/secrets?$skiptoken=not-a-valid-token"),
    ):
        st, hdrs, raw = c.raw_request("GET", path)
        add_step(ex, c, step, "GET", path, st, hdrs, c.project_error(parse_json(raw), hdrs))

    # 6. Missing resources on PATCH / DELETE / recover / purge / corrupt restore
    for step, method, path, body in (
        ("update_missing_secret", "PATCH", "/secrets/missing-sec/00000000000000000000000000000001", {"attributes": {"enabled": False}}),
        ("delete_missing_secret", "DELETE", "/secrets/missing-sec", None),
        ("recover_missing_deleted_secret", "POST", "/deletedsecrets/missing-sec/recover", None),
        ("purge_missing_deleted_secret", "DELETE", "/deletedsecrets/missing-sec", None),
        ("restore_secret_corrupt_blob", "POST", "/secrets/restore", {"value": "bm90LWEtdmFsaWQtYmFja3Vw"}),
    ):
        st, hdrs, raw = c.raw_request(method, path, body=body)
        add_step(ex, c, step, method, path, st, hdrs, c.project_error(parse_json(raw), hdrs))

    # 7. API version schema comparison on GET /secrets/edge-sec-empty
    for ver in ("7.4", "7.5", "7.6", "2025-07-01"):
        st, hdrs, raw = c.raw_request("GET", "/secrets/edge-sec-empty", api_version=ver)
        d = parse_json(raw)
        add_step(ex, c, f"get_secret_schema_v_{ver.replace('.', '_').replace('-', '_')}", "GET", "/secrets/edge-sec-empty", st, hdrs, {
            "kind": "secret_bundle", "top_keys": sorted(d.keys()), "attributes": c.project_attributes(d.get("attributes")),
        }, api_version=ver)

    write_cassette(out_dir, c, "secrets-edge-cases", "secrets", c.api_version, ex)


def record_keys_edge_cases(c: VaultClient, out_dir: Path) -> None:
    ex: list[dict[str, object]] = []
    now = int(time.time())
    past = now - 3600
    future = now + 86400 * 30
    d256 = b64u_encode(hashlib.sha256(b"azcipher-w2").digest())
    d512 = b64u_encode(hashlib.sha512(b"azcipher-w2").digest())

    # 1. RSA-4096 create + RS512 + PS512 sign/verify
    st, hdrs, raw = c.raw_request("POST", "/keys/edge-rsa-4096/create", body={"kty": "RSA", "key_size": 4096})
    d = parse_json(raw)
    rsa4k_ver = d["key"]["kid"].rsplit("/", 1)[-1]
    add_step(ex, c, "create_rsa_4096", "POST", "/keys/edge-rsa-4096/create", st, hdrs, {
        "kind": "key_bundle", "kty": d["key"].get("kty"), "n_bytes": len(b64u_decode(d["key"]["n"])),
        "attributes": c.project_attributes(d.get("attributes")),
    })
    for alg in ("RS512", "PS512"):
        st_s, hdrs_s, raw_s = c.raw_request("POST", f"/keys/edge-rsa-4096/{rsa4k_ver}/sign", body={"alg": alg, "value": d512})
        sig = parse_json(raw_s).get("value", "")
        st_v, _, raw_v = c.raw_request("POST", f"/keys/edge-rsa-4096/{rsa4k_ver}/verify", body={"alg": alg, "digest": d512, "value": sig})
        add_step(ex, c, f"rsa_4096_sign_verify_{alg.lower()}", "POST", "/keys/edge-rsa-4096/<version>/sign+verify", st_s, hdrs_s, {
            "kind": "sign_verify", "alg": alg, "signature_bytes": len(b64u_decode(sig)) if sig else 0, "verified": parse_json(raw_v).get("value"),
        }, verify_status=st_v)

    # 2. Expired key (exp in past) & future nbf key -> GET + sign
    st, hdrs, raw = c.raw_request("POST", "/keys/edge-key-expired/create", body={"kty": "EC", "crv": "P-256", "attributes": {"enabled": True, "exp": past}})
    exp_ver = parse_json(raw)["key"]["kid"].rsplit("/", 1)[-1]
    add_step(ex, c, "create_expired_key", "POST", "/keys/edge-key-expired/create", st, hdrs, {"kind": "key_bundle", "attributes": c.project_attributes(parse_json(raw).get("attributes"))})
    st, hdrs, raw = c.raw_request("GET", "/keys/edge-key-expired")
    add_step(ex, c, "get_expired_key", "GET", "/keys/edge-key-expired", st, hdrs, {"kind": "key_bundle", "kty": parse_json(raw).get("key", {}).get("kty")})
    st, hdrs, raw = c.raw_request("POST", f"/keys/edge-key-expired/{exp_ver}/sign", body={"alg": "ES256", "value": d256})
    add_step(ex, c, "sign_with_expired_key", "POST", "/keys/edge-key-expired/<version>/sign", st, hdrs, c.project_error(parse_json(raw), hdrs))

    st, hdrs, raw = c.raw_request("POST", "/keys/edge-key-nbf-future/create", body={"kty": "EC", "crv": "P-256", "attributes": {"enabled": True, "nbf": future}})
    nbf_ver = parse_json(raw)["key"]["kid"].rsplit("/", 1)[-1]
    add_step(ex, c, "create_future_nbf_key", "POST", "/keys/edge-key-nbf-future/create", st, hdrs, {"kind": "key_bundle", "attributes": c.project_attributes(parse_json(raw).get("attributes"))})
    st, hdrs, raw = c.raw_request("POST", f"/keys/edge-key-nbf-future/{nbf_ver}/sign", body={"alg": "ES256", "value": d256})
    add_step(ex, c, "sign_with_future_nbf_key", "POST", "/keys/edge-key-nbf-future/<version>/sign", st, hdrs, c.project_error(parse_json(raw), hdrs))

    # 3. Key creation validation errors
    for step, body in (
        ("create_rsa_1024_rejected", {"kty": "RSA", "key_size": 1024}),
        ("create_rsa_1536_rejected", {"kty": "RSA", "key_size": 1536}),
        ("create_ec_invalid_curve", {"kty": "EC", "crv": "P-192"}),
        ("create_key_invalid_ops", {"kty": "RSA", "key_size": 2048, "key_ops": ["bogusOp"]}),
    ):
        st, hdrs, raw = c.raw_request("POST", f"/keys/{step.replace('_', '-')}/create", body=body)
        add_step(ex, c, step, "POST", f"/keys/{step.replace('_', '-')}/create", st, hdrs, c.project_error(parse_json(raw), hdrs))

    st, hdrs, raw = c.raw_request("PUT", "/keys/edge-bad-import", body={"key": {"kty": "EC", "crv": "P-256", "x": b64u_encode(b"\x01" * 32), "y": b64u_encode(b"\x02" * 32)}})
    add_step(ex, c, "import_jwk_missing_private_d", "PUT", "/keys/edge-bad-import", st, hdrs, c.project_error(parse_json(raw), hdrs))

    # 4. Crypto negative cases (using valid RSA-4096 and fresh P-256 key)
    ec_raw = parse_json(c.raw_request("POST", "/keys/edge-ec-ok/create", body={"kty": "EC", "crv": "P-256"})[2])
    ec_ver = ec_raw["key"]["kid"].rsplit("/", 1)[-1]
    for step, path, body in (
        ("sign_wrong_digest_len_rs256", f"/keys/edge-rsa-4096/{rsa4k_ver}/sign", {"alg": "RS256", "value": b64u_encode(b"\x00" * 16)}),
        ("sign_wrong_digest_len_es256", f"/keys/edge-ec-ok/{ec_ver}/sign", {"alg": "ES256", "value": b64u_encode(b"\x00" * 48)}),
        ("sign_es256_on_rsa_key", f"/keys/edge-rsa-4096/{rsa4k_ver}/sign", {"alg": "ES256", "value": d256}),
        ("sign_rs256_on_ec_key", f"/keys/edge-ec-ok/{ec_ver}/sign", {"alg": "RS256", "value": d256}),
        ("encrypt_rsa_oaep_on_ec_key", f"/keys/edge-ec-ok/{ec_ver}/encrypt", {"alg": "RSA-OAEP", "value": b64u_encode(b"hi")}),
        ("sign_unknown_alg_hs256", f"/keys/edge-rsa-4096/{rsa4k_ver}/sign", {"alg": "HS256", "value": d256}),
        ("decrypt_corrupt_ciphertext", f"/keys/edge-rsa-4096/{rsa4k_ver}/decrypt", {"alg": "RSA-OAEP-256", "value": b64u_encode(b"\x00" * 512)}),
        ("encrypt_oversized_plaintext", f"/keys/edge-rsa-4096/{rsa4k_ver}/encrypt", {"alg": "RSA-OAEP-256", "value": b64u_encode(b"A" * 500)}),
    ):
        st, hdrs, raw = c.raw_request("POST", path, body=body)
        add_step(ex, c, step, "POST", c.sanitize_str(path), st, hdrs, c.project_error(parse_json(raw), hdrs))

    # 5. Rotation policy validation & missing key negative ops
    for step, method, path, body in (
        ("rotation_policy_too_short", "PUT", "/keys/edge-ec-ok/rotationpolicy", {"lifetimeActions": [{"trigger": {"timeAfterCreate": "P1D"}, "action": {"type": "Rotate"}}]}),
        ("rotation_policy_bad_duration", "PUT", "/keys/edge-ec-ok/rotationpolicy", {"lifetimeActions": [{"trigger": {"timeAfterCreate": "not-iso"}, "action": {"type": "Rotate"}}]}),
        ("list_keys_maxresults_0", "GET", "/keys?maxresults=0", None),
        ("delete_missing_key", "DELETE", "/keys/missing-key", None),
        ("backup_missing_key", "POST", "/keys/missing-key/backup", None),
        ("restore_key_corrupt_blob", "POST", "/keys/restore", {"value": "bm90LWEtdmFsaWQtYmFja3Vw"}),
    ):
        st, hdrs, raw = c.raw_request(method, path, body=body)
        add_step(ex, c, step, method, path, st, hdrs, c.project_error(parse_json(raw), hdrs))

    # 6. API version schema comparison on GET /keys/edge-rsa-4096
    for ver in ("7.4", "7.5", "7.6", "2025-07-01"):
        st, hdrs, raw = c.raw_request("GET", "/keys/edge-rsa-4096", api_version=ver)
        d = parse_json(raw)
        add_step(ex, c, f"get_key_schema_v_{ver.replace('.', '_').replace('-', '_')}", "GET", "/keys/edge-rsa-4096", st, hdrs, {
            "kind": "key_bundle", "top_keys": sorted(d.keys()), "key_keys": sorted(d.get("key", {}).keys()),
            "attributes": c.project_attributes(d.get("attributes")),
        }, api_version=ver)

    write_cassette(out_dir, c, "keys-edge-cases", "keys", c.api_version, ex)


def record_certificates_edge_cases(c: VaultClient, out_dir: Path) -> None:
    ex: list[dict[str, object]] = []
    name = "edge-cert-managed"
    c.raw_request(
        "POST", f"/certificates/{name}/create",
        body={"policy": {"key_props": {"exportable": True, "kty": "RSA", "key_size": 2048, "reuse_key": False}, "secret_props": {"contentType": "application/x-pkcs12"}, "x509_props": {"subject": "CN=edge.synthetic.local", "validity_months": 12}, "issuer": {"name": "Self"}}},
    )
    wait_until(
        lambda: (parse_json(c.raw_request("GET", f"/certificates/{name}/pending")[2]).get("status") == "completed", None),
        desc="edge managed cert",
    )
    cert = parse_json(c.raw_request("GET", f"/certificates/{name}")[2])
    ver = cert["id"].rsplit("/", 1)[-1]

    # 1. Managed backing object write/delete guards
    for step, method, path, body in (
        ("overwrite_managed_secret_rejected", "PUT", f"/secrets/{name}", {"value": "overwrite"}),
        ("update_managed_secret_rejected", "PATCH", f"/secrets/{name}/{ver}", {"tags": {"x": "1"}}),
        ("create_over_managed_key_rejected", "POST", f"/keys/{name}/create", {"kty": "RSA", "key_size": 2048}),
        ("update_managed_key_rejected", "PATCH", f"/keys/{name}/{ver}", {"tags": {"x": "1"}}),
        ("delete_managed_key_rejected", "DELETE", f"/keys/{name}", None),
    ):
        st, hdrs, raw = c.raw_request(method, path, body=body)
        d = parse_json(raw)
        add_step(ex, c, step, method, c.sanitize_str(path), st, hdrs, (
            {"kind": "allowed", "top_keys": sorted(d.keys())} if st == 200 else c.project_error(d, hdrs)
        ))

    # 2. Missing certificate / policy / pending / merge-without-pending / corrupt import / invalid create
    for step, method, path, body in (
        ("get_missing_certificate", "GET", "/certificates/missing-cert", None),
        ("get_missing_cert_pending", "GET", "/certificates/missing-cert/pending", None),
        ("get_missing_cert_policy", "GET", "/certificates/missing-cert/policy", None),
        ("merge_without_pending_op", "POST", f"/certificates/{name}/pending/merge", {"x5c": ["AA=="]}),
        ("import_corrupt_pfx", "POST", "/certificates/edge-bad-pfx/import", {"value": "bm90LWEtcGZ4"}),
        ("create_cert_missing_issuer", "POST", "/certificates/edge-no-issuer/create", {"policy": {"x509_props": {"subject": "CN=no-issuer.local"}}}),
    ):
        st, hdrs, raw = c.raw_request(method, path, body=body)
        add_step(ex, c, step, method, path, st, hdrs, c.project_error(parse_json(raw), hdrs))

    # 3. Soft-deleted certificate name collision
    c.raw_request("DELETE", f"/certificates/{name}")
    wait_until(lambda: (c.raw_request("GET", f"/deletedcertificates/{name}")[0] == 200, None), desc="deleted edge cert")
    st, hdrs, raw = c.raw_request(
        "POST", f"/certificates/{name}/create",
        body={"policy": {"x509_props": {"subject": "CN=edge.synthetic.local", "validity_months": 12}, "issuer": {"name": "Self"}}},
    )
    add_step(ex, c, "create_cert_conflict_while_deleted", "POST", f"/certificates/{name}/create", st, hdrs, c.project_error(parse_json(raw), hdrs))

    write_cassette(out_dir, c, "certificates-edge-cases", "certificates", c.api_version, ex)


def record_contacts_and_issuers(c: VaultClient, out_dir: Path) -> None:
    ex: list[dict[str, object]] = []

    # Contacts lifecycle
    st, hdrs, raw = c.raw_request("GET", "/certificates/contacts")
    add_step(ex, c, "get_contacts_empty", "GET", "/certificates/contacts", st, hdrs, c.project_error(parse_json(raw), hdrs))

    st, hdrs, raw = c.raw_request("PUT", "/certificates/contacts", body={"contacts": [{"email": "test@example.invalid", "name": "Synthetic Contact"}]})
    d = parse_json(raw)
    add_step(ex, c, "set_contacts", "PUT", "/certificates/contacts", st, hdrs, {
        "kind": "contacts", "top_keys": sorted(d.keys()), "id_pattern": c.sanitize_str(d.get("id", "")), "contacts": d.get("contacts"),
    })

    st, hdrs, raw = c.raw_request("GET", "/certificates/contacts")
    d = parse_json(raw)
    add_step(ex, c, "get_contacts", "GET", "/certificates/contacts", st, hdrs, {"kind": "contacts", "contacts": d.get("contacts")})

    st, hdrs, raw = c.raw_request("DELETE", "/certificates/contacts")
    d = parse_json(raw)
    add_step(ex, c, "delete_contacts", "DELETE", "/certificates/contacts", st, hdrs, {"kind": "contacts", "top_keys": sorted(d.keys())})

    st, hdrs, raw = c.raw_request("GET", "/certificates/contacts")
    add_step(ex, c, "get_contacts_after_delete", "GET", "/certificates/contacts", st, hdrs, c.project_error(parse_json(raw), hdrs))

    # Issuers lifecycle
    st, hdrs, raw = c.raw_request("GET", "/certificates/issuers")
    d = parse_json(raw)
    add_step(ex, c, "list_issuers_empty", "GET", "/certificates/issuers", st, hdrs, {
        "kind": "issuer_list", "top_keys": sorted(d.keys()), "item_count": len(d.get("value", [])),
    })

    st, hdrs, raw = c.raw_request(
        "PUT", "/certificates/issuers/rec-issuer",
        body={"provider": "Test", "org_details": {"admin_details": [{"first_name": "Test", "last_name": "Admin", "email": "admin@example.invalid"}]}},
    )
    d = parse_json(raw)
    add_step(ex, c, "set_issuer", "PUT", "/certificates/issuers/rec-issuer", st, hdrs, {
        "kind": "issuer", "top_keys": sorted(d.keys()), "id_pattern": c.sanitize_str(d.get("id", "")),
        "provider": d.get("provider"), "attributes": c.project_attributes(d.get("attributes")),
    })

    st, hdrs, raw = c.raw_request("GET", "/certificates/issuers/rec-issuer")
    d = parse_json(raw)
    add_step(ex, c, "get_issuer", "GET", "/certificates/issuers/rec-issuer", st, hdrs, {"kind": "issuer", "provider": d.get("provider")})

    st, hdrs, raw = c.raw_request("GET", "/certificates/issuers")
    d = parse_json(raw)
    add_step(ex, c, "list_issuers_populated", "GET", "/certificates/issuers", st, hdrs, {
        "kind": "issuer_list", "item_count": len(d.get("value", [])), "item_keys": sorted(d["value"][0].keys()) if d.get("value") else [],
    })

    st, hdrs, raw = c.raw_request("PATCH", "/certificates/issuers/rec-issuer", body={"attributes": {"enabled": False}})
    d = parse_json(raw)
    add_step(ex, c, "update_issuer_disable", "PATCH", "/certificates/issuers/rec-issuer", st, hdrs, {
        "kind": "issuer", "attributes": c.project_attributes(d.get("attributes")),
    })

    st, hdrs, raw = c.raw_request("DELETE", "/certificates/issuers/rec-issuer")
    add_step(ex, c, "delete_issuer", "DELETE", "/certificates/issuers/rec-issuer", st, hdrs, {"kind": "issuer", "top_keys": sorted(parse_json(raw).keys())})

    st, hdrs, raw = c.raw_request("GET", "/certificates/issuers/rec-issuer")
    add_step(ex, c, "get_missing_issuer", "GET", "/certificates/issuers/rec-issuer", st, hdrs, c.project_error(parse_json(raw), hdrs))

    write_cassette(out_dir, c, "certificates-contacts-and-issuers", "certificates", c.api_version, ex)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--main-vault", required=True, help="Disposable admin Premium Key Vault")
    parser.add_argument("--rbac-vault", required=True, help="Disposable Secrets-User RBAC Standard Key Vault")
    parser.add_argument("--api-version", default="2025-07-01")
    parser.add_argument("--out", type=Path, default=DEFAULT_OUT)
    args = parser.parse_args(argv)

    args.out.mkdir(parents=True, exist_ok=True)
    token = get_access_token()
    main_c = VaultClient(args.main_vault, token, args.api_version)
    rbac_c = VaultClient(args.rbac_vault, token, args.api_version)

    wait_for_rbac(main_c)
    wait_for_rbac(rbac_c)

    record_rbac_denials(rbac_c, args.out)
    record_secrets_edge_cases(main_c, args.out)
    record_keys_edge_cases(main_c, args.out)
    record_certificates_edge_cases(main_c, args.out)
    record_contacts_and_issuers(main_c, args.out)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
