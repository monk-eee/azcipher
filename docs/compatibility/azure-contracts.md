# Azure Key Vault contract recordings and conformance

Azcipher distinguishes what is implemented locally from what has been differentially verified against a real Azure Key Vault.

## Conformance manifests

Per-domain manifests live under [specs/conformance/](../../specs/conformance/):

- [secrets.json](../../specs/conformance/secrets.json)
- [keys.json](../../specs/conformance/keys.json)
- [certificates.json](../../specs/conformance/certificates.json)

Current totals across all manifests: **0 of 55 recognized operations implemented**, **0 reviewed Azure cassettes**, **0 matched exchanges**, and **0 pinned wire discrepancies** in [wire-discrepancies.json](wire-discrepancies.json).

### Allowed operation states

- `unsupported` — recognized Key Vault operation not yet implemented (or intentionally rejected, such as Managed HSM / secure key release in `v0.x`).
- `known-difference` — implemented locally from Microsoft Learn docs or SDK behavior, or exhibiting a documented divergence from live Azure.
- `compatible` — implemented and checked against reviewed recordings with only explicitly documented non-material differences (such as message wording or timestamps).
- `exact` — reserved strictly for operations backed by reviewed, passing live Azure Key Vault differential recordings covering the operation, `api-version`, and auth mode. [scripts/audit-docs.py](../../scripts/audit-docs.py) rejects any `exact` claim that lacks live cassette evidence.

## Recording and sanitization rules

When live recordings begin (using `azuniverse-testkit` against a dedicated disposable Key Vault in the owner's subscription):

1. **Sanitize before writing to disk:** Never commit real secret values, private JWK components (`d`, `p`, `q`, `dp`, `dq`, `qi`), PFX/PEM private keys, passphrases, bearer tokens, `WWW-Authenticate` tenant IDs, subscription IDs, or private vault hostnames.
2. **Preserve wire error contracts:** Record exact HTTP status codes and Azure Key Vault JSON error codes (`error.code`, `error.innererror.code`) for missing/unknown `api-version`, not-found, soft-delete conflicts, `ObjectIsBeingDeleted`, RBAC denials, SKU mismatches, and `key_ops` refusals.
3. **Handle nondeterministic cryptography properly:** RSA-PSS (`PS256`/`PS384`/`PS512`) and ECDSA (`ES256`/`ES384`/`ES512`/`ES256K`) signatures change on every call. Recordings and offline replays must never compare signature bytes literally; verify output length/encoding and validate the signature with the corresponding public key.
4. **Keep ordinary tests offline:** Reviewing and promoting a cassette produces a deterministic offline fixture under `tests/contracts/cassettes/` that requires no Azure account or credentials to replay in CI.

## Wire discrepancy ledger

Whenever Microsoft Learn documentation, an official Azure SDK, and live Azure Key Vault responses disagree, record the finding in [wire-discrepancies.json](wire-discrepancies.json) using one of the five categories:

- `live_vs_docs` — live Azure wire behavior differs from Microsoft Learn docs.
- `sdk_vs_docs` — official Azure SDK wire behavior differs from Microsoft Learn docs.
- `live_vs_sdk` — live Azure wire behavior differs from an official SDK expectation.
- `docs_inconsistency` — Microsoft Learn claims disagree within one page or across pages.
- `undocumented_live` — live detail absent from the cited Learn pages.

Documented matches and unsubstantiated leads go in `observations`, excluded from the discrepancy count. Validate the ledger with `python scripts/audit-wire-discrepancies.py`.
