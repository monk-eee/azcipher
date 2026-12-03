# Azure Key Vault contract recordings and conformance

Azcipher distinguishes what is implemented locally from what has been differentially verified against a real Azure Key Vault.

## Conformance manifests

Per-domain manifests live under [specs/conformance/](../../specs/conformance/):

- [secrets.json](../../specs/conformance/secrets.json)
- [keys.json](../../specs/conformance/keys.json)
- [certificates.json](../../specs/conformance/certificates.json)

Current totals across all manifests and cassettes: **0 of 55 recognized operations implemented**, **8 reviewed Azure cassettes**, **110 recorded baseline exchanges**, **0 matched exchanges**, and **0 pinned wire discrepancies** in [wire-discrepancies.json](wire-discrepancies.json).

## Reviewed Azure baseline cassettes (`api-version=2025-07-01`)

All cassettes under [tests/contracts/cassettes/](../../tests/contracts/cassettes/) were recorded against disposable Premium and Standard Azure Key Vaults (`australiaeast`, RBAC authorization, 7-day soft-delete retention, no purge protection) using [scripts/record-azure-keyvault.py](../../scripts/record-azure-keyvault.py) and sanitized before writing to disk.

| Cassette | Domain | Exchanges | What it records |
| --- | --- | ---: | --- |
| [auth-and-versions.json](../../tests/contracts/cassettes/auth-and-versions.json) | `shared` | 9 | `401 Unauthorized` Bearer challenge (`AKV10000`, `WWW-Authenticate`), missing/unknown/malformed `api-version` (`400 BadParameter`), accepted `7.4`–`2025-07-01` listings, malformed JSON body (`400 BadParameter`) |
| [secrets-lifecycle.json](../../tests/contracts/cassettes/secrets-lifecycle.json) | `secrets` | 11 | Set v1/v2, get latest/version, paged list (`nextLink` with `:443` and `$skiptoken`), paged versions, update/disable, disabled read (`403 Forbidden` / `SecretDisabled`), missing secret (`404 SecretNotFound`), invalid name (`400 BadParameter`) |
| [secrets-soft-delete-and-backup.json](../../tests/contracts/cassettes/secrets-soft-delete-and-backup.json) | `secrets` | 9 | Backup, soft delete, get/list deleted, name reuse conflict (`409 Conflict` / `ObjectIsDeletedButRecoverable`), recover, purge (`204`), purged lookup (`404`), and restore (returns metadata without `value`) |
| [keys-lifecycle.json](../../tests/contracts/cassettes/keys-lifecycle.json) | `keys` | 19 | Create (`RSA` 2048/3072, `RSA-HSM`, `EC` P-256/P-384/P-521/P-256K, `EC-HSM`), import P-256 JWK (`d` omitted in response), get latest/version, update `key_ops`/tags, paged keys/versions, rotate, rotation policy get/update, non-exportable release (`403 Forbidden` / `AccessDenied`), missing key (`404 KeyNotFound`) |
| [keys-crypto-ops.json](../../tests/contracts/cassettes/keys-crypto-ops.json) | `keys` | 24 | Live round trips for `RS256/384/512`, `PS256/384/512`, `ES256/384/512`, `ES256K`, tampered `ES256` (`value: false`), `RSA-OAEP`/`RSA-OAEP-256`/`RSA1_5` encrypt+decrypt and wrap+unwrap, `key_ops` violation (`403 Forbidden` / `KeyOperationForbidden`), disabled key (`403 Forbidden` / `KeyDisabled`), and `POST /rng` (`404` HTML on Key Vault vaults) |
| [keys-soft-delete-backup-and-sku.json](../../tests/contracts/cassettes/keys-soft-delete-backup-and-sku.json) | `keys` | 12 | Backup, soft delete, get/list deleted, conflict (`409` / `ObjectIsDeletedButRecoverable`), recover, purge (`204`), restore, Standard SKU rejecting `RSA-HSM`/`EC-HSM` (`403 Forbidden` / `HardwareKeysNotSupported`), unsupported `oct` (`400` / `KeyTypeNotSupported`) and `OKP` (`400 BadParameter`) |
| [certificates-lifecycle.json](../../tests/contracts/cassettes/certificates-lifecycle.json) | `certificates` | 19 | `Self` issuer (`202` -> `completed`) in PKCS#12 and PEM, managed backing secret/key (`managed: true`), direct managed secret delete refusal (`403 Forbidden` / `SecretManagedByKeyVault`), update, paged list, versions, policy get/update, `Unknown` issuer cancel/delete pending op, `Unknown` CSR signed by synthetic CA + `Merge Certificate` (`201 Created`), `Import Certificate` PFX (`200`), unconfigured issuer (`400 BadParameter`) |
| [certificates-soft-delete-and-backup.json](../../tests/contracts/cassettes/certificates-soft-delete-and-backup.json) | `certificates` | 7 | Backup, soft delete, get/list deleted, recover, purge (`204`), and restore |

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
