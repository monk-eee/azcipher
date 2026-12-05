# ADR-0005: Publish operation-level Key Vault conformance manifests and sanitized recordings

- **Status:** Accepted

## Context

Emulators lose user trust when README claims conflate "implemented from docs" with "verified against live Azure", or when nondeterministic crypto outputs and sensitive vault material leak into tests. Azuifer solves this with machine-checked per-service conformance manifests, a wire-discrepancy ledger, and sanitized offline cassettes.

## Decision and scope

Publish one JSON conformance manifest per Key Vault data-plane domain under [specs/conformance/](../../specs/conformance/):

- `specs/conformance/secrets.json`
- `specs/conformance/keys.json`
- `specs/conformance/certificates.json`

Track Key Vault API version admission in [specs/versions.json](../../specs/versions.json) (`2025-07-01` target; `7.4`, `7.5`, `7.6` accepted) and empirical divergences between Microsoft Learn, official SDKs, and live Azure Key Vault in [docs/compatibility/wire-discrepancies.json](../compatibility/wire-discrepancies.json).

Rules:

- Every operation records its `name`, `state` (`unsupported`, `known-difference`, `compatible`, or `exact`), `authorization` modes, and `notes`.
- `exact` is forbidden unless backed by reviewed, passing live Azure Key Vault differential recordings for that operation, `api-version`, and auth mode.
- Recordings are sanitized through `azuniverse-testkit` before writing to disk so secret values, private keys, tokens, and real vault/tenant identifiers never enter the repository.
- Nondeterministic signatures (RSA-PSS, ECDSA) are never compared byte-for-byte; replay harnesses check format/length and cryptographically verify with the public key.
- `azcipher conformance export` renders JSON and Markdown from the manifests embedded at build time. The [CLI tests](../../crates/azcipher-server/tests/cli.rs) run both formats and reject an `exact` fixture without matched exchanges.

## Alternatives and consequences

- **Maintain compatibility tables by hand in Markdown:** Rejected because prose tables drift silently from implemented handlers and test coverage.
- **Treat SDK interoperability tests as wire equivalence:** Rejected because SDKs only exercise a subset of headers, error codes, and edge cases; SDK tests prove client interoperability, not live Azure wire parity.

## Verification criteria

- `python scripts/audit-docs.py` verifies that all three manifests parse, contain zero `exact` entries without live evidence, and match the operation, cassette, exchange, and wire-discrepancy counts stated in [README.md](../../README.md) and [docs/compatibility/azure-contracts.md](../compatibility/azure-contracts.md).
- `python scripts/audit-wire-discrepancies.py` validates [docs/compatibility/wire-discrepancies.json](../compatibility/wire-discrepancies.json) and rejects missing evidence or invalid categories.
- The [exporter](../../crates/azcipher-server/src/cli/conformance.rs) rejects `exact` when its domain has no matched evidence. Reviewing whether evidence covers the specific operation, version and auth mode remains a human check.
