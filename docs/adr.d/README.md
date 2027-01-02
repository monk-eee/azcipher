# Architecture decision records

The [product specification](../specs/azcipher.md) describes the target. An ADR records why a bounded choice was proposed, what alternatives it rules out, and what falsifiable verification criteria prove the implementation follows it. Start with the [template](template.md).

## Status

A decision remains **Proposed** until reviewed and its implementing change merges, then becomes **Accepted**. A later replacement marks the earlier record **Superseded by ADR-NNNN**. **Rejected** and **Deprecated** retain decisions and their history. Status is not proof that all verification criteria have been met; record missing evidence explicitly.

Number records consecutively from `0001`, with no gaps or duplicate numbers. Keep each status identical here and in the record. The [docs audit](../../scripts/audit-docs.py) checks this relationship. Coordinate number reservations when branches proceed in parallel.

| Record | Status |
| --- | --- |
| [ADR-0001: Adopt Azuifer and Azuniverse repository conventions](0001-adopt-azuifer-conventions.md) | Accepted |
| [ADR-0002: Build Azcipher as five Key Vault crates on Azuniverse](0002-build-on-azuniverse-foundation.md) | Accepted |
| [ADR-0003: Key Vault Bearer challenge, localhost SDK settings, and auth modes](0003-key-vault-auth-and-challenge-verification.md) | Accepted |
| [ADR-0004: Cryptography crate supply chain and unencrypted local storage boundary](0004-crypto-supply-chain-and-unencrypted-local-storage.md) | Accepted |
| [ADR-0005: Publish operation-level Key Vault conformance manifests and sanitized recordings](0005-publish-operation-level-conformance.md) | Accepted |
| [ADR-0006: Build Azcipher on Microsoft Oxidizer and `arty`](0006-adopt-microsoft-oxidizer-and-arty-platform.md) | Accepted |
| [ADR-0007: VaultStore transactions and local backup format](0007-vault-store-and-backup-format.md) | Accepted |
| [ADR-0008: Certificate issuance and managed objects](0008-certificate-issuance-and-managed-objects.md) | Accepted |
| [ADR-0009: Server routing, authorization and cassette replay](0009-server-routing-auth-and-replay-harness.md) | Accepted |
| [ADR-0010: Seeding, fault injection and the official SDK matrix](0010-seeding-fault-injection-and-sdk-matrix.md) | Accepted |
| [ADR-0011: Publish the five Azcipher crates to crates.io](0011-publish-crates-to-crates-io.md) | Accepted |
| [ADR-0012: Isolate a single external signing key](0012-external-signing.md) | Accepted |
| [ADR-0013: Serve vaults at named local hosts so SDK challenge checks pass](0013-serve-vaults-at-named-local-hosts.md) | Accepted |
| [ADR-0014: Resolve groups through the shared directory](0014-resolve-groups-through-the-shared-directory.md) | Accepted |
| [ADR-0015: Trust several token sources](0015-trust-several-token-sources.md) | Proposed |
