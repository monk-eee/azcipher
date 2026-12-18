# ADR-0012: Isolate a single external signing key

- **Status:** Proposed

## Context

Some clients retrieve a public key and submit a SHA-256 digest to Key Vault.
Importing an external private key into a test vault would violate the
[local storage boundary](0004-crypto-supply-chain-and-unencrypted-local-storage.md).

## Decision and scope

Offer a dedicated Linux signing-only mode. Pin one public RSA key, version,
socket and caller at startup. Require loopback HTTPS, a single pinned JWKS
issuer, role authorization and a verified matching object ID. Do not mix
external signing with emulated identities, seeded state, clock manipulation,
faults, persistence or ordinary vault operations. Expose only key retrieval
and versioned RS256 signing. Verify responses against the pinned public key.

The signer runs separately and owns key custody and authorization of signing
requests. A socket is a signing capability. Mount it only between these two
processes. Do not trust a public token mint or a shared emulator network.
A digest cannot establish the intent of its sender. Use disposable test
keys only; this is not authority to handle production credentials.

Bundle the Python/OpenSSL example and its synthetic check in Linux archives
only, under `external-signer/`. Do not add a Python runtime, a private key
mount or a second entry point to the server image. Verify both processes
in separate networkless containers sharing only a private socket directory.

## Alternatives and consequences

An environment variable containing a PEM leaks key material to the process;
an in-process file mount still gives the emulator key access. A dedicated
socket requires a separate process and deliberate reprovisioning at rotation,
but avoids both problems. It also rules out arbitrary HTTP forwarding.

## Verification criteria

Exercise public discovery and signature verification with a throwaway key and
no private key mount on Azcipher. Reject wrong identities, algorithms, digest
lengths, versions, mutations, untrusted signatures and unavailable signers.
Confirm existing emulator behavior without the option. No Azure conformance
or live credential safety claim follows from these tests.
