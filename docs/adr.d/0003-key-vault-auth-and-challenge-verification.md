# ADR-0003: Key Vault Bearer challenge, localhost SDK settings, and auth modes

- **Status:** Proposed

## Context

Official Azure Key Vault SDKs (.NET, Python, JavaScript, Java, Go) authenticate via a `401 WWW-Authenticate` Bearer challenge and verify that the challenge `resource` matches the vault's host domain. A local emulator listening on `https://127.0.0.1:10020` or `https://<name>.vault.localhost:10020` does not match `vault.azure.net`, so unconfigured SDK clients reject the challenge unless configured explicitly or routed via a custom hosts-file entry.

## Decision and scope

1. **Always implement the real Key Vault Bearer challenge flow:** Return `401` with `WWW-Authenticate: Bearer authorization="<authority>/<tenant>", resource="https://vault.azure.net"` on unauthenticated requests so official SDKs follow their standard token-acquisition path.
2. **Document localhost challenge settings prominently, never patch SDKs:** State the required per-language challenge-verification override up front in [README.md](../../README.md) and output copy-paste guidance from `azcipher env`. Keep `--advertise-host <name>.vault.azure.net` + hosts-file mapping as an advanced, opt-in alternative, never the default.
3. **Support three explicit auth modes and optional RBAC:**
   - `--auth basic` (default): accept any structurally well-formed JWT without logging or storing tokens.
   - `--auth jwks`: validate locally signed tokens (including tokens acquired via Azuniverse's managed-identity endpoint `IDENTITY_ENDPOINT` / `IDENTITY_HEADER`).
   - `--auth off`: disable token checks for local debugging.
   - `--authz roles` (off by default): enforce the minimal Key Vault RBAC role table defined in [docs/specs/azcipher.md](../specs/azcipher.md) using token `roles` claims or `[[rbac]]` seed entries; access policies are not emulated.
4. **Host-based multi-vault addressing:** Default single vault at `https://127.0.0.1:10020`; named vaults at `https://<name>.vault.localhost:10020`, echoing the called host in returned `id`, `kid`, and `recoveryId` URLs.
5. **Pre-`v0.1.0` spikes are mandatory before shipping:** Confirm exact challenge-disable option names and verify whether Azuniverse's managed-identity path works out of the box across all five official SDKs; publish the verified matrix in `README.md`.

## Alternatives and consequences

- **Require `/etc/hosts` modification for `*.vault.azure.net` by default:** Rejected because it requires administrator privileges, risks breaking real Azure traffic if left behind, and fails in restricted CI containers.
- **Skip `401` challenges or accept unauthenticated requests by default:** Rejected because official Key Vault SDKs expect the challenge handshake and fail or behave differently without it.

## Verification criteria

- Pre-`v0.1.0` spike results are recorded for .NET, Python, JavaScript, Java, and Go, confirming exact client option names and managed-identity behavior.
- Integration tests in the five-language SDK matrix pass against `azcipher serve --in-memory --tls-generate` over HTTPS, and wire tests verify `401` challenge headers, `403` RBAC error codes against live recordings, and token non-logging.
