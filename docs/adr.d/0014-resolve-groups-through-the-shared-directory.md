# ADR-0014: Resolve groups through the shared directory

- **Status:** Accepted

## Context

With `--authz roles`, Azcipher grants access from the token `roles` claim and from
`[[rbac]]` entries that name the caller's own object ID. In Azure, a Key Vault role
assignment often names a group, and Key Vault resolves the caller's membership
through Entra. Azcipher couldn't do that, because Azguard holds the groups and
Azcipher only validates tokens. Azuniverse
[ADR-0027](https://github.com/monk-eee/azuniverse/blob/main/docs/adr.d/0027-share-one-directory-through-graph.md)
defines how a product asks Azguard over Microsoft Graph instead.

## Decision and scope

`azcipher serve` takes an opt-in `--directory-url URL` with `--directory-client-id
ID`. The client secret comes from `AZCIPHER_DIRECTORY_CLIENT_SECRET`, never a flag.
The setting requires `--authz roles`, and the URL must use `https://` unless it
points at loopback. Without it, behaviour is unchanged.

`CallerIdentity` now carries the token's `tid`. Authorization runs in this order:

1. Token roles and an `[[rbac]]` entry for the caller's own object ID, as before.
   If either permits the action, the directory isn't asked.
2. Otherwise, if a directory is configured and another `[[rbac]]` entry permits the
   action, Azcipher acquires an app token with client credentials in the caller's
   tenant and calls `POST /v1.0/directoryObjects/{oid}/getMemberGroups`. Access is
   allowed when an entry's object ID is among the returned groups.
3. Anything else is `403 Forbidden / ForbiddenByRbac`.

A failed lookup replaces the `DecisionReason` in the denial with
`DirectoryTenantUnknown`, `DirectoryCallerUnknown` or `DirectoryUnavailable`, as
the contract defines, and records an `azcipher.directory.denied` event. It never
allows. The lookup has a 5-second connect timeout and a 10-second total timeout,
and caps the token answer at 16 KiB and the groups answer at 256 KiB. Nothing is
cached.

The client lives in `edge::directory`. The service only sees a `Directory` trait,
so the protocol engine stays transport-agnostic.

With `--auth basic`, the `tid` and `oid` claims aren't verified, so a caller can
name any member. That matches how basic mode already trusts unverified claims for
`[[rbac]]` entries; use `--auth jwks` when the caller's identity matters.

## Alternatives and consequences

- **Read group claims from the token.** Rejected: they disappear at overage and
  reflect the directory only at issue time.
- **Fail open when the directory is down.** Rejected by the contract.
- **Put the client in `azuniverse-identity`.** Deferred until a second product
  consumes the contract, as ADR-0027 explains.
- A decision that needs group resolution makes two outbound calls. Direct grants
  make none.

## Verification criteria

- `uv run --no-project tests/shared_directory.py --azguard <binary> --azcipher <binary>`
  starts both products on loopback. Azcipher verifies a real Azguard-issued Key Vault
  token against Azguard's JWKS. The same token is denied, allowed and denied again
  as the caller is added to and removed from the assigned group in Azguard.
- `cargo test -p azcipher-server --test cli directory` starts the `azcipher` binary
  against a stub directory that answers as Azguard does. A member of an assigned
  group reads a secret; an unknown caller, an unknown tenant, a token without `tid`,
  an object ID that isn't a path segment, and an unreachable directory each get
  `403 ForbiddenByRbac` with the named reason; an action no entry permits gets
  `DeniedWithNoValidRBAC` without a directory call; the log never holds the client
  secret or app token.
- `serve` refuses `--directory-url` without `--authz roles`, without
  `--directory-client-id`, without the secret, or with plain HTTP to a non-loopback
  host.
- The existing RBAC and cassette tests pass unchanged.

## Rollout and rollback

The flags are off by default. To roll back, stop passing `--directory-url`; group
entries in `[[rbac]]` then match no caller, as before.
