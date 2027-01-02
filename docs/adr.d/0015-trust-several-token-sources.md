# ADR-0015: Trust several token sources

- **Status:** Proposed

## Context

Under `--auth jwks`, `azcipher serve` trusted one key set, from `--jwks-file` or
`--jwks-url`, for every `--jwks-issuer`. The `--managed-identity` key was added to the same
set. An Azcipher that an Azuniverse host starts trusts the host's local issuer so the
Workbench can sign in. It couldn't also trust Azguard's tokens, so a client that signs in
through Azguard had to start its own Azcipher, although Azguard → Azcipher → Azuifer →
Azbus is the family's main flow.

Real Key Vault accepts tokens from its tenant's issuers, and Entra's v1 and v2 issuers share
one key set. Trusting several unrelated issuers at once is a local-emulation convenience,
not a parity change. A single merged key set is unsafe for it: any trusted key could sign a
token that names any trusted issuer, so one local signer could mint another's tokens.

## Decision and scope

- A *token source* is one key set, a JWKS URL or file, paired with the issuers it signs
  for. `azcipher serve` takes a repeatable
  `--jwks-source url=URL|file=PATH,issuer=ISSUER[,issuer=ISSUER…]`. The value names exactly
  one `url=` or `file=` and at least one `issuer=`; an empty value or an unknown field is
  refused.
- The existing `--jwks-url` or `--jwks-file` with its `--jwks-issuer` flags stays and forms
  one source, so today's invocations keep their meaning. `--managed-identity` forms another
  source holding only its own key and issuer.
- Azcipher routes a token by its `iss` claim, compared after dropping a trailing `/`, to the
  one source that signs for that issuer, and validates it only against that source's keys.
  A token whose issuer no source names, or that has no issuer, is refused.
- Each issuer belongs to exactly one source; naming it for two is a startup error.
- Each source keeps the existing protections: `https://` unless the URL is loopback, the
  1 MiB document cap, key refresh with back-off for a URL, the allowed signing algorithms,
  and the Key Vault audience check. A URL source is fetched only when a token from one of
  its issuers arrives, so a source that is down refuses its own tokens and no others.
- `--jwks-issuer` without `--jwks-url` or `--jwks-file` is now refused. Previously, with
  `--managed-identity`, it let the managed-identity key sign for that issuer.
- `--external-signer` keeps its single pinned `--jwks-file` and refuses `--jwks-source`
  ([ADR-0012](0012-external-signing.md)).

## Alternatives and consequences

- **Repeat the existing flags as groups**, where each `--jwks-url` or `--jwks-file` starts a
  group that the following `--jwks-issuer` flags join. The meaning would depend on flag
  order, which clap, environment files and launch profiles don't preserve reliably. One
  self-contained value per source is easier to read, quote and generate.
- **Try each source in turn** until one accepts the token. Any source could then vouch for
  another's issuer, and a source that is down would delay every token. Routing by issuer
  closes the first and limits the second to that issuer's tokens.
- **Merge every key set**, as `--jwks-file` and `--managed-identity` did. Simple, but it lets
  any trusted key mint any trusted issuer's tokens, which this record rules out.
- Routing reads the unverified `iss` claim to pick a key set. That choice grants nothing:
  the chosen source then checks the signature, issuer, audience and lifetime as before.
- Library callers lose `JwksAuth::with_remote` and `JwksAuth::from_file`. `JwksAuth::new`
  keeps its meaning, and `trust`, `trust_keys` and `trust_url` add sources.

## Verification criteria

- `crates/azcipher-server/src/edge/identity.rs` unit tests: tokens from a file source and
  from a live URL source with two issuers are accepted; a token signed by one source's key
  but naming the other's issuer is refused in both directions; a URL source whose port is
  closed refuses its own issuer's tokens while another source still accepts; an issuer
  named for two sources, including with a trailing `/`, is refused; `--jwks-source` values
  without an issuer, with both or neither of `url=` and `file=`, with an unknown field or
  an empty value, or with a non-loopback `http://` URL are refused.
- `crates/azcipher-server/tests/cli/jwks_sources.rs` drives the built binary with the legacy
  `--jwks-file`/`--jwks-issuer` source plus two `--jwks-source` values, one of them down, and
  checks `200` for each trusted issuer's token and `401` for the cross-signed and
  down-source tokens. It also checks the startup refusals.
- The existing single-source tests, including `remote_jwks_url_auto_refreshes_across_key_rotation`
  and the `--managed-identity` tests, pass unchanged in meaning.
