# ADR-0013: Serve vaults at named local hosts so SDK challenge checks pass

- **Status:** Accepted

## Context

Current Key Vault SDKs check that the `resource` in a `401` Bearer challenge
shares a domain with the vault URL: the challenge host must be a suffix of the
request host. [ADR-0003](0003-key-vault-auth-and-challenge-verification.md)
records the recorded challenge, `resource="https://vault.azure.net"`. No
loopback origin (`127.0.0.1`, `localhost` or `<vault>.vault.localhost`) ends in
`vault.azure.net`, so every client has to set `DisableChallengeResourceVerification`
or its equivalent. That option exists only in code. It turns off a production
security check, and code that carries it can reach production.

The check compares hosts differently in each SDK. .NET (`Uri.Host`), JavaScript
(`URL.hostname`) and Java (`URI.getHost()`) drop the port. Python
(`urlparse().netloc`) and Go (`URL.Host`) keep it. A resource that satisfies
all five names the vault domain **and the port the client called**.

## Decision and scope

Serve every vault at a named local host, always. There is no addressing mode
to choose and no client setting to carry.

- Each vault is served at `<vault>.vault.<suffix>[:port]`. `--name-suffix`
  sets `<suffix>`, which defaults to `azcipher.localhost`. It must be a valid
  DNS name strictly under `.localhost`, short enough that a full vault host
  stays within 253 bytes. An `--advertise-host` under `vault.<suffix>` is an
  error, because the named vault hosts already use it.
- A `401` for a request whose `Host` is a named vault host advertises
  `resource="https://vault.<suffix>[:port]"`, using the port from that `Host`.
  `127.0.0.1`, `localhost` and `<vault>.vault.localhost` still reach the vault
  for tools such as curl, and keep the recorded challenge, which SDKs with
  default settings reject.
- Bearer validation under `--auth jwks` accepts the audiences
  `https://vault.<suffix>` with any port and an optional trailing slash, in any
  case, in addition to the Key Vault audiences it already accepts.
  `--managed-identity` mints tokens for whatever resource the SDK requests, so
  managed identity needs no change.
- `--tls-generate` keeps the loopback leaf (`localhost`, `127.0.0.1`, `::1`,
  `*.vault.localhost` and any advertised hosts) and adds a leaf for
  `*.vault.<suffix>` from the same local CA. The TLS server picks the leaf by
  the server name the client sends, through the `HostCertificates` resolver
  from Azuniverse ADR-0026, so vault-host clients get a leaf that names only
  vault hosts. A one-label wildcard covers exactly those hosts. A certificate
  supplied with `--tls-cert` or `--tls-pfx` must name `*.vault.<suffix>`;
  startup refuses one that doesn't.
- `--name-suffix` is a global endpoint flag, so `azcipher env`, `status` and
  `doctor` describe what `serve` binds. `azcipher env` exports
  `AZURE_KEYVAULT_URL` and `AZCIPHER_CONNECTION_STRING` for
  `https://default.vault.<suffix>:<port>/` and prints no client override.
  `status` reports the suffix, `doctor` checks that the vault host resolves to
  loopback, and the vault URL `serve` registers with a supervising Azuniverse
  host is the named URL.
- Returned `id`, `kid`, `sid` and `recoveryId` URLs keep echoing the host the
  client called, including seeded and rotated objects, so a client that calls
  the named host gets named identifiers. Nothing a client reads uses an
  identifier stored outside a request, so seeding needs no knowledge of the
  bound port.
- An `--external-signer` descriptor may name the default vault's named host,
  `default.vault.<suffix>:<port>`, so a signing client also keeps challenge
  verification on. Only the authority the descriptor names reaches the signer.
- The SDK matrix points each suite at the named vault host, and no suite sets
  the SDK's verification override. The `challenge` control calls the loopback
  origin, so the SDK's own check must still reject the recorded challenge.
- This amends [ADR-0003](0003-key-vault-auth-and-challenge-verification.md)
  (documented client override) and
  [ADR-0010](0010-seeding-fault-injection-and-sdk-matrix.md) (matrix override
  column); both carry a note. Their other decisions stand.
- Azcipher has no flag, setting or environment variable that turns challenge
  resource verification off or changes what the named hosts advertise. The
  only addressing choices are the suffix and `--advertise-host`.

### Resolving `*.localhost`

[RFC 6761](https://www.rfc-editor.org/rfc/rfc6761#section-6.3) reserves
`localhost` and every name under it for loopback. Name-resolution libraries
SHOULD answer them with loopback addresses without asking DNS. Whether each
runtime does that, on each platform, varies.

| Evidence | Result |
| --- | --- |
| Observed, Windows 11 x64 build 26300, hosts file without `localhost` entries | CPython `socket.getaddrinfo`, Node `dns.lookup` and .NET 8 `Dns.GetHostAddresses` each resolved `default.vault.azcipher.localhost` to `127.0.0.1` only. The network's DNS server also answered loopback for that name, so this run can't attribute the answer to the operating system. |
| Observed, Windows 11 x64 build 26300, official SDK suites | The .NET, Python and JavaScript suites reached `default.vault.azcipher.localhost` through the system resolver and passed with SDK defaults ([observed results](../../tests/sdk/README.md#named-vault-hosts-sdk-defaults-adr-0013)). |
| Observed, Go suite | The suite's dialer maps `localhost` and `*.localhost` to `127.0.0.1` itself, keeping the TLS host name. Its results don't depend on system resolution. |
| Not verified here | Java (`InetAddress`, which uses the system resolver); Linux with and without `systemd-resolved` or `nss-myhostname`; macOS. No Java or Go toolchain, Linux host or macOS host was available for this change. |

Where a resolver doesn't answer a vault host with loopback, map it to
`127.0.0.1` in the hosts file, or point the client at a local proxy through its
standard proxy settings. Both are configuration, not code. Don't use a client
option that changes certificate or challenge validation for this.

## Alternatives and consequences

- **Keep the SDK override (status quo).** No setup, but every client ships a
  code-only switch that weakens a production check.
- **Make named hosts an opt-in mode.** The default would still need the
  override, so most clients would keep it. Named hosts are the default
  instead, and no flag turns them off.
- **Advertise `resource="https://vault.azure.net"` and serve under
  `vault.azure.net`.** That needs hosts-file or DNS redirection of a real Azure
  name and a certificate for it. A machine set up that way can send real
  traffic to the emulator, or real secrets. Hosts-file mode
  (`--advertise-host`) stays available for clients that can't change their
  vault URL.
- **Make `vault.localhost` the domain and `.vault.localhost` the suffix.** The
  existing `<vault>.vault.localhost` hosts would then change challenge for
  tools that rely on it. A separate suffix keeps both.
- **Leave the port out of the resource.** Python and Go would then reject every
  non-443 port. Tokens carry the port in their audience instead, which the
  validator accepts.
- **Serve one leaf that names both the loopback and the vault hosts.** Every
  client would see every name. Choosing the leaf by server name keeps each
  leaf to the names its clients use.

This is a breaking change. Environment output and the registered vault URL now
name the vault host instead of `127.0.0.1`, and a
supplied certificate must name `*.vault.<suffix>`. Clients that call
`127.0.0.1` keep working only if they already disable the check. Named hosts
also give up the loopback origin's independence from name resolution: they
depend on `*.localhost` resolving to loopback, or on a one-line hosts entry
where it doesn't.

Azcipher pins the published Azuniverse 0.4.0, whose `azuniverse-tls` carries
`HostCertificates` (Azuniverse ADR-0026). Before that release, this change was
built and tested against the Azuniverse ADR-0026 change through a test-only
`[patch]`, which never merged.

## Verification criteria

- `azcipher-wire` unit tests: suffix parsing and limits, `challenge_resource`
  only for one-label vault hosts, audience matching, and host resolution order.
- `azcipher-server` tests: `bearer_challenge` keeps the recorded shape. A named
  host gets the vault-domain challenge and is served, while `127.0.0.1` keeps
  `BEARER_CHALLENGE` (`crates/azcipher-server/tests/adversarial.rs`). JWKS
  validation accepts `https://vault.<suffix>:<port>` for its own suffix only
  (`edge::identity` tests). `serve` picks the vault leaf by server name, keeps
  the loopback leaf for other clients, and refuses a supplied certificate that
  doesn't name the vault hosts (`crates/azcipher-server/tests/cli/named_hosts.rs`). A certificate
  read through the named host links its key and secret at that host
  (`crates/azcipher-server/tests/cli.rs`). An external signer descriptor naming
  `default.vault.<suffix>:<port>` serves a named-host caller with a
  vault-domain challenge and audience, refuses the loopback authority, and
  another vault's named host fails startup (`crates/azcipher-server/tests/cli/external.rs`, Linux).
- `python tests/sdk/run_matrix.py --sdk <sdk>` passes the positive gates and
  both controls for each SDK with no challenge override. Record which SDKs and
  platforms ran.
- Each unverified row in the resolution table is filled in from a real run, or
  stays marked unverified.
