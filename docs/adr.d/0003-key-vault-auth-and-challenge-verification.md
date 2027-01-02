# ADR-0003: Key Vault Bearer challenge, localhost SDK settings, and auth modes

- **Status:** Accepted

> **Amended by [ADR-0013](0013-serve-vaults-at-named-local-hosts.md):** clients no
> longer set the challenge-verification override. Vaults are served at
> `<vault>.vault.<suffix>`, whose challenge passes the SDKs' unmodified check, and
> `azcipher env` prints no override. Decision items 1 and 2 below now apply only to
> the loopback origin. The SDK option table records upstream source, not current guidance.
>
> **Current guidance (checked against v0.3.0):** do not set
> `DisableChallengeResourceVerification` or its equivalent. Call
> `https://<vault>.vault.azcipher.localhost:<port>` (or the `--name-suffix` you chose);
> the challenge names `https://vault.azcipher.localhost:<port>` and the SDK default check
> passes. This is also the vault URL `azcipher env` prints and an `azuniverse` host
> registers. Only `127.0.0.1`, `localhost` and `<vault>.vault.localhost` keep the
> recorded `vault.azure.net` challenge, which a default SDK rejects; switch those clients
> to the named host rather than turning the check off. Item 4's named vaults are now
> `<vault>.vault.<suffix>`; `<vault>.vault.localhost` still reaches them. The hosted
> [SDK matrix](../../tests/sdk/README.md#run-the-matrix) runs all five SDKs with
> default settings.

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
5. **Verify the local flow before shipping `v0.1.0`:** The upstream APIs below establish what to configure. They do not prove that any SDK can obtain a token from Azuniverse and use it with Azcipher.

## SDK source spike (not a server test)

Use the override only with a trusted loopback vault, a trusted development CA, and a test-only credential. It relaxes the check on the resource requested by the vault; it does not replace TLS certificate validation. Leave verification enabled for Azure and untrusted endpoints. Cryptography below means a request to the vault, not an operation performed entirely with a local key.

| SDK | Where to set the challenge override (pinned upstream source) |
| --- | --- |
| Python | Pass the boolean keyword `verify_challenge_resource=False` (default `True`) to [SecretClient](https://github.com/Azure/azure-sdk-for-python/blob/9030ffbf15e91548d736952546a2d881a77f2e36/sdk/keyvault/azure-keyvault-secrets/azure/keyvault/secrets/_client.py), [KeyClient](https://github.com/Azure/azure-sdk-for-python/blob/aa076afa4330928641976e4ced5377ccc3331ae2/sdk/keyvault/azure-keyvault-keys/azure/keyvault/keys/_client.py), or [CertificateClient](https://github.com/Azure/azure-sdk-for-python/blob/9030ffbf15e91548d736952546a2d881a77f2e36/sdk/keyvault/azure-keyvault-certificates/azure/keyvault/certificates/_client.py) after the vault URL and credential. For [CryptographyClient](https://github.com/Azure/azure-sdk-for-python/blob/aa076afa4330928641976e4ced5377ccc3331ae2/sdk/keyvault/azure-keyvault-keys/azure/keyvault/keys/crypto/_client.py), pass the key ID or `KeyVaultKey`, credential, and the same keyword. |
| JavaScript | Pass `{ disableChallengeResourceVerification: true }` after the vault URL and credential. The optional `boolean` is declared on [SecretClientOptions](https://github.com/Azure/azure-sdk-for-js/blob/3ce8c2fa5bafaf43ea3a5136b52198c4464ac9f2/sdk/keyvault/keyvault-secrets/src/secretsModels.ts), [KeyClientOptions](https://github.com/Azure/azure-sdk-for-js/blob/99809ad43a50c14f6c7bc472f777890337c7023f/sdk/keyvault/keyvault-keys/src/keysModels.ts), and [CertificateClientOptions](https://github.com/Azure/azure-sdk-for-js/blob/3ce8c2fa5bafaf43ea3a5136b52198c4464ac9f2/sdk/keyvault/keyvault-certificates/src/certificatesModels.ts). `CryptographyClientOptions` extends `KeyClientOptions`; the [remote constructor](https://github.com/Azure/azure-sdk-for-js/blob/99809ad43a50c14f6c7bc472f777890337c7023f/sdk/keyvault/keyvault-keys/src/cryptographyClient.ts) takes the key ID or `KeyVaultKey`, credential, and options. |
| .NET | Set `public bool DisableChallengeResourceVerification { get; set; }` to `true` on the options passed to the `(Uri, TokenCredential, options)` constructor. Use [SecretClientOptions](https://github.com/Azure/azure-sdk-for-net/blob/fb1d070c608ad8b8696470024a2bb100e3565142/sdk/keyvault/Azure.Security.KeyVault.Secrets/api/Azure.Security.KeyVault.Secrets.net8.0.cs#L114), [KeyClientOptions](https://github.com/Azure/azure-sdk-for-net/blob/94d96d1ca05657c51326df85d11ec829a89b85fd/sdk/keyvault/Azure.Security.KeyVault.Keys/api/Azure.Security.KeyVault.Keys.net8.0.cs#L172), [CryptographyClientOptions](https://github.com/Azure/azure-sdk-for-net/blob/94d96d1ca05657c51326df85d11ec829a89b85fd/sdk/keyvault/Azure.Security.KeyVault.Keys/api/Azure.Security.KeyVault.Keys.net8.0.cs#L432) (key URI), or [CertificateClientOptions](https://github.com/Azure/azure-sdk-for-net/blob/fb1d070c608ad8b8696470024a2bb100e3565142/sdk/keyvault/Azure.Security.KeyVault.Certificates/api/Azure.Security.KeyVault.Certificates.net8.0.cs#L87). |
| Java | Call `builder.disableChallengeResourceVerification()` before building the client. It takes no arguments and returns the same builder type: [SecretClientBuilder](https://github.com/Azure/azure-sdk-for-java/blob/c70b7ed456c56f48dc138305fd2705d8ec593d40/sdk/keyvault/azure-security-keyvault-secrets/src/main/java/com/azure/security/keyvault/secrets/SecretClientBuilder.java#L501), [KeyClientBuilder](https://github.com/Azure/azure-sdk-for-java/blob/c70b7ed456c56f48dc138305fd2705d8ec593d40/sdk/keyvault/azure-security-keyvault-keys/src/main/java/com/azure/security/keyvault/keys/KeyClientBuilder.java#L489), [CryptographyClientBuilder](https://github.com/Azure/azure-sdk-for-java/blob/c70b7ed456c56f48dc138305fd2705d8ec593d40/sdk/keyvault/azure-security-keyvault-keys/src/main/java/com/azure/security/keyvault/keys/cryptography/CryptographyClientBuilder.java#L574) (use `keyIdentifier` for a remote key), or [CertificateClientBuilder](https://github.com/Azure/azure-sdk-for-java/blob/c70b7ed456c56f48dc138305fd2705d8ec593d40/sdk/keyvault/azure-security-keyvault-certificates/src/main/java/com/azure/security/keyvault/certificates/CertificateClientBuilder.java#L503). |
| Go | Pass `&azsecrets.ClientOptions{DisableChallengeResourceVerification: true}` to `azsecrets.NewClient(vaultURL, credential, options)`; use the corresponding `ClientOptions` in [azsecrets](https://github.com/Azure/azure-sdk-for-go/blob/9e08a35cb20db152265fdbef7fcce9bd58c456bc/sdk/security/keyvault/azsecrets/custom_client.go), [azkeys](https://github.com/Azure/azure-sdk-for-go/blob/9e08a35cb20db152265fdbef7fcce9bd58c456bc/sdk/security/keyvault/azkeys/custom_client.go), or [azcertificates](https://github.com/Azure/azure-sdk-for-go/blob/9e08a35cb20db152265fdbef7fcce9bd58c456bc/sdk/security/keyvault/azcertificates/custom_client.go). The field is a `bool`. [Remote crypto operations](https://github.com/Azure/azure-sdk-for-go/blob/9e08a35cb20db152265fdbef7fcce9bd58c456bc/sdk/security/keyvault/azkeys/client.go) are methods on `*azkeys.Client`, not a separate client. |

### Managed identity is a separate check

The [App Service contract](https://learn.microsoft.com/azure/app-service/overview-managed-identity#rest-endpoint-reference) takes the token service URL from `IDENTITY_ENDPOINT` and the value of the `X-IDENTITY-HEADER` request header from `IDENTITY_HEADER`. The system-assigned path sends a GET with `resource=https://vault.azure.net` and `api-version=2019-08-01`. This is the identity API version, not the vault API version. The pair belongs to the identity credential's environment, not the Key Vault client's options.

| Identity library | Evidence for the App Service path |
| --- | --- |
| Python | [azure-identity](https://github.com/Azure/azure-sdk-for-python/blob/213c45ae6c142c67b527d18ffa34ab79aa9d5b95/sdk/identity/azure-identity/azure/identity/_credentials/managed_identity.py) selects `AppServiceCredential` for the pair without `IDENTITY_SERVER_THUMBPRINT`; [MSAL Python](https://github.com/AzureAD/microsoft-authentication-library-for-python/blob/20fd4d9f541bcdf21f5d371648004b1548b15e63/msal/managed_identity.py) implements the request. |
| JavaScript (Node.js) | [@azure/identity](https://github.com/Azure/azure-sdk-for-js/blob/56472b9a9bcfb3b2d98a049332ebe77af2918663/sdk/identity/identity/src/credentials/managedIdentityCredential/index.ts) uses MSAL Node. Its [App Service source](https://github.com/AzureAD/microsoft-authentication-library-for-js/blob/5b787c87eee8539e12fbd77a407c4cfd8b5f79f5/lib/msal-node/src/client/ManagedIdentitySources/AppService.ts) checks for the pair and constructs the header and query. |
| .NET | `Azure.Identity.ManagedIdentityCredential` uses the [managed identity client](https://github.com/Azure/azure-sdk-for-net/blob/8523f10892616eea21961bae699420ddd2366b6a/sdk/core/Azure.Core/src/Identity/ManagedIdentityClient.cs) and MSAL. The [MSAL.NET App Service source](https://github.com/AzureAD/microsoft-authentication-library-for-dotnet/blob/4.89.0/src/client/Microsoft.Identity.Client/ManagedIdentity/AppServiceManagedIdentitySource.cs) uses the endpoint and header pair for the token request. |
| Java | [azure-identity](https://github.com/Azure/azure-sdk-for-java/blob/11e59ef81ed69fc307f0a8952a654039c297335a/sdk/identity/azure-identity/src/main/java/com/azure/identity/implementation/IdentityClient.java) passes a resource to MSAL4J; its [App Service source](https://github.com/AzureAD/microsoft-authentication-library-for-java/blob/v1.23.1/msal4j-sdk/src/main/java/com/microsoft/aad/msal4j/AppServiceManagedIdentitySource.java) reads both variables and builds the GET request. |
| Go | [azidentity](https://github.com/Azure/azure-sdk-for-go/blob/9e08a35cb20db152265fdbef7fcce9bd58c456bc/sdk/azidentity/managed_identity_client.go) delegates source selection and acquisition to [MSAL Go](https://github.com/AzureAD/microsoft-authentication-library-for-go/blob/v1.10.1/apps/managedidentity/managedidentity.go). Both variables select App Service when `IDENTITY_SERVER_THUMBPRINT` is absent. |

The [five-SDK run](../../tests/sdk/README.md#observed-results) selected managed identity explicitly. All five clients obtained a local token from `--managed-identity` and completed the secrets gate under `--auth jwks`; none acquired a token in the challenge or TLS negative controls. Every row served the `azuniverse-tls` 0.2.0 `--tls-generate` leaf, whose Authority Key Identifier satisfies strict Python 3.13+ clients. The SDK results do not exercise `basic` or `off`.

## Alternatives and consequences

- **Require `/etc/hosts` modification for `*.vault.azure.net` by default:** Rejected because it requires administrator privileges, risks breaking real Azure traffic if left behind, and fails in restricted CI containers.
- **Skip `401` challenges or accept unauthenticated requests by default:** Rejected because official Key Vault SDKs expect the challenge handshake and fail or behave differently without it.

## Verification criteria

- Keep the five SDK source pins with the option names and identity selection evidence; record the actual package versions and results when running the `v0.1.0` integration matrix.
- Integration tests in the five-language SDK matrix pass against `azcipher serve --in-memory --tls-generate` over HTTPS, and wire tests verify `401` challenge headers, `403` RBAC error codes against live recordings, and token non-logging.
