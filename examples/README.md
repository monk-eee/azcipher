# Local integration examples

Use synthetic data only. Azcipher is a local test tool: stored values, backups
and generated CA material are not encrypted at rest. Never use real secrets,
production keys or cloud credentials in these examples.

- [Starter seed](azcipher.toml): run `azcipher serve --in-memory --tls-generate --seed examples/azcipher.toml`
  from the repository root. This creates a secret, a key, a self-issued certificate
  and a role assignment in the default vault. Add `--authz roles` to enforce RBAC.
- [Azuifer customer-managed key](azuifer-cmk/README.md): seed an RSA wrapping key
  and connect a CMK-capable storage build. Stock Azuifer (through v0.7.0) does not provide this switch.
- [Storage client-side encryption](storage-cse/README.md): let the Blob SDK encrypt
  the data before uploading it. This does not require server-side CMK support.

Azcipher and Azuifer run independently. Where a storage workflow needs Key
Vault, it uses the real Key Vault REST API, not an Azuifer code dependency.
