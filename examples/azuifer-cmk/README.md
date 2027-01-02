# Customer-managed key (opt-in)

This is the wiring for a storage service that wraps and unwraps keys over Key
Vault REST. Azcipher does not depend on Azuifer code. Azuifer (through v0.7.0) does
**not** offer server-side CMK configuration; starting stock Azuifer alongside Azcipher
would not exercise CMK. The `cmk` Compose profile is for a build that implements
this contract. For stock Azuifer use [client-side encryption](../storage-cse/README.md).

From this directory, on Linux or Docker Desktop with host networking enabled:

```sh
docker compose up --build --wait azcipher
mkdir -p trust
docker compose cp azcipher:/data/.azcipher/azcipher-ca.pem trust/azcipher-ca.pem
```

The [seed](azcipher.toml) creates `cmk`, an RSA-3072 key restricted to
`wrapKey` and `unwrapKey`. For a CMK-capable build, set `AZUIFER_CMK_IMAGE` to
its image and `AZUIFER_CMK_URL_OPTION` to its actual key URL flag. Configure its
test Bearer identity using that build's instructions, and ensure its HTTP client
trusts the mounted public CA. Then run `docker compose --profile cmk up -d azuifer`.
The shared network namespace makes `https://127.0.0.1:10020/keys/cmk` reachable
without binding either service to a public interface. Do not disable TLS checks.

To establish server-side CMK support, write and read a synthetic blob and
confirm the storage service issued successful Key Vault wrap and unwrap
requests. Readiness alone does not establish that. Stop with
`docker compose --profile cmk down` and remove the copied public CA.
