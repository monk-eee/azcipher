# Client-side encryption with two independent emulators

The Azure Blob SDK encrypts a synthetic payload with client-side encryption v2.
Its key wrapper uses `CryptographyClient` with the versioned `cmk` ID from
Azcipher. The SDK may wrap locally with the public key; unwrapping requires
the private key in Azcipher. Azuifer stores the encrypted blob and envelope
metadata, not the wrapping key. No Azuifer server-side CMK feature is needed.

From the Azcipher repository root, start a native build with a generated
local TLS identity in a private temporary directory. `--tls-generate` exports
the public development CA; its RFC 5280 leaf passes Python 3.13+ strict X.509
verification.

```sh
vault_dir="$(mktemp -d)"
azcipher serve --in-memory --location "$vault_dir" --tls-generate \
  --auth basic --seed examples/azuifer-cmk/azcipher.toml
```

In another terminal at the same root, set `AZCIPHER_CA_FILE` to the absolute
path of the **public** `$vault_dir/azcipher-ca.pem`. Start Azuifer with a disposable storage
account key, then run the sample with [uv](https://docs.astral.sh/uv/).
Use only a private local test machine; neither the plaintext loopback storage
connection nor the unsigned test identity is for production.

```sh
export AZUIFER_ACCOUNT_KEY="$(openssl rand -base64 32)"
docker run -d --rm --name azuifer-cse \
  -p 127.0.0.1:10000:10000 -p 127.0.0.1:10005:10005 \
  -e AZUIFER_ACCOUNT_KEY ghcr.io/monk-eee/azuifer:0.4.0 serve --bind 0.0.0.0 --in-memory
curl --fail --retry 10 --retry-connrefused http://127.0.0.1:10005/readyz
uv run examples/storage-cse/roundtrip.py
docker stop azuifer-cse
unset AZUIFER_ACCOUNT_KEY
```

Expect `Encrypted blob round trip passed`. The script checks envelope metadata,
stored length and decrypted bytes, then deletes its unique test container.
It calls the vault at `https://default.vault.azcipher.localhost:10020` with SDK
defaults, so both challenge resource verification and HTTPS certificate
verification stay on. Stop Azcipher and remove `$vault_dir`
when finished.
