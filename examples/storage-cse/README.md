# Client-side encryption with two independent emulators

The Azure Blob SDK encrypts a synthetic payload with client-side encryption v2.
Its key wrapper uses `CryptographyClient` with the versioned `cmk` ID from
Azcipher. The SDK may wrap locally with the public key; unwrapping requires
the private key in Azcipher. Azuifer stores the encrypted blob and envelope
metadata, not the wrapping key. No Azuifer server-side CMK feature is needed.

From the Azcipher repository root, create a one-day loopback TLS identity in a
private temporary directory and start a native build. This uses a directly
trusted test certificate: Python 3.13+ can reject the generated Azcipher leaf
for a missing authority key identifier.

```sh
tls_dir="$(mktemp -d)"
openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj '/CN=localhost' \
  -addext 'subjectAltName=IP:127.0.0.1' -addext 'basicConstraints=critical,CA:FALSE' \
  -keyout "$tls_dir/key.pem" -out "$tls_dir/cert.pem"
export AZCIPHER_CA_FILE="$tls_dir/cert.pem"
azcipher serve --in-memory --tls-cert "$AZCIPHER_CA_FILE" --tls-key "$tls_dir/key.pem" \
  --auth basic --seed examples/azuifer-cmk/azcipher.toml
```

In another terminal at the same root, set `AZCIPHER_CA_FILE` to the absolute
path of the **public** `cert.pem` above. Start Azuifer with a disposable storage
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
It disables only SDK challenge *resource* verification for loopback; HTTPS
still verifies the loopback certificate. Stop Azcipher and remove its temporary
certificate and key when finished.
