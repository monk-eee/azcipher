# .NET SDK matrix

From this directory, restore and build before isolating the runner from external traffic:

```sh
dotnet restore --locked-mode
dotnet build --no-restore
python ../python/run_matrix.py positive "$CA" -- dotnet bin/Debug/net8.0/Matrix.dll
```

`$CA` is the exported public development CA. For `positive` and `challenge`, set `SSL_CERT_FILE="$CA"` so vault TLS trusts only that root, or install it **only in the disposable runner's OS trust store**. For `tls`, point `SSL_CERT_FILE` at an unrelated CA. The observer needs the public CA in all three modes. Set `AZCIPHER_URL`, `IDENTITY_ENDPOINT`, `IDENTITY_HEADER`, and optionally `AZCIPHER_GATE` (`v0.1.0` by default). For `v0.3.0`, `python` and `openssl` must be on `PATH`.

The client uses vault API `7.4`. Its crypto policy refuses the SDK's optional public-key download: all six operations must go to the server, not a local RSA provider.
