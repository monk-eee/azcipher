# Java SDK matrix

Use Java 17 and Maven. From this directory, download the build, JUnit 5 provider, and dependencies before isolating the runner:

```sh
mvn -B -Dtest=MatrixTest#rejectsRemoteEndpoints test
python ../python/run_matrix.py positive "$CA" -- mvn -o -B test
```

`$CA` is the exported public development CA. For `positive` and `challenge`, import it into a disposable PKCS12 trust store using `keytool -importcert`; point `JAVA_TOOL_OPTIONS` at that store (`-Djavax.net.ssl.trustStore=... -Djavax.net.ssl.trustStorePassword=...`). For `tls`, use a fresh JVM with an ordinary trust store that **does not** trust the local CA. The observer still needs `$CA`. Set `AZCIPHER_URL`, `IDENTITY_ENDPOINT`, `IDENTITY_HEADER`, and optionally `AZCIPHER_GATE` (`v0.1.0` by default). `v0.3.0` needs `python` and `openssl` on `PATH`.

The suite pins vault API `7.4` and checks `dependency-tree.lock` before running tests. After deliberately changing dependencies, run `mvn test-compile`, inspect `target/dependency-tree.txt`, and replace the lock with the reviewed tree.
