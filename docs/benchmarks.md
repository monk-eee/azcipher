# Benchmarking Azcipher

The [benchmark harness](../scripts/bench-azcipher.py) drives a compiled binary over loopback. It requires Python 3.10 or later and no Python packages. Build once, outside the measurement:

```sh
cargo build --locked --release -p azcipher-server --bin azcipher
python scripts/bench-azcipher.py --azcipher target/release/azcipher --format markdown
```

On Windows, point `--azcipher` at `target\release\azcipher.exe`. To compare with HTTPS and SQLite, pass an **existing directory** on the disk to measure. Only fresh temporary subdirectories are used; no existing vault is opened. Use either switch independently to isolate the cost of TLS or persistence.

```sh
python scripts/bench-azcipher.py --azcipher target/release/azcipher --tls-generate --location . --startup-runs 10 --iterations 100 --format json --output sqlite-tls.json
```

## What gets measured

- **Cold process startup:** from spawning `serve` to reading an HTTP 200 from the admin `/readyz`. Each sample starts with a fresh vault, not necessarily a cold OS file cache. Generated TLS includes CA and leaf creation; SQLite includes database initialization. Defaults: five starts, HTTP, in-memory storage, `--auth off`. Both listeners bind to ephemeral IPv4 loopback ports.
- **Resident memory:** one snapshot of the last server process after readiness and before data-plane traffic. This is not peak memory. Linux uses `VmRSS`, macOS uses `ps`, and Windows uses the `tasklist` working set. Unavailable measurements are `null` in JSON rather than zero.
- **Data plane:** on the last process, a single client reuses a connection and runs 20 sequential iterations by default (no warm-up). Each iteration sets and gets a new synthetic secret, creates an EC P-256 key and signs a SHA-256 digest with its returned version (ES256), then requests a new self-issued certificate. Certificate timing ends at the create response (HTTP 202), not a separate poll or download. All requests use API version `7.6`. HTTPS verifies the loopback hostname and chain against only the generated CA; strict RFC 5280 checks aren't required for the generated leaf without an Authority Key Identifier.
- **Statistics:** latency includes sending the request and reading the complete response, not payload construction, connection setup or JSON decoding. Percentiles interpolate linearly between sorted observations. Ops/sec is successful requests of that type divided by their total measured request time, not concurrent saturation throughput. A failed operation aborts the run instead of contributing a fast sample.

Reports contain only configuration labels, counts and measurements. The harness stops its child and discards its synthetic vault and CA on exit. Local numbers are environment-dependent; compare across releases under matching hardware, OS, disk, binary profile, run counts, transport, store and background load. Small smoke runs demonstrate functionality, not performance targets.
