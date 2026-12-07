# /// script
# requires-python = ">=3.10"
# dependencies = []
# ///
"""Benchmark a compiled azcipher on loopback, using only synthetic data."""

import argparse
import base64
from contextlib import closing, contextmanager
import csv
import hashlib
import http.client
import json
import math
import os
from pathlib import Path
import re
import signal
import ssl
import subprocess
import sys
import tempfile
import threading
import time
from urllib.parse import urlsplit


def percentiles(samples):
    ordered = sorted(samples)

    def interpolate(p):
        pos = (len(ordered) - 1) * p
        left = int(pos)
        return ordered[left] + (ordered[math.ceil(pos)] - ordered[left]) * (pos - left)

    return {"p50_ms": interpolate(0.50), "p95_ms": interpolate(0.95)}


def parse_rss(platform, text, pid):
    if platform == "win32":
        for row in csv.reader(text.splitlines()):
            if len(row) == 5 and row[1] == str(pid):
                # tasklist reports KiB using the user's thousands separator.
                match = re.fullmatch(r"([\d.,\s']+)\s*[Kk]\w*", row[4].strip())
                if match and (digits := re.sub(r"\D", "", match[1])):
                    return int(digits) / 1024
    elif platform == "darwin":
        if text.strip().isdigit():
            return int(text.strip()) / 1024
    elif match := re.search(r"^VmRSS:\s*(\d+) kB$", text, re.MULTILINE):
        return int(match[1]) / 1024
    return None


def rss_mib(pid):
    try:
        if sys.platform.startswith("linux"):
            text = Path(f"/proc/{pid}/status").read_text(encoding="ascii", errors="replace")
        else:
            if sys.platform == "darwin":
                cmd = ["ps", "-o", "rss=", "-p", str(pid)]
            elif sys.platform == "win32":
                cmd = ["tasklist", "/FI", f"PID eq {pid}", "/FO", "CSV", "/NH"]
            else:
                return None
            text = subprocess.check_output(cmd, text=True, errors="replace", timeout=5,
                                           stderr=subprocess.DEVNULL)
    except (OSError, subprocess.SubprocessError):
        return None
    return parse_rss(sys.platform, text, pid)


@contextmanager
def server(args, root):
    command = [args.azcipher, "serve", "--bind", "127.0.0.1", "--port", "0", "--admin-port", "0",
               "--auth", "off", "--location", root, "--shutdown-on-stdin-eof",
               "--tls-generate" if args.tls_generate else "--insecure-http"]
    if args.location is None:
        command.append("--in-memory")
    env = {k: v for k, v in os.environ.items() if not k.startswith("AZCIPHER_")}
    started = time.perf_counter()
    with subprocess.Popen(command, cwd=root, env=env, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                          stderr=subprocess.DEVNULL) as child:
        ports = {}
        announced = threading.Event()

        def read_ports():
            try:
                for line in child.stdout:
                    match = re.fullmatch(rb"azcipher (data plane|admin): https?://127\.0\.0\.1:(\d+)", line.strip())
                    if match:
                        ports[match[1]] = int(match[2])
                    if len(ports) == 2:
                        announced.set()
            finally:
                announced.set()

        reader = threading.Thread(target=read_ports)
        reader.start()
        try:
            if not announced.wait(30) or len(ports) != 2:
                raise RuntimeError("azcipher did not announce both loopback listeners")
            with closing(http.client.HTTPConnection("127.0.0.1", ports[b"admin"], timeout=5)) as admin:
                while True:
                    admin.request("GET", "/readyz")
                    response = admin.getresponse()
                    response.read()
                    if response.status == 200:
                        break
                    if response.status != 503 or time.perf_counter() - started >= 30:
                        raise RuntimeError(f"/readyz returned HTTP {response.status}")
                    time.sleep(0.01)
            elapsed = (time.perf_counter() - started) * 1000
            yield child.pid, ports[b"data plane"], elapsed
        finally:
            child.stdin.close()
            try:
                child.wait(timeout=5)
            except subprocess.TimeoutExpired:
                child.kill()
                child.wait()
            reader.join()


def workload(client, iterations):
    samples = {}

    def request(label, method, path, payload=None, expected=200):
        body = json.dumps(payload) if payload is not None else None
        start = time.perf_counter()
        client.request(method, path + "?api-version=7.6", body, {"Content-Type": "application/json"})
        response = client.getresponse()
        data = response.read()
        elapsed = (time.perf_counter() - start) * 1000
        if response.status != expected:
            raise RuntimeError(f"{label} returned HTTP {response.status} (expected {expected})")
        samples.setdefault(label, []).append(elapsed)
        return data

    digest = base64.urlsafe_b64encode(hashlib.sha256(b"benchmark").digest()).decode().rstrip("=")
    for i in range(iterations):
        secret = f"/secrets/bench-secret-{i}"
        key = f"/keys/bench-key-{i}"
        request("Secret PUT", "PUT", secret, {"value": "synthetic"})
        request("Secret GET", "GET", secret)
        created = request("Key create", "POST", key + "/create", {"kty": "EC", "crv": "P-256"})
        key_path = urlsplit(json.loads(created)["key"]["kid"]).path
        if not re.fullmatch(key + r"/[a-zA-Z0-9-]+", key_path):
            raise RuntimeError("Key create did not return the expected versioned key ID")
        request("Key sign", "POST", key_path + "/sign", {"alg": "ES256", "value": digest})
        request("Certificate create", "POST", f"/certificates/bench-cert-{i}/create",
                {"policy": {"issuer": {"name": "Self"}, "x509_props": {"subject": "CN=bench"}}}, 202)
    return {name: {**percentiles(ms), "ops_per_sec": 1000 * len(ms) / sum(ms)}
            for name, ms in samples.items()}


def benchmark(args):
    startup = []
    for i in range(args.startup_runs):
        with tempfile.TemporaryDirectory(dir=args.location) as directory:
            root = Path(directory).resolve()
            with server(args, root) as (pid, port, elapsed):
                startup.append(elapsed)
                if i == args.startup_runs - 1:
                    rss = rss_mib(pid)
                    if args.tls_generate:
                        # The generated leaf lacks AKI. Trust only this run's CA, with
                        # hostname and chain verification but not strict RFC 5280 linting.
                        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
                        context.load_verify_locations(cafile=str(root / "azcipher-ca.pem"))
                        client = http.client.HTTPSConnection("127.0.0.1", port, context=context, timeout=30)
                    else:
                        client = http.client.HTTPConnection("127.0.0.1", port, timeout=30)
                    with closing(client):
                        client.connect()
                        operations = workload(client, args.iterations)
    return {"transport": "https" if args.tls_generate else "http",
            "store": "memory" if args.location is None else "sqlite",
            "startup_runs": args.startup_runs, "iterations": args.iterations,
            "startup": percentiles(startup), "rss_mib": rss, "operations": operations}


def render(report, fmt):
    if fmt == "json":
        return json.dumps(report, indent=2) + "\n"
    rss = report["rss_mib"]
    lines = [f"Store: {report['store']}; transport: {report['transport']}; "
             f"iterations: {report['iterations']}; startup runs: {report['startup_runs']}.",
             "", "Startup: p50 {p50_ms:.2f} ms, p95 {p95_ms:.2f} ms.".format(**report["startup"]),
             "RSS: unavailable." if rss is None else f"RSS: {rss:.2f} MiB.", "",
             "| Operation | ops/sec | p50 (ms) | p95 (ms) |", "| --- | ---: | ---: | ---: |"]
    for name, stats in report["operations"].items():
        lines.append(f"| {name} | {stats['ops_per_sec']:.2f} | {stats['p50_ms']:.2f} | {stats['p95_ms']:.2f} |")
    return "\n".join(lines) + "\n"


def positive(text):
    value = int(text)
    if value < 1:
        raise argparse.ArgumentTypeError("must be at least 1")
    return value


def arguments(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--azcipher", type=Path, required=True, help="path to the compiled executable")
    parser.add_argument("--iterations", type=positive, default=20)
    parser.add_argument("--startup-runs", type=positive, default=5)
    parser.add_argument("--tls-generate", action="store_true")
    parser.add_argument("--location", type=Path, help="existing parent directory for disposable SQLite runs")
    parser.add_argument("--format", choices=["json", "markdown"], default="json")
    parser.add_argument("--output", type=Path)
    args = parser.parse_args(argv)
    args.azcipher = args.azcipher.resolve()
    if not args.azcipher.is_file():
        parser.error("--azcipher must point to an existing file")
    if args.location is not None and not args.location.is_dir():
        parser.error("--location must point to an existing directory")
    return args


if __name__ == "__main__":
    def interrupt(signum, frame):
        raise KeyboardInterrupt

    signal.signal(signal.SIGTERM, interrupt)
    args = arguments()
    try:
        result = render(benchmark(args), args.format)
        if args.output:
            args.output.write_text(result, encoding="utf-8")
        else:
            sys.stdout.write(result)
    except (OSError, RuntimeError, http.client.HTTPException) as exc:
        sys.exit(f"Benchmark failed: {exc}")
