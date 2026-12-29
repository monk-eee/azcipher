"""Run official SDK matrix rows against a fresh loopback `azcipher` vault per row.

For each row this script starts `azcipher serve --in-memory --tls-generate --auth jwks
--managed-identity` on ephemeral ports with an ephemeral identity header, trusts the
public development CA that `--tls-generate` exports, and runs the row through the
`python/run_matrix.py` driver. It never prints the identity header, tokens or keys;
child output that contains them is redacted and fails the row.

Example: python tests/sdk/run_matrix.py --azcipher target/debug/azcipher --sdk js --prepare
"""

import argparse
import os
import re
import secrets
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path
from urllib.parse import urlsplit

SDK_ROOT = Path(__file__).resolve().parent
DRIVER = SDK_ROOT / "python" / "run_matrix.py"
GATES = ("v0.1.0", "v0.2.0", "v0.3.0")
CONTROLS = ("challenge", "tls")
TRUST_VARIABLES = ("SSL_CERT_FILE", "SSL_CERT_DIR", "REQUESTS_CA_BUNDLE", "CURL_CA_BUNDLE",
                   "NODE_EXTRA_CA_CERTS", "JAVA_TOOL_OPTIONS", "STORE_PASSWORD")
JWT = re.compile(r"eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.")
PRIVATE_KEY = re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----")
STARTUP_SECONDS = 60
ROW_SECONDS = 900
WINDOWS = os.name == "nt"
NAMED_VAULT = "default.vault.azcipher.localhost"

CA_CONFIG = """[req]
distinguished_name = dn
prompt = no
x509_extensions = v3_ca
[dn]
CN = {name}
[v3_ca]
basicConstraints = critical,CA:TRUE
keyUsage = critical,keyCertSign,cRLSign
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid:always
"""


def tool(name):
    path = shutil.which(name)
    if not path:
        raise SystemExit(f"Required tool not found on PATH: {name}")
    return path


def openssl(*args):
    subprocess.run([tool("openssl"), *args], check=True,
                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def make_ca(directory, name):
    """Create a valid CA that does not issue the vault identity, for the `tls` control."""
    directory.mkdir()
    config = directory / "ca.cnf"
    config.write_text(CA_CONFIG.format(name=name), encoding="ascii")
    openssl("req", "-x509", "-config", str(config), "-newkey", "ec",
            "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes", "-days", "2",
            "-keyout", str(directory / "ca.key"), "-out", str(directory / "ca.pem"))
    return directory


class Redactor:
    """Redact and record credential material in child output before it reaches logs."""

    def __init__(self, *values):
        self.values = [v for v in values if v]
        self.leaked = False

    def clean(self, line):
        hit = any(v in line for v in self.values) or JWT.search(line) or PRIVATE_KEY.search(line)
        if hit:
            self.leaked = True
            return "[azcipher-sdk-matrix: redacted a line containing credential material]\n"
        return line


def popen_group(command, **kwargs):
    if WINDOWS:
        kwargs["creationflags"] = subprocess.CREATE_NEW_PROCESS_GROUP
    else:
        kwargs["start_new_session"] = True
    return subprocess.Popen(command, **kwargs)


def kill_tree(process):
    if process.poll() is not None:
        return
    if WINDOWS:
        subprocess.run(["taskkill", "/T", "/F", "/PID", str(process.pid)],
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=False)
    else:
        try:
            os.killpg(process.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
    process.wait()


class Vault:
    """One fresh in-memory vault with managed identity, stopped and reaped on exit."""

    def __init__(self, binary, workdir, header):
        self.lines, self.log = [], []
        self.ready = threading.Event()
        command = [str(binary), "serve", "--in-memory", "--location", str(workdir / "vault"),
                   "--port", "0", "--admin-port", "0", "--tls-generate", "--auth", "jwks",
                   "--managed-identity", "--shutdown-on-stdin-eof"]
        env = {k: v for k, v in os.environ.items() if not k.startswith("AZCIPHER_")}
        env["AZCIPHER_IDENTITY_HEADER"] = header
        self.process = popen_group(command, env=env, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                   stderr=subprocess.STDOUT, text=True, encoding="utf-8",
                                   errors="replace")
        threading.Thread(target=self._drain, daemon=True).start()

    def _drain(self):
        for line in self.process.stdout:
            self.log.append(line)
            if line.startswith("azcipher "):
                self.lines.append(line.strip())
                if line.startswith("azcipher identity endpoint: "):
                    self.ready.set()
        self.ready.set()

    def endpoints(self):
        if not self.ready.wait(STARTUP_SECONDS) or self.process.poll() is not None:
            raise RuntimeError("azcipher did not report its endpoints")
        found = dict(line.split(": ", 1) for line in self.lines)
        return found["azcipher data plane"], found["azcipher identity endpoint"]

    def stop(self):
        try:
            if self.process.stdin:
                self.process.stdin.close()
            self.process.wait(timeout=15)
        except (OSError, subprocess.TimeoutExpired):
            kill_tree(self.process)


def java_trust(workdir, ca_pem, env):
    store = workdir / "trust.jks"
    password = secrets.token_urlsafe(18)
    env["STORE_PASSWORD"] = password
    subprocess.run([tool("keytool"), "-importcert", "-noprompt", "-alias", "azcipher-matrix",
                    "-file", str(ca_pem), "-keystore", str(store), "-storetype", "JKS",
                    "-storepass:env", "STORE_PASSWORD"], env=env, check=True,
                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    del env["STORE_PASSWORD"]
    env["JAVA_TOOL_OPTIONS"] = f"-Djavax.net.ssl.trustStore={store} -Djavax.net.ssl.trustStoreType=JKS"
    return password


def sdk_row(sdk, venv_python):
    """Working directory, prepare commands, test command and trust variable for one SDK."""
    if sdk == "dotnet":
        dotnet = tool("dotnet")
        return ("dotnet", [[dotnet, "restore", "--locked-mode"], [dotnet, "build", "--no-restore"]],
                [dotnet, str(Path("bin", "Debug", "net8.0", "Matrix.dll"))], "SSL_CERT_FILE")
    if sdk == "python":
        return ("python", [[venv_python, "-m", "pip", "install", "--disable-pip-version-check",
                            "-r", "requirements.lock"]],
                [venv_python, "-B", "-m", "unittest", "-v", "test_azcipher_sdk"], "REQUESTS_CA_BUNDLE")
    if sdk == "js":
        return ("js", [[tool("npm"), "ci", "--no-audit", "--no-fund"]], [tool("node"), "suite.mjs"],
                "NODE_EXTRA_CA_CERTS")
    if sdk == "java":
        mvn = tool("mvn")
        return ("java", [[mvn, "-B", "-Dtest=MatrixTest#rejectsRemoteEndpoints", "test"]],
                [mvn, "-o", "-B", "test"], "JAVA_TOOL_OPTIONS")
    go = tool("go")
    return ("go", [[go, "mod", "download"], [go, "test", "-mod=readonly", "-run", "^$", "./..."]],
            [go, "test", "-mod=readonly", "-count=1", "-v", "./..."], "SSL_CERT_FILE")


def python_venv(args, root):
    if args.sdk != "python":
        return None
    if args.venv:
        venv = Path(args.venv).resolve()
    else:
        venv = root / "venv"
    interpreter = venv / ("Scripts/python.exe" if WINDOWS else "bin/python")
    if not interpreter.exists():
        subprocess.run([sys.executable, "-m", "venv", str(venv)], check=True)
    return str(interpreter)


def run_row(args, root, row, control, gate, command, cwd, trust_variable, venv_python):
    workdir = Path(tempfile.mkdtemp(prefix=f"row-{control}-", dir=root))
    header = secrets.token_urlsafe(32)
    vault = Vault(args.azcipher, workdir, header)
    redactor = Redactor(header)
    try:
        loopback_url, identity_url = vault.endpoints()
        # SDKs call the named vault host and keep challenge resource verification on. The
        # challenge control calls the loopback origin instead, whose recorded challenge names
        # the public resource, so the SDK's own check must refuse it.
        data_url = loopback_url
        if control != "challenge":
            data_url = f"https://{NAMED_VAULT}:{urlsplit(loopback_url).port}"
        probe_ca = workdir / "vault" / "azcipher-ca.pem"
        # The tls control trusts an unrelated valid CA; the driver's probe keeps the vault CA.
        client_ca = probe_ca
        if control == "tls":
            client_ca = make_ca(workdir / "unrelated", "Azcipher SDK matrix unrelated CA") / "ca.pem"
        env = {k: v for k, v in os.environ.items()
               if k not in TRUST_VARIABLES and not k.startswith("AZCIPHER_")}
        env.update(AZCIPHER_URL=data_url, IDENTITY_ENDPOINT=identity_url, IDENTITY_HEADER=header,
                   AZCIPHER_GATE=gate)
        extra = ()
        if trust_variable == "JAVA_TOOL_OPTIONS":
            extra = (java_trust(workdir, client_ca, env),)
        else:
            env[trust_variable] = str(client_ca)
        redactor.values.extend(extra)
        driver = [venv_python or sys.executable, "-B", str(DRIVER), control, str(probe_ca), "--", *command]
        child = popen_group(driver, cwd=cwd, env=env, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                            stderr=subprocess.STDOUT, text=True, encoding="utf-8", errors="replace")
        timer = threading.Timer(ROW_SECONDS, kill_tree, (child,))
        timer.start()
        try:
            for line in child.stdout:
                sys.stdout.write(redactor.clean(line))
                sys.stdout.flush()
            code = child.wait()
        finally:
            timer.cancel()
            kill_tree(child)
        passed = code == 0
    except Exception as error:  # noqa: BLE001 - report the row and continue with the next one.
        print(f"{row}: harness error: {type(error).__name__}", flush=True)
        passed = False
    finally:
        vault.stop()
        for line in vault.log:
            redactor.clean(line)
        if not passed or redactor.leaked:
            print(f"--- azcipher output for {row} (redacted) ---")
            sys.stdout.writelines(Redactor(header).clean(line) for line in vault.log[-60:])
        shutil.rmtree(workdir, ignore_errors=True)
    if redactor.leaked:
        print(f"{row}: credential material reached runner output", flush=True)
        passed = False
    return passed


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--azcipher", required=True, type=Path, help="Built azcipher binary")
    parser.add_argument("--sdk", required=True, choices=("dotnet", "python", "js", "java", "go"))
    parser.add_argument("--gates", default=",".join(GATES),
                        help="Comma-separated positive gates to run (empty for none)")
    parser.add_argument("--controls", default=",".join(CONTROLS),
                        help="Comma-separated negative controls to run (empty for none)")
    parser.add_argument("--prepare", action="store_true",
                        help="Restore and build the SDK suite first (needs network access)")
    parser.add_argument("--prepare-only", action="store_true", help="Prepare the suite and exit")
    parser.add_argument("--venv", help="Python SDK virtual environment (default: temporary)")
    parser.add_argument("--expect-failure", action="store_true",
                        help="Track a known gap: pass only if every selected row fails")
    args = parser.parse_args()
    gates = [g for g in args.gates.split(",") if g]
    controls = [c for c in args.controls.split(",") if c]
    if not set(gates) <= set(GATES) or not set(controls) <= set(CONTROLS):
        parser.error(f"gates must be from {GATES} and controls from {CONTROLS}")
    args.azcipher = args.azcipher.resolve()
    if not args.prepare_only and not args.azcipher.is_file():
        parser.error(f"azcipher binary not found: {args.azcipher}")

    root = Path(tempfile.mkdtemp(prefix="azcipher-sdk-matrix-"))
    previous = signal.signal(signal.SIGTERM, lambda *_: sys.exit(143))
    results = []
    try:
        venv_python = python_venv(args, root)
        directory, prepare, command, trust_variable = sdk_row(args.sdk, venv_python)
        cwd = SDK_ROOT / directory
        if args.prepare or args.prepare_only:
            for step in prepare:
                subprocess.run(step, cwd=cwd, check=True)
        if args.prepare_only:
            return 0
        rows = [("positive", g) for g in gates] + [(c, GATES[0]) for c in controls]
        for control, gate in rows:
            row = f"{args.sdk} {gate if control == 'positive' else control}"
            print(f"::group::{row}" if os.environ.get("GITHUB_ACTIONS") else f"=== {row} ===", flush=True)
            passed = run_row(args, root, row, control, gate, command, cwd, trust_variable, venv_python)
            if os.environ.get("GITHUB_ACTIONS"):
                print("::endgroup::", flush=True)
            results.append((row, passed))
    finally:
        signal.signal(signal.SIGTERM, previous)
        shutil.rmtree(root, ignore_errors=True)

    label = "expected gap" if args.expect_failure else "result"
    lines = [f"| SDK row | {label} |", "| --- | --- |"]
    for row, passed in results:
        if args.expect_failure:
            outcome = "fails as tracked" if not passed else "**now passes: retire the gap**"
        else:
            outcome = "pass" if passed else "**fail**"
        lines.append(f"| {row} | {outcome} |")
    print("\n".join(lines))
    summary = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary:
        with open(summary, "a", encoding="utf-8") as handle:
            handle.write("\n".join(lines) + "\n\n")
    if args.expect_failure:
        return 0 if results and not any(p for _, p in results) else 1
    return 0 if results and all(p for _, p in results) else 1


if __name__ == "__main__":
    sys.exit(main())
