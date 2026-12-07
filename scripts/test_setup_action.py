# /// script
# requires-python = ">=3.10"
# dependencies = []
# ///
"""Exercise the composite action's actual Bash step without contacting GitHub."""

import hashlib
import os
from pathlib import Path
import re
import shutil
import subprocess
import tarfile
import tempfile
import textwrap
import unittest
import zipfile


ROOT = Path(__file__).resolve().parents[1]
ACTION = (ROOT / "action.yml").read_text(encoding="utf-8")
VERSION = "0.1.0-rc.1+build.01"
SYSTEMS = {"Linux": "unknown-linux-gnu", "macOS": "apple-darwin", "Windows": "pc-windows-msvc"}
ARCHES = {"X64": "x86_64", "ARM64": "aarch64"}


def block(yaml, header):
    """Read one named mapping or literal block by indentation, not through EOF."""
    indent = " " * (len(header) - len(header.lstrip()) + 2)
    body, = re.findall(rf"^{re.escape(header)}\n((?:(?:{indent}[^\n]*)?\n)+)", yaml, re.M)
    return textwrap.dedent(body)


class MetadataTests(unittest.TestCase):
    def test_input_contract(self):
        inputs = block(ACTION, "inputs:")
        self.assertIn("required: true", block(inputs, "version:").splitlines())
        self.assertIn("default: 'true'", block(inputs, "verify-attestation:").splitlines())
        self.assertIn("      shell: bash", ACTION.splitlines())
        env = block(ACTION, "      env:").splitlines()
        self.assertIn("VERSION_INPUT: ${{ inputs.version }}", env)
        self.assertIn("VERIFY: ${{ inputs.verify-attestation }}", env)

# Only the GitHub CLI is faked: serve exactly the requested assets, recording
# attempts even when their arguments are wrong. No fallback to a real gh.
GH = """#!/usr/bin/env bash
set -eu
echo "$1 $2" >> "$FIXTURES/calls"
case "$1 $2" in
  'release download')
    [[ $# == 11 && $3 == "v$PIN" && $4 == --repo && $5 == monk-eee/azcipher &&
       $6 == --dir && $8 == --pattern && ${10} == --pattern && ${11} == SHA256SUMS ]]
    cp "$FIXTURES/$9" "$FIXTURES/SHA256SUMS" "$7/"
    ;;
  'attestation verify')
    [[ $# == 5 && $3 == "$ARCHIVE" && $4 == --repo && $5 == monk-eee/azcipher && -f $3 ]]
    exit "$ATTEST_STATUS"
    ;;
  *) exit 2 ;;
esac
"""


def bash_path():
    if os.name == "nt" and (git := shutil.which("git")):
        # GitHub's Windows shells may resolve System32's WSL launcher first.
        candidate = Path(git).parents[1] / "bin" / "bash.exe"
        if candidate.is_file():
            return str(candidate)
    return shutil.which("bash")


class SetupActionTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.bash = bash_path()
        if not cls.bash or subprocess.run([cls.bash, "-c", "PATH=/usr/bin:$PATH; command -v tar"],
                                          stdout=subprocess.DEVNULL).returncode:
            raise unittest.SkipTest("Bash and tar required")
        cls.step = block(ACTION, "      run: |")

    def setUp(self):
        tmp = tempfile.TemporaryDirectory(prefix="azcipher setup ")
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        (self.root / "runner").mkdir()
        self.stub("gh", GH)
        if os.name != "nt":
            # For simulated Windows runners, keep the published path usable on POSIX.
            self.stub("cygpath", '#!/bin/sh\n[ "$1" = -aw ] && printf "%s\\n" "$2"\n')

    def stub(self, name, script):
        stub = self.root / name
        stub.write_text(script, encoding="ascii", newline="\n")
        stub.chmod(0o755)

    def fixture(self, system="Linux", arch="X64", version=VERSION):
        exe = "azcipher.exe" if system == "Windows" else "azcipher"
        extension = "zip" if system == "Windows" else "tar.gz"
        name = f"azcipher-{version}-{ARCHES[arch]}-{SYSTEMS[system]}.{extension}"
        source = self.root / exe
        source.write_bytes(f"#!/bin/sh\n# {name}\n".encode("ascii"))
        archive = self.root / name
        if system == "Windows":
            with zipfile.ZipFile(archive, "w", zipfile.ZIP_DEFLATED) as out:
                out.write(source, exe)
        else:
            with tarfile.open(archive, "w:gz") as out:
                out.add(source, exe)
        source.unlink()
        digest = hashlib.sha256(archive.read_bytes()).hexdigest()
        (self.root / "SHA256SUMS").write_bytes(f"{digest}  {name}\n".encode("ascii"))
        return name, exe

    def install(self, archive="", system="Linux", arch="X64", version=VERSION, verify="true", attest="0"):
        prefix = ('export PATH="$PWD:/usr/bin:$PATH" FIXTURES="$PWD" '
                  'RUNNER_TEMP="$PWD/runner" GITHUB_PATH="$PWD/path"\n')
        return subprocess.run(
            [self.bash, "-c", prefix + self.step], cwd=self.root, capture_output=True, timeout=30,
            env={**os.environ, "BASH_ENV": "", "GH_TOKEN": "", "PIN": version.removeprefix("v"), "ARCHIVE": archive,
                 "RUNNER_OS": system, "RUNNER_ARCH": arch, "VERSION_INPUT": version,
                 "VERIFY": verify, "ATTEST_STATUS": attest},
        )

    def test_installs_selected_archive_on_six_targets(self):
        for system in SYSTEMS:
            for arch in ARCHES:
                with self.subTest(system=system, arch=arch):
                    path = self.root / "path"
                    calls = self.root / "calls"
                    path.unlink(missing_ok=True)
                    calls.unlink(missing_ok=True)
                    archive, exe = self.fixture(system, arch)
                    verify = arch == "ARM64"
                    result = self.install(archive, system, arch, ("v" if verify else "") + VERSION,
                                          "true" if verify else "false")
                    self.assertEqual(result.returncode, 0, result.stderr)
                    self.assertEqual(len(path.read_text().splitlines()), 1)
                    check = subprocess.run(
                        [self.bash, "-c", 'PATH=/usr/bin:$PATH; cd "$(cat path)" && test -x "$1" && cat "$1"', "_", exe],
                        cwd=self.root, capture_output=True,
                    )
                    self.assertEqual(check.returncode, 0, check.stderr)
                    self.assertEqual(check.stdout, f"#!/bin/sh\n# {archive}\n".encode("ascii"))
                    self.assertEqual(calls.read_text().splitlines(),
                                     ["release download"] + (["attestation verify"] if verify else []))

    def assert_not_installed(self, result):
        self.assertNotEqual(result.returncode, 0)
        self.assertFalse((self.root / "path").exists())
        self.assertEqual(list((self.root / "runner").iterdir()), [])

    def test_unpinned_inputs_fail_before_download(self):
        for version in ("latest", "", "1.2", "v1.x.3", "vv1.2.3", "01.2.3", "1.02.3", "1.2.03",
                        "1.2.3-01", "1.2.3-rc.01", "1.2.3-", "1.2.3+", "1.2.3-a..b", "1.2.3+b."):
            with self.subTest(version=version):
                (self.root / "calls").unlink(missing_ok=True)
                result = self.install(version=version)
                self.assert_not_installed(result)
                self.assertIn(b"Expected a pinned release version", result.stderr)
                self.assertFalse((self.root / "calls").exists())

    def test_stable_version_with_or_without_tag_prefix(self):
        archive, _ = self.fixture(version="0.1.0")
        for version in ("0.1.0", "v0.1.0"):
            with self.subTest(version=version):
                result = self.install(archive, version=version)
                self.assertEqual(result.returncode, 0, result.stderr)

    def test_tampered_archive(self):
        archive, _ = self.fixture()
        with (self.root / archive).open("ab") as file:
            file.write(b"tampered")
        self.assert_not_installed(self.install(archive))
        self.assertEqual((self.root / "calls").read_text().splitlines(), ["release download"])

    def test_duplicate_checksum(self):
        archive, _ = self.fixture()
        sums = self.root / "SHA256SUMS"
        sums.write_bytes(sums.read_bytes() * 2)
        result = self.install(archive)
        self.assert_not_installed(result)
        self.assertIn(b"Expected exactly one checksum", result.stderr)

    def test_failed_attestation_prevents_install(self):
        archive, _ = self.fixture()
        self.assert_not_installed(self.install(archive, attest="1"))
        self.assertEqual((self.root / "calls").read_text().splitlines(), ["release download", "attestation verify"])


if __name__ == "__main__":
    unittest.main()
