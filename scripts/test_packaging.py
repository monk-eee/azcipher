# /// script
# requires-python = ">=3.10"
# dependencies = []
# ///
"""Exercise the release-time Homebrew renderer as a CLI."""

from pathlib import Path
import subprocess
import sys
import tempfile
import unittest


SCRIPT = Path(__file__).resolve().parents[1] / "packaging" / "render-homebrew-formula.py"
VERSION = "1.2.3-rc.1+build.007"
TARGETS = (
    ("macos", "arm", "aarch64-apple-darwin"),
    ("macos", "intel", "x86_64-apple-darwin"),
    ("linux", "arm", "aarch64-unknown-linux-gnu"),
    ("linux", "intel", "x86_64-unknown-linux-gnu"),
)


class PackagingTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.sums = Path(tmp.name) / "SHA256SUMS"
        suffixes = [f"{target}.tar.gz" for _, _, target in TARGETS]
        suffixes += ["x86_64-pc-windows-msvc.zip", "aarch64-pc-windows-msvc.zip", "cargo.spdx.json"]
        self.rows = [f"{i:064x}  azcipher-{VERSION}-{suffix}" for i, suffix in enumerate(suffixes, 10)]
        self.write_rows(self.rows)

    def write_rows(self, rows):
        self.sums.write_text("\n".join(rows) + "\n", encoding="ascii")

    def render(self, *args, version=VERSION):
        return subprocess.run(
            [sys.executable, SCRIPT, "--checksums", self.sums, "--version", version, *args],
            capture_output=True,
        )

    def test_archive_selection_and_output(self):
        repo = "example/test-repo"
        result = self.render("--repo", repo)
        self.assertEqual(result.returncode, 0, result.stderr)
        formula = result.stdout.decode("ascii")
        self.assertIn(f'homepage "https://github.com/{repo}"', formula)
        self.assertIn(f'version "{VERSION}"', formula)
        for os_name, arch, target in TARGETS:
            filename = f"azcipher-{VERSION}-{target}.tar.gz"
            digest = next(row.split()[0] for row in self.rows if row.endswith(filename))
            selection = formula.split(f"  on_{os_name} do\n")[1].split("\n  end")[0]
            self.assertIn(
                f'    on_{arch} do\n      url "https://github.com/{repo}/releases/download/'
                f'v{VERSION}/{filename}"\n      sha256 "{digest}"', selection,
            )
        self.assertEqual(formula.count("      url "), 4)
        self.write_rows(reversed(self.rows))
        output = self.sums.with_name("azcipher.rb")
        saved = self.render("--repo", repo, "--output", output, version="v" + VERSION)
        self.assertEqual(saved.returncode, 0, saved.stderr)
        self.assertEqual(saved.stdout, b"")
        self.assertEqual(output.read_bytes(), result.stdout)
        default = self.render()
        self.assertEqual(default.returncode, 0, default.stderr)
        self.assertIn(b"https://github.com/monk-eee/azcipher/releases/download/", default.stdout)

    def test_invalid_versions(self):
        for version in ("latest", "vv1.2.3", "1.2", "01.2.3", "1.2.3-01", "1.2.3-a..b", "1.2.3+"):
            with self.subTest(version=version):
                result = self.render(version=version)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(b"SemVer", result.stderr)

    def test_bad_checksums_leave_output_untouched(self):
        digest, filename = self.rows[0].split()
        for rows, reason in (
            (self.rows[1:], filename),
            (self.rows + self.rows[:1], "duplicate"),
            ([digest.upper() + "  " + filename, *self.rows[1:]], "line 1"),
            ([digest[1:] + "  " + filename, *self.rows[1:]], "line 1"),
            ([digest + " " + filename, *self.rows[1:]], "line 1"),
            (self.rows + ["not-a-digest  another.zip"], "line 8"),
        ):
            with self.subTest(reason=reason, first=rows[0]):
                self.write_rows(rows)
                output = self.sums.with_name("azcipher.rb")
                output.write_bytes(b"original\n")
                result = self.render("--output", output)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(reason.encode(), result.stderr)
                self.assertEqual(result.stdout, b"")
                self.assertEqual(output.read_bytes(), b"original\n")
