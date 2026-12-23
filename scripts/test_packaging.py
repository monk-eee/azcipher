# /// script
# requires-python = ">=3.10"
# dependencies = []
# ///
"""Check native release naming and exercise the Homebrew renderer as a CLI."""

from pathlib import Path
import re
import subprocess
import sys
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "packaging" / "render-homebrew-formula.py"
VERSION = "1.2.3-rc.1+build.007"
TARGETS = (
    ("macos", "arm", "aarch64-apple-darwin"),
    ("macos", "intel", "x86_64-apple-darwin"),
    ("linux", "arm", "aarch64-unknown-linux-gnu"),
    ("linux", "intel", "x86_64-unknown-linux-gnu"),
)
WINDOWS = ("x86_64-pc-windows-msvc", "aarch64-pc-windows-msvc")


class PackagingTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.sums = Path(tmp.name) / "SHA256SUMS"
        suffixes = [f"{target}.tar.gz" for _, _, target in TARGETS]
        suffixes += [f"{target}.zip" for target in WINDOWS] + ["cargo.spdx.json"]
        self.rows = [f"{i:064x}  azcipher-{VERSION}-{suffix}" for i, suffix in enumerate(suffixes, 10)]
        self.write_rows(self.rows)

    def write_rows(self, rows):
        self.sums.write_text("\n".join(rows) + "\n", encoding="ascii")

    def render(self, *args, version=VERSION):
        return subprocess.run(
            [sys.executable, SCRIPT, "--checksums", self.sums, "--version", version, *args],
            capture_output=True,
        )

    def test_cross_channel_release_archives(self):
        repo = "monk-eee/azcipher"
        unix = [target for _, _, target in TARGETS]
        targets = [*unix, *WINDOWS]
        release = (ROOT / ".github/workflows/release.yml").read_text(encoding="utf-8")
        matrix = re.findall(r"^\s*- \{runner: [^,]+, target: ([^}]+)\}$", release, re.M)
        self.assertCountEqual(matrix, targets)
        self.assertIn('[[ "$GITHUB_REF" == "refs/tags/v$version" ]]', release)
        self.assertIn('gh release create "$GITHUB_REF_NAME" --repo "$GITHUB_REPOSITORY"', release)
        self.assertIn('--repo "$GITHUB_REPOSITORY" --output dist/azcipher.rb', release)
        self.assertIn('stem = f"dist/azcipher-{version}-{target}"', release)
        self.assertRegex(release, r'if os\.name == "nt":\s+with zipfile.ZipFile\(stem \+ "\.zip"')
        self.assertRegex(release, r'else:\s+with tarfile.open\(stem \+ "\.tar\.gz"')

        action = (ROOT / "action.yml").read_text(encoding="utf-8")
        arches = re.findall(r"\w+\) arch=(\w+) ;;", action)
        platforms = re.findall(r"\w+\) target=\$arch-([\w-]+)", action)
        self.assertCountEqual([f"{a}-{p}" for a in arches for p in platforms], targets)
        for fragment in (f"repo={repo}\n", 'archive="azcipher-$version-$target.$ext"',
                         "ext=tar.gz;", "Windows) target=$arch-pc-windows-msvc; ext=zip;",
                         'gh release download "v$version" --repo "$repo" --dir "$work" --pattern "$archive"'):
            self.assertIn(fragment, action)

        # cargo-binstall inherits the workspace repo and uses its default URL
        # except for the two Windows overrides. "tgz" is a format, not a suffix.
        workspace = (ROOT / "Cargo.toml").read_text(encoding="utf-8")
        manifest = (ROOT / "crates/azcipher-server/Cargo.toml").read_text(encoding="utf-8")
        self.assertIn(f'repository = "https://github.com/{repo}"', workspace)
        self.assertIn("repository.workspace = true", manifest)
        sections = dict(re.findall(r"^\[package\.metadata\.binstall([^\]]*)\]\n([^\[]*)", manifest, re.M))
        self.assertCountEqual(sections, ["", *(f".overrides.{t}" for t in WINDOWS)])
        rendered = self.render()
        self.assertEqual(rendered.returncode, 0, rendered.stderr)
        urls = []
        for target in targets:
            windows = target in WINDOWS
            section = sections[f".overrides.{target}" if windows else ""]
            template, = re.findall(r'^pkg-url = "([^"]+)"$', section, re.M)
            url = template.replace("{ repo }", f"https://github.com/{repo}").replace(
                "{ version }", VERSION).replace("{ target }", target)
            filename = f"azcipher-{VERSION}-{target}.{'zip' if windows else 'tar.gz'}"
            self.assertEqual(url, f"https://github.com/{repo}/releases/download/v{VERSION}/{filename}")
            self.assertIn(f'pkg-fmt = "{"zip" if windows else "tgz"}"', section.splitlines())
            if not windows:
                urls.append(url)
        self.assertCountEqual(re.findall(r'^\s+url "([^"]+)"$', rendered.stdout.decode("ascii"), re.M), urls)

    def test_archive_selection_and_output(self):
        repo = "example/test-repo"
        result = self.render("--repo", repo)
        self.assertEqual(result.returncode, 0, result.stderr)
        formula = result.stdout.decode("ascii")
        self.assertIn(f'homepage "https://github.com/{repo}"', formula)
        self.assertNotIn('version "', formula)
        self.assertIn('license any_of: ["MIT", "Apache-2.0"]', formula)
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


class ReleaseNotesTests(unittest.TestCase):
    def test_takes_only_this_version_and_refuses_missing_or_empty_notes(self):
        with tempfile.TemporaryDirectory() as tmp:
            Path(tmp, "CHANGELOG.md").write_text(
                "# Changelog\n\n## [Unreleased]\n\n## [0.2.0] - 2026-01-02\n\n### Fixed\n\n- Second\n\n"
                "## [0.1.0] - 2026-01-01\n\n- First\n",
                encoding="utf-8",
            )
            script = ROOT / "scripts" / "extract-release-notes.py"
            for version, code, notes in [("0.2.0", 0, "### Fixed\n\n- Second\n"), ("0.3.0", 1, ""), ("Unreleased", 1, "")]:
                with self.subTest(version=version):
                    result = subprocess.run(
                        [sys.executable, script, "--root", tmp, "--version", version],
                        capture_output=True, text=True, check=False,
                    )
                    self.assertEqual((result.returncode, result.stdout), (code, notes), result.stderr)
