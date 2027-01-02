"""Stdlib unit tests for Azcipher's portable audit scripts."""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = ROOT / "scripts"


def load_module(filename: str, module_name: str):
    spec = importlib.util.spec_from_file_location(module_name, SCRIPTS / filename)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[module_name] = module
    spec.loader.exec_module(module)
    return module


audit_docs = load_module("audit-docs.py", "audit_docs")
audit_ledger = load_module("audit-wire-discrepancies.py", "audit_wire_discrepancies")
audit_size = load_module("audit-file-size.py", "audit_file_size")
RELEASED = audit_docs.latest_release(ROOT)


def copy_repo_subset(dest: Path) -> None:
    for item in (
        "README.md",
        "AGENTS.md",
        "ONBOARDING.md",
        "CONTRIBUTING.md",
        "SECURITY.md",
        "CODE_OF_CONDUCT.md",
        "CHANGELOG.md",
        "Cargo.toml",
        "LICENSE-MIT",
        "LICENSE-APACHE",
        "rust-toolchain.toml",
        "rustfmt.toml",
        "deny.toml",
        ".gitattributes",
        ".gitignore",
        ".pre-commit-config.yaml",
    ):
        src = ROOT / item
        if src.is_file():
            shutil.copy2(src, dest / item)
    for folder in (".github", "assets", "docs", "scripts", "specs", "tests"):
        if (ROOT / folder).is_dir():
            shutil.copytree(ROOT / folder, dest / folder)
    for _, copy in audit_docs.packaged_copies():
        (dest / copy).parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(ROOT / copy, dest / copy)


class LiveRepositoryAuditsTest(unittest.TestCase):
    def test_docs_audit_passes_on_repository(self) -> None:
        facts, errors = audit_docs.audit(ROOT)
        self.assertEqual(errors, [])
        self.assertIsNotNone(facts)
        assert facts is not None
        self.assertEqual(facts.total_operations, 55)
        self.assertEqual(facts.total_implemented, 53)
        self.assertEqual(facts.matched, {"secrets": 44, "keys": 94, "certificates": 61})
        self.assertEqual(facts.total_cassettes, 17)
        self.assertEqual(facts.recorded_exchanges, 232)

    def test_wire_discrepancy_ledger_passes_on_repository(self) -> None:
        entries, errors = audit_ledger.validate(
            ROOT / "docs" / "compatibility" / "wire-discrepancies.json"
        )
        self.assertEqual(errors, [])
        self.assertEqual(len(entries), 4)

    def test_file_size_audit_passes_on_repository(self) -> None:
        total, watch, ceiling, _ = audit_size.scan(ROOT)
        self.assertGreaterEqual(total, 4)
        self.assertEqual(watch, [])
        self.assertEqual(ceiling, [])


class DocsAuditFailureCasesTest(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp(prefix="azcipher-docs-test-"))
        copy_repo_subset(self.tmp)
        # The copy has no Git history, so it is checked against the checkout's latest release.
        released = mock.patch.object(audit_docs, "latest_release", return_value=RELEASED)
        released.start()
        self.addCleanup(released.stop)

    def tearDown(self) -> None:
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_detects_broken_link_and_missing_anchor(self) -> None:
        readme = self.tmp / "README.md"
        readme.write_text(
            readme.read_text(encoding="utf-8")
            + "\nSee [missing](docs/does-not-exist.md) and [bad anchor](CONTRIBUTING.md#nope).\n",
            encoding="utf-8",
        )
        _, errors = audit_docs.audit(self.tmp)
        self.assertTrue(any("broken link docs/does-not-exist.md" in e for e in errors))
        self.assertTrue(any("missing anchor CONTRIBUTING.md#nope" in e for e in errors))

    def test_detects_adr_status_mismatch(self) -> None:
        adr = self.tmp / "docs" / "adr.d" / "0001-adopt-azuifer-conventions.md"
        adr.write_text(
            adr.read_text(encoding="utf-8").replace("- **Status:** Accepted", "- **Status:** Proposed"),
            encoding="utf-8",
        )
        _, errors = audit_docs.audit(self.tmp)
        self.assertTrue(any("is 'Accepted' in the index but 'Proposed' in the record" in e for e in errors))

    def test_detects_packaged_spec_drift_and_missing_copy(self) -> None:
        bundled = self.tmp / "crates" / "azcipher-wire" / "specs" / "versions.json"
        bundled.write_bytes(bundled.read_bytes() + b"\n")
        (self.tmp / "crates" / "azcipher-server" / "specs" / "conformance" / "keys.json").unlink()
        (self.tmp / "crates" / "azcipher-cert" / "LICENSE-MIT").unlink()
        _, errors = audit_docs.audit(self.tmp)
        self.assertIn(
            "crates/azcipher-wire/specs/versions.json: differs from specs/versions.json; "
            "edit both or recopy the canonical file",
            errors,
        )
        self.assertIn(
            "crates/azcipher-server/specs/conformance/keys.json: missing packaged copy of "
            "specs/conformance/keys.json",
            errors,
        )
        self.assertIn("crates/azcipher-cert/LICENSE-MIT: missing packaged copy of LICENSE-MIT", errors)

    def test_rejects_exact_state_without_live_evidence(self) -> None:
        manifest_path = self.tmp / "specs" / "conformance" / "secrets.json"
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        manifest["operations"][0]["state"] = "exact"
        manifest["live_azure_evidence"]["matched_exchanges"] = 0
        manifest_path.write_text(json.dumps(manifest, indent=2), encoding="utf-8")
        _, errors = audit_docs.audit(self.tmp)
        self.assertTrue(any("rated exact without matched live Azure cassette evidence" in e for e in errors))

    def test_detects_unsanitized_cassette_hostname_and_guid(self) -> None:
        cassette = self.tmp / "tests" / "contracts" / "cassettes" / "secrets-lifecycle.json"
        cassette.write_text(
            cassette.read_text(encoding="utf-8").replace(
                "vault.example",
                "leaked-vault.vault.azure.net",
            ),
            encoding="utf-8",
        )
        auth_cassette = self.tmp / "tests" / "contracts" / "cassettes" / "auth-and-versions.json"
        auth_cassette.write_text(
            auth_cassette.read_text(encoding="utf-8").replace(
                "00000000-0000-0000-0000-000000000000",
                "12345678-1234-1234-1234-123456789abc",
            ),
            encoding="utf-8",
        )
        _, errors = audit_docs.audit(self.tmp)
        self.assertTrue(any("unsanitized *.vault.azure.net hostname" in e for e in errors))
        self.assertTrue(any("unsanitized non-placeholder GUID" in e for e in errors))

    def test_detects_unnegated_parity_overclaim(self) -> None:
        onboarding = self.tmp / "ONBOARDING.md"
        onboarding.write_text(
            onboarding.read_text(encoding="utf-8") + "\nAzcipher provides full wire parity.\n",
            encoding="utf-8",
        )
        _, errors = audit_docs.audit(self.tmp)
        self.assertTrue(any("unnegated parity overclaim" in e for e in errors))

    def release_errors(self) -> list[str]:
        return [e for e in audit_docs.audit(self.tmp)[1] if " names " in e or "keep-version" in e]

    def append_doc(self, text: str) -> None:
        guide = self.tmp / "docs" / "releases.md"
        guide.write_text(guide.read_text(encoding="utf-8") + text, encoding="utf-8")
        self.guide_lines = len(guide.read_text(encoding="utf-8").splitlines())

    def set_prepared_version(self, version: str) -> None:
        manifest = self.tmp / "Cargo.toml"
        text = manifest.read_text(encoding="utf-8")
        current = audit_docs.WORKSPACE_VERSION_RE.search(text)
        manifest.write_text(
            text[: current.start(1)] + version + text[current.end(1) :], encoding="utf-8"
        )

    def new_release_errors(self, before: int) -> list[str]:
        """Release errors on the lines appended to docs/releases.md after line ``before``."""
        return [
            e
            for e in self.release_errors()
            if (m := re.match(r"docs/releases\.md:(\d+):", e)) and int(m[1]) > before
        ]

    def test_docs_name_the_latest_tag_or_the_prepared_version(self) -> None:
        pin = audit_docs.PLATFORM_PIN_RE.search(
            (self.tmp / "Cargo.toml").read_text(encoding="utf-8")
        ).group(1)
        self.set_prepared_version("9.9.1")
        self.append_doc("")
        before = self.guide_lines
        self.append_doc(
            "\nTagged ghcr.io/monk-eee/azcipher:9.9.0\n"
            "Prepared ghcr.io/monk-eee/azcipher:9.9.1\n"
            "Old ghcr.io/monk-eee/azcipher:9.8.0\n"
            "Too new ghcr.io/monk-eee/azcipher:9.9.2\n"
            'The store uses `azuniverse-store = "=0.0.2"`.\n'
        )
        changelog = self.tmp / "CHANGELOG.md"
        changelog.write_text(
            changelog.read_text(encoding="utf-8") + "\nOld image ghcr.io/monk-eee/azcipher:0.0.1.\n",
            encoding="utf-8",
        )
        allowed = "the latest release is v9.9.0 and Cargo.toml prepares 9.9.1"
        with mock.patch.object(audit_docs, "latest_release", return_value="9.9.0"):
            self.assertEqual(
                self.new_release_errors(before),
                [
                    f"docs/releases.md:{before + 4}: names Azcipher 9.8.0; {allowed}",
                    f"docs/releases.md:{before + 5}: names Azcipher 9.9.2; {allowed}",
                    f"docs/releases.md:{before + 6}: names Azuniverse 0.0.2; Cargo.toml pins ={pin}",
                ],
            )
        with mock.patch.object(audit_docs, "latest_release", return_value=None):
            self.assertIn(audit_docs.NO_RELEASE_TAG, audit_docs.audit(self.tmp)[1])

    def test_a_kept_version_needs_a_reason_and_must_still_be_named(self) -> None:
        old = "ghcr.io/monk-eee/azcipher:0.0.1"
        self.append_doc(f"\nRan {old}. <!-- keep-version 0.0.1: a dated run -->\n")
        self.assertEqual(self.release_errors(), [])
        self.append_doc(f"Ran {old}. <!-- keep-version 0.0.1: -->\n")
        self.assertEqual(
            self.release_errors(),
            [f"docs/releases.md:{self.guide_lines}: keep-version 0.0.1 needs a reason after the colon"],
        )
        self.append_doc("Ran it. <!-- keep-version 0.0.1: a dated run -->\n")
        self.assertIn(
            f"docs/releases.md:{self.guide_lines}: keep-version 0.0.1, but the line no longer names it; "
            "remove the marker",
            self.release_errors(),
        )

    def test_detects_mixed_platform_pins(self) -> None:
        manifest = self.tmp / "Cargo.toml"
        text = manifest.read_text(encoding="utf-8")
        pin = audit_docs.PLATFORM_PIN_RE.search(text).group(1)
        manifest.write_text(
            text.replace(f'azuniverse-store = "={pin}"', 'azuniverse-store = "=0.0.2"'),
            encoding="utf-8",
        )
        _, errors = audit_docs.audit(self.tmp)
        self.assertTrue(any(e.startswith("Cargo.toml: azuniverse-* pins differ") for e in errors))


class LatestReleaseTest(unittest.TestCase):
    def setUp(self) -> None:
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)
        self.git("init", "-q", "-b", "main")

    def git(self, *args: str) -> None:
        subprocess.run(
            ["git", "-C", str(self.root), "-c", "user.name=Test", "-c", "user.email=test@example.com",
             "-c", "commit.gpgsign=false", "-c", "tag.gpgsign=false", *args],
            check=True,
            capture_output=True,
        )

    def commit(self, tag: str | None = None) -> None:
        self.git("commit", "-q", "--allow-empty", "-m", "change")
        if tag:
            self.git("tag", tag)

    def test_the_newest_tag_before_head_is_the_latest_release(self) -> None:
        self.commit("v0.9.0")
        self.commit("v0.10.0")
        self.commit("v0.10.1-rc.1")
        self.git("checkout", "-q", "-b", "side")
        self.commit("v9.9.9")
        self.git("checkout", "-q", "main")
        self.commit()
        self.assertEqual(audit_docs.latest_release(self.root), "0.10.0")

    def test_a_tagged_build_is_checked_against_the_release_before_it(self) -> None:
        self.commit("v0.1.0")
        self.commit("v0.2.0")
        self.assertEqual(audit_docs.latest_release(self.root), "0.1.0")

    def test_no_release_tags(self) -> None:
        self.commit()
        self.assertIsNone(audit_docs.latest_release(self.root))


class WireDiscrepancyAuditTest(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp(prefix="azcipher-ledger-test-"))

    def tearDown(self) -> None:
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_valid_live_vs_docs_entry_passes(self) -> None:
        ledger = self.tmp / "wire-discrepancies.json"
        payload = {
            "schema_version": 1,
            "categories": [
                "live_vs_docs",
                "sdk_vs_docs",
                "live_vs_sdk",
                "docs_inconsistency",
                "undocumented_live",
            ],
            "entries": [
                {
                    "id": "WD-001",
                    "service": "secrets",
                    "operation": "Get Secret",
                    "category": "live_vs_docs",
                    "summary": "Example discrepancy",
                    "expected_by_docs_or_sdk": "Docs state 400.",
                    "observed_behavior": "Live vault returns 404.",
                    "status": "observed",
                    "evidence": [
                        {
                            "kind": "docs",
                            "reference": "https://learn.microsoft.com/en-us/rest/api/keyvault/secrets/get-secret",
                            "detail": "Documented error table.",
                        },
                        {
                            "kind": "live",
                            "reference": "0123456789abcdef0123456789abcdef01234567:tests/contracts/cassettes/secrets-get.json#missing",
                            "source": "azure",
                            "api_version": "2025-07-01",
                            "auth_mode": "bearer",
                            "detail": "status=404 SecretNotFound.",
                        },
                    ],
                }
            ],
            "observations": [],
        }
        ledger.write_text(json.dumps(payload), encoding="utf-8")
        entries, errors = audit_ledger.validate(ledger)
        self.assertEqual(errors, [])
        self.assertEqual(len(entries), 1)

    def test_rejects_storage_service_and_missing_live_evidence(self) -> None:
        ledger = self.tmp / "wire-discrepancies.json"
        payload = {
            "schema_version": 1,
            "categories": [
                "live_vs_docs",
                "sdk_vs_docs",
                "live_vs_sdk",
                "docs_inconsistency",
                "undocumented_live",
            ],
            "entries": [
                {
                    "id": "WD-001",
                    "service": "blob",
                    "operation": "Get Secret",
                    "category": "live_vs_docs",
                    "summary": "Wrong service and missing live source",
                    "expected_by_docs_or_sdk": "Docs state X.",
                    "observed_behavior": "Observed Y.",
                    "status": "observed",
                    "evidence": [
                        {
                            "kind": "docs",
                            "reference": "https://learn.microsoft.com/en-us/rest/api/keyvault/",
                            "detail": "Only docs present.",
                        }
                    ],
                }
            ],
            "observations": [],
        }
        ledger.write_text(json.dumps(payload), encoding="utf-8")
        _, errors = audit_ledger.validate(ledger)
        self.assertTrue(any("invalid service 'blob'" in e for e in errors))
        self.assertTrue(any("evidence requires docs, live sources" in e for e in errors))


class FileSizeAuditTest(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp(prefix="azcipher-size-test-"))

    def tearDown(self) -> None:
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_watch_band_is_informational_and_ceiling_fails(self) -> None:
        (self.tmp / "small.rs").write_text("fn a() {}\n" * 100, encoding="utf-8")
        (self.tmp / "watch.rs").write_text("fn b() {}\n" * 1200, encoding="utf-8")
        total, watch, ceiling, _ = audit_size.scan(self.tmp)
        self.assertEqual(total, 2)
        self.assertEqual([w.rel_path for w in watch], ["watch.rs"])
        self.assertEqual(ceiling, [])
        self.assertEqual(audit_size.main(["--root", str(self.tmp)]), 0)

        (self.tmp / "huge.rs").write_text("fn c() {}\n" * 2000, encoding="utf-8")
        total, watch, ceiling, _ = audit_size.scan(self.tmp)
        self.assertEqual(total, 3)
        self.assertEqual([c.rel_path for c in ceiling], ["huge.rs"])
        self.assertEqual(audit_size.main(["--root", str(self.tmp)]), 1)

    def test_growth_detection_against_git_base(self) -> None:
        git = shutil.which("git")
        if git is None:
            self.skipTest("git not available")
        subprocess.run([git, "init", "-q"], cwd=self.tmp, check=True)
        subprocess.run([git, "config", "user.email", "test@example.com"], cwd=self.tmp, check=True)
        subprocess.run([git, "config", "user.name", "Test User"], cwd=self.tmp, check=True)
        target = self.tmp / "large.rs"
        target.write_text("fn line() {}\n" * 1050, encoding="utf-8")
        subprocess.run([git, "add", "large.rs"], cwd=self.tmp, check=True)
        subprocess.run([git, "commit", "-q", "-m", "initial"], cwd=self.tmp, check=True)

        target.write_text("fn line() {}\n" * 1125, encoding="utf-8")
        _, watch, ceiling, base = audit_size.scan(self.tmp, base="HEAD")
        self.assertIsNotNone(base)
        self.assertEqual(ceiling, [])
        self.assertEqual(len(watch), 1)
        self.assertEqual(watch[0].delta, 75)
        self.assertIn("+75 vs base; growth alert", audit_size.format_finding(watch[0]))


if __name__ == "__main__":
    unittest.main()
