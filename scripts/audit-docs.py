# /// script
# requires-python = ">=3.10"
# dependencies = []
# ///
"""Audit public docs, ADRs, API version policy, and Key Vault conformance manifests.

Adapted from Azuifer's ``scripts/audit-docs.py`` (monk-eee/azuifer, MIT OR Apache-2.0)
for Azcipher's Azure Key Vault domains (``secrets``, ``keys``, ``certificates``).

Checks, all offline and deterministic:

* every relative Markdown link (and Markdown anchor) in root, ``docs/``, and
  ``.github/`` Markdown files resolves, with exact letter case;
* code-formatted repository paths in non-spec Markdown files resolve;
* every ``docs/adr.d/NNNN-*.md`` record is linked from the ADR index, has a
  unique consecutive number with no gaps, and matches its index ``Status``;
* ``specs/versions.json`` and ``specs/conformance/*.json`` are valid, no
  operation is rated ``exact`` without live Azure evidence, and ledger counts
  agree with the manifests;
* numeric claims in ``README.md`` and ``docs/compatibility/azure-contracts.md``
  match the manifests, with no unnegated parity overclaims.
"""

from __future__ import annotations

import argparse
from dataclasses import dataclass
import json
import os
from pathlib import Path
import re
import sys
from urllib.parse import unquote

ROOT = Path(__file__).resolve().parents[1]
DOMAINS = ("secrets", "keys", "certificates")
VALID_STATES = frozenset({"unsupported", "known-difference", "compatible", "exact"})
FENCE_RE = re.compile(r"^\s*(```|~~~)")
CODE_SPAN_RE = re.compile(r"`[^`\n]*`")
INLINE_LINK_RE = re.compile(r"\]\(\s*(<[^>\n]+>|[^)\s]+)(?:\s+\"[^\"]*\")?\s*\)")
REFERENCE_LINK_RE = re.compile(r"^\s{0,3}\[[^\]\n]+\]:\s+(<[^>\n]+>|\S+)")
HEADING_RE = re.compile(r"^\s{0,3}(#{1,6})\s+(.*?)\s*#*\s*$")
EXTERNAL_RE = re.compile(r"^[a-zA-Z][a-zA-Z0-9+.-]*:")
CODE_PATH_RE = re.compile(
    r"`((?:src|crates|tests|scripts|docs|specs|packaging|fuzz|\.github)/[^`\s]*)`"
)
PLACEHOLDER_RE = re.compile(r"[*{<>$]")
ADR_FILE_RE = re.compile(r"^\d{4}-.+\.md$")
ADR_ROW_RE = re.compile(
    r"^\|\s*\[.*\]\((?P<target>[^)\s]+)\)\s*\|\s*(?P<status>.*?)\s*\|\s*$"
)
ADR_STATUS_RE = re.compile(r"^- \*\*Status:\*\*[ \t]*(?P<status>.*?)[ \t]*$", re.M)
ADR_STATUS_VALUE_RE = re.compile(
    r"^(?:Proposed|Accepted|Rejected|Deprecated|Superseded by ADR-\d{4})$"
)
ADR_SUPERSEDED_RE = re.compile(r"^Superseded by ADR-(?P<number>\d{4})$")
OVERCLAIM_RE = re.compile(
    r"\b(?:exact|full|100%|complete)\s+(?:wire\s+)?(?:parity|compatibility)\b", re.I
)
NEGATION_RE = re.compile(
    r"\b(?:no|not|never|without|until|does not|do not|cannot)\b", re.I
)
EXEMPT_CODE_PATH_FILES = frozenset(
    {
        "docs/specs/azcipher.md",
        "docs/releases.md",
        "docs/compatibility/azure-contracts.md",
    }
)


def read_text(path: Path) -> str:
    return path.read_text(encoding="utf-8")


def markdown_files(root: Path) -> list[Path]:
    files = set(root.glob("*.md"))
    for folder in ("docs", ".github"):
        folder_path = root / folder
        if folder_path.is_dir():
            files.update(folder_path.glob("**/*.md"))
    return sorted(files)


def prose_lines(text: str) -> list[tuple[int, str]]:
    """Return ``(line number, line)`` pairs outside fenced code blocks."""
    lines: list[tuple[int, str]] = []
    fence = ""
    for number, line in enumerate(text.splitlines(), start=1):
        match = FENCE_RE.match(line)
        if match:
            marker = match.group(1)
            if not fence:
                fence = marker
            elif fence == marker:
                fence = ""
            continue
        if not fence:
            lines.append((number, line))
    return lines


def slugify(heading: str) -> str:
    text = re.sub(r"!?\[([^\]]*)\]\([^)]*\)", r"\1", heading)
    text = re.sub(r"[`*_~]", "", text).strip().lower()
    text = re.sub(r"[^\w\- ]", "", text)
    return text.replace(" ", "-")


def anchors(text: str) -> set[str]:
    seen: dict[str, int] = {}
    found: set[str] = set()
    for _, line in prose_lines(text):
        match = HEADING_RE.match(line)
        if not match:
            continue
        slug = slugify(match.group(2))
        count = seen.get(slug, 0)
        seen[slug] = count + 1
        found.add(slug if count == 0 else f"{slug}-{count}")
    return found


def link_targets(text: str) -> list[tuple[int, str]]:
    targets: list[tuple[int, str]] = []
    for number, line in prose_lines(text):
        stripped = CODE_SPAN_RE.sub("", line)
        found = [m.group(1) for m in INLINE_LINK_RE.finditer(stripped)]
        reference = REFERENCE_LINK_RE.match(stripped)
        if reference:
            found.append(reference.group(1))
        for target in found:
            targets.append((number, target.strip("<>")))
    return targets


def exists_exact(root: Path, path: Path) -> bool:
    """Return whether ``path`` exists under ``root`` with exact letter case."""
    try:
        relative = path.relative_to(root)
    except ValueError:
        return False
    current = root
    for part in relative.parts:
        if part in ("", "."):
            continue
        if not current.is_dir() or part not in {child.name for child in current.iterdir()}:
            return False
        current = current / part
    return True


def check_links(root: Path) -> list[str]:
    errors: list[str] = []
    anchor_cache: dict[Path, set[str]] = {}
    for source in markdown_files(root):
        label = source.relative_to(root).as_posix()
        for number, target in link_targets(read_text(source)):
            if not target or EXTERNAL_RE.match(target) or target.startswith("//"):
                continue
            raw_path, _, fragment = target.partition("#")
            base = root if raw_path.startswith("/") else source.parent
            normalized = (
                Path(os.path.normpath(base / unquote(raw_path).lstrip("/")))
                if raw_path
                else source
            )
            if raw_path and not exists_exact(root, normalized):
                errors.append(f"{label}:{number}: broken link {target}")
                continue
            if fragment and normalized.suffix == ".md" and normalized.is_file():
                if normalized not in anchor_cache:
                    anchor_cache[normalized] = anchors(read_text(normalized))
                if unquote(fragment).lower() not in anchor_cache[normalized]:
                    errors.append(f"{label}:{number}: missing anchor {target}")
    return errors


def check_code_paths(root: Path) -> list[str]:
    """Report code-formatted repository paths that do not exist."""
    errors: list[str] = []
    for source in markdown_files(root):
        label = source.relative_to(root).as_posix()
        if label in EXEMPT_CODE_PATH_FILES:
            continue
        for line_number, line in prose_lines(read_text(source)):
            for span in CODE_PATH_RE.findall(line):
                path = span.split("::")[0].split("#")[0]
                if PLACEHOLDER_RE.search(path):
                    continue
                if not exists_exact(root, root / path.rstrip("/")):
                    errors.append(f"{label}:{line_number}: `{span}` does not exist")
    return errors


def check_adr_numbers(records: list[Path]) -> list[str]:
    by_number: dict[int, list[str]] = {}
    for record in records:
        by_number.setdefault(int(record.name[:4]), []).append(record.name)
    errors = [
        f"docs/adr.d: ADR number {num:04d} is used by {', '.join(names)}"
        for num, names in sorted(by_number.items())
        if len(names) > 1
    ]
    if by_number:
        errors += [
            f"docs/adr.d: ADR number {num:04d} is missing"
            for num in range(1, max(by_number))
            if num not in by_number
        ]
    return errors


def check_adr_index(root: Path) -> list[str]:
    folder = root / "docs" / "adr.d"
    index = folder / "README.md"
    if not index.is_file():
        return ["docs/adr.d/README.md: ADR index is missing"]
    index_text = read_text(index)
    linked = {
        Path(unquote(target.partition("#")[0])).name
        for _, target in link_targets(index_text)
        if not EXTERNAL_RE.match(target)
    }
    records = [r for r in sorted(folder.glob("*.md")) if ADR_FILE_RE.match(r.name)]
    errors = [
        f"docs/adr.d/README.md: {record.name} is not indexed"
        for record in records
        if record.name not in linked
    ]
    errors += check_adr_numbers(records)
    index_status = {
        Path(unquote(match["target"])).name: match["status"]
        for line in index_text.splitlines()
        if (match := ADR_ROW_RE.match(line))
    }
    numbers = {record.name[:4] for record in records}
    for record in records:
        if record.name not in linked:
            continue
        label = f"docs/adr.d/{record.name}"
        status = ADR_STATUS_RE.search(read_text(record))
        row = index_status.get(record.name)
        if status is None:
            errors.append(f"{label}: missing a '- **Status:**' line")
            continue
        value = status["status"]
        if not ADR_STATUS_VALUE_RE.match(value):
            errors.append(f"{label}: unknown status '{value}'")
        elif (target := ADR_SUPERSEDED_RE.match(value)) and target["number"] not in numbers:
            errors.append(f"{label}: superseding ADR-{target['number']} does not exist")
        if row is None:
            errors.append(f"docs/adr.d/README.md: {record.name} has no status column")
        elif row != value:
            errors.append(
                f"docs/adr.d/README.md: {record.name} is '{row}' in the index "
                f"but '{value}' in the record"
            )
    return errors


def check_versions(root: Path) -> list[str]:
    path = root / "specs" / "versions.json"
    if not path.is_file():
        return ["specs/versions.json: missing API version policy"]
    try:
        data = json.loads(read_text(path))
        if type(data.get("schema_version")) is not int or data["schema_version"] != 1:
            return ["specs/versions.json: schema_version must be 1"]
        target = data["target"]
        accepted = data["accepted"]
        domains = data["domains"]
        if not isinstance(target, str) or not isinstance(accepted, list) or target not in accepted:
            return ["specs/versions.json: target must appear in accepted"]
        for domain in DOMAINS:
            if domain not in domains:
                return [f"specs/versions.json: missing domain '{domain}'"]
    except (OSError, KeyError, TypeError, ValueError) as exc:
        return [f"specs/versions.json: unreadable ({exc})"]
    return []


@dataclass(frozen=True)
class Facts:
    operations: dict[str, int]
    implemented: dict[str, int]
    states: dict[str, dict[str, int]]
    cassettes: dict[str, int]
    matched: dict[str, int]
    planned: dict[str, int]
    wire_discrepancies: int
    ledger_entries: int | None

    @property
    def total_operations(self) -> int:
        return sum(self.operations.values())

    @property
    def total_implemented(self) -> int:
        return sum(self.implemented.values())

    @property
    def total_cassettes(self) -> int:
        return sum(self.cassettes.values())

    @property
    def total_matched(self) -> int:
        return sum(self.matched.values())

    @property
    def total_planned(self) -> int:
        return sum(self.planned.values())


def load_facts(root: Path) -> tuple[Facts | None, list[str]]:
    errors: list[str] = []
    operations_map: dict[str, int] = {}
    implemented_map: dict[str, int] = {}
    states_map: dict[str, dict[str, int]] = {}
    cassettes_map: dict[str, int] = {}
    matched_map: dict[str, int] = {}
    planned_map: dict[str, int] = {}
    wire = 0
    for domain in DOMAINS:
        path = root / "specs" / "conformance" / f"{domain}.json"
        try:
            manifest = json.loads(read_text(path))
            if manifest.get("service") != domain:
                errors.append(f"specs/conformance/{domain}.json: service field must equal '{domain}'")
            operations = manifest["operations"]
            evidence = manifest["live_azure_evidence"]
            states: dict[str, int] = {}
            seen_names: set[str] = set()
            for op in operations:
                name = op["name"]
                state = op["state"]
                if state not in VALID_STATES:
                    errors.append(
                        f"specs/conformance/{domain}.json: invalid state '{state}' on '{name}'"
                    )
                if name in seen_names:
                    errors.append(f"specs/conformance/{domain}.json: duplicate operation '{name}'")
                seen_names.add(name)
                states[state] = states.get(state, 0) + 1
            operations_map[domain] = len(operations)
            implemented_map[domain] = len(operations) - states.get("unsupported", 0)
            states_map[domain] = states
            cassettes_map[domain] = int(evidence["cassettes"])
            matched_map[domain] = int(evidence["matched_exchanges"])
            planned_map[domain] = int(evidence["target_exchanges"])
            wire += int(evidence["wire_discrepancies"])
        except (OSError, KeyError, TypeError, ValueError) as exc:
            errors.append(f"specs/conformance/{domain}.json: unreadable manifest ({exc})")
    if errors:
        return None, errors
    ledger_entries: int | None = None
    ledger = root / "docs" / "compatibility" / "wire-discrepancies.json"
    try:
        ledger_entries = len(json.loads(read_text(ledger))["entries"])
    except (OSError, KeyError, TypeError, ValueError) as exc:
        errors.append(f"docs/compatibility/wire-discrepancies.json: unreadable ledger ({exc})")
    return (
        Facts(
            operations=operations_map,
            implemented=implemented_map,
            states=states_map,
            cassettes=cassettes_map,
            matched=matched_map,
            planned=planned_map,
            wire_discrepancies=wire,
            ledger_entries=ledger_entries,
        ),
        errors,
    )


def check_manifest_states(facts: Facts) -> list[str]:
    errors: list[str] = []
    for domain, states in facts.states.items():
        exact_count = states.get("exact", 0)
        if exact_count and facts.cassettes[domain] == 0:
            errors.append(
                f"specs/conformance/{domain}.json: {exact_count} operation(s) rated exact "
                "without live Azure cassette evidence"
            )
    return errors


def check_ledger(facts: Facts) -> list[str]:
    if facts.ledger_entries is None or facts.ledger_entries == facts.wire_discrepancies:
        return []
    return [
        "docs/compatibility/wire-discrepancies.json: "
        f"{facts.ledger_entries} entries but the manifests count {facts.wire_discrepancies}"
    ]


@dataclass(frozen=True)
class Claim:
    path: str
    pattern: str
    expected: tuple[int, ...]
    note: str


def parse_int(text: str) -> int:
    return int(text.replace(",", ""))


def claims(facts: Facts) -> list[Claim]:
    expected = (
        facts.total_implemented,
        facts.total_operations,
        facts.total_cassettes,
        facts.total_matched,
        facts.wire_discrepancies,
    )
    pattern = (
        r"\*\*(\d+) of (\d+) recognized operations implemented\*\*, "
        r"\*\*(\d+) reviewed Azure cassettes\*\*, "
        r"\*\*(\d+) matched exchanges\*\*, and "
        r"\*\*(\d+) pinned wire discrepancies\*\*"
    )
    return [
        Claim("README.md", pattern, expected, "conformance summary counts"),
        Claim(
            "docs/compatibility/azure-contracts.md",
            pattern,
            expected,
            "conformance summary counts",
        ),
    ]


def check_claims(root: Path, facts: Facts) -> list[str]:
    errors: list[str] = []
    texts: dict[str, str] = {}
    for claim in claims(facts):
        if claim.path not in texts:
            path = root / claim.path
            texts[claim.path] = read_text(path) if path.is_file() else ""
        match = re.search(claim.pattern, texts[claim.path])
        if not match:
            errors.append(
                f"{claim.path}: no longer states {claim.note}; "
                "update scripts/audit-docs.py or restore the claim"
            )
            continue
        actual = tuple(parse_int(group) for group in match.groups())
        if actual != claim.expected:
            errors.append(
                f"{claim.path}: states {actual} for {claim.note} "
                f"but manifests record {claim.expected}"
            )
    return errors


def check_overclaims(root: Path) -> list[str]:
    errors: list[str] = []
    for source in markdown_files(root):
        label = source.relative_to(root).as_posix()
        for line_number, line in prose_lines(read_text(source)):
            stripped = CODE_SPAN_RE.sub("", line)
            if OVERCLAIM_RE.search(stripped) and not NEGATION_RE.search(stripped):
                errors.append(f"{label}:{line_number}: unnegated parity overclaim: {line.strip()}")
    return errors


def audit(root: Path) -> tuple[Facts | None, list[str]]:
    errors: list[str] = []
    errors += check_links(root)
    errors += check_code_paths(root)
    errors += check_adr_index(root)
    errors += check_versions(root)
    facts, fact_errors = load_facts(root)
    errors += fact_errors
    if facts is not None:
        errors += check_manifest_states(facts)
        errors += check_ledger(facts)
        errors += check_claims(root, facts)
    errors += check_overclaims(root)
    return facts, errors


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=ROOT, help="Repository root to audit")
    args = parser.parse_args(argv)
    facts, errors = audit(args.root.resolve())
    if errors:
        for err in errors:
            print(f"ERROR: {err}", file=sys.stderr)
        print(f"audit-docs: {len(errors)} error(s)", file=sys.stderr)
        return 1
    assert facts is not None
    print(
        f"audit-docs: OK ({facts.total_implemented}/{facts.total_operations} operations implemented, "
        f"{facts.total_cassettes} cassettes, {facts.total_matched} matched exchanges, "
        f"{facts.wire_discrepancies} wire discrepancies)"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
