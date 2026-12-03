# /// script
# requires-python = ">=3.10"
# dependencies = []
# ///
"""Gate 4 source-size audit: 1,000-1,999 informational watch band, >=2,000 hard ceiling.

Reports growth in already-large files when compared against a Git base ref
(``--base`` or ``AUDIT_BASE``). In snapshot mode (outside Git or without a
resolvable base ref), checks current file sizes and explicitly notes that
large-file growth was not evaluated.
"""

from __future__ import annotations

import argparse
from dataclasses import dataclass
import os
from pathlib import Path
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
WATCH_MIN = 1000
HARD_CEILING = 2000
SOURCE_EXTENSIONS = frozenset({".rs", ".py"})
IGNORED_DIRS = frozenset(
    {".git", ".venv", "target", "dist", "__pycache__", "node_modules", "__fuzz__"}
)
ZERO_SHA = "0" * 40


@dataclass(frozen=True)
class FileFinding:
    rel_path: str
    lines: int
    base_lines: int | None

    @property
    def delta(self) -> int | None:
        return None if self.base_lines is None else self.lines - self.base_lines


def iter_source_files(root: Path) -> list[Path]:
    files: list[Path] = []
    for current, dirs, filenames in os.walk(root):
        dirs[:] = sorted(d for d in dirs if d not in IGNORED_DIRS)
        for name in sorted(filenames):
            path = Path(current) / name
            if path.suffix in SOURCE_EXTENSIONS:
                files.append(path)
    return files


def count_lines(path: Path) -> int:
    with path.open("r", encoding="utf-8", errors="replace") as handle:
        return sum(1 for _ in handle)


def resolve_git_base(root: Path, base: str | None) -> str | None:
    if not base or base == ZERO_SHA:
        return None
    if not (root / ".git").exists():
        return None
    result = subprocess.run(
        ["git", "-C", str(root), "rev-parse", "--verify", "--quiet", f"{base}^{{commit}}"],
        capture_output=True,
        text=True,
        check=False,
    )
    if result.returncode != 0:
        return None
    return result.stdout.strip()


def base_line_count(root: Path, base_commit: str, rel_path: str) -> int | None:
    result = subprocess.run(
        ["git", "-C", str(root), "show", f"{base_commit}:{rel_path}"],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=False,
    )
    if result.returncode != 0:
        return None
    return len(result.stdout.splitlines())


def scan(
    root: Path,
    base: str | None = None,
    watch_min: int = WATCH_MIN,
    hard_ceiling: int = HARD_CEILING,
) -> tuple[int, list[FileFinding], list[FileFinding], str | None]:
    resolved_base = resolve_git_base(root, base)
    watch: list[FileFinding] = []
    ceiling: list[FileFinding] = []
    files = iter_source_files(root)
    for path in files:
        lines = count_lines(path)
        if lines < watch_min:
            continue
        rel_path = path.relative_to(root).as_posix()
        prev = base_line_count(root, resolved_base, rel_path) if resolved_base else None
        finding = FileFinding(rel_path=rel_path, lines=lines, base_lines=prev)
        if lines >= hard_ceiling:
            ceiling.append(finding)
        else:
            watch.append(finding)
    return len(files), watch, ceiling, resolved_base


def format_finding(finding: FileFinding) -> str:
    if finding.delta is None:
        return f"{finding.rel_path}: {finding.lines} lines"
    if finding.delta > 0:
        return f"{finding.rel_path}: {finding.lines} lines (+{finding.delta} vs base; growth alert)"
    if finding.delta < 0:
        return f"{finding.rel_path}: {finding.lines} lines ({finding.delta} vs base)"
    return f"{finding.rel_path}: {finding.lines} lines (unchanged vs base)"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=ROOT, help="Repository root to scan")
    parser.add_argument(
        "--base",
        default=os.environ.get("AUDIT_BASE", ""),
        help="Optional Git base ref/commit for large-file growth alerts",
    )
    args = parser.parse_args(argv)
    total_files, watch, ceiling, resolved_base = scan(args.root.resolve(), args.base or None)
    mode = (
        f"diff mode against {resolved_base[:12]}"
        if resolved_base
        else "snapshot mode (large-file growth against base ref not evaluated)"
    )
    for item in watch:
        print(f"WATCH ({WATCH_MIN}-{HARD_CEILING - 1}): {format_finding(item)}")
    for item in ceiling:
        print(f"ERROR (>={HARD_CEILING}): {format_finding(item)}", file=sys.stderr)
    if ceiling:
        print(
            f"audit-file-size: FAILED ({len(ceiling)} file(s) >= {HARD_CEILING} lines, "
            f"{len(watch)} in watch band, {total_files} source file(s) scanned; {mode})",
            file=sys.stderr,
        )
        return 1
    print(
        f"audit-file-size: OK ({total_files} source file(s) scanned, "
        f"{len(watch)} in watch band, 0 >= {HARD_CEILING} lines; {mode})"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
