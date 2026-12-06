# /// script
# requires-python = ">=3.10"
# dependencies = []
# ///
"""Render an Azcipher Homebrew formula from a release bundle's SHA256SUMS."""

import argparse
from pathlib import Path
import re
import sys


NUMBER = r"(?:0|[1-9][0-9]*)"
PRERELEASE_ID = rf"(?:{NUMBER}|[0-9A-Za-z-]*[A-Za-z-][0-9A-Za-z-]*)"
SEMVER = re.compile(
    rf"{NUMBER}\.{NUMBER}\.{NUMBER}(?:-{PRERELEASE_ID}(?:\.{PRERELEASE_ID})*)?"
    r"(?:\+[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?"
)


def checksums(path: Path) -> dict[str, str]:
    entries = {}
    for number, line in enumerate(path.read_text(encoding="ascii").splitlines(), 1):
        match = re.fullmatch(r"([0-9a-f]{64})  ([A-Za-z0-9._+-]+)", line)
        if not match:
            raise ValueError(f"{path}: invalid checksum record on line {number}")
        digest, filename = match.groups()
        if filename in entries:
            raise ValueError(f"{path}: duplicate checksum for {filename}")
        entries[filename] = digest
    return entries


def formula(version: str, repo: str, entries: dict[str, str]) -> str:
    homepage = f"https://github.com/{repo}"
    lines = [
        "class Azcipher < Formula",
        '  desc "Local Azure Key Vault data-plane emulator"',
        f'  homepage "{homepage}"',
        f'  version "{version}"',
        '  license "MIT OR Apache-2.0"',
    ]
    for os_name, platform in (("macos", "apple-darwin"), ("linux", "unknown-linux-gnu")):
        lines.extend(["", f"  on_{os_name} do"])
        for arch, cpu in (("arm", "aarch64"), ("intel", "x86_64")):
            archive = f"azcipher-{version}-{cpu}-{platform}.tar.gz"
            if archive not in entries:
                raise ValueError(f"missing checksum for {archive}")
            lines.extend([
                f"    on_{arch} do",
                f'      url "{homepage}/releases/download/v{version}/{archive}"',
                f'      sha256 "{entries[archive]}"',
                "    end",
            ])
        lines.append("  end")
    lines.extend([
        "",
        "  def install",
        '    bin.install "azcipher"',
        "  end",
        "",
        "  test do",
        '    assert_equal "azcipher #{version}", shell_output("#{bin}/azcipher --version").strip',
        '    system bin/"azcipher", "doctor"',
        '    system bin/"azcipher", "conformance", "export"',
        "  end",
        "end",
    ])
    return "\n".join(lines) + "\n"


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--version", required=True, help="release SemVer, with optional v prefix")
    parser.add_argument("--checksums", required=True, type=Path, help="release SHA256SUMS file")
    parser.add_argument("--repo", default="monk-eee/azcipher", help="GitHub owner/repo")
    parser.add_argument("--output", type=Path, help="write the formula here instead of stdout")
    args = parser.parse_args()
    version = args.version.removeprefix("v")
    if not SEMVER.fullmatch(version):
        parser.error("--version must be a SemVer release")
    if not re.fullmatch(r"[A-Za-z0-9-]+/[A-Za-z0-9_.-]+", args.repo) or args.repo.split("/")[1] in (".", ".."):
        parser.error("--repo must be a GitHub owner/repo")
    try:
        data = formula(version, args.repo, checksums(args.checksums)).encode("ascii")
        if args.output is None:
            sys.stdout.buffer.write(data)
        else:
            args.output.write_bytes(data)
    except (OSError, ValueError) as error:
        parser.error(str(error))


if __name__ == "__main__":
    main()
