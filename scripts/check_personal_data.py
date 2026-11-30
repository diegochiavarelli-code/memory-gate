"""Scan the repository for personal data and report offending lines.

Built-in generic patterns plus an optional external denylist (a file named by
the MEMORY_GATE_DENYLIST environment variable, one case-insensitive regex per
line, "#" comments allowed). The denylist content is never printed: only the
pattern index and the first 60 characters of the offending line.

Exit code 0 if clean, 1 if anything is found.
"""

from __future__ import annotations

import argparse
import os
import re
import sys
from pathlib import Path

EXCLUDED_DIRS = {".git", ".venv", "node_modules", "__pycache__", ".pytest_cache", ".hypothesis"}
EXCLUDED_FILES = {"uv.lock", "LICENSE", "NOTICE"}

ALLOWED_EMAIL_DOMAINS = {
    "example.com",
    "example.org",
    "example.test",
    "users.noreply.github.com",
}
# Top-level domains reserved by RFC 2606 / RFC 6761: an address under them can never reach a real person.
RESERVED_TLDS = {"invalid", "test", "example"}

EMAIL_RE = re.compile(r"[A-Za-z0-9._%+-]+@([A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+)")
USER_PATH_RE = re.compile(r"/(?:Users|home)/([A-Za-z0-9._-]+)/")


def generic_findings(line: str) -> list[str]:
    found: list[str] = []
    for m in EMAIL_RE.finditer(line):
        domain = m.group(1).lower()
        if domain not in ALLOWED_EMAIL_DOMAINS and domain.rsplit(".", 1)[-1] not in RESERVED_TLDS:
            found.append("email")
            break
    for m in USER_PATH_RE.finditer(line):
        if m.group(1) != "app":
            found.append("user-path")
            break
    return found


def load_denylist() -> list[re.Pattern[str]]:
    path = os.environ.get("MEMORY_GATE_DENYLIST")
    if not path:
        return []
    patterns: list[re.Pattern[str]] = []
    for raw in Path(path).read_text(encoding="utf-8").splitlines():
        raw = raw.strip()
        if raw and not raw.startswith("#"):
            patterns.append(re.compile(raw, re.IGNORECASE))
    return patterns


def iter_files(root: Path):
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in EXCLUDED_DIRS]
        for name in filenames:
            if name in EXCLUDED_FILES:
                continue
            yield Path(dirpath) / name


def read_text(path: Path) -> str | None:
    try:
        data = path.read_bytes()
    except OSError:
        return None
    if b"\x00" in data:
        return None
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        return None


def scan(root: Path, denylist: list[re.Pattern[str]]) -> list[str]:
    results: list[str] = []
    for path in iter_files(root):
        text = read_text(path)
        if text is None:
            continue
        rel = path.relative_to(root)
        for lineno, line in enumerate(text.splitlines(), start=1):
            labels = generic_findings(line)
            labels += [f"denylist[{i}]" for i, p in enumerate(denylist) if p.search(line)]
            for label in labels:
                results.append(f"{rel}:{lineno}: {label}: {line.strip()[:60]}")
    return results


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--quiet", action="store_true", help="print only the count")
    parser.add_argument("--root", type=Path, default=Path(__file__).resolve().parent.parent)
    args = parser.parse_args(argv)

    findings = scan(args.root, load_denylist())
    if args.quiet:
        print(len(findings))
    else:
        for item in findings:
            print(item)
        if findings:
            print(f"{len(findings)} finding(s)", file=sys.stderr)
    return 1 if findings else 0


if __name__ == "__main__":
    sys.exit(main())
