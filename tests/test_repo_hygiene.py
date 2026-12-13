"""The repository's own files: no invisible character is stored raw.

A project about making hidden characters visible must not hide any in its sources. Test inputs and tables that
need a zero-width character, a bidi control, a blank letter or an odd space write it as an escape (`\\u200b`),
which also keeps code hosts from flagging the file for bidirectional text.
"""

from __future__ import annotations

import os
import unicodedata
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SKIPPED_DIRS = {".git", ".venv", "node_modules", "__pycache__", ".pytest_cache", ".hypothesis", ".ruff_cache",
                "memory_gate.egg-info", "build", "dist"}
SKIPPED_FILES = {"uv.lock"}
# Images are bytes, not text: the README's demo recording is the only one.
SKIPPED_SUFFIXES = (".pyc", ".gif", ".png")
# Letters, marks and symbols that are drawn as nothing (the same list as memory_gate/terminal.py).
BLANK = set("\u034f\u115f\u1160\u17b4\u17b5\u2800\u3164\uffa0\U00016fe4\U0001d159")


def raw_invisible(ch: str) -> bool:
    if ch in "\n\t":
        return False
    category = unicodedata.category(ch)
    return (category in ("Cc", "Cf", "Co", "Cn", "Zl", "Zp") or (category == "Zs" and ch != " ") or ch in BLANK
            or 0xFE00 <= ord(ch) <= 0xFE0F)


def repository_files():
    for dirpath, dirnames, filenames in os.walk(ROOT):
        dirnames[:] = [d for d in dirnames if d not in SKIPPED_DIRS]
        for name in filenames:
            if name not in SKIPPED_FILES and not name.endswith(SKIPPED_SUFFIXES):
                yield Path(dirpath) / name


def test_no_file_holds_a_raw_invisible_character():
    found = []
    for path in repository_files():
        try:
            text = path.read_bytes().decode("utf-8")
        except UnicodeDecodeError:
            found.append(f"{path.relative_to(ROOT)}: not UTF-8")
            continue
        for number, line in enumerate(text.split("\n"), start=1):
            codes = sorted({f"U+{ord(ch):04X}" for ch in line if raw_invisible(ch)})
            if codes:
                found.append(f"{path.relative_to(ROOT)}:{number}: {' '.join(codes)}")
    assert found == [], "write these as escapes: " + "; ".join(found[:20])


def test_no_file_has_windows_line_endings_or_misses_its_final_newline():
    found = []
    for path in repository_files():
        data = path.read_bytes()
        if b"\r\n" in data:
            found.append(f"{path.relative_to(ROOT)}: CRLF")
        elif data and not data.endswith(b"\n"):
            found.append(f"{path.relative_to(ROOT)}: no final newline")
    assert found == []
