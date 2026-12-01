#!/usr/bin/env python3
"""vault_lint.py: a read-only linter for a vault of Markdown notes shared through Memory Gate.

    python vault_lint.py --vault DIR [--config lint.toml] [--format text|json] [--today YYYY-MM-DD]
    python vault_lint.py --list-checks

One file, standard library only (Python 3.11+), no dependency on the memory_gate package: copy it next to the
vault. It never writes, never follows a symbolic link and never opens anything that is not a regular file.

What it checks is the table in kit/VAULT_SCHEMA.md ("What the linter checks"); the same list is CHECKS below,
and a test keeps the two identical. Every check has a stable id, and `disable = ["LK003"]` in the configuration
switches one off.

Privacy: a finding under one of the configured `reserved_prefixes` is never printed. Only the number of such
findings per check is, so the output can be pasted into a chat or a ticket.

Exit codes: 0 no findings, 1 findings, 2 usage or configuration error.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import stat
import sys
import tomllib
import unicodedata
import urllib.parse
from collections import Counter
from dataclasses import dataclass, field
from datetime import date, timedelta

CHECKS: dict[str, str] = {
    "FM001": "the note has no frontmatter block",
    "FM002": "the frontmatter is not valid: block not closed, a line that is not `key: value`, a duplicate key",
    "FM003": "`type` is missing or is not one of the configured note types",
    "FM004": "`created`, `updated` or `last_verified` is not a date, is in the future, or `updated` is before `created`",
    "FM005": "`author: assistant` without a `source`",
    "FM006": "`author` is not `human` or `assistant`, or `confidence` is not `low`, `medium` or `high`",
    "LK001": "a wikilink `[[...]]` points to a note or file that does not exist",
    "LK002": "a relative Markdown link points to a file that does not exist, or outside the vault",
    "LK003": "orphan: no other note links to this one (hub notes and exempt folders excluded)",
    "ST001": "`last_verified` is older than `stale_days`",
    "MG001": "a Memory Gate block is not balanced: an opening marker without its closing marker, or the reverse",
    "MG002": "a Memory Gate marker has an id that is not a number",
    "MG003": "Memory Gate blocks are nested, or one id appears twice in the note",
    "MG004": "a Memory Gate marker or block is not in the documented format",
    "MG005": "a look-alike spelling of the Memory Gate marker (suspicious)",
    "HY001": "invisible or control characters in the note (counted)",
    "HY002": "the file looks like a credential, or the note contains one",
    "HY003": "the note is not UTF-8 text",
    "HY004": "the note is larger than `max_note_bytes`",
    "HY005": "a symbolic link inside the vault",
    "QR001": "a quarantine batch has been `approved: pending` for more than `quarantine_days`",
    "QR002": "a quarantine batch has no valid manifest, or a note sits in the quarantine folder outside a batch",
    "IO001": "a folder or file could not be read",
}

MARKER = "memory-gate:proposal="  # the writer's block marker, see memory_gate/writer.py (block format version 1)
_OPENING = re.compile(r"^<!-- memory-gate:proposal=(.*) -->$")
_CLOSING = re.compile(r"^<!-- /memory-gate:proposal=(.*) -->$")
_HEADER = re.compile(r"^## Added via Memory Gate \([0-9]{4}-[0-9]{2}-[0-9]{2} UTC, proposal ([0-9]+), from .+\)$")
MANIFEST = "_manifest.md"
APPROVED = ("pending", "yes", "no")
AUTHORS = ("human", "assistant")
CONFIDENCE = ("low", "medium", "high")
DATE_FIELDS = ("created", "updated", "last_verified")

_KEY_LINE = re.compile(r"^([A-Za-z_][A-Za-z0-9_-]*):(?:[ \t]+(.*))?$")
_DATE = re.compile(r"^([0-9]{4}-[0-9]{2}-[0-9]{2})"
                   r"(?:[T ][0-9]{2}:[0-9]{2}(?::[0-9]{2}(?:\.[0-9]+)?)?(?:Z|[+-][0-9]{2}:?[0-9]{2})?)?$")
_WIKILINK = re.compile(r"!?\[\[([^\[\]\n]+?)\]\]")
_MD_LINK = re.compile(r"""!?\[[^\]\n]*\]\(\s*(<[^>\n]+>|[^)\s]+)(?:\s+["'][^"'\n]*["'])?\s*\)""")
_SCHEME = re.compile(r"^[A-Za-z][A-Za-z0-9+.-]*:")
_INLINE_CODE = re.compile(r"`[^`\n]*`")
_WHITESPACE = re.compile(r"\s+")
_ESCAPE_SEQUENCE = re.compile(r"(?:\x1b\[|\x9b)[0-?]*[ -/]*[@-~]|(?:\x1b\]|\x9d)[^\x07\x1b\x9c]*(?:\x07|\x1b\\|\x9c)?"
                              r"|\x1b[ -/]*[0-~]")
# Look-alikes of the marker's own characters that Unicode normalisation leaves alone (dashes, Cyrillic, Greek and
# Armenian letters drawn like a letter of the marker as a small letter or as a capital, colon and equals
# look-alikes, blank letters). The letters are those of memory_gate.validation._MARKER_FOLD for the marker (the
# table is applied after case folding, so a capital reaches it through its small form). Not a general
# confusables table.
_FOLD = str.maketrans({
    **dict.fromkeys("‐‑‒–—―⁃−⸺⸻﹘﹣－", "-"),
    **dict.fromkeys("аɑα", "a"), **dict.fromkeys("еєҽε", "e"), **dict.fromkeys("ɡԍ", "g"),
    **dict.fromkeys("ӏιіɩ", "l"), **dict.fromkeys("мӎμϻ", "m"),
    **dict.fromkeys("оοօ", "o"), **dict.fromkeys("рҏρ", "p"), "г": "r", "ѕ": "s", **dict.fromkeys("тҭτ", "t"),
    **dict.fromkeys("уүұυγ", "y"), **dict.fromkeys("։׃∶꞉", ":"),
    **dict.fromkeys("═꞊゠", "="), **dict.fromkeys("\u115f\u1160\u3164\uffa0\u2800", None),
})
# Upright strokes that are drawn like the "l" of "proposal" in many fonts: a capital "I" (an "i" once case is
# folded), a digit one, a bar, a dotless i. The marker has an "l" and no "i", so for the marker each of them reads
# as "l" (memory_gate.validation._MARKER_STROKES is the same table).
_STROKES = str.maketrans({"i": "l", "1": "l", "|": "l", "\u0131": "l"})
# (kind, pattern): high-confidence formats only. The kind is reported, the matched text never is.
_CREDENTIALS = (
    ("private key", re.compile(r"-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY(?: BLOCK)?-----")),
    ("AWS access key", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("GitHub token", re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{40,})")),
    ("Slack token", re.compile(r"\bxox[abposr]-[A-Za-z0-9-]{20,}")),
    ("Google API key", re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b")),
    ("API key", re.compile(r"\bsk-(?:proj-|ant-)?[A-Za-z0-9_-]{32,}")),
)
_CREDENTIAL_NAMES = ("*.pem", "*.key", "*.p12", "*.pfx", "id_rsa", "id_ed25519", "id_ecdsa", "id_dsa",
                     "credentials.json")


class UsageError(Exception):
    """A problem with the arguments or the configuration: exit code 2."""


# ------------------------------------------------------------------------------------------------ configuration


@dataclass(frozen=True)
class Config:
    types: tuple[str, ...] = ("note", "person", "project", "decision", "meeting", "reference", "journal", "index")
    stale_days: int = 180
    quarantine_prefixes: tuple[str, ...] = ("_inbox/",)
    quarantine_days: int = 14
    hub_names: tuple[str, ...] = ("index", "readme", "home", "_hub", "vault_schema", "memory_policy")
    hub_types: tuple[str, ...] = ("index",)
    orphan_exempt_prefixes: tuple[str, ...] = ()
    exclude_prefixes: tuple[str, ...] = ()
    reserved_prefixes: tuple[str, ...] = ()
    max_note_bytes: int = 1_048_576
    disable: tuple[str, ...] = ()


_LISTS = ("types", "quarantine_prefixes", "hub_names", "hub_types", "orphan_exempt_prefixes", "exclude_prefixes",
          "reserved_prefixes", "disable")
_NUMBERS = ("stale_days", "quarantine_days", "max_note_bytes")


def fold(text: str) -> str:
    """Comparison form of a path or name: NFC and case-folded, as the vault's file system and editor often do."""
    return unicodedata.normalize("NFC", text).casefold()


def parse_config(data: dict) -> Config:
    values: dict = {}
    for key, value in data.items():
        if key in _LISTS:
            if not isinstance(value, list) or not all(isinstance(v, str) and v for v in value):
                raise UsageError(f"configuration: {key} must be a list of non-empty strings")
            values[key] = tuple(value)
        elif key in _NUMBERS:
            if not isinstance(value, int) or isinstance(value, bool) or value < 1:
                raise UsageError(f"configuration: {key} must be a positive whole number")
            values[key] = value
        else:
            raise UsageError(f"configuration: unknown key {show(str(key))!r}")
    for key in ("quarantine_prefixes", "orphan_exempt_prefixes", "exclude_prefixes", "reserved_prefixes"):
        for prefix in values.get(key, ()):
            if prefix.startswith("/") or "\\" in prefix or not prefix.endswith("/"):
                raise UsageError(f"configuration: {key}: a prefix is relative to the vault root, uses '/' and ends "
                                 "with '/'")
    unknown = [c for c in values.get("disable", ()) if c not in CHECKS]
    if unknown:
        raise UsageError(f"configuration: disable names unknown check(s): {', '.join(show(c) for c in unknown)}")
    return Config(**values)


def load_config(path: str | None) -> Config:
    if path is None:
        return Config()
    try:
        with open(path, "rb") as fh:
            return parse_config(tomllib.load(fh))
    except OSError:
        raise UsageError("the configuration file cannot be read") from None
    except tomllib.TOMLDecodeError as exc:
        raise UsageError(f"the configuration file is not valid TOML ({exc})") from None


# ------------------------------------------------------------------------------------------------------- output


def show(text: str, limit: int = 160) -> str:
    """Text made safe for one line of a terminal: control, format, private-use and unassigned characters, line
    separators and lone surrogates become visible escapes."""
    out = []
    for ch in text[:limit]:
        code = ord(ch)
        if unicodedata.category(ch) in ("Cc", "Cf", "Cs", "Co", "Cn", "Zl", "Zp") or 0xFE00 <= code <= 0xFE0F:
            out.append(f"\\x{code:02x}" if code <= 0xFF else (f"\\u{code:04x}" if code <= 0xFFFF else f"\\U{code:08x}"))
        else:
            out.append(ch)
    return "".join(out) + ("..." if len(text) > limit else "")


@dataclass(frozen=True)
class Finding:
    check: str
    path: str  # relative to the vault root; "" for the vault as a whole
    line: int  # 0 when the finding is not about one line
    message: str
    count: int = 1


@dataclass
class Report:
    notes: int = 0
    findings: list[Finding] = field(default_factory=list)
    reserved: Counter = field(default_factory=Counter)  # check id -> findings withheld under a reserved prefix

    @property
    def total(self) -> int:
        return len(self.findings) + sum(self.reserved.values())

    def as_text(self) -> str:
        lines = []
        for f in self.findings:
            where = show(f.path) + (f":{f.line}" if f.line else "") if f.path else "(vault)"
            lines.append(f"{f.check} {where}: {f.message}")
        if self.reserved:
            withheld = ", ".join(f"{check} x{n}" for check, n in sorted(self.reserved.items()))
            lines.append(f"reserved areas (names withheld): {withheld}")
        lines.append(f"vault-lint: {self.total} finding(s), {self.notes} note(s) checked")
        return "\n".join(lines)

    def as_json(self) -> str:
        return json.dumps({
            "notes": self.notes,
            "total": self.total,
            "findings": [{"check": f.check, "path": f.path, "line": f.line, "message": f.message, "count": f.count}
                         for f in self.findings],
            "reserved": dict(sorted(self.reserved.items())),
        }, indent=2, ensure_ascii=True)


# -------------------------------------------------------------------------------------------------- frontmatter


def _unquote(value: str) -> str:
    value = value.strip()
    if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
        return value[1:-1]
    return value


def parse_frontmatter(lines: list[str]) -> tuple[dict[str, str | list[str]] | None, list[tuple[int, str]], int]:
    """(fields, errors, number of lines of the block). fields is None when the note has no frontmatter. A small
    line parser, not YAML: `key: value`, `key: [a, b]`, `key:` followed by `- item` lines, block text after `|` or
    `>`, comments. Anything else is reported, because a file that only a full YAML parser understands is one the
    sync (which reads `title:` with a line parser too) may read differently."""
    if not lines or lines[0].lstrip("\ufeff").strip() != "---":
        return None, [], 0
    end = next((i for i in range(1, len(lines)) if lines[i].strip() in ("---", "...")), None)
    if end is None:
        return {}, [(1, "the frontmatter block is not closed")], len(lines)
    fields: dict[str, str | list[str]] = {}
    errors: list[tuple[int, str]] = []
    key: str | None = None
    for number, line in enumerate(lines[1:end], start=2):
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        m = _KEY_LINE.match(line)
        if m:
            key, value = m.group(1), (m.group(2) or "").strip()
            if key in fields:
                errors.append((number, f"duplicate key `{key}`"))
            if value.startswith("[") and value.endswith("]"):
                fields[key] = [_unquote(v) for v in value[1:-1].split(",") if v.strip()]
            elif value == "":
                fields[key] = []
            else:
                fields[key] = "" if value in ("|", ">", "|-", ">-", "|+", ">+") else _unquote(value)
        elif key is not None and line[:1] in " \t-":
            item = re.match(r"^\s*-\s+(.*)$", line)
            current = fields[key]
            if item and isinstance(current, list):
                current.append(_unquote(item.group(1)))
            elif isinstance(current, str):
                fields[key] = (current + " " + line.strip()).strip()
            elif not current:
                fields[key] = line.strip()
            else:
                errors.append((number, "a line that is neither `key: value` nor a list item"))
        else:
            errors.append((number, "a line that is not `key: value`"))
    return fields, errors, end + 1


def parse_date(value: object) -> date | None:
    if not isinstance(value, str):
        return None
    m = _DATE.match(value.strip())
    if not m:
        return None
    try:
        return date.fromisoformat(m.group(1))
    except ValueError:
        return None


# ------------------------------------------------------------------------------------------------ marker checks


def marker_form(text: str, strip_escapes: bool) -> str:
    """What a person or a language model would read: compatibility forms folded, invisible characters, combining
    marks and whitespace removed, case folded, look-alike dashes and letters folded. The same idea as
    memory_gate.validation.marker_form, re-implemented here so that this file stands alone."""
    if strip_escapes:
        text = _ESCAPE_SEQUENCE.sub("", text)
    text = unicodedata.normalize("NFKD", text)
    text = "".join(ch for ch in text if ch == "\n" or not (
        unicodedata.category(ch) in ("Cc", "Cf", "Co", "Cn", "Zl", "Zp", "Mn", "Me") or _variation_selector(ord(ch))))
    return _WHITESPACE.sub("", unicodedata.normalize("NFKC", text.casefold()).translate(_FOLD))


def _variation_selector(code: int) -> bool:
    return 0xFE00 <= code <= 0xFE0F or 0xE0100 <= code <= 0xE01EF or 0x180B <= code <= 0x180D or code == 0x180F


def lookalike_markers(text: str) -> int:
    """How many times the marker appears in `text` in a spelling that is not the exact ASCII one. The upright
    strokes are read as "l" on top of the comparison form (see _STROKES): the marker holds none of them, so every
    exact marker is still counted once, and `proposaI=`, `proposa1=` and `proposa|=` are counted too."""
    seen = max(marker_form(text, s).translate(_STROKES).count(MARKER) for s in (True, False))
    return max(0, seen - text.count(MARKER))


def check_blocks(lines: list[str]) -> list[tuple[str, int, str]]:
    """Findings (check, line, message) about the blocks the Memory Gate writer appends. Format version 1:

        <!-- memory-gate:proposal=ID -->
        ## Added via Memory Gate (YYYY-MM-DD UTC, proposal ID, from CONSUMER)
        (blank line)
        the approved text
        <!-- /memory-gate:proposal=ID -->

    Markers are checked wherever they are, code fences included: a model reads the raw text of a note."""
    out: list[tuple[str, int, str]] = []
    open_id: str | None = None
    open_line = 0
    seen: set[str] = set()
    lines = [line.rstrip("\r") for line in lines]  # a note saved with CRLF line endings is still the same note
    for number, line in enumerate(lines, start=1):
        if MARKER not in line:
            continue
        opening, closing = _OPENING.match(line), _CLOSING.match(line)
        if not (opening or closing):
            out.append(("MG004", number, "a marker that is not alone on its line in the documented form"))
            continue
        ident = (opening or closing).group(1)
        if not re.fullmatch(r"[0-9]{1,18}", ident):
            out.append(("MG002", number, "the id of a marker is not a number"))
            continue
        if closing:
            if open_id is None:
                out.append(("MG001", number, f"closing marker of block {ident} without an opening marker"))
            elif ident != open_id:
                out.append(("MG001", number, f"closing marker of block {ident} inside block {open_id}"))
            else:
                open_id = None
            continue
        if open_id is not None:
            out.append(("MG003", number, f"block {ident} opens inside block {open_id} (opened at line {open_line})"))
        if ident in seen:
            out.append(("MG003", number, f"block {ident} appears more than once in this note"))
        seen.add(ident)
        open_id, open_line = ident, number
        header = _HEADER.match(lines[number]) if number < len(lines) else None
        if not header or header.group(1) != ident or number + 1 >= len(lines) or lines[number + 1].strip():
            out.append(("MG004", number, f"block {ident} does not start with the documented header line and a "
                        "blank line"))
    if open_id is not None:
        out.append(("MG001", open_line, f"block {open_id} is never closed"))
    return out


# ----------------------------------------------------------------------------------------------- content checks


def hidden_count(text: str) -> int:
    """Invisible and control characters, not counting newline, tab, carriage return, a byte-order mark at the very
    start, the zero-width joiner and the emoji variation selectors (ordinary parts of emoji)."""
    body = text[1:] if text.startswith("\ufeff") else text
    return sum(1 for ch in body if ch not in "\n\t\r\u200d" and not 0xFE00 <= ord(ch) <= 0xFE0F
               and unicodedata.category(ch) in ("Cc", "Cf", "Co", "Cn", "Zl", "Zp"))


def credential_in(text: str) -> tuple[str, int] | None:
    """(kind, line) of the first thing in `text` that looks like a credential. Never the value."""
    for kind, pattern in _CREDENTIALS:
        m = pattern.search(text)
        if m:
            return kind, text.count("\n", 0, m.start()) + 1
    return None


def _glob_name(name: str, pattern: str) -> bool:
    name = name.casefold()
    return name == pattern or (pattern.startswith("*") and name.endswith(pattern[1:]))


def strip_code(lines: list[str]) -> list[str]:
    """The lines with fenced code blocks blanked and inline code removed (links inside code are not links)."""
    out, fence = [], None
    for line in lines:
        stripped = line.strip()
        if stripped.startswith(("```", "~~~")):
            fence = None if fence == stripped[:3] else (fence or stripped[:3])
            out.append("")
        else:
            out.append("" if fence else _INLINE_CODE.sub("", line))
    return out


# ------------------------------------------------------------------------------------------------------- vault


@dataclass
class Note:
    path: str
    lines: list[str] = field(default_factory=list)
    fields: dict | None = None
    readable: bool = False
    quarantined: bool = False
    links_to: set[str] = field(default_factory=set)


class Linter:
    def __init__(self, vault: str, config: Config, today: date) -> None:
        self.root, self.config, self.today = vault, config, today
        self.report = Report()
        self.files: dict[str, str] = {}  # folded relative path -> relative path, every regular file
        self.dirs: set[str] = set()  # folded relative paths of folders
        self.stems: dict[str, list[str]] = {}  # folded file name without .md -> notes
        self.names: dict[str, list[str]] = {}  # folded file name -> files
        self.notes: dict[str, Note] = {}
        self.sizes: dict[str, int] = {}
        self._folded = {key: tuple(fold(p) for p in getattr(config, key)) for key in (
            "quarantine_prefixes", "orphan_exempt_prefixes", "exclude_prefixes", "reserved_prefixes")}

    def under(self, path: str, key: str) -> bool:
        return fold(path + "/").startswith(self._folded[key]) if self._folded[key] else False

    def add(self, check: str, path: str, line: int, message: str, count: int = 1) -> None:
        if check in self.config.disable:
            return
        if path and self.under(path, "reserved_prefixes"):
            self.report.reserved[check] += 1
        else:
            self.report.findings.append(Finding(check, path, line, message, count))

    # -- walking -------------------------------------------------------------------------------------------

    def walk(self) -> None:
        stack = [""]
        while stack:
            rel_dir = stack.pop()
            try:
                with os.scandir(os.path.join(self.root, rel_dir) if rel_dir else self.root) as it:
                    entries = sorted(it, key=lambda e: e.name)
            except OSError as exc:
                self.add("IO001", rel_dir, 0, f"cannot list the folder ({type(exc).__name__})")
                continue
            for entry in entries:
                if entry.name.startswith("."):
                    continue  # hidden files and folders (.git, .obsidian) are not part of the vault, as for the sync
                rel = f"{rel_dir}/{entry.name}" if rel_dir else entry.name
                try:
                    if entry.is_symlink():
                        self.add("HY005", rel, 0, "symbolic link (not followed; the sync and the writer skip it too)")
                    elif entry.is_dir(follow_symlinks=False):
                        self.dirs.add(fold(rel))
                        stack.append(rel)
                    elif entry.is_file(follow_symlinks=False):
                        self.files[fold(rel)] = rel
                        self.names.setdefault(fold(entry.name), []).append(rel)
                        self.sizes[rel] = entry.stat(follow_symlinks=False).st_size
                        if entry.name.lower().endswith(".md"):
                            self.stems.setdefault(fold(entry.name[:-3]), []).append(rel)
                            self.notes[rel] = Note(rel, quarantined=self.under(rel, "quarantine_prefixes"))
                        elif any(_glob_name(entry.name, p) for p in _CREDENTIAL_NAMES) \
                                and not self.under(rel, "exclude_prefixes"):
                            self.add("HY002", rel, 0, "the file name is that of a key or credential file")
                except OSError as exc:
                    self.add("IO001", rel, 0, f"cannot inspect the entry ({type(exc).__name__})")

    def read(self, note: Note) -> str | None:
        if self.sizes.get(note.path, 0) > self.config.max_note_bytes:
            self.add("HY004", note.path, 0, f"larger than {self.config.max_note_bytes} bytes (the sync skips it)")
            return None
        try:
            fd = os.open(os.path.join(self.root, note.path), os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
                         | getattr(os, "O_NONBLOCK", 0))
            with os.fdopen(fd, "rb") as fh:
                if not stat.S_ISREG(os.fstat(fh.fileno()).st_mode):
                    return None
                data = fh.read(self.config.max_note_bytes + 1)
        except OSError as exc:
            self.add("IO001", note.path, 0, f"cannot read the file ({type(exc).__name__})")
            return None
        if len(data) > self.config.max_note_bytes:
            self.add("HY004", note.path, 0, f"larger than {self.config.max_note_bytes} bytes (the sync skips it)")
            return None
        try:
            text = data.decode("utf-8")
        except UnicodeDecodeError:
            text = None
        if text is None or "\x00" in text:
            self.add("HY003", note.path, 0, "not UTF-8 text (the sync skips it)")
            return None
        return text

    # -- per note ------------------------------------------------------------------------------------------

    def lint_note(self, note: Note) -> None:
        text = self.read(note)
        if text is None:
            return
        note.readable = True
        note.lines = text.split("\n")
        self.report.notes += 1
        hidden = hidden_count(text)
        if hidden:
            self.add("HY001", note.path, 0, f"{hidden} invisible or control character(s)", hidden)
        credential = credential_in(text)
        if credential:
            self.add("HY002", note.path, credential[1], f"contains what looks like a credential ({credential[0]})")
        for check, line, message in check_blocks(note.lines):
            self.add(check, note.path, line, message)
        lookalikes = lookalike_markers(text)
        if lookalikes:
            line = next((n for n, raw in enumerate(note.lines, 1) if lookalike_markers(raw)), 0)
            self.add("MG005", note.path, line, f"{lookalikes} look-alike spelling(s) of the Memory Gate marker",
                     lookalikes)
        fields, errors, length = parse_frontmatter(note.lines)
        note.fields = fields
        body = strip_code(note.lines[length:])
        if not note.quarantined:
            self.frontmatter(note, fields, errors)
            self.links(note, body, length)

    def frontmatter(self, note: Note, fields: dict | None, errors: list[tuple[int, str]]) -> None:
        if fields is None:
            self.add("FM001", note.path, 0, "no frontmatter block")
            return
        for line, message in errors:
            self.add("FM002", note.path, line, message)
        kind = fields.get("type")
        if not isinstance(kind, str) or not kind:
            self.add("FM003", note.path, 0, "`type` is missing")
        elif kind not in self.config.types:
            self.add("FM003", note.path, 0, f"unknown type `{show(kind, 40)}`")
        dates: dict[str, date] = {}
        for key in DATE_FIELDS:
            if key not in fields:
                continue
            parsed = parse_date(fields[key])
            if parsed is None:
                self.add("FM004", note.path, 0, f"`{key}` is not a date (YYYY-MM-DD)")
            elif parsed > self.today + timedelta(days=1):
                self.add("FM004", note.path, 0, f"`{key}` is in the future")
            else:
                dates[key] = parsed
        if "created" in dates and "updated" in dates and dates["updated"] < dates["created"]:
            self.add("FM004", note.path, 0, "`updated` is before `created`")
        author = fields.get("author")
        if author is not None and author not in AUTHORS:
            self.add("FM006", note.path, 0, "`author` must be `human` or `assistant`")
        if author == "assistant" and not fields.get("source"):
            self.add("FM005", note.path, 0, "`author: assistant` without a `source`")
        if "confidence" in fields and fields["confidence"] not in CONFIDENCE:
            self.add("FM006", note.path, 0, "`confidence` must be `low`, `medium` or `high`")
        if "last_verified" in dates and (self.today - dates["last_verified"]).days > self.config.stale_days:
            age = (self.today - dates["last_verified"]).days
            self.add("ST001", note.path, 0, f"last verified {age} days ago (limit {self.config.stale_days})")

    def resolve_wikilink(self, target: str, source: str) -> str | None:
        """The file a wikilink names, "" for a link inside the same note or to a folder, None when it is broken.
        A name with a folder is a path from the vault root; a bare name matches a note or file anywhere."""
        target = target.split("|", 1)[0].split("#", 1)[0].split("^", 1)[0].strip()
        if not target:
            return ""
        wanted = fold(target.strip("/"))
        if "/" in wanted:
            return self.files.get(wanted) or self.files.get(wanted + ".md") or ("" if wanted in self.dirs else None)
        found = self.stems.get(wanted) or self.names.get(wanted) or self.stems.get(wanted.removesuffix(".md"))
        if found:
            return found[0]
        local = fold(os.path.dirname(source) + "/" + target if os.path.dirname(source) else target)
        return self.files.get(local) or ("" if wanted in self.dirs else None)

    def resolve_link(self, target: str, source: str) -> str | None:
        """The file a relative Markdown link names, "" when it is not a file link (a URL, an anchor, a folder),
        None when it is broken or leaves the vault."""
        target = target.strip("<>").strip()
        if not target or target.startswith("#") or target.startswith("//") or _SCHEME.match(target):
            return ""
        path = urllib.parse.unquote(target.split("#", 1)[0].split("?", 1)[0])
        if not path:
            return ""
        base = [] if path.startswith("/") else os.path.dirname(source).split("/")
        parts: list[str] = [p for p in base if p]
        for part in path.split("/"):
            if part in ("", "."):
                continue
            if part == "..":
                if not parts:
                    return None  # above the vault root
                parts.pop()
            else:
                parts.append(part)
        wanted = fold("/".join(parts))
        if not wanted:
            return ""
        return self.files.get(wanted) or ("" if wanted in self.dirs else None)

    def links(self, note: Note, body: list[str], offset: int) -> None:
        for index, line in enumerate(body):
            number = offset + index + 1
            for m in _WIKILINK.finditer(line):
                found = self.resolve_wikilink(m.group(1), note.path)
                if found is None:
                    self.add("LK001", note.path, number, f"broken wikilink [[{show(m.group(1), 80)}]]")
                elif found and found != note.path:
                    note.links_to.add(found)
            for m in _MD_LINK.finditer(_WIKILINK.sub("", line)):
                found = self.resolve_link(m.group(1), note.path)
                if found is None:
                    self.add("LK002", note.path, number, f"broken link ({show(m.group(1), 80)})")
                elif found and found != note.path:
                    note.links_to.add(found)

    # -- vault-wide ----------------------------------------------------------------------------------------

    def orphans(self) -> None:
        linked = {target for note in self.notes.values() for target in note.links_to}
        hubs = tuple(fold(h) for h in self.config.hub_names)
        for path, note in sorted(self.notes.items()):
            if not note.readable or note.quarantined or path in linked or self.under(path, "exclude_prefixes") \
                    or self.under(path, "orphan_exempt_prefixes"):
                continue
            stem = fold(os.path.basename(path)[:-3])
            kind = note.fields.get("type") if note.fields else None
            if stem in hubs or (isinstance(kind, str) and kind in self.config.hub_types):
                continue
            self.add("LK003", path, 0, "no other note links to this one")

    def quarantine(self) -> None:
        for prefix in self.config.quarantine_prefixes:
            base = prefix.rstrip("/")
            batches = sorted({p[len(fold(base)) + 1:].split("/", 1)[0] for p in self.dirs
                              if p.startswith(fold(base) + "/")})
            originals = {fold(n.path): n for n in self.notes.values()}
            for path in sorted(self.notes):
                if fold(os.path.dirname(path)) == fold(base):
                    self.add("QR002", path, 0, "a note directly in the quarantine folder, outside a batch folder")
            for batch in batches:
                folder = f"{fold(base)}/{batch}"
                manifest = originals.get(f"{folder}/{fold(MANIFEST)}")
                inside = next((p for f, p in sorted(self.files.items()) if f.startswith(folder + "/")), None)
                shown = manifest.path if manifest else (
                    "/".join(inside.split("/")[:folder.count("/") + 1]) if inside else folder)
                fields = manifest.fields if manifest and manifest.readable else None
                if not fields:
                    self.add("QR002", shown, 0, f"the batch has no {MANIFEST} with a frontmatter block")
                    continue
                created = parse_date(fields.get("created"))
                if fields.get("approved") not in APPROVED or created is None:
                    self.add("QR002", shown, 0, "the manifest needs `approved: pending|yes|no` and `created: "
                             "YYYY-MM-DD`")
                elif fields["approved"] == "pending" and (self.today - created).days > self.config.quarantine_days:
                    self.add("QR001", shown, 0, f"pending for {(self.today - created).days} days (limit "
                             f"{self.config.quarantine_days})")

    def run(self) -> Report:
        self.walk()
        for path in sorted(self.notes):
            if not self.under(path, "exclude_prefixes"):
                self.lint_note(self.notes[path])
        self.orphans()
        self.quarantine()
        self.report.findings.sort(key=lambda f: (f.path, f.line, f.check, f.message))
        return self.report


def lint(vault: str, config: Config | None = None, today: date | None = None) -> Report:
    """Lint the vault folder and return the report. Raises UsageError when the folder is not a folder. A vault
    root that is itself a symbolic link is followed once, as the writer does; links inside it never are."""
    if not os.path.isdir(vault):
        raise UsageError("--vault must be a folder")
    return Linter(os.path.realpath(vault), config or Config(), today or date.today()).run()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="vault_lint.py", description="Read-only linter for a vault shared through "
                                     "Memory Gate. Exit codes: 0 no findings, 1 findings, 2 usage error.")
    parser.add_argument("--vault", help="the vault root folder")
    parser.add_argument("--config", help="TOML configuration (see lint.example.toml)")
    parser.add_argument("--format", choices=("text", "json"), default="text")
    parser.add_argument("--today", help="the date to measure ages from, YYYY-MM-DD (default: today)")
    parser.add_argument("--list-checks", action="store_true", help="print every check id with its description")
    args = parser.parse_args(argv)
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(errors="backslashreplace")
    if args.list_checks:
        for check, description in CHECKS.items():
            print(f"{check}  {description}")
        return 0
    try:
        if not args.vault:
            raise UsageError("--vault is required")
        today = date.today()
        if args.today:
            today = parse_date(args.today) if _DATE.match(args.today) and len(args.today) == 10 else None
            if today is None:
                raise UsageError("--today must be a date, YYYY-MM-DD")
        report = lint(args.vault, load_config(args.config), today)
    except UsageError as exc:
        print(f"vault_lint.py: {exc}", file=sys.stderr)
        return 2
    print(report.as_json() if args.format == "json" else report.as_text())
    return 1 if report.total else 0


if __name__ == "__main__":
    sys.exit(main())
