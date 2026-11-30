"""Neutralise text that comes from a proposal before it reaches a terminal or a one-line context.

A proposal is untrusted input. Shown raw, it could carry ANSI/OSC escape sequences that recolour, move the cursor,
rewrite earlier lines or set the window title; a carriage return that overprints the start of a line; Unicode bidi
controls that make the text read in a different order than it is stored; or invisible characters that a person does
not see but a language model reading the note later does: Unicode tag characters (U+E0000 block, the "ASCII
smuggling" technique), zero-width characters, variation selectors. Any of these could hide part of a proposal from
the person who approves it.

neutralise() replaces every such character with a visible escape: C0 and C1 controls and DEL as `\\xHH` (ESC
becomes `\\x1b`), everything else as `\\uHHHH` or `\\UHHHHHHHH` (U+202E becomes `\\u202e`, U+E0041 becomes
`\\U000e0041`). What is escaped: Unicode categories Cc (controls), Cf (format: bidi controls, zero-width
characters, tags, soft hyphen, BOM), Co (private use), Cn (unassigned), Zl and Zp (line and paragraph separators),
Zs other than the plain space (no-break, typographic and ideographic spaces), the variation selectors, and the
letters and marks that are drawn as nothing (Hangul fillers, the braille blank, the combining grapheme joiner and
a few more, see _BLANK). Newline and tab are kept unless single_line=True. Nothing else is changed.

wrap() cuts a line into rows that fit a terminal, so that the caller can mark every row it prints: left to the
terminal, a long line wraps into rows without the caller's prefix, and text padded with spaces could draw rows
that look like the caller's own.
"""

from __future__ import annotations

import unicodedata

_ESCAPED_CATEGORIES = frozenset({"Cc", "Cf", "Co", "Cn", "Zl", "Zp"})
# Letters, marks and symbols (categories Lo, Mn, So) that fonts draw as nothing or as a blank: combining grapheme
# joiner, Hangul choseong and jungseong fillers, Khmer inherent vowels, braille blank, Hangul filler, halfwidth
# Hangul filler, Khitan small script filler, musical null notehead.
_BLANK = frozenset("\u034f\u115f\u1160\u17b4\u17b5\u2800\u3164\uffa0\U00016fe4\U0001d159")


def _is_variation_selector(code: int) -> bool:
    return 0xFE00 <= code <= 0xFE0F or 0xE0100 <= code <= 0xE01EF or 0x180B <= code <= 0x180D or code == 0x180F


def _escape(ch: str) -> str:
    code = ord(ch)
    if code <= 0xFF:
        return f"\\x{code:02x}"
    if code <= 0xFFFF:
        return f"\\u{code:04x}"
    return f"\\U{code:08x}"


def is_hidden(ch: str) -> bool:
    """True for a character that neutralise() replaces (newline and tab included)."""
    category = unicodedata.category(ch)
    return (category in _ESCAPED_CATEGORIES or (category == "Zs" and ch != " ") or ch in _BLANK
            or _is_variation_selector(ord(ch)))


def neutralise(text: str | None, *, single_line: bool = False) -> str:
    """`text` with every control, format, invisible or unassigned character replaced by a visible escape."""
    if text is None:
        return ""
    keep = "" if single_line else "\n\t"
    return "".join(ch if ch in keep or not is_hidden(ch) else _escape(ch) for ch in text)


def hidden_count(text: str | None) -> int:
    """How many characters of `text` neutralise() would replace, newline and tab excluded."""
    return sum(1 for ch in (text or "") if ch not in "\n\t" and is_hidden(ch))


def _columns(ch: str) -> int:
    """How many terminal columns `ch` takes, erring on the wide side: a row that this tool cuts too early is only
    shorter, one that it cuts too late is wrapped by the terminal without the caller's prefix.

    A tab counts as a full tab stop. Wide and fullwidth characters count 2, and so do the ones whose width depends
    on the terminal: the East Asian "ambiguous" class (Greek, Cyrillic, box drawing: 2 columns in a CJK locale), and
    the symbol blocks that terminals draw as emoji whatever Unicode says of their width (regional indicators, that
    is flags, count as narrow there)."""
    if ch == "\t":
        return 8
    if unicodedata.category(ch) in ("Mn", "Me"):
        return 0
    code = ord(ch)
    if unicodedata.east_asian_width(ch) in ("W", "F", "A") or code >= 0x1F000 or 0x2190 <= code <= 0x2BFF:
        return 2
    return 1


def rtl_count(text: str | None) -> int:
    """How many right-to-left letters (Hebrew, Arabic and the like) `text` holds. A terminal that applies the
    bidirectional algorithm shows digits and punctuation next to them in another order than they are stored,
    without any control character being involved."""
    return sum(1 for ch in (text or "") if unicodedata.bidirectional(ch) in ("R", "AL"))


def wrap(line: str, width: int) -> list[str]:
    """`line` (one line, already neutralised) cut into rows of at most `width` terminal columns. Never empty.

    A row ends after its last space when it has one, so that words stay whole and the text reads as it was written;
    a word longer than a row is cut where the row ends. Joined, the rows are the line: nothing is added or dropped.
    """
    width = max(width, 8)
    rows: list[str] = []
    row: list[str] = []
    used = 0
    after_space = 0  # how many characters of the row end with its last space; 0 when it has none
    for ch in line:
        columns = _columns(ch)
        while row and used + columns > width:
            keep = after_space if 0 < after_space < len(row) else len(row)
            rows.append("".join(row[:keep]))
            row = row[keep:]
            used = sum(_columns(c) for c in row)
            after_space = 0
        row.append(ch)
        used += columns
        if ch == " ":
            after_space = len(row)
    rows.append("".join(row))
    return rows


def first_line(text: str | None, width: int = 60) -> str:
    """The first non-empty line of `text`, neutralised and cut to `width` characters (with '...' when cut)."""
    # Split on "\n" only: str.splitlines() would also split on characters that neutralise() makes visible.
    for line in (text or "").split("\n"):
        if line.strip():
            shown = neutralise(line.strip(), single_line=True)
            return shown if len(shown) <= width else shown[: width - 3] + "..."
    return ""
