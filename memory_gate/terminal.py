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

columns(), cut() and pad() measure, shorten and fill a line in terminal columns, for a caller that prints a table:
a character is not a column (a fullwidth letter or an emoji takes two), and a row that is one column too wide is
wrapped by the terminal like one that is fifty too wide.

ascii_escaped() writes every character outside ASCII as an escape, for a value whose stored order must be read
without trusting the terminal's (right-to-left letters).

set_ascii_only() makes neutralise() do the same for everything, for a tool whose output stream is not UTF-8: a
stream that cannot write a character replaces it with an escape of its own, after the rows were measured.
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


# Whether neutralise() also escapes every character outside ASCII. One switch for the process, off unless a tool
# turns it on (the review tool does, for an output stream that is not UTF-8, and turns it off again).
_ascii_only = False


def set_ascii_only(on: bool) -> bool:
    """Make neutralise() write every character outside ASCII as `\\uHHHH` or `\\UHHHHHHHH` (on), or leave the
    visible ones alone again (off). Returns what the switch was before.

    For a tool that prints to a stream whose encoding is not UTF-8. Such a stream cannot write every character,
    and what it does with one it cannot write happens after this module has measured the row: with
    errors="backslashreplace" a letter counted as one column leaves as an escape of six, the row passes the right
    margin, the terminal wraps it, and what a consumer wrote starts a terminal row. With the switch on the escapes
    are made here, before anything is measured, and only ASCII reaches the stream: a character is then a column,
    whatever the encoding. The switch is in neutralise() and not at the places that print, because everything
    this project shows of a proposal goes through neutralise(), and a place that prints can be forgotten.

    is_hidden() and hidden_count() do not change: they say what a text holds, not how it is shown."""
    global _ascii_only
    before, _ascii_only = _ascii_only, bool(on)
    return before


def _escape_visible(ch: str) -> str:
    return f"\\u{ord(ch):04x}" if ord(ch) <= 0xFFFF else f"\\U{ord(ch):08x}"


def neutralise(text: str | None, *, single_line: bool = False) -> str:
    """`text` with every control, format, invisible or unassigned character replaced by a visible escape. Under
    set_ascii_only(True), every other character outside ASCII too (as ascii_escaped() writes them)."""
    if text is None:
        return ""
    keep = "" if single_line else "\n\t"
    if _ascii_only:
        return "".join(ch if ch in keep else _escape(ch) if is_hidden(ch) else ch if ch.isascii()
                       else _escape_visible(ch) for ch in text)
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
    is flags, count as narrow there), and every symbol and non-decimal number outside ASCII (categories So and No):
    this program knows the widths of the Unicode version its Python was built with, a terminal those of a newer
    one, and symbols are what a new version makes wide (the hexagrams U+4DC0 to U+4DFF and the counting rods were
    narrow until Unicode 16). A combining mark (categories Mn and Me) counts 1: most terminals draw it over
    the letter before it and give it no column, some give it a cell of its own, and counted as nothing a run of
    three hundred marks was a row "one column" wide."""
    if ch == "\t":
        return 8
    if unicodedata.category(ch) in ("Mn", "Me"):
        return 1
    code = ord(ch)
    if unicodedata.east_asian_width(ch) in ("W", "F", "A") or code >= 0x1F000 or 0x2190 <= code <= 0x2BFF:
        return 2
    if code > 0x7F and unicodedata.category(ch) in ("So", "No"):
        return 2
    return 1


def columns(text: str) -> int:
    """How many terminal columns `text` (one line, already neutralised) takes, erring on the wide side like
    _columns()."""
    return sum(_columns(ch) for ch in text)


CUT_MARK = "..."


def cut(text: str, width: int) -> str:
    """`text` (one line, already neutralised) as it is when it fits in `width` terminal columns; otherwise its
    start followed by '...', the whole within `width` columns. The mark is what says that something was left
    out: a row that simply stopped at the margin would read as complete."""
    if columns(text) <= width:
        return text
    room = width - len(CUT_MARK)
    if room <= 0:
        return CUT_MARK[:max(width, 0)]
    kept: list[str] = []
    used = 0
    for ch in text:
        used += _columns(ch)
        if used > room:
            break
        kept.append(ch)
    return "".join(kept) + CUT_MARK


def pad(text: str, width: int) -> str:
    """`text` followed by the spaces that bring it to `width` terminal columns (none when it is wider)."""
    return text + " " * (width - columns(text))


def ascii_escaped(text: str | None) -> str:
    """`text` on one line with nothing but ASCII in it: what neutralise() escapes, escaped as there, and every
    other character outside ASCII as `\\uHHHH` or `\\UHHHHHHHH`. A terminal that reorders right-to-left letters
    has no letter left to reorder: the result is read in the order the text is stored."""
    return "".join(ch if ch.isascii() else _escape_visible(ch) for ch in neutralise(text, single_line=True))


def rtl_count(text: str | None) -> int:
    """How many characters of `text` a terminal that applies the bidirectional algorithm lays out from right to
    left: the right-to-left letters (Hebrew, Arabic and the like: classes R and AL) and the Arabic-Indic digits
    and their punctuation (class AN, "Arabic number"). Next to them, digits and punctuation are shown in another
    order than they are stored, without any control character being involved. The digits count without a single
    letter around: 'Finance/<12> <34>.md' written with them is drawn with the two numbers in the other order."""
    return sum(1 for ch in (text or "") if unicodedata.bidirectional(ch) in ("R", "AL", "AN"))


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
    """The first non-empty line of `text`, neutralised and cut to `width` terminal columns (with '...' when cut)."""
    # Split on "\n" only: str.splitlines() would also split on characters that neutralise() makes visible.
    for line in (text or "").split("\n"):
        if line.strip():
            return cut(neutralise(line.strip(), single_line=True), width)
    return ""
