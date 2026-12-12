"""Checks on proposals before they reach the database.

The database enforces the same shape rules (schema/002_proposals.sql); checking here first gives the client an
understandable message and keeps credentials out of the database entirely. Rejection messages name the kind of
problem, never the offending value.
"""

from __future__ import annotations

import functools
import html
import re
import unicodedata
from dataclasses import dataclass

from .terminal import is_hidden

MAX_BODY = 20_000
MAX_TARGET_PATH = 500
MAX_SOURCE = 1000
MAX_IDEMPOTENCY_KEY = 200

_CONTROL = re.compile("[\x00-\x1f\x7f-\x9f\u2028\u2029]")
# The bidirectional controls: marks (U+200E, U+200F, U+061C), embeddings and overrides (U+202A to U+202E), isolates
# (U+2066 to U+2069). Refused in a target path by this module when a proposal is filed and by the writer when it is
# applied (one list for both).
BIDI_CONTROLS = frozenset("\u200e\u200f\u061c\u202a\u202b\u202c\u202d\u202e\u2066\u2067\u2068\u2069")
# The writer marks the blocks it appends with this string (memory_gate/writer.py); a text that contains it could
# fake a block, so it is refused here and again by the writer, also when it is spelled with look-alikes (see
# marker_form).
RESERVED_MARKER = "memory-gate:proposal="
# The heading the writer puts on every block: "## Added via Memory Gate (date UTC, proposal N, from consumer)".
# Rendered Markdown hides the comment markers, so this line is what tells a reader where a block came from; a text
# that carries its own could pass for the block of another proposal or another consumer. Refused like the marker.
RESERVED_HEADING = "Added via Memory Gate ("
# The heading as the check compares it (see _HEADING_FOLD for the "i" and the second "v").
_HEADING_FORM = "addedviamemorvgate("
# Two letters of the heading are folded once more, on top of the table below, because one look-alike stands for two
# letters and a table gives it one. Upright strokes: in marker_form a Greek iota or a Cyrillic i reads as "l" (for
# "proposal"); the heading has an "i" and no "l", so here every upright stroke reads as "i". Upsilon: the capital
# is drawn like "Y" and the small letter like "v", and the heading has both ("via", "Memory"), so here "y" reads
# as "v" too, on both sides of the comparison.
# The bracket: the heading ends with "(", and the characters below are drawn like one and left alone by NFKC (the
# fullwidth, small, superscript and vertical forms it turns into "(" itself). Ornaments, mathematical and white
# brackets, the half and the tall pieces, the tortoise shell brackets, and the two ornate ones, whose names say
# left and right and whose glyphs differ from font to font.
_BRACKET_LOOK_ALIKES = ("\u2768\u276a\u2772\u27ec\u27ee\u2985\u2997\u2e28\u2e59\u2e5b\u3014\u3018\ufd3e\ufd3f"
                        "\u239b\u239c\u239d")
_HEADING_FOLD = str.maketrans({"l": "i", "1": "i", "|": "i", "\u0131": "i", "\u0456": "i", "y": "v",
                               **dict.fromkeys(_BRACKET_LOOK_ALIKES, "(")})
# The marker has an "l" and no "i": for it, the other way round. A capital "I" (an "i" once case is folded), a
# digit one and a vertical bar are drawn like the "l" of "proposal" in many fonts.
_MARKER_STROKES = str.maketrans({"i": "l", "1": "l", "|": "l", "\u0131": "l"})
_BASE_HASH = re.compile(r"^[0-9a-f]{64}$")

# Look-alikes that NFKC leaves alone. Dashes: every Unicode hyphen and dash reads as '-'. Blank letters: characters
# of category Lo that render as nothing. Letters: for each letter of the marker ("memory-gate:proposal=") and of the
# heading ("added via memory gate ("), the Cyrillic, Greek and a few Latin letters that are drawn like it in common
# fonts, as a small letter OR as a capital. The capital counts because the comparison ignores case: Cyrillic "em" is
# no "m" (м), but its capital is drawn exactly like "M", and "Мemory" reads as "Memory". The table is applied after
# case folding and NFKC, so its keys are small letters, and a capital reaches it through its small form (a test
# checks that every key survives both). It is still a table for these two strings, not a general confusables map:
# it has no entry for letters neither string has ("k", "c", "x" ...), and none for look-alikes outside these
# scripts.
_MARKER_FOLD = str.maketrans(
    {
        **dict.fromkeys("\u2010\u2011\u2012\u2013\u2014\u2015\u2043\u2212\u2e3a\u2e3b\ufe58\ufe63\uff0d", "-"),
        **dict.fromkeys("\u0430\u0251\u03b1", "a"),  # Cyrillic a, Latin alpha, Greek alpha
        **dict.fromkeys("\u0501", "d"),  # Cyrillic komi de (for the heading)
        # Cyrillic ie, Ukrainian ie, Abkhasian che; Greek epsilon (its capital is drawn like "E")
        **dict.fromkeys("\u0435\u0454\u04bd\u03b5", "e"),
        **dict.fromkeys("\u0261\u050d", "g"),  # Latin script g; Cyrillic komi sje (its capital is drawn like "G")
        # Cyrillic palochka, Greek iota, Cyrillic byelorussian-ukrainian i (capital like "I"), Latin iota
        **dict.fromkeys("\u04cf\u03b9\u0456\u0269", "l"),
        # Cyrillic em and em with tail, Greek mu, Greek san: none is drawn like "m", each capital like "M"
        **dict.fromkeys("\u043c\u04ce\u03bc\u03fb", "m"),
        **dict.fromkeys("\u043e\u03bf\u0585", "o"),  # Cyrillic o, Greek omicron, Armenian oh
        **dict.fromkeys("\u0440\u048f\u03c1", "p"),  # Cyrillic er and er with tick, Greek rho
        **dict.fromkeys("\u0433", "r"),  # Cyrillic ghe: upright, the small letter is close to "r"
        **dict.fromkeys("\u0455", "s"),  # Cyrillic dze
        **dict.fromkeys("\u0442\u04ad\u03c4", "t"),  # Cyrillic te and te with descender, Greek tau (capitals like "T")
        **dict.fromkeys("\u03bd\u0475", "v"),  # Greek nu, Cyrillic izhitsa (for the heading)
        # Cyrillic u, straight u and straight u with stroke; Greek upsilon (capital like "Y"; as "v", see
        # _HEADING_FOLD) and gamma
        **dict.fromkeys("\u0443\u04af\u04b1\u03c5\u03b3", "y"),
        **dict.fromkeys("\u0589\u05c3\u2236\ua789", ":"),  # Armenian full stop, Hebrew sof pasuq, ratio, modifier colon
        **dict.fromkeys("\u2550\ua78a\u30a0", "="),  # box drawing double, modifier equals, katakana double hyphen
        **dict.fromkeys("\u115f\u1160\u3164\uffa0\u2800", None),  # Hangul fillers, braille blank
    }
)
_WHITESPACE = re.compile(r"\s+")
# Terminal escape sequences (ECMA-48): CSI and OSC with their 7-bit and 8-bit introducers, then any other two-byte
# ESC sequence. A terminal shows nothing of them, so the marker check removes them whole, not only the ESC.
_ESCAPE_SEQUENCE = re.compile(
    r"(?:\x1b\[|\x9b)[0-?]*[ -/]*[@-~]"
    r"|(?:\x1b\]|\x9d)[^\x07\x1b\x9c]*(?:\x07|\x1b\\|\x9c)?"
    r"|\x1b[ -/]*[0-~]"
)

# (kind, pattern). Kinds appear in rejection messages; matched values never do.
_CREDENTIAL_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("private key", re.compile(r"-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY(?: BLOCK)?-----")),
    ("JSON web token", re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}")),
    ("AWS access key", re.compile(r"\b(?:AKIA|ASIA|ABIA|ACCA)[0-9A-Z]{16}\b")),
    ("AWS secret key", re.compile(r"(?i)aws.{0,20}?(?:secret|sk).{0,20}?[:=]\s*['\"]?[A-Za-z0-9/+]{40}\b")),
    ("GitHub token", re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{40,})")),
    ("Slack token", re.compile(r"\bxox[abposr]-[A-Za-z0-9-]{10,}")),
    ("Slack webhook", re.compile(r"hooks\.slack\.com/services/[A-Za-z0-9_/]{20,}")),
    ("Google API key", re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b")),
    ("API key", re.compile(r"\b(?:sk|pk|rk)[-_](?:live_|test_|proj-|ant-)?[A-Za-z0-9_-]{20,}")),
    ("URL with a password", re.compile(r"\b[a-z][a-z0-9+.-]*://[^/\s:@]+:[^/\s@]+@[^\s/]+", re.IGNORECASE)),
    (
        "password or secret assignment",
        re.compile(
            r"(?i)\b(?:password|passwd|pwd|passphrase|api[ _-]?key|access[ _-]?token|auth[ _-]?token|secret"
            r"|client[ _-]?secret)\s*[:=]\s*['\"]?[^\s'\"]{6,}"
        ),
    ),
)
# A long run mixing upper case, lower case and digits looks like a key or token; ordinary prose and file names
# rarely contain one.
_LONG_TOKEN = re.compile(r"[A-Za-z0-9_\-+/=]{32,}")
_CARD_CANDIDATE = re.compile(r"(?<!\d)(?:\d[ -]?){12,18}\d(?!\d)")


class ProposalRejected(ValueError):
    """The proposal cannot be accepted; the message tells the client why, without echoing secrets."""


@dataclass(frozen=True)
class Proposal:
    body: str
    target_path: str
    source: str | None
    idempotency_key: str | None
    base_hash: str | None


def marker_form(text: str, *, strip_escapes: bool = True) -> str:
    """The comparison form of `text` for the marker check: what a person or a language model would read.

    With strip_escapes, terminal escape sequences are removed whole (what a terminal shows). Then NFKD (fullwidth,
    small and compatibility forms become ASCII, and accented letters split into letter plus mark); every character
    terminal.is_hidden flags is removed except the newline (zero-width characters, tags, bidi controls, variation
    selectors, controls), and so are combining marks, which makes the check blind to accents ('mémory' reads as
    'memory'); then case folding, NFKC (case folding can denormalise) and the look-alike table above; finally
    every whitespace character is removed, so the marker cannot be split by spaces or line breaks."""
    if strip_escapes:
        text = _ESCAPE_SEQUENCE.sub("", text)
    text = unicodedata.normalize("NFKD", text)
    text = "".join(
        ch for ch in text if ch == "\n" or not (is_hidden(ch) or unicodedata.category(ch) in ("Mn", "Me"))
    )
    text = unicodedata.normalize("NFKC", text.casefold()).translate(_MARKER_FOLD)
    return _WHITESPACE.sub("", text)


# What a Markdown viewer shows of a text, roughly. Every quantifier below is bounded and possessive (`{0,300}+`):
# a run is taken whole or not at all, never given back character by character, so a text built to make a pattern
# try again and again (a hundred thousand '[' or '<') costs one pass, not one pass for each of them.
_BRACKETS = r"\[([^\]\n]{0,300}+)\]"  # [text]; group 1 is what a viewer shows
# [text](address): the form this check has always read. The address ends at the first ')'.
_LINK = re.compile(_BRACKETS + r"\([^)\n]{0,2000}+\)")
# [text](address "title"): the address has no blank in it and may hold brackets in pairs, or is written <...>; the
# title is quoted and may itself hold a ')', which is where the pattern above stops too early.
_LINK_TITLED = re.compile(
    _BRACKETS + r"\([ \t]{0,8}+"
    r"(?:<[^<>\n]{0,2000}+>|[^\s()<>]{0,2000}+(?:\([^\s()]{0,500}+\)[^\s()<>]{0,2000}+){0,4}+)"
    r"(?:[ \t\n]{1,8}+(?:\"[^\"]{0,1000}+\"|'[^']{0,1000}+'|\([^()]{0,1000}+\)))?+"
    r"[ \t]{0,8}+\)"
)
# [text][label] and [text][]: a reference-style link. The viewer shows the text; the address is on a line of its own.
_REFERENCE = re.compile(_BRACKETS + r" ?\[[^\]\n]{0,300}+\]")
# That line, `[label]: address "title"`: a viewer shows nothing of it.
_DEFINITION = re.compile(
    r"(?m)^ {0,3}+\[[^\]\n]{1,300}+\]:[ \t]{0,8}+(?:<[^<>\n]{0,2000}+>|[^\s<>]{1,2000}+)"
    r"(?:[ \t]{1,8}+(?:\"[^\"\n]{0,1000}+\"|'[^'\n]{0,1000}+'|\([^()\n]{0,1000}+\)))?+[ \t]{0,8}+$"
)
_TAG = re.compile(r"<[^<>]{0,2000}+>")  # an HTML tag or comment: a viewer shows nothing of it
# The same with quoted attribute values read as a browser reads them: a '>' inside one does not end the tag.
_TAG_QUOTED = re.compile(r"<(?:[^<>\"']{1,2000}+|\"[^\"]{0,2000}+\"|'[^']{0,2000}+'){1,100}+>")
_INLINE_MARKUP = str.maketrans("", "", "*_`~\\[]")  # emphasis, code, strike-through, escapes, loose brackets

# ---- The third reading: the syntax as a CommonMark viewer follows it, with no bound on any length.
#
# The patterns above stop where a simple rule stops: a comment or a tag at the first '>', an address at the first
# ')' (or after a few bracket pairs), a label at the first ']', everything after 300 or 2,000 characters. A viewer
# does not: `Mem<!-- a > b -->ory`, `Mem[or](x\)x)y`, `Mem[or](x(a(b)c)d)y`, `Mem[or](<newline>x)y`,
# `Mem[or][a\]b]y` and a tag with an attribute of 2,100 characters are all shown as "Memory", and each of them got
# the heading of a block past the two readings above. What follows reads those constructs to their real end.
#
# No bound, and still one pass. The patterns above are bounded because a regular expression that fails at a
# construct starts again at the next one, and reads the same text once for each. Here every construct is followed
# by a scan that an opening of the same kind stops: a comment ends at the next "-->" and nothing is looked for
# once one "<!--" has found none; a tag stops at the next '<'; a title at the next quote of its kind; an address
# written <...> at the next '<'; a label at the next bracket. The one scan that an opening does not stop is the
# address with nested brackets (`[a](` a hundred thousand times nests a hundred thousand deep), and that one is
# not scanned at all: the brackets of the whole text are paired once, before the first link is looked at.
_TAG_FAR = re.compile(r"<[A-Za-z/!?][^<>]*+>")  # what starts like a tag, to its '>'
_TAG_QUOTED_FAR = re.compile(r"<[A-Za-z/!?](?:[^<>\"']++|\"[^\"]*+\"|'[^']*+')*+>")  # with quoted attribute values
_ESCAPED = re.compile(r"\\[!-/:-@\[-`{-~]")  # a backslash and the ASCII punctuation character it escapes
_BRACKET_OR_BLANK = re.compile(r"[()]|[\x00-\x20\x7f]++")  # an address has no blank and no control character
_GAP = re.compile(r"[ \t]*+(?:\r\n?|\n)?+[ \t]*+")  # between the parts of a link: blanks, at most one line ending
_ANGLE_STOP = re.compile(r"[<>\r\n]")
_ROUND = re.compile(r"[()]")
_SQUARE = re.compile(r"[\[\]]")
_LABEL_START = re.compile(r"\] ?\[")
_BLANK_LINE = re.compile(r"\n[ \t]*+\r?\n|\r[ \t]*+\r")
_MAX_LABEL = 999  # CommonMark's own limit for a label
# `[label]: address "title"` again, as CommonMark has it: a label may hold an escaped bracket, the address may stand
# on the line after the label and the title on the line after the address, and a title may run over several lines
# as long as none of them is blank. Tried at the start of a line only, and each scan of a title is stopped by the
# next title of its kind.
_DEFINITION_FAR = re.compile(
    r"(?m)^ {0,3}+\[(?:[^\]\[\\\n]|\\.){1,999}+\]:[ \t]*+(?:\n[ \t]*+)?+(?:<[^<>\n]*+>|[^\s<>]++)"
    r"(?:(?:[ \t]++|[ \t]*+\n[ \t]*+)"
    r"(?:\"(?:[^\"\\\n]|\\.|\n(?![ \t]*+\n))*+\"|'(?:[^'\\\n]|\\.|\n(?![ \t]*+\n))*+'"
    r"|\((?:[^()\\\n]|\\.|\n(?![ \t]*+\n))*+\)))?"
    r"[ \t]*+$"
)


def _without_comments(text: str) -> str:
    """`text` without its HTML comments, each taken as a unit: from "<!--" to the first "-->" after it, over any
    number of lines and whatever stands between ('>' and '<' included). `<!-->` and `<!--->` are whole comments.
    A comment that is never closed is left as it is: it hides the rest of the note, and joins nothing."""
    start = text.find("<!--")
    if start < 0:
        return text
    kept: list[str] = []
    done = 0
    while start >= 0:
        end = text.find("-->", start + 2)
        if end < 0:  # nor is there an end for any comment that starts later
            break
        kept.append(text[done:start])
        done = end + 3
        start = text.find("<!--", done)
    kept.append(text[done:])
    return "".join(kept)


def _unescaped(text: str, pattern: re.Pattern[str], start: int, escaped: set[int]) -> int:
    """Where `pattern` next matches at or after `start` on a character no backslash escapes; -1 when nowhere."""
    found = pattern.search(text, start)
    while found is not None and found.start() in escaped:
        found = pattern.search(text, found.start() + 1)
    return -1 if found is None else found.start()


def _without_addresses(text: str) -> str:
    """`text` with every inline link reduced to its text: `[text](address "title")` loses the round brackets and
    what is in them, read as CommonMark reads an inline link.

        (              then blanks and at most one line ending
        the address    <...> on one line, or a run without blanks in which round brackets come in pairs, nested
                       to any depth, or escaped with a backslash
        the title      optional, after blanks and at most one line ending: "..." or '...' or (...), over several
                       lines but none of them blank, a backslash escaping its closing character
        )              after blanks and at most one line ending

    What does not fit is no link and stays as it is: `[x](two words)` is shown as it is written, and a link inside
    it is still a link. That is where this reading differs from the two above, which hide from "](" to the first
    ")" whatever is between them.

    One pass: `closes` and the two other tables are filled by going through the round brackets and the blanks of
    the text once. A run is a stretch without blanks, which is all an address can be."""
    at = text.find("](")
    if at < 0:
        return text
    escaped = {found.start() + 1 for found in _ESCAPED.finditer(text)}
    closes: dict[int, int] = {}  # an opening bracket -> the bracket that closes it, in the same run
    left_open: dict[int, int] = {}  # the last opening bracket of a run that nothing closes -> the end of the run
    runs: dict[int, tuple[int, bool, int]] = {}  # start of a run -> (first ')' that closes nothing, any '(' open, end)
    stack: list[int] = []
    start, loose = 0, -1
    for found in _BRACKET_OR_BLANK.finditer(text):
        here = found.start()
        if text[here] == "(":
            if here not in escaped:
                stack.append(here)
        elif text[here] == ")":
            if here not in escaped:
                if stack:
                    closes[stack.pop()] = here
                elif loose < 0:
                    loose = here
        else:
            runs[start] = (loose, bool(stack), here)
            if stack:
                left_open[stack[-1]] = here
                stack.clear()
            start, loose = found.end(), -1
    runs[start] = (loose, bool(stack), len(text))
    if stack:
        left_open[stack[-1]] = len(text)

    def after_address(blank: int) -> int:
        """From the blank that ended an address: the optional title, then the closing bracket. Its index, or -1."""
        here = _GAP.match(text, blank).end()
        opening = text[here:here + 1]
        if here > blank and opening in ('"', "'", "("):
            if opening == "(":
                end = _unescaped(text, _ROUND, here + 1, escaped)
                if end < 0 or text[end] == "(":
                    return -1
            else:
                end = here + 1
                while True:
                    end = text.find(opening, end)
                    if end < 0:
                        return -1
                    if end not in escaped:
                        break
                    end += 1
            if _BLANK_LINE.search(text, here, end) is not None:
                return -1
            here = _GAP.match(text, end + 1).end()
        return here if text[here:here + 1] == ")" else -1

    def link_end(bracket: int) -> int:
        """The index of the ')' that ends the link whose '(' is at `bracket`, or -1 when it is no link."""
        first = _GAP.match(text, bracket + 1).end()
        if text[first:first + 1] == "<":
            end = _unescaped(text, _ANGLE_STOP, first + 1, escaped)
            return after_address(end + 1) if end >= 0 and text[end] == ">" else -1
        if first == bracket + 1:  # the address starts right after the bracket, in the same run
            if bracket in closes:
                return closes[bracket]
            return after_address(left_open[bracket]) if bracket in left_open else -1
        if first not in runs:  # more blanks than a link may have here
            return -1
        loose, still_open, end = runs[first]
        if loose >= 0:
            return loose
        return -1 if still_open else after_address(end)

    kept: list[str] = []
    done = 0
    while at >= 0:
        end = link_end(at + 1) if at not in escaped else -1
        if end < 0:
            at = text.find("](", at + 1)
            continue
        kept.append(text[done:at + 1])
        done = end + 1
        at = text.find("](", done)
    kept.append(text[done:])
    return "".join(kept)


def _without_labels(text: str) -> str:
    """`text` with the label of every reference-style link taken out: `[text][label]` and `[text][]` keep
    `[text]`. A label ends at the first ']' that no backslash escapes, holds no '[' of its own and no blank line,
    and is at most 999 characters long."""
    opening = _LABEL_START.search(text)
    if opening is None:
        return text
    escaped = {found.start() + 1 for found in _ESCAPED.finditer(text)}
    kept: list[str] = []
    done = 0
    while opening is not None:
        end = _unescaped(text, _SQUARE, opening.end(), escaped)
        if (end < 0 or text[end] == "[" or end - opening.end() > _MAX_LABEL or opening.start() in escaped
                or _BLANK_LINE.search(text, opening.end(), end) is not None):
            opening = _LABEL_START.search(text, opening.start() + 1)
            continue
        kept.append(text[done:opening.start() + 1])
        done = end + 1
        opening = _LABEL_START.search(text, done)
    kept.append(text[done:])
    return "".join(kept)


def _as_rendered(text: str) -> list[str]:
    """`text` as written, and as a Markdown viewer would roughly show it: character references decoded (`&#71;`
    is "G", `&lpar;` is "(") and inline markup dropped, then tags and comments dropped too. The checks below look
    at all of them, because the same reserved words can be spelled so that the file does not contain them and the
    viewer shows them. Roughly: no list of rules follows every viewer.

    The text is read three times. First as this check has always read it: `[text](address)` becomes its text, the
    address ending at the first ')'. Then following more of the syntax: a link with a quoted title (which may
    hold a ')'), reference-style links `[text][label]` and `[text][]`, the lines that define their addresses, and
    tags with a '>' inside a quoted attribute. Then following it as a CommonMark viewer does, to the real end of
    every construct and whatever its length: comments as units, addresses with escaped or nested brackets and
    with line endings around them, labels with escaped brackets, definitions over several lines, tags of any
    length (see above _TAG_FAR). All the readings are kept, and not only the last, because a rule that follows
    more of the syntax also takes other text out of sight (a whole title, a whole line) and leaves in sight what
    a simpler rule hid, and nothing that was caught before may pass now. Readings that come out the same are
    compared once."""
    plain = html.unescape(text)
    simple = _LINK.sub(r"\1", plain).translate(_INLINE_MARKUP)
    fuller = _LINK.sub(r"\1", _LINK_TITLED.sub(r"\1", _DEFINITION.sub("", plain)))
    fuller = _REFERENCE.sub(r"\1", fuller).translate(_INLINE_MARKUP)
    far = _without_addresses(_DEFINITION_FAR.sub("", _without_comments(plain)))
    far = _without_labels(far).translate(_INLINE_MARKUP)
    readings = (text, simple, _TAG.sub("", simple), fuller, _TAG.sub("", fuller), _TAG_QUOTED.sub("", fuller),
                far, _TAG_FAR.sub("", far), _TAG_QUOTED_FAR.sub("", far))
    return list(dict.fromkeys(readings))


@functools.lru_cache(maxsize=4)
def _forms(text: str) -> tuple[str, ...]:
    """marker_form of every reading of `text`, with the terminal escape sequences removed and with them left in:
    a terminal hides a sequence whole, a language model reading the raw note sees what is inside it. Where a
    reading has no such sequence the two forms are one.

    The last few answers are kept: a proposal is checked for the marker and then for the heading, and both
    checks compare the same forms."""
    forms: dict[str, None] = {}
    for reading in _as_rendered(text):
        forms[marker_form(reading)] = None
        if _ESCAPE_SEQUENCE.search(reading) is not None:
            forms[marker_form(reading, strip_escapes=False)] = None
    return tuple(forms)


def contains_marker(text: str) -> bool:
    """True when `text` contains the writer's reserved marker, also spelled with look-alikes (see marker_form) or
    through character references and inline markup (see _as_rendered).

    Both forms are checked, with and without the escape sequences (see _forms). The upright strokes that are
    drawn like the "l" of "proposal" (a capital "I", a digit one, a bar) are read as that letter here, and not in
    marker_form, whose "i" the heading check needs."""
    return any(RESERVED_MARKER in form or RESERVED_MARKER in form.translate(_MARKER_STROKES)
               for form in _forms(text))


def contains_block_heading(text: str) -> bool:
    """True when `text` contains the heading of a writer's block, also spelled with look-alikes, character
    references or inline markup (as the marker)."""
    return any(_HEADING_FORM in form.translate(_HEADING_FOLD) for form in _forms(text))


def _storable(value: str) -> bool:
    """Postgres text is UTF-8: a lone surrogate (possible in a Python str, never in UTF-8) cannot be stored."""
    try:
        value.encode("utf-8")
    except UnicodeEncodeError:
        return False
    return True


def luhn_valid(digits: str) -> bool:
    total = 0
    for i, ch in enumerate(reversed(digits)):
        n = int(ch)
        if i % 2 == 1:
            n = n * 2 - 9 if n > 4 else n * 2
        total += n
    return total % 10 == 0


def find_credential(text: str, heuristics: bool = True) -> str | None:
    """Return the kind of credential found in `text`, or None. With heuristics=False only the known formats are
    checked, not the generic "long mixed token" and card-number rules: use it for values that are legitimately
    opaque, like an idempotency key."""
    for kind, pattern in _CREDENTIAL_PATTERNS:
        if pattern.search(text):
            return kind
    if not heuristics:
        return None
    for match in _LONG_TOKEN.finditer(text):
        run = match.group(0)
        segments = re.split(r"[^A-Za-z0-9]+", run)
        if (
            any(c.isdigit() for c in run)
            and any(c.isupper() for c in run)
            and any(c.islower() for c in run)
            and max(len(s) for s in segments) >= 20
        ):
            return "access token"
    for match in _CARD_CANDIDATE.finditer(text):
        digits = re.sub(r"\D", "", match.group(0))
        if 13 <= len(digits) <= 19 and luhn_valid(digits):
            return "payment card number"
    return None


def check_target_path(path: str) -> str:
    """Same shape rules as the proposals_target_path_shape constraint, with readable messages."""
    if not path:
        raise ProposalRejected("target_path is empty")
    if len(path) > MAX_TARGET_PATH:
        raise ProposalRejected(f"target_path is longer than {MAX_TARGET_PATH} characters")
    if path.startswith("/"):
        raise ProposalRejected("target_path must be relative to the vault root (no leading '/')")
    if ".." in path:
        raise ProposalRejected("target_path must not contain '..'")
    if "\\" in path:
        raise ProposalRejected("target_path must use '/' as separator, not '\\'")
    if _CONTROL.search(path):
        raise ProposalRejected("target_path contains control or line-separator characters")
    if not _storable(path):
        raise ProposalRejected("target_path contains characters that are not valid Unicode text (lone surrogates)")
    if any(segment in ("", ".") for segment in path.split("/")):
        raise ProposalRejected("target_path has an empty or '.' segment (for example '//', './' or a trailing '/')")
    return path


def check_note_target(path: str) -> str:
    """The three rules the writer applies to every target, on top of the shape: a note is a .md file, no segment
    is hidden, and the path holds no bidirectional control character (BIDI_CONTROLS: a name that reads in another
    order than it is stored). A proposal the writer would always refuse is refused when it is filed, before it
    takes a person's time (the writer still checks all three).

    The bidi rule is here and not in check_target_path: that one is the shape the proposals table enforces, and
    the sync reads notes by it. The table does not refuse these characters, so a proposal filed past this server
    still reaches the writer, which refuses it (bad_path). Zero-width and tag characters in a path are not refused
    by either side: the review tool shows them as escapes."""
    if any(segment.startswith(".") for segment in path.split("/")):
        raise ProposalRejected("target_path has a segment that starts with '.' (hidden files and folders such as "
                               "'.git' or '.obsidian' are not notes)")
    if any(ch in BIDI_CONTROLS for ch in path):
        raise ProposalRejected("target_path contains a bidirectional control character (such as U+202E): the name "
                               "would read in another order than it is stored")
    if not path.lower().endswith(".md"):
        raise ProposalRejected("target_path must be a Markdown note: a path that ends in '.md'")
    return path


def check_proposal(
    body: str | None,
    target_path: str | None,
    source: str | None = None,
    idempotency_key: str | None = None,
    base_hash: str | None = None,
) -> Proposal:
    body = (body or "").strip()
    target_path = (target_path or "").strip()
    source = (source or "").strip() or None
    idempotency_key = (idempotency_key or "").strip() or None
    base_hash = (base_hash or "").strip().lower() or None

    if not body:
        raise ProposalRejected("text is empty")
    if len(body) > MAX_BODY:
        raise ProposalRejected(f"text is longer than {MAX_BODY} characters: split it into several proposals")
    if contains_marker(body):
        raise ProposalRejected(f"text contains the reserved marker '{RESERVED_MARKER}' (or a look-alike of it), which "
                               "the writer uses to mark the blocks it adds: remove it and propose again")
    if contains_block_heading(body):
        raise ProposalRejected(f"text contains '{RESERVED_HEADING}' (or a look-alike of it), the heading the writer "
                               "puts on the blocks it adds: reword it and propose again")
    check_target_path(target_path)
    check_note_target(target_path)
    if source is not None and len(source) > MAX_SOURCE:
        raise ProposalRejected(f"source is longer than {MAX_SOURCE} characters")
    if idempotency_key is not None and len(idempotency_key) > MAX_IDEMPOTENCY_KEY:
        raise ProposalRejected(f"idempotency_key is longer than {MAX_IDEMPOTENCY_KEY} characters")
    if base_hash is not None and not _BASE_HASH.fullmatch(base_hash):
        raise ProposalRejected("base_hash must be the 64-character hexadecimal content_hash of the target note")

    # Postgres text cannot hold a NUL or a lone surrogate; refuse them here with a clear message (target_path is
    # covered above).
    for label, value in (("text", body), ("source", source), ("idempotency_key", idempotency_key)):
        if value and "\x00" in value:
            raise ProposalRejected(f"{label} contains a NUL character")
        if value and not _storable(value):
            raise ProposalRejected(f"{label} contains characters that are not valid Unicode text (lone surrogates)")

    checks = (("text", body, True), ("source", source, True), ("target_path", target_path, True),
              ("idempotency_key", idempotency_key, False))
    for label, value, heuristics in checks:
        if value:
            kind = find_credential(value, heuristics)
            if kind:
                raise ProposalRejected(
                    f"{label} appears to contain a credential ({kind}); credentials must never be stored in the "
                    "vault. Remove it and propose again."
                )
    return Proposal(body, target_path, source, idempotency_key, base_hash)
