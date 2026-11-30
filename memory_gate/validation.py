"""Checks on proposals before they reach the database.

The database enforces the same shape rules (schema/002_proposals.sql); checking here first gives the client an
understandable message and keeps credentials out of the database entirely. Rejection messages name the kind of
problem, never the offending value.
"""

from __future__ import annotations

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
# The writer marks the blocks it appends with this string (memory_gate/writer.py); a text that contains it could
# fake a block, so it is refused here and again by the writer, also when it is spelled with look-alikes (see
# marker_form).
RESERVED_MARKER = "memory-gate:proposal="
# The heading the writer puts on every block: "## Added via Memory Gate (date UTC, proposal N, from consumer)".
# Rendered Markdown hides the comment markers, so this line is what tells a reader where a block came from; a text
# that carries its own could pass for the block of another proposal or another consumer. Refused like the marker.
RESERVED_HEADING = "Added via Memory Gate ("
_HEADING_FORM = "addedviamemorygate("
# In marker_form a Greek iota reads as "l" (for "proposal"); the heading has an "i" and no "l", so for this check
# every upright stroke reads as "i".
_HEADING_FOLD = str.maketrans({"l": "i", "1": "i", "|": "i", "\u0131": "i", "\u0456": "i"})
_BASE_HASH = re.compile(r"^[0-9a-f]{64}$")

# Look-alikes that NFKC leaves alone. Dashes: every Unicode hyphen and dash reads as '-'. Letters: the Cyrillic,
# Greek and Latin letters that are drawn like the letters of the marker in common fonts. Blank letters: characters
# of category Lo that render as nothing. The table only has to cover the marker; it is not a general confusables map.
_MARKER_FOLD = str.maketrans(
    {
        **dict.fromkeys("\u2010\u2011\u2012\u2013\u2014\u2015\u2043\u2212\u2e3a\u2e3b\ufe58\ufe63\uff0d", "-"),
        **dict.fromkeys("\u0430\u0251\u03b1", "a"),  # Cyrillic a, Latin alpha, Greek alpha
        **dict.fromkeys("\u0501", "d"),  # Cyrillic komi de (for the heading, see RESERVED_HEADING)
        **dict.fromkeys("\u0435", "e"),  # Cyrillic ie
        **dict.fromkeys("\u0261", "g"),  # Latin script g
        **dict.fromkeys("\u04cf\u03b9", "l"),  # Cyrillic palochka, Greek iota (after case folding)
        **dict.fromkeys("\u043e\u03bf\u0585", "o"),  # Cyrillic o, Greek omicron, Armenian oh
        **dict.fromkeys("\u0440\u03c1", "p"),  # Cyrillic er, Greek rho
        **dict.fromkeys("\u0455", "s"),  # Cyrillic dze
        **dict.fromkeys("\u03bd\u0475", "v"),  # Greek nu, Cyrillic izhitsa (for the heading)
        **dict.fromkeys("\u0443\u04af", "y"),  # Cyrillic u, Cyrillic straight u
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


_LINK = re.compile(r"\[([^\]\n]{0,300})\]\([^)\n]{0,2000}\)")  # [text](address): a viewer shows the text
_TAG = re.compile(r"<[^<>]{0,2000}>")  # an HTML tag or comment: a viewer shows nothing of it
_INLINE_MARKUP = str.maketrans("", "", "*_`~\\[]")  # emphasis, code, strike-through, escapes, loose brackets


def _as_rendered(text: str) -> list[str]:
    """`text` as written, and twice as a Markdown viewer would roughly show it: character references decoded
    (`&#71;` is "G", `&lpar;` is "(") and inline markup dropped, then tags and comments dropped too. The checks
    below look at all three, because the same reserved words can be spelled so that the file does not contain
    them and the viewer shows them. Roughly: no list of rules follows every viewer."""
    shown = _LINK.sub(r"\1", html.unescape(text)).translate(_INLINE_MARKUP)
    return [text, shown, _TAG.sub("", shown)]


def contains_marker(text: str) -> bool:
    """True when `text` contains the writer's reserved marker, also spelled with look-alikes (see marker_form) or
    through character references and inline markup (see _as_rendered).

    Both forms are checked, with and without the escape sequences: a terminal hides a sequence whole, a language
    model reading the raw note sees what is inside it."""
    return any(RESERVED_MARKER in marker_form(variant, strip_escapes=s)
               for variant in _as_rendered(text) for s in (True, False))


def contains_block_heading(text: str) -> bool:
    """True when `text` contains the heading of a writer's block, also spelled with look-alikes, character
    references or inline markup (as the marker)."""
    return any(_HEADING_FORM in marker_form(variant, strip_escapes=s).translate(_HEADING_FOLD)
               for variant in _as_rendered(text) for s in (True, False))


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
    """The two rules the writer applies to every target, on top of the shape: a note is a .md file, and no segment
    is hidden. A proposal the writer would always refuse is refused when it is filed, before it takes a person's
    time (the writer still checks both)."""
    if any(segment.startswith(".") for segment in path.split("/")):
        raise ProposalRejected("target_path has a segment that starts with '.' (hidden files and folders such as "
                               "'.git' or '.obsidian' are not notes)")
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
