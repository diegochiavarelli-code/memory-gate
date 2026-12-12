"""Review: the person who approves. List and read pending proposals, approve or reject them, follow the writes.

Start: memory-gate-review <command>
    list                          pending proposals: id, revision, created, consumer, target, length, first line
    show ID [--vault DIR]         every field of one proposal, the full text included; with --vault, whether the
                                  target note exists and whether its sha256 still matches base_hash (read-only)
    approve ID --revision N       approve (the writer will apply it)
    reject ID --revision N        reject (also allowed for an approved write that is queued or failed)
    unwritten                     approved but not written yet: queued, writing (claimed) or failed, with reason
    requeue ID --revision N       send a failed write back to the writer's queue
    release ID --revision N       turn a stale claim (a writer that died) into a failed write
Configuration (environment):
    MG_APPROVER_DSN   Postgres DSN of a LOGIN role that is a member of mg_approver (and nothing more). A superuser
                      is refused.
    MG_LOG_LEVEL      DEBUG, INFO, WARNING (default), ERROR.

The revision is mandatory for every change. It is the revision you saw in `list` or `show`: if the proposal changed
since (another approver decided, the writer claimed it), the database refuses the change and nothing happens.

Everything shown that comes from a proposal (text, target path, source, consumer, failure reason) is neutralised
for the terminal (memory_gate.terminal): escape sequences, control characters and bidi controls appear as visible
escapes such as \\x1b or \\u202e, so a proposal cannot hide or rewrite part of itself on screen. The text of a
proposal is shown with every line prefixed by '| ', so it cannot imitate the lines around it.

No line of `list`, `show` and `unwritten` is left to the terminal to wrap, the tool's own lines included: `show`
cuts fields and text into rows that carry a mark of their own, `list` and `unwritten` cut every row of their
tables at the terminal's width (a cut row ends with '...'), all measured in terminal columns, not characters. The
width is the terminal's own, at most 200 columns. On a terminal the COLUMNS environment variable can only make it
narrower: a larger value (exported in a shell profile, or left from a wider window) would bring back the rows that
the terminal wraps. When the output is not a terminal the width is COLUMNS when it is set and 80 otherwise: a
script that reads the tables can ask for wider ones with it. On a terminal narrower than 40 columns the three
commands refuse to print (exit code 1): there is no room to do this.

When the output stream is not UTF-8 (a Latin-1 or C locale), everything that comes from a proposal is shown in
ASCII: each character outside it as an escape such as \\u00e9, made before the rows are measured. Left to the
stream, the escapes would be made after, and a measured row would grow past the right margin.

Exit codes: 0 done; 1 refused by the database (stale revision, transition not allowed, not found); 2 configuration
refused (DSN missing, superuser, role not in mg_approver, cannot connect).
"""

from __future__ import annotations

import argparse
import codecs
import io
import logging
import os
import re
import sys
import unicodedata
from collections.abc import Callable, Mapping, Sequence
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import psycopg2
import psycopg2.extras

from .roles import RoleRefused, connect, db_error, vet_role
from .terminal import (
    ascii_escaped,
    columns,
    cut,
    first_line,
    hidden_count,
    neutralise,
    pad,
    rtl_count,
    set_ascii_only,
    wrap,
)
from .writer import MARKER, contains_marker, inspect

log = logging.getLogger("memory_gate.review")

EXIT_OK, EXIT_REFUSED, EXIT_CONFIG = 0, 1, 2
TARGET_WIDTH = 48
LINE_WIDTH = 60
MIN_COLUMNS, MAX_COLUMNS = 40, 200  # the terminal widths `list`, `show` and `unwritten` print for
MIN_CELL = 10  # how narrow a cell of free text may become before a table row is cut at the margin instead


class ReviewConfigError(RuntimeError):
    """The tool cannot run. The message names the problem, never a DSN or a secret."""


class Refusal(RuntimeError):
    """The database refused the change. The message is safe to print."""


def _when(value: Any) -> str:
    if not isinstance(value, datetime):
        return "-"
    return value.astimezone(UTC).strftime("%Y-%m-%d %H:%M")


def _cell(value: Any, width: int | None = None) -> str:
    """A value on one line, neutralised, and cut to `width` terminal columns when a width is given."""
    text = neutralise("-" if value is None else str(value), single_line=True)
    return text if width is None else cut(text, width)


def _is_utf8(encoding: Any) -> bool:
    """Whether an output stream of this encoding writes every character as it is. A stream without an encoding
    (a text buffer in memory) takes the characters themselves: nothing is replaced there either."""
    if encoding is None:
        return True
    try:
        return codecs.lookup(encoding).name == "utf-8"
    except (LookupError, TypeError):
        return False


def _real_columns() -> int | None:
    """How many columns the terminal that standard output goes to has, asked of the terminal itself. None when
    standard output is not a terminal (a pipe, a file, a stream without a descriptor) or the terminal does not
    say (some report 0)."""
    try:
        fd = sys.stdout.fileno()
        if not os.isatty(fd):
            return None
        reported = os.get_terminal_size(fd).columns
    except (AttributeError, ValueError, OSError):
        return None
    return reported if reported > 0 else None


def _columns_variable() -> int | None:
    """The COLUMNS environment variable as a number of columns, None when it is not set to one."""
    try:
        value = int(os.environ.get("COLUMNS", ""))
    except ValueError:
        return None
    return value if value > 0 else None


def _terminal_width() -> int | None:
    """The width to print for, in columns, at most MAX_COLUMNS. None when it is narrower than MIN_COLUMNS: rows cut
    for a wider terminal would be wrapped by this one, and what a consumer wrote would start rows at the left
    margin.

    On a terminal: its own width, and COLUMNS only when that is smaller. shutil.get_terminal_size() lets COLUMNS
    win, and a shell that exports it (or a value left from a wider window) then made this tool cut its rows for a
    terminal that is not there: every row longer than the real one was wrapped, which is what the cutting is for.
    Not on a terminal: COLUMNS when set, 80 otherwise, as before. Nothing wraps a line written to a pipe or a
    file, and a script may ask for wide tables."""
    real, asked = _real_columns(), _columns_variable()
    if real is None:
        reported = asked or 80
    else:
        reported = real if asked is None else min(real, asked)
    return None if reported < MIN_COLUMNS else min(reported, MAX_COLUMNS)


# What terminal.neutralise() writes for a character it hides: a backslash, then xHH, uHHHH or UHHHHHHHH with the
# digits in lower case. A proposal can hold these very characters, and on screen the two cannot be told apart.
_ESCAPE_LOOK_ALIKE = re.compile(r"\\(?:x[0-9a-f]{2}|u[0-9a-f]{4}|U[0-9a-f]{8})")
# Combining marks that are drawn across the letter before them (canonical combining class 1, Overlay: strokes,
# slashes, the vertical and ring overlays), on top of the enclosing ones (category Me: circles, squares, keycaps).
# Both are recognised from the Unicode data of the running Python, not from a list. A struck or boxed letter can
# read as another letter, or as deleted text.
_OVERLAY_CLASS = 1
MARK_STACK = 3  # this many combining marks on one character, or more, is announced


def escape_look_alikes(*texts: str | None) -> int:
    """How many pieces of the texts are spelled like one of this tool's escapes, with characters of their own."""
    return sum(len(_ESCAPE_LOOK_ALIKE.findall(text)) for text in texts if text)


def covering_marks(*texts: str | None) -> tuple[int, int]:
    """(combining marks that overlay or enclose the character before them, characters that carry MARK_STACK or
    more combining marks) in the texts."""
    covering = stacks = 0
    for text in texts:
        run = 0
        for ch in text or "":
            category = unicodedata.category(ch)
            if category == "Me" or unicodedata.combining(ch) == _OVERLAY_CLASS:
                covering += 1
            run = run + 1 if category in ("Mn", "Me") else 0
            if run == MARK_STACK:
                stacks += 1
    return covering, stacks


def _table(headers: Sequence[str], rows: Sequence[Sequence[str]], width: int,
           flexible: Sequence[int] = ()) -> list[str]:
    """The rows of a table, none wider than `width` terminal columns.

    Cells are measured and padded in terminal columns: padded by characters, a cell of fullwidth letters pushed
    the rest of its row to the right, and a row longer than the terminal is wrapped by it, so that a cell a
    consumer wrote (a target path padded with spaces, then 'approve with: ...' as the first line) started a
    terminal row at the left margin, where it read as a line of this tool.

    When the table is wider than the terminal, the `flexible` columns (the ones that hold free text) give way
    first, the widest one column at a time, down to MIN_CELL. If that is not enough the row is cut at the margin.
    A cell or a row that was cut ends with '...'."""
    widths = [max([columns(h)] + [columns(r[i]) for r in rows]) for i, h in enumerate(headers)]
    excess = sum(widths) + 2 * (len(widths) - 1) - width
    while excess > 0 and flexible:
        widest = max(flexible, key=lambda i: widths[i])
        if widths[widest] <= MIN_CELL:
            break
        widths[widest] -= 1
        excess -= 1
    fmt = lambda cells: cut("  ".join(pad(cut(c, w), w) for c, w in zip(cells, widths)).rstrip(), width)  # noqa: E731
    return [fmt(headers)] + [fmt(r) for r in rows]


class Reviewer:
    def __init__(self, cur: Any, out: Callable[[str], None] = print, ascii_only: bool = False) -> None:
        self.cur = cur
        self.out = out
        self.ascii_only = ascii_only  # the output stream is not UTF-8 (see main): said once in `show`

    def _say(self, text: str, width: int) -> None:
        """A line of the tool's own, cut by the tool into rows that fit the terminal, like everything else: a line
        of the tool that the terminal wraps makes the rows after it harder to trust."""
        for row in wrap(text, width):
            self.out(row)

    # -- reads

    def _pending(self, pid: int) -> dict[str, Any] | None:
        self.cur.execute("SELECT * FROM mg.approval_queue WHERE proposal_id = %s", (pid,))
        return self.cur.fetchone()

    def _unwritten(self, pid: int) -> dict[str, Any] | None:
        self.cur.execute("SELECT * FROM mg.approved_unwritten WHERE proposal_id = %s", (pid,))
        return self.cur.fetchone()

    def _state(self, pid: int) -> tuple[str, int] | None:
        """(state, revision) as far as the approver can see, or None when it is in neither queue."""
        row = self._pending(pid)
        if row is not None:
            return "pending", row["revision"]
        row = self._unwritten(pid)
        if row is not None:
            return f"approved/{row['execution']}", row["revision"]
        return None

    def _width(self) -> int | None:
        """The width to print for, or None after saying why nothing is printed."""
        width = _terminal_width()
        if width is None:
            # One line on purpose: it is all the command prints, and nobody knows how to cut for this terminal.
            self.out(f"this terminal is narrower than {MIN_COLUMNS} columns: nothing is shown, because the rows "
                     "of a proposal could not be kept apart in so little room. Make the window wider and run the "
                     "command again")
        return width

    def list(self) -> int:
        width = self._width()
        if width is None:
            return EXIT_REFUSED
        self.cur.execute(
            "SELECT proposal_id, revision, created_at, consumer, target_path, body "
            "FROM mg.approval_queue ORDER BY proposal_id"
        )
        rows = self.cur.fetchall()
        if not rows:
            self._say("no pending proposals", width)
            return EXIT_OK
        table = [
            [str(r["proposal_id"]), str(r["revision"]), _when(r["created_at"]), _cell(r["consumer"], 24),
             _cell(r["target_path"], TARGET_WIDTH), str(len(r["body"])), first_line(r["body"], LINE_WIDTH)]
            for r in rows
        ]
        headers = ["ID", "REV", "CREATED (UTC)", "CONSUMER", "TARGET", "LENGTH", "FIRST LINE"]
        for line in _table(headers, table, width, flexible=(3, 4, 6)):
            self.out(line)
        self._say(f"{len(rows)} pending; read one with: show ID, then approve/reject ID --revision REV", width)
        return EXIT_OK

    def _row(self, label: str, value: str, width: int) -> None:
        """One labelled line of `show`, cut by this tool into rows that fit the terminal: the first under its label,
        the others under a continuation mark. Nothing a consumer wrote can then start a row at the left margin."""
        first, *more = wrap(value, width - 14)
        self.out(f"{label + ':':<13} {first}")
        for rest in more:
            self.out(f"{'':<12}~ {rest}")

    def show(self, pid: int, vault: Path | None = None) -> int:
        width = self._width()
        if width is None:
            return EXIT_REFUSED
        row = self._pending(pid)
        state = "pending"
        if row is None:
            row = self._unwritten(pid)
            if row is None:
                self._say(f"proposal {pid} is not pending and not waiting to be written (unknown, rejected or "
                          "already written)", width)
                return EXIT_REFUSED
            state = f"approved/{row['execution']}"
        body = row["body"]
        fields = [
            ("proposal", str(pid)),
            ("revision", str(row["revision"])),
            ("state", state),
            ("created", _when(row.get("created_at")) + " UTC" if row.get("created_at") else None),
            ("consumer", _cell(row["consumer"])),
            ("target_path", _cell(row["target_path"])),
            # With right-to-left letters in it, a terminal may draw the segments of a path in another order than
            # they are stored ('Projects/<Hebrew>/2026.md'). The row below repeats it without a single letter the
            # terminal could reorder: that one is read left to right as it is stored.
            ("escaped", ascii_escaped(row["target_path"]) if rtl_count(row["target_path"]) else None),
            # Free text from the consumer, shown with who says it: "source: the writer" proves nothing.
            ("source", f"(stated by the consumer) {_cell(row['source'])}" if row.get("source") else None),
            ("escaped", (f"(stated by the consumer) {ascii_escaped(row['source'])}"
                         if rtl_count(row.get("source")) else None)),
            ("base_hash", _cell(row["base_hash"]) if "base_hash" in row else None),
            ("decided_by", _cell(row["decided_by"]) if "decided_by" in row else None),
            ("claimed_by", _cell(row["claimed_by"]) if row.get("claimed_by") else None),
            ("claimed_at", _when(row["claimed_at"]) + " UTC" if row.get("claimed_at") else None),
            ("failure", _cell(row["failure_reason"]) if row.get("failure_reason") else None),
            ("length", f"{len(body)} characters, {body.count(chr(10)) + 1} line(s)"),
        ]
        # Every field is cut by this tool, like the text below: `source` and `target_path` come from the consumer,
        # and one of them padded with spaces up to the terminal's width would otherwise put what follows at the
        # left margin, where it reads as a line of this tool (another field, or an "approve with:" line).
        for label, value in fields:
            if value is not None:
                self._row(label, value, width)
        scope, reads = row.get("target_scope"), row.get("consumer_reads_target")
        if scope is not None and reads is not True:
            self._row("warning", (
                f"the target note is in scope {_cell(scope)}, which this consumer cannot read"
                + ("" if reads is False else " (its role no longer exists)")
                + ": once approved, the outcome tells it that the note exists"
                + (", and whether the base_hash it sent matches the note" if row.get("base_hash") else "")), width)
        elif "target_scope" in row and scope is None:
            # Not a warning, and not nothing either: without this row, silence read as "no reserved scope here".
            self._row("note", (
                "the database has no note at this path (a new note, or one not copied yet): the scope it will get "
                "is decided by the sync's rules for this path, which this tool does not know"), width)
        if scope is None and row.get("target_folder_reserved") is True:
            # What the database does know about a note that is not there yet: its neighbours. (A column of the
            # two queue views; a row without it, from a schema that has not got it, says nothing here.)
            self._row("warning", (
                "the folder of the target holds notes in a scope other than 'public': a new note there may be "
                "given that scope by the sync"), width)
        hidden = hidden_count(body)
        if hidden:
            self._row("warning", (
                f"the text contains {hidden} invisible or control character(s), shown below as escapes such as "
                "\\u200b or \\U000e0041: a person does not see them, a language model does"), width)
        shown_fields = (body, row.get("target_path"), row.get("source"))
        look_alikes = escape_look_alikes(*shown_fields)
        if look_alikes:
            self._row("warning", (
                f"{look_alikes} literal sequence(s) that look like this tool's escapes (a backslash, then x, u or "
                "U and hexadecimal digits) in the text, the target path or the source: where one appears, the "
                "proposal may hold the backslash, the letter and the digits themselves, or the hidden character. "
                "This tool shows both the same way"), width)
        covering, stacks = covering_marks(*shown_fields)
        if covering or stacks:
            found = ([f"{covering} combining mark(s) that strike through or enclose the character before them"]
                     if covering else [])
            found += [f"{stacks} character(s) that carry {MARK_STACK} or more combining marks"] if stacks else []
            self._row("warning", (
                " and ".join(found) + ", in the text, the target path or the source: a terminal may draw such "
                "marks over the characters around them or leave them out, so what is read here may not be what "
                "the note will show"), width)
        if contains_marker(body):
            self._row("warning", (f"the text contains the reserved marker '{MARKER}' or the heading of a writer's "
                                  "block: the writer will refuse it"), width)
        rtl_fields = rtl_count(row.get("target_path")) + rtl_count(row.get("source"))
        rtl = rtl_count(body) + rtl_fields
        if rtl:
            self._row("warning", (
                f"{rtl} right-to-left character(s) (Hebrew or Arabic letters, Arabic-Indic digits): a terminal "
                "may show the digits and punctuation next to them in another order than they are stored"
                + ("; the rows labelled 'escaped' repeat the path or the source in the order it is stored, every "
                   "character outside ASCII as an escape" if rtl_fields else "")), width)
        if "<!--" in body or "-->" in body:
            self._row("warning", ("the text contains an HTML comment: it is hidden when the note is rendered, and "
                                  "an assistant reading the note still sees it"), width)
        if vault is not None:
            self._row("vault", self._vault_check(vault, row), width)
        else:
            self._row("note", ("the note itself is not shown and not compared: add --vault DIR to see whether it "
                               "exists and whether base_hash matches it"), width)
        if self.ascii_only:
            self._row("note", ("the output is not UTF-8: every character outside ASCII is shown as an escape such "
                               "as \\u00e9, in the fields above and in the text below"), width)
        self._row("note", ("below, every line of the text starts with '| '; a long line continues on rows that "
                           "start with '|~'"), width)
        # Every row printed here carries a prefix. A line longer than the terminal is cut by this tool, not left
        # to the terminal to wrap: its further rows would start at the margin and could imitate the lines around
        # the text (a body padded with spaces up to the width, then "----- end of text -----").
        # The two lines around the text are short on purpose (they fit the narrowest terminal this tool prints
        # for, so each is one row and can be looked for as it is), and the explanation that used to stand in the
        # first one, 95 columns of it, is the note above.
        self._say("----- text -----", width)
        for line in neutralise(body).split("\n"):
            first, *more = wrap(line, width - 3)
            self.out(f"| {first}")
            for rest in more:
                self.out(f"|~ {rest}")
        self._say("----- end of text -----", width)
        if state == "pending":
            # One command on each line, under a label like the fields: with the two on one line (66 columns and
            # more) the terminal cut it wherever its margin was.
            self._row("approve with", f"approve {pid} --revision {row['revision']}", width)
            self._row("reject with", f"reject {pid} --revision {row['revision']}", width)
        return EXIT_OK

    @staticmethod
    def _vault_check(vault: Path, row: Mapping[str, Any]) -> str:
        found = inspect(vault, row["target_path"])
        base = row.get("base_hash")
        if found.refused:
            return f"the writer would refuse this target ({_cell(found.refused)})"
        if not found.exists:
            if base:
                return "the note does not exist but base_hash is set: the writer will fail it (target_missing)"
            # This command looks at the folder and knows nothing of git, which the writer does ask.
            return ("the note does not exist: the writer will create it, unless git still has it in the last "
                    "commit (deleted from the folder and not committed): then it fails (target_uncommitted)")
        if base is None and "base_hash" in row:
            return "the note exists; no base_hash, so the text is appended without checking the note's content"
        if base is None:
            return "the note exists"
        if found.sha256 == base:
            return "the note exists and its sha256 matches base_hash"
        return "the note exists and its sha256 does NOT match base_hash: the writer will fail it (stale_base)"

    def unwritten(self) -> int:
        width = self._width()
        if width is None:
            return EXIT_REFUSED
        self.cur.execute(
            "SELECT proposal_id, revision, execution, decided_by, claimed_by, claimed_at, failure_reason, consumer, "
            "target_path FROM mg.approved_unwritten ORDER BY proposal_id"
        )
        rows = self.cur.fetchall()
        if not rows:
            self._say("nothing approved is waiting to be written", width)
            return EXIT_OK
        table = [
            [str(r["proposal_id"]), str(r["revision"]), r["execution"], _cell(r["consumer"], 24),
             _cell(r["target_path"], TARGET_WIDTH),
             _cell(r["claimed_by"], 24) + (f" since {_when(r['claimed_at'])}" if r["claimed_at"] else ""),
             _cell(r["failure_reason"], 80)]
            for r in rows
        ]
        headers = ["ID", "REV", "STATE", "CONSUMER", "TARGET", "CLAIMED BY", "FAILURE"]
        for line in _table(headers, table, width, flexible=(3, 4, 5, 6)):
            self.out(line)
        return EXIT_OK

    # -- changes

    def _change(self, verb: str, pid: int, revision: int, query: str, params: tuple) -> int:
        try:
            self.cur.execute(query, params)
            row = self.cur.fetchone()
        except psycopg2.Error as exc:
            raise Refusal(self._explain(verb, pid, revision, exc)) from None
        return next(iter(row.values()))

    def _explain(self, verb: str, pid: int, revision: int, exc: psycopg2.Error) -> str:
        code = getattr(exc, "pgcode", None) or ""
        try:
            current = self._state(pid)
        except psycopg2.Error:
            current = None
        if code == "MG404":
            return f"proposal {pid} not found"
        if code == "MG409":
            if current is not None:
                return (f"the proposal changed since you looked at it (revision is now {current[1]}, state "
                        f"{current[0]}), run show again")
            return ("the proposal changed since you looked at it (it is no longer pending or waiting to be "
                    "written), run show again")
        if code == "MG422":
            if verb == "release" and current is not None and current[0] == "approved/writing":
                return (f"the claim on proposal {pid} is not stale yet: wait until it is older than the claim "
                        "timeout (settings.claim_timeout_minutes)")
            if current is not None and current[0] == "approved/writing":
                return f"cannot {verb} proposal {pid}: the writer is writing it right now"
            state = current[0] if current is not None else "rejected or written"
            return f"cannot {verb} proposal {pid}: it is {state}"
        if code == "42501":
            return f"this role may not {verb} (is it a member of mg_approver?)"
        db_error(log, exc, verb)
        return f"the database refused to {verb} proposal {pid} (sqlstate {code or '-'})"

    def decide(self, pid: int, revision: int, decision: str) -> int:
        verb = "approve" if decision == "approved" else "reject"
        before = self._unwritten(pid) if decision == "rejected" else None  # None: it was pending
        new = self._change(verb, pid, revision, "SELECT mg.decide(%s, %s, %s)", (pid, decision, revision))
        if decision == "approved":
            after = "it is queued for the writer"
        elif before is not None and before.get("execution") == "failed":
            # A claim released while the writer was still at work ends as "failed", and the block may be in the
            # note all the same (a rejection changes the record, not the vault).
            after = ("the writer will not try it again. If the failure was a released claim, the block may already "
                     "be in the note: look at the note before relying on this")
        else:
            after = "it will not be written"
        self.out(f"proposal {pid} {decision} (revision now {new}): {after}")
        return EXIT_OK

    def requeue(self, pid: int, revision: int) -> int:
        new = self._change("requeue", pid, revision, "SELECT mg.requeue(%s, %s)", (pid, revision))
        self.out(f"proposal {pid} requeued (revision now {new}): the writer will try it again")
        return EXIT_OK

    def release(self, pid: int, revision: int) -> int:
        new = self._change("release", pid, revision, "SELECT mg.release_stale(%s, %s)", (pid, revision))
        self.out(f"proposal {pid}: stale claim released, now approved/failed (revision now {new}); requeue or "
                 "reject it")
        return EXIT_OK


# ---------------------------------------------------------------------------------------------------------- CLI


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="memory-gate-review",
        description="Review Memory Gate proposals (configuration from MG_APPROVER_DSN).",
    )
    sub = parser.add_subparsers(dest="command", required=True, metavar="COMMAND")
    sub.add_parser("list", help="pending proposals")
    show = sub.add_parser("show", help="one proposal with its full text")
    show.add_argument("id", type=int)
    show.add_argument("--vault", type=Path, metavar="DIR",
                      help="check the target note in this vault folder (read-only)")
    sub.add_parser("unwritten", help="approved proposals not written yet (queued, writing, failed)")
    for name, text in (("approve", "approve a pending proposal"), ("reject", "reject a proposal"),
                       ("requeue", "send a failed write back to the queue"),
                       ("release", "release a stale claim (the item becomes failed)")):
        cmd = sub.add_parser(name, help=text)
        cmd.add_argument("id", type=int)
        cmd.add_argument("--revision", type=int, required=True, metavar="N",
                         help="the revision shown by list/show/unwritten")
    return parser


def run(args: argparse.Namespace, cur: Any, out: Callable[[str], None] = print, ascii_only: bool = False) -> int:
    reviewer = Reviewer(cur, out, ascii_only)
    if args.command == "list":
        return reviewer.list()
    if args.command == "show":
        return reviewer.show(args.id, args.vault)
    if args.command == "unwritten":
        return reviewer.unwritten()
    if args.command == "approve":
        return reviewer.decide(args.id, args.revision, "approved")
    if args.command == "reject":
        return reviewer.decide(args.id, args.revision, "rejected")
    if args.command == "requeue":
        return reviewer.requeue(args.id, args.revision)
    if args.command == "release":
        return reviewer.release(args.id, args.revision)
    raise AssertionError(args.command)


def main(argv: list[str] | None = None, env: Mapping[str, str] | None = None,
         out: Callable[[str], None] | None = None) -> int:
    args = _parser().parse_args(argv)
    env = os.environ if env is None else env
    ascii_only = False
    if out is None:
        if isinstance(sys.stdout, io.TextIOWrapper):
            sys.stdout.reconfigure(errors="backslashreplace")
        out = print
        # A stream that is not UTF-8 replaces what it cannot write with an escape several columns long, after the
        # rows were measured. So for such a stream everything that comes from a proposal is escaped to ASCII
        # first (terminal.set_ascii_only): the backslashreplace above then has nothing left to replace.
        ascii_only = not _is_utf8(getattr(sys.stdout, "encoding", None))
    before = set_ascii_only(ascii_only)
    try:
        return _main(args, env, out, ascii_only)
    finally:
        set_ascii_only(before)


def _main(args: argparse.Namespace, env: Mapping[str, str], out: Callable[[str], None], ascii_only: bool) -> int:
    level = env.get("MG_LOG_LEVEL", "WARNING").strip().upper() or "WARNING"
    if level not in ("DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"):
        print("memory-gate-review: MG_LOG_LEVEL must be DEBUG, INFO, WARNING, ERROR or CRITICAL", file=sys.stderr)
        return EXIT_CONFIG
    logging.basicConfig(level=level, format="%(levelname)s %(name)s %(message)s")
    log.setLevel(level)

    dsn = env.get("MG_APPROVER_DSN", "").strip()
    if not dsn:
        log.error("refused: MG_APPROVER_DSN is missing or empty")
        return EXIT_CONFIG
    if args.command == "show" and args.vault is not None and not args.vault.is_dir():
        log.error("refused: --vault is not a readable folder")
        return EXIT_CONFIG
    try:
        conn = connect(dsn, "MG_APPROVER_DSN", "memory-gate-review")
    except RoleRefused as exc:
        log.error("refused: %s", exc)
        return EXIT_CONFIG
    try:
        with conn.cursor() as plain:
            vet_role(plain, "mg_approver", "MG_APPROVER_DSN")
        with conn.cursor(cursor_factory=psycopg2.extras.RealDictCursor) as cur:
            return run(args, cur, out, ascii_only)
    except RoleRefused as exc:
        log.error("refused: %s", exc)
        return EXIT_CONFIG
    except Refusal as exc:
        print(f"memory-gate-review: refused: {exc}", file=sys.stderr)
        return EXIT_REFUSED
    except psycopg2.Error as exc:
        db_error(log, exc, args.command)
        return EXIT_REFUSED
    finally:
        conn.close()


def cli() -> None:
    sys.exit(main())


if __name__ == "__main__":
    cli()
