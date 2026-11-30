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

Exit codes: 0 done; 1 refused by the database (stale revision, transition not allowed, not found); 2 configuration
refused (DSN missing, superuser, role not in mg_approver, cannot connect).
"""

from __future__ import annotations

import argparse
import io
import logging
import os
import shutil
import sys
from collections.abc import Callable, Mapping, Sequence
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import psycopg2
import psycopg2.extras

from .roles import RoleRefused, connect, db_error, vet_role
from .terminal import first_line, hidden_count, neutralise, rtl_count, wrap
from .writer import MARKER, contains_marker, inspect

log = logging.getLogger("memory_gate.review")

EXIT_OK, EXIT_REFUSED, EXIT_CONFIG = 0, 1, 2
TARGET_WIDTH = 48
LINE_WIDTH = 60


class ReviewConfigError(RuntimeError):
    """The tool cannot run. The message names the problem, never a DSN or a secret."""


class Refusal(RuntimeError):
    """The database refused the change. The message is safe to print."""


def _when(value: Any) -> str:
    if not isinstance(value, datetime):
        return "-"
    return value.astimezone(UTC).strftime("%Y-%m-%d %H:%M")


def _cell(value: Any, width: int | None = None) -> str:
    text = neutralise("-" if value is None else str(value), single_line=True)
    if width is not None and len(text) > width:
        text = text[: width - 3] + "..."
    return text


def _table(headers: Sequence[str], rows: Sequence[Sequence[str]]) -> list[str]:
    widths = [max([len(h)] + [len(r[i]) for r in rows]) for i, h in enumerate(headers)]
    fmt = lambda cells: "  ".join(c.ljust(w) for c, w in zip(cells, widths)).rstrip()  # noqa: E731
    return [fmt(headers)] + [fmt(r) for r in rows]


class Reviewer:
    def __init__(self, cur: Any, out: Callable[[str], None] = print) -> None:
        self.cur = cur
        self.out = out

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

    def list(self) -> int:
        self.cur.execute(
            "SELECT proposal_id, revision, created_at, consumer, target_path, body "
            "FROM mg.approval_queue ORDER BY proposal_id"
        )
        rows = self.cur.fetchall()
        if not rows:
            self.out("no pending proposals")
            return EXIT_OK
        table = [
            [str(r["proposal_id"]), str(r["revision"]), _when(r["created_at"]), _cell(r["consumer"], 24),
             _cell(r["target_path"], TARGET_WIDTH), str(len(r["body"])), first_line(r["body"], LINE_WIDTH)]
            for r in rows
        ]
        for line in _table(["ID", "REV", "CREATED (UTC)", "CONSUMER", "TARGET", "LENGTH", "FIRST LINE"], table):
            self.out(line)
        self.out(f"{len(rows)} pending; read one with: show ID, then approve/reject ID --revision REV")
        return EXIT_OK

    def _row(self, label: str, value: str, width: int) -> None:
        """One labelled line of `show`, cut by this tool into rows that fit the terminal: the first under its label,
        the others under a continuation mark. Nothing a consumer wrote can then start a row at the left margin."""
        first, *more = wrap(value, width - 14)
        self.out(f"{label + ':':<13} {first}")
        for rest in more:
            self.out(f"{'':<12}~ {rest}")

    def show(self, pid: int, vault: Path | None = None) -> int:
        row = self._pending(pid)
        state = "pending"
        if row is None:
            row = self._unwritten(pid)
            if row is None:
                self.out(f"proposal {pid} is not pending and not waiting to be written (unknown, rejected or "
                         "already written)")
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
            # Free text from the consumer, shown with who says it: "source: the writer" proves nothing.
            ("source", f"(stated by the consumer) {_cell(row['source'])}" if row.get("source") else None),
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
        width = min(max(shutil.get_terminal_size((80, 24)).columns, 40), 200)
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
        hidden = hidden_count(body)
        if hidden:
            self._row("warning", (
                f"the text contains {hidden} invisible or control character(s), shown below as escapes such as "
                "\\u200b or \\U000e0041: a person does not see them, a language model does"), width)
        if contains_marker(body):
            self._row("warning", (f"the text contains the reserved marker '{MARKER}' or the heading of a writer's "
                                  "block: the writer will refuse it"), width)
        rtl = rtl_count(body) + rtl_count(row.get("target_path")) + rtl_count(row.get("source"))
        if rtl:
            self._row("warning", (
                f"{rtl} right-to-left letter(s) (Hebrew, Arabic ...): a terminal may show the digits and "
                "punctuation next to them in another order than they are stored"), width)
        if "<!--" in body or "-->" in body:
            self._row("warning", ("the text contains an HTML comment: it is hidden when the note is rendered, and "
                                  "an assistant reading the note still sees it"), width)
        if vault is not None:
            self._row("vault", self._vault_check(vault, row), width)
        else:
            self._row("note", ("the note itself is not shown and not compared: add --vault DIR to see whether it "
                               "exists and whether base_hash matches it"), width)
        # Every row printed here carries a prefix. A line longer than the terminal is cut by this tool, not left
        # to the terminal to wrap: its further rows would start at the margin and could imitate the lines around
        # the text (a body padded with spaces up to the width, then "----- end of text -----").
        width -= 3
        self.out("----- text (each line starts with '| '; a long line continues on rows starting with '|~') -----")
        for line in neutralise(body).split("\n"):
            first, *more = wrap(line, width)
            self.out(f"| {first}")
            for rest in more:
                self.out(f"|~ {rest}")
        self.out("----- end of text -----")
        if state == "pending":
            self.out(f"approve with: approve {pid} --revision {row['revision']}   "
                     f"(or: reject {pid} --revision {row['revision']})")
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
            return "the note does not exist: the writer will create it"
        if base is None and "base_hash" in row:
            return "the note exists; no base_hash, so the text is appended without checking the note's content"
        if base is None:
            return "the note exists"
        if found.sha256 == base:
            return "the note exists and its sha256 matches base_hash"
        return "the note exists and its sha256 does NOT match base_hash: the writer will fail it (stale_base)"

    def unwritten(self) -> int:
        self.cur.execute(
            "SELECT proposal_id, revision, execution, decided_by, claimed_by, claimed_at, failure_reason, consumer, "
            "target_path FROM mg.approved_unwritten ORDER BY proposal_id"
        )
        rows = self.cur.fetchall()
        if not rows:
            self.out("nothing approved is waiting to be written")
            return EXIT_OK
        table = [
            [str(r["proposal_id"]), str(r["revision"]), r["execution"], _cell(r["consumer"], 24),
             _cell(r["target_path"], TARGET_WIDTH),
             _cell(r["claimed_by"], 24) + (f" since {_when(r['claimed_at'])}" if r["claimed_at"] else ""),
             _cell(r["failure_reason"], 80)]
            for r in rows
        ]
        for line in _table(["ID", "REV", "STATE", "CONSUMER", "TARGET", "CLAIMED BY", "FAILURE"], table):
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


def run(args: argparse.Namespace, cur: Any, out: Callable[[str], None] = print) -> int:
    reviewer = Reviewer(cur, out)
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
    if out is None:
        if isinstance(sys.stdout, io.TextIOWrapper):
            sys.stdout.reconfigure(errors="backslashreplace")
        out = print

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
            return run(args, cur, out)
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
