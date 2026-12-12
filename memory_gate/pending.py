"""Pending: say, in one line and an exit code, whether proposals wait for a person. Made for a scheduled job.

Start: memory-gate-pending [--json | --quiet] [--older-than MINUTES]
    --json                 one JSON object instead of the line: total, oldest, per consumer
    --quiet                print nothing on standard output; the exit code is the answer
    --older-than MINUTES   count only proposals that have been pending for at least that long
Configuration (environment):
    MG_PENDING_DSN    Postgres DSN of a LOGIN role that is a member of mg_notifier and of nothing more. The login
                      role of an approver works too. A role that is more than one of the two is refused: a
                      superuser, a role with another attribute or another mg_* or pg_* role, the schema owner.
    MG_LOG_LEVEL      DEBUG, INFO, WARNING (default), ERROR.

Nothing announces a new proposal, and this tool does not either: it makes the approval queue observable, and the
operator's own tools deliver the news (`memory-gate-pending || <your notifier>` in a crontab, see
docs/operations.md). There is no network code here beyond the one database connection.

The role needs very little: mg.pending_summary() returns, per consumer, how many proposals wait and since when.
No text, no target path, no source, no id reaches this process, so none can reach a mail or a chat room through
it. The consumer names are database role names; in the line they are neutralised for the terminal
(memory_gate.terminal), in the JSON object every control and non-ASCII character is a \\u escape.

Output, on standard output:
    3 proposals wait for review (oldest since 2026-03-02 09:15 UTC; alice 2, bob 1)
    no proposal waits for review
Errors go to standard error and never show a DSN, a password or a database error message.

Exit codes: 0 nothing waits; 10 something waits; 1 database or permission error (no connection, the role may not
call mg.pending_summary, schema/004_pending.sql not applied); 2 configuration or usage error (MG_PENDING_DSN
missing or not a connection string, a role that is more than a notifier or an approver, a bad option).
"""

from __future__ import annotations

import argparse
import io
import json
import logging
import os
import sys
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

import psycopg2
import psycopg2.extensions

from .roles import NotAMember, RoleRefused, connect, db_error
from .roles import vet_role as roles_vet_role
from .terminal import cut, neutralise

log = logging.getLogger("memory_gate.pending")

# 10 for "something waits": 1 and 2 keep the meaning they have in a shell and in the other tools (an error, a
# usage error), so that a job can tell "go and look" from "the check itself is broken".
EXIT_NONE, EXIT_ERROR, EXIT_CONFIG, EXIT_PENDING = 0, 1, 2, 10
ENV_DSN = "MG_PENDING_DSN"
MAX_MINUTES = 2**31 - 1  # the function takes an integer
SHOWN_CONSUMERS = 8  # the line is read in a notification: the rest are summed up
NAME_WIDTH = 64  # terminal columns. A role name is at most 63 bytes; neutralised, a hostile one is several times that
INSUFFICIENT_PRIVILEGE, UNDEFINED_FUNCTION = "42501", "42883"


@dataclass(frozen=True)
class Waiting:
    consumer: str
    pending: int
    oldest: datetime


def _plural(n: int, word: str) -> str:
    return f"{n} {word}" if n == 1 else f"{n} {word}s"


def _name(consumer: str) -> str:
    """A consumer's role name as one piece of a terminal line: neutralised, and cut when it is very long. Cut by
    terminal columns, like the review tool cuts (terminal.cut), not by characters: a name of fullwidth letters or
    emoji takes two columns for each, and was let through at twice the width meant here."""
    return cut(neutralise(consumer, single_line=True), NAME_WIDTH)


def _iso(value: datetime) -> str:
    return value.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


@dataclass(frozen=True)
class Summary:
    """What mg.pending_summary returned: counts and timestamps per consumer, nothing of the proposals themselves."""

    consumers: tuple[Waiting, ...]  # most proposals first, then by name
    older_than: int = 0

    @property
    def total(self) -> int:
        return sum(c.pending for c in self.consumers)

    @property
    def oldest(self) -> datetime | None:
        return min((c.oldest for c in self.consumers), default=None)

    @property
    def exit_code(self) -> int:
        return EXIT_PENDING if self.total else EXIT_NONE

    def line(self) -> str:
        age = f"for {_plural(self.older_than, 'minute')} or more" if self.older_than else ""
        if not self.total:
            return "no proposal waits for review" + (f" ({age})" if age else "")
        shown = [f"{_name(c.consumer)} {c.pending}" for c in self.consumers[:SHOWN_CONSUMERS]]
        rest = self.consumers[SHOWN_CONSUMERS:]
        if rest:
            shown.append(f"and {_plural(len(rest), 'more consumer')} with {sum(c.pending for c in rest)}")
        details = [age] if age else []
        details += [f"oldest since {self.oldest.astimezone(UTC).strftime('%Y-%m-%d %H:%M')} UTC", ", ".join(shown)]
        verb = "waits" if self.total == 1 else "wait"
        return f"{_plural(self.total, 'proposal')} {verb} for review ({'; '.join(details)})"

    def as_json(self) -> str:
        data = {
            "total": self.total,
            "oldest": _iso(self.oldest) if self.oldest is not None else None,
            "older_than_minutes": self.older_than,
            "consumers": [{"consumer": c.consumer, "pending": c.pending, "oldest": _iso(c.oldest)}
                          for c in self.consumers],
        }
        # ensure_ascii escapes every control and non-ASCII character of a consumer name except DEL: the object
        # can be printed on a terminal or pasted into a message as it is.
        return json.dumps(data, ensure_ascii=True).replace("\x7f", "\\u007f")


def vet_role(cur: Any) -> None:
    """The rule of every tool (roles.vet_role), for the one group this job holds: mg_notifier, or mg_approver, the
    documented alternative for a deployment without a notifier role. Never both, and nothing on top of either: a
    superuser, another attribute, another mg_* role, a predefined role, the owner of the schema, and a role that
    holds in schema mg a privilege its group does not or owns something there, are refused
    (RoleRefused). A role that can use neither group is roles.NotAMember: main() answers it as the database would
    have, with exit code 1, because it could not have called the function anyway.
    """
    cur.execute("SELECT g.rolname FROM pg_catalog.pg_roles g WHERE g.rolname IN ('mg_notifier', 'mg_approver') "
                "AND pg_catalog.pg_has_role(session_user, g.oid, 'USAGE')")
    usable = {r[0] for r in cur.fetchall()}
    roles_vet_role(cur, "mg_notifier" if "mg_notifier" in usable or not usable else "mg_approver", ENV_DSN)


def read_summary(cur: Any, older_than: int = 0) -> Summary:
    cur.execute("SELECT consumer, pending, oldest FROM mg.pending_summary(%s)", (older_than,))
    rows = [Waiting(str(consumer), int(pending), oldest) for consumer, pending, oldest in cur.fetchall()]
    rows.sort(key=lambda c: (-c.pending, c.consumer))
    return Summary(tuple(rows), older_than)


# ---------------------------------------------------------------------------------------------------------- CLI


def _minutes(value: str) -> int:
    try:
        minutes = int(value)
    except ValueError:
        raise argparse.ArgumentTypeError("MINUTES must be a whole number") from None
    if not 0 <= minutes <= MAX_MINUTES:
        raise argparse.ArgumentTypeError(f"MINUTES must be between 0 and {MAX_MINUTES}")
    return minutes


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="memory-gate-pending",
        description="Say whether Memory Gate proposals wait for review (configuration from MG_PENDING_DSN). "
        "Exit codes: 0 nothing waits, 10 something waits, 1 database or permission error, 2 configuration or "
        "usage error.",
    )
    form = parser.add_mutually_exclusive_group()
    form.add_argument("--json", action="store_true", help="print one JSON object: total, oldest, per consumer")
    form.add_argument("--quiet", action="store_true", help="print nothing on standard output: exit code only")
    parser.add_argument("--older-than", type=_minutes, default=0, metavar="MINUTES",
                        help="count only proposals pending for at least MINUTES (default 0: all)")
    return parser


def main(argv: list[str] | None = None, env: Mapping[str, str] | None = None,
         out: Callable[[str], None] | None = None) -> int:
    args = _parser().parse_args(argv)  # a bad option exits 2, like every other usage error
    env = os.environ if env is None else env
    if out is None:
        if isinstance(sys.stdout, io.TextIOWrapper):
            sys.stdout.reconfigure(errors="backslashreplace")
        out = print

    level = env.get("MG_LOG_LEVEL", "WARNING").strip().upper() or "WARNING"
    if level not in ("DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"):
        print("memory-gate-pending: MG_LOG_LEVEL must be DEBUG, INFO, WARNING, ERROR or CRITICAL", file=sys.stderr)
        return EXIT_CONFIG
    logging.basicConfig(level=level, format="%(levelname)s %(name)s %(message)s")
    log.setLevel(level)

    dsn = env.get(ENV_DSN, "").strip()
    if not dsn:
        log.error("refused: %s is missing or empty", ENV_DSN)
        return EXIT_CONFIG
    try:
        psycopg2.extensions.parse_dsn(dsn)
    except psycopg2.ProgrammingError:
        log.error("refused: %s is not a valid Postgres connection string", ENV_DSN)
        return EXIT_CONFIG
    try:
        # A short timeout: the job runs every few minutes and must not pile up behind a busy database.
        conn = connect(dsn, ENV_DSN, "memory-gate-pending", statement_timeout_ms=10_000)
    except RoleRefused as exc:
        # The string is a connection string (checked above), so this is the database: down, or refusing the login.
        log.error("%s", exc)
        return EXIT_ERROR
    try:
        with conn.cursor() as cur:
            vet_role(cur)
            # The job only reads. Asked of the session too, so that nothing this tool may ever run can write.
            cur.execute("SET default_transaction_read_only = on")
            summary = read_summary(cur, args.older_than)
    except NotAMember:
        log.error("the role of %s may not read the pending summary (is it a member of mg_notifier?)", ENV_DSN)
        return EXIT_ERROR
    except RoleRefused as exc:
        log.error("refused: %s", exc)
        return EXIT_CONFIG
    except psycopg2.Error as exc:
        code = getattr(exc, "pgcode", None)
        if code == INSUFFICIENT_PRIVILEGE:
            log.error("the role of %s may not read the pending summary (is it a member of mg_notifier?)", ENV_DSN)
        elif code == UNDEFINED_FUNCTION:
            log.error("mg.pending_summary does not exist in this database: apply schema/004_pending.sql")
        else:
            db_error(log, exc, "reading the pending summary")
        return EXIT_ERROR
    finally:
        conn.close()

    if args.json:
        out(summary.as_json())
    elif not args.quiet:
        out(summary.line())
    return summary.exit_code


def cli() -> None:
    sys.exit(main())


if __name__ == "__main__":
    cli()
