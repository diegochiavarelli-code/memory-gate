"""Connections and role vetting for the command-line tools (review and writer).

Each tool logs in with its own LOGIN role, which must be a member of exactly one Memory Gate group: mg_approver for
the review tool, mg_writer for the writer. A superuser is refused (it is a member of every role, so it would run
with every privilege); a role that is not a member of the group is refused; a role that also holds other mg_*
groups gets a warning. Same rules as sync.vet_role.

Errors never contain a DSN, a password or a database error message: only the variable name, the exception class
and the SQLSTATE.
"""

from __future__ import annotations

import logging
from typing import Any

import psycopg2
import psycopg2.extensions

log = logging.getLogger("memory_gate.roles")


class RoleRefused(RuntimeError):
    """The tool must not run with this role or this DSN. The message is safe to print."""


def db_error(logger: logging.Logger, exc: psycopg2.Error, what: str) -> None:
    # Only the class and SQLSTATE: error messages can quote values, DSN parts or note text.
    logger.error("%s failed: class=%s sqlstate=%s", what, type(exc).__name__, getattr(exc, "pgcode", None) or "-")


def connect(dsn: str, env_name: str, application_name: str, *, statement_timeout_ms: int = 30_000) -> Any:
    """Autocommit connection: every call to an mg.* function is its own transaction, committed at once."""
    try:
        theirs = psycopg2.extensions.parse_dsn(dsn).get("options") or ""
    except psycopg2.ProgrammingError:
        raise RoleRefused(f"{env_name} is not a valid Postgres connection string") from None
    ours = f"-c statement_timeout={statement_timeout_ms} -c lock_timeout=10000"
    try:
        conn = psycopg2.connect(
            dsn, connect_timeout=10, application_name=application_name, options=f"{theirs} {ours}".strip()
        )
    except psycopg2.Error as exc:
        db_error(log, exc, "connecting to the database")
        raise RoleRefused(f"cannot connect with {env_name} (see the error class above)") from None
    conn.autocommit = True
    return conn


def vet_role(cur: Any, group: str, env_name: str) -> None:
    """Refuse a superuser and a role that is not a member of `group`; warn when it holds other mg_* groups."""
    cur.execute("SELECT r.rolsuper FROM pg_catalog.pg_roles r WHERE r.rolname = session_user")
    row = cur.fetchone()
    if row is None or row[0]:
        raise RoleRefused(
            f"{env_name} logs in as a superuser: use a LOGIN role that is a member of {group} only"
        )
    cur.execute(
        "SELECT pg_catalog.pg_has_role(session_user, %s, 'USAGE') FROM pg_catalog.pg_roles WHERE rolname = %s",
        (group, group),
    )
    row = cur.fetchone()
    if row is None or not row[0]:
        raise RoleRefused(f"{env_name} logs in as a role that is not a member of {group}")
    cur.execute(
        r"SELECT count(*) FROM pg_catalog.pg_roles g "
        r"WHERE g.rolname LIKE 'mg\_%%' AND g.rolname <> %s "
        r"AND pg_catalog.pg_has_role(session_user, g.oid, 'USAGE')",
        (group,),
    )
    extra = cur.fetchone()[0]
    if extra:
        log.warning("the role of %s is also a member of %d other Memory Gate role(s): it should hold %s only",
                    env_name, extra, group)
