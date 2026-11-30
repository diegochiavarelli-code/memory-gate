"""Database access, one short connection per call with the DSN of the calling consumer.

There is no shared pool: the database decides visibility from session_user, so a connection belongs to exactly one
consumer and is closed after the call. Reads run in a read-only transaction; every statement has a timeout. A
global semaphore caps the number of simultaneous connections; a call that waits too long fails with Busy.

Errors are translated into GateError subclasses whose messages are safe to show to a client: they never contain
SQL error text, a DSN, a query or note content.
"""

from __future__ import annotations

import logging
import threading
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import datetime
from typing import Any

import psycopg2
import psycopg2.errorcodes
import psycopg2.extras

from .config import Config
from .validation import Proposal

log = logging.getLogger("memory_gate.db")

MAX_QUERY = 500
MAX_PATH = 1000
EXCERPT = 300
# fetch returns a slice of a note, so that one large note cannot flood a client's context.
FETCH_DEFAULT_CHARS = 20_000
FETCH_MAX_CHARS = 200_000
# The largest offset whose slice still fits Postgres integer arithmetic (substr takes a 1-based int4 start, and the
# end of the slice is start plus length). The sync copies files of at most 1 MiB, so an offset this large is past
# the end of every note anyway.
FETCH_MAX_OFFSET = 2**31 - 1 - FETCH_MAX_CHARS - 1


class GateError(RuntimeError):
    """Base class: `str(error)` is the public message; `kind` is a short label for the log."""

    kind = "error"
    public = "internal error"

    def __init__(self, message: str | None = None) -> None:
        super().__init__(message or self.public)


class Busy(GateError):
    kind = "busy"
    public = "server busy: too many requests in parallel, retry shortly"


class Unavailable(GateError):
    kind = "unavailable"
    public = "database unavailable, retry later"


class Timeout(GateError):
    kind = "timeout"
    public = "the database took too long to answer"


class NotPermitted(GateError):
    kind = "not_permitted"
    public = "this consumer is not allowed to do that"


class ForbiddenPath(GateError):
    kind = "forbidden_path"
    public = "target_path is in an area where proposals are not allowed"


class DailyCap(GateError):
    kind = "daily_cap"
    public = "daily proposal limit reached for this consumer, retry tomorrow"


class InvalidInput(GateError):
    kind = "invalid_input"
    public = "the database rejected the input as invalid (check target_path, text length and base_hash)"


class Misconfigured(GateError):
    kind = "privileged_role"
    public = "this consumer is misconfigured on the server; contact the operator"


class Internal(GateError):
    kind = "internal"
    public = "internal error"


_BY_SQLSTATE: dict[str, type[GateError]] = {
    "MG403": ForbiddenPath,
    "MG429": DailyCap,
    psycopg2.errorcodes.CHECK_VIOLATION: InvalidInput,
    psycopg2.errorcodes.STRING_DATA_RIGHT_TRUNCATION: InvalidInput,
    psycopg2.errorcodes.INVALID_PARAMETER_VALUE: InvalidInput,
    psycopg2.errorcodes.INVALID_TEXT_REPRESENTATION: InvalidInput,
    psycopg2.errorcodes.QUERY_CANCELED: Timeout,
    psycopg2.errorcodes.INSUFFICIENT_PRIVILEGE: NotPermitted,
    psycopg2.errorcodes.TOO_MANY_CONNECTIONS: Busy,
    psycopg2.errorcodes.CANNOT_CONNECT_NOW: Unavailable,
    psycopg2.errorcodes.ADMIN_SHUTDOWN: Unavailable,
}


def _translate(exc: psycopg2.Error) -> GateError:
    code = getattr(exc, "pgcode", None) or ""
    cls = _BY_SQLSTATE.get(code)
    if cls is None:
        cls = Unavailable if isinstance(exc, psycopg2.OperationalError) and not code else Internal
    # Only the SQLSTATE and the exception class reach the log: messages can quote values.
    log.warning("database error class=%s sqlstate=%s mapped=%s", type(exc).__name__, code or "-", cls.kind)
    return cls()


def _storable(value: str) -> bool:
    """Postgres text holds no NUL and only valid UTF-8; psycopg2 raises a plain ValueError for anything else, which
    would surface as "internal error" instead of the answer the client should get."""
    if "\x00" in value:
        return False
    try:
        value.encode("utf-8")
    except UnicodeEncodeError:
        return False
    return True


def _iso(value: Any) -> str | None:
    return value.isoformat() if isinstance(value, datetime) else None


class Database:
    def __init__(self, config: Config) -> None:
        self._config = config
        self._slots = threading.BoundedSemaphore(config.max_concurrent_db)
        self._wait = config.db_wait_seconds
        self._vetted: set[str] = set()

    def _options(self, dsn: str, readonly: bool) -> str:
        """Session options: whatever the operator put in the DSN, then ours. Ours come last, so they win."""
        ours = f"-c statement_timeout={self._config.statement_timeout_ms}"
        if readonly:
            ours += " -c default_transaction_read_only=on"
        theirs = psycopg2.extensions.parse_dsn(dsn).get("options") or ""
        return f"{theirs} {ours}".strip()

    def _vet(self, cur: Any, consumer: str) -> None:
        """Refuse a consumer whose DSN logs in as a superuser. Postgres treats a superuser as a member of every
        role, so it would read every scope: the scoping would silently not apply. Checked on each consumer's
        first calls, until one passes."""
        cur.execute("SELECT r.rolsuper AS privileged FROM pg_catalog.pg_roles r WHERE r.rolname = session_user")
        row = cur.fetchone()
        if row is None or row["privileged"]:
            log.error("consumer=%s connects with a superuser database role: refused", consumer)
            raise Misconfigured()
        self._vetted.add(consumer)

    @contextmanager
    def _slot(self) -> Iterator[None]:
        if not self._slots.acquire(timeout=self._wait):
            raise Busy()
        try:
            yield
        finally:
            self._slots.release()

    @contextmanager
    def _cursor(self, consumer: str, *, readonly: bool) -> Iterator[Any]:
        entry = self._config.consumer(consumer)
        if entry is None:  # cannot happen behind the access middleware; fail closed anyway
            raise NotPermitted()
        options = self._options(entry.dsn, readonly)
        with self._slot():
            try:
                conn = psycopg2.connect(
                    entry.dsn, connect_timeout=5, application_name="memory-gate", options=options
                )
            except psycopg2.Error as exc:
                raise _translate(exc) from None
            try:
                conn.set_session(readonly=readonly, autocommit=False)
                with conn.cursor(cursor_factory=psycopg2.extras.RealDictCursor) as cur:
                    if consumer not in self._vetted:
                        self._vet(cur, consumer)
                    yield cur
                conn.commit()
            except psycopg2.Error as exc:
                try:
                    conn.rollback()
                except psycopg2.Error:
                    pass
                raise _translate(exc) from None
            finally:
                conn.close()

    def search(self, consumer: str, query: str, limit: int = 10) -> list[dict[str, Any]]:
        query = (query or "").replace("\x00", " ").strip()[:MAX_QUERY]
        if not query or not _storable(query):  # a lone surrogate matches no note
            return []
        limit = max(1, min(int(limit), 50))
        with self._cursor(consumer, readonly=True) as cur:
            cur.execute(
                """
                SELECT s.path, s.scope, s.title, s.snippet, s.rank, r.content_hash, r.modified_at
                  FROM mg.search(%s, %s) s
                  JOIN mg.readable_notes r ON r.path = s.path
                 ORDER BY s.rank DESC, s.path
                """,
                (query, limit),
            )
            rows = cur.fetchall()
        return [
            {
                "path": r["path"],
                "scope": r["scope"],
                "title": r["title"],
                "snippet": r["snippet"],
                "content_hash": r["content_hash"],
                "modified_at": _iso(r["modified_at"]),
            }
            for r in rows
        ]

    def fetch(
        self, consumer: str, path: str, offset: int = 0, max_chars: int = FETCH_DEFAULT_CHARS
    ) -> dict[str, Any] | None:
        """A slice of the note, or None both when it does not exist and when this consumer cannot read it.

        `offset` and `max_chars` are clamped, never refused, so no value of theirs can turn "not found" into another
        answer. The slice is cut by Postgres (substr and char_length count characters of the database encoding,
        never bytes: a slice cannot end inside a character) in the same statement that reads the hash, so the
        text, total_chars and content_hash of one answer belong to one version of the note; only the slice travels
        to this process. content_hash is always the hash of the whole note."""
        path = (path or "").strip()
        offset = max(0, min(int(offset), FETCH_MAX_OFFSET))
        max_chars = max(1, min(int(max_chars), FETCH_MAX_CHARS))
        if not path or len(path) > MAX_PATH or not _storable(path):  # no note has such a path: "not found"
            return None
        with self._cursor(consumer, readonly=True) as cur:
            cur.execute(
                """
                SELECT path, scope, title, substr(content, %s, %s) AS content, char_length(content) AS total_chars,
                       content_hash, modified_at
                  FROM mg.readable_notes
                 WHERE path = %s
                """,
                (offset + 1, max_chars, path),
            )
            r = cur.fetchone()
        if r is None:
            return None
        returned = len(r["content"])
        return {
            "path": r["path"],
            "scope": r["scope"],
            "title": r["title"],
            "content": r["content"],
            "content_hash": r["content_hash"],
            "modified_at": _iso(r["modified_at"]),
            "total_chars": r["total_chars"],
            "offset": offset,
            "returned_chars": returned,
            "truncated": offset + returned < r["total_chars"],
        }

    def recent(self, consumer: str, days: int = 7, limit: int = 20) -> list[dict[str, Any]]:
        days = max(1, min(int(days), 365))
        limit = max(1, min(int(limit), 100))
        with self._cursor(consumer, readonly=True) as cur:
            cur.execute(
                """
                SELECT path, scope, title, left(content, %s) AS excerpt, content_hash, modified_at
                  FROM mg.readable_notes
                 WHERE modified_at >= now() - make_interval(days => %s)
                 ORDER BY modified_at DESC, path
                 LIMIT %s
                """,
                (EXCERPT, days, limit),
            )
            rows = cur.fetchall()
        return [
            {
                "path": r["path"],
                "scope": r["scope"],
                "title": r["title"],
                "excerpt": r["excerpt"],
                "content_hash": r["content_hash"],
                "modified_at": _iso(r["modified_at"]),
            }
            for r in rows
        ]

    def propose(self, consumer: str, proposal: Proposal) -> dict[str, Any]:
        """Submit through mg.propose; the database records session_user as the consumer. One transaction, so a
        replayed idempotency key is recognisable: its created_at precedes this transaction's now()."""
        with self._cursor(consumer, readonly=False) as cur:
            cur.execute(
                "SELECT mg.propose(%s, %s, %s, %s, %s) AS id",
                (
                    proposal.body,
                    proposal.target_path,
                    proposal.source,
                    proposal.idempotency_key,
                    proposal.base_hash,
                ),
            )
            proposal_id = cur.fetchone()["id"]
            cur.execute(
                """
                SELECT id, created_at, decision, execution, revision, created_at < now() AS replayed
                  FROM mg.my_proposals(366)
                 WHERE id = %s
                """,
                (proposal_id,),
            )
            r = cur.fetchone()
        if r is None:  # older than a year and replayed: report the id only
            return {"id": proposal_id, "replayed": True}
        return {
            "id": r["id"],
            "created_at": _iso(r["created_at"]),
            "decision": r["decision"],
            "execution": r["execution"],
            "revision": r["revision"],
            "replayed": bool(r["replayed"]),
        }

    def my_proposals(self, consumer: str, days: int = 7) -> list[dict[str, Any]]:
        days = max(1, min(int(days), 366))
        with self._cursor(consumer, readonly=True) as cur:
            cur.execute(
                """
                SELECT id, created_at, target_path, source, idempotency_key, revision, decision, execution,
                       decided_at, updated_at
                  FROM mg.my_proposals(%s)
                """,
                (days,),
            )
            rows = cur.fetchall()
        return [
            {
                "id": r["id"],
                "created_at": _iso(r["created_at"]),
                "target_path": r["target_path"],
                "source": r["source"],
                "idempotency_key": r["idempotency_key"],
                "revision": r["revision"],
                "decision": r["decision"],
                "execution": r["execution"],
                "decided_at": _iso(r["decided_at"]),
                "updated_at": _iso(r["updated_at"]),
            }
            for r in rows
        ]
