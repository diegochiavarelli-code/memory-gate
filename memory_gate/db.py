"""Database access, one short connection per call with the DSN of the calling consumer.

There is no shared pool: the database decides visibility from session_user, so a connection belongs to exactly one
consumer and is closed after the call. Every call is one read committed transaction, whatever the default of the
role or of the DSN; reads run in a read-only one; every statement has a timeout. A
global semaphore caps the number of simultaneous connections; a call that waits too long fails with Busy.

Errors are translated into GateError subclasses whose messages are safe to show to a client: they never contain
SQL error text, a DSN, a query or note content.
"""

from __future__ import annotations

import logging
import threading
from collections.abc import Iterator, Mapping
from contextlib import contextmanager
from datetime import datetime
from typing import Any

import psycopg2
import psycopg2.errorcodes
import psycopg2.extensions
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


# What makes a login more than a consumer, asked as the consumer itself, in one statement, on every connection.
#
# The question is about what the role can do, not about a list of names. Let X be every role the login is a member
# of as pg_has_role(login, x, 'MEMBER') says it: itself, the roles it reaches through other roles, and the ones
# granted WITH INHERIT FALSE or SET FALSE (a membership that gives nothing today still counts: it is one SET ROLE,
# or one ALTER by whoever granted it, away from giving everything). The login is refused when any role in X
#   1. is a superuser, or has BYPASSRLS, CREATEROLE, REPLICATION or CREATEDB;
#   2. is a predefined role of PostgreSQL, whichever it is (the prefix pg_ is reserved for them): some read every
#      table, some read and write files of the server, which is where the tables and perhaps the vault are;
#   3. is the group of a tool (mg_sync, mg_approver, mg_writer, mg_notifier): their logins are not consumers;
#   4. owns schema mg;
#   5. holds a membership WITH ADMIN OPTION, in whatever role (pg_auth_members.admin_option): it can make any role
#      a member of that one. On a scope's marker role that is deciding who reads the scope, on mg_reader or
#      mg_proposer who is a consumer: a consumer is a member, never the one who hands memberships out;
#   6. holds in schema mg anything that is not in the list below, which is written out here, in `allowed`:
#          SELECT   on the view readable_notes
#          EXECUTE  on can_read(text), search(text, integer), search_config(),
#                   propose(text, text, text, text, text), my_proposals(integer)
#      and USAGE on the schema. That is all the schema files grant to mg_reader and mg_proposer. Beyond a
#      consumer's is: any other privilege on any table, view or sequence of the schema, or on a column of one;
#      EXECUTE on any other function; CREATE on the schema; one of the privileges of the list, or USAGE on the
#      schema, held WITH GRANT OPTION (the role could pass it on); and owning a table, a view, a sequence or a
#      function of the schema (the owner of a function replaces its body, and every consumer executes it).
#      What the role holds is asked with the has_*_privilege functions, which count a grant to PUBLIC, the
#      owner's rights and what the role inherits: so a grant to PUBLIC is beyond a consumer's too, and nobody is
#      served until it is taken back.
#
#      The list is written out, and NOT read from the catalog as "whatever mg_reader and mg_proposer were
#      granted", which is how this rule was written at first. A yardstick read from the catalog moves with the
#      mistake it should catch: after `GRANT SELECT ON mg.notes TO mg_reader`, an operator's shortcut, every
#      consumer held exactly what its group held, every one of them passed, and each read every note of every
#      scope. With the list here that grant makes every consumer more than a consumer, and nobody is served
#      until it is taken back. The price is that a change of the grants in the schema files has to be made here
#      and in mg.public_only as well: tests/db/test_more_than_a_consumer.py compares both lists with what a
#      freshly applied schema grants, and fails when one of the three differs.
#      An object is recognised by its name inside the schema (found by the schema's oid) and, for a function, by
#      the types of its arguments as pg_catalog.oidvectortypes prints them: no name of an object of the schema is
#      resolved through the search_path, and none has to be visible to the consumer. (The types are printed as
#      `text` and `integer` while those names mean the built-in types, which they do unless the session itself
#      made a type called `text`: then they are printed with their schema and match nothing, and the casts of
#      this statement fail before that. Either way such a session gets no answer and is not served.)
# When mg_reader or mg_proposer does not exist this is not the schema the list was written for: refused.
# Everything is passed as an oid, so nothing raises for a name that is not there; an answer of NULL (an object
# dropped while the statement runs) is "not held". MAINTAIN exists from PostgreSQL 17, and naming it on 16 is an
# error: it joins the privileges asked only where the server knows it. mg.public_only (schema/003_outcomes.sql)
# asks the same of a proposer, in its own words: tests/db/test_more_than_a_consumer.py puts every case to both, so
# that they cannot drift apart.
# One question is asked here and not there, because it is about this session and not about the role: is
# session_replication_role 'origin'? A consumer may not set it (that is "may set session_replication_role", asked
# of the role by both texts), but ALTER ROLE ... SET or ALTER DATABASE ... SET by a superuser hands the value to
# every new session of the role without giving it the privilege, and with 'replica' no trigger of the schema
# fires: no daily cap, no forbidden prefix, no outcome for the proposal. The database cannot ask it about a
# proposer from inside its own triggers, which in such a session do not run.
_VET = """
    WITH me AS (
        SELECT r.oid FROM pg_catalog.pg_roles r WHERE r.rolname = session_user
    ), ns AS (
        SELECT n.oid, n.nspowner FROM pg_catalog.pg_namespace n WHERE n.nspname = 'mg'
    ), base AS (
        SELECT b.oid FROM pg_catalog.pg_roles b WHERE b.rolname IN ('mg_reader', 'mg_proposer')
    ), x AS (
        SELECT m.oid, m.rolname::text AS name, m.rolsuper, m.rolbypassrls, m.rolcreaterole, m.rolreplication,
               m.rolcreatedb
          FROM me, pg_catalog.pg_roles m
         WHERE pg_catalog.pg_has_role(me.oid, m.oid, 'MEMBER')
    ), privilege (name, asked) AS (
        VALUES ('SELECT', 'column'), ('INSERT', 'column'), ('UPDATE', 'column'), ('REFERENCES', 'column'),
               ('DELETE', 'table'), ('TRUNCATE', 'table'), ('TRIGGER', 'table'),
               ('USAGE', 'sequence'), ('SELECT', 'sequence'), ('UPDATE', 'sequence')
        UNION ALL
        SELECT 'MAINTAIN', 'table' WHERE pg_catalog.current_setting('server_version_num')::integer >= 170000
    ), allowed (kind, name, arguments, privilege) AS (
        VALUES ('view', 'readable_notes', '', 'SELECT'),
               ('function', 'can_read', 'text', 'EXECUTE'),
               ('function', 'search', 'text, integer', 'EXECUTE'),
               ('function', 'search_config', '', 'EXECUTE'),
               ('function', 'propose', 'text, text, text, text, text', 'EXECUTE'),
               ('function', 'my_proposals', 'integer', 'EXECUTE')
    ), beyond AS MATERIALIZED (
        SELECT EXISTS (
                   -- A privilege of the list is asked WITH GRANT OPTION: holding it is a consumer's, passing it on
                   -- is not. Every other privilege is asked as it is.
                   SELECT 1
                     FROM pg_catalog.pg_class c
                     JOIN privilege p ON (p.asked = 'sequence') = (c.relkind = 'S')
                    CROSS JOIN LATERAL (
                          SELECT p.name || CASE WHEN EXISTS (SELECT 1 FROM allowed a
                                                              WHERE a.kind = 'view' AND c.relkind = 'v'
                                                                AND a.name = c.relname AND a.privilege = p.name)
                                                THEN ' WITH GRANT OPTION' ELSE '' END) AS beyond_it (privilege)
                    WHERE c.relnamespace = (SELECT ns.oid FROM ns)
                      AND c.relkind IN ('r', 'p', 'v', 'm', 'f', 'S')
                      AND EXISTS (SELECT 1 FROM x
                                   WHERE CASE p.asked
                                         WHEN 'column'
                                         THEN pg_catalog.has_any_column_privilege(x.oid, c.oid, beyond_it.privilege)
                                         WHEN 'table'
                                         THEN pg_catalog.has_table_privilege(x.oid, c.oid, beyond_it.privilege)
                                         ELSE pg_catalog.has_sequence_privilege(x.oid, c.oid, beyond_it.privilege)
                                         END))
               OR EXISTS (
                   SELECT 1
                     FROM pg_catalog.pg_proc f
                    CROSS JOIN LATERAL (
                          SELECT CASE WHEN EXISTS (SELECT 1 FROM allowed a
                                                    WHERE a.kind = 'function' AND a.name = f.proname
                                                      AND a.arguments = pg_catalog.oidvectortypes(f.proargtypes))
                                      THEN 'EXECUTE WITH GRANT OPTION' ELSE 'EXECUTE' END) AS beyond_it (privilege)
                    WHERE f.pronamespace = (SELECT ns.oid FROM ns)
                      AND EXISTS (SELECT 1 FROM x
                                   WHERE pg_catalog.has_function_privilege(x.oid, f.oid, beyond_it.privilege)))
               OR EXISTS (SELECT 1 FROM x
                           WHERE pg_catalog.has_schema_privilege(x.oid, (SELECT ns.oid FROM ns),
                                                                 'CREATE, USAGE WITH GRANT OPTION'))
               OR EXISTS (SELECT 1 FROM x, pg_catalog.pg_class c
                           WHERE c.relnamespace = (SELECT ns.oid FROM ns) AND c.relowner = x.oid)
               OR EXISTS (SELECT 1 FROM x, pg_catalog.pg_proc f
                           WHERE f.pronamespace = (SELECT ns.oid FROM ns) AND f.proowner = x.oid) AS held
    ), triggers AS MATERIALIZED (
        -- Not a privilege of schema mg, and worth all of them: a role that may set session_replication_role
        -- switches off every trigger of its session, the cap and the birth of outcomes included.
        SELECT EXISTS (SELECT 1 FROM x
                        WHERE pg_catalog.has_parameter_privilege(x.oid, 'session_replication_role', 'SET')) AS off
    ), admin AS MATERIALIZED (
        SELECT EXISTS (SELECT 1 FROM x JOIN pg_catalog.pg_auth_members a ON a.member = x.oid
                        WHERE a.admin_option) AS held
    ), here AS MATERIALIZED (
        -- About this session, not about the role: the value a role or database setting gave it at login.
        SELECT pg_catalog.current_setting('session_replication_role') <> 'origin' AS triggers_off
    ), found AS (
        SELECT CASE WHEN bool_or(x.rolsuper) THEN 'superuser'
                    WHEN bool_or(x.rolbypassrls) THEN 'bypassrls'
                    WHEN bool_or(x.rolcreaterole) THEN 'createrole'
                    WHEN bool_or(x.rolreplication) THEN 'replication'
                    WHEN bool_or(x.rolcreatedb) THEN 'createdb'
                    WHEN bool_or(x.oid = (SELECT ns.nspowner FROM ns)) THEN 'owner of schema mg'
                    ELSE 'member of ' || string_agg(x.name, ', ' ORDER BY x.name) FILTER (
                             WHERE starts_with(x.name, 'pg_')
                                OR x.name IN ('mg_sync', 'mg_approver', 'mg_writer', 'mg_notifier')) END AS why
          FROM x
    ), verdict AS MATERIALIZED (
        SELECT coalesce(found.why,
                        CASE WHEN (SELECT count(*) FROM base) < 2 THEN 'mg_reader or mg_proposer is missing'
                             WHEN beyond.held THEN 'privileges on schema mg beyond a consumer''s'
                             WHEN triggers.off THEN 'may set session_replication_role'
                             WHEN admin.held THEN 'holds a membership with admin option'
                             WHEN here.triggers_off THEN 'session_replication_role is not origin' END) AS why
          FROM found, beyond, triggers, admin, here
    )
    SELECT verdict.why IS NOT NULL AS privileged, verdict.why
      FROM me, verdict
"""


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


# What mg.propose raises on top of the table above. 0A000 (feature_not_supported) is how the database refuses a
# proposal made in a transaction that is not read committed, or that has been open for more than a minute: the
# server names the level itself, so from here it is the second, a call that waited that long for the lock of its
# own consumer behind other calls of the same consumer. Nothing is wrong with the proposal: it is to be sent again.
# Only for mg.propose: anywhere else the same SQLSTATE is PostgreSQL saying that it cannot do something, which is
# an internal error.
_PROPOSE_BY_SQLSTATE: dict[str, type[GateError]] = {
    psycopg2.errorcodes.FEATURE_NOT_SUPPORTED: Busy,
}


def _translate(exc: psycopg2.Error, also: Mapping[str, type[GateError]] | None = None) -> GateError:
    code = getattr(exc, "pgcode", None) or ""
    cls = (also or {}).get(code) or _BY_SQLSTATE.get(code)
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

    def _options(self, dsn: str, readonly: bool) -> str:
        """Session options: whatever the operator put in the DSN, then ours. Ours come last, so they win.

        search_path is ours too: every query of the server names its schema, and the question of _VET uses
        functions and operators of pg_catalog without naming it. Left to the role, a consumer that holds its DSN
        and may create a function anywhere could set its own path (ALTER ROLE ... SET search_path) and put a
        starts_with() of its own in front of the real one: the question would then answer what the role likes. An
        option of the connection outranks a setting of the role."""
        ours = f"-c statement_timeout={self._config.statement_timeout_ms} -c search_path=pg_catalog"
        if readonly:
            ours += " -c default_transaction_read_only=on"
        theirs = psycopg2.extensions.parse_dsn(dsn).get("options") or ""
        return f"{theirs} {ours}".strip()

    def _vet(self, cur: Any, consumer: str) -> None:
        """Refuse a consumer whose DSN logs in as more than a consumer (the rule is above _VET). Postgres treats a
        superuser as a member of every role, so it would read every scope: the scoping would silently not apply.
        The same goes, one way or another, for the other attributes, for the predefined roles, for the owner of
        schema mg, for the roles of the tools, whose logins are not consumers, for a role that holds a membership
        WITH ADMIN OPTION, and for any role that was granted in schema mg something a consumer is not. And for a
        session in which session_replication_role is not 'origin', whoever set it: there no trigger fires.

        Checked on every connection, which is every call, before any query of the call: a role that an operator
        promotes while the server runs is refused at its next call, not at the next restart. The client learns
        only that it is misconfigured; the log says why."""
        cur.execute(_VET)
        row = cur.fetchone()
        if row is None or row["privileged"] is not False:
            # The reason is a fixed phrase of the query: an attribute, "owner", or "member of" and the names of
            # predefined roles and of the tools' groups, which nobody but PostgreSQL and the schema can create.
            # No row at all: the login is not in the catalog, which only a role dropped in this instant can be.
            log.error("consumer=%s connects with a database role that is more than a consumer (%s): refused",
                      consumer, (row or {}).get("why") or "role not found")
            raise Misconfigured()

    @contextmanager
    def _slot(self) -> Iterator[None]:
        if not self._slots.acquire(timeout=self._wait):
            raise Busy()
        try:
            yield
        finally:
            self._slots.release()

    @contextmanager
    def _cursor(self, consumer: str, *, readonly: bool,
                also: Mapping[str, type[GateError]] | None = None) -> Iterator[Any]:
        """`also`: SQLSTATEs that mean something more specific for the statements of this call than they do in
        general (see _PROPOSE_BY_SQLSTATE). They do not apply to the connection itself."""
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
                # The isolation level is named, not left to a default: a role or a DSN can carry another one
                # (default_transaction_isolation), and mg.propose refuses any transaction that is not read
                # committed, the only level at which its daily cap holds.
                conn.set_session(isolation_level=psycopg2.extensions.ISOLATION_LEVEL_READ_COMMITTED,
                                 readonly=readonly, autocommit=False)
                with conn.cursor(cursor_factory=psycopg2.extras.RealDictCursor) as cur:
                    self._vet(cur, consumer)
                    yield cur
                conn.commit()
            except psycopg2.Error as exc:
                try:
                    conn.rollback()
                except psycopg2.Error:
                    pass
                raise _translate(exc, also) from None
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
        with self._cursor(consumer, readonly=False, also=_PROPOSE_BY_SQLSTATE) as cur:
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
