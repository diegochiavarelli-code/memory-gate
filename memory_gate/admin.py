"""Admin: set up and maintain a Memory Gate database as the schema owner, without typing SQL.

Start: memory-gate-admin <area> <command>
    schema apply [--keep-public]       apply the packaged schema files, in order (safe to repeat); the first
                                       time, also close the database to PUBLIC
    schema status                      whether schema mg is installed, and who owns it
    scope add NAME [--description T]   register a scope (and its marker role mg_scope_NAME)
    scope list                         the registered scopes
    consumer add NAME [--scopes a,b]   create the LOGIN role of a consumer, with a random password and bearer
                                       token written to an environment file (never shown)
    consumer rotate NAME               a new password and a new token, in a new environment file
    consumer disable NAME              ALTER ROLE ... NOLOGIN
    consumer list                      consumers and their mg_* roles
    service add KIND NAME              the same for a tool: KIND is sync, approver or writer
    service rotate NAME | service disable NAME | service list
    policy set PREFIX CATEGORY         a path rule: needs_approval, auto_approve or forbidden
    policy unset PREFIX | policy list
Configuration (environment):
    MG_OWNER_DSN   Postgres DSN of the role that owns schema mg: a dedicated role with CREATEROLE that owns the
                   database. A superuser is refused unless --allow-superuser is given.
    MG_LOG_LEVEL   DEBUG, INFO, WARNING (default), ERROR.

Secrets. A password or a token is generated here (module secrets), written to an environment file created
exclusively with mode 600, and never printed, logged or passed on a command line. The database never receives the
password: the SCRAM-SHA-256 verifier is computed on this side and sent in ALTER ROLE ... PASSWORD, so neither the
statement nor the server log holds the cleartext. A client that cannot compute it stops; there is no cleartext
fallback. Errors show the class and the SQLSTATE of a database error, never its message, and no DSN.

Atomicity. Every command that changes the database does it in one transaction: after an error nothing is left
half-created. The environment file is written after the commit. If that write fails, the role exists and nobody
knows its password: the command says so and exits 3; `rotate` sets a new one. (`schema apply` runs each file in
its own transaction, as the files are written and as `psql -v ON_ERROR_STOP=1 -f` would.)

Exit codes: 0 done; 1 the database refused or failed, nothing was changed; 2 refused before anything was attempted
(configuration, arguments, a name that exists, a file that exists); 3 the role was changed but its environment
file could not be written.
"""

from __future__ import annotations

import argparse
import contextlib
import importlib.resources
import logging
import os
import re
import secrets
import sys
import unicodedata
from collections.abc import Callable, Iterator, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any, NoReturn
from urllib.parse import quote

import psycopg2
import psycopg2.extensions
from psycopg2 import sql

from .roles import RoleRefused, connect, db_error
from .terminal import hidden_count, neutralise

log = logging.getLogger("memory_gate.admin")

PROGRAM = "memory-gate-admin"
OWNER_ENV = "MG_OWNER_DSN"
EXIT_OK, EXIT_FAILED, EXIT_CONFIG, EXIT_NO_FILE = 0, 1, 2, 3
MIN_SERVER_VERSION = 160000

SCHEMA_PACKAGE = "memory_gate.schema"
# Every file of the package named NNN_<words>.sql is applied, in the order of its name: a new file needs no change
# here.
_SCHEMA_FILE = re.compile(r"^[0-9]{3}_[a-z0-9_]+\.sql$")

SCOPE_PREFIX = "mg_scope_"
READER, PROPOSER = "mg_reader", "mg_proposer"
PUBLIC_SCOPE = "public"
CATEGORIES = ("needs_approval", "auto_approve", "forbidden")
MAX_POLICY_PREFIX = 500
NOT_A_MARKER = "0P000"  # invalid_role_specification: what mg.scope_add raises for a marker role that is not plain

# Every pattern below is used with fullmatch: with match, `$` also accepts a trailing newline.
# A login role gets a name the catalog stores as typed (no folding, no quoting needed) and that the verifier does
# not mistake for a group (mg_*) or PostgreSQL for one of its own (pg_*).
_LOGIN_NAME = re.compile(r"^[a-z][a-z0-9_]{0,62}$")
_RESERVED_NAMES = frozenset({"public", "none", "current_user", "current_role", "session_user", "user"})
_NAME_RULE = "a lower-case letter first, then lower-case letters, digits or '_', at most 63 characters"
_SCOPE_NAME = re.compile(r"^[a-z][a-z0-9_]{0,30}$")  # the CHECK of mg.scopes
_HOST = re.compile(r"^[A-Za-z0-9._:-]{1,253}$")
_SSL_MODES = frozenset({"disable", "allow", "prefer", "require", "verify-ca", "verify-full"})
# What may appear in a value of an environment file: nothing a shell, Docker or systemd would read as syntax.
_ENV_VALUE = re.compile(r"^[A-Za-z0-9_.:/@%?=\[\]-]+$")
_LOGIN_ATTRIBUTES = "LOGIN INHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS"


@dataclass(frozen=True)
class ServiceKind:
    """A tool that logs in with its own role: the one group it holds and the variable it reads its DSN from."""

    group: str
    variable: str


# One row per kind of tool. A new kind is one more row: the command line, `service list` and the default file
# name follow from it.
SERVICE_KINDS: dict[str, ServiceKind] = {
    "sync": ServiceKind("mg_sync", "MG_SYNC_DSN"),
    "approver": ServiceKind("mg_approver", "MG_APPROVER_DSN"),
    "writer": ServiceKind("mg_writer", "MG_WRITER_DSN"),
    "notifier": ServiceKind("mg_notifier", "MG_PENDING_DSN"),  # memory-gate-pending: counts of the approval queue
}


class AdminRefused(RuntimeError):
    """Refused before anything was attempted. The message is safe to print: it never quotes a value."""


class Failed(RuntimeError):
    """The database refused or failed; the transaction was rolled back. The message is safe to print."""


class FileNotWritten(RuntimeError):
    """The role was changed and committed, but its environment file could not be written."""


# ------------------------------------------------------------------------------------------------ validation


def check_login_name(name: str) -> str:
    """`name` if it can be the name of a new login role. The message never repeats what was typed: a DSN pasted in
    the wrong place must not come back on the screen."""
    if not isinstance(name, str) or not _LOGIN_NAME.fullmatch(name) or len(name.encode()) > 63:
        raise AdminRefused(f"invalid role name: {_NAME_RULE}")
    if name.startswith(("mg_", "pg_")):
        raise AdminRefused("invalid role name: it must not start with mg_ (the verifier treats every mg_* role as a "
                           "group) or pg_ (reserved by PostgreSQL)")
    if name in _RESERVED_NAMES:
        raise AdminRefused("invalid role name: the name is reserved by PostgreSQL")
    return name


def check_existing_name(name: str) -> str:
    """A role name given to rotate or disable: any name the catalog can hold, compared as a parameter and quoted
    as an identifier, never formatted into a statement."""
    if not isinstance(name, str) or not name or len(name.encode("utf-8", "replace")) > 63 or "\x00" in name:
        raise AdminRefused("invalid role name: 1 to 63 bytes")
    return name


def check_scope_name(name: str) -> str:
    if not isinstance(name, str) or not _SCOPE_NAME.fullmatch(name):
        raise AdminRefused("invalid scope name: a lower-case letter first, then lower-case letters, digits or '_', "
                           "at most 31 characters")
    return name


def parse_scopes(raw: str | None, *, public: bool = True) -> tuple[str, ...]:
    """The scopes of --scopes (comma separated), `public` added unless the caller left it out on purpose."""
    names = {PUBLIC_SCOPE} if public else set()
    for item in (raw or "").split(","):
        item = item.strip()
        if not item:
            if (raw or "").strip():
                raise AdminRefused("invalid --scopes: a comma-separated list of scope names, without empty items")
            continue
        names.add(check_scope_name(item))
    return tuple(sorted(names))


# The last two conditions of the CHECK policy_rules_path_prefix_shape (schema/002_proposals.sql), same patterns.
_PREFIX_EMPTY_SEGMENT = re.compile(r"(^|/)\.?/")
_PREFIX_END = re.compile(r"(/|\.[mM][dD])\Z")


def check_policy_prefix(prefix: str, *, removing: bool = False) -> str:
    """The shape mg.policy_rules accepts (its CHECK constraints), refused here first so that the message can say
    how to write the prefix. The value is not repeated.

    A rule names a folder and everything below it (`Journal/log/`) or one note (`Journal/log.md`): written as a
    raw string such as `inbox`, it would also cover `inbox-private/`. With `removing`, only what no stored rule
    can hold is refused: a rule stored before the database asked for this shape stops the schema from being
    applied until it is gone, so `policy unset` must still be able to name it. The first version of the table
    asked for a length and for no leading '/', nothing else: a rule with '..', a backslash or a control character
    could be stored then, so those are refused only when a rule is set. What PostgreSQL text cannot hold at all (a
    NUL, a lone surrogate) is refused either way. Removing deletes by the exact stored text, passed as a
    parameter, and what is printed of it is neutralised, so nothing else is needed to make such a name safe."""
    if not isinstance(prefix, str) or not 1 <= len(prefix) <= MAX_POLICY_PREFIX:
        raise AdminRefused(f"invalid prefix: 1 to {MAX_POLICY_PREFIX} characters")
    if prefix.startswith("/"):
        raise AdminRefused("invalid prefix: it is relative to the vault root (no leading '/')")
    if "\x00" in prefix or any(unicodedata.category(ch) == "Cs" for ch in prefix):
        raise AdminRefused("invalid prefix: it contains a NUL character or a lone surrogate")
    if removing:
        return prefix
    if ".." in prefix or "\\" in prefix:
        raise AdminRefused("invalid prefix: no '..' and no '\\' (no target path can contain them)")
    if any(unicodedata.category(ch) in ("Cc", "Zl", "Zp") for ch in prefix):
        raise AdminRefused("invalid prefix: it contains a control character or a line separator")
    if _PREFIX_EMPTY_SEGMENT.search(prefix):
        raise AdminRefused("invalid prefix: it has an empty or '.' segment (write 'Folder/Sub/', not 'Folder//Sub/' "
                           "or './Folder/')")
    if not _PREFIX_END.search(prefix):
        raise AdminRefused("invalid prefix: end it with '/' for a folder and everything below it (Journal/log/), or "
                           "with '.md' for one note (Journal/log.md). Without the ending a rule would cover every path "
                           "that starts with its text: 'inbox' would also cover 'inbox-private/'")
    return prefix


def check_host(host: str | None) -> str | None:
    if host is None:
        return None
    if not _HOST.fullmatch(host):
        raise AdminRefused("invalid --host: a host name or an IP address")
    return host


def check_port(port: str | None) -> int | None:
    if port is None:
        return None
    if not port.isascii() or not port.isdigit() or not 1 <= int(port) <= 65535:
        raise AdminRefused("invalid --port: a number between 1 and 65535")
    return int(port)


# --------------------------------------------------------------------------------------------- secrets, files


def new_secret() -> str:
    """256 random bits, URL-safe: used for a database password and for a bearer token (at least 32 characters)."""
    return secrets.token_urlsafe(32)


def scram_verifier(conn: Any, role: str, password: str) -> str:
    """The SCRAM-SHA-256 verifier of `password`, computed by libpq on this side. The server receives only this."""
    try:
        verifier = psycopg2.extensions.encrypt_password(password, role, scope=conn, algorithm="scram-sha-256")
    except Exception as exc:  # NotSupportedError with an old libpq, ProgrammingError when it cannot hash
        raise Failed("this client cannot compute a SCRAM-SHA-256 verifier (psycopg2 linked to libpq 10 or later is "
                     f"needed; class={type(exc).__name__}). The password is never sent in clear, so nothing was "
                     "changed") from None
    if not isinstance(verifier, str) or not verifier.startswith("SCRAM-SHA-256$") or password in verifier:
        raise Failed("the client library did not return a SCRAM-SHA-256 verifier: nothing was changed")
    return verifier


def _quote(value: str) -> str:
    # quote() leaves '~' alone, and a shell expands it after ':' in an assignment.
    return quote(value, safe="").replace("~", "%7E")


def login_dsn(conn: Any, owner_dsn: str, role: str, password: str, *, host: str | None = None,
              port: int | None = None) -> str:
    """The connection URI of `role`: host, port and database of the owner's connection unless overridden, the
    password percent-encoded. sslmode is carried over when the owner's DSN names one, so that a consumer does not
    silently connect with less than the owner asked for."""
    info = conn.info  # the server this session reached: one host and one port, whatever the DSN listed
    host = host or info.host or ""
    port = port or info.port
    params = psycopg2.extensions.parse_dsn(owner_dsn)
    credentials = f"{_quote(role)}:{_quote(password)}"
    database = _quote(info.dbname)
    if host.startswith("/"):
        # A Unix socket folder cannot stand in the authority part of a URI: it goes in the query.
        return f"postgresql://{credentials}@:{port}/{database}?host={_quote(host)}"
    if not host or not _HOST.fullmatch(host):
        raise AdminRefused(f"the host of {OWNER_ENV} cannot be written to a connection URI: name it with --host")
    authority = f"[{host}]" if ":" in host else host
    mode = params.get("sslmode")
    suffix = f"?sslmode={mode}" if mode in _SSL_MODES else ""
    return f"postgresql://{credentials}@{authority}:{port}/{database}{suffix}"


def check_env_path(path: Path) -> Path:
    """Before anything is changed: the file must not exist (it is never overwritten) and its folder must be
    writable. The file itself is created later, after the commit, exclusively."""
    path = Path(os.path.abspath(path))
    if os.path.lexists(path):
        raise AdminRefused(f"the environment file already exists and is never overwritten: {_shown(path)} (move it "
                           "away, or name another with --env-file)")
    if not path.parent.is_dir() or not os.access(path.parent, os.W_OK | os.X_OK):
        raise AdminRefused(f"the folder of the environment file is missing or not writable: {_shown(path.parent)}")
    return path


def write_env_file(path: Path, variables: Mapping[str, str], comment: str) -> None:
    """Create `path` exclusively (O_EXCL: an existing file, or a symbolic link, is an error) with mode 600 and write
    NAME=value lines that a shell, Docker and systemd read the same way. A partial file is removed."""
    lines = [f"# {comment}", "# This file holds secrets: keep it mode 600, and out of version control and backups "
             "you do not control."]
    lines += [f"{name}={value}" for name, value in variables.items()]
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
    fd = os.open(path, flags, 0o600)
    try:
        with os.fdopen(fd, "wb") as fh:
            if hasattr(os, "fchmod"):
                os.fchmod(fh.fileno(), 0o600)  # the mode given to open() is cut by the umask; this makes it exact
            fh.write(("\n".join(lines) + "\n").encode("ascii"))
            fh.flush()
            os.fsync(fh.fileno())
    except BaseException:
        with contextlib.suppress(OSError):
            os.unlink(path)
        raise


def _shown(value: Any) -> str:
    return neutralise(str(value), single_line=True)


def _table(headers: Sequence[str], rows: Sequence[Sequence[str]]) -> list[str]:
    widths = [max([len(h)] + [len(r[i]) for r in rows]) for i, h in enumerate(headers)]
    return ["  ".join(c.ljust(w) for c, w in zip(cells, widths)).rstrip() for cells in [headers, *rows]]


# -------------------------------------------------------------------------------------------------- database


@contextlib.contextmanager
def transaction(conn: Any) -> Iterator[Any]:
    """One transaction on a connection that is otherwise autocommit: commit at the end, roll back on any error."""
    conn.autocommit = False
    try:
        with conn.cursor() as cur:
            yield cur
        conn.commit()
    except BaseException:
        with contextlib.suppress(psycopg2.Error):
            conn.rollback()
        raise
    finally:
        with contextlib.suppress(psycopg2.Error):
            conn.autocommit = True


@dataclass(frozen=True)
class Owner:
    name: str
    superuser: bool


def vet_owner(cur: Any, *, allow_superuser: bool, need_createrole: bool = True) -> Owner:
    """Who MG_OWNER_DSN logs in as. A superuser is refused by default; a role that must create roles needs
    CREATEROLE."""
    cur.execute("SELECT r.rolname, r.rolsuper, r.rolcreaterole FROM pg_catalog.pg_roles r "
                "WHERE r.rolname = session_user")
    row = cur.fetchone()
    if row is None:
        raise RoleRefused(f"{OWNER_ENV}: the login role cannot be read from the catalog")
    name, superuser, createrole = row
    if superuser and not allow_superuser:
        raise RoleRefused(
            f"{OWNER_ENV} logs in as a superuser: use a dedicated owner with CREATEROLE that is not a superuser. A "
            "superuser passes every privilege check in the cluster, so the schema it owns and a file that holds "
            "its DSN are worth the whole server, and no check of the wall applies to it. Pass --allow-superuser to "
            "go on anyway (a test server, the demo)")
    if need_createrole and not superuser and not createrole:
        raise RoleRefused(f"{OWNER_ENV} logs in as a role without CREATEROLE: the owner creates the mg_* groups "
                          "and the login roles (ALTER ROLE <owner> CREATEROLE, as a superuser)")
    return Owner(name, bool(superuser))


def schema_owner(cur: Any) -> str | None:
    cur.execute("SELECT pg_catalog.pg_get_userbyid(n.nspowner) FROM pg_catalog.pg_namespace n WHERE n.nspname = 'mg'")
    row = cur.fetchone()
    return None if row is None else row[0]


def require_schema(cur: Any, owner: Owner) -> None:
    installed = schema_owner(cur)
    if installed is None:
        raise AdminRefused(f"schema mg is not installed in this database: run `{PROGRAM} schema apply` first")
    if installed != owner.name and not owner.superuser:
        raise AdminRefused(f"{OWNER_ENV} does not log in as the owner of schema mg (it belongs to "
                           f"{_shown(installed)})")


def public_may_connect(cur: Any) -> bool:
    cur.execute(
        "SELECT EXISTS (SELECT 1 FROM pg_catalog.pg_database d, "
        "pg_catalog.aclexplode(coalesce(d.datacl, pg_catalog.acldefault('d', d.datdba))) a "
        "WHERE d.datname = pg_catalog.current_database() AND a.grantee = 0 AND a.privilege_type = 'CONNECT')")
    return bool(cur.fetchone()[0])


# The mg_* roles of every role that is neither a group nor PostgreSQL's own, asked in the two ways PostgreSQL has.
#
# `held`: memberships that carry privileges, directly or through other roles: inherited, or reachable with SET
# ROLE. This is what lets a role use a group: read through mg_reader, propose, run as a tool. PostgreSQL 16 also
# records the creator of a role as a member WITH ADMIN OPTION only: that row gives the right to grant the role, not
# the role, so by this count the owner is no consumer and no service, and is not listed.
#
# The last column: every mg_* role the role is a member of as pg_has_role(..., 'MEMBER') says it, which also
# counts a membership that carries neither INHERIT nor SET (WITH ADMIN TRUE, INHERIT FALSE, SET FALSE, for
# example). That is the question the read wall asks: mg.can_read is pg_has_role(session_user, mg_scope_<scope>,
# 'MEMBER'), so a scope held that way IS read. It is also how the server, mg.public_only and the tools count the
# groups when they refuse a role that is more than its own. The listing therefore shows the scopes and the other
# mg_* roles from this column, and marks the ones `held` does not have, so that an odd grant is seen instead of
# hidden. For a superuser the answer is every role: PostgreSQL treats it as a member of all of them.
_HELD = r"""
    WITH RECURSIVE held(member, roleid) AS (
        SELECT a.member, a.roleid FROM pg_catalog.pg_auth_members a WHERE a.inherit_option OR a.set_option
        UNION
        SELECT h.member, a.roleid FROM held h JOIN pg_catalog.pg_auth_members a ON a.member = h.roleid
         WHERE a.inherit_option OR a.set_option
    )
    SELECT r.rolname, r.rolcanlogin, r.rolsuper,
           pg_catalog.has_database_privilege(r.oid, pg_catalog.current_database(), 'CONNECT'),
           coalesce(array_agg(g.rolname ORDER BY g.rolname) FILTER (WHERE g.rolname LIKE 'mg\_%%'), '{}'),
           ARRAY(SELECT m.rolname FROM pg_catalog.pg_roles m
                  WHERE m.rolname LIKE 'mg\_%%' AND pg_catalog.pg_has_role(r.oid, m.oid, 'MEMBER')
                  ORDER BY m.rolname)
      FROM pg_catalog.pg_roles r
      LEFT JOIN held h ON h.member = r.oid
      LEFT JOIN pg_catalog.pg_roles g ON g.oid = h.roleid
     WHERE r.rolname NOT LIKE 'mg\_%%' AND r.rolname NOT LIKE 'pg\_%%'
       AND (%(name)s::text IS NULL OR r.rolname = %(name)s)
     GROUP BY r.oid, r.rolname, r.rolcanlogin, r.rolsuper
     ORDER BY r.rolname
"""


@dataclass(frozen=True)
class Member:
    name: str
    login: bool
    superuser: bool
    connects: bool  # may connect to this database (roles are cluster-wide: it may belong to another one)
    roles: tuple[str, ...]  # the mg_* roles it holds by memberships that carry privileges
    member_of: tuple[str, ...] = ()  # the mg_* roles it is a member of, as the read wall asks (a superset of roles)

    @property
    def scopes(self) -> list[str]:
        """The scopes held by memberships that carry privileges: what `consumer add` grants."""
        return [r[len(SCOPE_PREFIX):] for r in self.roles if r.startswith(SCOPE_PREFIX)]

    @property
    def kinds(self) -> list[str]:
        return [kind for kind, spec in SERVICE_KINDS.items() if spec.group in self.roles]

    @property
    def is_consumer(self) -> bool:
        """It can read, propose or holds a scope by a membership that carries privileges. A membership that
        carries none does not make a consumer (the owner has one on every role it created); once a role is a
        consumer, though, every scope the wall counts is shown for it."""
        return READER in self.roles or PROPOSER in self.roles or bool(self.scopes)

    def _marked(self, role: str, shown: str) -> str:
        if role in self.roles:
            return shown
        return f"{shown} (superuser)" if self.superuser else f"{shown} (not inherited)"

    @property
    def read_scopes(self) -> list[str]:
        """The scopes mg.can_read answers yes for, each marked when it is not held by a membership that carries
        privileges: `finance (not inherited)`."""
        return [self._marked(r, _shown(r[len(SCOPE_PREFIX):])) for r in sorted({*self.roles, *self.member_of})
                if r.startswith(SCOPE_PREFIX)]

    def other_roles(self, own: Sequence[str]) -> list[str]:
        """Every other mg_* role it is a member of, marked the same way. `own` are the groups the listing already
        shows in their own columns, left out when they are held in the ordinary way."""
        return [self._marked(r, _shown(r)) for r in sorted({*self.roles, *self.member_of})
                if not r.startswith(SCOPE_PREFIX) and not (r in own and r in self.roles)]


def members(cur: Any, name: str | None = None) -> list[Member]:
    cur.execute(_HELD, {"name": name})
    return [Member(name, bool(login), bool(superuser), bool(connects), tuple(roles), tuple(member_of))
            for name, login, superuser, connects, roles, member_of in cur.fetchall()]


def role_exists(cur: Any, name: str) -> bool:
    cur.execute("SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = %s", (name,))
    return cur.fetchone() is not None


def require_groups(cur: Any, groups: Sequence[str]) -> None:
    """Every group exists and the owner may grant it. On PostgreSQL 16 CREATEROLE is not enough for that: the
    owner needs ADMIN OPTION on the group, which it has on the roles it created itself."""
    cur.execute("SELECT g.rolname, pg_catalog.pg_has_role(session_user, g.oid, 'MEMBER WITH ADMIN OPTION') "
                "FROM pg_catalog.pg_roles g WHERE g.rolname = ANY(%s)", (list(groups),))
    found = dict(cur.fetchall())
    missing = sorted(set(groups) - set(found))
    if missing:
        raise AdminRefused(f"role(s) missing: {', '.join(missing)} (run `{PROGRAM} schema apply`; a scope is "
                           f"registered with `{PROGRAM} scope add`)")
    locked = sorted(g for g, admin in found.items() if not admin)
    if locked:
        raise AdminRefused(
            f"{OWNER_ENV} may not grant {', '.join(locked)}: the role(s) were created by another role. As a "
            f"superuser, once: GRANT {', '.join(locked)} TO <owner> WITH ADMIN OPTION, INHERIT FALSE, SET FALSE")


def require_scopes(cur: Any, scopes: Sequence[str]) -> None:
    cur.execute("SELECT s.name FROM mg.scopes s WHERE s.name = ANY(%s)", (list(scopes),))
    known = {row[0] for row in cur.fetchall()}
    unknown = sorted(set(scopes) - known)
    if unknown:
        raise AdminRefused(f"scope(s) not registered in this database: {', '.join(unknown)} (see `{PROGRAM} scope "
                           "list`; add one with `scope add`)")


# ---------------------------------------------------------------------------------------------------- schema


def schema_files() -> list[tuple[str, str]]:
    """(name, SQL text) of every packaged NNN_*.sql file, in order. Read with importlib.resources, so it works
    from a checkout, an editable install and an installed wheel alike."""
    try:
        root = importlib.resources.files(SCHEMA_PACKAGE)
        found = sorted((entry.name, entry.read_text(encoding="utf-8"))
                       for entry in root.iterdir() if _SCHEMA_FILE.fullmatch(entry.name))
    except (ModuleNotFoundError, OSError, UnicodeDecodeError):
        found = []
    if not found:
        raise AdminRefused(f"the schema files are not in this installation (package {SCHEMA_PACKAGE}): reinstall "
                           "memory-gate")
    return found


def apply_schema(conn: Any, out: Callable[[str], None], *, keep_public: bool = False) -> None:
    """Each file as one script on an autocommit session, stopping at the first error: what
    `psql -v ON_ERROR_STOP=1 -f FILE` does. The files open and close their own transaction, so a file is applied
    whole or not at all, and the files after a failed one are not attempted."""
    files = schema_files()
    with conn.cursor() as cur:
        fresh = schema_owner(cur) is None
        cur.execute("SELECT pg_catalog.current_database()")
        database = cur.fetchone()[0]
        if fresh and not keep_public:
            # A database that never held Memory Gate: close it to every role that is not let in by name. Done on
            # the first installation only; later runs leave the privileges of the database as they find them, so
            # that an upgrade cannot lock out a role somebody admitted through PUBLIC.
            cur.execute(sql.SQL("REVOKE ALL ON DATABASE {} FROM PUBLIC").format(sql.Identifier(database)))
        for name, text in files:
            try:
                cur.execute(text)
            except psycopg2.Error as exc:
                with contextlib.suppress(psycopg2.Error):
                    cur.execute("ROLLBACK")  # the file's own BEGIN left the session in a failed transaction
                db_error(log, exc, f"applying {name}")
                why = ""
                if getattr(exc.diag, "constraint_name", None) == "policy_rules_path_prefix_shape":
                    # The one refusal an upgrade can meet by design. The database's own message names the rules;
                    # here only what to do, because a stored prefix may hold anything.
                    why = (". A stored policy rule names neither a folder nor a note, and no rule is rewritten for "
                           "you: see the rules with 'policy list', remove each one that does not end with '/' or "
                           "'.md' with 'policy unset PREFIX', add it again in the form you mean with 'policy set', "
                           "then apply the schema again")
                elif getattr(exc, "pgcode", None) == NOT_A_MARKER:
                    # mg.scope_add, which the first file calls for the scope public. The name is the schema's own.
                    why = (". The marker role mg_scope_public exists and is not a plain marker role: it can log in "
                           "or has an attribute. As a superuser: ALTER ROLE mg_scope_public NOLOGIN NOSUPERUSER "
                           "NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS, then apply the schema again")
                elif getattr(exc.diag, "constraint_name", None) == "policy_rules_folded_key":
                    why = (". Two stored policy rules name the same folder or note in two spellings (letter case "
                           "or Unicode form), and no rule is chosen for you: see the rules with 'policy list', "
                           "remove one of each pair with 'policy unset PREFIX', then apply the schema again")
                elif getattr(exc.diag, "constraint_name", None) == "group_role_attributes":
                    # Raised by the reset of the group roles in 001_core.sql and 004_pending.sql. The names are
                    # the schema's own six; which of them it is stays in the database's message, which is not
                    # repeated here.
                    why = (". One of the group roles (mg_reader, mg_sync, mg_proposer, mg_approver, mg_writer, "
                           "mg_notifier) has an attribute that the role that applies the schema may not take "
                           "away: SUPERUSER, CREATEDB, REPLICATION or BYPASSRLS, or, on PostgreSQL 16 and later, "
                           "any attribute of a group this role holds no admin option on. As a superuser, for the "
                           "group that has it: "
                           "ALTER ROLE <group> NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION "
                           "NOBYPASSRLS, then apply the schema again")
                raise Failed(f"{name} was not applied (rolled back) and the files after it were not attempted; "
                             f"the files before it are in place and can be applied again{why}") from None
            out(f"applied {name}")
        owner = schema_owner(cur)
        public = public_may_connect(cur)
    out(f"schema mg: {'installed' if fresh else 're-applied'} in database {_shown(database)}, owned by "
        f"{_shown(owner)}")
    if fresh and not public:
        out(f"database {_shown(database)}: PUBLIC may no longer connect; login roles are let in by name "
            "(consumer add, service add)")
    elif public:
        out(f"NOTE: PUBLIC may connect to database {_shown(database)} (every login role of the cluster). To close "
            "it, as the owner of the database: REVOKE ALL ON DATABASE <name> FROM PUBLIC, then GRANT CONNECT to "
            "the roles that need it")
    with conn.cursor() as cur:
        note_ascii_folding(cur, out)


def note_ascii_folding(cur: Any, out: Callable[[str], None]) -> None:
    """One plain line when lower() of this database leaves an accented capital as it is (the C locale: ASCII
    letters only). mg.category compares rule and target lower-cased, so there a rule written `café/` does not cover
    a target written `CAFÉ/`. Nothing fails: it is a limit the owner should know, said where the schema is
    reported."""
    cur.execute("SELECT lower(U&'\\00C9') = U&'\\00C9'")  # E with an acute accent, kept out of the statement
    if cur.fetchone()[0]:
        out("this database lower-cases ASCII letters only: policy rules match other letters case-sensitively "
            "(limitation D9)")


def schema_status(conn: Any, owner: Owner, out: Callable[[str], None]) -> int:
    with conn.cursor() as cur:
        cur.execute("SELECT pg_catalog.current_database()")
        database = cur.fetchone()[0]
        installed = schema_owner(cur)
        version = conn.server_version
        out(f"database: {_shown(database)} (PostgreSQL {version // 10000}.{version % 10000})")
        out("packaged schema files: " + ", ".join(name for name, _ in schema_files()))
        if installed is None:
            out(f"schema mg: not installed (run `{PROGRAM} schema apply`)")
            return EXIT_FAILED
        mine = installed == owner.name
        out(f"schema mg: installed, owned by {_shown(installed)}"
            + (" (the role of MG_OWNER_DSN)" if mine else " (NOT the role of MG_OWNER_DSN)"))
        out("PUBLIC may connect to this database: " + ("yes" if public_may_connect(cur) else "no"))
        out("the installed objects are not compared with the files: apply again after every upgrade")
        note_ascii_folding(cur, out)
        return EXIT_OK if mine else EXIT_FAILED


# ---------------------------------------------------------------------------------------------------- scopes


def scope_add(conn: Any, name: str, description: str | None, out: Callable[[str], None]) -> None:
    check_scope_name(name)
    if description is not None and "\x00" in description:
        raise AdminRefused("invalid --description: it contains a NUL character")
    with transaction(conn) as cur:
        cur.execute("SELECT 1 FROM mg.scopes WHERE name = %s", (name,))
        existed = cur.fetchone() is not None
        # The database's own function: it validates the name again and creates the marker role with format('%I').
        cur.execute("SELECT mg.scope_add(%s, %s)", (name, description))
    out(f"scope {name}: {'already registered' if existed else 'registered'}, marker role {SCOPE_PREFIX}{name}")


def scope_list(conn: Any, out: Callable[[str], None]) -> None:
    with conn.cursor() as cur:
        cur.execute("SELECT s.name, (SELECT count(*) FROM mg.notes n WHERE n.scope = s.name), "
                    "coalesce(s.description, '') FROM mg.scopes s ORDER BY s.name")
        rows = [(name, str(count), _shown(description)) for name, count, description in cur.fetchall()]
    for line in _table(("scope", "notes", "description"), rows):
        out(line)


# ----------------------------------------------------------------------------------------------- login roles


@dataclass(frozen=True)
class NewLogin:
    """What `add` and `rotate` produce: the role, its groups and the variables of its environment file."""

    label: str  # "consumer" or the service kind
    name: str
    groups: tuple[str, ...]
    dsn_variable: str
    token_variable: str | None  # consumers only

    @property
    def default_file(self) -> Path:
        return Path(f"mg-{self.label}-{self.name}.env")


def consumer_login(name: str, scopes: Sequence[str], propose: bool) -> NewLogin:
    groups = (READER, *((PROPOSER,) if propose else ()), *(SCOPE_PREFIX + s for s in scopes))
    upper = name.upper()
    return NewLogin("consumer", name, groups, f"MG_CONSUMER_{upper}_DSN", f"MG_CONSUMER_{upper}_TOKEN")


def service_login(kind: str, name: str) -> NewLogin:
    spec = SERVICE_KINDS[kind]
    return NewLogin(kind, name, (spec.group,), spec.variable, None)


def _set_password(conn: Any, cur: Any, role: str, password: str) -> None:
    verifier = scram_verifier(conn, role, password)
    cur.execute(sql.SQL("ALTER ROLE {} PASSWORD {}").format(sql.Identifier(role), sql.Literal(verifier)))


def env_variables(conn: Any, owner_dsn: str, login: NewLogin, password: str, *, host: str | None,
                  port: int | None) -> dict[str, str]:
    """The lines of the environment file, built and checked before anything is changed: after the commit the only
    thing left to fail is the write itself."""
    variables: dict[str, str] = {}
    if login.token_variable:
        variables[login.token_variable] = new_secret()
    variables[login.dsn_variable] = login_dsn(conn, owner_dsn, login.name, password, host=host, port=port)
    if not all(_ENV_VALUE.fullmatch(value) for value in variables.values()):
        raise AdminRefused("the DSN of this role would hold a character that is not safe in an environment file")
    return variables


def _finish(login: NewLogin, variables: Mapping[str, str], path: Path, *, done: str,
            out: Callable[[str], None]) -> None:
    """After the commit: the environment file, then what was done. Never the password, the token or the DSN."""
    area = "consumer" if login.token_variable else "service"
    try:
        write_env_file(path, variables, f"Memory Gate {login.label} {login.name}: written by {PROGRAM}.")
    except OSError as exc:
        raise FileNotWritten(
            f"login role {login.name} was {done}, but its environment file could not be written "
            f"(class={type(exc).__name__}): nobody knows its password. Set a new one with "
            f"`{PROGRAM} {area} rotate {login.name} --env-file <path>`") from None
    out(f"wrote {' and '.join(variables)} to {_shown(path)} (mode 600)")


def login_add(conn: Any, owner_dsn: str, login: NewLogin, env_file: Path | None, *, host: str | None,
              port: int | None, out: Callable[[str], None]) -> None:
    check_login_name(login.name)
    path = check_env_path(env_file or login.default_file)
    password = new_secret()
    with conn.cursor() as cur:
        if role_exists(cur, login.name):
            raise AdminRefused(f"a role named {login.name} already exists in this cluster (roles are cluster-wide)")
        require_groups(cur, login.groups)
        cur.execute("SELECT pg_catalog.current_database()")
        database = cur.fetchone()[0]
    variables = env_variables(conn, owner_dsn, login, password, host=host, port=port)
    with transaction(conn) as cur:
        cur.execute(sql.SQL("CREATE ROLE {} " + _LOGIN_ATTRIBUTES).format(sql.Identifier(login.name)))
        for group in login.groups:
            cur.execute(sql.SQL("GRANT {} TO {}").format(sql.Identifier(group), sql.Identifier(login.name)))
        _set_password(conn, cur, login.name, password)
        cur.execute(sql.SQL("GRANT CONNECT ON DATABASE {} TO {}").format(
            sql.Identifier(database), sql.Identifier(login.name)))
        # GRANT by a role that may not grant is a warning, not an error: look at the result.
        cur.execute("SELECT pg_catalog.has_database_privilege(%s, pg_catalog.current_database(), 'CONNECT')",
                    (login.name,))
        if not cur.fetchone()[0]:
            raise Failed(f"{OWNER_ENV} cannot grant CONNECT on this database (it must own the database): nothing "
                         "was created")
    out(f"{login.label} {login.name}: login role created, member of {', '.join(login.groups)}; CONNECT on "
        f"database {_shown(database)}")
    _finish(login, variables, path, done="created", out=out)


def _managed(cur: Any, name: str, area: str, owner: Owner) -> Member:
    """The role `rotate` or `disable` may touch: an existing consumer (or service) role, never the owner itself, a
    superuser or a role that has nothing to do with Memory Gate."""
    check_existing_name(name)
    found = members(cur, name)
    if not found:
        raise AdminRefused("no such role (the mg_* groups and PostgreSQL's own roles are not login roles)")
    member = found[0]
    if member.name == owner.name or member.superuser:
        raise AdminRefused("refused: that role is the owner or a superuser")
    if not (member.is_consumer if area == "consumer" else member.kinds):
        wanted = "mg_reader, mg_proposer or a scope" if area == "consumer" else "the group of a service"
        raise AdminRefused(f"{_shown(member.name)} is not a {area} of Memory Gate (it does not hold {wanted}); "
                           f"see `{PROGRAM} {area} list`")
    return member


def login_rotate(conn: Any, owner_dsn: str, owner: Owner, area: str, name: str, env_file: Path | None, *,
                 enable: bool, host: str | None, port: int | None, out: Callable[[str], None]) -> None:
    with conn.cursor() as cur:
        member = _managed(cur, name, area, owner)
    if not _LOGIN_NAME.fullmatch(member.name):
        # The name goes into a file name, a variable name and a DSN: only names this tool would have created.
        raise AdminRefused(f"this role was not named by {PROGRAM} ({_NAME_RULE}): set its password by hand "
                           "(\\password in psql)")
    if area == "consumer":
        login = consumer_login(member.name, member.scopes, PROPOSER in member.roles)
    else:
        if len(member.kinds) != 1:
            raise AdminRefused(f"{_shown(member.name)} holds the groups of {len(member.kinds)} services "
                               f"({', '.join(member.kinds)}): a tool's role holds one")
        login = service_login(member.kinds[0], member.name)
    if not member.login and not enable:
        raise AdminRefused(f"{_shown(member.name)} is disabled (NOLOGIN): pass --enable to let it log in again "
                           "with the new password")
    path = check_env_path(env_file or login.default_file)
    password = new_secret()
    variables = env_variables(conn, owner_dsn, login, password, host=host, port=port)
    with transaction(conn) as cur:
        _set_password(conn, cur, login.name, password)
        if not member.login:
            cur.execute(sql.SQL("ALTER ROLE {} LOGIN").format(sql.Identifier(login.name)))
    out(f"{login.label} {_shown(login.name)}: new password set" + ("" if member.login else ", LOGIN restored")
        + "; the old password no longer works")
    _finish(login, variables, path, done="given a new password", out=out)
    if area == "consumer":
        out("the old token works until the server is restarted with the new file's two lines")


def login_disable(conn: Any, owner: Owner, area: str, name: str, out: Callable[[str], None]) -> None:
    with conn.cursor() as cur:
        member = _managed(cur, name, area, owner)
    with transaction(conn) as cur:
        cur.execute(sql.SQL("ALTER ROLE {} NOLOGIN").format(sql.Identifier(member.name)))
    out(f"{area} {_shown(member.name)}: " + ("disabled (NOLOGIN)" if member.login else "was already disabled")
        + "; new connections are refused, the role and its memberships are kept")
    if area == "consumer":
        out("also remove its MG_CONSUMER_<NAME>_TOKEN and _DSN from the server's environment and restart the server")


def login_list(conn: Any, area: str, out: Callable[[str], None]) -> None:
    with conn.cursor() as cur:
        found = members(cur)
    rows = []
    for m in found:
        # login: the role may log in at all; connects: to this database. Roles are cluster-wide, so a role of
        # another Memory Gate database in the same cluster is listed too, with "no" in the second column.
        state = ("yes" if m.login else "no", "yes" if m.connects else "no")
        # The scopes and the other roles are the ones the read wall and the role checks count (pg_has_role ...
        # 'MEMBER'), marked when the membership carries no privilege: see the comment above _HELD.
        if area == "consumer" and m.is_consumer:
            rows.append((_shown(m.name), *state, "yes" if READER in m.roles else "NO",
                         "yes" if PROPOSER in m.roles else "no", ", ".join(m.read_scopes) or "-",
                         ", ".join(m.other_roles((READER, PROPOSER))) or "-"))
        elif area == "service" and m.kinds:
            groups = [SERVICE_KINDS[k].group for k in m.kinds]
            rows.append((_shown(m.name), *state, ", ".join(m.kinds), ", ".join(m.other_roles(groups)) or "-"))
    headers = (("role", "login", "connects", "reads", "proposes", "scopes", "other mg_* roles")
               if area == "consumer" else ("role", "login", "connects", "kind", "other mg_* roles"))
    for line in _table(headers, rows):
        out(line)


def expected_snippet(login: NewLogin, scopes: Sequence[str], propose: bool) -> list[str]:
    """The lines for the verifier's expected file (docs/verify.md)."""
    if login.token_variable:
        return ["add to the verifier's expected file:", "",
                f"[consumers.{login.name}]", f'role = "{login.name}"',
                "scopes = [" + ", ".join(f'"{s}"' for s in scopes) + "]", f"propose = {str(propose).lower()}"]
    return ["add to the [roles] table of the verifier's expected file (a list, if the kind has several roles):", "",
            f'{login.label} = "{login.name}"']


# ---------------------------------------------------------------------------------------------------- policy


def policy_set(conn: Any, prefix: str, category: str, out: Callable[[str], None]) -> None:
    check_policy_prefix(prefix)
    if category not in CATEGORIES:
        raise AdminRefused(f"invalid category: one of {', '.join(CATEGORIES)}")
    with transaction(conn) as cur:
        cur.execute("SELECT r.category FROM mg.policy_rules r WHERE r.path_prefix = %s", (prefix,))
        before = cur.fetchone()
        # One rule per folder or note, whatever its spelling (the unique key policy_rules_folded_key). Asked here
        # for a message a person can act on; the stored prefix is not repeated, `policy list` shows it.
        cur.execute("SELECT count(*) FROM mg.policy_rules r WHERE r.path_prefix <> %s "
                    "AND lower(normalize(r.path_prefix, NFC)) = lower(normalize(%s, NFC))", (prefix, prefix))
        if cur.fetchone()[0]:
            raise AdminRefused("another rule names the same folder or note in another spelling (letter case or "
                               "Unicode form): see `policy list`, then change that rule or unset it first")
        cur.execute("INSERT INTO mg.policy_rules (path_prefix, category) VALUES (%s, %s) "
                    "ON CONFLICT (path_prefix) DO UPDATE SET category = EXCLUDED.category", (prefix, category))
    was = "new rule" if before is None else f"was {before[0]}"
    out(f"policy: {_shown(prefix)} -> {category} ({was}); it applies to proposals made from now on")
    _note_hidden(prefix, out)
    if category == "auto_approve":
        out("WARNING: under this prefix the proposals of a consumer that reads nothing but the scope public are "
            "written to the vault without a person approving them (those of any other consumer still wait, and so "
            "does a proposal whose target is in a folder that holds a note of another scope), and their outcome "
            "lets a proposer probe notes it cannot read (threat model, D1). Use auto_approve only for folders "
            "that every proposer may read anyway")


def policy_unset(conn: Any, prefix: str, out: Callable[[str], None]) -> None:
    check_policy_prefix(prefix, removing=True)
    with transaction(conn) as cur:
        cur.execute("DELETE FROM mg.policy_rules WHERE path_prefix = %s RETURNING category", (prefix,))
        removed = cur.fetchone()
    if removed is None:
        raise AdminRefused("no rule with exactly that prefix (see `policy list`)")
    out(f"policy: {_shown(prefix)} removed (was {removed[0]}); the next longest matching prefix now decides, "
        "needs_approval if there is none")


def policy_list(conn: Any, out: Callable[[str], None]) -> None:
    with conn.cursor() as cur:
        cur.execute("SELECT r.path_prefix, r.category FROM mg.policy_rules r ORDER BY r.path_prefix")
        rows = [(_shown(prefix), category) for prefix, category in cur.fetchall()]
    for line in _table(("prefix", "category"), rows):
        out(line)
    out("no matching prefix: needs_approval. The longest matching prefix wins")


def _note_hidden(text: str, out: Callable[[str], None]) -> None:
    count = hidden_count(text)
    if count:
        out(f"NOTE: the prefix holds {count} invisible or unusual character(s), shown above as escapes")


# ------------------------------------------------------------------------------------------------------- cli


class _Parser(argparse.ArgumentParser):
    """argparse quotes what was typed in some errors ("invalid choice: '...'"). A DSN pasted in the wrong place
    would come back on the screen and into whatever captures stderr, so those messages are cut before the value."""

    _QUOTING = ("invalid choice", "unrecognized arguments", "ambiguous option", "invalid ")

    def error(self, message: str) -> NoReturn:
        for marker in self._QUOTING:
            at = message.find(marker)
            if at >= 0:
                message = message[: at + len(marker)].rstrip() + " (see --help)"
                break
        self.print_usage(sys.stderr)
        self.exit(EXIT_CONFIG, f"{self.prog}: error: {message}\n")


def _parser() -> argparse.ArgumentParser:
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument(
        "--allow-superuser", action="store_true", default=argparse.SUPPRESS,
        help=f"go on when {OWNER_ENV} logs in as a superuser (refused by default: use a dedicated owner with "
        "CREATEROLE)")
    where = argparse.ArgumentParser(add_help=False)
    where.add_argument("--env-file", type=Path, metavar="PATH",
                       help="where to write the environment file (mode 600, never overwritten); default "
                       "./mg-consumer-NAME.env, or ./mg-KIND-NAME.env for a service")
    where.add_argument("--host", metavar="HOST",
                       help=f"host to write in the DSN, when the role connects from elsewhere (default: the host "
                       f"of {OWNER_ENV})")
    where.add_argument("--port", metavar="PORT", help=f"port to write in the DSN (default: the port of {OWNER_ENV})")

    parser = _Parser(
        prog=PROGRAM, parents=[common],
        description="Set up and maintain a Memory Gate database as the schema owner (configuration from "
        f"{OWNER_ENV}). Passwords and tokens are generated, written to an environment file of mode 600, and never "
        "shown.")
    areas = parser.add_subparsers(dest="area", required=True, metavar="AREA")

    def area(name: str, text: str) -> Any:
        sub = areas.add_parser(name, help=text, description=text, parents=[common])
        return sub.add_subparsers(dest="command", required=True, metavar="COMMAND")

    def command(group: Any, name: str, text: str, parents: Sequence[argparse.ArgumentParser] = ()) -> Any:
        return group.add_parser(name, help=text, description=text, parents=[common, *parents])

    schema = area("schema", "the schema files shipped with this package")
    apply = command(schema, "apply", "apply the packaged schema files in order; safe to repeat, and to run after "
                    "an upgrade")
    apply.add_argument("--keep-public", action="store_true",
                       help="on the first installation, do not close the database to PUBLIC (REVOKE ALL ON DATABASE "
                       "... FROM PUBLIC): for a database that other applications share")
    command(schema, "status", "say whether schema mg is installed and who owns it (exit 1 when it is not)")

    scope = area("scope", "scopes: named slices of the vault")
    add = command(scope, "add", "register a scope and create its marker role mg_scope_NAME")
    add.add_argument("name", metavar="NAME")
    add.add_argument("--description", metavar="TEXT")
    command(scope, "list", "the registered scopes, with the number of notes in each")

    consumer = area("consumer", "consumers: one LOGIN role and one bearer token each")
    add = command(consumer, "add", "create a consumer's login role; its password, DSN and token go to an "
                  "environment file", [where])
    add.add_argument("name", metavar="NAME", help="the consumer and its login role: " + _NAME_RULE)
    add.add_argument("--scopes", metavar="a,b", help="scopes it may read, comma separated; they must be registered")
    add.add_argument("--no-public", action="store_true",
                     help=f"do not add the scope {PUBLIC_SCOPE}, which every consumer gets otherwise")
    add.add_argument("--read-only", action="store_true", help="do not let it propose (no mg_proposer)")

    service = area("service", "the tools that log in with their own role: " + ", ".join(SERVICE_KINDS))
    add = command(service, "add", "create the login role of a tool; its DSN goes to an environment file", [where])
    add.add_argument("kind", metavar="KIND", help="one of: " + ", ".join(SERVICE_KINDS))
    add.add_argument("name", metavar="NAME", help="the login role: " + _NAME_RULE)

    for group, what in ((consumer, "consumer"), (service, "service")):
        rotate = command(group, "rotate", f"set a new password{' and a new token' if what == 'consumer' else ''} "
                         f"for a {what} and write a new environment file", [where])
        rotate.add_argument("name", metavar="NAME")
        rotate.add_argument("--enable", action="store_true", help="also restore LOGIN on a disabled role")
        disable = command(group, "disable", f"stop a {what} from logging in (ALTER ROLE ... NOLOGIN); the role "
                          "is kept")
        disable.add_argument("name", metavar="NAME")
        command(group, "list", f"{what} roles and the mg_* roles they hold")

    policy = area("policy", "the path policy of proposals (mg.policy_rules)")
    rule = command(policy, "set", "set the category of a path prefix; the longest matching prefix wins")
    rule.add_argument("prefix", metavar="PREFIX", help="relative to the vault root: a folder ending with '/', for "
                                                       "example Finance/, or one note ending with '.md'")
    rule.add_argument("category", metavar="CATEGORY", help="one of: " + ", ".join(CATEGORIES))
    unset = command(policy, "unset", "remove the rule of a path prefix")
    unset.add_argument("prefix", metavar="PREFIX")
    command(policy, "list", "the rules")
    return parser


def check_arguments(args: argparse.Namespace) -> None:
    """Everything that can be refused without a database, before connecting. No message repeats a value."""
    area, command = args.area, args.command
    if area == "scope" and command == "add":
        check_scope_name(args.name)
    elif area == "policy" and command in ("set", "unset"):
        check_policy_prefix(args.prefix, removing=command == "unset")
        if command == "set" and args.category not in CATEGORIES:
            raise AdminRefused(f"invalid CATEGORY: one of {', '.join(CATEGORIES)}")
    elif area in ("consumer", "service") and command in ("add", "rotate", "disable"):
        (check_login_name if command == "add" else check_existing_name)(args.name)
        if command != "disable":
            args.host, args.port = check_host(args.host), check_port(args.port)
        if command == "add" and area == "consumer":
            args.scopes = parse_scopes(args.scopes, public=not args.no_public)
        elif command == "add" and args.kind not in SERVICE_KINDS:
            raise AdminRefused("invalid KIND: one of " + ", ".join(SERVICE_KINDS))


def run(args: argparse.Namespace, conn: Any, owner_dsn: str, out: Callable[[str], None]) -> int:
    """One command on an open connection. `args` went through check_arguments."""
    area, command = args.area, args.command
    reads_only = command in ("list", "status")
    with conn.cursor() as cur:
        owner = vet_owner(cur, allow_superuser=getattr(args, "allow_superuser", False),
                          need_createrole=not reads_only and area != "policy")
        if conn.server_version < MIN_SERVER_VERSION:
            raise AdminRefused("Memory Gate needs PostgreSQL 16 or later")
        if area != "schema":
            require_schema(cur, owner)

    if area == "schema":
        if command == "status":
            return schema_status(conn, owner, out)
        with conn.cursor() as cur:
            installed = schema_owner(cur)
        if installed is not None and installed != owner.name:
            raise AdminRefused(f"schema mg belongs to {_shown(installed)}: apply the schema as that role")
        apply_schema(conn, out, keep_public=args.keep_public)
    elif area == "scope":
        if command == "list":
            scope_list(conn, out)
        else:
            scope_add(conn, args.name, args.description, out)
    elif area == "policy":
        if command == "list":
            policy_list(conn, out)
        elif command == "set":
            policy_set(conn, args.prefix, args.category, out)
        else:
            policy_unset(conn, args.prefix, out)
    elif command == "list":
        login_list(conn, area, out)
    elif command == "disable":
        login_disable(conn, owner, area, args.name, out)
    elif command == "rotate":
        login_rotate(conn, owner_dsn, owner, area, args.name, args.env_file, enable=args.enable, host=args.host,
                     port=args.port, out=out)
    else:
        scopes: tuple[str, ...] = ()
        propose = False
        if area == "consumer":
            scopes, propose = args.scopes, not args.read_only
            with conn.cursor() as cur:
                require_scopes(cur, scopes)
            login = consumer_login(args.name, scopes, propose)
        else:
            login = service_login(args.kind, args.name)
        login_add(conn, owner_dsn, login, args.env_file, host=args.host, port=args.port, out=out)
        for line in expected_snippet(login, scopes, propose):
            out(line)
    return EXIT_OK


# What a database error most often means here; the message of the error itself is never shown.
_HINTS = {
    "42501": f"the role of {OWNER_ENV} lacks a privilege for this (it must own schema mg and the database, hold "
             "CREATEROLE, and have ADMIN OPTION on the roles it changes)",
    "42710": "a role or an object with that name already exists",
    NOT_A_MARKER: "a role with the name of the scope's marker role exists and is not a plain marker role (it can "
                  "log in or has an attribute): as a superuser, ALTER ROLE mg_scope_<name> NOLOGIN NOSUPERUSER "
                  "NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS, or choose another scope name",
    "23514": "the database refused the value (a CHECK constraint)",
    "22023": "the database refused the value",
    "55P03": "another session holds a lock: stop what is using the database and try again",
    "57014": "the statement timed out",
}


def main(argv: list[str] | None = None, env: Mapping[str, str] | None = None,
         out: Callable[[str], None] | None = None) -> int:
    args = _parser().parse_args(argv)
    env = os.environ if env is None else env
    out = print if out is None else out

    def refuse(kind: str, message: str) -> None:
        print(f"{PROGRAM}: {kind}: {message}", file=sys.stderr)

    level = env.get("MG_LOG_LEVEL", "WARNING").strip().upper() or "WARNING"
    if level not in ("DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"):
        refuse("refused", "MG_LOG_LEVEL must be DEBUG, INFO, WARNING, ERROR or CRITICAL")
        return EXIT_CONFIG
    logging.basicConfig(level=level, format="%(levelname)s %(name)s %(message)s")
    log.setLevel(level)

    dsn = env.get(OWNER_ENV, "").strip()
    if not dsn:
        refuse("refused", f"{OWNER_ENV} is missing or empty")
        return EXIT_CONFIG
    what = f"{args.area} {args.command}"
    conn = None
    try:
        check_arguments(args)
        # Applying the schema to a database that holds data can take longer than a single call of a tool.
        conn = connect(dsn, OWNER_ENV, PROGRAM, statement_timeout_ms=300_000 if args.area == "schema" else 30_000)
        return run(args, conn, dsn, out)
    except (AdminRefused, RoleRefused) as exc:
        refuse("refused", str(exc))
        return EXIT_CONFIG
    except Failed as exc:
        refuse("failed", str(exc))
        return EXIT_FAILED
    except FileNotWritten as exc:
        refuse("INCOMPLETE", str(exc))
        return EXIT_NO_FILE
    except psycopg2.Error as exc:
        db_error(log, exc, what)
        hint = _HINTS.get(getattr(exc, "pgcode", None) or "")
        refuse("failed", f"{what}: nothing was changed" + (f" ({hint})" if hint else ""))
        return EXIT_FAILED
    except Exception as exc:  # no traceback: a line of source or a local value must not reach a captured log
        refuse("failed", f"{what}: unexpected error (class={type(exc).__name__}); an unfinished change was "
               "rolled back")
        return EXIT_FAILED
    finally:
        if conn is not None:
            conn.close()


def cli() -> None:
    sys.exit(main())


if __name__ == "__main__":
    cli()
