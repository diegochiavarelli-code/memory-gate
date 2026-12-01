"""Fixtures for the database tests.

The tests need a disposable PostgreSQL 16+ server. The admin DSN is read from MG_TEST_ADMIN_DSN; when the
variable is missing or the server does not answer, every database test is skipped (or fails, when
MG_TEST_REQUIRE_DB is set, as in CI).

Each test gets a fresh database with a random name, with the four schema files applied twice (to prove they
can be re-applied). Login roles for the test consumers are created once per session with random names and
random passwords generated at runtime. At the end the databases, the login roles and any project role that did
not exist before the session are dropped. Roles are cluster-wide, so use a dedicated test server.
"""

from __future__ import annotations

import os
import secrets
from dataclasses import dataclass, field
from pathlib import Path

import psycopg2
import psycopg2.extensions
import pytest
from psycopg2 import sql

ADMIN_DSN_ENV = "MG_TEST_ADMIN_DSN"
REQUIRE_DB_ENV = "MG_TEST_REQUIRE_DB"
SCHEMA_DIR = Path(__file__).resolve().parents[2] / "schema"
SCHEMA_FILES = ("001_core.sql", "002_proposals.sql", "003_outcomes.sql", "004_pending.sql")

# Logical test consumers and the group roles they belong to.
MEMBERSHIPS: dict[str, tuple[str, ...]] = {
    "alice": ("mg_reader", "mg_scope_public", "mg_scope_finance"),
    "bob": ("mg_reader", "mg_scope_public"),
    "carol": ("mg_reader",),
    "proposer": ("mg_proposer",),
    "proposer2": ("mg_proposer",),
    "approver": ("mg_approver",),
    "writer": ("mg_writer",),
    "writer2": ("mg_writer",),
    "sync": ("mg_sync",),
    # Consumers of the MCP server tests (tests/db/test_server_*.py).
    "gate_alice": ("mg_reader", "mg_proposer", "mg_scope_public", "mg_scope_finance"),
    "gate_bob": ("mg_reader", "mg_proposer", "mg_scope_public"),
    "gate_carol": ("mg_reader", "mg_scope_public"),
    "gate_nobody": (),
}
EXTRA_SCOPES = ("finance", "journal")


def _connect(params: dict, **overrides) -> psycopg2.extensions.connection:
    merged = {**params, **overrides}
    merged.setdefault("connect_timeout", 5)
    conn = psycopg2.connect(**merged)
    conn.autocommit = True
    return conn


@dataclass
class Cluster:
    # repr=False: credentials must never appear in assertion messages or tracebacks.
    admin_params: dict = field(repr=False)
    logins: dict[str, tuple[str, str]] = field(repr=False)  # logical name -> (role name, password)

    def role(self, name: str) -> str:
        return self.logins[name][0]


@dataclass
class Database:
    cluster: Cluster = field(repr=False)
    name: str
    admin: psycopg2.extensions.connection = field(repr=False)
    _conns: dict[str, psycopg2.extensions.connection] = field(default_factory=dict, repr=False)

    def conn(self, who: str) -> psycopg2.extensions.connection:
        """Connection to the test database, authenticated as the logical consumer `who`."""
        if who not in self._conns:
            role, password = self.cluster.logins[who]
            self._conns[who] = _connect(
                self.cluster.admin_params, dbname=self.name, user=role, password=password
            )
        return self._conns[who]

    def role(self, who: str) -> str:
        return self.cluster.role(who)

    def dsn(self, who: str) -> str:
        """Connection string for the logical consumer `who` on the test database."""
        role, password = self.cluster.logins[who]
        params = {**self.cluster.admin_params, "dbname": self.name, "user": role, "password": password}
        return psycopg2.extensions.make_dsn(**params)

    def run(self, who: str, query, params=None):
        """Execute as `who` ('admin' for the owner) and return all rows, or None if there are none."""
        conn = self.admin if who == "admin" else self.conn(who)
        with conn.cursor() as cur:
            cur.execute(query, params)
            return cur.fetchall() if cur.description else None

    def one(self, who: str, query, params=None):
        rows = self.run(who, query, params)
        assert rows is not None and len(rows) == 1, rows
        return rows[0][0] if len(rows[0]) == 1 else rows[0]

    def apply_schema(self) -> None:
        with self.admin.cursor() as cur:
            for name in SCHEMA_FILES:
                cur.execute((SCHEMA_DIR / name).read_text(encoding="utf-8"))

    def add_note(self, path: str, content: str, scope: str = "public", title: str | None = None) -> None:
        self.run(
            "admin",
            "INSERT INTO mg.notes (path, scope, title, content) VALUES (%s, %s, %s, %s)",
            (path, scope, title, content),
        )

    def close(self) -> None:
        for conn in self._conns.values():
            conn.close()
        self._conns.clear()
        self.admin.close()


def _unavailable(reason: str):
    """Skip, unless MG_TEST_REQUIRE_DB is set (CI): then a missing server is a failure, not a silent skip."""
    if os.environ.get(REQUIRE_DB_ENV):
        pytest.fail(f"{reason} and {REQUIRE_DB_ENV} is set")
    pytest.skip(f"{reason}: database tests skipped")


@pytest.fixture(scope="session")
def admin_params() -> dict:
    dsn = os.environ.get(ADMIN_DSN_ENV)
    if not dsn:
        _unavailable(f"{ADMIN_DSN_ENV} is not set")
    params = psycopg2.extensions.parse_dsn(dsn)
    try:
        conn = _connect(params, connect_timeout=3)
    except psycopg2.OperationalError:
        _unavailable(f"PostgreSQL at {ADMIN_DSN_ENV} is not reachable")
    with conn.cursor() as cur:
        cur.execute("SHOW server_version_num")
        version = int(cur.fetchone()[0])
    conn.close()
    if version < 160000:
        pytest.skip("database tests need PostgreSQL 16 or later")
    return params


def _mg_roles(conn) -> set[str]:
    with conn.cursor() as cur:
        cur.execute(r"SELECT rolname FROM pg_roles WHERE rolname LIKE 'mg\_%'")
        return {r[0] for r in cur.fetchall()}


@pytest.fixture(scope="session")
def cluster(admin_params):
    admin = _connect(admin_params)
    preexisting = _mg_roles(admin)
    suffix = secrets.token_hex(4)
    logins: dict[str, tuple[str, str]] = {}
    with admin.cursor() as cur:
        for name in MEMBERSHIPS:
            role = f"mgt_{name}_{suffix}"
            password = secrets.token_urlsafe(24)
            cur.execute(
                sql.SQL("CREATE ROLE {} LOGIN PASSWORD {}").format(
                    sql.Identifier(role), sql.Literal(password)
                )
            )
            logins[name] = (role, password)
    try:
        yield Cluster(admin_params=admin_params, logins=logins)
    finally:
        with admin.cursor() as cur:
            for role, _ in logins.values():
                cur.execute(sql.SQL("DROP ROLE IF EXISTS {}").format(sql.Identifier(role)))
            for role in sorted(_mg_roles(admin) - preexisting):
                cur.execute(sql.SQL("DROP ROLE IF EXISTS {}").format(sql.Identifier(role)))
        admin.close()


def _fresh_database(cluster, options: str = ""):
    name = f"mg_test_{secrets.token_hex(6)}"
    server = _connect(cluster.admin_params)
    with server.cursor() as cur:
        cur.execute(sql.SQL("CREATE DATABASE {} " + options).format(sql.Identifier(name)))
    database = Database(cluster=cluster, name=name, admin=_connect(cluster.admin_params, dbname=name))
    try:
        database.apply_schema()
        database.apply_schema()  # idempotency: a second application must succeed and change nothing
        for scope in EXTRA_SCOPES:
            database.run("admin", "SELECT mg.scope_add(%s, %s)", (scope, f"test scope {scope}"))
        with database.admin.cursor() as cur:
            for who, groups in MEMBERSHIPS.items():
                for group in groups:
                    cur.execute(
                        sql.SQL("GRANT {} TO {}").format(
                            sql.Identifier(group), sql.Identifier(cluster.role(who))
                        )
                    )
        yield database
    finally:
        database.close()
        with server.cursor() as cur:
            cur.execute(sql.SQL("DROP DATABASE IF EXISTS {} WITH (FORCE)").format(sql.Identifier(name)))
        server.close()


@pytest.fixture
def db(cluster):
    yield from _fresh_database(cluster)


@pytest.fixture
def db_c(cluster):
    """Like `db`, in a database whose locale is C: there lower() folds ASCII letters only, whatever the locale of
    the server the suite runs on. For what must hold in such a database too."""
    yield from _fresh_database(cluster, "TEMPLATE template0 LOCALE_PROVIDER libc LC_COLLATE 'C' LC_CTYPE 'C'")


@pytest.fixture
def notifier(db):
    """A LOGIN role that is a member of mg_notifier only, known to `db` as "notifier" for one test; yields its name.

    It is not one of MEMBERSHIPS on purpose: the standing roles describe a deployment without a notifier, which is
    normal, and the verifier tests count the login roles they know.
    """
    role, password = f"mgt_notifier_{secrets.token_hex(4)}", secrets.token_urlsafe(24)
    db.run("admin", sql.SQL("CREATE ROLE {} LOGIN PASSWORD {} IN ROLE mg_notifier").format(
        sql.Identifier(role), sql.Literal(password)))
    db.cluster.logins["notifier"] = (role, password)
    try:
        yield role
    finally:
        conn = db._conns.pop("notifier", None)
        if conn is not None:
            conn.close()
        del db.cluster.logins["notifier"]
        # DROP OWNED also takes back what a test granted to the role itself in this database.
        db.run("admin", sql.SQL("DROP OWNED BY {}").format(sql.Identifier(role)))
        db.run("admin", sql.SQL("DROP ROLE {}").format(sql.Identifier(role)))


@pytest.fixture
def login(db):
    """Makes LOGIN roles for one test: login("label", *groups) creates one with those memberships, makes it known to
    `db` under that label and returns its role name.

    For memberships the standing consumers do not have (a scope that is not inherited, a role that is dropped in
    the middle of the test). Like the notifier, these roles are not in MEMBERSHIPS, so the verifier tests do not
    see them. What is left of them at the end of the test is dropped.
    """
    made: list[str] = []

    def make(label: str, *groups: str) -> str:
        role, password = f"mgt_{label}_{secrets.token_hex(4)}", secrets.token_urlsafe(24)
        db.run("admin", sql.SQL("CREATE ROLE {} LOGIN PASSWORD {}").format(sql.Identifier(role), sql.Literal(password)))
        for group in groups:
            db.run("admin", sql.SQL("GRANT {} TO {}").format(sql.Identifier(group), sql.Identifier(role)))
        db.cluster.logins[label] = (role, password)
        made.append(label)
        return role

    try:
        yield make
    finally:
        for label in reversed(made):
            conn = db._conns.pop(label, None)
            if conn is not None:
                conn.close()
            role, _ = db.cluster.logins.pop(label)
            if db.one("admin", "SELECT count(*) FROM pg_roles WHERE rolname = %s", (role,)):
                db.run("admin", sql.SQL("DROP OWNED BY {}").format(sql.Identifier(role)))
                db.run("admin", sql.SQL("DROP ROLE {}").format(sql.Identifier(role)))


@pytest.fixture
def notes(db):
    """A small vault: two public notes, one finance note, one journal note."""
    db.add_note("Projects/roadmap.md", "Roadmap for the garden project: plant one tomato row in spring.", title="Roadmap")
    db.add_note("Projects/ideas.md", "Ideas: a solar powered tomato dryer.", title="Ideas")
    db.add_note("Finance/budget.md", "Budget: tomato seeds cost twelve units.", scope="finance", title="Budget")
    db.add_note("Journal/day-one.md", "Dear journal, the tomatoes are growing.", scope="journal", title="Day one")
    return db


def _raises_pg(code: str):

    class _Ctx:
        def __enter__(self):
            self._ctx = pytest.raises(psycopg2.Error)
            self.info = self._ctx.__enter__()
            return self.info

        def __exit__(self, exc_type, exc, tb):
            handled = self._ctx.__exit__(exc_type, exc, tb)
            if handled:
                assert self.info.value.pgcode == code, (
                    f"expected SQLSTATE {code}, got {self.info.value.pgcode}: {self.info.value}"
                )
            return handled

    return _Ctx()


@pytest.fixture
def raises_pg():
    """raises_pg("42501") works like pytest.raises for a psycopg2 error with that SQLSTATE."""
    return _raises_pg
