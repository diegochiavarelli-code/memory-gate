"""memory-gate-admin against the test cluster, as a dedicated owner with CREATEROLE that is not a superuser.

Every test gets its own owner role and its own database, and runs the command the way a person would: arguments
in, exit code, stdout and stderr out. At the end of each test everything the command printed or logged is searched
for every secret the test knows about: the owner's password, the cluster admin's, and each password, token and DSN
found in the environment files the command wrote. Roles are cluster-wide, so every role a test creates carries a
random prefix and is dropped afterwards.
"""

from __future__ import annotations

import contextlib
import io
import logging
import os
import secrets
import stat
import tomllib
from dataclasses import dataclass, field
from pathlib import Path

import psycopg2
import psycopg2.extensions
import pytest
from psycopg2 import sql
from psycopg2.extensions import make_dsn, parse_dsn

import hostile
from conftest import _connect
from memory_gate import admin, config, roles, verify

CORE_GROUPS = ("mg_reader", "mg_sync", "mg_proposer", "mg_approver", "mg_writer", "mg_notifier")


@dataclass
class Result:
    code: int
    out: list[str]
    err: str

    @property
    def text(self) -> str:
        return "\n".join(self.out)


@dataclass
class Owned:
    """A database owned by a fresh CREATEROLE role, and the command run as that role."""

    params: dict = field(repr=False)
    database: str
    owner: str
    owner_password: str = field(repr=False)
    prefix: str
    folder: Path
    caplog: pytest.LogCaptureFixture = field(repr=False)
    server: psycopg2.extensions.connection = field(repr=False)  # the cluster admin, on the test database
    captured: list[str] = field(default_factory=list, repr=False)
    secrets: set[str] = field(default_factory=set, repr=False)

    @property
    def owner_dsn(self) -> str:
        return make_dsn(**{**self.params, "dbname": self.database, "user": self.owner,
                           "password": self.owner_password})

    @property
    def superuser_dsn(self) -> str:
        return make_dsn(**{**self.params, "dbname": self.database})

    def name(self, label: str) -> str:
        return f"{self.prefix}{label}"

    def scope(self, label: str) -> str:
        return f"t{self.prefix[5:]}{label}"

    def run(self, *argv: str, dsn: str | None = None, env: dict | None = None) -> Result:
        """The command, with everything it prints or logs kept for the search at the end of the test."""
        if env is None:
            env = {"MG_OWNER_DSN": dsn or self.owner_dsn, "MG_LOG_LEVEL": "DEBUG"}
        out: list[str] = []
        stdout, stderr = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            try:
                code = admin.main(list(argv), env=env, out=out.append)
            except SystemExit as exc:  # argparse: --help or a usage error
                code = exc.code
        self.captured += [*out, stdout.getvalue(), stderr.getvalue()]
        return Result(code, out + stdout.getvalue().splitlines(), stderr.getvalue())

    def ok(self, *argv: str, **kwargs) -> Result:
        result = self.run(*argv, **kwargs)
        assert result.code == 0, (argv, result.err, self.caplog.text)
        return result

    def sql(self, query, params=None):
        """As the cluster admin, on the test database."""
        with self.server.cursor() as cur:
            cur.execute(query, params)
            return cur.fetchall() if cur.description else None

    def as_owner(self, query, params=None):
        conn = psycopg2.connect(self.owner_dsn)
        conn.autocommit = True
        try:
            with conn.cursor() as cur:
                cur.execute(query, params)
                return cur.fetchall() if cur.description else None
        finally:
            conn.close()

    def env_file(self, path: Path) -> dict[str, str]:
        """The NAME=value lines of an environment file. Its values become secrets to search the output for."""
        values = {}
        for line in path.read_text(encoding="ascii").splitlines():
            if line and not line.startswith("#"):
                key, _, value = line.partition("=")
                values[key] = value
                self.secrets.add(value)
                if key.endswith("_DSN"):
                    self.secrets.add(parse_dsn(value)["password"])
        return values

    def role(self, name: str):
        """(login, superuser, createrole, createdb, replication, bypassrls, inherit) of a role, or None."""
        rows = self.sql("SELECT rolcanlogin, rolsuper, rolcreaterole, rolcreatedb, rolreplication, rolbypassrls, "
                        "rolinherit FROM pg_roles WHERE rolname = %s", (name,))
        return rows[0] if rows else None

    def groups(self, name: str) -> set[str]:
        """The mg_* roles `name` holds through memberships that carry privileges."""
        rows = self.sql("SELECT g.rolname FROM pg_auth_members a JOIN pg_roles g ON g.oid = a.roleid "
                        "JOIN pg_roles r ON r.oid = a.member WHERE r.rolname = %s "
                        "AND (a.inherit_option OR a.set_option)", (name,))
        return {r[0] for r in rows}

    def grant_admin(self, *names: str) -> None:
        """What a superuser does once when a role was not created by the owner: let the owner grant it."""
        for name in names:
            self.sql(sql.SQL("GRANT {} TO {} WITH ADMIN OPTION, INHERIT FALSE, SET FALSE").format(
                sql.Identifier(name), sql.Identifier(self.owner)))

    def add_note(self, path: str, scope: str) -> None:
        self.as_owner("INSERT INTO mg.notes (path, scope, title, content) VALUES (%s, %s, %s, %s)",
                      (path, scope, path, f"text of {path}"))


def login(dsn: str):
    conn = psycopg2.connect(dsn, connect_timeout=5)
    conn.autocommit = True
    return conn


def readable(dsn: str) -> list[str]:
    conn = login(dsn)
    try:
        with conn.cursor() as cur:
            cur.execute("SELECT path FROM mg.readable_notes ORDER BY path")
            return [r[0] for r in cur.fetchall()]
    finally:
        conn.close()


def _bare(cluster, tmp_path, caplog, monkeypatch, options=""):
    caplog.set_level(logging.DEBUG)
    monkeypatch.chdir(tmp_path)  # default environment files land in the test's own folder
    params = cluster.admin_params
    tag = secrets.token_hex(3)
    owner, password, database = f"mgt_o{tag}_owner", secrets.token_urlsafe(24), f"mg_admin_{tag}"
    root = _connect(params)
    with root.cursor() as cur:
        cur.execute("SELECT rolname FROM pg_roles")
        existing = {r[0] for r in cur.fetchall()}
        cur.execute(sql.SQL("CREATE ROLE {} LOGIN CREATEROLE PASSWORD {}").format(
            sql.Identifier(owner), sql.Literal(password)))
        cur.execute(sql.SQL("CREATE DATABASE {} OWNER {} " + options).format(sql.Identifier(database),
                                                                           sql.Identifier(owner)))
    owned = Owned(params=params, database=database, owner=owner, owner_password=password, prefix=f"mgt_a{tag}_",
                  folder=tmp_path, caplog=caplog, server=_connect(params, dbname=database))
    owned.secrets |= {password, owned.owner_dsn}
    if params.get("password"):
        owned.secrets.add(params["password"])
    try:
        yield owned
        everything = "\n".join(owned.captured) + caplog.text
        for secret in owned.secrets:
            assert secret not in everything, "a password, a token or a DSN was printed or logged"
        assert "postgresql://" not in everything and "password=" not in everything
    finally:
        owned.server.close()
        with root.cursor() as cur:
            cur.execute(sql.SQL("DROP DATABASE IF EXISTS {} WITH (FORCE)").format(sql.Identifier(database)))
            # Every role this test made: the tagged ones, and any other that was not there before (a test that
            # fails to refuse a hostile name must not leave it in the cluster). The untagged mg_* groups belong to
            # the session and are dropped by the `cluster` fixture.
            cur.execute("SELECT rolname FROM pg_roles ORDER BY 1")
            made = [r[0] for r in cur.fetchall()
                    if r[0] != owner and (f"t{tag}_" in r[0] if r[0].startswith("mg_") else r[0] not in existing)]
            for name in made:
                cur.execute(sql.SQL("DROP ROLE IF EXISTS {}").format(sql.Identifier(name)))
            cur.execute(sql.SQL("DROP ROLE IF EXISTS {}").format(sql.Identifier(owner)))
        root.close()


@pytest.fixture
def bare(cluster, tmp_path, caplog, monkeypatch):
    """An owner role and an empty database it owns: the state after the two manual statements of the docs."""
    yield from _bare(cluster, tmp_path, caplog, monkeypatch)


@pytest.fixture
def bare_c(cluster, tmp_path, caplog, monkeypatch):
    """Like `bare`, in a database whose locale is C: there lower() folds ASCII letters only."""
    yield from _bare(cluster, tmp_path, caplog, monkeypatch,
                     "TEMPLATE template0 LOCALE_PROVIDER libc LC_COLLATE 'C' LC_CTYPE 'C'")


@pytest.fixture
def owned(bare):
    """The schema applied by the command. The core groups of a shared test cluster may have been created by the
    cluster admin in an earlier test: the owner is then given the right to grant them, as it has in a cluster where
    it created them itself."""
    bare.ok("schema", "apply")
    bare.grant_admin(*CORE_GROUPS, "mg_scope_public")
    return bare


@pytest.fixture
def spy(monkeypatch):
    """Record every statement the command sends, as sent; optionally fail the first one that starts with `fail_on`."""

    class Spy(psycopg2.extensions.cursor):
        statements: list[str] = []
        fail_on: str | None = None

        def execute(self, query, vars=None):
            text = query.as_string(self) if isinstance(query, sql.Composable) else str(query)
            if Spy.fail_on and text.lstrip().startswith(Spy.fail_on):
                raise psycopg2.OperationalError("injected failure")
            result = super().execute(query, vars)
            Spy.statements.append(self.query.decode("utf-8"))
            return result

    def connect(*args, **kwargs):
        conn = roles.connect(*args, **kwargs)
        conn.cursor_factory = Spy
        return conn

    monkeypatch.setattr(admin, "connect", connect)
    return Spy


def catalog_snapshot(owned: Owned) -> tuple:
    """Enough of the catalog to tell whether re-applying the schema changed anything."""
    return (
        owned.sql("SELECT c.relname, c.relkind, c.relacl::text FROM pg_class c JOIN pg_namespace n "
                  "ON n.oid = c.relnamespace WHERE n.nspname = 'mg' ORDER BY 1"),
        owned.sql("SELECT p.oid::regprocedure::text, p.prosecdef, p.proacl::text, md5(p.prosrc) FROM pg_proc p "
                  "JOIN pg_namespace n ON n.oid = p.pronamespace WHERE n.nspname = 'mg' ORDER BY 1"),
        owned.sql("SELECT t.tgname, t.tgenabled FROM pg_trigger t JOIN pg_class c ON c.oid = t.tgrelid "
                  "JOIN pg_namespace n ON n.oid = c.relnamespace WHERE n.nspname = 'mg' ORDER BY 1"),
        owned.sql("SELECT key, value FROM mg.settings ORDER BY 1"),
        owned.sql("SELECT name, description FROM mg.scopes ORDER BY 1"),
        owned.sql("SELECT path_prefix, category FROM mg.policy_rules ORDER BY 1"),
        owned.sql("SELECT datacl::text FROM pg_database WHERE datname = current_database()"),
        owned.sql("SELECT nspacl::text, pg_get_userbyid(nspowner) FROM pg_namespace WHERE nspname = 'mg'"),
    )


# ---------------------------------------------------------------------------------------------------- schema


def test_schema_status_then_apply_then_apply_again_changes_nothing(bare):
    status = bare.run("schema", "status")
    assert status.code == 1 and "schema mg: not installed" in status.text
    assert "packaged schema files: 001_core.sql, 002_proposals.sql, 003_outcomes.sql" in status.text
    assert bare.sql("SELECT has_database_privilege('public', current_database(), 'CONNECT')")[0][0] is True

    first = bare.ok("schema", "apply")
    assert first.out[:3] == ["applied 001_core.sql", "applied 002_proposals.sql", "applied 003_outcomes.sql"]
    assert f"schema mg: installed in database {bare.database}, owned by {bare.owner}" in first.text
    assert "PUBLIC may no longer connect" in first.text
    assert bare.sql("SELECT pg_get_userbyid(nspowner) FROM pg_namespace WHERE nspname = 'mg'") == [(bare.owner,)]
    assert bare.sql("SELECT has_database_privilege('public', current_database(), 'CONNECT')")[0][0] is False

    bare.ok("scope", "add", bare.scope("kept"), "--description", "a scope that must survive")
    bare.ok("policy", "set", "Kept/", "forbidden")
    bare.as_owner("UPDATE mg.settings SET value = '7' WHERE key = 'daily_proposal_cap'")
    before = catalog_snapshot(bare)

    second = bare.ok("schema", "apply")
    assert f"schema mg: re-applied in database {bare.database}" in second.text
    assert "PUBLIC" not in second.text
    assert catalog_snapshot(bare) == before

    status = bare.ok("schema", "status")
    assert f"schema mg: installed, owned by {bare.owner} (the role of MG_OWNER_DSN)" in status.text
    assert "PUBLIC may connect to this database: no" in status.text


def test_schema_apply_stops_at_the_first_error_like_psql_on_error_stop(bare, monkeypatch):
    files = [("001_ok.sql", "BEGIN; CREATE TABLE public.mgt_one (); COMMIT;"),
             ("002_bad.sql", "BEGIN; CREATE TABLE public.mgt_two (); SELECT 1/0; COMMIT;"),
             ("003_never.sql", "CREATE TABLE public.mgt_three ();")]
    monkeypatch.setattr(admin, "schema_files", lambda: files)
    result = bare.run("schema", "apply")
    assert result.code == 1
    assert result.out == ["applied 001_ok.sql"]
    assert "002_bad.sql was not applied (rolled back)" in result.err
    assert "sqlstate=22012" in bare.caplog.text and "division" not in bare.caplog.text + result.err
    tables = {r[0] for r in bare.sql("SELECT tablename FROM pg_tables WHERE tablename LIKE 'mgt\\_%'")}
    assert tables == {"mgt_one"}


ASCII_ONLY = ("this database lower-cases ASCII letters only: policy rules match other letters case-sensitively "
              "(limitation D9)")
FOLDS_ASCII_ONLY = "SELECT lower(U&'\\00C9') = U&'\\00C9'"


def test_schema_apply_and_status_say_when_the_database_folds_ascii_letters_only(bare_c):
    if bare_c.sql(FOLDS_ASCII_ONLY) != [(True,)]:
        pytest.skip("this server folds other letters even in a database with LC_CTYPE 'C'")
    first = bare_c.ok("schema", "apply")
    assert first.out[-1] == ASCII_ONLY and first.out.count(ASCII_ONLY) == 1
    assert bare_c.ok("schema", "apply").out[-1] == ASCII_ONLY  # said again at every apply: it is still true
    assert ASCII_ONLY in bare_c.ok("schema", "status").out
    # What the line is about: an accented capital in a target does not meet the rule written with the small letter.
    bare_c.ok("policy", "set", "caf\u00e9/", "forbidden")
    assert bare_c.as_owner("SELECT mg.category(U&'CAF\\00C9/x.md'), mg.category(U&'CAF\\00E9/x.md')") == [
        ("needs_approval", "forbidden")]


def test_schema_apply_and_status_say_nothing_of_it_where_the_database_folds_other_letters(bare):
    if bare.sql(FOLDS_ASCII_ONLY) != [(False,)]:
        pytest.skip("the default locale of this server folds ASCII letters only")
    for command in ("apply", "apply", "status"):
        assert not any("lower-cases ASCII letters only" in line for line in bare.ok("schema", command).out)
    bare.ok("policy", "set", "caf\u00e9/", "forbidden")
    assert bare.as_owner("SELECT mg.category(U&'CAF\\00C9/x.md')") == [("forbidden",)]


def test_schema_apply_leaves_the_database_privileges_alone_after_the_first_installation(owned):
    owned.as_owner(sql.SQL("GRANT CONNECT ON DATABASE {} TO PUBLIC").format(sql.Identifier(owned.database)))
    result = owned.ok("schema", "apply")
    assert "NOTE: PUBLIC may connect to database" in result.text
    assert owned.sql("SELECT has_database_privilege('public', current_database(), 'CONNECT')")[0][0] is True
    assert "PUBLIC may connect to this database: yes" in owned.ok("schema", "status").text


def test_keep_public_leaves_the_database_open_on_the_first_installation(bare):
    result = bare.ok("schema", "apply", "--keep-public")
    assert "NOTE: PUBLIC may connect to database" in result.text and "no longer" not in result.text
    assert bare.sql("SELECT has_database_privilege('public', current_database(), 'CONNECT')")[0][0] is True
    assert bare.sql("SELECT datacl IS NULL FROM pg_database WHERE datname = current_database()") == [(True,)]


def test_a_command_before_the_schema_is_refused(bare):
    for argv in (("scope", "list"), ("consumer", "add", bare.name("alice")), ("policy", "list")):
        result = bare.run(*argv)
        assert result.code == 2 and "schema mg is not installed" in result.err and "schema apply" in result.err
    assert bare.role(bare.name("alice")) is None and list(bare.folder.iterdir()) == []


# ------------------------------------------------------------------------------------------- owner and DSN


def test_a_superuser_is_refused_without_the_flag_and_accepted_with_it(owned):
    for argv in (("schema", "apply"), ("schema", "status"), ("scope", "list"), ("consumer", "add", owned.name("x")),
                 ("consumer", "list"), ("policy", "set", "A/", "forbidden")):
        result = owned.run(*argv, dsn=owned.superuser_dsn)
        assert result.code == 2, argv
        assert "logs in as a superuser" in result.err and "CREATEROLE" in result.err
        assert "--allow-superuser" in result.err and "every privilege check" in result.err
    assert owned.role(owned.name("x")) is None
    # The flag is accepted before the area and after the command.
    assert owned.run("--allow-superuser", "scope", "list", dsn=owned.superuser_dsn).code == 0
    assert owned.run("scope", "list", "--allow-superuser", dsn=owned.superuser_dsn).code == 0
    # A superuser that is not the owner must not re-apply the schema over the owner's.
    result = owned.run("schema", "apply", "--allow-superuser", dsn=owned.superuser_dsn)
    assert result.code == 2 and f"schema mg belongs to {owned.owner}" in result.err


def test_a_superuser_owner_can_do_the_whole_setup_with_the_flag(bare, cluster):
    database = f"mg_admin_su_{secrets.token_hex(3)}"
    root = _connect(cluster.admin_params)
    try:
        with root.cursor() as cur:
            cur.execute(sql.SQL("CREATE DATABASE {}").format(sql.Identifier(database)))
        dsn = make_dsn(**{**cluster.admin_params, "dbname": database})
        bare.ok("schema", "apply", "--allow-superuser", dsn=dsn)
        name = bare.name("su")
        bare.ok("consumer", "add", name, "--allow-superuser", dsn=dsn)
        values = bare.env_file(bare.folder / f"mg-consumer-{name}.env")
        assert readable(values[f"MG_CONSUMER_{name.upper()}_DSN"]) == []
        assert parse_dsn(values[f"MG_CONSUMER_{name.upper()}_DSN"])["dbname"] == database
    finally:
        with root.cursor() as cur:
            cur.execute(sql.SQL("DROP DATABASE IF EXISTS {} WITH (FORCE)").format(sql.Identifier(database)))
        root.close()


def test_an_owner_without_createrole_is_refused(bare):
    bare.sql(sql.SQL("ALTER ROLE {} NOCREATEROLE").format(sql.Identifier(bare.owner)))
    result = bare.run("schema", "apply")
    assert result.code == 2 and "without CREATEROLE" in result.err
    assert bare.sql("SELECT count(*) FROM pg_namespace WHERE nspname = 'mg'") == [(0,)]
    assert bare.run("schema", "status").code == 1  # reading needs no CREATEROLE


def test_a_missing_or_unusable_dsn_is_refused_without_being_shown(owned):
    result = owned.run("scope", "list", env={})
    assert result.code == 2 and "MG_OWNER_DSN is missing or empty" in result.err
    wrong = make_dsn(**{**owned.params, "dbname": owned.database, "user": owned.owner,
                        "password": "mgt-wrong-" + secrets.token_hex(8)})
    owned.secrets |= {wrong, parse_dsn(wrong)["password"]}
    result = owned.run("scope", "list", dsn=wrong)
    assert result.code == 2 and "cannot connect with MG_OWNER_DSN" in result.err
    garbage = "postgresql://[not a dsn " + secrets.token_hex(8)
    owned.secrets.add(garbage)
    result = owned.run("scope", "list", env={"MG_OWNER_DSN": garbage})
    assert result.code == 2 and "MG_OWNER_DSN is not a valid Postgres connection string" in result.err
    result = owned.run("scope", "list", env={"MG_OWNER_DSN": owned.owner_dsn, "MG_LOG_LEVEL": "LOUD"})
    assert result.code == 2 and "MG_LOG_LEVEL" in result.err


def test_help_never_needs_or_shows_the_dsn(owned):
    for argv in (("--help",), ("schema", "--help"), ("schema", "apply", "--help"), ("scope", "add", "--help"),
                 ("consumer", "add", "--help"), ("consumer", "rotate", "--help"), ("consumer", "disable", "--help"),
                 ("service", "add", "--help"), ("policy", "set", "--help")):
        result = owned.run(*argv)
        assert result.code == 0 and result.out and result.out[0].startswith("usage: memory-gate-admin"), argv
    # A DSN typed where a subcommand or a name belongs does not come back in the error.
    for argv in ((owned.owner_dsn, "list"), ("consumer", owned.owner_dsn), ("consumer", "add", owned.owner_dsn),
                 ("consumer", "add", owned.name("x"), "--bogus", owned.owner_dsn),
                 ("consumer", "add", owned.name("x"), "--port", owned.owner_dsn),
                 ("consumer", "add", owned.name("x"), "--host", owned.owner_dsn),
                 ("consumer", "add", owned.name("x"), "--scopes", owned.owner_dsn),
                 ("service", "add", owned.owner_dsn, owned.name("x")), ("scope", "add", owned.owner_dsn),
                 ("policy", "set", "A/", owned.owner_dsn), ("consumer", "rotate", owned.owner_dsn),
                 ("consumer", "disable", owned.owner_dsn)):
        result = owned.run(*argv)
        assert result.code == 2, argv
    assert owned.role(owned.name("x")) is None


# ---------------------------------------------------------------------------------------------------- scopes


def test_scope_add_and_list(owned):
    name = owned.scope("fin")
    result = owned.ok("scope", "add", name, "--description", "Money\x1b[2K and 'contracts'")
    assert result.out == [f"scope {name}: registered, marker role mg_scope_{name}"]
    assert owned.role(f"mg_scope_{name}") == (False, False, False, False, False, False, True)
    assert owned.sql("SELECT description FROM mg.scopes WHERE name = %s", (name,)) == [
        ("Money\x1b[2K and 'contracts'",)]
    assert owned.ok("scope", "add", name).out == [f"scope {name}: already registered, marker role mg_scope_{name}"]
    owned.add_note("Finance/a.md", name)
    listed = owned.ok("scope", "list").out
    assert listed[0].split() == ["scope", "notes", "description"]
    assert any(line.split()[:2] == ["public", "0"] for line in listed)
    row = next(line for line in listed if line.startswith(name))
    assert row.split()[1] == "1" and "Money\\x1b[2K and 'contracts'" in row and "\x1b" not in row


def test_scope_add_refuses_a_marker_role_that_was_there_and_can_log_in(owned):
    name = owned.scope("odd")
    role = sql.Identifier(f"mg_scope_{name}")
    owned.sql(sql.SQL("CREATE ROLE {} LOGIN").format(role))
    result = owned.run("scope", "add", name)
    assert result.code == 1 and "scope add: nothing was changed" in result.err
    assert "is not a plain marker role" in result.err and "NOLOGIN NOSUPERUSER" in result.err
    assert "sqlstate=0P000" in owned.caplog.text
    assert owned.sql("SELECT count(*) FROM mg.scopes WHERE name = %s", (name,)) == [(0,)]
    owned.sql(sql.SQL("ALTER ROLE {} NOLOGIN").format(role))
    assert owned.ok("scope", "add", name).out == [f"scope {name}: registered, marker role mg_scope_{name}"]


def test_schema_apply_says_what_to_do_about_a_public_marker_role_that_can_log_in(owned):
    owned.sql("ALTER ROLE mg_scope_public LOGIN")
    try:
        result = owned.run("schema", "apply")
        assert result.code == 1 and "001_core.sql was not applied (rolled back)" in result.err
        assert "mg_scope_public" in result.err and "NOLOGIN NOSUPERUSER" in result.err
    finally:
        owned.sql("ALTER ROLE mg_scope_public NOLOGIN")
    owned.ok("schema", "apply")


def test_schema_apply_undoes_login_on_a_group_and_says_who_can_undo_the_rest(owned):
    """The owner of this fixture is the one the documentation recommends: CREATEROLE, not a superuser. A group
    that was given LOGIN is put right by applying again; an attribute only a superuser can take away stops the
    file, and the command says what to do without repeating the database's message."""
    plain = "NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS"
    drifted = ("SELECT rolname::text FROM pg_roles WHERE rolname = ANY(%s) AND (rolcanlogin OR rolsuper OR "
               "rolcreatedb OR rolcreaterole OR rolreplication OR rolbypassrls) ORDER BY 1")
    try:
        owned.sql("ALTER ROLE mg_reader LOGIN")
        owned.sql("ALTER ROLE mg_notifier LOGIN CREATEROLE")
        owned.ok("schema", "apply")
        assert owned.sql(drifted, (list(CORE_GROUPS),)) == []
        for group, file in (("mg_writer", "001_core.sql"), ("mg_notifier", "004_pending.sql")):
            owned.sql(sql.SQL("ALTER ROLE {} LOGIN BYPASSRLS").format(sql.Identifier(group)))
            result = owned.run("schema", "apply")
            assert result.code == 1 and f"{file} was not applied (rolled back)" in result.err
            assert "may not take away: SUPERUSER, CREATEDB, REPLICATION or BYPASSRLS, or, on PostgreSQL 16" in result.err
            assert "As a superuser, for the group that has it: ALTER ROLE <group> NOLOGIN NOSUPERUSER" in result.err
            assert "sqlstate=42501" in owned.caplog.text
            assert owned.sql(drifted, (list(CORE_GROUPS),)) == [(group,)]
            owned.sql(sql.SQL("ALTER ROLE {} " + plain).format(sql.Identifier(group)))
            owned.ok("schema", "apply")
    finally:
        for group in CORE_GROUPS:
            owned.sql(sql.SQL("ALTER ROLE {} " + plain).format(sql.Identifier(group)))


@pytest.mark.parametrize("name", ["Finance", "x; DROP SCHEMA mg CASCADE", 'a"b', "a'--", "9lives", "a" * 32, "",
                                  "fin ance", "mg_scope_\u200bx", "public\x00"])
def test_hostile_scope_names_are_refused(owned, name):
    before = owned.sql("SELECT count(*) FROM pg_roles")
    result = owned.run("scope", "add", name)
    assert result.code == 2 and "invalid scope name" in result.err
    assert name == "" or name not in result.err
    assert owned.sql("SELECT count(*) FROM pg_roles") == before
    assert owned.sql("SELECT count(*) FROM mg.scopes") == [(1,)]


# ------------------------------------------------------------------------------------------------- consumers


def test_consumer_add_creates_a_role_that_reads_only_its_scopes(owned):
    fin, journal = owned.scope("fin"), owned.scope("journal")
    owned.ok("scope", "add", fin)
    owned.ok("scope", "add", journal)
    owned.add_note("Projects/plan.md", "public")
    owned.add_note("Finance/budget.md", fin)
    owned.add_note("Journal/day.md", journal)
    alice, bob, carol = owned.name("alice"), owned.name("bob"), owned.name("carol")

    result = owned.ok("consumer", "add", alice, "--scopes", fin)
    path = owned.folder / f"mg-consumer-{alice}.env"
    assert result.out[0] == (f"consumer {alice}: login role created, member of mg_reader, mg_proposer, "
                             f"mg_scope_public, mg_scope_{fin}; CONNECT on database {owned.database}")
    assert result.out[1] == (f"wrote MG_CONSUMER_{alice.upper()}_TOKEN and MG_CONSUMER_{alice.upper()}_DSN to "
                             f"{path.resolve()} (mode 600)")
    owned.ok("consumer", "add", bob, "--read-only", "--env-file", str(owned.folder / "bob.txt"))
    owned.ok("consumer", "add", carol, "--no-public", "--scopes", f"{journal}, {fin}")

    assert owned.role(alice) == (True, False, False, False, False, False, True)
    assert owned.groups(alice) == {"mg_reader", "mg_proposer", "mg_scope_public", f"mg_scope_{fin}"}
    assert owned.groups(bob) == {"mg_reader", "mg_scope_public"}
    assert owned.groups(carol) == {"mg_reader", "mg_proposer", f"mg_scope_{fin}", f"mg_scope_{journal}"}

    a = owned.env_file(path)
    b = owned.env_file(owned.folder / "bob.txt")
    c = owned.env_file(owned.folder / f"mg-consumer-{carol}.env")
    assert list(a) == [f"MG_CONSUMER_{alice.upper()}_TOKEN", f"MG_CONSUMER_{alice.upper()}_DSN"]
    assert readable(a[f"MG_CONSUMER_{alice.upper()}_DSN"]) == ["Finance/budget.md", "Projects/plan.md"]
    assert readable(b[f"MG_CONSUMER_{bob.upper()}_DSN"]) == ["Projects/plan.md"]
    assert readable(c[f"MG_CONSUMER_{carol.upper()}_DSN"]) == ["Finance/budget.md", "Journal/day.md"]

    # The DSN names the new role, on the owner's host, port and database; the server accepts the file as it is.
    dsn = parse_dsn(a[f"MG_CONSUMER_{alice.upper()}_DSN"])
    assert (dsn["user"], dsn["dbname"]) == (alice, owned.database)
    assert (dsn["host"], str(dsn["port"])) == (owned.params["host"], str(owned.params["port"]))
    loaded = config.load_config({**a, **b, **c})
    assert loaded.consumer_names == sorted([alice, bob, carol])
    tokens = {v for values in (a, b, c) for k, v in values.items() if k.endswith("_TOKEN")}
    assert len(tokens) == 3 and all(len(t) >= 43 for t in tokens)
    passwords = {parse_dsn(v)["password"] for values in (a, b, c) for k, v in values.items() if k.endswith("_DSN")}
    assert len(passwords) == 3 and not passwords & tokens

    # bob may not propose; alice may. Neither reads the table behind the view.
    conn = login(b[f"MG_CONSUMER_{bob.upper()}_DSN"])
    with conn.cursor() as cur:
        with pytest.raises(psycopg2.errors.InsufficientPrivilege):
            cur.execute("SELECT mg.propose('text', 'Projects/plan.md', NULL, NULL, NULL)")
        with pytest.raises(psycopg2.errors.InsufficientPrivilege):
            cur.execute("SELECT 1 FROM mg.notes")
    conn.close()
    conn = login(a[f"MG_CONSUMER_{alice.upper()}_DSN"])
    with conn.cursor() as cur:
        cur.execute("SELECT mg.propose('A line.', 'Projects/plan.md', NULL, NULL, NULL)")
        assert cur.fetchone()[0] > 0
    conn.close()

    listed = owned.ok("consumer", "list").out
    assert listed[0].split()[:6] == ["role", "login", "connects", "reads", "proposes", "scopes"]
    rows = {line.split()[0]: line for line in listed[1:]}
    assert rows[alice].split()[1:5] == ["yes", "yes", "yes", "yes"] and f"public, {fin}" in rows[alice]
    assert rows[bob].split()[1:6] == ["yes", "yes", "yes", "no", "public"]
    # Roles are cluster-wide: seen from another database, the same consumer is listed as one that cannot connect.
    assert owned.sql("SELECT has_database_privilege(%s, 'postgres', 'CONNECT')", (alice,)) == [(True,)]
    owned.sql(sql.SQL("REVOKE CONNECT ON DATABASE {} FROM {}").format(sql.Identifier(owned.database),
                                                                    sql.Identifier(bob)))
    assert next(line for line in owned.ok("consumer", "list").out if line.startswith(bob)).split()[1:3] == [
        "yes", "no"]
    assert owned.owner not in rows  # the creator's ADMIN OPTION on a role is not a membership


def test_the_environment_file_is_private_exclusive_and_never_overwritten(owned):
    name = owned.name("alice")
    old = os.umask(0)  # even with the most permissive umask the file is 600
    try:
        owned.ok("consumer", "add", name)
    finally:
        os.umask(old)
    path = owned.folder / f"mg-consumer-{name}.env"
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    text = path.read_text(encoding="ascii")
    assert text.endswith("\n") and text.startswith("# Memory Gate consumer ")
    owned.env_file(path)

    # The same file again, for another consumer, for a rotation: refused before anything is changed.
    other = owned.name("bob")
    for argv in (("consumer", "add", other, "--env-file", str(path)),
                 ("consumer", "rotate", name), ("consumer", "rotate", name, "--env-file", str(path))):
        result = owned.run(*argv)
        assert result.code == 2 and "already exists and is never overwritten" in result.err, argv
    assert path.read_text(encoding="ascii") == text and owned.role(other) is None
    assert readable(owned.env_file(path)[f"MG_CONSUMER_{name.upper()}_DSN"]) == []  # the password was not changed

    # A symbolic link (dangling too), and a folder that does not exist.
    link = owned.folder / "link.env"
    link.symlink_to(owned.folder / "elsewhere.env")
    assert owned.run("consumer", "add", other, "--env-file", str(link)).code == 2
    result = owned.run("consumer", "add", other, "--env-file", str(owned.folder / "missing" / "x.env"))
    assert result.code == 2 and "missing or not writable" in result.err
    assert owned.role(other) is None and not (owned.folder / "elsewhere.env").exists()


def test_the_password_reaches_the_server_only_as_a_scram_verifier(owned, spy):
    # The strongest form of the check: a server told to hash passwords with md5 would store an md5 hash of a
    # cleartext password, and stores a verifier it is handed as it is.
    owned.sql(sql.SQL("ALTER ROLE {} SET password_encryption = 'md5'").format(sql.Identifier(owned.owner)))
    name = owned.name("alice")
    owned.ok("consumer", "add", name)
    values = owned.env_file(owned.folder / f"mg-consumer-{name}.env")
    password = parse_dsn(values[f"MG_CONSUMER_{name.upper()}_DSN"])["password"]
    token = values[f"MG_CONSUMER_{name.upper()}_TOKEN"]

    sent = [s for s in spy.statements if "PASSWORD" in s]
    assert len(sent) == 1 and sent[0].startswith(f'ALTER ROLE "{name}" PASSWORD \'SCRAM-SHA-256$')
    assert all(password not in s and token not in s for s in spy.statements)
    assert f'CREATE ROLE "{name}" LOGIN INHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS' in (
        spy.statements)
    stored = owned.sql("SELECT rolpassword FROM pg_authid WHERE rolname = %s", (name,))[0][0]
    assert stored.startswith("SCRAM-SHA-256$") and stored == sent[0].split("'")[1]

    spy.statements.clear()
    owned.ok("consumer", "rotate", name, "--env-file", str(owned.folder / "rotated.env"))
    rotated = owned.env_file(owned.folder / "rotated.env")
    new_password = parse_dsn(rotated[f"MG_CONSUMER_{name.upper()}_DSN"])["password"]
    sent = [s for s in spy.statements if "PASSWORD" in s]
    assert len(sent) == 1 and sent[0].startswith(f'ALTER ROLE "{name}" PASSWORD \'SCRAM-SHA-256$')
    assert all(new_password not in s for s in spy.statements)


@pytest.mark.parametrize("answer", ["raise", "cleartext", "md5"])
def test_without_a_scram_verifier_nothing_is_set_and_there_is_no_cleartext_fallback(owned, spy, monkeypatch, answer):
    seen = []

    def encrypt(password, user, scope=None, algorithm=None):
        seen.append(password)
        owned.secrets.add(password)
        if answer == "raise":
            raise psycopg2.NotSupportedError("password encryption not supported by libpq")
        return password if answer == "cleartext" else "md5" + "0" * 32

    monkeypatch.setattr(psycopg2.extensions, "encrypt_password", encrypt)
    name = owned.name("alice")
    result = owned.run("consumer", "add", name)
    assert result.code == 1 and "SCRAM-SHA-256" in result.err and "nothing was changed" in result.err
    assert seen and owned.role(name) is None and list(owned.folder.iterdir()) == []
    assert not any("PASSWORD" in s for s in spy.statements)
    assert all(seen[0] not in s for s in spy.statements)


HOSTILE_ROLE_NAMES = ["mg_reader", "mg_anything", "pg_monitor", "Alice", "a-b", "a b", "9a", "", "a" * 64, "public",
                      'x"; DROP ROLE mg_reader; --', "a'; ALTER ROLE postgres PASSWORD 'x'; --", "al\u0131ce",
                      "alice\x00", "../../etc/passwd", "alice\n", "\u202ealice", "user"]


@pytest.mark.parametrize("command", [("consumer", "add"), ("service", "add", "sync")])
def test_hostile_role_names_are_refused_before_anything_happens(owned, spy, command):
    before = owned.sql("SELECT rolname FROM pg_roles ORDER BY 1")
    plain = set("abcdefghijklmnopqrstuvwxyz0123456789_")  # "null", "true": words of the corpus that are fine names
    for name in HOSTILE_ROLE_NAMES + [value for _, value in hostile.TEXTS[:25] if not set(value) <= plain]:
        if "\x00" in name or name.startswith("-"):
            continue  # cannot be an argument of a process, or reads as an option
        result = owned.run(*command, name)
        assert result.code == 2 and "invalid role name" in result.err, name
        assert len(name) < 4 or name not in result.err
    assert owned.run(*command, "alice\x00").code == 2
    assert owned.sql("SELECT rolname FROM pg_roles ORDER BY 1") == before
    assert spy.statements == [] and list(owned.folder.iterdir()) == []


def test_an_existing_role_or_an_unknown_scope_is_refused(owned):
    name = owned.name("alice")
    owned.ok("consumer", "add", name)
    owned.env_file(owned.folder / f"mg-consumer-{name}.env")
    result = owned.run("consumer", "add", name, "--env-file", str(owned.folder / "again.env"))
    assert result.code == 2 and f"a role named {name} already exists" in result.err
    result = owned.run("service", "add", "writer", name, "--env-file", str(owned.folder / "again.env"))
    assert result.code == 2 and "already exists" in result.err
    other = owned.name("bob")
    result = owned.run("consumer", "add", other, "--scopes", "nosuchscope")
    assert result.code == 2 and "scope(s) not registered in this database: nosuchscope" in result.err
    for scopes in ("public,,x", "Finance", "a;b", "x' OR '1'='1", ","):
        result = owned.run("consumer", "add", other, "--scopes", scopes)
        assert result.code == 2 and "invalid" in result.err, scopes
    assert owned.role(other) is None and not (owned.folder / "again.env").exists()
    assert owned.groups(name) == {"mg_reader", "mg_proposer", "mg_scope_public"}


def test_a_group_the_owner_may_not_grant_is_named_with_the_statement_that_fixes_it(owned):
    scope = owned.scope("old")
    marker = f"mg_scope_{scope}"
    owned.sql(sql.SQL("CREATE ROLE {} NOLOGIN").format(sql.Identifier(marker)))  # as if left by another owner
    owned.ok("scope", "add", scope)
    name = owned.name("alice")
    result = owned.run("consumer", "add", name, "--scopes", scope)
    assert result.code == 2 and f"MG_OWNER_DSN may not grant {marker}" in result.err
    fix = f"GRANT {marker} TO <owner> WITH ADMIN OPTION, INHERIT FALSE, SET FALSE"
    assert fix in result.err and owned.role(name) is None and list(owned.folder.iterdir()) == []
    owned.sql(fix.replace("<owner>", f'"{owned.owner}"'))
    owned.ok("consumer", "add", name, "--scopes", scope)
    owned.env_file(owned.folder / f"mg-consumer-{name}.env")
    assert f"mg_scope_{scope}" in owned.groups(name)


@pytest.mark.parametrize("fail_on", ['GRANT "mg_proposer"', "ALTER ROLE", "GRANT CONNECT",
                                     "SELECT pg_catalog.has_data"])
def test_a_failure_in_the_middle_leaves_no_role_and_no_file(owned, spy, fail_on):
    name = owned.name("alice")
    before = owned.sql("SELECT rolname FROM pg_roles ORDER BY 1")
    spy.fail_on = fail_on
    result = owned.run("consumer", "add", name)
    assert result.code == 1 and "nothing was changed" in result.err
    assert any(s.startswith(f'CREATE ROLE "{name}"') for s in spy.statements)  # it had got that far
    assert owned.sql("SELECT rolname FROM pg_roles ORDER BY 1") == before
    assert list(owned.folder.iterdir()) == []
    spy.fail_on = None
    owned.ok("consumer", "add", name)  # and the same command works afterwards
    owned.env_file(owned.folder / f"mg-consumer-{name}.env")


def test_a_grant_of_connect_that_does_nothing_is_a_failure(owned):
    """GRANT by a role that may not grant is only a warning in PostgreSQL: the command must look at the result."""
    owned.sql(sql.SQL("ALTER DATABASE {} OWNER TO CURRENT_USER").format(sql.Identifier(owned.database)))
    owned.sql(sql.SQL("GRANT CONNECT ON DATABASE {} TO {}").format(
        sql.Identifier(owned.database), sql.Identifier(owned.owner)))
    name = owned.name("alice")
    result = owned.run("consumer", "add", name)
    assert result.code == 1 and "cannot grant CONNECT on this database" in result.err
    assert owned.role(name) is None and list(owned.folder.iterdir()) == []


def test_when_the_file_cannot_be_written_the_command_says_so_and_rotate_recovers(owned, monkeypatch):
    name = owned.name("alice")
    real = admin.write_env_file

    def full_disk(path, variables, comment):
        owned.secrets.update(variables.values())
        raise OSError(28, "No space left on device")

    monkeypatch.setattr(admin, "write_env_file", full_disk)
    result = owned.run("consumer", "add", name)
    assert result.code == 3
    assert f"login role {name} was created, but its environment file could not be written" in result.err
    assert "nobody knows its password" in result.err
    assert f"memory-gate-admin consumer rotate {name} --env-file <path>" in result.err
    assert owned.role(name) is not None and list(owned.folder.iterdir()) == []

    monkeypatch.setattr(admin, "write_env_file", real)
    owned.ok("consumer", "rotate", name)
    values = owned.env_file(owned.folder / f"mg-consumer-{name}.env")
    assert readable(values[f"MG_CONSUMER_{name.upper()}_DSN"]) == []


def test_a_partial_environment_file_is_removed(owned, monkeypatch):
    name = owned.name("alice")
    monkeypatch.setattr(os, "fsync", lambda fd: (_ for _ in ()).throw(OSError(5, "Input/output error")))
    result = owned.run("consumer", "add", name)
    assert result.code == 3 and list(owned.folder.iterdir()) == []


def test_rotate_sets_a_new_password_and_token_and_disable_stops_the_role(owned):
    name = owned.name("alice")
    variable = f"MG_CONSUMER_{name.upper()}_DSN"
    owned.ok("consumer", "add", name)
    first = owned.env_file(owned.folder / f"mg-consumer-{name}.env")

    result = owned.ok("consumer", "rotate", name, "--env-file", str(owned.folder / "second.env"))
    assert result.out[0] == f"consumer {name}: new password set; the old password no longer works"
    second = owned.env_file(owned.folder / "second.env")
    assert stat.S_IMODE((owned.folder / "second.env").stat().st_mode) == 0o600
    assert set(second) == set(first) and all(second[k] != first[k] for k in first)
    with pytest.raises(psycopg2.OperationalError):
        login(first[variable])
    assert readable(second[variable]) == []
    assert owned.groups(name) == {"mg_reader", "mg_proposer", "mg_scope_public"}

    result = owned.ok("consumer", "disable", name)
    assert result.out[0].startswith(f"consumer {name}: disabled (NOLOGIN)")
    assert owned.role(name)[0] is False
    with pytest.raises(psycopg2.OperationalError):
        login(second[variable])
    assert next(line for line in owned.ok("consumer", "list").out if line.startswith(name)).split()[1] == "no"
    assert "was already disabled" in owned.ok("consumer", "disable", name).out[0]

    result = owned.run("consumer", "rotate", name, "--env-file", str(owned.folder / "third.env"))
    assert result.code == 2 and "is disabled (NOLOGIN): pass --enable" in result.err
    with pytest.raises(psycopg2.OperationalError):
        login(second[variable])  # the refusal changed nothing
    result = owned.ok("consumer", "rotate", name, "--enable", "--env-file", str(owned.folder / "third.env"))
    assert "LOGIN restored" in result.out[0]
    third = owned.env_file(owned.folder / "third.env")
    assert readable(third[variable]) == [] and owned.role(name)[0] is True


def test_removing_a_role_by_hand_works_as_documented(owned):
    """docs/operations.md: dropping a role is manual, two statements as the owner."""
    name = owned.name("alice")
    owned.ok("consumer", "add", name)
    owned.env_file(owned.folder / f"mg-consumer-{name}.env")
    operations = (Path(__file__).resolve().parents[2] / "docs" / "operations.md").read_text(encoding="utf-8")
    for statement in ("REVOKE ALL ON DATABASE memorygate FROM alice;", "DROP ROLE alice;"):
        assert statement in operations
        owned.as_owner(statement.replace("memorygate", f'"{owned.database}"').replace("alice", f'"{name}"'))
    assert owned.role(name) is None
    assert not any(line.startswith(name) for line in owned.ok("consumer", "list").out)


def test_rotate_and_disable_refuse_roles_that_are_not_theirs(owned):
    consumer, tool, stranger = owned.name("alice"), owned.name("sync"), owned.name("stranger")
    owned.ok("consumer", "add", consumer)
    owned.ok("service", "add", "sync", tool)
    owned.env_file(owned.folder / f"mg-consumer-{consumer}.env")
    owned.env_file(owned.folder / f"mg-sync-{tool}.env")
    owned.sql(sql.SQL("CREATE ROLE {} LOGIN").format(sql.Identifier(stranger)))
    admin_role = owned.sql("SELECT current_user")[0][0]
    before = owned.sql("SELECT rolname, rolcanlogin, rolpassword FROM pg_authid ORDER BY 1")
    target = str(owned.folder / "never.env")
    for area, name, message in (
            ("consumer", owned.owner, "the owner or a superuser"), ("service", owned.owner, "the owner or a superuser"),
            ("consumer", admin_role, "the owner or a superuser"), ("consumer", stranger, "is not a consumer"),
            ("service", stranger, "is not a service"), ("consumer", tool, "is not a consumer"),
            ("service", consumer, "is not a service"), ("consumer", "mg_reader", "no such role"),
            ("consumer", "pg_monitor", "no such role"), ("consumer", owned.name("nobody"), "no such role"),
            ("consumer", 'x"; DROP ROLE mg_reader; --', "no such role"), ("consumer", "", "invalid role name"),
            ("consumer", "a" * 64, "invalid role name")):
        for argv in ((area, "disable", name), (area, "rotate", name, "--env-file", target)):
            result = owned.run(*argv)
            assert result.code == 2 and message in result.err, (argv, result.err)
    assert owned.sql("SELECT rolname, rolcanlogin, rolpassword FROM pg_authid ORDER BY 1") == before
    assert not Path(target).exists()


def test_disable_quotes_a_role_name_that_needs_quoting(owned):
    """A role made by hand can have any name. disable takes it as it is, quoted; rotate leaves it to the person."""
    odd = owned.prefix + 'Odd "name"; DROP ROLE mg_reader; --'
    owned.sql(sql.SQL("CREATE ROLE {} LOGIN IN ROLE mg_reader, mg_scope_public").format(sql.Identifier(odd)))
    owned.grant_admin(odd)
    before = owned.sql("SELECT count(*) FROM pg_roles")
    listed = owned.ok("consumer", "list").text
    assert odd in listed
    result = owned.run("consumer", "rotate", odd, "--env-file", str(owned.folder / "odd.env"))
    assert result.code == 2 and "was not named by memory-gate-admin" in result.err
    owned.ok("consumer", "disable", odd)
    assert owned.role(odd)[0] is False and owned.sql("SELECT count(*) FROM pg_roles") == before
    assert owned.role("mg_reader") is not None and not (owned.folder / "odd.env").exists()


def test_the_lists_show_what_the_read_wall_and_the_server_count_not_only_what_is_inherited(owned):
    """mg.can_read asks pg_has_role(..., 'MEMBER'): a scope granted WITH ADMIN TRUE, INHERIT FALSE, SET FALSE is
    read. The listing must show it, marked, and the same for a tool's group held that way, which the server counts
    when it refuses the consumer."""
    fin, journal = owned.scope("fin"), owned.scope("journal")
    owned.ok("scope", "add", fin)
    owned.ok("scope", "add", journal)
    owned.add_note("Projects/plan.md", "public")
    owned.add_note("Finance/budget.md", fin)
    owned.add_note("Journal/day.md", journal)
    alice, bob, tool = owned.name("alice"), owned.name("bob"), owned.name("writer")
    owned.ok("consumer", "add", alice, "--scopes", journal)
    owned.ok("consumer", "add", bob)
    owned.ok("service", "add", "writer", tool)
    dsn = owned.env_file(owned.folder / f"mg-consumer-{alice}.env")[f"MG_CONSUMER_{alice.upper()}_DSN"]
    owned.env_file(owned.folder / f"mg-consumer-{bob}.env")
    owned.env_file(owned.folder / f"mg-writer-{tool}.env")
    assert readable(dsn) == ["Journal/day.md", "Projects/plan.md"]

    def row(area, name):
        listed = owned.ok(area, "list").out
        return next(line for line in listed[1:] if line.split()[0] == name)

    assert row("consumer", alice).split()[1:] == ["yes", "yes", "yes", "yes", "public,", journal, "-"]
    owned.sql(sql.SQL("GRANT {} TO {} WITH ADMIN TRUE, INHERIT FALSE, SET FALSE").format(
        sql.Identifier(f"mg_scope_{fin}"), sql.Identifier(alice)))
    assert owned.sql("SELECT pg_has_role(%s, %s, 'MEMBER'), pg_has_role(%s, %s, 'USAGE')",
                     (alice, f"mg_scope_{fin}") * 2) == [(True, False)]
    assert readable(dsn) == ["Finance/budget.md", "Journal/day.md", "Projects/plan.md"]  # the wall counts it
    assert f"mg_scope_{fin}" not in owned.groups(alice)  # ... and it is not a membership that carries privileges
    shown = row("consumer", alice)
    assert f"public, {fin} (not inherited), {journal}" in shown and shown.split()[1:5] == ["yes"] * 4
    assert row("consumer", bob).split()[1:] == ["yes", "yes", "yes", "yes", "public", "-"]  # the others as before

    # A group of a tool held the same way gives nothing until the grant is altered; the server refuses the
    # consumer for it today, so the list names it.
    owned.sql(sql.SQL("GRANT mg_writer TO {} WITH INHERIT FALSE, SET FALSE").format(sql.Identifier(alice)))
    owned.sql(sql.SQL("GRANT mg_proposer TO {} WITH INHERIT FALSE, SET FALSE").format(sql.Identifier(tool)))
    assert row("consumer", alice).endswith("mg_writer (not inherited)")
    assert row("service", tool).split()[1:] == ["yes", "yes", "writer", "mg_proposer", "(not", "inherited)"]
    assert not any(line.split()[0] == alice for line in owned.ok("service", "list").out)  # no kind it can use
    assert not any(line.split()[0] == tool for line in owned.ok("consumer", "list").out)

    # The owner holds every role it created WITH ADMIN OPTION only: that alone makes nobody a consumer.
    assert owned.sql("SELECT pg_has_role(%s, %s, 'MEMBER')", (owned.owner, f"mg_scope_{fin}")) == [(True,)]
    for area in ("consumer", "service"):
        assert not any(line.split()[0] == owned.owner for line in owned.ok(area, "list").out)
    # rotate and disable go by the same memberships as before, and leave the odd grant where it is.
    owned.ok("consumer", "rotate", alice, "--env-file", str(owned.folder / "again.env"))
    again = owned.env_file(owned.folder / "again.env")[f"MG_CONSUMER_{alice.upper()}_DSN"]
    assert readable(again) == ["Finance/budget.md", "Journal/day.md", "Projects/plan.md"]
    assert f"{fin} (not inherited)" in row("consumer", alice)


# -------------------------------------------------------------------------------------------------- services


def test_service_add_for_each_kind_and_the_tools_accept_their_role(owned):
    made = {}
    for kind, spec in admin.SERVICE_KINDS.items():
        name = owned.name(kind)
        result = owned.ok("service", "add", kind, name)
        path = owned.folder / f"mg-{kind}-{name}.env"
        assert result.out[0] == (f"{kind} {name}: login role created, member of {spec.group}; CONNECT on database "
                                 f"{owned.database}")
        assert result.out[1] == f"wrote {spec.variable} to {path.resolve()} (mode 600)"
        assert result.out[-1] == f'{kind} = "{name}"'
        values = owned.env_file(path)
        assert list(values) == [spec.variable] and stat.S_IMODE(path.stat().st_mode) == 0o600
        assert owned.role(name) == (True, False, False, False, False, False, True)
        assert owned.groups(name) == {spec.group}
        # The check every tool runs on its own role at start: a member of its group and of nothing else.
        conn = roles.connect(values[spec.variable], spec.variable, "memory-gate-test")
        with conn.cursor() as cur:
            roles.vet_role(cur, spec.group, spec.variable)
        conn.close()
        made[kind] = name
    assert "also a member" not in owned.caplog.text

    listed = owned.ok("service", "list").out
    assert listed[0].split()[:4] == ["role", "login", "connects", "kind"]
    assert {line.split()[0]: line.split()[3] for line in listed[1:] if line.split()[0] in made.values()} == {
        name: kind for kind, name in made.items()}
    assert not any(line.startswith(tuple(made.values())) for line in owned.ok("consumer", "list").out)

    result = owned.run("service", "add", "owner", owned.name("n"))
    assert result.code == 2 and "invalid KIND: one of sync, approver, writer, notifier" in result.err

    # rotate finds the kind from the role, and writes the same variable.
    name = made["writer"]
    owned.ok("service", "rotate", name, "--env-file", str(owned.folder / "writer2.env"))
    rotated = owned.env_file(owned.folder / "writer2.env")
    assert list(rotated) == ["MG_WRITER_DSN"]
    with pytest.raises(psycopg2.OperationalError):
        login(owned.env_file(owned.folder / f"mg-writer-{name}.env")["MG_WRITER_DSN"])
    login(rotated["MG_WRITER_DSN"]).close()
    owned.ok("service", "disable", name)
    with pytest.raises(psycopg2.OperationalError):
        login(rotated["MG_WRITER_DSN"])


def test_a_new_service_kind_is_one_row(owned, monkeypatch):
    """What the next kind of tool needs: a row in SERVICE_KINDS. The command line, the file and the list follow."""
    group = f"mg_{owned.scope('indexer')}"  # dropped with the other roles of the test
    owned.as_owner(sql.SQL("CREATE ROLE {} NOLOGIN").format(sql.Identifier(group)))
    variable = "MG_" + "INDEXER_DSN"  # not a variable of the package yet: built here, so the docs test agrees
    monkeypatch.setitem(admin.SERVICE_KINDS, "indexer", admin.ServiceKind(group, variable))
    name = owned.name("indexer")
    result = owned.ok("service", "add", "indexer", name)
    assert result.out[-1] == f'indexer = "{name}"'
    values = owned.env_file(owned.folder / f"mg-indexer-{name}.env")
    assert list(values) == [variable] and owned.groups(name) == {group}
    assert any(line.split()[:4] == [name, "yes", "yes", "indexer"] for line in owned.ok("service", "list").out)
    assert "indexer" in owned.run("service", "add", "--help").text


def test_host_and_port_can_be_overridden_in_the_written_dsn(owned):
    name = owned.name("sync")
    owned.ok("service", "add", "sync", name, "--host", "db.internal.example", "--port", "6432")
    dsn = parse_dsn(owned.env_file(owned.folder / f"mg-sync-{name}.env")["MG_SYNC_DSN"])
    assert (dsn["host"], dsn["port"], dsn["user"], dsn["dbname"]) == ("db.internal.example", "6432", name,
                                                                      owned.database)
    for flag, value in (("--host", "db internal"), ("--host", "h/../x"), ("--host", "a@b"), ("--port", "0"),
                        ("--port", "70000"), ("--port", "54 32"), ("--port", "5432; x")):
        result = owned.run("service", "add", "writer", owned.name("w"), flag, value)
        assert result.code == 2 and f"invalid {flag}" in result.err
    assert owned.role(owned.name("w")) is None


# ----------------------------------------------------------------------------------- the verifier agrees


def test_the_verifier_passes_with_the_printed_expected_snippets(owned):
    fin = owned.scope("fin")
    owned.ok("scope", "add", fin)
    owned.add_note("Projects/plan.md", "public")
    owned.add_note("Finance/budget.md", fin)
    alice, bob = owned.name("alice"), owned.name("bob")
    consumers, tools, env = [], [], {}

    def snippet(result: Result) -> list[str]:
        start = next(i for i, line in enumerate(result.out) if line.startswith("add to "))
        return result.out[start + 2:]

    result = owned.ok("consumer", "add", alice, "--scopes", fin)
    consumers += snippet(result) + [""]
    result = owned.ok("consumer", "add", bob, "--read-only")
    consumers += snippet(result) + [""]
    for kind in admin.SERVICE_KINDS:
        tools += snippet(owned.ok("service", "add", kind, owned.name(kind)))
    for name in (alice, bob):
        values = owned.env_file(owned.folder / f"mg-consumer-{name}.env")
        env[f"MG_CONSUMER_{name.upper()}_DSN"] = values[f"MG_CONSUMER_{name.upper()}_DSN"]
    for kind in admin.SERVICE_KINDS:
        owned.env_file(owned.folder / f"mg-{kind}-{owned.name(kind)}.env")

    expected = owned.folder / "expected.toml"
    expected.write_text("\n".join(["[roles]", *tools, "", *consumers]), encoding="utf-8")
    parsed = tomllib.loads(expected.read_text(encoding="utf-8"))
    assert parsed["consumers"][alice] == {"role": alice, "scopes": ["public", fin], "propose": True}
    assert parsed["consumers"][bob] == {"role": bob, "scopes": ["public"], "propose": False}
    assert parsed["roles"] == {kind: owned.name(kind) for kind in admin.SERVICE_KINDS}

    lines: list[str] = []
    code = verify.main([], env={"MG_VERIFY_ADMIN_DSN": owned.owner_dsn, "MG_VERIFY_EXPECTED": str(expected), **env},
                       out=lines.append)
    owned.captured += lines
    assert [line for line in lines if line.startswith("FAIL")] == [] and code == 0, lines
    # Other tests leave login roles with mg_* memberships in the shared cluster: those are the only warnings.
    assert all("not in the expected file" in line for line in lines if line.startswith("WARN")), lines
    assert sum(1 for line in lines if line.startswith("PASS probes")) == 10
    assert f"PASS memberships {alice}: reads exactly the expected 2 scope(s): public, {fin}" in lines
    assert f"PASS memberships {bob}: reads exactly the expected 1 scope(s): public" in lines

    # And it notices when the database stops matching what the command said.
    owned.as_owner(sql.SQL("GRANT {} TO {}").format(sql.Identifier(f"mg_scope_{fin}"), sql.Identifier(bob)))
    lines = []
    code = verify.main([], env={"MG_VERIFY_ADMIN_DSN": owned.owner_dsn, "MG_VERIFY_EXPECTED": str(expected), **env},
                       out=lines.append)
    assert code == 1 and any(line.startswith(f"FAIL memberships {bob}") for line in lines)


# ---------------------------------------------------------------------------------------------------- policy


def test_policy_set_list_and_unset(owned):
    category = lambda path: owned.as_owner("SELECT mg.category(%s)", (path,))[0][0]  # noqa: E731
    result = owned.ok("policy", "set", "Finance/", "forbidden")
    assert result.out == ["policy: Finance/ -> forbidden (new rule); it applies to proposals made from now on"]
    result = owned.ok("policy", "set", "Journal/log/", "auto_approve")
    assert result.out[0].startswith("policy: Journal/log/ -> auto_approve (new rule)")
    assert len(result.out) == 2 and result.out[1].startswith("WARNING: under this prefix the proposals of a "
                                                             "consumer that reads nothing but the scope public are "
                                                             "written to the vault without a person approving them")
    assert "D1" in result.out[1]
    assert (category("Finance/x.md"), category("Journal/log/a.md"), category("Other/a.md")) == (
        "forbidden", "auto_approve", "needs_approval")

    result = owned.ok("policy", "set", "Journal/log/", "needs_approval")
    assert result.out == ["policy: Journal/log/ -> needs_approval (was auto_approve); it applies to proposals made "
                          "from now on"]
    listed = owned.ok("policy", "list").out
    assert [line.split() for line in listed[:3]] == [["prefix", "category"], ["Finance/", "forbidden"],
                                                    ["Journal/log/", "needs_approval"]]
    assert listed[-1].startswith("no matching prefix: needs_approval")

    result = owned.ok("policy", "unset", "Journal/log/")
    assert result.out[0].startswith("policy: Journal/log/ removed (was needs_approval)")
    assert owned.sql("SELECT path_prefix, category FROM mg.policy_rules") == [("Finance/", "forbidden")]
    result = owned.run("policy", "unset", "Journal/log/")
    assert result.code == 2 and "no rule with exactly that prefix" in result.err


def test_hostile_policy_prefixes_are_stored_as_data_or_refused(owned):
    injections = ["'; DROP TABLE mg.notes; --/", "x', 'auto_approve'); DELETE FROM mg.policy_rules; --/",
                  "%s %(name)s {} $1/", "Finance/\u202egnp.md", 'a"b/']
    for prefix in injections:
        owned.ok("policy", "set", prefix, "forbidden")
    assert sorted(r[0] for r in owned.sql("SELECT path_prefix FROM mg.policy_rules")) == sorted(injections)
    assert owned.sql("SELECT count(*) FROM mg.notes") == [(0,)]
    listed = owned.ok("policy", "list").text
    assert "Finance/\\u202egnp.md" in listed and "\u202e" not in listed
    result = owned.ok("policy", "set", "Fin\u200bance/", "forbidden")
    assert "Fin\\u200bance/ -> forbidden" in result.out[0] and "\u200b" not in result.text
    assert result.out[1].startswith("NOTE: the prefix holds 1 invisible or unusual character(s)")

    before = owned.sql("SELECT path_prefix, category FROM mg.policy_rules ORDER BY 1")
    for prefix in ("/etc/", "", "a" * 501, "Finance/\x1b[2K", "a\nb", "a\u2028b", "../x/", "a\\b/"):
        result = owned.run("policy", "set", prefix, "forbidden")
        assert result.code == 2 and "invalid prefix" in result.err, prefix
        assert owned.run("policy", "unset", prefix).code == 2
    # Neither a folder nor a note: refused before the database is asked, with the way to write it.
    for prefix in ("Journal/log", "Finance", "Finance/\u200b", "notes.txt", "A//", "./A/"):
        result = owned.run("policy", "set", prefix, "auto_approve")
        assert result.code == 2 and "invalid prefix" in result.err, prefix
        assert "sqlstate" not in owned.caplog.text
    for category in ("auto", "AUTO_APPROVE", "forbidden; DROP TABLE mg.notes", ""):
        result = owned.run("policy", "set", "A/", category)
        assert result.code == 2 and "invalid CATEGORY: one of needs_approval, auto_approve, forbidden" in result.err
    assert owned.sql("SELECT path_prefix, category FROM mg.policy_rules ORDER BY 1") == before


def test_a_prefix_without_its_ending_is_refused_with_the_way_to_write_it(owned):
    result = owned.run("policy", "set", "Journal/log", "auto_approve")
    assert result.code == 2 and owned.sql("SELECT count(*) FROM mg.policy_rules") == [(0,)]
    assert "invalid prefix: end it with '/' for a folder and everything below it (Journal/log/), or with '.md' for " \
           "one note (Journal/log.md)" in result.err
    owned.ok("policy", "set", "Journal/log/", "auto_approve")
    owned.ok("policy", "set", "Journal/log.md", "forbidden")
    owned.ok("policy", "set", "Journal/Other.MD", "forbidden")
    assert {r[0] for r in owned.sql("SELECT path_prefix FROM mg.policy_rules")} == {
        "Journal/Other.MD", "Journal/log.md", "Journal/log/"}
    # What the command lets through the database accepts, and what the database refuses the command refused first.
    for prefix in ("inbox", "a//", "a/./b/"):
        with pytest.raises(psycopg2.Error) as info:
            owned.as_owner("INSERT INTO mg.policy_rules VALUES (%s, 'forbidden')", (prefix,))
        assert info.value.pgcode == "23514" and owned.run("policy", "set", prefix, "forbidden").code == 2


def test_policy_set_refuses_a_second_rule_for_the_same_folder_or_note_in_another_spelling(owned):
    owned.ok("policy", "set", "Inbox/", "auto_approve")
    owned.ok("policy", "set", "Journal/log.md", "forbidden")
    for prefix in ("inbox/", "INBOX/", "Journal/Log.MD"):
        result = owned.run("policy", "set", prefix, "forbidden")
        assert result.code == 2 and "in another spelling" in result.err and "policy list" in result.err
        # The database refuses it as well, for whoever writes the table directly.
        with pytest.raises(psycopg2.Error) as info:
            owned.as_owner("INSERT INTO mg.policy_rules VALUES (%s, 'forbidden')", (prefix,))
        assert info.value.pgcode == "23505"
    assert owned.sql("SELECT path_prefix, category FROM mg.policy_rules ORDER BY 1") == [
        ("Inbox/", "auto_approve"), ("Journal/log.md", "forbidden")]
    # The same spelling is the same rule: its category changes.
    assert owned.ok("policy", "set", "Inbox/", "forbidden").out[0].endswith(
        "(was auto_approve); it applies to proposals made from now on")


def test_rules_stored_in_two_spellings_stop_schema_apply_until_the_owner_removes_one(owned):
    owned.as_owner("DROP INDEX mg.policy_rules_folded_key")  # a database from before the key
    owned.as_owner("INSERT INTO mg.policy_rules VALUES ('Inbox/', 'auto_approve'), ('inbox/', 'forbidden')")
    result = owned.run("schema", "apply")
    assert result.code == 1 and "002_proposals.sql was not applied (rolled back)" in result.err
    assert "sqlstate=23505" in owned.caplog.text
    assert "in two spellings" in result.err and "policy unset PREFIX" in result.err and "nbox" not in result.err
    owned.ok("policy", "unset", "Inbox/")
    owned.ok("schema", "apply")
    assert owned.sql("SELECT mg.category('INBOX/x.md')") == [("forbidden",)]


def test_a_rule_stored_before_the_shape_was_asked_stops_schema_apply_until_the_owner_rewrites_it(owned):
    """An upgrade over a rule such as `inbox`: the schema is not applied and the rule is not touched. The owner
    removes it with the command, which must therefore still accept its name, and adds what was meant."""
    owned.as_owner("ALTER TABLE mg.policy_rules DROP CONSTRAINT policy_rules_path_prefix_shape")
    owned.as_owner("INSERT INTO mg.policy_rules VALUES ('inbox', 'auto_approve'), ('Finance/', 'forbidden')")
    result = owned.run("schema", "apply")
    assert result.code == 1 and result.out == ["applied 001_core.sql"]
    assert "002_proposals.sql was not applied (rolled back)" in result.err
    assert "sqlstate=23514" in owned.caplog.text
    # The command says what to do, without repeating the stored prefix.
    assert "names neither a folder nor a note" in result.err and "policy unset PREFIX" in result.err
    assert "inbox" not in result.err
    assert owned.sql("SELECT path_prefix, category FROM mg.policy_rules ORDER BY 1") == [
        ("Finance/", "forbidden"), ("inbox", "auto_approve")]
    assert [line.split() for line in owned.ok("policy", "list").out[1:3]] == [["Finance/", "forbidden"],
                                                                             ["inbox", "auto_approve"]]

    assert owned.ok("policy", "unset", "inbox").out[0].startswith("policy: inbox removed (was auto_approve)")
    owned.ok("policy", "set", "inbox/", "auto_approve")
    # The table of the first version asked only for a length and no leading '/': a rule with '..', a backslash or
    # a control character could be stored then, and stops the schema now. unset must be able to name those too.
    old = ["a/../b/", "a..b", "a\\b/", "a\nb/", "a\x1b[2Kb/", "a\u2028b/"]
    for prefix in old:
        owned.as_owner("INSERT INTO mg.policy_rules VALUES (%s, 'forbidden')", (prefix,))
    assert owned.run("schema", "apply").code == 1
    for prefix in old:
        assert owned.run("policy", "set", prefix, "forbidden").code == 2  # still not a rule one can write
        result = owned.ok("policy", "unset", prefix)
        assert " removed (was forbidden)" in result.out[0]
        assert "\x1b" not in result.text and "\n" not in result.out[0] and "\u2028" not in result.text
    assert owned.sql("SELECT path_prefix FROM mg.policy_rules ORDER BY 1") == [("Finance/",), ("inbox/",)]
    applied = owned.ok("schema", "apply")
    assert "applied 002_proposals.sql" in applied.out and "re-applied" in applied.text
    assert owned.sql("SELECT convalidated FROM pg_constraint WHERE conname = 'policy_rules_path_prefix_shape'") == [
        (True,)]
    assert owned.as_owner("SELECT mg.category('inbox-private/x.md'), mg.category('inbox/x.md')") == [
        ("needs_approval", "auto_approve")]
