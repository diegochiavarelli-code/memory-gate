"""The schema can be applied, and re-applied, by a dedicated CREATEROLE owner that is not a superuser."""

from __future__ import annotations

import secrets
from contextlib import contextmanager

import psycopg2
import pytest
from psycopg2 import sql

from conftest import SCHEMA_DIR, SCHEMA_FILES, _connect

GROUPS = ("mg_reader", "mg_sync", "mg_proposer", "mg_approver", "mg_writer", "mg_notifier")
PLAIN = "NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS"
ATTRIBUTES = "rolcanlogin, rolsuper, rolcreatedb, rolcreaterole, rolreplication, rolbypassrls"


def test_dedicated_createrole_owner_can_apply_the_schema_twice(db):
    params = db.cluster.admin_params
    owner, password = f"mgt_owner_{secrets.token_hex(4)}", secrets.token_urlsafe(24)
    name = f"mg_owner_{secrets.token_hex(6)}"
    server = _connect(params)
    try:
        with server.cursor() as cur:
            cur.execute(sql.SQL("CREATE ROLE {} LOGIN CREATEROLE PASSWORD {}").format(
                sql.Identifier(owner), sql.Literal(password)))
            cur.execute(sql.SQL("CREATE DATABASE {} OWNER {}").format(sql.Identifier(name), sql.Identifier(owner)))
        conn = _connect(params, dbname=name, user=owner, password=password)
        try:
            with conn.cursor() as cur:
                for _ in range(2):
                    for file in SCHEMA_FILES:
                        cur.execute((SCHEMA_DIR / file).read_text(encoding="utf-8"))
                cur.execute("SELECT mg.scope_add('owner_test_scope')")
                cur.execute("SELECT count(*) FROM mg.scopes")
                assert cur.fetchone()[0] >= 2
                cur.execute("SELECT rolsuper FROM pg_roles WHERE rolname = session_user")
                assert cur.fetchone()[0] is False
        finally:
            conn.close()
    finally:
        with server.cursor() as cur:
            cur.execute(sql.SQL("DROP DATABASE IF EXISTS {} WITH (FORCE)").format(sql.Identifier(name)))
            cur.execute("DROP ROLE IF EXISTS mg_scope_owner_test_scope")
            cur.execute(sql.SQL("DROP ROLE IF EXISTS {}").format(sql.Identifier(owner)))
        server.close()


def apply_schema(cur):
    for file in SCHEMA_FILES:
        cur.execute((SCHEMA_DIR / file).read_text(encoding="utf-8"))


@contextmanager
def dedicated_owner(db):
    """(server, owner): a cursor of the cluster administrator, and one of a CREATEROLE owner that is not a
    superuser, in a database of its own with the schema applied. The groups of a shared test cluster were created
    by the administrator in an earlier test; the owner is given what PostgreSQL gives the role that creates a
    group, a membership WITH ADMIN OPTION that carries nothing else. At the end the groups are plain again."""
    params = db.cluster.admin_params
    owner, password = f"mgt_owner_{secrets.token_hex(4)}", secrets.token_urlsafe(24)
    name = f"mg_owner_{secrets.token_hex(6)}"
    server = _connect(params)
    try:
        with server.cursor() as admin:
            admin.execute(sql.SQL("CREATE ROLE {} LOGIN CREATEROLE PASSWORD {}").format(
                sql.Identifier(owner), sql.Literal(password)))
            admin.execute(sql.SQL("CREATE DATABASE {} OWNER {}").format(sql.Identifier(name), sql.Identifier(owner)))
            for group in GROUPS:
                admin.execute(sql.SQL("GRANT {} TO {} WITH ADMIN TRUE, INHERIT FALSE, SET FALSE").format(
                    sql.Identifier(group), sql.Identifier(owner)))
            conn = _connect(params, dbname=name, user=owner, password=password)
            try:
                with conn.cursor() as cur:
                    apply_schema(cur)
                    cur.execute("SELECT rolsuper, rolcreatedb FROM pg_roles WHERE rolname = session_user")
                    assert cur.fetchone() == (False, False)
                    yield admin, cur
            finally:
                conn.close()
    finally:
        with server.cursor() as admin:
            for group in GROUPS:
                admin.execute(sql.SQL("ALTER ROLE {} " + PLAIN).format(sql.Identifier(group)))
            admin.execute(sql.SQL("DROP DATABASE IF EXISTS {} WITH (FORCE)").format(sql.Identifier(name)))
            admin.execute(sql.SQL("DROP ROLE IF EXISTS {}").format(sql.Identifier(owner)))
        server.close()


def attributes(cur, group):
    cur.execute(f"SELECT {ATTRIBUTES} FROM pg_roles WHERE rolname = %s", (group,))
    return cur.fetchone()


def test_a_group_given_login_is_reset_by_a_dedicated_owner_that_is_not_a_superuser(db):
    """`ALTER ROLE mg_reader LOGIN`, the drift the files promise to undo. They undid it with one ALTER ROLE that
    named all six attributes, and PostgreSQL 16+ refuses a role that is not a superuser the mere mention of
    SUPERUSER, REPLICATION or BYPASSRLS: for the owner the documentation recommends, re-applying failed exactly
    when it had something to repair. Now the statement names what is set, and nothing else."""
    if not db.one("admin", "SELECT rolsuper FROM pg_roles WHERE rolname = session_user"):
        pytest.skip("the test administrator is not a superuser")
    with dedicated_owner(db) as (admin, owner):
        admin.execute("ALTER ROLE mg_reader LOGIN")
        admin.execute("ALTER ROLE mg_writer LOGIN CREATEROLE")  # CREATEROLE: an owner that has it may take it away
        admin.execute("ALTER ROLE mg_notifier LOGIN")  # the group of 004_pending.sql
        apply_schema(owner)
        for group in GROUPS:
            assert attributes(admin, group) == (False,) * 6, group
        apply_schema(owner)  # and with nothing to undo it changes nothing


@pytest.mark.parametrize("group, file", [("mg_approver", "001_core.sql"), ("mg_notifier", "004_pending.sql")])
@pytest.mark.parametrize("attribute", ["SUPERUSER", "REPLICATION", "BYPASSRLS", "CREATEDB"])
def test_an_attribute_the_owner_may_not_take_away_stops_the_file_with_the_statement_to_run(db, group, file, attribute):
    """What only a superuser can undo (and CREATEDB, which this owner does not have itself): the file stops before
    it changes anything, and the error says which ALTER ROLE a superuser must run. It used to be a bare
    'permission denied to alter role'."""
    if not db.one("admin", "SELECT rolsuper FROM pg_roles WHERE rolname = session_user"):
        pytest.skip("the test administrator is not a superuser")
    with dedicated_owner(db) as (admin, owner):
        admin.execute(sql.SQL("ALTER ROLE {} LOGIN {}").format(sql.Identifier(group), sql.SQL(attribute)))
        before = attributes(admin, group)
        with pytest.raises(psycopg2.Error) as info:
            owner.execute((SCHEMA_DIR / file).read_text(encoding="utf-8"))
        owner.execute("ROLLBACK")
        error = info.value
        assert error.pgcode == "42501" and error.diag.constraint_name == "group_role_attributes"
        assert error.diag.message_primary == (f"group role {group} has {attribute}, which the role applying the "
                                              "schema may not take away")
        assert error.diag.message_hint == (f"A superuser must clear it: ALTER ROLE {group} NOLOGIN NO{attribute}; "
                                           "then apply the schema again.")
        assert attributes(admin, group) == before  # LOGIN too: nothing was reset by halves
        admin.execute(error.diag.message_hint.split(": ", 1)[1].split(";")[0])  # the statement, as a superuser
        apply_schema(owner)
        assert attributes(admin, group) == (False,) * 6


@pytest.mark.parametrize("group, file", [("mg_reader", "001_core.sql"), ("mg_notifier", "004_pending.sql")])
def test_a_group_the_owner_holds_no_admin_option_on_stops_the_file_with_the_statement_to_run(db, group, file):
    """PostgreSQL 16 and later: a dedicated owner may reset only the groups it holds the admin option on, which
    it has on those it created and not on groups a superuser created before it. The file stops with the statement
    a superuser must run instead of a bare 'permission denied to alter role'."""
    if not db.one("admin", "SELECT rolsuper FROM pg_roles WHERE rolname = session_user"):
        pytest.skip("the test administrator is not a superuser")
    if db.one("admin", "SELECT current_setting('server_version_num')::int") < 160000:
        pytest.skip("before PostgreSQL 16, CREATEROLE alone may alter a role")
    with dedicated_owner(db) as (admin, owner):
        owner_name = owner.connection.info.user
        admin.execute(sql.SQL("REVOKE ADMIN OPTION FOR {} FROM {}").format(sql.Identifier(group),
                                                                         sql.Identifier(owner_name)))
        admin.execute(sql.SQL("ALTER ROLE {} LOGIN").format(sql.Identifier(group)))
        with pytest.raises(psycopg2.Error) as info:
            owner.execute((SCHEMA_DIR / file).read_text(encoding="utf-8"))
        owner.execute("ROLLBACK")
        error = info.value
        assert error.pgcode == "42501" and error.diag.constraint_name == "group_role_attributes"
        assert error.diag.message_primary == (f"group role {group} must be reset (NOLOGIN), and the role applying "
                                              "the schema holds no admin option on it")
        assert error.diag.message_hint == (f"A superuser must clear it: ALTER ROLE {group} NOLOGIN; then apply the "
                                           "schema again.")
        assert attributes(admin, group)[0] is True  # LOGIN is still there: nothing was reset by halves
        admin.execute(error.diag.message_hint.split(": ", 1)[1].split(";")[0])  # the statement, as a superuser
        apply_schema(owner)  # nothing left to reset: no admin option needed
        assert attributes(admin, group) == (False,) * 6


def test_a_superuser_resets_every_attribute_of_a_group_by_re_applying(db):
    if not db.one("admin", "SELECT rolsuper FROM pg_roles WHERE rolname = session_user"):
        pytest.skip("the test administrator is not a superuser")
    try:
        db.run("admin", "ALTER ROLE mg_sync LOGIN SUPERUSER CREATEDB CREATEROLE REPLICATION BYPASSRLS")
        db.run("admin", "ALTER ROLE mg_notifier LOGIN SUPERUSER CREATEDB CREATEROLE REPLICATION BYPASSRLS")
        db.run("admin", "ALTER ROLE mg_proposer BYPASSRLS")
        db.apply_schema()
        for group in GROUPS:
            assert db.one("admin", f"SELECT ({ATTRIBUTES}) = (false, false, false, false, false, false) "
                                   "FROM pg_roles WHERE rolname = %s", (group,)) is True, group
    finally:
        for group in GROUPS:  # roles are cluster-wide: the undo matters beyond this database
            db.run("admin", sql.SQL("ALTER ROLE {} " + PLAIN).format(sql.Identifier(group)))
