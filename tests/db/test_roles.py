"""The check every command-line tool runs on its own login role: the group of the tool, and nothing more.

"No role combines reading notes, deciding and writing" is a sentence of the architecture; memory_gate.roles.vet_role
is where a tool holds its own role to it. A role is refused when it is, or is a member of, anything beyond the one
group: an attribute, another mg_* role, a predefined role, the owner of the schema, a membership WITH ADMIN OPTION,
a privilege in schema mg that the group does not hold, an object of the schema that it owns, the right to set
session_replication_role. So is the group itself when it was given LOGIN, and a session in which
session_replication_role is not `origin`. Membership is asked as pg_has_role(..., 'MEMBER') says it, so one granted
WITH INHERIT FALSE counts.

Every case is put to all four tools (the sync asks through the same function), apart from the cases that grant a
tool its own group, which say nothing about that tool.

In the statements of a case, {r} is the login role of the tool, {own} its group, {g} and {h} two NOLOGIN roles used
as groups and {admin} the role the tests administer the cluster with.
"""

from __future__ import annotations

import secrets

import psycopg2
import pytest
from psycopg2 import sql

from memory_gate import pending, roles

ENV = "THE_TOOLS_DSN"  # the name of the variable the tool read its DSN from: the message starts with it
SUPERUSER = True  # the statements of the case need a superuser: an attribute, a predefined role, a parameter

EVERY_TOOL = ["mg_approver", "mg_writer", "mg_sync", "mg_notifier"]
STANDING = {"mg_approver": "approver", "mg_writer": "writer", "mg_sync": "sync"}  # roles of tests/db/conftest.py
ADMIN_OPTION = "a membership WITH ADMIN OPTION"
MAY_SET = "may SET session_replication_role"

# (words of the refusal, statements that make the role more than its own, statements that undo what does not go
# away with the role, whether the statements need a superuser)
MORE = [
    ("has CREATEDB", ["ALTER ROLE {r} CREATEDB"], [], SUPERUSER),
    ("has CREATEROLE", ["ALTER ROLE {r} CREATEROLE"], [], SUPERUSER),
    ("has BYPASSRLS", ["ALTER ROLE {r} BYPASSRLS"], [], SUPERUSER),
    ("has REPLICATION", ["ALTER ROLE {r} REPLICATION"], [], SUPERUSER),
    ("has CREATEDB", ["ALTER ROLE {g} CREATEDB", "GRANT {g} TO {r} WITH INHERIT FALSE"], [], SUPERUSER),
    ("member of a superuser", ["ALTER ROLE {g} SUPERUSER", "GRANT {g} TO {r} WITH INHERIT FALSE"], [], SUPERUSER),
    ("1 other Memory Gate role(s)", ["GRANT mg_reader TO {r}"], [], False),
    ("1 other Memory Gate role(s)", ["GRANT mg_proposer TO {r}"], [], False),
    ("1 other Memory Gate role(s)", ["GRANT mg_scope_public TO {r}"], [], False),
    ("1 other Memory Gate role(s)", ["GRANT mg_scope_finance TO {r} WITH INHERIT FALSE"], [], False),
    ("1 other Memory Gate role(s)", ["GRANT mg_sync TO {r}"], [], False),
    ("1 other Memory Gate role(s)", ["GRANT mg_sync TO {r} WITH INHERIT FALSE"], [], False),  # 'USAGE' did not see it
    ("1 other Memory Gate role(s)", ["GRANT mg_sync TO {r} WITH INHERIT FALSE, SET FALSE"], [], False),
    ("1 other Memory Gate role(s)", ["GRANT mg_sync TO {g}", "GRANT {g} TO {r}"], [], False),
    # The same four with another group, so that the sync is asked them too.
    ("1 other Memory Gate role(s)", ["GRANT mg_writer TO {r}"], [], False),
    ("1 other Memory Gate role(s)", ["GRANT mg_writer TO {r} WITH INHERIT FALSE"], [], False),
    ("1 other Memory Gate role(s)", ["GRANT mg_approver TO {r} WITH INHERIT FALSE, SET FALSE"], [], False),
    ("1 other Memory Gate role(s)", ["GRANT mg_notifier TO {g}", "GRANT {g} TO {r}"], [], False),
    ("3 other Memory Gate role(s)", ["GRANT mg_reader, mg_scope_public, mg_scope_journal TO {r}"], [], False),
    ("1 predefined PostgreSQL role(s)", ["GRANT pg_read_all_data TO {r} WITH INHERIT FALSE"], [], SUPERUSER),
    ("1 predefined PostgreSQL role(s)", ["GRANT pg_read_server_files TO {r}"], [], SUPERUSER),
    # pg_monitor is a member of three others
    ("4 predefined PostgreSQL role(s)", ["GRANT pg_monitor TO {r}"], [], SUPERUSER),
    ("owner of schema mg", ["GRANT {owner} TO {r} WITH INHERIT FALSE"], [], False),
    # A membership WITH ADMIN OPTION, in whatever role: in the tool's own group (it could make another writer), in
    # a plain role, and held by a role the login is only a member of.
    (ADMIN_OPTION, ["GRANT {own} TO {r} WITH ADMIN OPTION"], [], False),
    (ADMIN_OPTION, ["GRANT {g} TO {r} WITH ADMIN OPTION"], [], False),
    (ADMIN_OPTION, ["GRANT {g} TO {r} WITH ADMIN TRUE, INHERIT FALSE, SET FALSE"], [], False),
    (ADMIN_OPTION, ["GRANT {h} TO {g} WITH ADMIN OPTION", "GRANT {g} TO {r} WITH INHERIT FALSE"], [], False),
    # The right to switch every trigger of a session off.
    (MAY_SET, ["GRANT SET ON PARAMETER session_replication_role TO {r}"],
     ["REVOKE SET ON PARAMETER session_replication_role FROM {r}"], SUPERUSER),
    (MAY_SET, ["GRANT SET ON PARAMETER session_replication_role TO {g}", "GRANT {g} TO {r} WITH INHERIT FALSE"],
     ["REVOKE SET ON PARAMETER session_replication_role FROM {g}"], SUPERUSER),
]


def admin_is_superuser(db):
    return db.one("admin", "SELECT rolsuper FROM pg_roles WHERE rolname = session_user")


def cases(table):
    """Every case for every tool, without the cases that grant a tool its own group (GRANT mg_sync to the login
    of the sync is the membership it has). One pytest parameter each, named after the group and the statements."""
    out = []
    for group in EVERY_TOOL:
        for words, statements, undo, superuser in table:
            if any(f"GRANT {group} " in statement for statement in statements):
                continue
            out.append(pytest.param(group, words, statements, undo, superuser,
                                    id=f"{group}: {words}: {'; '.join(statements)}"))
    return out


@pytest.fixture
def tool(db, login):
    """tool(group) -> (role, run): a login role that is a member of `group` only, known to `db` as "tool"."""

    def make(*groups):
        role = login("tool", *groups)
        other, third = login("toolgroup"), login("toolgroup2")
        # A NOLOGIN, non-superuser owner of the schema: "a member of the owner" must not mean "of a superuser".
        owner = login("toolowner")
        db.run("admin", sql.SQL("ALTER SCHEMA mg OWNER TO {}").format(sql.Identifier(owner)))
        admin = db.one("admin", "SELECT session_user")
        names = {"r": sql.Identifier(role), "g": sql.Identifier(other), "h": sql.Identifier(third),
                 "owner": sql.Identifier(owner), "admin": sql.Identifier(admin)}
        if groups:
            names["own"] = sql.Identifier(groups[0])

        def run(statements):
            for statement in statements:
                db.run("admin", sql.SQL(statement).format(**names))

        return role, run

    yield make
    admin = db.one("admin", "SELECT session_user")
    db.run("admin", sql.SQL("ALTER SCHEMA mg OWNER TO {}").format(sql.Identifier(admin)))


def vet(db, group, who="tool"):
    with db.conn(who).cursor() as cur:
        roles.vet_role(cur, group, ENV)


def refused(db, group, role):
    """The refusal of the login "tool" for `group`: a RoleRefused that is not NotAMember, whose message starts with
    the variable, ends with what to do and does not name the role."""
    with pytest.raises(roles.RoleRefused) as info:
        vet(db, group)
    message = str(info.value)
    assert message.startswith(f"{ENV} logs in as ") and message.endswith(f"member of {group} only")
    assert role not in message and not isinstance(info.value, roles.NotAMember)
    return message


@pytest.mark.parametrize("group", EVERY_TOOL)
def test_a_role_that_holds_its_group_and_nothing_else_passes(db, tool, group):
    tool(group)
    vet(db, group)
    for standing, who in STANDING.items():  # the standing roles of the suite are such roles
        vet(db, standing, who)


@pytest.mark.parametrize("group, words, statements, undo, superuser", cases(MORE))
def test_a_role_that_is_more_than_its_group_is_refused(db, tool, group, words, statements, undo, superuser):
    if superuser and not admin_is_superuser(db):
        pytest.skip("the statements of this case need a superuser, and the test administrator is not one")
    role, run = tool(group)
    vet(db, group)
    run(statements)
    try:
        assert words in refused(db, group, role)
    finally:
        run(undo)


@pytest.mark.parametrize("group", EVERY_TOOL)
def test_a_role_that_cannot_use_the_group_is_refused_as_not_a_member(db, tool, group):
    role, run = tool()
    with pytest.raises(roles.NotAMember, match=f"{ENV} logs in as a role that is not a member of {group}"):
        vet(db, group)
    # A membership that is not inherited gives the tool none of the privileges it needs.
    run([f"GRANT {group} TO {{r}} WITH INHERIT FALSE"])
    with pytest.raises(roles.NotAMember):
        vet(db, group)
    for who in ("proposer", "bob", "sync", "writer", "approver", "gate_nobody"):
        if who != STANDING.get(group):
            with pytest.raises(roles.NotAMember):
                vet(db, group, who)


def test_a_superuser_is_refused_whatever_the_group(db):
    if not admin_is_superuser(db):
        pytest.skip("the test administrator is not a superuser")
    for group in EVERY_TOOL:
        with db.admin.cursor() as cur, pytest.raises(roles.RoleRefused, match=f"{ENV} logs in as a superuser"):
            roles.vet_role(cur, group, ENV)


def test_the_refusal_never_repeats_a_role_name_from_the_database(db, tool):
    """Any role named mg_* counts, and a role with CREATEROLE can name one as it likes: the message counts them."""
    role, run = tool("mg_writer")
    hostile = "mg_\x1b[2J\x1b[31mapproved\nby admin"
    db.run("admin", sql.SQL("CREATE ROLE {} NOLOGIN").format(sql.Identifier(hostile)))
    try:
        db.run("admin", sql.SQL("GRANT {} TO {}").format(sql.Identifier(hostile), sql.Identifier(role)))
        with pytest.raises(roles.RoleRefused) as info:
            vet(db, "mg_writer")
        message = str(info.value)
        assert "1 other Memory Gate role(s)" in message
        assert "\x1b" not in message and "\n" not in message and "approved" not in message
        # The same name, as the role an ADMIN OPTION is held in: the message says that there is one, not where.
        db.run("admin", sql.SQL("REVOKE {} FROM {}").format(sql.Identifier(hostile), sql.Identifier(role)))
        plain = "team_\x1b[2Japproved\nby admin"
        db.run("admin", sql.SQL("CREATE ROLE {} NOLOGIN").format(sql.Identifier(plain)))
        try:
            db.run("admin", sql.SQL("GRANT {} TO {} WITH ADMIN OPTION").format(
                sql.Identifier(plain), sql.Identifier(role)))
            message = refused(db, "mg_writer", role)
            assert ADMIN_OPTION in message
            assert "\x1b" not in message and "\n" not in message and "approved" not in message
        finally:
            db.run("admin", sql.SQL("REVOKE {} FROM {}").format(sql.Identifier(plain), sql.Identifier(role)))
            db.run("admin", sql.SQL("DROP ROLE {}").format(sql.Identifier(plain)))
    finally:
        db.run("admin", sql.SQL("DROP ROLE {}").format(sql.Identifier(hostile)))


# --------------------------------------------------------------- the group itself, and the session of the tool


@pytest.fixture
def group_login(db):
    """group_login(group): gives a group role LOGIN and a password for the length of the test, as an operator's
    mistake would, and makes it known to `db` as "grouplogin"."""
    changed: list[str] = []

    def make(group):
        password = secrets.token_urlsafe(24)
        db.run("admin", sql.SQL("ALTER ROLE {} LOGIN PASSWORD {}").format(sql.Identifier(group), sql.Literal(password)))
        changed.append(group)
        db.cluster.logins["grouplogin"] = (group, password)

    try:
        yield make
    finally:
        conn = db._conns.pop("grouplogin", None)
        if conn is not None:
            conn.close()
        db.cluster.logins.pop("grouplogin", None)
        for group in changed:
            db.run("admin", sql.SQL("ALTER ROLE {} NOLOGIN PASSWORD NULL").format(sql.Identifier(group)))


@pytest.mark.parametrize("group", EVERY_TOOL)
def test_the_group_itself_given_login_is_refused(db, group_login, group):
    """ALTER ROLE mg_writer LOGIN, and somebody logs in with it. It can use the group (it is the group), it is a
    member of nothing else and holds exactly what the group holds: every other check passed it."""
    group_login(group)
    assert db.one("grouplogin", "SELECT session_user") == group
    with pytest.raises(roles.RoleRefused) as info:
        vet(db, group, "grouplogin")
    message = str(info.value)
    assert message.startswith(f"{ENV} logs in as {group} itself")
    assert message.endswith(f"use a LOGIN role that is a member of {group} only")
    assert not isinstance(info.value, roles.NotAMember)
    if group in ("mg_notifier", "mg_approver"):  # the pending job asks through the same function
        with db.conn("grouplogin").cursor() as cur, pytest.raises(roles.RoleRefused, match=f"as {group} itself"):
            pending.vet_role(cur)


@pytest.mark.parametrize("group", EVERY_TOOL)
def test_a_session_in_which_triggers_do_not_fire_is_refused(db, tool, group):
    """ALTER ROLE ... SET session_replication_role = replica, by a superuser: every new session of the role has the
    value without the role holding the privilege to set it, so the question about the privilege passes. In such a
    session no trigger of the schema fires: no history row, no rule about the state of an outcome."""
    if not admin_is_superuser(db):
        pytest.skip("the test administrator is not a superuser")
    role, run = tool(group)
    vet(db, group)
    run(["ALTER ROLE {r} SET session_replication_role = replica"])
    vet(db, group)  # the session that was already open still has the value it started with
    for value in ("replica", "local"):
        run([f"ALTER ROLE {{r}} SET session_replication_role = {value}"])
        db._conns.pop("tool").close()
        assert db.one("tool", "SHOW session_replication_role") == value
        assert not db.one("tool", "SELECT has_parameter_privilege('session_replication_role', 'SET')")
        message = refused(db, group, role)
        assert "session_replication_role set to something other than origin" in message
    run(["ALTER ROLE {r} RESET session_replication_role"])
    db._conns.pop("tool").close()
    vet(db, group)


def test_a_role_cannot_talk_a_tool_out_of_the_question_through_its_own_search_path(db, tool):
    """The question uses aggregates and operators of pg_catalog without naming the schema. A role that owns a
    schema could put a bool_or() of its own first in its path (ALTER ROLE ... SET search_path, which a role may do
    to itself): asked through that path, the question no longer saw CREATEDB. roles.connect names the path of the
    connection itself, and an option of the connection outranks a setting of the role."""
    if not admin_is_superuser(db):
        pytest.skip("the test administrator is not a superuser")
    role, run = tool("mg_writer")
    run(["ALTER ROLE {r} CREATEDB", "CREATE SCHEMA mg_test_own AUTHORIZATION {r}"])
    try:
        db.run("tool", "CREATE FUNCTION mg_test_own.never(boolean, boolean) RETURNS boolean LANGUAGE sql "
                       "AS 'SELECT false'")
        db.run("tool", "CREATE AGGREGATE mg_test_own.bool_or(boolean) "
                       "(SFUNC = mg_test_own.never, STYPE = boolean, INITCOND = 'false')")
        db.run("tool", sql.SQL("ALTER ROLE {} SET search_path = mg_test_own, pg_catalog").format(sql.Identifier(role)))
        # What the role's own path does to the question, on a connection that leaves the path to the role.
        plain = psycopg2.connect(db.dsn("tool"))
        try:
            with plain.cursor() as cur:
                cur.execute("SHOW search_path")
                assert cur.fetchone()[0] == "mg_test_own, pg_catalog"
                roles.vet_role(cur, "mg_writer", ENV)  # fooled: this is the hole
        finally:
            plain.close()
        conn = roles.connect(db.dsn("tool"), ENV, "memory-gate-test")
        try:
            with conn.cursor() as cur:
                cur.execute("SHOW search_path")
                assert cur.fetchone()[0] == "pg_catalog"
                with pytest.raises(roles.RoleRefused, match="has CREATEDB"):
                    roles.vet_role(cur, "mg_writer", ENV)
        finally:
            conn.close()
    finally:
        run(["ALTER ROLE {r} RESET search_path", "DROP SCHEMA mg_test_own CASCADE"])


# ------------------------------------------------- a privilege in schema mg that the group of the tool does not hold
#
# The four rules above look at what a role IS. A writer login with `GRANT SELECT ON mg.notes` of its own, or one
# that is a member of a plain role `team` which holds it, is none of those things, and reads the notes.

HOLDS = "privileges in schema mg that"
OWNS = "that owns"
# (words of the refusal, statements that give the role more than its group has, statements that undo what does
# not go away with the role or the database)
EXCESS = [
    (HOLDS, ["GRANT SELECT ON mg.notes TO {r}"], [], False),
    (HOLDS, ["GRANT SELECT (content) ON mg.notes TO {r}"], [], False),
    (HOLDS, ["GRANT SELECT ON mg.proposals TO {r}"], [], False),
    (HOLDS, ["GRANT EXECUTE ON FUNCTION mg.search(text, integer) TO {r}"], [], False),
    (HOLDS, ["GRANT EXECUTE ON FUNCTION mg.propose(text, text, text, text, text) TO {r}"], [], False),
    (HOLDS, ["GRANT EXECUTE ON FUNCTION mg.folder_reserved(text) TO {r}"], [], False),
    (HOLDS, ["GRANT SELECT ON mg.notes TO {g}", "GRANT {g} TO {r}"], [], False),
    (HOLDS, ["GRANT SELECT ON mg.notes TO {g}", "GRANT {g} TO {r} WITH INHERIT FALSE"], [], False),
    (HOLDS, ["GRANT EXECUTE ON FUNCTION mg.search(text, integer) TO {g}",
             "GRANT {g} TO {r} WITH INHERIT FALSE, SET FALSE"], [], False),
    (HOLDS, ["GRANT TRUNCATE ON mg.outcomes TO {g}", "GRANT {g} TO {r}"], [], False),
    (HOLDS, ["GRANT USAGE ON SEQUENCE mg.proposals_id_seq TO {r}"], [], False),
    (HOLDS, ["GRANT CREATE ON SCHEMA mg TO {r}"], [], False),
    # A change of owner to a role the administrator is not a member of takes a superuser.
    (OWNS, ["ALTER TABLE mg.settings OWNER TO {r}"], ["ALTER TABLE mg.settings OWNER TO {admin}"], SUPERUSER),
    (OWNS, ["ALTER FUNCTION mg.search_config() OWNER TO {g}", "GRANT {g} TO {r} WITH INHERIT FALSE"],
     ["ALTER FUNCTION mg.search_config() OWNER TO {admin}"], SUPERUSER),
    (OWNS, ["ALTER FUNCTION mg.pending_summary(integer) OWNER TO {g}", "GRANT {g} TO {r}"],
     ["ALTER FUNCTION mg.pending_summary(integer) OWNER TO {admin}"], SUPERUSER),
]


@pytest.mark.parametrize("group, words, statements, undo, superuser", cases(EXCESS))
def test_a_role_that_holds_in_the_schema_more_than_its_group_is_refused(db, tool, group, words, statements, undo,
                                                                        superuser):
    if superuser and not admin_is_superuser(db):
        pytest.skip("the statements of this case need a superuser, and the test administrator is not one")
    role, run = tool(group)
    vet(db, group)
    run(statements)
    try:
        assert words in refused(db, group, role)
    finally:
        run(undo)


def test_the_standing_role_of_every_tool_holds_its_group_and_nothing_else(db, notifier):
    """The four roles a deployment has, as `service add` makes them. The group of the sync holds SELECT on five
    columns of mg.notes and not on the table: its own login must not be read as holding more than its group."""
    for group, who in (("mg_approver", "approver"), ("mg_writer", "writer"), ("mg_sync", "sync"),
                       ("mg_notifier", "notifier")):
        vet(db, group, who)


def test_what_the_group_itself_was_granted_is_not_seen_by_a_tool(db, tool):
    """The limit this check declares: its yardstick is the group as it is granted today. A grant made to the
    group, or to PUBLIC, is held by the group too, so the tool finds nothing above it: the verifier is what
    compares the groups with the documented matrix. (A consumer is measured against a written list instead, see
    test_more_than_a_consumer.py.)"""
    tool("mg_writer")
    db.run("admin", "GRANT SELECT ON mg.notes TO mg_writer")
    try:
        vet(db, "mg_writer")
    finally:
        db.run("admin", "REVOKE SELECT ON mg.notes FROM mg_writer")
    db.run("admin", "GRANT SELECT ON mg.settings TO PUBLIC")
    vet(db, "mg_writer")


# -------------------------------------------------------------------------------------- memory-gate-pending


def vet_pending(db, who):
    with db.conn(who).cursor() as cur:
        pending.vet_role(cur)


def test_the_job_passes_as_a_notifier_only_or_as_an_approver_only(db, notifier):
    vet_pending(db, "notifier")
    vet_pending(db, "approver")


@pytest.mark.parametrize("words, statements", [
    ("1 other Memory Gate role(s)", ["GRANT OTHER TO {r}"]),  # one or the other of the two groups, not both
    ("1 other Memory Gate role(s)", ["GRANT OTHER TO {r} WITH INHERIT FALSE"]),
    ("2 other Memory Gate role(s)", ["GRANT mg_writer, mg_scope_finance TO {r}"]),
    ("1 other Memory Gate role(s)", ["GRANT mg_reader TO {r} WITH INHERIT FALSE, SET FALSE"]),
    ("has CREATEDB", ["ALTER ROLE {r} CREATEDB"]),
    ("1 predefined PostgreSQL role(s)", ["GRANT pg_read_all_stats TO {r}"]),
    ("member of a superuser", ["ALTER ROLE {g} SUPERUSER", "GRANT {g} TO {r} WITH INHERIT FALSE"]),
    (ADMIN_OPTION, ["GRANT {own} TO {r} WITH ADMIN OPTION"]),
])
@pytest.mark.parametrize("group", ["mg_notifier", "mg_approver"])
def test_the_job_is_refused_with_more_than_its_one_group(db, tool, group, words, statements):
    if not admin_is_superuser(db) and not any("GRANT mg_" in s or "GRANT OTHER" in s or "{own}" in s
                                              for s in statements):
        pytest.skip("the statements of this case need a superuser, and the test administrator is not one")
    other = "mg_approver" if group == "mg_notifier" else "mg_notifier"
    role, run = tool(group)
    vet_pending(db, "tool")
    run([statement.replace("OTHER", other) for statement in statements])
    with pytest.raises(roles.RoleRefused) as info:
        vet_pending(db, "tool")
    assert words in str(info.value) and "MG_PENDING_DSN logs in as " in str(info.value)
    assert role not in str(info.value) and not isinstance(info.value, roles.NotAMember)


@pytest.mark.parametrize("who", ["proposer", "bob", "sync", "writer", "gate_nobody"])
def test_a_role_of_neither_group_is_not_a_member(db, who):
    with pytest.raises(roles.NotAMember):
        vet_pending(db, who)
