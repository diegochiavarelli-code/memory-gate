"""What makes a database role more than a consumer: one rule, written twice, tested here as one.

The server asks it of its own login on every connection (memory_gate.db._VET, run as the consumer); the database
asks it of a proposer when an outcome is born (mg.public_only in schema/003_outcomes.sql, run as the owner). The two
texts cannot share code, so every case below is put to both, and to the server itself: a case that one text refuses
and the other lets through fails here. mg.public_only asks one thing more, the reserved scopes, which is not part
of this rule: a consumer that reads `finance` is an ordinary consumer to the server. And the server asks one thing
more, which is about its session and not about the role: whether session_replication_role is `origin` there.

In the statements of a case, {r} is the login role of the consumer, {g} a NOLOGIN role used as a group, and {admin}
the role the tests administer the cluster with.
"""

from __future__ import annotations

import logging
import re

import pytest
from psycopg2 import sql

from memory_gate.db import _VET
from test_server_tools import MISCONFIGURED, Gate

BEYOND = "privileges on schema mg beyond a consumer's"
ADMIN_OPTION = "holds a membership with admin option"
DECIDE = "mg.decide(bigint, text, integer)"

# (reason in the server's log, statements that make the role more than a consumer, statements that undo what the
# end of the test would not: a grant to PUBLIC or to a role dies with the database or the role)
CASES = [
    # 1. Attributes, of the role or of any role it is a member of.
    ("createdb", ["ALTER ROLE {r} CREATEDB"], []),
    ("createdb", ["ALTER ROLE {g} CREATEDB", "GRANT {g} TO {r}"], []),
    ("createrole", ["ALTER ROLE {g} CREATEROLE", "GRANT {g} TO {r} WITH INHERIT FALSE"], []),
    ("superuser", ["ALTER ROLE {g} SUPERUSER", "GRANT {g} TO {r} WITH INHERIT FALSE"], []),
    ("superuser", ["ALTER ROLE {g} SUPERUSER", "GRANT {g} TO {r} WITH INHERIT FALSE, SET FALSE"], []),
    ("bypassrls", ["ALTER ROLE {g} BYPASSRLS", "GRANT {g} TO {r}"], []),
    ("replication", ["ALTER ROLE {r} REPLICATION"], []),
    # 2. Predefined roles, whichever they are.
    ("member of pg_read_server_files", ["GRANT pg_read_server_files TO {r}"], []),
    ("member of pg_write_server_files", ["GRANT pg_write_server_files TO {r}"], []),
    ("member of pg_execute_server_program", ["GRANT pg_execute_server_program TO {r}"], []),
    # pg_monitor is itself a member of three others: all four are named.
    ("member of pg_monitor, pg_read_all_settings, pg_read_all_stats, pg_stat_scan_tables",
     ["GRANT pg_monitor TO {r}"], []),
    ("member of pg_signal_backend", ["GRANT pg_signal_backend TO {r} WITH INHERIT FALSE"], []),
    ("member of pg_read_all_data", ["GRANT pg_read_all_data TO {g}", "GRANT {g} TO {r}"], []),
    ("member of pg_checkpoint, pg_read_all_settings",
     ["GRANT pg_read_all_settings TO {r}", "GRANT pg_checkpoint TO {r}"], []),
    # 3. The groups of the tools.
    ("member of mg_notifier", ["GRANT mg_notifier TO {r}"], []),
    ("member of mg_notifier", ["GRANT mg_notifier TO {r} WITH INHERIT FALSE, SET FALSE"], []),
    ("member of mg_approver", ["GRANT mg_approver TO {g}", "GRANT {g} TO {r} WITH INHERIT FALSE"], []),
    ("member of mg_sync, mg_writer", ["GRANT mg_writer TO {r}", "GRANT mg_sync TO {r}"], []),
    # 4. The owner of the schema.
    ("owner of schema mg", ["ALTER SCHEMA mg OWNER TO {g}", "GRANT {g} TO {r} WITH INHERIT FALSE"],
     ["ALTER SCHEMA mg OWNER TO {admin}"]),
    # 5. A membership WITH ADMIN OPTION, in whatever role: its holder decides who is a member of that role. On a
    # scope's marker role that is who reads the scope, on mg_reader who is a consumer at all. The probe is already
    # a member of the first two: the grant only adds the option.
    (ADMIN_OPTION, ["GRANT mg_scope_public TO {r} WITH ADMIN OPTION"], []),
    (ADMIN_OPTION, ["GRANT mg_reader TO {r} WITH ADMIN OPTION"], []),
    (ADMIN_OPTION, ["GRANT mg_proposer TO {r} WITH ADMIN TRUE, INHERIT TRUE"], []),
    (ADMIN_OPTION, ["GRANT {g} TO {r} WITH ADMIN OPTION"], []),
    (ADMIN_OPTION, ["GRANT {g} TO {r} WITH ADMIN TRUE, INHERIT FALSE, SET FALSE"], []),
    # Held by a role the consumer is only a member of, in a role the consumer is not otherwise near.
    (ADMIN_OPTION, ["GRANT {admin_of} TO {g} WITH ADMIN OPTION", "GRANT {g} TO {r} WITH INHERIT FALSE"], []),
    # 6. A privilege in schema mg that the two groups of a consumer were not given.
    (BEYOND, ["GRANT SELECT ON mg.notes TO {r}"], []),
    (BEYOND, ["GRANT SELECT (path) ON mg.notes TO {r}"], []),
    (BEYOND, ["GRANT SELECT ON mg.approval_queue TO {r}"], []),
    (BEYOND, ["GRANT SELECT ON mg.write_queue TO {g}", "GRANT {g} TO {r}"], []),
    (BEYOND, [f"GRANT EXECUTE ON FUNCTION {DECIDE} TO {{r}}"], []),
    (BEYOND, ["GRANT SELECT ON mg.notes TO {g}", "GRANT {g} TO {r} WITH INHERIT FALSE"], []),
    (BEYOND, [f"GRANT EXECUTE ON FUNCTION {DECIDE} TO {{g}}", "GRANT {g} TO {r} WITH INHERIT FALSE, SET FALSE"], []),
    (BEYOND, ["GRANT SELECT ON mg.notes TO PUBLIC"], []),
    (BEYOND, ["GRANT SELECT (content) ON mg.notes TO PUBLIC"], []),
    (BEYOND, [f"GRANT EXECUTE ON FUNCTION {DECIDE} TO PUBLIC"], []),
    (BEYOND, ["GRANT INSERT ON mg.proposals TO {r}"], []),
    (BEYOND, ["GRANT UPDATE (value) ON mg.settings TO {r}"], []),
    (BEYOND, ["GRANT DELETE ON mg.policy_rules TO {r}"], []),
    (BEYOND, ["GRANT TRUNCATE ON mg.notes TO {r}"], []),
    (BEYOND, ["GRANT TRIGGER ON mg.outcomes TO {r}"], []),
    (BEYOND, ["GRANT REFERENCES ON mg.scopes TO {r}"], []),
    (BEYOND, ["GRANT USAGE ON SEQUENCE mg.proposals_id_seq TO {r}"], []),
    (BEYOND, ["GRANT UPDATE ON SEQUENCE mg.outcome_history_id_seq TO PUBLIC"], []),
    (BEYOND, ["GRANT CREATE ON SCHEMA mg TO {r}"], []),
    ("may set session_replication_role", ["GRANT SET ON PARAMETER session_replication_role TO {r}"],
     ["REVOKE SET ON PARAMETER session_replication_role FROM {r}"]),
    ("may set session_replication_role",
     ["GRANT SET ON PARAMETER session_replication_role TO {g}", "GRANT {g} TO {r} WITH INHERIT FALSE"],
     ["REVOKE SET ON PARAMETER session_replication_role FROM {g}"]),
    (BEYOND, ["GRANT CREATE ON SCHEMA mg TO {g}", "GRANT {g} TO {r} WITH INHERIT FALSE"], []),
    (BEYOND, ["ALTER TABLE mg.settings OWNER TO {g}", "GRANT {g} TO {r} WITH INHERIT FALSE"],
     ["ALTER TABLE mg.settings OWNER TO {admin}"]),
    # 6, the yardstick. What a consumer may hold is a list written in the two texts, not what the catalog says the
    # two groups were granted: a grant made to one of the groups by mistake widened the allowance of every
    # consumer together with the mistake, and nobody was refused.
    (BEYOND, ["GRANT SELECT ON mg.notes TO mg_reader"], ["REVOKE SELECT ON mg.notes FROM mg_reader"]),
    (BEYOND, ["GRANT SELECT (content) ON mg.notes TO mg_reader"],
     ["REVOKE SELECT (content) ON mg.notes FROM mg_reader"]),
    (BEYOND, ["GRANT SELECT ON mg.approval_queue TO mg_proposer"],
     ["REVOKE SELECT ON mg.approval_queue FROM mg_proposer"]),
    (BEYOND, [f"GRANT EXECUTE ON FUNCTION {DECIDE} TO mg_proposer"],
     [f"REVOKE EXECUTE ON FUNCTION {DECIDE} FROM mg_proposer"]),
    (BEYOND, ["GRANT CREATE ON SCHEMA mg TO mg_reader"], ["REVOKE CREATE ON SCHEMA mg FROM mg_reader"]),
    # 6, the right to pass on what a consumer may hold.
    (BEYOND, ["GRANT EXECUTE ON FUNCTION mg.search(text, integer) TO {r} WITH GRANT OPTION"],
     ["REVOKE ALL ON FUNCTION mg.search(text, integer) FROM {r}"]),
    (BEYOND, ["GRANT SELECT ON mg.readable_notes TO {g} WITH GRANT OPTION", "GRANT {g} TO {r} WITH INHERIT FALSE"],
     ["REVOKE ALL ON mg.readable_notes FROM {g}"]),
    (BEYOND, ["GRANT USAGE ON SCHEMA mg TO {r} WITH GRANT OPTION"], ["REVOKE ALL ON SCHEMA mg FROM {r}"]),
    # 6, ownership. The owner of a function replaces its body, and the two groups execute it.
    (BEYOND, ["ALTER FUNCTION mg.search_config() OWNER TO {g}", "GRANT {g} TO {r}"],
     ["ALTER FUNCTION mg.search_config() OWNER TO {admin}"]),
    (BEYOND, ["ALTER FUNCTION mg.search(text, integer) OWNER TO {r}"],
     ["ALTER FUNCTION mg.search(text, integer) OWNER TO {admin}"]),
    (BEYOND, ["ALTER VIEW mg.readable_notes OWNER TO {g}", "GRANT {g} TO {r} WITH INHERIT FALSE"],
     ["ALTER VIEW mg.readable_notes OWNER TO {admin}"]),
    # (The two sequences belong to identity columns: PostgreSQL gives them the owner of their table, always.)
]


def vet(db, who):
    """The server's own question, asked as `who`: (privileged, why)."""
    rows = db.run(who, _VET)
    assert len(rows) == 1, rows
    return rows[0]


def public_only(db, role):
    return db.one("admin", "SELECT mg.public_only(%s)", (role,))


def admin_is_superuser(db):
    return db.one("admin", "SELECT rolsuper FROM pg_roles WHERE rolname = session_user")


@pytest.fixture
def probe(db, login):
    """An ordinary consumer (reader, proposer, the scope public), a role to use as a group, and a server for it."""
    if not admin_is_superuser(db):
        pytest.skip("the test administrator is not a superuser")
    role = login("probe", "mg_reader", "mg_proposer", "mg_scope_public")
    group = login("group")
    admin = db.one("admin", "SELECT session_user")
    names = {"r": sql.Identifier(role), "g": sql.Identifier(group), "admin": sql.Identifier(admin),
             "admin_of": sql.Identifier(login("administered"))}

    def run(statements):
        for statement in statements:
            db.run("admin", sql.SQL(statement).format(**names))

    return role, run, Gate(db, {"probe": "probe"})


@pytest.mark.parametrize("why, statements, undo", CASES, ids=[f"{c[0]}: {'; '.join(c[1])}" for c in CASES])
def test_the_server_and_the_database_refuse_the_same_roles(db, probe, caplog, why, statements, undo):
    role, run, gate = probe
    assert vet(db, "probe") == (False, None) and public_only(db, role) is True
    assert gate.call("probe", "recent")["notes"] == []
    run(statements)
    try:
        assert vet(db, "probe") == (True, why)
        assert public_only(db, role) is False
        with caplog.at_level(logging.ERROR, logger="memory_gate"):
            assert gate.error("probe", "recent") == MISCONFIGURED
            assert gate.error("probe", "propose", {"text": "x", "target_path": "Projects/plan.md"}) == MISCONFIGURED
        assert f"more than a consumer ({why})" in caplog.text and role not in caplog.text
        assert db.one("admin", "SELECT count(*) FROM mg.proposals") == 0
    finally:
        run(undo)


def test_the_server_refuses_a_session_in_which_triggers_do_not_fire(db, probe, caplog):
    """The one question only the server asks. ALTER ROLE ... SET session_replication_role = replica, by a superuser,
    gives every new session of the role the value without giving the role the privilege to set it: both texts
    pass the role, and in such a session no trigger of the schema fires. A proposal made there met no forbidden
    prefix and no daily cap, and got no outcome at all. The database cannot ask it from a trigger, which in that
    session does not run; the server asks it of the session it has just opened."""
    role, run, gate = probe
    assert gate.call("probe", "recent")["notes"] == []
    for value in ("replica", "local"):
        run([f"ALTER ROLE {{r}} SET session_replication_role = {value}"])
        try:
            fresh = db._conns.pop("probe", None)  # the role's setting reaches new sessions only
            if fresh is not None:
                fresh.close()
            assert db.one("probe", "SHOW session_replication_role") == value
            assert not db.one("probe", "SELECT has_parameter_privilege('session_replication_role', 'SET')")
            assert vet(db, "probe") == (True, "session_replication_role is not origin")
            assert public_only(db, role) is True  # about the role, and the role may set nothing
            with caplog.at_level(logging.ERROR, logger="memory_gate"):
                assert gate.error("probe", "recent") == MISCONFIGURED
                assert gate.error("probe", "propose", {"text": "x", "target_path": "Projects/plan.md"}) == MISCONFIGURED
            assert "more than a consumer (session_replication_role is not origin)" in caplog.text
            assert role not in caplog.text
            assert db.one("admin", "SELECT count(*) FROM mg.proposals") == 0
        finally:
            run(["ALTER ROLE {r} RESET session_replication_role"])
            db._conns.pop("probe").close()
    assert vet(db, "probe") == (False, None)
    assert gate.call("probe", "propose", {"text": "x", "target_path": "Projects/plan.md"})["decision"] == "pending"


def test_maintain_counts_where_the_server_knows_it(db, probe):
    """MAINTAIN is a privilege of PostgreSQL 17 and later; on 16 naming it is an error, so the rule names it only
    where it exists."""
    role, run, gate = probe
    if db.one("admin", "SELECT current_setting('server_version_num')::integer") < 170000:
        pytest.skip("PostgreSQL 16 has no MAINTAIN privilege")
    run(["GRANT MAINTAIN ON mg.notes TO {r}"])
    assert vet(db, "probe") == (True, BEYOND) and public_only(db, role) is False
    assert gate.error("probe", "recent") == MISCONFIGURED


@pytest.mark.parametrize("groups", [
    ("mg_reader", "mg_proposer", "mg_scope_public"),
    ("mg_reader", "mg_scope_public"),
    ("mg_proposer",),
    ("mg_proposer", "mg_scope_public"),
    (),
])
def test_an_ordinary_consumer_passes_both(db, login, groups):
    """Also with a membership that gives nothing: a group of the operator's own, without attributes or grants."""
    role = login("plain", *groups)
    assert vet(db, "plain") == (False, None) and public_only(db, role) is True
    team = login("team")
    db.run("admin", sql.SQL("GRANT {} TO {}").format(sql.Identifier(team), sql.Identifier(role)))
    assert vet(db, "plain") == (False, None) and public_only(db, role) is True


def test_a_consumer_with_two_scopes_is_served_and_is_not_public_only(notes):
    """The one place where the two differ, on purpose: reading a reserved scope does not make a role more than a
    consumer, it only keeps its proposals from being approved by the policy alone."""
    db = notes
    assert vet(db, "gate_alice") == (False, None) and vet(db, "gate_bob") == (False, None)
    assert public_only(db, db.role("gate_alice")) is False and public_only(db, db.role("gate_bob")) is True
    gate = Gate(db, {"alice": "gate_alice"})
    assert gate.call("alice", "fetch", {"path": "Finance/budget.md"})["note"]["scope"] == "finance"
    assert gate.call("alice", "propose", {"text": "x", "target_path": "Projects/plan.md"})["decision"] == "pending"


@pytest.mark.parametrize("group", ["mg_reader", "mg_proposer"])
def test_both_fail_closed_when_a_group_of_the_consumers_is_missing(db, probe, caplog, group):
    """Without the two groups there is nothing to compare a role with: nobody is served, nothing is approved by the
    policy. A rename is how a group goes missing without dropping what depends on it."""
    role, run, gate = probe
    renamed = sql.Identifier(f"{group}_renamed_for_a_test")
    db.run("admin", sql.SQL("ALTER ROLE {} RENAME TO {}").format(sql.Identifier(group), renamed))
    try:
        assert vet(db, "probe") == (True, "mg_reader or mg_proposer is missing")
        assert public_only(db, role) is False
        with caplog.at_level(logging.ERROR, logger="memory_gate"):
            assert gate.error("probe", "recent") == MISCONFIGURED
        assert "mg_reader or mg_proposer is missing" in caplog.text
    finally:
        db.run("admin", sql.SQL("ALTER ROLE {} RENAME TO {}").format(renamed, sql.Identifier(group)))
    assert vet(db, "probe") == (False, None) and public_only(db, role) is True
    assert gate.call("probe", "recent")["notes"] == []


def test_the_question_is_one_statement_that_a_consumer_may_run_and_answers_in_one_row(db):
    """It runs on every call of the server, as the consumer: no privilege needed beyond reading the catalog, and
    one row for every login, the ones that hold nothing included."""
    for who in ("gate_alice", "gate_bob", "gate_carol", "gate_nobody", "proposer", "bob"):
        assert vet(db, who) == (False, None), who
    for who, why in (("approver", "member of mg_approver"), ("writer", "member of mg_writer"),
                     ("sync", "member of mg_sync")):
        assert vet(db, who) == (True, why)
    if admin_is_superuser(db):
        assert vet(db, "admin") == (True, "superuser")
    assert _VET.count(";") == 0


# ---------------------------------------------------------------------------- the written list and the schema

# One row of the list as both texts write it: ('view' or 'function', name, argument types, privilege).
ALLOWED_ROW = re.compile(r"\('(view|function)', '([a-z_]+)', '([a-z, ]*)', '([A-Z]+)'\)")
GRANTED = """
    SELECT CASE c.relkind WHEN 'v' THEN 'view' ELSE 'relation of kind ' || c.relkind::text END, c.relname::text, '',
           a.privilege_type, a.is_grantable
      FROM pg_catalog.pg_class c, pg_catalog.aclexplode(c.relacl) a
     WHERE c.relnamespace = 'mg'::regnamespace AND a.grantee = ANY (%(groups)s::oid[])
    UNION ALL
    SELECT 'column of ' || c.relname, t.attname::text, '', a.privilege_type, a.is_grantable
      FROM pg_catalog.pg_class c, pg_catalog.pg_attribute t, pg_catalog.aclexplode(t.attacl) a
     WHERE c.relnamespace = 'mg'::regnamespace AND t.attrelid = c.oid AND a.grantee = ANY (%(groups)s::oid[])
    UNION ALL
    SELECT 'function', f.proname::text, pg_catalog.oidvectortypes(f.proargtypes), a.privilege_type, a.is_grantable
      FROM pg_catalog.pg_proc f, pg_catalog.aclexplode(f.proacl) a
     WHERE f.pronamespace = 'mg'::regnamespace AND a.grantee = ANY (%(groups)s::oid[])
    UNION ALL
    SELECT 'schema', n.nspname::text, '', a.privilege_type, a.is_grantable
      FROM pg_catalog.pg_namespace n, pg_catalog.aclexplode(n.nspacl) a
     WHERE n.nspname = 'mg' AND a.grantee = ANY (%(groups)s::oid[])
"""


def test_the_written_list_is_what_a_fresh_schema_grants_to_the_two_groups(db):
    """What a consumer may hold in schema mg is written out in both texts, and the catalog is not asked: so the
    list is compared here, with the grants of a database the schema files were just applied to. A grant added to
    the schema, or taken out of it, without the same change in both lists fails this test, and so does a change
    of one list alone. USAGE on the schema is the one thing both groups hold that is not in the list (without it
    a role reaches nothing in the schema; the rule names what goes beyond it, CREATE and the right to pass USAGE
    on)."""
    groups = [oid for (oid,) in db.run(
        "admin", "SELECT oid::integer FROM pg_roles WHERE rolname IN ('mg_reader', 'mg_proposer')")]
    assert len(groups) == 2
    granted = db.run("admin", GRANTED, {"groups": groups})
    assert not [row for row in granted if row[4]], "a group of the consumers holds a grant option"
    in_schema = sorted({row[:4] for row in granted if row[0] != "schema"})
    assert {row[:4] for row in granted if row[0] == "schema"} == {("schema", "mg", "", "USAGE")}
    in_server = sorted(ALLOWED_ROW.findall(_VET))
    in_database = sorted(ALLOWED_ROW.findall(db.one(
        "admin", "SELECT prosrc FROM pg_proc WHERE oid = 'mg.public_only(text)'::regprocedure")))
    assert len(in_schema) == 6, in_schema
    assert in_server == in_schema, "the list in memory_gate/db.py is not what the schema grants"
    assert in_database == in_schema, "the list in mg.public_only is not what the schema grants"


def test_no_privilege_of_the_schema_outside_the_list_is_let_through(db, probe):
    """The other half, by trying: every privilege on every table, view, sequence and function of the schema that
    is not in the list, granted to the consumer one at a time, is refused by both texts. An entry too many in a
    list shows here as a grant that changes nothing."""
    role, run, gate = probe
    allowed = set(ALLOWED_ROW.findall(_VET))
    maintain = db.one("admin", "SELECT current_setting('server_version_num')::integer") >= 170000
    relations = db.run("admin", "SELECT relname::text, relkind::text FROM pg_class WHERE relnamespace = "
                                "'mg'::regnamespace AND relkind IN ('r', 'p', 'v', 'm', 'f', 'S') ORDER BY 1")
    functions = db.run("admin", "SELECT oid::regprocedure::text, proname::text, oidvectortypes(proargtypes) "
                                "FROM pg_proc WHERE pronamespace = 'mg'::regnamespace AND prokind <> 'a' ORDER BY 1")
    grants: list[tuple[str, str]] = []
    for name, kind in relations:
        what = sql.Identifier("mg", name).as_string(db.admin)
        if kind == "S":
            privileges = ["USAGE", "SELECT", "UPDATE"]
        else:
            privileges = (["SELECT", "INSERT", "UPDATE", "DELETE", "TRUNCATE", "REFERENCES", "TRIGGER"]
                          + (["MAINTAIN"] if maintain else []))
        for privilege in privileges:
            if (("view" if kind == "v" else kind), name, "", privilege) not in allowed:
                grants.append((f"GRANT {privilege} ON {'SEQUENCE' if kind == 'S' else 'TABLE'} {what} TO {{r}}",
                               f"REVOKE {privilege} ON {'SEQUENCE' if kind == 'S' else 'TABLE'} {what} FROM {{r}}"))
    for signature, name, arguments in functions:
        if ("function", name, arguments, "EXECUTE") not in allowed:
            grants.append((f"GRANT EXECUTE ON FUNCTION {signature} TO {{r}}",
                           f"REVOKE EXECUTE ON FUNCTION {signature} FROM {{r}}"))
    assert len(grants) > 100 and len(allowed) == 6
    let_through = []
    for grant, revoke in grants:
        run([grant])
        if vet(db, "probe") != (True, BEYOND) or public_only(db, role) is not False:
            let_through.append(grant)
        run([revoke])
    assert let_through == []
    assert vet(db, "probe") == (False, None) and public_only(db, role) is True


def test_a_role_cannot_talk_the_server_out_of_the_question_through_its_own_search_path(db, probe):
    """The question uses functions of pg_catalog without naming the schema. A consumer that holds its DSN and owns
    a schema could put a starts_with() of its own first in its path (ALTER ROLE ... SET search_path, which a role
    may do to itself): asked through that path, the question no longer saw the predefined role. The server names
    the path of every connection itself, and an option of the connection outranks a setting of the role."""
    role, run, gate = probe
    run(["GRANT pg_read_server_files TO {r}", "CREATE SCHEMA mg_test_own AUTHORIZATION {r}"])
    try:
        db.run("probe", "CREATE FUNCTION mg_test_own.starts_with(text, text) RETURNS boolean LANGUAGE sql "
                        "AS 'SELECT false'")
        db.run("probe", sql.SQL("ALTER ROLE {} SET search_path = mg_test_own, pg_catalog").format(sql.Identifier(role)))
        assert gate.error("probe", "recent") == MISCONFIGURED
        assert gate.error("probe", "propose", {"text": "x", "target_path": "Projects/plan.md"}) == MISCONFIGURED
    finally:
        run(["ALTER ROLE {r} RESET search_path", "DROP SCHEMA mg_test_own CASCADE"])
