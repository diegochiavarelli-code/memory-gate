"""schema/004_pending.sql: mg.pending_summary() gives a notifier counts and timestamps of the approval queue, and
mg_notifier holds nothing else in schema mg."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

import pytest
from psycopg2 import sql

SUMMARY = "mg.pending_summary(integer)"
OLD = datetime(2026, 3, 2, 9, 15, 42, tzinfo=UTC)


def propose(db, who="proposer", body="Add a line about tomatoes.", target="Projects/roadmap.md", source=None):
    return db.one(who, "SELECT mg.propose(%s, %s, %s)", (body, target, source))


def backdated(db, consumer: str, created_at: datetime, target="Projects/roadmap.md") -> int:
    """A pending proposal with a chosen age and consumer, inserted by the owner (mg.propose always says now)."""
    return db.one("admin", "INSERT INTO mg.proposals (consumer, body, target_path, created_at) "
                           "VALUES (%s, 'old text', %s, %s) RETURNING id", (consumer, target, created_at))


def summary(db, who="notifier", minutes=None):
    if minutes is None:
        return db.run(who, "SELECT consumer, pending, oldest FROM mg.pending_summary()")
    return db.run(who, "SELECT consumer, pending, oldest FROM mg.pending_summary(%s)", (minutes,))


def test_a_notifier_gets_one_row_per_consumer_with_count_and_oldest_time(db, notifier):
    assert summary(db) == []
    first = propose(db)
    propose(db, target="Projects/ideas.md")
    propose(db, who="proposer2")
    created = db.one("admin", "SELECT created_at FROM mg.proposals WHERE id = %s", (first,))
    rows = {consumer: (count, oldest) for consumer, count, oldest in summary(db)}
    assert set(rows) == {db.role("proposer"), db.role("proposer2")}
    assert rows[db.role("proposer")] == (2, created) and rows[db.role("proposer2")][0] == 1
    assert [r[0] for r in summary(db)] == sorted(rows)  # a stable order, by consumer


def test_the_rows_come_in_the_byte_order_of_the_names_whatever_the_locale(db, notifier, login):
    """'_' sorts before a letter as a byte and is skipped by a language's collation: 'mgt_a_z...' comes before
    'mgt_ab...' in byte order and after it in en_US, whatever follows."""
    first, second = login("a_z", "mg_proposer"), login("ab", "mg_proposer")
    for who in ("ab", "a_z", "proposer"):
        propose(db, who=who)
    names = [row[0] for row in summary(db)]
    assert names == sorted(names) and names.index(first) < names.index(second)
    assert db.run("admin", "SELECT x FROM (VALUES (%s), (%s)) v(x) ORDER BY x COLLATE \"C\"", (first, second)) == [
        (first,), (second,)]


def test_only_pending_proposals_are_counted(db, notifier):
    db.run("admin", "INSERT INTO mg.policy_rules VALUES ('Journal/log/', 'auto_approve')")
    approved, rejected, waiting = propose(db), propose(db), propose(db)
    # Decided by the policy, because this proposer reads no reserved scope: it never waits for a person.
    propose(db, target="Journal/log/today.md")
    db.one("approver", "SELECT mg.decide(%s, 'approved', 1)", (approved,))
    db.one("approver", "SELECT mg.decide(%s, 'rejected', 1)", (rejected,))
    assert [(c, n) for c, n, _ in summary(db)] == [(db.role("proposer"), 1)]
    # The same number the approver sees in its queue.
    assert db.one("approver", "SELECT count(*) FROM mg.approval_queue") == 1
    db.one("approver", "SELECT mg.decide(%s, 'approved', 1)", (waiting,))
    assert summary(db) == []


def test_older_than_counts_only_proposals_pending_for_at_least_that_long(db, notifier):
    now = db.one("admin", "SELECT now()")
    backdated(db, "old_consumer", OLD)
    backdated(db, "old_consumer", now - timedelta(hours=2))
    backdated(db, "mixed", now - timedelta(minutes=90))
    backdated(db, "mixed", now - timedelta(minutes=5))
    propose(db)
    fresh = db.role("proposer")
    assert {(c, n) for c, n, _ in summary(db)} == {("old_consumer", 2), ("mixed", 2), (fresh, 1)}
    assert {(c, n) for c, n, _ in summary(db, minutes=60)} == {("old_consumer", 2), ("mixed", 1)}
    assert {(c, n) for c, n, _ in summary(db, minutes=100)} == {("old_consumer", 2)}
    assert summary(db, minutes=119) == [("old_consumer", 2, OLD)]  # the oldest among those counted
    assert summary(db, minutes=2**31 - 1) == []
    # NULL, zero and a negative number all mean "every pending proposal".
    for minutes in (0, -5):
        assert summary(db, minutes=minutes) == summary(db)
    assert db.run("notifier", "SELECT consumer, pending, oldest FROM mg.pending_summary(NULL)") == summary(db)


def test_the_function_returns_counts_and_timestamps_only(db, notifier):
    shape = db.one("admin", "SELECT pg_get_function_result(%s::regprocedure)", (SUMMARY,))
    assert shape == "TABLE(consumer text, pending bigint, oldest timestamp with time zone)"
    pid = propose(db, body="zebra-body-marker\x1b[2K\u202e", target="Projects/zebra-path-marker\u202e.md",
                  source="zebra-source-marker")
    created = db.one("admin", "SELECT created_at FROM mg.proposals WHERE id = %s", (pid,))
    # Exactly this row: the consumer's role name, a count and a time. Nothing of the proposal can be in it.
    assert db.run("notifier", "SELECT * FROM mg.pending_summary()") == [(db.role("proposer"), 1, created)]


def test_the_function_is_a_pinned_security_definer_owned_by_the_schema_owner(db):
    definer, config, volatility, owner, schema_owner = db.one("admin", """
        SELECT p.prosecdef, p.proconfig, p.provolatile::text, p.proowner, n.nspowner
          FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace
         WHERE p.oid = %s::regprocedure""", (SUMMARY,))
    assert definer is True and config == ["search_path=pg_catalog, mg, pg_temp"]
    assert volatility == "s" and owner == schema_owner  # STABLE: it can run in a read-only transaction


def test_a_notifier_can_do_nothing_else_in_mg(db, notifier, raises_pg):
    """Asked of the catalog for everything in the schema, then tried for the things that matter most."""
    role = notifier
    held = db.run("admin", """
        SELECT 'schema ' || p FROM unnest(ARRAY['USAGE', 'CREATE']) p
         WHERE has_schema_privilege(%(r)s, 'mg', p)
        UNION ALL
        SELECT p || ' on ' || c.oid::regclass::text
          FROM pg_class c, unnest(ARRAY['SELECT','INSERT','UPDATE','DELETE','TRUNCATE','REFERENCES','TRIGGER']) p
         WHERE c.relnamespace = 'mg'::regnamespace AND c.relkind IN ('r', 'p', 'v', 'm', 'f')
           AND (has_table_privilege(%(r)s, c.oid, p)
                OR (p IN ('SELECT', 'INSERT', 'UPDATE', 'REFERENCES') AND has_any_column_privilege(%(r)s, c.oid, p)))
        UNION ALL
        SELECT p || ' on sequence ' || c.oid::regclass::text
          FROM pg_class c, unnest(ARRAY['USAGE', 'SELECT', 'UPDATE']) p
         WHERE c.relnamespace = 'mg'::regnamespace AND c.relkind = 'S' AND has_sequence_privilege(%(r)s, c.oid, p)
        UNION ALL
        SELECT 'EXECUTE on ' || f.oid::regprocedure::text FROM pg_proc f
         WHERE f.pronamespace = 'mg'::regnamespace AND has_function_privilege(%(r)s, f.oid, 'EXECUTE')
    """, {"r": role})
    assert sorted(r[0] for r in held) == [f"EXECUTE on {SUMMARY}", "schema USAGE"]

    pid = propose(db)
    relations = [r[0] for r in db.run("admin", "SELECT relname FROM pg_class WHERE relnamespace = 'mg'::regnamespace "
                                               "AND relkind IN ('r', 'v')")]
    assert {"proposals", "outcomes", "outcome_history", "approval_queue", "notes", "settings"} <= set(relations)
    for relation in relations:
        with raises_pg("42501"):
            db.run("notifier", sql.SQL("SELECT 1 FROM mg.{} LIMIT 1").format(sql.Identifier(relation)))
    for call, params in (("SELECT mg.decide(%s, 'approved', 1)", (pid,)), ("SELECT mg.claim(%s, 2)", (pid,)),
                         ("SELECT mg.propose('text', 'Projects/x.md')", None),
                         ("SELECT * FROM mg.my_proposals()", None),
                         ("SELECT * FROM mg.search('tomato')", None), ("SELECT mg.can_read('public')", None),
                         ("SELECT mg.category('Projects/x.md')", None)):
        with raises_pg("42501"):
            db.run("notifier", call, params)
    assert db.one("admin", "SELECT decision FROM mg.outcomes WHERE proposal_id = %s", (pid,)) == "pending"


@pytest.mark.parametrize("who", ["alice", "bob", "proposer", "gate_alice", "sync", "writer", "gate_nobody"])
def test_a_consumer_the_sync_and_the_writer_cannot_call_it(db, raises_pg, who):
    propose(db)
    for query in ("SELECT * FROM mg.pending_summary()", "SELECT * FROM mg.pending_summary(0)"):
        with raises_pg("42501"):
            db.run(who, query)
    assert db.one("admin", "SELECT has_function_privilege(%s, %s, 'EXECUTE')", (db.role(who), SUMMARY)) is False


def test_public_cannot_call_it_and_the_approver_can(db):
    assert db.one("admin", "SELECT has_function_privilege('public', %s, 'EXECUTE')", (SUMMARY,)) is False
    grantees = [r[0] for r in db.run("admin", """
        SELECT CASE WHEN a.grantee = 0 THEN 'PUBLIC' ELSE pg_get_userbyid(a.grantee) END
          FROM pg_proc p, aclexplode(p.proacl) a
         WHERE p.oid = %s::regprocedure AND a.privilege_type = 'EXECUTE' AND a.grantee <> p.proowner""", (SUMMARY,))]
    assert sorted(grantees) == ["mg_approver", "mg_notifier"]
    propose(db)
    # An approver's login works too: a deployment without a notifier role runs the job with it.
    assert [(c, n) for c, n, _ in summary(db, who="approver")] == [(db.role("proposer"), 1)]


def test_the_group_is_nologin_and_a_manual_change_is_undone_by_reapplying_the_schema(db):
    flags = "rolcanlogin OR rolsuper OR rolcreatedb OR rolcreaterole OR rolreplication OR rolbypassrls"
    assert db.one("admin", f"SELECT {flags} FROM pg_roles WHERE rolname = 'mg_notifier'") is False
    checks = (("SELECT has_table_privilege('mg_notifier', 'mg.proposals', 'SELECT')", False),
              ("SELECT has_column_privilege('mg_notifier', 'mg.notes', 'content', 'SELECT')", False),
              ("SELECT has_function_privilege('mg_notifier', 'mg.decide(bigint,text,integer)', 'EXECUTE')", False),
              ("SELECT has_sequence_privilege('mg_notifier', 'mg.proposals_id_seq', 'USAGE')", False),
              (f"SELECT has_function_privilege('mg_reader', '{SUMMARY}', 'EXECUTE')", False),
              (f"SELECT has_function_privilege('mg_approver', '{SUMMARY}', 'EXECUTE')", True),
              (f"SELECT has_function_privilege('mg_notifier', '{SUMMARY}', 'EXECUTE')", True),
              ("SELECT has_schema_privilege('mg_notifier', 'mg', 'USAGE')", True),
              ("SELECT has_schema_privilege('mg_notifier', 'mg', 'CREATE')", False),
              (f"SELECT {flags} FROM pg_roles WHERE rolname = 'mg_notifier'", False))
    try:
        for statement in ("GRANT SELECT ON mg.proposals TO mg_notifier",
                          "GRANT SELECT (content) ON mg.notes TO mg_notifier",
                          "GRANT EXECUTE ON FUNCTION mg.decide(bigint, text, integer) TO mg_notifier",
                          "GRANT USAGE ON SEQUENCE mg.proposals_id_seq TO mg_notifier",
                          "GRANT CREATE ON SCHEMA mg TO mg_notifier",
                          f"GRANT EXECUTE ON FUNCTION {SUMMARY} TO mg_reader, PUBLIC",
                          f"REVOKE EXECUTE ON FUNCTION {SUMMARY} FROM mg_approver",
                          "ALTER ROLE mg_notifier LOGIN"):
            db.run("admin", statement)
        assert db.one("admin", checks[0][0]) is True and db.one("admin", checks[-1][0]) is True
    finally:
        db.apply_schema()  # roles are cluster-wide: the undo matters beyond this database
    for query, expected in checks:
        assert db.one("admin", query) is expected, query
    assert db.one("admin", "SELECT has_function_privilege('public', %s, 'EXECUTE')", (SUMMARY,)) is False
