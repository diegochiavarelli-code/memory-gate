"""Scoped reads: mg.readable_notes, mg.search, mg.can_read, scopes and derived note columns."""

from __future__ import annotations

import hashlib
import secrets

import psycopg2
import pytest
from psycopg2 import sql

INSUFFICIENT_PRIVILEGE = "42501"


def paths(db, who, query="SELECT path FROM mg.readable_notes ORDER BY path"):
    return [r[0] for r in db.run(who, query)]


def search_paths(db, who, text):
    return [r[0] for r in db.run(who, "SELECT path FROM mg.search(%s) ORDER BY path", (text,))]


def test_alice_with_finance_scope_sees_finance_notes(notes):
    assert paths(notes, "alice") == ["Finance/budget.md", "Projects/ideas.md", "Projects/roadmap.md"]


def test_bob_with_only_public_scope_does_not_see_finance_notes(notes):
    assert paths(notes, "bob") == ["Projects/ideas.md", "Projects/roadmap.md"]
    assert notes.one("bob", "SELECT count(*) FROM mg.readable_notes WHERE scope <> 'public'") == 0


def test_search_respects_scopes(notes):
    assert search_paths(notes, "alice", "tomato") == [
        "Finance/budget.md",
        "Projects/ideas.md",
        "Projects/roadmap.md",
    ]
    assert search_paths(notes, "bob", "tomato") == ["Projects/ideas.md", "Projects/roadmap.md"]
    assert search_paths(notes, "bob", "budget seeds") == []
    assert search_paths(notes, "carol", "tomato") == []


def test_search_returns_snippet_rank_and_respects_max_results(notes):
    rows = notes.run("alice", "SELECT path, scope, title, snippet, rank FROM mg.search(%s, %s)", ("tomato", 2))
    assert len(rows) == 2
    for path, scope, title, snippet, rank in rows:
        assert path and scope and title
        assert "<b>" in snippet
        assert rank > 0


def test_role_without_scopes_sees_nothing(notes):
    assert paths(notes, "carol") == []
    assert notes.one("carol", "SELECT count(*) FROM mg.readable_notes") == 0


@pytest.mark.parametrize("who", ["alice", "bob", "carol"])
def test_readers_cannot_select_notes_table_directly(notes, who, raises_pg):
    with raises_pg(INSUFFICIENT_PRIVILEGE):
        notes.run(who, "SELECT path FROM mg.notes")


@pytest.mark.parametrize(
    "query",
    [
        "INSERT INTO mg.notes (path, content) VALUES ('Projects/x.md', 'x')",
        "UPDATE mg.notes SET content = 'x'",
        "DELETE FROM mg.notes",
        "SELECT * FROM mg.settings",
        "SELECT * FROM mg.scopes",
        "SELECT * FROM mg.proposals",
        "SELECT * FROM mg.policy_rules",
        "SELECT * FROM mg.approval_queue",
        "SELECT * FROM mg.write_queue",
        "SELECT mg.scope_add('extra')",
        "SELECT mg.propose('x', 'Projects/x.md')",
    ],
)
def test_readers_cannot_write_or_reach_other_objects(notes, query, raises_pg):
    with raises_pg(INSUFFICIENT_PRIVILEGE):
        notes.run("alice", query)


def test_note_moved_to_another_scope_disappears_for_bob(notes):
    assert "Projects/ideas.md" in paths(notes, "bob")
    notes.run("admin", "UPDATE mg.notes SET scope = 'finance' WHERE path = 'Projects/ideas.md'")
    assert "Projects/ideas.md" not in paths(notes, "bob")
    assert search_paths(notes, "bob", "dryer") == []
    assert "Projects/ideas.md" in paths(notes, "alice")


def test_view_filters_on_connecting_role_not_view_owner(notes):
    """The view is owned by a superuser, who is a member of every scope role: the filter must still follow
    the connecting role. Inside a SECURITY DEFINER function current_user is the owner, so a filter on
    current_user would leak there; the session_user filter does not."""
    owner = notes.one("admin", "SELECT pg_get_userbyid(relowner) FROM pg_class WHERE oid = 'mg.readable_notes'::regclass")
    assert notes.one("admin", "SELECT rolsuper FROM pg_roles WHERE rolname = %s", (owner,))
    assert notes.one("bob", "SELECT count(*) FROM mg.readable_notes") == 2

    bob = notes.role("bob")
    notes.run(
        "admin",
        """
        CREATE FUNCTION public.definer_view_count() RETURNS bigint
        LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog AS
        $$ SELECT count(*) FROM mg.readable_notes $$;
        CREATE FUNCTION public.definer_current_user_count() RETURNS bigint
        LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog AS
        $$ SELECT count(*) FROM mg.notes n
            WHERE pg_has_role(current_user, 'mg_scope_' || n.scope, 'MEMBER') $$;
        """,
    )
    for fn in ("definer_view_count", "definer_current_user_count"):
        notes.run(
            "admin",
            sql.SQL("GRANT EXECUTE ON FUNCTION {}() TO {}").format(
                sql.Identifier("public", fn), sql.Identifier(bob)
            ),
        )
    # Through the view, even when called from owner-privileged code, bob still sees only his two notes.
    assert notes.one("bob", "SELECT public.definer_view_count()") == 2
    # The same filter written with current_user would have shown him the whole vault.
    assert notes.one("bob", "SELECT public.definer_current_user_count()") == 4


def test_set_role_cannot_widen_visibility(notes):
    notes.run("bob", "SET ROLE mg_reader")
    try:
        assert notes.one("bob", "SELECT count(*) FROM mg.readable_notes") == 2
    finally:
        notes.run("bob", "RESET ROLE")
    with pytest.raises(psycopg2.Error):
        notes.run("bob", "SET ROLE mg_scope_finance")


def test_unregistered_scope_cannot_be_assigned_to_note(db, raises_pg):
    with raises_pg("23503"):
        db.add_note("Projects/x.md", "x", scope="unknown")
    db.add_note("Projects/y.md", "y")
    with raises_pg("23503"):
        db.run("sync", "UPDATE mg.notes SET scope = 'unknown' WHERE path = 'Projects/y.md'")


@pytest.mark.parametrize("scope", ["unknown", "finance; drop table mg.notes", "", "UPPER", None])
def test_can_read_unknown_scope_is_false_without_error(db, scope):
    assert db.one("alice", "SELECT mg.can_read(%s)", (scope,)) is False


def test_can_read_reflects_memberships(db):
    assert db.one("alice", "SELECT mg.can_read('finance')") is True
    assert db.one("bob", "SELECT mg.can_read('finance')") is False
    assert db.one("bob", "SELECT mg.can_read('public')") is True


def test_scope_add_creates_marker_role_and_rejects_bad_names(db, raises_pg):
    db.run("admin", "SELECT mg.scope_add('journal', NULL)")  # re-adding keeps the description
    assert db.one("admin", "SELECT description FROM mg.scopes WHERE name = 'journal'") == "test scope journal"
    role = db.one("admin", "SELECT rolcanlogin FROM pg_roles WHERE rolname = 'mg_scope_journal'")
    assert role is False
    for bad in ["Bad", "1abc", "a-b", "a" * 32, "x; drop role mg_reader"]:
        with raises_pg("22023"):
            db.run("admin", "SELECT mg.scope_add(%s)", (bad,))


MARKER_ONLY = "NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS"
NOT_A_MARKER = "0P000"  # invalid_role_specification


@pytest.mark.parametrize("attribute", ["LOGIN", "SUPERUSER", "CREATEDB", "CREATEROLE", "REPLICATION", "BYPASSRLS"])
def test_scope_add_refuses_an_existing_marker_role_that_is_more_than_a_marker(db, raises_pg, attribute):
    """A role named mg_scope_<name> that was there before the scope is not created again, so nothing made it a
    marker: one that can log in, or has an attribute, is refused instead of becoming the key to a scope."""
    if not db.one("admin", "SELECT rolsuper FROM pg_roles WHERE rolname = session_user"):
        pytest.skip("the test administrator is not a superuser")
    name = f"odd{secrets.token_hex(3)}"
    role = sql.Identifier(f"mg_scope_{name}")
    db.run("admin", sql.SQL("CREATE ROLE {} " + attribute).format(role))
    try:
        with raises_pg(NOT_A_MARKER) as info:
            db.run("admin", "SELECT mg.scope_add(%s, 'An odd one.')", (name,))
        assert f"mg_scope_{name}" in info.value.diag.message_primary
        assert "not a plain marker role" in info.value.diag.message_primary
        assert f"ALTER ROLE mg_scope_{name} {MARKER_ONLY}" in info.value.diag.message_hint
        assert db.one("admin", "SELECT count(*) FROM mg.scopes WHERE name = %s", (name,)) == 0  # nothing registered
        # Once it is a plain role it is accepted as the marker, as any role that was there before is.
        db.run("admin", sql.SQL("ALTER ROLE {} " + MARKER_ONLY).format(role))
        db.run("admin", "SELECT mg.scope_add(%s, 'An odd one.')", (name,))
        assert db.one("admin", "SELECT description FROM mg.scopes WHERE name = %s", (name,)) == "An odd one."
        db.run("admin", "SELECT mg.scope_add(%s)", (name,))  # and again, like the schema does for `public`
    finally:
        db.run("admin", "DELETE FROM mg.scopes WHERE name = %s", (name,))
        db.run("admin", sql.SQL("DROP ROLE {}").format(role))


def test_the_schema_is_not_applied_over_a_public_marker_role_that_can_log_in(db, raises_pg):
    """schema/001_core.sql registers `public` on every run: an ordinary marker role passes, as it always did, and
    one that was changed by hand stops the file instead of being used."""
    db.apply_schema()  # the marker role exists since the first run: the ordinary case
    db.run("admin", "ALTER ROLE mg_scope_public LOGIN")
    try:
        with raises_pg(NOT_A_MARKER):
            db.apply_schema()
    finally:
        db.run("admin", "ROLLBACK")  # the file's own BEGIN left the session in a failed transaction
        db.run("admin", "ALTER ROLE mg_scope_public NOLOGIN")
    db.apply_schema()
    assert db.one("bob", "SELECT mg.can_read('public')") is True


def test_content_hash_and_tsv_are_computed_by_trigger(db):
    content = "Plain text with accents: caffé and more."
    db.run(
        "admin",
        "INSERT INTO mg.notes (path, content, content_hash, tsv) VALUES (%s, %s, 'bogus', 'bogus')",
        ("Projects/hash.md", content),
    )
    expected = hashlib.sha256(content.encode("utf-8")).hexdigest()
    assert db.one("admin", "SELECT content_hash FROM mg.notes WHERE path = 'Projects/hash.md'") == expected
    assert db.one("admin", "SELECT tsv @@ to_tsquery('simple', 'accents') FROM mg.notes WHERE path = 'Projects/hash.md'")
    db.run("admin", "UPDATE mg.notes SET content = 'changed' WHERE path = 'Projects/hash.md'")
    assert db.one("admin", "SELECT content_hash FROM mg.notes WHERE path = 'Projects/hash.md'") == (
        hashlib.sha256(b"changed").hexdigest()
    )


def test_reapplying_schema_keeps_settings_scopes_and_data(notes):
    notes.run("admin", "UPDATE mg.settings SET value = '5' WHERE key = 'daily_proposal_cap'")
    notes.run("admin", "ALTER ROLE mg_reader LOGIN")  # drift that re-applying must undo
    notes.apply_schema()
    assert notes.one("admin", "SELECT value FROM mg.settings WHERE key = 'daily_proposal_cap'") == "5"
    assert notes.one("admin", "SELECT count(*) FROM mg.notes") == 4
    assert notes.one("admin", "SELECT count(*) FROM mg.scopes") == 3
    assert notes.one("admin", "SELECT rolcanlogin FROM pg_roles WHERE rolname = 'mg_reader'") is False
    assert paths(notes, "bob") == ["Projects/ideas.md", "Projects/roadmap.md"]


PUBLIC_PRIVILEGES = """
    SELECT 'function ' || p.oid::regprocedure::text
      FROM pg_proc p, aclexplode(coalesce(p.proacl, acldefault('f', p.proowner))) a
     WHERE p.pronamespace = 'mg'::regnamespace AND a.grantee = 0
    UNION ALL
    SELECT 'relation ' || c.oid::regclass::text
      FROM pg_class c, aclexplode(coalesce(c.relacl, acldefault(CASE WHEN c.relkind = 'S' THEN 's' ELSE 'r' END::"char",
                                                                c.relowner))) a
     WHERE c.relnamespace = 'mg'::regnamespace AND a.grantee = 0
    UNION ALL
    SELECT 'schema mg'
      FROM pg_namespace n, aclexplode(coalesce(n.nspacl, acldefault('n', n.nspowner))) a
     WHERE n.nspname = 'mg' AND a.grantee = 0
"""


def test_public_has_no_privileges_on_schema_objects(db):
    """Catches any function, table, view or sequence in mg that a future change forgets to revoke."""
    assert db.run("admin", PUBLIC_PRIVILEGES) == []


def test_public_privilege_check_catches_a_forgotten_function(db):
    """PostgreSQL grants EXECUTE to PUBLIC on every new function, and per-schema default privileges cannot take
    that away. A function created without an explicit REVOKE must therefore show up in the check above."""
    db.run("admin", "CREATE FUNCTION mg.forgotten() RETURNS integer LANGUAGE sql AS 'SELECT 1'")
    db.run("admin", "CREATE TABLE mg.forgotten_table (x integer)")
    db.run("admin", "GRANT SELECT ON mg.forgotten_table TO PUBLIC")
    assert sorted(r[0] for r in db.run("admin", PUBLIC_PRIVILEGES)) == [
        "function mg.forgotten()",
        "relation mg.forgotten_table",
    ]
    assert db.one("admin", "SELECT has_function_privilege(%s, 'mg.forgotten()', 'EXECUTE')", (db.role("carol"),))


def test_every_function_pins_search_path(db):
    rows = db.run(
        "admin",
        """
        SELECT p.oid::regprocedure::text
          FROM pg_proc p
         WHERE p.pronamespace = 'mg'::regnamespace
           AND NOT EXISTS (SELECT 1 FROM unnest(coalesce(p.proconfig, '{}')) c
                            WHERE c = 'search_path=pg_catalog, mg, pg_temp')
        """,
    )
    assert rows == []


def test_security_barrier_stops_leaky_functions(notes):
    """A reader may create functions in pg_temp. With security_barrier the planner cannot run such a cheap,
    leaky predicate on rows before mg.can_read has filtered them."""
    notes.run(
        "bob",
        """
        CREATE FUNCTION pg_temp.leak(t text) RETURNS boolean LANGUAGE plpgsql COST 0.0000001 AS
        $$ BEGIN RAISE NOTICE 'seen: %', t; RETURN true; END $$
        """,
    )
    conn = notes.conn("bob")
    del conn.notices[:]
    rows = notes.run("bob", "SELECT path FROM mg.readable_notes WHERE pg_temp.leak(content)")
    assert sorted(r[0] for r in rows) == ["Projects/ideas.md", "Projects/roadmap.md"]
    leaked = "".join(conn.notices)
    assert "Budget" not in leaked and "journal" not in leaked
    assert "Roadmap" in leaked  # the function did run, on visible rows only
