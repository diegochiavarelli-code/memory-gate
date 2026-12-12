"""memory-gate-verify against the test cluster: it passes on the documented setup, and each kind of breakage makes
it fail with a line that names the problem. Every breakage is undone afterwards (roles and memberships are
cluster-wide, so the undo matters beyond the test database), and the verifier is run again to prove the undo.
"""

from __future__ import annotations

import json
import secrets
import unicodedata
from contextlib import contextmanager
from dataclasses import replace
from datetime import timedelta
from pathlib import Path

import psycopg2
import pytest
from psycopg2 import sql
from psycopg2.extensions import make_dsn

from memory_gate import verify

# The logical test roles of tests/db/conftest.py, as an operator would describe them.
CONSUMERS = {
    "alice": ("alice", ["public", "finance"], False),
    "bob": ("bob", ["public"], False),
    "carol": ("carol", [], False),
    "gate_alice": ("gate_alice", ["public", "finance"], True),
    "gate_bob": ("gate_bob", ["public"], True),
    "gate_carol": ("gate_carol", ["public"], False),
}
PROBED = ("alice", "bob", "carol", "gate_alice", "gate_bob")


# Without a DSN in every run of this file: named in the expected file and never probed.
NOT_PROBED = "WARN probes gate_carol: MG_CONSUMER_GATE_CAROL_DSN is not set: no live probe was run as this consumer"


def expected_toml(db, auto_approve: list[str] | None = None) -> str:
    lines = []
    if auto_approve is not None:  # a top-level key: before the first [table]. JSON strings are TOML strings.
        lines += ["auto_approve = [" + ", ".join(json.dumps(a) for a in auto_approve) + "]", ""]
    lines += ["[roles]", f'sync = "{db.role("sync")}"', f'approver = ["{db.role("approver")}"]',
              f'writer = ["{db.role("writer")}", "{db.role("writer2")}"]', ""]
    for name, (who, scopes, propose) in CONSUMERS.items():
        lines += [f"[consumers.{name}]", f'role = "{db.role(who)}"',
                  "scopes = [" + ", ".join(f'"{s}"' for s in scopes) + "]", f"propose = {str(propose).lower()}", ""]
    return "\n".join(lines)


class Verifier:
    def __init__(self, db, tmp_path):
        self.db = db
        self.file = tmp_path / "expected.toml"
        self.file.write_text(expected_toml(db), encoding="utf-8")
        admin = {**db.cluster.admin_params, "dbname": db.name}
        self.env = {"MG_VERIFY_ADMIN_DSN": make_dsn(**admin), "MG_VERIFY_EXPECTED": str(self.file)}
        for name in PROBED:
            self.env[f"MG_CONSUMER_{name.upper()}_DSN"] = db.dsn(CONSUMERS[name][0])
        self.secrets = [password for _, password in db.cluster.logins.values()]
        self.secrets.append(db.cluster.admin_params.get("password") or "\x00none")

    def run(self, *args, env=None):
        lines: list[str] = []
        code = verify.main(list(args), env=env if env is not None else self.env, out=lines.append)
        text = "\n".join(lines)
        for secret in self.secrets:
            assert secret not in text, "the verifier printed a password"
        assert "postgresql://" not in text and "password=" not in text
        return code, lines

    def failures(self, *args, env=None):
        code, lines = self.run(*args, env=env)
        return code, [line for line in lines if line.startswith("FAIL")]


@pytest.fixture
def verifier(notes, tmp_path):
    return Verifier(notes, tmp_path)


@contextmanager
def broken(db, verifier, apply, undo):
    """Apply a misconfiguration as the owner, yield, undo it, and prove the verifier passes again."""
    for statement in apply:
        db.run("admin", statement)
    try:
        yield
    finally:
        for statement in undo:
            db.run("admin", statement)
    code, fails = verifier.failures()
    assert code == 0 and fails == [], fails


def ident(name: str) -> sql.Identifier:
    return sql.Identifier(name)


def test_the_verifier_passes_on_the_documented_setup(verifier):
    code, lines = verifier.run()
    fails = [line for line in lines if line.startswith("FAIL")]
    assert code == 0 and fails == [], fails
    assert lines[-1].startswith("verify: ") and " 0 failed" in lines[-1]
    assert sum(1 for line in lines if line.startswith("PASS probes")) == 5 * len(PROBED)
    # proposer and proposer2 hold mg_proposer but are not in the expected file, and gate_carol is in it without a
    # DSN: two warnings, two failures with --strict.
    warnings = [line for line in lines if line.startswith("WARN")]
    assert len(warnings) == 2 and "not in the expected file" in warnings[0] and warnings[1] == NOT_PROBED
    code, fails = verifier.failures("--strict")
    assert code == 1 and len(fails) == 2 and "not in the expected file" in fails[0]
    assert fails[1] == "FAIL" + NOT_PROBED.removeprefix("WARN")


def test_output_is_counts_and_names_only(verifier):
    verifier.db.add_note("Finance/zebra-path-marker.md", "zebra text marker", scope="finance")
    code, lines = verifier.run()
    text = "\n".join(lines)
    assert code == 0
    assert "zebra" not in text and "Finance/" not in text and "budget" not in text.lower()
    bob = next(line for line in lines if line.startswith("PASS probes bob:") and "sees 0 notes" in line)
    assert "which hold 3 note(s)" in bob and "public 2" in bob  # finance 2 (budget + marker), journal 1


def test_a_grant_to_public_is_detected(verifier):
    db = verifier.db
    with broken(db, verifier, ["GRANT SELECT ON mg.notes TO PUBLIC"], ["REVOKE SELECT ON mg.notes FROM PUBLIC"]):
        code, fails = verifier.failures()
        assert code == 1
        assert any(f.startswith("FAIL catalog: 1 grant(s) to PUBLIC") and "relation mg.notes" in f for f in fails)
        assert any(f.startswith("FAIL probes bob:") and "readable: mg.notes" in f for f in fails)


def test_an_extra_privilege_on_a_group_is_detected(verifier):
    db = verifier.db
    with broken(db, verifier, ["GRANT SELECT ON mg.proposals TO mg_approver"],
                ["REVOKE SELECT ON mg.proposals FROM mg_approver"]):
        code, fails = verifier.failures()
        assert code == 1 and fails == ["FAIL privileges: mg_approver: 1 extra: SELECT on mg.proposals"]


def test_a_missing_privilege_and_a_grant_option_are_detected(verifier):
    db = verifier.db
    with broken(db, verifier,
                ["REVOKE EXECUTE ON FUNCTION mg.search(text, integer) FROM mg_reader",
                 "GRANT EXECUTE ON FUNCTION mg.claim(bigint, integer) TO mg_writer WITH GRANT OPTION"],
                ["GRANT EXECUTE ON FUNCTION mg.search(text, integer) TO mg_reader",
                 "REVOKE GRANT OPTION FOR EXECUTE ON FUNCTION mg.claim(bigint, integer) FROM mg_writer"]):
        code, fails = verifier.failures()
        assert code == 1
        assert "FAIL privileges: mg_reader: 1 missing: EXECUTE on mg.search(text,integer)" in fails
        assert any(f.startswith("FAIL privileges: mg_writer: 1 extra: EXECUTE on mg.claim(bigint,integer) with "
                                "grant option") for f in fails)
        assert ("FAIL privileges: 1 privilege(s) in mg held WITH GRANT OPTION by a role that is not the owner of "
                "the schema: mg_writer: EXECUTE on mg.claim(bigint,integer)") in fails


def test_a_consumer_given_an_extra_scope_is_detected(verifier):
    db = verifier.db
    grant = sql.SQL("GRANT mg_scope_journal TO {}").format(ident(db.role("bob")))
    revoke = sql.SQL("REVOKE mg_scope_journal FROM {}").format(ident(db.role("bob")))
    with broken(db, verifier, [grant], [revoke]):
        code, fails = verifier.failures()
        assert code == 1
        assert "FAIL memberships bob: extra scope(s): journal" in fails
        assert any(f.startswith("FAIL probes bob: sees notes of scope(s) it may not read: journal (1)") for f in fails)
        assert any(f.startswith("FAIL probes bob: mg.can_read disagrees") for f in fails)


def test_a_scope_inherited_through_another_role_is_detected(verifier):
    db = verifier.db
    statements = [
        "CREATE ROLE mgt_verify_bridge NOLOGIN",
        "GRANT mg_scope_finance TO mgt_verify_bridge",
        sql.SQL("GRANT mgt_verify_bridge TO {}").format(ident(db.role("gate_bob"))),
    ]
    with broken(db, verifier, statements, ["DROP ROLE mgt_verify_bridge"]):
        _code, fails = verifier.failures()
        assert "FAIL memberships gate_bob: extra scope(s): finance" in fails
        assert any(f.startswith("FAIL probes gate_bob: sees notes of scope(s) it may not read: finance") for f in fails)


def test_a_consumer_made_a_member_of_mg_writer_is_detected(verifier):
    db = verifier.db
    role = ident(db.role("gate_bob"))
    with broken(db, verifier, [sql.SQL("GRANT mg_writer TO {}").format(role)],
                [sql.SQL("REVOKE mg_writer FROM {}").format(role)]):
        code, fails = verifier.failures()
        assert code == 1
        assert "FAIL memberships gate_bob: is also in mg_writer" in fails
        assert any(f.startswith("FAIL probes gate_bob:") and "mg.write_queue" in f for f in fails)
        assert any(f.startswith("FAIL probes gate_bob: may execute mg.claim") for f in fails)


def test_a_consumer_missing_its_groups_is_detected(verifier):
    db = verifier.db
    role = ident(db.role("gate_alice"))
    with broken(db, verifier, [sql.SQL("REVOKE mg_proposer FROM {}").format(role)],
                [sql.SQL("GRANT mg_proposer TO {}").format(role)]):
        _code, fails = verifier.failures()
        assert "FAIL memberships gate_alice: is not in mg_proposer, but expected to propose" in fails
        assert any(f.startswith("FAIL probes gate_alice:") and "cannot propose" in f for f in fails)


def test_a_view_without_security_barrier_is_detected(verifier):
    db = verifier.db
    with broken(db, verifier, ["ALTER VIEW mg.readable_notes RESET (security_barrier)"],
                ["ALTER VIEW mg.readable_notes SET (security_barrier = true)"]):
        code, fails = verifier.failures()
        assert code == 1 and fails == ["FAIL catalog: view(s) without security_barrier: mg.readable_notes"]


def test_a_security_definer_function_without_search_path_is_detected(verifier):
    db = verifier.db
    with broken(db, verifier,
                ["CREATE FUNCTION mg.unsafe() RETURNS integer LANGUAGE sql SECURITY DEFINER AS 'SELECT 1'",
                 "REVOKE ALL ON FUNCTION mg.unsafe() FROM PUBLIC",
                 ("CREATE FUNCTION mg.half_safe() RETURNS integer LANGUAGE sql SECURITY DEFINER "
                  "SET search_path = mg, public AS 'SELECT 1'"),
                 "REVOKE ALL ON FUNCTION mg.half_safe() FROM PUBLIC"],
                ["DROP FUNCTION mg.unsafe()", "DROP FUNCTION mg.half_safe()"]):
        code, fails = verifier.failures()
        assert code == 1 and fails == [
            "FAIL catalog: SECURITY DEFINER function(s) whose search_path is not exactly pg_catalog, mg, pg_temp: "
            "mg.half_safe(), mg.unsafe()"]


@pytest.mark.parametrize("path", ["mg, pg_catalog, pg_temp", "pg_temp, pg_catalog, mg", "pg_catalog, pg_temp, mg",
                                  "pg_catalog, mg", "pg_catalog, mg, pg_temp, public",
                                  "public, pg_catalog, mg, pg_temp"])
def test_a_search_path_with_the_right_schemas_in_another_order_is_detected(verifier, path):
    """The three schemas in another order, one missing, or one more: a schema in front of pg_catalog shadows the
    built-in functions, one in front of mg shadows the tables, and pg_temp anywhere but last is searched first."""
    db = verifier.db
    with broken(db, verifier,
                ["CREATE FUNCTION mg.as_the_schema_does() RETURNS integer LANGUAGE sql SECURITY DEFINER "
                 "SET search_path = pg_catalog, mg, pg_temp AS 'SELECT 1'",
                 "REVOKE ALL ON FUNCTION mg.as_the_schema_does() FROM PUBLIC",
                 f"CREATE FUNCTION mg.reordered() RETURNS integer LANGUAGE sql SECURITY DEFINER "
                 f"SET search_path = {path} AS 'SELECT 1'",
                 "REVOKE ALL ON FUNCTION mg.reordered() FROM PUBLIC"],
                ["DROP FUNCTION mg.reordered()", "DROP FUNCTION mg.as_the_schema_does()"]):
        code, fails = verifier.failures()
        assert code == 1 and fails == [
            "FAIL catalog: SECURITY DEFINER function(s) whose search_path is not exactly pg_catalog, mg, pg_temp: "
            "mg.reordered()"]


def test_a_superuser_consumer_is_detected(verifier):
    db = verifier.db
    if not db.one("admin", "SELECT rolsuper FROM pg_roles WHERE rolname = session_user"):
        pytest.skip("the test administrator is not a superuser")
    role = ident(db.role("bob"))
    with broken(db, verifier, [sql.SQL("ALTER ROLE {} SUPERUSER").format(role)],
                [sql.SQL("ALTER ROLE {} NOSUPERUSER").format(role)]):
        code, fails = verifier.failures()
        assert code == 1
        assert any(f.startswith("FAIL catalog: configured role(s) with SUPERUSER") and db.role("bob") in f
                   for f in fails)
        assert any(f.startswith("FAIL probes bob: sees notes of scope(s) it may not read") for f in fails)


def test_a_role_that_may_switch_triggers_off_is_detected(verifier):
    db = verifier.db
    if not db.one("admin", "SELECT rolsuper FROM pg_roles WHERE rolname = session_user"):
        pytest.skip("the test administrator is not a superuser")
    role = ident(db.role("writer"))
    with broken(db, verifier, [sql.SQL("GRANT SET ON PARAMETER session_replication_role TO {}").format(role)],
                [sql.SQL("REVOKE SET ON PARAMETER session_replication_role FROM {}").format(role)]):
        _code, fails = verifier.failures()
        assert any(f.startswith("FAIL catalog: configured role(s) that may set session_replication_role")
                   for f in fails)


def test_a_disabled_trigger_is_detected(verifier):
    db = verifier.db
    with broken(db, verifier, ["ALTER TABLE mg.proposals DISABLE TRIGGER proposals_immutable"],
                ["ALTER TABLE mg.proposals ENABLE TRIGGER proposals_immutable"]):
        code, fails = verifier.failures()
        assert code == 1 and fails == [
            "FAIL catalog: 1 trigger problem(s): proposals_immutable on mg.proposals disabled"]


def test_a_weakened_trigger_is_detected(verifier):
    db = verifier.db
    recreate = ("CREATE TRIGGER outcome_history_immutable BEFORE UPDATE OR DELETE ON mg.outcome_history "
                "FOR EACH ROW EXECUTE FUNCTION mg.reject_change()")
    with broken(db, verifier,
                ["DROP TRIGGER outcome_history_immutable ON mg.outcome_history",
                 ("CREATE TRIGGER outcome_history_immutable BEFORE UPDATE ON mg.outcome_history "
                  "FOR EACH ROW EXECUTE FUNCTION mg.reject_change()"),
                 "ALTER TABLE mg.outcomes ENABLE REPLICA TRIGGER outcomes_no_delete"],
                ["DROP TRIGGER outcome_history_immutable ON mg.outcome_history", recreate,
                 "ALTER TABLE mg.outcomes ENABLE TRIGGER outcomes_no_delete"]):
        code, fails = verifier.failures()
        assert code == 1 and len(fails) == 1
        assert "outcome_history_immutable on mg.outcome_history changed" in fails[0]
        assert "outcomes_no_delete on mg.outcomes disabled" in fails[0]


def test_a_trigger_the_schema_does_not_create_is_detected(verifier):
    """Whatever it does, it runs inside the statements of the schema: this one would refuse every sync."""
    db = verifier.db
    with broken(db, verifier,
                ["CREATE TRIGGER mgt_extra BEFORE INSERT ON mg.notes FOR EACH ROW EXECUTE FUNCTION mg.reject_change()",
                 "CREATE TRIGGER mgt_quiet AFTER UPDATE ON mg.settings FOR EACH STATEMENT "
                 "EXECUTE FUNCTION mg.reject_change()",
                 "ALTER TABLE mg.settings DISABLE TRIGGER mgt_quiet"],
                ["DROP TRIGGER mgt_extra ON mg.notes", "DROP TRIGGER mgt_quiet ON mg.settings"]):
        code, fails = verifier.failures()
        assert code == 1 and fails == [
            "FAIL catalog: 2 trigger problem(s): mgt_extra on mg.notes is not a trigger of the schema, mgt_quiet on "
            "mg.settings is not a trigger of the schema"]


def test_a_trigger_narrowed_to_some_columns_is_detected(verifier):
    """UPDATE OF one column: same name, timing, events and function, and an update of any other column passes."""
    db = verifier.db
    plain = ("CREATE TRIGGER outcomes_transition BEFORE UPDATE ON mg.outcomes "
             "FOR EACH ROW EXECUTE FUNCTION mg.outcomes_transition()")
    narrowed = plain.replace("BEFORE UPDATE ON", "BEFORE UPDATE OF failure_reason ON")
    with broken(db, verifier, ["DROP TRIGGER outcomes_transition ON mg.outcomes", narrowed],
                ["DROP TRIGGER outcomes_transition ON mg.outcomes", plain]):
        code, fails = verifier.failures()
        assert code == 1 and fails == [
            "FAIL catalog: 1 trigger problem(s): outcomes_transition on mg.outcomes changed"]


def test_a_group_that_can_log_in_or_is_nested_is_detected(verifier):
    db = verifier.db
    with broken(db, verifier, ["ALTER ROLE mg_reader LOGIN", "GRANT mg_writer TO mg_proposer"],
                ["ALTER ROLE mg_reader NOLOGIN", "REVOKE mg_writer FROM mg_proposer"]):
        _code, fails = verifier.failures()
        assert any(f.startswith("FAIL catalog: group role(s) that can log in") and "mg_reader" in f for f in fails)
        assert "FAIL privileges: group membership(s) that widen every member: mg_proposer in mg_writer" in fails
        # Every proposer now inherits the writer's privileges, and the probes see it.
        assert any(f.startswith("FAIL memberships gate_alice: is also in mg_writer") for f in fails)


def test_a_consumer_that_owns_an_object_is_detected(verifier):
    db = verifier.db
    role = ident(db.role("gate_carol"))
    with broken(db, verifier, [sql.SQL("ALTER TABLE mg.settings OWNER TO {}").format(role)],
                ["ALTER TABLE mg.settings OWNER TO CURRENT_USER"]):
        _code, fails = verifier.failures()
        assert ("FAIL catalog: object(s) of mg that do not belong to the owner of the schema: mg.settings (owned by "
                f"{db.role('gate_carol')})") in fails


def test_an_object_owned_by_a_role_nobody_configured_is_detected(verifier):
    """Not a consumer and not an mg_* group: a role the expected file does not know. Its function runs with its
    privileges when it is SECURITY DEFINER, and it may replace the body of what it owns."""
    db = verifier.db
    side = ident("mgt_verify_side")
    with broken(db, verifier,
                ["CREATE ROLE mgt_verify_side NOLOGIN",
                 sql.SQL("ALTER FUNCTION mg.category(text) OWNER TO {}").format(side),
                 sql.SQL("ALTER VIEW mg.my_claims OWNER TO {}").format(side)],
                ["ALTER VIEW mg.my_claims OWNER TO CURRENT_USER",
                 "ALTER FUNCTION mg.category(text) OWNER TO CURRENT_USER", "DROP ROLE mgt_verify_side"]):
        code, fails = verifier.failures()
        assert code == 1
        assert ("FAIL catalog: object(s) of mg that do not belong to the owner of the schema: mg.category(text) "
                "(owned by mgt_verify_side), mg.my_claims (owned by mgt_verify_side)") in fails


# ------------------------------------------------------- what a configured role reaches through another role


def _side_role(db, grants: list, to: str, how: str = "") -> tuple[list, list]:
    """Statements that create the NOLOGIN role mgt_verify_side, give it what `grants` say and make the login role
    of `to` a member of it; and the statements that undo it."""
    side, role = ident("mgt_verify_side"), ident(db.role(to))
    apply = ["CREATE ROLE mgt_verify_side NOLOGIN", *[g[0] for g in grants],
             sql.SQL("GRANT {} TO {} " + how).format(side, role)]
    return apply, [*[g[1] for g in grants], "DROP ROLE mgt_verify_side"]


def test_an_attribute_held_through_another_role_is_detected(verifier):
    """CREATEDB is not inherited, and one SET ROLE is all it takes to use it."""
    db = verifier.db
    _superuser_admin(db)
    apply, undo = _side_role(db, [("ALTER ROLE mgt_verify_side CREATEDB BYPASSRLS",
                                   "ALTER ROLE mgt_verify_side NOCREATEDB NOBYPASSRLS")], "gate_bob")
    with broken(db, verifier, apply, undo):
        code, fails = verifier.failures()
        assert code == 1 and fails == [
            "FAIL catalog: configured role(s) with SUPERUSER, BYPASSRLS, CREATEROLE, CREATEDB or REPLICATION: "
            f"{db.role('gate_bob')} (BYPASSRLS, CREATEDB through mgt_verify_side)"]


def test_a_predefined_role_held_through_another_role_is_detected(verifier):
    db = verifier.db
    _superuser_admin(db)
    apply, undo = _side_role(db, [("GRANT pg_signal_backend TO mgt_verify_side",
                                   "REVOKE pg_signal_backend FROM mgt_verify_side")], "writer")
    with broken(db, verifier, apply, undo):
        code, fails = verifier.failures()
        assert code == 1 and fails == [
            "FAIL catalog: configured role(s) that are members of a predefined role (pg_*): "
            f"{db.role('writer')} (pg_signal_backend)"]


def test_a_role_that_may_switch_triggers_off_through_another_role_is_detected(verifier):
    """A membership that is not inherited: the privilege is not the login role's own, and it is one SET ROLE away."""
    db = verifier.db
    _superuser_admin(db)
    apply, undo = _side_role(db, [("GRANT SET ON PARAMETER session_replication_role TO mgt_verify_side",
                                   "REVOKE SET ON PARAMETER session_replication_role FROM mgt_verify_side")],
                             "approver", "WITH INHERIT FALSE")
    with broken(db, verifier, apply, undo):
        code, fails = verifier.failures()
        assert code == 1 and fails == [
            "FAIL catalog: configured role(s) that may set session_replication_role: "
            f"{db.role('approver')} (through mgt_verify_side)"]


def test_a_membership_with_admin_option_is_detected(verifier):
    """Its own, and one held by a role it is a member of: either way it can make any role a member."""
    db = verifier.db
    side, role = ident("mgt_verify_side"), ident(db.role("bob"))
    with broken(db, verifier,
                ["CREATE ROLE mgt_verify_side NOLOGIN", "CREATE ROLE mgt_verify_top NOLOGIN",
                 sql.SQL("GRANT {} TO {} WITH ADMIN OPTION").format(side, role)],
                []):
        code, fails = verifier.failures()
        assert code == 1 and fails == [
            "FAIL catalog: configured role(s) that hold a membership WITH ADMIN OPTION (they can make other roles "
            f"members): {db.role('bob')} (in mgt_verify_side)"]
        db.run("admin", sql.SQL("REVOKE ADMIN OPTION FOR {} FROM {}").format(side, role))
        assert verifier.failures() == (0, [])
        db.run("admin", "GRANT mgt_verify_top TO mgt_verify_side WITH ADMIN OPTION")
        try:
            code, fails = verifier.failures()
            assert code == 1 and fails == [
                "FAIL catalog: configured role(s) that hold a membership WITH ADMIN OPTION (they can make other "
                f"roles members): {db.role('bob')} (in mgt_verify_top through mgt_verify_side)"]
        finally:
            db.run("admin", "DROP ROLE mgt_verify_side")
            db.run("admin", "DROP ROLE mgt_verify_top")


def test_a_stored_value_of_session_replication_role_is_detected(verifier):
    """ALTER ROLE ... SET and ALTER DATABASE ... SET give the value to a session at login: the role needs no
    privilege on the parameter, and with `replica` no trigger of mg fires for it. Any stored value fails, `origin`
    too (used here where the setting would reach other sessions of the cluster): nobody stores the default."""
    db = verifier.db
    _superuser_admin(db)
    line = ("FAIL catalog: a value of session_replication_role is stored (ALTER ROLE ... SET, ALTER DATABASE ... "
            "SET), and sessions get it at login, for: ")
    writer, name = db.role("writer"), ident(db.name)
    cases = [
        (sql.SQL("ALTER ROLE {} SET session_replication_role = replica").format(ident(writer)),
         sql.SQL("ALTER ROLE {} RESET session_replication_role").format(ident(writer)), writer),
        (sql.SQL("ALTER ROLE {} IN DATABASE {} SET session_replication_role = replica").format(ident(writer), name),
         sql.SQL("ALTER ROLE {} IN DATABASE {} RESET session_replication_role").format(ident(writer), name),
         f"{writer} in this database"),
        (sql.SQL("ALTER DATABASE {} SET session_replication_role = origin").format(name),
         sql.SQL("ALTER DATABASE {} RESET session_replication_role").format(name), "this database"),
        ("ALTER ROLE ALL SET session_replication_role = origin", "ALTER ROLE ALL RESET session_replication_role",
         "all roles"),
    ]
    for apply, undo, where in cases:
        with broken(db, verifier, [apply], [undo]):
            code, fails = verifier.failures()
            assert code == 1 and fails == [line + where], where
    # For a role the expected file does not name, and in another database: not this installation's.
    other = ident(db.role("gate_nobody"))
    with broken(db, verifier,
                [sql.SQL("ALTER ROLE {} SET session_replication_role = origin").format(other),
                 sql.SQL("ALTER ROLE {} IN DATABASE postgres SET session_replication_role = origin").format(
                     ident(writer))],
                [sql.SQL("ALTER ROLE {} RESET session_replication_role").format(other),
                 sql.SQL("ALTER ROLE {} IN DATABASE postgres RESET session_replication_role").format(ident(writer))]):
        assert verifier.failures() == (0, [])


def test_a_grant_option_held_outside_the_groups_is_detected(verifier):
    """The matrix of the groups never sees this role; with the grant option it hands the privilege to anybody."""
    db = verifier.db
    with broken(db, verifier,
                ["CREATE ROLE mgt_verify_side NOLOGIN", "GRANT USAGE ON SCHEMA mg TO mgt_verify_side",
                 "GRANT SELECT ON mg.readable_notes TO mgt_verify_side WITH GRANT OPTION"],
                ["REVOKE SELECT ON mg.readable_notes FROM mgt_verify_side",
                 "REVOKE USAGE ON SCHEMA mg FROM mgt_verify_side", "DROP ROLE mgt_verify_side"]):
        code, fails = verifier.failures()
        assert code == 1
        assert ("FAIL privileges: 1 privilege(s) in mg held WITH GRANT OPTION by a role that is not the owner of "
                "the schema: mgt_verify_side: SELECT on mg.readable_notes") in fails
    code, lines = verifier.run()
    assert "PASS privileges: nobody but the owner of the schema holds a privilege in mg WITH GRANT OPTION" in lines


@pytest.mark.parametrize(("statements", "shown"), [
    (["ENABLE ROW LEVEL SECURITY"], "enabled"),
    (["FORCE ROW LEVEL SECURITY"], "forced"),
    (["ENABLE ROW LEVEL SECURITY", "FORCE ROW LEVEL SECURITY"], "enabled and forced"),
])
def test_row_level_security_on_a_table_of_mg_is_detected(verifier, statements, shown):
    """The schema uses none. With it, a policy decides which rows the functions of the schema see: enabled for
    every role but the owner of the table, forced for the owner too."""
    db = verifier.db
    with broken(db, verifier, [f"ALTER TABLE mg.outcomes {s}" for s in statements],
                ["ALTER TABLE mg.outcomes DISABLE ROW LEVEL SECURITY",
                 "ALTER TABLE mg.outcomes NO FORCE ROW LEVEL SECURITY"]):
        code, fails = verifier.failures()
        assert code == 1 and fails == [
            "FAIL catalog: table(s) of mg with row level security, which the schema does not use: mg.outcomes "
            f"({shown})"]


# ---------------------------------------------------------------- privileges that no mg_* group's ACL shows


def _superuser_admin(db) -> None:
    if not db.one("admin", "SELECT rolsuper FROM pg_roles WHERE rolname = session_user"):
        pytest.skip("the test administrator is not a superuser")


def _privilege_failures(verifier, who: str) -> list[str]:
    """The FAIL lines of the effective-privilege check about the login role of `who`; the run must exit 1, with
    and without --strict."""
    role = verifier.db.role(who)
    code, fails = verifier.failures()
    assert code == 1, fails
    strict_code, strict_fails = verifier.failures("--strict")
    assert strict_code == 1 and set(fails) <= set(strict_fails)
    return [f for f in fails if f.startswith("FAIL privileges: ") and role in f]


def test_an_insert_grant_on_the_policy_rules_to_a_consumer_is_detected(verifier):
    db = verifier.db
    role = ident(db.role("gate_bob"))
    with broken(db, verifier, [sql.SQL("GRANT INSERT ON mg.policy_rules TO {}").format(role)],
                [sql.SQL("REVOKE INSERT ON mg.policy_rules FROM {}").format(role)]):
        assert _privilege_failures(verifier, "gate_bob") == [
            f"FAIL privileges: {db.role('gate_bob')} holds 1 privilege(s) in mg beyond its expected group(s) "
            "mg_reader, mg_proposer, mg_scope_public: INSERT on mg.policy_rules"]


def test_write_grants_on_the_notes_to_a_consumer_are_detected(verifier):
    db = verifier.db
    role = ident(db.role("bob"))
    with broken(db, verifier, [sql.SQL("GRANT INSERT, UPDATE, DELETE ON mg.notes TO {}").format(role)],
                [sql.SQL("REVOKE INSERT, UPDATE, DELETE ON mg.notes FROM {}").format(role)]):
        assert _privilege_failures(verifier, "bob") == [
            f"FAIL privileges: {db.role('bob')} holds 3 privilege(s) in mg beyond its expected group(s) "
            "mg_reader, mg_scope_public: INSERT, UPDATE, DELETE on mg.notes"]


def test_a_column_grant_to_a_consumer_is_detected(verifier):
    db = verifier.db
    role = ident(db.role("bob"))
    with broken(db, verifier, [sql.SQL("GRANT UPDATE (scope) ON mg.notes TO {}").format(role)],
                [sql.SQL("REVOKE UPDATE (scope) ON mg.notes FROM {}").format(role)]):
        assert _privilege_failures(verifier, "bob") == [
            f"FAIL privileges: {db.role('bob')} holds 1 privilege(s) in mg beyond its expected group(s) "
            "mg_reader, mg_scope_public: UPDATE (scope) on mg.notes"]


def test_grants_to_a_login_role_the_file_does_not_name_are_detected(verifier):
    """gate_nobody can log in, holds no mg_* role and is not in the expected file: nothing warns about it today."""
    db = verifier.db
    role = ident(db.role("gate_nobody"))
    with broken(db, verifier,
                [sql.SQL("GRANT USAGE ON SCHEMA mg TO {}").format(role),
                 sql.SQL("GRANT SELECT ON mg.notes TO {}").format(role)],
                [sql.SQL("REVOKE SELECT ON mg.notes FROM {}").format(role),
                 sql.SQL("REVOKE USAGE ON SCHEMA mg FROM {}").format(role)]):
        assert _privilege_failures(verifier, "gate_nobody") == [
            f"FAIL privileges: login role {db.role('gate_nobody')} is not in the expected file and holds 2 "
            "privilege(s) in mg: USAGE on schema mg; SELECT on mg.notes"]
        assert db.one("gate_nobody", "SELECT count(*) FROM mg.notes") == 4  # the grant is real: it reads every scope


@pytest.mark.parametrize(("predefined", "who", "shown"), [
    ("pg_write_all_data", "gate_bob", "INSERT, UPDATE, DELETE on mg.notes"),
    ("pg_read_all_data", "approver", "SELECT on mg.notes"),
])
def test_a_predefined_role_given_to_a_configured_role_is_detected(verifier, predefined, who, shown):
    db = verifier.db
    _superuser_admin(db)
    role = ident(db.role(who))
    with broken(db, verifier, [sql.SQL("GRANT {} TO {}").format(ident(predefined), role)],
                [sql.SQL("REVOKE {} FROM {}").format(ident(predefined), role)]):
        fails = _privilege_failures(verifier, who)
        assert len(fails) == 1
        assert fails[0].startswith(f"FAIL privileges: {db.role(who)} holds ")
        assert f"; {shown};" in fails[0] and fails[0].endswith(f"(through {predefined})")


def test_a_group_that_is_not_mg_and_holds_privileges_is_detected_with_its_members(verifier):
    """A NOLOGIN role outside mg_* with a grant fails by itself; a consumer that can only SET ROLE to it (a
    membership that is not inherited) fails too."""
    db = verifier.db
    side, role = ident("mgt_verify_side"), ident(db.role("carol"))
    apply = ["CREATE ROLE mgt_verify_side NOLOGIN", "GRANT USAGE ON SCHEMA mg TO mgt_verify_side",
             "GRANT SELECT ON mg.proposals TO mgt_verify_side"]
    undo = ["REVOKE SELECT ON mg.proposals FROM mgt_verify_side", "REVOKE USAGE ON SCHEMA mg FROM mgt_verify_side",
            "DROP ROLE mgt_verify_side"]
    with broken(db, verifier, apply, undo):
        code, fails = verifier.failures()
        assert code == 1 and fails == [
            "FAIL privileges: group role mgt_verify_side is not in the expected file and holds 2 privilege(s) in "
            "mg: USAGE on schema mg; SELECT on mg.proposals"]
        db.run("admin", sql.SQL("GRANT {} TO {} WITH INHERIT FALSE").format(side, role))
        assert _privilege_failures(verifier, "carol") == [
            f"FAIL privileges: {db.role('carol')} holds 1 privilege(s) in mg beyond its expected group(s) "
            "mg_reader: SELECT on mg.proposals (through mgt_verify_side)"]


def test_a_login_role_that_is_a_member_of_the_owner_is_detected(verifier):
    db = verifier.db
    owner = db.one("admin", "SELECT pg_get_userbyid(nspowner) FROM pg_namespace WHERE nspname = 'mg'")
    role = ident(db.role("gate_nobody"))
    with broken(db, verifier, [sql.SQL("GRANT {} TO {}").format(ident(owner), role)],
                [sql.SQL("REVOKE {} FROM {}").format(ident(owner), role)]):
        # An administrator outside the file is above the wall like the owner itself: shown, a failure with --strict.
        text = (f"privileges: login role {db.role('gate_nobody')} is not in the expected file and is a member of "
                f"{owner} (the owner of schema mg, or a superuser): it can hold every privilege in mg")
        code, lines = verifier.run()
        assert code == 0 and f"WARN {text}" in lines
        code, fails = verifier.failures("--strict")
        assert code == 1 and f"FAIL {text}" in fails


def test_a_role_that_only_has_an_mg_name_is_audited_like_any_other(verifier):
    """The groups and scope roles are compared with the matrix; a name starting with mg_ is not a way around the
    audit of everything else."""
    db = verifier.db
    name = "mg_helper_" + secrets.token_hex(4)
    role = ident(name)
    with broken(db, verifier,
                [sql.SQL("CREATE ROLE {} NOLOGIN").format(role),
                 sql.SQL("GRANT USAGE ON SCHEMA mg TO {}").format(role),
                 sql.SQL("GRANT SELECT, DELETE ON mg.notes TO {}").format(role)],
                [sql.SQL("REVOKE SELECT, DELETE ON mg.notes FROM {}").format(role),
                 sql.SQL("REVOKE USAGE ON SCHEMA mg FROM {}").format(role),
                 sql.SQL("DROP ROLE {}").format(role)]):
        code, fails = verifier.failures()
        assert code == 1 and any(name in f and "DELETE" in f and "mg.notes" in f for f in fails), fails


@pytest.mark.parametrize("attribute", ["CREATEROLE", "CREATEDB"])
def test_a_consumer_with_a_privileged_attribute_is_detected(verifier, attribute):
    db = verifier.db
    _superuser_admin(db)
    role = ident(db.role("gate_bob"))
    with broken(db, verifier, [sql.SQL("ALTER ROLE {} {}").format(role, sql.SQL(attribute))],
                [sql.SQL("ALTER ROLE {} {}").format(role, sql.SQL("NO" + attribute))]):
        code, fails = verifier.failures()
        assert code == 1 and fails == [
            "FAIL catalog: configured role(s) with SUPERUSER, BYPASSRLS, CREATEROLE, CREATEDB or REPLICATION: "
            f"{db.role('gate_bob')} ({attribute})"]


def test_a_rule_that_swallows_history_rows_is_detected(verifier):
    db = verifier.db
    with broken(db, verifier,
                ["CREATE RULE mgt_swallow AS ON INSERT TO mg.outcome_history DO INSTEAD NOTHING",
                 "CREATE RULE mgt_also AS ON UPDATE TO mg.readable_notes DO ALSO NOTHING"],
                ["DROP RULE mgt_swallow ON mg.outcome_history", "DROP RULE mgt_also ON mg.readable_notes"]):
        code, fails = verifier.failures()
        assert code == 1 and fails == [
            "FAIL catalog: 2 rewrite rule(s) in mg, which can replace or drop a statement: "
            "mgt_also on mg.readable_notes (ON UPDATE), mgt_swallow on mg.outcome_history (ON INSERT)"]
        # What the first rule does: the insert reports success and the history stays empty.
        db.run("admin", "INSERT INTO mg.outcome_history (proposal_id, revision, decision, execution) "
                        "VALUES (1, 0, 'pending', 'none')")
        assert db.one("admin", "SELECT count(*) FROM mg.outcome_history") == 0


def test_the_verifier_passes_with_a_dedicated_owner_that_is_not_a_superuser(notes, tmp_path):
    """The production setup of docs/operations.md: the schema applied by a CREATEROLE owner, and the verifier run
    with that owner's DSN. The owner holds every privilege in mg and must not be reported for it."""
    params = notes.cluster.admin_params
    owner, password = f"mgt_owner_{secrets.token_hex(4)}", secrets.token_urlsafe(24)
    name = f"mg_owned_{secrets.token_hex(6)}"
    schema = Path(__file__).resolve().parents[3] / "schema"
    server = psycopg2.connect(**params)
    server.autocommit = True
    try:
        with server.cursor() as cur:
            cur.execute(sql.SQL("CREATE ROLE {} LOGIN CREATEROLE PASSWORD {}").format(
                ident(owner), sql.Literal(password)))
            cur.execute(sql.SQL("CREATE DATABASE {} OWNER {}").format(ident(name), ident(owner)))
        conn = psycopg2.connect(**{**params, "dbname": name, "user": owner, "password": password})
        conn.autocommit = True
        owned = type(notes)(cluster=notes.cluster, name=name, admin=conn)
        try:
            for file in ("001_core.sql", "002_proposals.sql", "003_outcomes.sql", "004_pending.sql"):
                owned.run("admin", (schema / file).read_text(encoding="utf-8"))
            for scope in ("finance", "journal"):  # their marker roles exist already: roles are cluster-wide
                owned.run("admin", "SELECT mg.scope_add(%s)", (scope,))
            assert owned.one("admin", "SELECT rolsuper FROM pg_roles WHERE rolname = session_user") is False
            verifier = Verifier(owned, tmp_path)
            verifier.env["MG_VERIFY_ADMIN_DSN"] = make_dsn(
                **{**params, "dbname": name, "user": owner, "password": password})
            verifier.secrets.append(password)
            code, lines = verifier.run()
            fails = [line for line in lines if line.startswith("FAIL")]
            assert code == 0 and fails == [], fails
            assert sum(1 for line in lines if line.startswith("PASS probes")) == 5 * len(PROBED)
            assert sum(1 for line in lines if line.startswith("PASS privileges")) == len(verify.CORE_GROUPS) + 5
            assert sum(1 for line in lines if line.startswith("PASS policy")) == 2
            assert [line for line in lines if line.startswith("WARN")] == [
                "WARN memberships: 2 login role(s) hold mg_* roles but are not in the expected file: "
                f"{', '.join(sorted([notes.role('proposer'), notes.role('proposer2')]))}", NOT_PROBED]
            # The same drift is caught under this owner too.
            role = ident(notes.role("bob"))
            owned.run("admin", sql.SQL("GRANT DELETE ON mg.notes TO {}").format(role))
            code, fails = verifier.failures()
            assert code == 1 and fails == [
                f"FAIL privileges: {notes.role('bob')} holds 1 privilege(s) in mg beyond its expected group(s) "
                "mg_reader, mg_scope_public: DELETE on mg.notes"]
        finally:
            owned.close()
    finally:
        with server.cursor() as cur:
            cur.execute(sql.SQL("DROP DATABASE IF EXISTS {} WITH (FORCE)").format(ident(name)))
            cur.execute(sql.SQL("DROP ROLE IF EXISTS {}").format(ident(owner)))
        server.close()


def test_a_dsn_that_logs_in_as_another_role_is_detected(verifier):
    env = {**verifier.env, "MG_CONSUMER_BOB_DSN": verifier.db.dsn("alice")}
    code, fails = verifier.failures(env=env)
    assert code == 1
    assert fails == [("FAIL probes bob: MG_CONSUMER_BOB_DSN logs in as another role, not "
                      f"{verifier.db.role('bob')}: probes skipped")]


def test_a_service_role_with_extra_groups_warns_or_fails_with_strict(verifier):
    db = verifier.db
    role = ident(db.role("writer"))
    with broken(db, verifier, [sql.SQL("GRANT mg_scope_finance TO {}").format(role)],
                [sql.SQL("REVOKE mg_scope_finance FROM {}").format(role)]):
        code, lines = verifier.run()
        assert code == 0
        assert f"WARN memberships writer: {db.role('writer')} also holds mg_scope_finance" in lines
        code, fails = verifier.failures("--strict")
        assert code == 1 and f"FAIL memberships writer: {db.role('writer')} also holds mg_scope_finance" in fails


@pytest.mark.parametrize(
    "change",
    [
        lambda env, f: env.pop("MG_VERIFY_ADMIN_DSN"),
        lambda env, f: env.pop("MG_VERIFY_EXPECTED"),
        lambda env, f: env.update(MG_VERIFY_EXPECTED=str(f.with_name("missing.toml"))),
        lambda env, f: f.write_text("[consumers.alice]\nrole = 'x'\nscopes = []\nextra = 1\n", encoding="utf-8"),
        lambda env, f: f.write_text("[consumers.alice]\nrole = 'x'\nscopes = ['Bad Name']\n", encoding="utf-8"),
        lambda env, f: f.write_text("[consumers.a]\nrole = 'x'\nscopes = []\n[consumers.b]\nrole = 'x'\n"
                                    "scopes = []\n", encoding="utf-8"),
        lambda env, f: f.write_text("not toml [", encoding="utf-8"),
        lambda env, f: f.write_text("[roles]\nsync = 'x'\n", encoding="utf-8"),
        lambda env, f: env.update(MG_CONSUMER_STRANGER_DSN="host=127.0.0.1 user=x"),
        lambda env, f: env.update(MG_VERIFY_ADMIN_DSN="host=127.0.0.1 port=1 user=x password=topsecretvalue"),
        lambda env, f: env.update(MG_VERIFY_ADMIN_DSN="not a dsn ==="),
    ],
    ids=["no_admin_dsn", "no_expected", "expected_missing", "unknown_key", "bad_scope", "shared_role",
         "bad_toml", "no_consumers", "dsn_for_unknown_consumer", "admin_unreachable", "admin_invalid"],
)
def test_configuration_problems_are_refused_with_exit_2(verifier, change, capsys):
    env = dict(verifier.env)
    change(env, verifier.file)
    code, lines = verifier.run(env=env)
    assert code == 2 and lines == []
    err = capsys.readouterr().err
    assert err.startswith("memory-gate-verify: refused: ")
    assert "topsecretvalue" not in err and "postgresql://" not in err


def test_without_consumer_dsns_probes_are_skipped_with_a_warning(verifier):
    env = {k: v for k, v in verifier.env.items() if not k.startswith("MG_CONSUMER_")}
    code, lines = verifier.run(env=env)
    assert code == 0 and not any(line.startswith("PASS probes") for line in lines)
    assert [line for line in lines if line.startswith("WARN probes")] == [
        f"WARN probes {name}: MG_CONSUMER_{name.upper()}_DSN is not set: no live probe was run as this consumer"
        for name in sorted(CONSUMERS)]


def test_each_consumer_without_a_dsn_is_named(verifier):
    """One DSN out of six used to read as a probed installation: the five without one are named, one line each,
    and with --strict each of them is a failure."""
    env = {k: v for k, v in verifier.env.items() if not k.startswith("MG_CONSUMER_")}
    env["MG_CONSUMER_BOB_DSN"] = verifier.env["MG_CONSUMER_BOB_DSN"]
    env["MG_CONSUMER_ALICE_DSN"] = "  "  # set and empty: not a DSN
    code, lines = verifier.run(env=env)
    assert code == 0 and sum(1 for line in lines if line.startswith("PASS probes bob:")) == 5
    unprobed = sorted(set(CONSUMERS) - {"bob"})
    assert [line for line in lines if line.startswith("WARN probes")] == [
        f"WARN probes {name}: MG_CONSUMER_{name.upper()}_DSN is not set: no live probe was run as this consumer"
        for name in unprobed]
    code, fails = verifier.failures("--strict", env=env)
    assert code == 1 and sum(1 for f in fails if f.startswith("FAIL probes")) == len(unprobed)


# ----------------------------------------------------------------- probes: the database the catalog was read from


def test_a_dsn_that_points_at_another_database_is_detected(verifier, db_c):
    """The other database has the schema, the same cluster-wide roles and memberships, and no notes of a reserved
    scope: every probe would pass there, about a wall nobody looked at."""
    env = {**verifier.env, "MG_CONSUMER_BOB_DSN": db_c.dsn("bob")}
    code, lines = verifier.run(env=env)
    assert code == 1
    assert [line for line in lines if line.startswith("FAIL")] == [
        "FAIL probes bob: MG_CONSUMER_BOB_DSN connects to another database or another server than "
        "MG_VERIFY_ADMIN_DSN: probes skipped"]
    assert not any(line.startswith("PASS probes bob:") for line in lines)
    assert f"PASS probes alice: logs in as {verifier.db.role('alice')}, in the database of MG_VERIFY_ADMIN_DSN" in lines


def test_a_probe_compares_the_schema_and_the_start_of_the_server_too(verifier):
    """A database of the same name on another server: told apart by the oid of schema mg and by the moment the
    server started. The catalog here is the real one with one of the two changed, as another server would give."""
    db = verifier.db
    expected = verify.load_expected(str(verifier.file))
    conn = verify._connect(verifier.env["MG_VERIFY_ADMIN_DSN"])
    try:
        catalog = verify.check_catalog(conn.cursor(), expected, verify.Report())
    finally:
        conn.close()
    bob = next(c for c in expected.consumers if c.name == "bob")

    def probe(as_read):
        report = verify.Report()
        verify.probe_consumer(bob, db.dsn("bob"), as_read, report)
        return [check.line() for check in report.checks]

    assert catalog.database == db.name and catalog.started is not None
    same = probe(catalog)
    assert len(same) == 5 and all(line.startswith("PASS probes bob:") for line in same)
    refused = ["FAIL probes bob: MG_CONSUMER_BOB_DSN connects to another database or another server than "
               "MG_VERIFY_ADMIN_DSN: probes skipped"]
    assert probe(replace(catalog, started=catalog.started - timedelta(microseconds=1))) == refused
    assert probe(replace(catalog, ns=catalog.ns + 1)) == refused
    assert probe(replace(catalog, database=db.name + "x")) == refused


def test_an_admin_role_that_cannot_read_the_scopes_or_the_notes_is_said(verifier):
    """The verifier used to fall back in silence: to the mg_scope_* roles of the whole cluster for the scopes, and
    to nothing for the counts. A role with no privilege in mg reads neither, nor the policy."""
    db = verifier.db
    params = psycopg2.extensions.parse_dsn(db.dsn("gate_nobody"))
    env = {**verifier.env, "MG_VERIFY_ADMIN_DSN": make_dsn(**params)}
    code, lines = verifier.run(env=env)
    assert code == 0, [line for line in lines if line.startswith("FAIL")]
    assert ("WARN catalog: MG_VERIFY_ADMIN_DSN cannot read mg.scopes (the scopes checked are the mg_scope_* roles of "
            "the cluster, which may belong to other databases, instead of the scopes registered here); nor mg.notes "
            "(the probes cannot say how many notes the scopes they test hold: a scope that holds none proves "
            "nothing)") in lines
    assert ("WARN policy: MG_VERIFY_ADMIN_DSN cannot read mg.policy_rules: the auto_approve rules were not compared "
            "with the expected file") in lines
    assert "WARN policy: MG_VERIFY_ADMIN_DSN cannot read mg.settings: claim_timeout_minutes was not checked" in lines
    bob = next(line for line in lines if line.startswith("PASS probes bob: sees 0 notes"))
    assert "which hold" not in bob
    assert verifier.run("--strict", env=env)[0] == 1
    # With the owner's DSN both are read, and the line says so.
    assert ("PASS catalog: the 3 registered scope(s) and the number of notes in each were read from the database"
            in verifier.run()[1])


# ------------------------------------------------------------------------------------ policy: what nobody reads


def _policy_lines(lines):
    return [line for line in lines if line.split(" ", 1)[1].startswith("policy:")]


def test_an_auto_approve_rule_the_file_does_not_list_fails(verifier):
    """One INSERT by the owner, no grant, and from then on text nobody read lands in the vault under that prefix."""
    db = verifier.db
    code, lines = verifier.run()
    assert _policy_lines(lines) == [
        "PASS policy: all 0 auto_approve rule(s) of mg.policy_rules are listed under auto_approve in the expected "
        "file", "PASS policy: claim_timeout_minutes is not 0"]
    unlisted = ("FAIL policy: {} auto_approve rule(s) of mg.policy_rules are not listed under auto_approve in the "
                "expected file: proposals under them are approved without a person")
    with broken(db, verifier,
                ["INSERT INTO mg.policy_rules (path_prefix, category) VALUES "
                 "('Journal/Zebra-Log/', 'auto_approve'), ('Projects/zebra.md', 'auto_approve'), "
                 "('Finance/', 'forbidden'), ('Inbox/', 'needs_approval')"],
                ["DELETE FROM mg.policy_rules"]):
        code, lines = verifier.run()
        assert code == 1 and [line for line in lines if line.startswith("FAIL")] == [unlisted.format(2)]
        assert "zebra" not in "\n".join(lines).lower()  # counts: a prefix is a path of the vault
        # One of the two listed: the other still fails. Listed in another letter case and Unicode form: the same
        # prefix, as mg.category compares it.
        verifier.file.write_text(expected_toml(db, ["journal/ZEBRA-log/"]), encoding="utf-8")
        assert verifier.failures() == (1, [unlisted.format(1)])
        verifier.file.write_text(expected_toml(db, ["journal/ZEBRA-log/", "Projects/zebra.md"]), encoding="utf-8")
        code, lines = verifier.run()
        assert code == 0 and _policy_lines(lines)[0] == (
            "PASS policy: all 2 auto_approve rule(s) of mg.policy_rules are listed under auto_approve in the "
            "expected file")
        verifier.file.write_text(expected_toml(db), encoding="utf-8")


def test_prefixes_are_compared_in_nfc_whatever_form_the_file_or_the_rule_is_in(verifier):
    db = verifier.db
    composed = "Caf\u00e9/"
    decomposed = unicodedata.normalize("NFD", composed)
    assert composed != decomposed
    for stored, listed in ((composed, decomposed), (decomposed, composed)):
        db.run("admin", "INSERT INTO mg.policy_rules (path_prefix, category) VALUES (%s, 'auto_approve')", (stored,))
        try:
            assert verifier.failures()[0] == 1
            verifier.file.write_text(expected_toml(db, [listed]), encoding="utf-8")
            code, lines = verifier.run()
            assert code == 0 and [line for line in lines if "policy:" in line and not line.startswith("PASS")] == []
        finally:
            db.run("admin", "DELETE FROM mg.policy_rules")
            verifier.file.write_text(expected_toml(db), encoding="utf-8")


def test_the_database_folds_the_prefixes_so_a_rule_it_keeps_apart_from_a_listed_one_is_not_listed(db_c):
    """Where lower() folds ASCII letters only, a rule and a listed prefix that differ in the case of an accented
    letter cover different paths. Folded by Python they were one prefix, and the rule passed as listed."""
    db = db_c
    upper, lower = "CAF\u00c9/", "caf\u00e9/"
    assert db.one("admin", "SELECT lower(%s) <> %s", (upper, lower))  # this database keeps the two apart

    def policy(*listed: str) -> list[str]:
        report = verify.Report()
        with db.admin.cursor() as cur:
            verify.check_policy(cur, verify.Expected(consumers=(), auto_approve=listed), report)
        return [check.line() for check in report.checks][:-1]  # without the line on claim_timeout_minutes

    passed = "PASS policy: all {} auto_approve rule(s) of mg.policy_rules are listed under auto_approve in the expected file"
    failed = ("FAIL policy: {} auto_approve rule(s) of mg.policy_rules are not listed under auto_approve in the "
              "expected file: proposals under them are approved without a person")
    unused = ("WARN policy: {} prefix(es) listed under auto_approve in the expected file have no auto_approve rule "
              "in mg.policy_rules")
    db.run("admin", "INSERT INTO mg.policy_rules (path_prefix, category) VALUES (%s, 'auto_approve')", (upper,))
    assert policy(lower) == [failed.format(1), unused.format(1)]
    assert policy(upper) == [passed.format(1)]
    assert policy("CAFE\u0301/") == [passed.format(1)]  # the same letter, decomposed: NFC comes first
    assert policy("Caf\u00c9/") == [passed.format(1)]  # ASCII letters fold everywhere
    # Both rules, which this database keeps apart: one listed prefix does not pass the two.
    db.run("admin", "INSERT INTO mg.policy_rules (path_prefix, category) VALUES (%s, 'auto_approve')", (lower,))
    assert policy(lower) == [failed.format(1)]
    assert policy(lower, upper) == [passed.format(2)]


def test_the_expected_file_reaches_the_database_as_utf8_whatever_the_environment_says(verifier, monkeypatch):
    """The listed prefixes travel to the database as a parameter. With PGCLIENTENCODING=LATIN1 a prefix outside
    Latin-1 could not be encoded, and the run ended in a traceback instead of a report."""
    db = verifier.db
    monkeypatch.setenv("PGCLIENTENCODING", "LATIN1")
    verifier.file.write_text(expected_toml(db, ["\u65e5\u8a18/"]), encoding="utf-8")
    try:
        code, lines = verifier.run()
    finally:
        monkeypatch.delenv("PGCLIENTENCODING")
        verifier.file.write_text(expected_toml(db), encoding="utf-8")
    assert code == 0 and _policy_lines(lines)[1] == (
        "WARN policy: 1 prefix(es) listed under auto_approve in the expected file have no auto_approve rule in "
        "mg.policy_rules")


def test_a_listed_prefix_without_a_rule_warns(verifier):
    """The file says more than the database does: nothing is approved that should not be, and the file is stale."""
    db = verifier.db
    db.run("admin", "INSERT INTO mg.policy_rules (path_prefix, category) VALUES ('Journal/log/', 'auto_approve'), "
                    "('Archive/', 'needs_approval')")
    verifier.file.write_text(expected_toml(db, ["Journal/log/", "Archive/", "Gone/old.md"]), encoding="utf-8")
    code, lines = verifier.run()
    assert code == 0 and _policy_lines(lines) == [
        "PASS policy: all 1 auto_approve rule(s) of mg.policy_rules are listed under auto_approve in the expected "
        "file",
        "WARN policy: 2 prefix(es) listed under auto_approve in the expected file have no auto_approve rule in "
        "mg.policy_rules",
        "PASS policy: claim_timeout_minutes is not 0"]
    code, fails = verifier.failures("--strict")
    assert code == 1 and any(f.startswith("FAIL policy: 2 prefix(es) listed under auto_approve") for f in fails)


@pytest.mark.parametrize(("value", "warned"), [("0", True), ("000", True), ("1", False), ("15", False),
                                                ("zero", False), ("-0", False), (None, False)])
def test_a_claim_timeout_of_zero_warns(verifier, value, warned):
    """0 releases a claim the moment it is taken. Anything mg.release_stale does not read as a number is its
    default of 15 minutes, a missing row too."""
    db = verifier.db
    line = ("policy: claim_timeout_minutes is 0: a claim can be released the moment it is taken, while the writer "
            "that holds it is still writing")
    if value is None:
        db.run("admin", "DELETE FROM mg.settings WHERE key = 'claim_timeout_minutes'")
    else:
        db.run("admin", "UPDATE mg.settings SET value = %s WHERE key = 'claim_timeout_minutes'", (value,))
    code, lines = verifier.run()
    assert code == 0 and (f"WARN {line}" in lines) is warned
    assert ("PASS policy: claim_timeout_minutes is not 0" in lines) is not warned
    code, fails = verifier.failures("--strict")
    assert (f"FAIL {line}" in fails) is warned


@pytest.mark.parametrize(("head", "problem"), [
    ('auto_approve = "Journal/"', "auto_approve must be a list of path prefixes"),
    ("auto_approve = [1]", "auto_approve must be a list of path prefixes"),
    ('auto_approve = [""]', "auto_approve must be a list of path prefixes"),
    (f'auto_approve = ["{"a" * 500}/"]', "auto_approve must be a list of path prefixes"),
    ('auto_approve = ["Journal/", "journal/"]', "auto_approve names a prefix twice"),
    ('auto_aprove = ["Journal/"]', "unknown key(s) auto_aprove (expected roles, consumers, auto_approve)"),
])
def test_a_malformed_auto_approve_key_is_refused_with_exit_2(verifier, head, problem, capsys):
    verifier.file.write_text(head + "\n\n" + expected_toml(verifier.db), encoding="utf-8")
    code, lines = verifier.run()
    assert code == 2 and lines == []
    assert f"memory-gate-verify: refused: expected file: {problem}" in capsys.readouterr().err


def test_auto_approve_written_after_a_table_is_refused_and_the_message_says_where_it_goes(verifier, capsys):
    """In TOML a key after [roles] belongs to that table. The file must not pass as "no prefix listed"."""
    text = expected_toml(verifier.db).replace("[roles]\n", '[roles]\nauto_approve = ["Journal/"]\n')
    verifier.file.write_text(text, encoding="utf-8")
    code, lines = verifier.run()
    assert code == 2 and lines == []
    assert "roles: unknown key(s) auto_approve" in capsys.readouterr().err


def test_the_parser_keeps_the_prefixes_as_written():
    data = {"auto_approve": ["Journal/Log/", "Projects/x.md"], "consumers": {"a": {"role": "r", "scopes": []}}}
    assert verify.parse_expected(data).auto_approve == ("Journal/Log/", "Projects/x.md")
    assert verify.parse_expected({"consumers": data["consumers"]}).auto_approve == ()
    assert verify.policy_key("CAFE\u0301/") == "caf\u00e9/"


def test_tokens_in_the_environment_are_ignored(verifier):
    env = {**verifier.env, "MG_CONSUMER_BOB_TOKEN": "t" * 40, "MG_CONSUMER_OTHER_TOKEN": "u" * 40}
    assert verifier.run(env=env)[0] == 0


def test_the_verifier_changes_nothing(verifier):
    db = verifier.db
    before = db.run("admin", "SELECT count(*) FROM mg.proposals UNION ALL SELECT count(*) FROM mg.outcome_history "
                             "UNION ALL SELECT count(*) FROM mg.notes")
    acl = db.run("admin", "SELECT c.relname, c.relacl::text FROM pg_class c WHERE c.relnamespace = 'mg'::regnamespace "
                          "ORDER BY 1")
    assert verifier.run()[0] == 0
    assert db.run("admin", "SELECT count(*) FROM mg.proposals UNION ALL SELECT count(*) FROM mg.outcome_history "
                           "UNION ALL SELECT count(*) FROM mg.notes") == before
    assert db.run("admin", "SELECT c.relname, c.relacl::text FROM pg_class c "
                           "WHERE c.relnamespace = 'mg'::regnamespace ORDER BY 1") == acl
