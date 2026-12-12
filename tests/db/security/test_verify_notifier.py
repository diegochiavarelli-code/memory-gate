"""memory-gate-verify and the notifier: mg_notifier is a core group with its own row of the matrix, the expected
file may name notifier login roles, and such a role must hold exactly what the group holds.

The standing setup of test_verify.py has no notifier role, and stays healthy that way. Here a notifier role exists
for the length of one test (the `notifier` fixture).
"""

from __future__ import annotations

import secrets
from pathlib import Path

import psycopg2
import pytest
from psycopg2 import sql
from psycopg2.extensions import make_dsn
from test_verify import PROBED, Verifier, broken, expected_toml

from memory_gate import verify


def with_notifier(db, tmp_path, role: str) -> Verifier:
    """The verifier of test_verify.py, with `role` named as the notifier in the expected file."""
    verifier = Verifier(db, tmp_path)
    text = expected_toml(db).replace("[roles]\n", f'[roles]\nnotifier = "{role}"\n', 1)
    assert f'notifier = "{role}"' in text
    verifier.file.write_text(text, encoding="utf-8")
    return verifier


def test_the_expected_file_takes_an_optional_notifier():
    base = {"consumers": {"alice": {"role": "alice", "scopes": ["public"]}}}
    assert verify.parse_expected(base).services == {}
    one = verify.parse_expected({**base, "roles": {"notifier": "vault_notifier"}})
    assert one.services == {"notifier": ("vault_notifier",)} and "vault_notifier" in one.roles
    assert verify.expected_groups(one)["vault_notifier"] == ["mg_notifier"]
    two = verify.parse_expected({**base, "roles": {"notifier": ["n1", "n2"], "approver": "vault_approver"}})
    assert verify.expected_groups(two) == {"alice": ["mg_reader", "mg_scope_public"], "n1": ["mg_notifier"],
                                           "n2": ["mg_notifier"], "vault_approver": ["mg_approver"]}
    # One login role, one job: the approver's role cannot also be listed as the notifier.
    with pytest.raises(verify.VerifyConfigError, match="same login role"):
        verify.parse_expected({**base, "roles": {"notifier": "x", "approver": "x"}})
    with pytest.raises(verify.VerifyConfigError, match="expected sync, approver, writer, notifier"):
        verify.parse_expected({**base, "roles": {"notifer": "x"}})


def test_the_notifier_group_is_in_the_matrix_with_two_privileges_and_the_approver_has_the_function():
    assert "mg_notifier" in verify.CORE_GROUPS and set(verify.EXPECTED_PRIVILEGES) == set(verify.CORE_GROUPS)
    assert verify.EXPECTED_PRIVILEGES["mg_notifier"] == {"USAGE on schema mg",
                                                         "EXECUTE on mg.pending_summary(integer)"}
    holders = {g for g, held in verify.EXPECTED_PRIVILEGES.items() if "EXECUTE on mg.pending_summary(integer)" in held}
    assert holders == {"mg_notifier", "mg_approver"}
    assert "mg.pending_summary(integer)" in verify.FORBIDDEN_FUNCTIONS  # probed as every consumer


def test_a_healthy_database_with_a_notifier_passes(notifier, notes, tmp_path):
    verifier = with_notifier(notes, tmp_path, notifier)
    code, lines = verifier.run()
    assert code == 0 and [line for line in lines if line.startswith("FAIL")] == []
    assert "PASS privileges: mg_notifier holds exactly its 2 documented privilege(s)" in lines
    assert "PASS privileges: mg_approver holds exactly its 7 documented privilege(s)" in lines
    assert f"PASS memberships notifier: {notifier} is in mg_notifier" in lines
    assert f"PASS memberships notifier: {notifier} holds no other mg_* role" in lines
    # sync, approver, two writers, six consumers and the notifier.
    assert any(line.startswith("PASS privileges: the 11 configured login role(s) hold nothing in mg beyond")
               for line in lines)
    assert sum(1 for line in lines if line.startswith("PASS probes")) == 5 * len(PROBED)
    # Still only the two standing warnings, about proposer and proposer2 and about the consumer without a DSN: the
    # notifier is named, so it is no stranger.
    warnings = [line for line in lines if line.startswith("WARN")]
    assert len(warnings) == 2 and "2 login role(s) hold mg_* roles" in warnings[0] and notifier not in warnings[0]
    assert warnings[1].startswith("WARN probes gate_carol: MG_CONSUMER_GATE_CAROL_DSN is not set")


def test_a_notifier_with_one_extra_privilege_fails(notifier, notes, tmp_path):
    db = notes
    verifier = with_notifier(db, tmp_path, notifier)
    role = sql.Identifier(notifier)
    with broken(db, verifier, [sql.SQL("GRANT SELECT ON mg.approval_queue TO {}").format(role)],
                [sql.SQL("REVOKE SELECT ON mg.approval_queue FROM {}").format(role)]):
        code, fails = verifier.failures()
        assert code == 1 and fails == [
            f"FAIL privileges: {notifier} holds 1 privilege(s) in mg beyond its expected group(s) mg_notifier: "
            "SELECT on mg.approval_queue"]
        # The grant is real: this role now reads the text of every pending proposal.
        db.one("proposer", "SELECT mg.propose('text for the approver only', 'Projects/roadmap.md')")
        assert db.one("notifier", "SELECT body FROM mg.approval_queue") == "text for the approver only"


def test_a_notifier_that_is_also_an_approver_or_reads_a_scope_is_reported(notifier, notes, tmp_path):
    db = notes
    verifier = with_notifier(db, tmp_path, notifier)
    role = sql.Identifier(notifier)
    with broken(db, verifier, [sql.SQL("GRANT mg_approver, mg_scope_finance TO {}").format(role)],
                [sql.SQL("REVOKE mg_approver, mg_scope_finance FROM {}").format(role)]):
        code, lines = verifier.run()
        assert code == 1
        assert f"WARN memberships notifier: {notifier} also holds mg_approver, mg_scope_finance" in lines
        fails = [line for line in lines if line.startswith("FAIL")]
        assert len(fails) == 1 and fails[0].startswith(
            f"FAIL privileges: {notifier} holds 5 privilege(s) in mg beyond its expected group(s) mg_notifier: ")
        assert "SELECT on mg.approval_queue" in fails[0] and "EXECUTE on mg.decide(bigint,text,integer)" in fails[0]


def test_a_role_named_as_notifier_that_is_not_in_the_group_fails(notes, tmp_path):
    verifier = with_notifier(notes, tmp_path, notes.role("gate_nobody"))
    code, fails = verifier.failures()
    assert code == 1 and fails == [f"FAIL memberships notifier: {notes.role('gate_nobody')} is not in mg_notifier"]


def test_a_notifier_the_file_does_not_name_is_a_stranger(notifier, notes, tmp_path):
    verifier = Verifier(notes, tmp_path)
    code, lines = verifier.run()
    warnings = [line for line in lines if line.startswith("WARN memberships")]
    assert code == 0 and len(warnings) == 1
    assert "3 login role(s) hold mg_* roles but are not in the expected file" in warnings[0] and notifier in warnings[0]
    assert verifier.failures("--strict")[0] == 1


def test_drift_on_the_notifier_group_is_detected(notes, tmp_path):
    db = notes
    verifier = Verifier(db, tmp_path)
    with broken(db, verifier,
                ["GRANT SELECT ON mg.proposals TO mg_notifier",
                 "REVOKE EXECUTE ON FUNCTION mg.pending_summary(integer) FROM mg_approver"],
                ["REVOKE SELECT ON mg.proposals FROM mg_notifier",
                 "GRANT EXECUTE ON FUNCTION mg.pending_summary(integer) TO mg_approver"]):
        code, fails = verifier.failures()
        assert code == 1 and fails == [
            "FAIL privileges: mg_approver: 1 missing: EXECUTE on mg.pending_summary(integer)",
            "FAIL privileges: mg_notifier: 1 extra: SELECT on mg.proposals"]
    with broken(db, verifier, ["ALTER ROLE mg_notifier LOGIN"], ["ALTER ROLE mg_notifier NOLOGIN"]):
        code, fails = verifier.failures()
        assert code == 1 and len(fails) == 1 and "mg_notifier" in fails[0]
        assert fails[0].startswith("FAIL catalog: group role(s) that can log in")


def test_a_consumer_made_a_member_of_mg_notifier_is_detected(notes, tmp_path):
    db = notes
    verifier = Verifier(db, tmp_path)
    role = sql.Identifier(db.role("gate_bob"))
    with broken(db, verifier, [sql.SQL("GRANT mg_notifier TO {}").format(role)],
                [sql.SQL("REVOKE mg_notifier FROM {}").format(role)]):
        code, fails = verifier.failures()
        assert code == 1
        assert "FAIL memberships gate_bob: is also in mg_notifier" in fails
        assert "FAIL probes gate_bob: may execute mg.pending_summary(integer)" in fails
        assert (f"FAIL privileges: {db.role('gate_bob')} holds 1 privilege(s) in mg beyond its expected group(s) "
                "mg_reader, mg_proposer, mg_scope_public: EXECUTE on mg.pending_summary(integer) "
                "(through mg_notifier)") in fails


def test_the_function_granted_to_a_consumer_directly_is_detected(notes, tmp_path):
    db = notes
    verifier = Verifier(db, tmp_path)
    role = sql.Identifier(db.role("bob"))
    grant = sql.SQL("GRANT EXECUTE ON FUNCTION mg.pending_summary(integer) TO {}").format(role)
    revoke = sql.SQL("REVOKE EXECUTE ON FUNCTION mg.pending_summary(integer) FROM {}").format(role)
    with broken(db, verifier, [grant], [revoke]):
        code, fails = verifier.failures()
        assert code == 1 and "FAIL probes bob: may execute mg.pending_summary(integer)" in fails
        assert any(f.startswith(f"FAIL privileges: {db.role('bob')} holds 1 privilege(s) in mg beyond") for f in fails)


def test_a_database_upgraded_without_the_fourth_schema_file_fails(notes, tmp_path):
    """The code knows mg_notifier, the database got only 001 to 003: the verifier says which grants are missing
    instead of passing on a schema it does not match. (The role exists: roles are cluster-wide.)"""
    params = notes.cluster.admin_params
    name = f"mg_three_{secrets.token_hex(6)}"
    schema = Path(__file__).resolve().parents[3] / "schema"
    server = psycopg2.connect(**params)
    server.autocommit = True
    try:
        with server.cursor() as cur:
            cur.execute(sql.SQL("CREATE DATABASE {}").format(sql.Identifier(name)))
        conn = psycopg2.connect(**{**params, "dbname": name})
        conn.autocommit = True
        old = type(notes)(cluster=notes.cluster, name=name, admin=conn)
        try:
            for file in ("001_core.sql", "002_proposals.sql", "003_outcomes.sql"):
                old.run("admin", (schema / file).read_text(encoding="utf-8"))
            for scope in ("finance", "journal"):
                old.run("admin", "SELECT mg.scope_add(%s)", (scope,))
            verifier = Verifier(old, tmp_path)
            verifier.env["MG_VERIFY_ADMIN_DSN"] = make_dsn(**{**params, "dbname": name})
            code, fails = verifier.failures()
            assert code == 1 and fails == [
                "FAIL privileges: mg_approver: 1 missing: EXECUTE on mg.pending_summary(integer)",
                "FAIL privileges: mg_notifier: 2 missing: EXECUTE on mg.pending_summary(integer), USAGE on schema mg"]
        finally:
            old.close()
    finally:
        with server.cursor() as cur:
            cur.execute(sql.SQL("DROP DATABASE IF EXISTS {} WITH (FORCE)").format(sql.Identifier(name)))
        server.close()
