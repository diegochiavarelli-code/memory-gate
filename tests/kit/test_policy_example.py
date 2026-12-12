"""The example policy is three files that must say the same thing: MEMORY_POLICY.example.md (for people),
policy_rules.example.sql (for the database) and expected.example.toml (for memory-gate-verify). These tests keep
them in step, and run the SQL against a real database: it makes the rules table equal to the document, says so when
it had to change something (drift), and the rules then behave as the document promises."""

from __future__ import annotations

import re
import tomllib

import pytest
from kitload import KIT

from memory_gate import verify

POLICY = (KIT / "MEMORY_POLICY.example.md").read_text(encoding="utf-8")
SQL = (KIT / "policy_rules.example.sql").read_text(encoding="utf-8")
EXPECTED = KIT / "expected.example.toml"
CATEGORIES = ("needs_approval", "auto_approve", "forbidden")


def document_rules() -> dict[str, str]:
    rows = re.findall(r"^\| `([^`|]+)` \| `(needs_approval|auto_approve|forbidden)` \|", POLICY, flags=re.M)
    return dict(rows)


def sql_rules() -> dict[str, str]:
    return dict(re.findall(r"\('([^']+)',\s*'(needs_approval|auto_approve|forbidden)'\)", SQL))


def statements() -> list[str]:
    """The SQL file split into its statements (it is plain SQL: no psql commands, no dollar quoting)."""
    assert "\\" not in SQL and "$$" not in SQL
    body = "\n".join(line for line in SQL.splitlines() if not line.lstrip().startswith("--"))
    return [s.strip() for s in body.split(";") if s.strip()]


def test_the_document_and_the_sql_hold_the_same_rules():
    assert document_rules() == sql_rules() and len(sql_rules()) == 5
    assert "'daily_proposal_cap', '30'" in SQL and "`30` proposals per consumer" in POLICY


def test_the_document_and_the_expected_file_hold_the_same_consumers():
    expected = verify.load_expected(str(EXPECTED))
    rows = re.findall(r"^\| (\w+) \| `(\w+)` \| ((?:`\w+`(?:, )?)+) \| (yes|no) \|$", POLICY, flags=re.M)
    from_document = {(name, role, frozenset(re.findall(r"`(\w+)`", scopes)), propose == "yes")
                     for name, role, scopes, propose in rows}
    from_file = {(c.name, c.role, c.scopes, c.propose) for c in expected.consumers}
    assert from_document == from_file and len(from_file) == 3
    assert expected.services == {"sync": ("vault_sync",), "approver": ("vault_approver",), "writer": ("vault_writer",)}
    for kind, roles in expected.services.items():
        assert f"CREATE ROLE {roles[0]}" in POLICY and f"IN ROLE mg_{kind};" in POLICY
    # No login role is named like a group role: the verifier would take it for one.
    assert not any(role.startswith("mg_") for role in expected.roles)
    assert tomllib.loads(EXPECTED.read_text(encoding="utf-8"))["consumers"]["carol"]["propose"] is False


def test_the_grants_in_the_document_match_the_consumers_table():
    for name, scopes, propose in (("alice", ("public", "finance"), True), ("bob", ("public",), True),
                                  ("carol", ("public",), False)):
        line = next(ln for ln in POLICY.splitlines() if ln.startswith(f"CREATE ROLE {name} "))
        groups = set(re.search(r"IN ROLE (.+);", line).group(1).replace(" ", "").split(","))
        assert groups == {"mg_reader", *(f"mg_scope_{s}" for s in scopes)} | ({"mg_proposer"} if propose else set())


def apply(db) -> tuple[int, int, list[tuple]]:
    """Run the file as the owner. Returns (rules removed, rules added or changed, rows of the cap statement)."""
    first, cap, listing = statements()
    removed, written = db.run("admin", first)[0]
    changed = db.run("admin", cap)
    assert dict(db.run("admin", listing)) == sql_rules()
    return removed, written, changed


def test_applying_the_sql_makes_the_table_equal_to_the_policy_and_reports_drift(db):
    assert apply(db) == (0, 5, [])  # a fresh database has no rules; the cap is already the default 30
    assert apply(db) == (0, 0, []), "a second run changes nothing: this is what `in step` looks like"
    # Drift: someone opens the reserved area, adds a rule of their own, deletes one and raises the cap.
    db.run("admin", "UPDATE mg.policy_rules SET category = 'auto_approve' WHERE path_prefix = 'Finance/'")
    db.run("admin", "INSERT INTO mg.policy_rules VALUES ('Projects/', 'auto_approve')")
    db.run("admin", "DELETE FROM mg.policy_rules WHERE path_prefix = '_inbox/'")
    db.run("admin", "UPDATE mg.settings SET value = '5000' WHERE key = 'daily_proposal_cap'")
    removed, written, changed = apply(db)
    assert (removed, written) == (1, 2) and changed == [("daily_proposal_cap", "30")]
    assert apply(db) == (0, 0, [])


def test_the_dry_run_of_the_document_changes_nothing(db):
    with db.admin.cursor() as cur:
        db.admin.autocommit = False
        try:
            for statement in statements():
                cur.execute(statement)
        finally:
            db.admin.rollback()
            db.admin.autocommit = True
    assert db.run("admin", "SELECT count(*) FROM mg.policy_rules") == [(0,)]


def test_the_rules_behave_as_the_document_says(db, raises_pg):
    apply(db)
    for path, category in (("Finance/budget.md", "forbidden"), ("finance/BUDGET.md", "forbidden"),
                           ("_inbox/digest-2026-01-10/item.md", "forbidden"), ("VAULT_SCHEMA.md", "forbidden"),
                           ("MEMORY_POLICY.md", "forbidden"), ("Journal/assistant-log/2026-01-10.md", "auto_approve"),
                           ("Journal/2026-01-10.md", "needs_approval"), ("Projects/plan.md", "needs_approval")):
        assert db.one("admin", "SELECT mg.category(%s)", (path,)) == category, path
    with raises_pg("MG403"):
        db.run("gate_bob", "SELECT mg.propose('text', 'Finance/budget.md')")
    with raises_pg("MG403"):
        db.run("gate_bob", "SELECT mg.propose('text', 'VAULT_SCHEMA.md')")
    waiting = db.one("gate_bob", "SELECT mg.propose('text', 'Projects/plan.md')")
    logged = db.one("gate_bob", "SELECT mg.propose('text', 'Journal/assistant-log/2026-01-10.md')")
    states = dict((row[0], row[1:]) for row in db.run(
        "admin", "SELECT proposal_id, decision, execution, decided_by FROM mg.outcomes"))
    assert states[waiting] == ("pending", "none", None)
    assert states[logged] == ("approved", "queued", "policy")
    # The policy decides only for a proposer that reads nothing but `public`, as gate_bob does. The same proposal
    # from gate_alice, which reads `finance` too, waits for a person like any other.
    careful = db.one("gate_alice", "SELECT mg.propose('text', 'Journal/assistant-log/2026-01-10.md')")
    assert db.run("admin", "SELECT decision, execution, decided_by FROM mg.outcomes WHERE proposal_id = %s",
                  (careful,)) == [("pending", "none", None)]


def test_every_statement_is_one_the_owner_role_alone_can_run(db, raises_pg):
    for who in ("gate_alice", "approver", "writer", "sync"):
        with raises_pg("42501"):
            db.run(who, statements()[0])


@pytest.mark.parametrize("category", CATEGORIES)
def test_the_document_explains_every_category_it_uses(category):
    assert f"`{category}`" in POLICY


def test_the_expected_file_lists_the_auto_approve_rules_of_the_sql_and_no_other():
    """What the policy may approve without a person is written twice, once for the database and once for the
    verifier: a rule in the first and not in the second fails every run of the verifier."""
    expected = verify.load_expected(str(EXPECTED))
    in_sql = {prefix for prefix, category in sql_rules().items() if category == "auto_approve"}
    assert set(expected.auto_approve) == in_sql == {"Journal/assistant-log/"}


def test_the_verifier_accepts_the_example_policy_and_fails_on_one_more_auto_approve_rule(db):
    apply(db)
    expected = verify.load_expected(str(EXPECTED))

    def policy() -> list[str]:
        report = verify.Report()
        with db.admin.cursor() as cur:
            verify.check_policy(cur, expected, report)
        return [check.line() for check in report.checks]

    assert policy() == [
        "PASS policy: all 1 auto_approve rule(s) of mg.policy_rules are listed under auto_approve in the expected "
        "file", "PASS policy: claim_timeout_minutes is not 0"]
    db.run("admin", "INSERT INTO mg.policy_rules VALUES ('Projects/', 'auto_approve')")
    assert policy()[0] == ("FAIL policy: 1 auto_approve rule(s) of mg.policy_rules are not listed under auto_approve "
                           "in the expected file: proposals under them are approved without a person")
