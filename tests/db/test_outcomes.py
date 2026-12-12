"""Outcomes: approval, claimed writes, compare-and-swap on the revision, append-only history."""

from __future__ import annotations

import secrets
import threading

import psycopg2
import pytest
from psycopg2 import sql

INSUFFICIENT_PRIVILEGE = "42501"
NOT_FOUND = "MG404"
APPEND_ONLY = "MG405"
REVISION_CONFLICT = "MG409"
NOT_ALLOWED = "MG422"
CLAIMED_BY_OTHER = "MG423"


def propose(db, target="Projects/roadmap.md", who="proposer"):
    return db.one(who, "SELECT mg.propose(%s, %s)", ("Add a line.", target))


def state(db, pid):
    return db.run("admin", "SELECT decision, execution, revision FROM mg.outcomes WHERE proposal_id = %s", (pid,))[0]


def history(db, pid):
    return db.run(
        "admin",
        "SELECT revision, decision, execution, actor FROM mg.outcome_history WHERE proposal_id = %s ORDER BY id",
        (pid,),
    )


def decide(db, pid, decision, rev, who="approver"):
    return db.one(who, "SELECT mg.decide(%s, %s, %s)", (pid, decision, rev))


def claim(db, pid, rev, who="writer"):
    return db.one(who, "SELECT mg.claim(%s, %s)", (pid, rev))


def mark_written(db, pid, rev, who="writer"):
    return db.one(who, "SELECT mg.mark_written(%s, %s, %s)", (pid, rev, "ref-1"))


def mark_failed(db, pid, rev, who="writer"):
    return db.one(who, "SELECT mg.mark_failed(%s, %s, %s)", (pid, rev, "base hash mismatch"))


def requeue(db, pid, rev, who="approver"):
    return db.one(who, "SELECT mg.requeue(%s, %s)", (pid, rev))


def release_stale(db, pid, rev, who="approver"):
    return db.one(who, "SELECT mg.release_stale(%s, %s)", (pid, rev))


def claimed(db):
    """A proposal approved and claimed by `writer`: approved/writing at revision 3."""
    pid = propose(db)
    decide(db, pid, "approved", 1)
    claim(db, pid, 2)
    return pid


def test_outcome_row_created_pending_with_history(db):
    pid = propose(db)
    assert state(db, pid) == ("pending", "none", 1)
    # The actor of the birth row is the login role that proposed (session_user), not the function owner.
    assert history(db, pid) == [(1, "pending", "none", db.role("proposer"))]


def test_auto_approve_goes_to_write_queue_decided_by_policy(db):
    db.run("admin", "INSERT INTO mg.policy_rules VALUES ('Journal/inbox/', 'auto_approve')")
    pid = propose(db, target="Journal/inbox/idea.md")  # `proposer` reads no reserved scope: see the tests at the end
    assert db.run("admin", "SELECT decided_by FROM mg.outcomes WHERE proposal_id = %s", (pid,)) == [("policy",)]
    assert state(db, pid) == ("approved", "queued", 1)
    assert db.run("writer", "SELECT proposal_id, revision, target_path FROM mg.write_queue") == [
        (pid, 1, "Journal/inbox/idea.md")
    ]
    assert db.run("approver", "SELECT proposal_id FROM mg.approval_queue") == []


def test_full_flow_queued_writing_written(db):
    pid = propose(db)
    assert db.run("approver", "SELECT proposal_id, revision, body FROM mg.approval_queue") == [(pid, 1, "Add a line.")]
    assert decide(db, pid, "approved", 1) == 2
    assert db.run("approver", "SELECT proposal_id FROM mg.approval_queue") == []
    assert db.run("writer", "SELECT proposal_id, revision, body FROM mg.write_queue") == [(pid, 2, "Add a line.")]

    assert claim(db, pid, 2) == 3
    assert state(db, pid) == ("approved", "writing", 3)
    assert db.run("writer", "SELECT proposal_id FROM mg.write_queue") == []
    assert db.run("writer", "SELECT proposal_id, revision, target_path, body FROM mg.my_claims") == [
        (pid, 3, "Projects/roadmap.md", "Add a line.")
    ]
    assert db.run("writer2", "SELECT proposal_id FROM mg.my_claims") == []
    assert db.run("approver", "SELECT execution, claimed_by FROM mg.approved_unwritten") == [
        ("writing", db.role("writer"))
    ]

    assert mark_written(db, pid, 3) == 4
    assert state(db, pid) == ("approved", "written", 4)
    assert db.run("writer", "SELECT proposal_id FROM mg.my_claims") == []
    assert db.run("approver", "SELECT proposal_id FROM mg.approved_unwritten") == []
    row = db.run(
        "admin", "SELECT decided_by, claimed_by, written_ref FROM mg.outcomes WHERE proposal_id = %s", (pid,)
    )
    assert row == [(db.role("approver"), db.role("writer"), "ref-1")]
    assert [h[2:] for h in history(db, pid)] == [
        ("none", db.role("proposer")),
        ("queued", db.role("approver")),
        ("writing", db.role("writer")),
        ("written", db.role("writer")),
    ]
    assert db.one(
        "admin", "SELECT claimed_by FROM mg.outcome_history WHERE proposal_id = %s AND revision = 3", (pid,)
    ) == db.role("writer")


def test_reject_pending(db):
    pid = propose(db)
    assert decide(db, pid, "rejected", 1) == 2
    assert state(db, pid) == ("rejected", "none", 2)


def test_reject_during_writing_is_refused(db, raises_pg):
    pid = claimed(db)
    with raises_pg(NOT_ALLOWED) as info:
        decide(db, pid, "rejected", 3)
    assert "write is in progress" in str(info.value)
    assert state(db, pid) == ("approved", "writing", 3)


def test_mark_written_or_failed_from_queued_is_refused(db, raises_pg):
    pid = propose(db)
    decide(db, pid, "approved", 1)
    with raises_pg(NOT_ALLOWED):
        mark_written(db, pid, 2)
    with raises_pg(NOT_ALLOWED):
        mark_failed(db, pid, 2)
    assert state(db, pid) == ("approved", "queued", 2)


def test_only_the_claiming_writer_can_finish(db, raises_pg):
    pid = claimed(db)
    with raises_pg(CLAIMED_BY_OTHER):
        mark_written(db, pid, 3, who="writer2")
    with raises_pg(CLAIMED_BY_OTHER):
        mark_failed(db, pid, 3, who="writer2")
    assert mark_written(db, pid, 3) == 4


def test_concurrent_claims_only_one_wins(db):
    pid = propose(db)
    decide(db, pid, "approved", 1)
    conns = []
    for who in ("writer", "writer2") * 3:
        role, password = db.cluster.logins[who]
        conn = psycopg2.connect(**{**db.cluster.admin_params, "dbname": db.name, "user": role, "password": password})
        conn.autocommit = True
        conns.append((who, conn))
    barrier = threading.Barrier(len(conns))
    results = []

    def worker(who, conn):
        barrier.wait()
        try:
            with conn.cursor() as cur:
                cur.execute("SELECT mg.claim(%s, 2)", (pid,))
                results.append(("ok", who, cur.fetchone()[0]))
        except psycopg2.Error as exc:
            results.append(("error", who, exc.pgcode))

    threads = [threading.Thread(target=worker, args=c) for c in conns]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    for _, conn in conns:
        conn.close()

    winners = [r for r in results if r[0] == "ok"]
    assert len(winners) == 1 and winners[0][2] == 3
    assert all(r[2] == REVISION_CONFLICT for r in results if r[0] == "error")
    assert state(db, pid) == ("approved", "writing", 3)
    claimer = db.one("admin", "SELECT claimed_by FROM mg.outcomes WHERE proposal_id = %s", (pid,))
    assert claimer == db.role(winners[0][1])


def test_release_stale_before_timeout_is_refused(db, raises_pg):
    pid = claimed(db)
    assert db.one("admin", "SELECT value FROM mg.settings WHERE key = 'claim_timeout_minutes'") == "15"
    with raises_pg(NOT_ALLOWED) as info:
        release_stale(db, pid, 3)
    assert "not stale yet" in str(info.value)
    assert state(db, pid) == ("approved", "writing", 3)


def test_release_stale_after_timeout_then_requeue_or_reject(db, raises_pg):
    pid = claimed(db)
    db.run("admin", "UPDATE mg.settings SET value = '0' WHERE key = 'claim_timeout_minutes'")
    assert release_stale(db, pid, 3) == 4
    assert state(db, pid) == ("approved", "failed", 4)
    assert db.run("approver", "SELECT execution, failure_reason FROM mg.approved_unwritten") == [
        ("failed", "stale claim")
    ]
    # The dead writer can no longer finish.
    with raises_pg(NOT_ALLOWED):
        mark_written(db, pid, 4)
    assert requeue(db, pid, 4) == 5
    assert db.one("admin", "SELECT claimed_by FROM mg.outcomes WHERE proposal_id = %s", (pid,)) is None
    assert claim(db, pid, 5, who="writer2") == 6
    db.run("admin", "UPDATE mg.settings SET value = '0' WHERE key = 'claim_timeout_minutes'")
    assert release_stale(db, pid, 6) == 7
    assert decide(db, pid, "rejected", 7) == 8
    assert state(db, pid) == ("rejected", "none", 8)


def test_non_numeric_settings_fall_back_to_defaults(db, raises_pg):
    """A broken settings value must not turn into a cast error: the defaults apply (15 minutes, 30 per day)."""
    pid = claimed(db)
    db.run("admin", "UPDATE mg.settings SET value = 'soon' WHERE key = 'claim_timeout_minutes'")
    with raises_pg(NOT_ALLOWED) as info:
        release_stale(db, pid, 3)
    assert "not stale yet" in str(info.value)
    db.run("admin", "UPDATE mg.settings SET value = 'many' WHERE key = 'daily_proposal_cap'")
    new_id = db.one("proposer", "SELECT mg.propose(%s, %s)", ("text", "Projects/after-broken-cap.md"))
    assert new_id is not None


def test_release_stale_only_from_writing(db, raises_pg):
    db.run("admin", "UPDATE mg.settings SET value = '0' WHERE key = 'claim_timeout_minutes'")
    pid = propose(db)
    with raises_pg(NOT_ALLOWED):
        release_stale(db, pid, 1)
    decide(db, pid, "approved", 1)
    with raises_pg(NOT_ALLOWED):
        release_stale(db, pid, 2)


def test_stale_revision_is_rejected_and_changes_nothing(db, raises_pg):
    pid = propose(db)
    decide(db, pid, "approved", 1)
    for call in (
        lambda: decide(db, pid, "rejected", 1),
        lambda: claim(db, pid, 1),
        lambda: claim(db, pid, 3),
        lambda: db.one("approver", "SELECT mg.decide(%s, 'rejected', NULL)", (pid,)),
    ):
        with raises_pg(REVISION_CONFLICT):
            call()
    assert state(db, pid) == ("approved", "queued", 2)
    claim(db, pid, 2)
    for call in (lambda: mark_written(db, pid, 2), lambda: mark_failed(db, pid, 4)):
        with raises_pg(REVISION_CONFLICT):
            call()
    assert state(db, pid) == ("approved", "writing", 3)
    assert len(history(db, pid)) == 3


def test_unknown_proposal_is_reported(db, raises_pg):
    with raises_pg(NOT_FOUND):
        decide(db, 999, "approved", 1)
    with raises_pg(NOT_FOUND):
        claim(db, 999, 1)


def _written(db, pid):
    decide(db, pid, "approved", 1)
    claim(db, pid, 2)
    mark_written(db, pid, 3)


@pytest.mark.parametrize(
    "setup, attempt",
    [
        (lambda db, pid: decide(db, pid, "rejected", 1), lambda db, pid: decide(db, pid, "approved", 2)),
        (_written, lambda db, pid: decide(db, pid, "rejected", 4)),
        (lambda db, pid: None, lambda db, pid: mark_written(db, pid, 1)),
        (lambda db, pid: None, lambda db, pid: mark_failed(db, pid, 1)),
        (lambda db, pid: None, lambda db, pid: claim(db, pid, 1)),
        (lambda db, pid: decide(db, pid, "approved", 1), lambda db, pid: decide(db, pid, "approved", 2)),
        (_written, lambda db, pid: claim(db, pid, 4)),
        (lambda db, pid: decide(db, pid, "rejected", 1), lambda db, pid: claim(db, pid, 2)),
        (lambda db, pid: decide(db, pid, "approved", 1), lambda db, pid: requeue(db, pid, 2)),
        (
            lambda db, pid: (decide(db, pid, "approved", 1), claim(db, pid, 2)),
            lambda db, pid: claim(db, pid, 3, who="writer2"),
        ),
        (
            lambda db, pid: (decide(db, pid, "approved", 1), claim(db, pid, 2)),
            lambda db, pid: requeue(db, pid, 3),
        ),
        (lambda db, pid: None, lambda db, pid: decide(db, pid, "pending", 1)),
    ],
    ids=[
        "rejected-to-approved",
        "written-to-rejected",
        "pending-to-written",
        "pending-to-failed",
        "pending-to-writing",
        "approved-twice",
        "written-to-writing",
        "rejected-to-writing",
        "requeue-queued",
        "claim-twice",
        "requeue-writing",
        "back-to-pending",
    ],
)
def test_forbidden_transitions_raise(db, setup, attempt, raises_pg):
    pid = propose(db)
    setup(db, pid)
    before, rows = state(db, pid), len(history(db, pid))
    with raises_pg(NOT_ALLOWED):
        attempt(db, pid)
    assert state(db, pid) == before
    assert len(history(db, pid)) == rows


def test_queued_write_can_still_be_rejected(db):
    pid = propose(db)
    decide(db, pid, "approved", 1)
    assert db.run("approver", "SELECT proposal_id, execution FROM mg.approved_unwritten") == [(pid, "queued")]
    assert decide(db, pid, "rejected", 2) == 3
    assert state(db, pid) == ("rejected", "none", 3)
    assert db.run("writer", "SELECT proposal_id FROM mg.write_queue") == []


def test_failed_write_can_be_requeued_then_written_or_rejected(db):
    pid = claimed(db)
    assert mark_failed(db, pid, 3) == 4
    assert db.run("approver", "SELECT execution, failure_reason FROM mg.approved_unwritten") == [
        ("failed", "base hash mismatch")
    ]
    assert db.run("writer", "SELECT proposal_id FROM mg.write_queue") == []
    assert requeue(db, pid, 4) == 5
    assert db.run("writer", "SELECT proposal_id, revision FROM mg.write_queue") == [(pid, 5)]
    claim(db, pid, 5)
    assert mark_failed(db, pid, 6) == 7
    assert decide(db, pid, "rejected", 7) == 8
    assert state(db, pid) == ("rejected", "none", 8)


def test_writer_cannot_decide_requeue_or_release(db, raises_pg):
    pid = propose(db)
    with raises_pg(INSUFFICIENT_PRIVILEGE):
        decide(db, pid, "approved", 1, who="writer")
    with raises_pg(INSUFFICIENT_PRIVILEGE):
        requeue(db, pid, 1, who="writer")
    with raises_pg(INSUFFICIENT_PRIVILEGE):
        release_stale(db, pid, 1, who="writer")
    assert state(db, pid) == ("pending", "none", 1)


def test_approver_cannot_claim_or_mark_written_or_failed(db, raises_pg):
    pid = propose(db)
    decide(db, pid, "approved", 1)
    with raises_pg(INSUFFICIENT_PRIVILEGE):
        claim(db, pid, 2, who="approver")
    claim(db, pid, 2)
    with raises_pg(INSUFFICIENT_PRIVILEGE):
        mark_written(db, pid, 3, who="approver")
    with raises_pg(INSUFFICIENT_PRIVILEGE):
        mark_failed(db, pid, 3, who="approver")
    assert state(db, pid) == ("approved", "writing", 3)


@pytest.mark.parametrize(
    "query",
    [
        "SELECT mg.decide(1, 'approved', 1)",
        "SELECT mg.requeue(1, 1)",
        "SELECT mg.release_stale(1, 1)",
        "SELECT mg.claim(1, 1)",
        "SELECT mg.mark_written(1, 1, 'x')",
        "SELECT mg.mark_failed(1, 1, 'x')",
        "SELECT * FROM mg.approval_queue",
        "SELECT * FROM mg.approved_unwritten",
        "SELECT * FROM mg.write_queue",
        "SELECT * FROM mg.my_claims",
        "UPDATE mg.outcomes SET decision = 'approved'",
    ],
)
def test_proposer_cannot_decide_claim_mark_or_see_queues(db, query, raises_pg):
    propose(db)
    with raises_pg(INSUFFICIENT_PRIVILEGE):
        db.run("proposer", query)


def test_queues_are_separated_between_writer_and_approver(db, raises_pg):
    propose(db)
    for who, view in (
        ("writer", "approval_queue"),
        ("writer", "approved_unwritten"),
        ("approver", "write_queue"),
        ("approver", "my_claims"),
    ):
        with raises_pg(INSUFFICIENT_PRIVILEGE):
            db.run(who, f"SELECT * FROM mg.{view}")


@pytest.mark.parametrize("who", ["approver", "writer"])
@pytest.mark.parametrize(
    "query",
    [
        "UPDATE mg.outcomes SET decision = 'approved', execution = 'queued', revision = revision + 1",
        "DELETE FROM mg.outcomes",
        "SELECT * FROM mg.outcomes",
        "SELECT * FROM mg.outcome_history",
        "INSERT INTO mg.outcome_history (proposal_id, revision, decision, execution) VALUES (1, 9, 'approved', 'written')",
        "SELECT * FROM mg.proposals",
        "SELECT * FROM mg.notes",
        "UPDATE mg.settings SET value = '0' WHERE key = 'claim_timeout_minutes'",
    ],
)
def test_approver_and_writer_have_no_direct_table_access(db, who, query, raises_pg):
    propose(db)
    with raises_pg(INSUFFICIENT_PRIVILEGE):
        db.run(who, query)


def test_outcome_history_grows_on_every_change(db):
    pid = claimed(db)
    mark_failed(db, pid, 3)
    requeue(db, pid, 4)
    claim(db, pid, 5)
    mark_written(db, pid, 6)
    assert [h[:3] for h in history(db, pid)] == [
        (1, "pending", "none"),
        (2, "approved", "queued"),
        (3, "approved", "writing"),
        (4, "approved", "failed"),
        (5, "approved", "queued"),
        (6, "approved", "writing"),
        (7, "approved", "written"),
    ]


def test_outcome_history_is_append_only_even_for_owner(db, raises_pg):
    pid = propose(db)
    decide(db, pid, "approved", 1)
    with raises_pg(APPEND_ONLY):
        db.run("admin", "UPDATE mg.outcome_history SET decision = 'rejected'")
    with raises_pg(APPEND_ONLY):
        db.run("admin", "DELETE FROM mg.outcome_history")
    with raises_pg(APPEND_ONLY):
        db.run("admin", "TRUNCATE mg.outcome_history")
    assert len(history(db, pid)) == 2


def test_outcomes_cannot_be_deleted_or_truncated_even_by_owner(db, raises_pg):
    pid = propose(db)
    with raises_pg(APPEND_ONLY):
        db.run("admin", "DELETE FROM mg.outcomes WHERE proposal_id = %s", (pid,))
    with raises_pg(APPEND_ONLY):
        db.run("admin", "TRUNCATE mg.outcomes")
    assert state(db, pid) == ("pending", "none", 1)


def test_owner_direct_updates_are_still_validated(db, raises_pg):
    pid = propose(db)
    with raises_pg(REVISION_CONFLICT):
        db.run("admin", "UPDATE mg.outcomes SET decision = 'rejected' WHERE proposal_id = %s", (pid,))
    with raises_pg(NOT_ALLOWED):
        db.run(
            "admin",
            "UPDATE mg.outcomes SET execution = 'written', revision = revision + 1 WHERE proposal_id = %s",
            (pid,),
        )
    decide(db, pid, "approved", 1)
    # Even the owner cannot skip the claim, nor enter writing without recording who claimed.
    with raises_pg(NOT_ALLOWED):
        db.run(
            "admin",
            "UPDATE mg.outcomes SET execution = 'written', revision = revision + 1 WHERE proposal_id = %s",
            (pid,),
        )
    with raises_pg("23514"):
        db.run(
            "admin",
            "UPDATE mg.outcomes SET execution = 'writing', revision = revision + 1 WHERE proposal_id = %s",
            (pid,),
        )
    assert state(db, pid) == ("approved", "queued", 2)


def test_my_proposals_reports_current_state(db):
    pid = propose(db)
    _written(db, pid)
    assert db.run("proposer", "SELECT id, decision, execution, revision FROM mg.my_proposals()") == [
        (pid, "approved", "written", 4)
    ]


# ------------------------------------------- auto_approve: only for a proposer that reads nothing but `public`

AUTO_RULE = "INSERT INTO mg.policy_rules VALUES ('Journal/inbox/', 'auto_approve')"
AUTO_TARGET = "Journal/inbox/idea.md"
BY_POLICY = ("approved", "queued", "policy")
WAITS = ("pending", "none", None)


def born(db, who, target=AUTO_TARGET):
    """Proposes as `who` and returns (decision, execution, decided_by) of the outcome that was born."""
    pid = propose(db, target=target, who=who)
    return db.run("admin", "SELECT decision, execution, decided_by FROM mg.outcomes WHERE proposal_id = %s", (pid,))[0]


def public_only(db, role):
    return db.one("admin", "SELECT mg.public_only(%s)", (role,))


def test_auto_approve_applies_to_a_proposer_that_reads_only_the_public_scope(db):
    db.run("admin", AUTO_RULE)
    assert born(db, "gate_bob") == BY_POLICY  # reader and proposer, member of mg_scope_public only
    assert born(db, "proposer") == BY_POLICY  # proposer only: it reads no scope at all
    assert public_only(db, db.role("gate_bob")) is True and public_only(db, db.role("proposer")) is True
    assert db.one("writer", "SELECT count(*) FROM mg.write_queue") == 2
    assert db.run("approver", "SELECT proposal_id FROM mg.approval_queue") == []
    assert born(db, "gate_bob", target="Journal/other.md") == WAITS  # outside the prefix nothing has changed


def test_auto_approve_does_not_apply_to_a_proposer_with_a_reserved_scope(db):
    """gate_alice reads `finance`: text of that scope could travel in its proposal, so a person looks at it."""
    db.run("admin", AUTO_RULE)
    pid = propose(db, target=AUTO_TARGET, who="gate_alice")
    assert state(db, pid) == ("pending", "none", 1)
    assert db.run("admin", "SELECT decided_by, decided_at FROM mg.outcomes WHERE proposal_id = %s", (pid,)) == [
        (None, None)]
    assert history(db, pid) == [(1, "pending", "none", db.role("gate_alice"))]
    assert db.run("writer", "SELECT proposal_id FROM mg.write_queue") == []
    assert db.run("approver", "SELECT proposal_id, consumer FROM mg.approval_queue") == [(pid, db.role("gate_alice"))]
    # The proposer sees what it sees of any proposal that waits: its own decision and execution, and no reason.
    assert db.run("gate_alice", "SELECT id, decision, execution, revision, decided_at FROM mg.my_proposals()") == [
        (pid, "pending", "none", 1, None)]
    # A person decides, and from there it is an ordinary write.
    assert decide(db, pid, "approved", 1) == 2
    assert db.one("admin", "SELECT decided_by FROM mg.outcomes WHERE proposal_id = %s", (pid,)) == db.role("approver")
    assert db.run("writer", "SELECT proposal_id, revision FROM mg.write_queue") == [(pid, 2)]


def test_a_reserved_scope_that_is_not_inherited_or_comes_through_a_group_still_waits(db, login):
    db.run("admin", AUTO_RULE)
    quiet = login("quiet", "mg_reader", "mg_proposer", "mg_scope_public")
    db.run("admin", sql.SQL("GRANT mg_scope_finance TO {} WITH INHERIT FALSE").format(sql.Identifier(quiet)))
    assert db.one("admin", "SELECT pg_has_role(%s, 'mg_scope_finance', 'USAGE'), "
                           "pg_has_role(%s, 'mg_scope_finance', 'MEMBER')", (quiet, quiet)) == (False, True)
    assert db.one("quiet", "SELECT mg.can_read('finance')") is True  # it does read the scope: that is why it counts
    assert public_only(db, quiet) is False and born(db, "quiet") == WAITS
    # The approver's column asks in the same way: this author does read a finance note it proposes for.
    db.add_note("Finance/budget.md", "Budget.", scope="finance")
    pid = propose(db, target="Finance/budget.md", who="quiet")
    assert (pid, "finance", True) in db.run("approver", LANDING.format("approval_queue"))

    team = login("team")  # a role used as a group, itself a member of a reserved scope
    db.run("admin", sql.SQL("GRANT mg_scope_journal TO {}").format(sql.Identifier(team)))
    nested = login("nested", "mg_proposer", "mg_scope_public", team)
    assert public_only(db, nested) is False and born(db, "nested") == WAITS

    db.run("admin", sql.SQL("REVOKE mg_scope_finance FROM {}").format(sql.Identifier(quiet)))
    assert public_only(db, quiet) is True and born(db, "quiet") == BY_POLICY  # asked again for every proposal


def test_auto_approve_fails_closed_when_the_public_scope_is_absent_or_renamed(db):
    db.run("admin", AUTO_RULE)
    assert born(db, "gate_bob") == BY_POLICY
    # The marker role renamed: the group is still there, under a name the schema does not know.
    renamed = sql.Identifier(f"mg_scope_renamed_{secrets.token_hex(4)}")
    db.run("admin", sql.SQL("ALTER ROLE mg_scope_public RENAME TO {}").format(renamed))
    try:
        assert born(db, "gate_bob") == WAITS and born(db, "proposer") == WAITS
        assert public_only(db, db.role("gate_bob")) is False
    finally:
        db.run("admin", sql.SQL("ALTER ROLE {} RENAME TO mg_scope_public").format(renamed))
    assert born(db, "gate_bob") == BY_POLICY
    # The row of the scope renamed, then gone (possible while no note is in it).
    db.run("admin", "UPDATE mg.scopes SET name = 'open' WHERE name = 'public'")
    assert born(db, "gate_bob") == WAITS and born(db, "proposer") == WAITS
    db.run("admin", "DELETE FROM mg.scopes WHERE name = 'open'")
    assert born(db, "gate_bob") == WAITS and public_only(db, db.role("gate_bob")) is False
    db.apply_schema()  # registers `public` again
    assert born(db, "gate_bob") == BY_POLICY


def test_forbidden_still_wins_over_auto_approve_for_every_proposer(db, raises_pg):
    db.run("admin", "INSERT INTO mg.policy_rules VALUES ('Journal/inbox/', 'auto_approve'), "
                    "('Journal/inbox/locked/', 'forbidden')")
    for who in ("gate_bob", "gate_alice", "proposer"):
        with raises_pg("MG403"):
            propose(db, target="Journal/inbox/locked/idea.md", who=who)
    assert db.one("admin", "SELECT count(*) FROM mg.proposals") == 0
    assert db.one("admin", "SELECT count(*) FROM mg.outcomes") == 0


def test_the_daily_cap_still_applies_under_auto_approve(db, raises_pg):
    db.run("admin", AUTO_RULE)
    db.run("admin", "UPDATE mg.settings SET value = '2' WHERE key = 'daily_proposal_cap'")
    for who, expected in (("gate_bob", BY_POLICY), ("gate_alice", WAITS)):
        assert born(db, who) == expected and born(db, who) == expected
        with raises_pg("MG429"):
            propose(db, target=AUTO_TARGET, who=who)
    assert db.one("admin", "SELECT count(*) FROM mg.outcomes") == 4


def test_public_only_is_false_in_every_doubt(db, login):
    assert public_only(db, db.role("gate_alice")) is False
    assert public_only(db, None) is False
    assert public_only(db, f"mgt_nobody_{secrets.token_hex(4)}") is False  # no such role: false, not an error
    assert public_only(db, db.one("admin", "SELECT session_user")) is False  # a superuser is a member of every role
    # Roles that read mg.notes past the scopes: every row, or the key columns of every row.
    assert public_only(db, login("readall", "mg_proposer", "mg_scope_public", "pg_read_all_data")) is False
    assert public_only(db, db.role("sync")) is False
    # ... and roles that would after SET ROLE: a membership WITH INHERIT FALSE gives no privilege until then.
    owner = db.one("admin", "SELECT pg_get_userbyid(nspowner) FROM pg_namespace WHERE nspname = 'mg'")
    for label, group in (("lazysync", "mg_sync"), ("lazyall", "pg_read_all_data"), ("lazyowner", owner)):
        role = login(label, "mg_proposer", "mg_scope_public")
        assert public_only(db, role) is True, group
        db.run("admin", sql.SQL("GRANT {} TO {} WITH INHERIT FALSE").format(sql.Identifier(group),
                                                                             sql.Identifier(role)))
        assert db.one("admin", "SELECT has_any_column_privilege(%s, 'mg.notes', 'SELECT')", (role,)) is False
        assert public_only(db, role) is False, group
    # A proposal recorded for a role that does not exist (only the owner can insert one) waits; nothing raises.
    db.run("admin", AUTO_RULE)
    db.run("admin", "INSERT INTO mg.proposals (consumer, body, target_path) VALUES ('mgt_no_such_role', 'x', %s)",
           (AUTO_TARGET,))
    assert db.run("admin", "SELECT decision, execution, decided_by FROM mg.outcomes") == [WAITS]


def test_auto_approve_looks_at_where_the_text_lands(db):
    """A proposer that reads only `public` is not enough: the folder its text lands in must hold no reserved note."""
    db.run("admin", AUTO_RULE)
    db.add_note("Journal/inbox/reserved.md", "A reserved note.", scope="journal")
    db.add_note("Journal/inbox/open.md", "A note everybody reads.")
    db.add_note("Journal/inbox/shared/open.md", "A note everybody reads.")
    assert public_only(db, db.role("gate_bob")) is True
    assert born(db, "gate_bob", target="Journal/inbox/reserved.md") == WAITS  # an existing note of a reserved scope
    assert born(db, "gate_bob", target="Journal/inbox/open.md") == WAITS  # a public note beside it: the same folder
    assert born(db, "gate_bob", target="Journal/inbox/new.md") == WAITS  # a new note in that folder
    assert born(db, "gate_bob", target="Journal/inbox/shared/open.md") == BY_POLICY  # a folder of public notes
    assert born(db, "gate_bob", target="Journal/inbox/shared/new.md") == BY_POLICY
    assert born(db, "gate_bob", target="Journal/inbox/empty/new.md") == BY_POLICY  # no note there: nothing to judge by
    assert born(db, "proposer", target="Journal/inbox/reserved.md") == WAITS
    pending = db.run("approver", "SELECT target_path, target_scope, consumer_reads_target, target_folder_reserved "
                                 "FROM mg.approval_queue ORDER BY proposal_id")
    assert pending == [("Journal/inbox/reserved.md", "journal", False, True),
                       ("Journal/inbox/open.md", "public", True, True),
                       ("Journal/inbox/new.md", None, None, True),
                       ("Journal/inbox/reserved.md", "journal", False, True)]
    assert db.one("writer", "SELECT count(*) FROM mg.write_queue") == 3
    # The notes of the moment decide: the same targets, once the folder holds public notes only, are approved by
    # the policy, and a folder that gets a reserved note stops being one where it decides alone.
    db.run("admin", "UPDATE mg.notes SET scope = 'public' WHERE path = 'Journal/inbox/reserved.md'")
    assert born(db, "gate_bob", target="Journal/inbox/reserved.md") == BY_POLICY
    assert born(db, "gate_bob", target="Journal/inbox/new.md") == BY_POLICY
    db.run("admin", "UPDATE mg.notes SET scope = 'finance' WHERE path = 'Journal/inbox/shared/open.md'")
    assert born(db, "gate_bob", target="Journal/inbox/shared/new.md") == WAITS


def test_the_landing_note_is_found_in_nfc_whatever_form_the_target_was_sent_in(db):
    db.run("admin", AUTO_RULE)
    composed, decomposed = "Journal/inbox/caf" + chr(0xE9) + ".md", "Journal/inbox/cafe" + chr(0x301) + ".md"
    db.add_note(composed, "Coffee.", scope="finance")  # paths in mg.notes are NFC
    assert born(db, "gate_bob", target=decomposed) == WAITS
    assert born(db, "gate_bob", target=composed) == WAITS
    assert born(db, "gate_bob", target="Journal/inbox/cafe.md") == WAITS  # another name, the same folder
    assert born(db, "gate_bob", target="Journal/inbox/other/cafe.md") == BY_POLICY  # another folder
    # The folder itself in two Unicode forms is one folder.
    db.add_note("Journal/inbox/caf" + chr(0xE9) + "/menu.md", "Menu.", scope="finance")
    assert born(db, "gate_bob", target="Journal/inbox/cafe" + chr(0x301) + "/new.md") == WAITS
    assert born(db, "gate_bob", target="Journal/inbox/cafe/new.md") == BY_POLICY  # not the same letters


def test_another_letter_case_of_a_reserved_note_waits_for_a_person(db):
    """The exact-path question let it through: mg.notes has no row for `journal/INBOX/Reserved.md`, so it looked
    like a new note. On a file system that folds case it IS the reserved note; the writer refuses it there, but
    nobody had read the text before it reached the writer."""
    db.run("admin", "INSERT INTO mg.policy_rules VALUES ('journal/inbox/', 'auto_approve')")
    db.add_note("Journal/Inbox/Reserved.md", "A reserved note.", scope="journal")
    for target in ("journal/INBOX/reserved.md", "JOURNAL/inbox/RESERVED.MD", "Journal/Inbox/Reserved.md",
                   "journal/inbox/Reserved.md"):
        assert db.one("admin", "SELECT mg.category(%s)", (target,)) == "auto_approve"
        assert born(db, "gate_bob", target=target) == WAITS, target
    assert db.run("approver", "SELECT DISTINCT target_folder_reserved FROM mg.approval_queue") == [(True,)]
    # Three of the four match no row by their exact path: the two older columns show them like a new note.
    assert db.one("approver", "SELECT count(*) FROM mg.approval_queue WHERE target_scope IS NULL") == 3


def test_a_new_note_in_a_folder_that_holds_a_reserved_note_waits_for_a_person(db):
    """The scope map gives a note its scope by its folder: a new note beside reserved ones will most likely be
    reserved too, and the exact-path question had nothing to say about a note that does not exist yet."""
    db.run("admin", "INSERT INTO mg.policy_rules VALUES ('Journal/', 'auto_approve')")
    db.add_note("Journal/day-one.md", "Dear journal.", scope="journal")
    db.add_note("Journal/log/open.md", "A public log.")
    assert born(db, "gate_bob", target="Journal/day-two.md") == WAITS
    assert born(db, "gate_bob", target="journal/Day-Two.md") == WAITS
    # Only the folder itself is asked, not the ones below or above it (the limit the schema states).
    assert born(db, "gate_bob", target="Journal/log/new.md") == BY_POLICY
    assert born(db, "gate_bob", target="Journal/log/deeper/new.md") == BY_POLICY
    # The root of the vault is a folder like any other: one reserved note there, and nothing is approved into it.
    db.run("admin", "INSERT INTO mg.policy_rules VALUES ('Top.md', 'auto_approve')")
    assert born(db, "gate_bob", target="Top.md") == BY_POLICY
    db.add_note("private.md", "At the root.", scope="finance")
    assert born(db, "gate_bob", target="Top.md") == WAITS


def test_a_folder_of_public_notes_is_approved_by_the_policy(db):
    db.run("admin", AUTO_RULE)
    db.add_note("Journal/inbox/one.md", "One.")
    db.add_note("Journal/inbox/two.md", "Two.")
    db.add_note("Journal/elsewhere/reserved.md", "Reserved, in another folder.", scope="journal")
    db.add_note("Journal/inbox-private/reserved.md", "Reserved, in a folder whose name only starts the same.",
                scope="journal")
    assert born(db, "gate_bob", target="Journal/inbox/one.md") == BY_POLICY  # an existing public note
    assert born(db, "gate_bob", target="Journal/inbox/three.md") == BY_POLICY  # a new one beside them
    assert born(db, "proposer", target="journal/INBOX/Three.md") == BY_POLICY  # in any spelling of the folder
    assert db.run("approver", "SELECT proposal_id FROM mg.approval_queue") == []
    assert db.run("approver", "SELECT DISTINCT target_folder_reserved FROM mg.approved_unwritten") == [(False,)]


# ------------------------------------------------------- the folder is asked again when the writer claims the item

RECHECK = "policy_recheck"


def outcome(db, pid):
    return db.run("admin", "SELECT decision, execution, revision, decided_by, claimed_by, failure_reason "
                           "FROM mg.outcomes WHERE proposal_id = %s", (pid,))[0]


def test_claim_fails_what_the_policy_approved_when_its_folder_got_a_reserved_note(db, raises_pg):
    """The answer at birth is a photograph, and the item may wait in the queue. Between the two the sync copies a
    reserved note into the folder: the writer is not handed the item. It goes to approved/failed in the same call,
    for the approver, and the call returns NULL. An item a person approved is not asked: that person saw it."""
    db.run("admin", AUTO_RULE)
    by_policy = propose(db, target="Journal/inbox/idea.md", who="gate_bob")
    by_person = propose(db, target="Journal/inbox/note.md", who="gate_alice")  # reads `finance`: it waited
    untouched = propose(db, target="Journal/inbox/quiet/idea.md", who="gate_bob")
    assert outcome(db, by_policy)[:4] == ("approved", "queued", 1, "policy")
    assert outcome(db, untouched)[:4] == ("approved", "queued", 1, "policy")
    assert decide(db, by_person, "approved", 1) == 2

    db.add_note("journal/INBOX/reserved.md", "Copied by the sync a moment later.", scope="journal")

    writer, bob = db.role("writer"), db.role("gate_bob")
    assert claim(db, by_policy, 1) is None
    assert outcome(db, by_policy) == ("approved", "failed", 3, "policy", writer, RECHECK)
    assert history(db, by_policy) == [(1, "approved", "queued", bob), (2, "approved", "writing", writer),
                                      (3, "approved", "failed", writer)]
    # The writer holds nothing: no claim to resume, and nothing it can mark.
    assert db.run("writer", "SELECT proposal_id FROM mg.my_claims") == []
    assert sorted(r[0] for r in db.run("writer", "SELECT proposal_id FROM mg.write_queue")) == [by_person, untouched]
    with raises_pg(REVISION_CONFLICT):
        mark_written(db, by_policy, None)
    with raises_pg(REVISION_CONFLICT):
        mark_failed(db, by_policy, None)
    for rev in (2, 3):
        with raises_pg(REVISION_CONFLICT if rev == 2 else NOT_ALLOWED):
            mark_written(db, by_policy, rev)
    with raises_pg(NOT_ALLOWED):
        claim(db, by_policy, 3)
    assert outcome(db, by_policy) == ("approved", "failed", 3, "policy", writer, RECHECK)
    # The approver sees why.
    assert db.run("approver", "SELECT proposal_id, execution, decided_by, failure_reason, target_folder_reserved "
                              "FROM mg.approved_unwritten ORDER BY proposal_id") == [
        (by_policy, "failed", "policy", RECHECK, True), (by_person, "queued", db.role("approver"), None, True),
        (untouched, "queued", "policy", None, False)]
    # What a person approved is handed over, reserved note or not; so is what the policy approved elsewhere.
    assert claim(db, by_person, 2) == 3 and state(db, by_person) == ("approved", "writing", 3)
    assert claim(db, untouched, 1) == 2 and state(db, untouched) == ("approved", "writing", 2)


def test_after_a_requeue_the_item_is_claimable_and_is_not_asked_again(db):
    db.run("admin", AUTO_RULE)
    pid = propose(db, target="Journal/inbox/idea.md", who="gate_bob")
    db.add_note("Journal/inbox/reserved.md", "Reserved.", scope="journal")
    assert claim(db, pid, 1) is None
    # The approver has read the text and the column, and sends it back: now it is a person's decision.
    assert requeue(db, pid, 3) == 4
    assert outcome(db, pid) == ("approved", "queued", 4, "policy", None, None)
    assert db.run("writer", "SELECT proposal_id, revision FROM mg.write_queue") == [(pid, 4)]
    assert claim(db, pid, 4) == 5
    assert outcome(db, pid) == ("approved", "writing", 5, "policy", db.role("writer"), None)
    assert mark_written(db, pid, 5) == 6
    assert [row[:3] for row in history(db, pid)] == [
        (1, "approved", "queued"), (2, "approved", "writing"), (3, "approved", "failed"), (4, "approved", "queued"),
        (5, "approved", "writing"), (6, "approved", "written")]
    # Nothing returned to pending on the way, and the other way out of failed is still there.
    other = propose(db, target="Journal/inbox/quiet/idea.md", who="gate_bob")
    db.add_note("Journal/inbox/quiet/reserved.md", "Reserved.", scope="finance")
    assert claim(db, other, 1) is None
    assert decide(db, other, "rejected", 3) == 4 and state(db, other) == ("rejected", "none", 4)
    assert db.one("admin", "SELECT count(*) FROM mg.outcome_history WHERE decision = 'pending'") == 0


def test_claim_hands_over_what_the_policy_approved_when_the_folder_is_still_public(db):
    db.run("admin", AUTO_RULE)
    pid = propose(db, target="Journal/inbox/idea.md", who="gate_bob")
    db.add_note("Journal/inbox/open.md", "Public, copied later.")
    db.add_note("Journal/day-one.md", "Reserved, in the folder above.", scope="journal")
    db.add_note("Journal/inbox/deeper/reserved.md", "Reserved, in a folder below.", scope="journal")
    assert claim(db, pid, 1) == 2
    assert outcome(db, pid) == ("approved", "writing", 2, "policy", db.role("writer"), None)


def test_of_two_claims_of_an_item_the_recheck_fails_only_one_does_it(db, raises_pg):
    db.run("admin", AUTO_RULE)
    pid = propose(db, target="Journal/inbox/idea.md", who="gate_bob")
    db.add_note("Journal/inbox/reserved.md", "Reserved.", scope="journal")
    assert claim(db, pid, 1, who="writer2") is None
    with raises_pg(REVISION_CONFLICT):
        claim(db, pid, 1, who="writer")
    assert outcome(db, pid)[4:] == (db.role("writer2"), RECHECK)
    assert db.one("admin", "SELECT count(*) FROM mg.outcome_history WHERE proposal_id = %s", (pid,)) == 3


# ------------------------------------------------------------------------------- mg.folder_key and its index

FOLDER_KEYS = [
    ("Journal/inbox/idea.md", "journal/inbox"),
    ("journal/INBOX/Idea.MD", "journal/inbox"),
    ("Top.md", ""),  # the root of the vault
    ("A/b.md", "a"),
    ("A/B/C/d.md", "a/b/c"),
    ("Caf" + chr(0xE9) + "/menu.md", "caf" + chr(0xE9)),
    ("Cafe" + chr(0x301) + "/menu.md", "caf" + chr(0xE9)),  # NFC first, then lower case
    ("Inbox /x.md", "inbox "),  # nothing is trimmed: another name is another folder
    ("a/b/", "a/b"),  # not a path of a note; everything before the last slash all the same
]


def test_the_folder_key_is_everything_before_the_last_slash_in_nfc_and_lower_case(db):
    for path, key in FOLDER_KEYS:
        assert db.one("admin", "SELECT mg.folder_key(%s)", (path,)) == key, path
    assert db.one("admin", "SELECT mg.folder_key(NULL)") == ""
    # Immutable (an index is built on it), an invoker function with the path of every function of the schema.
    assert db.run("admin", "SELECT prosecdef, provolatile::text, proconfig FROM pg_proc WHERE oid = "
                           "'mg.folder_key(text)'::regprocedure") == [
        (False, "i", ["search_path=pg_catalog, mg, pg_temp"])]
    assert db.one("admin", "SELECT indexdef FROM pg_indexes WHERE schemaname = 'mg' AND indexname = "
                           "'notes_folder_key_idx'").endswith("USING btree (mg.folder_key(path))")


def test_the_folder_key_folds_letter_case_only_as_far_as_the_database_does(db_c):
    """The limit of mg.category, and of every lower() in these files: in a database whose locale is C only ASCII
    letters are folded. There a folder written with another case of a letter outside ASCII is another folder to
    this rule (to the vault's file system it may be the same one). ASCII letters are folded everywhere."""
    db = db_c
    upper, lower = "CAF" + chr(0xC9), "caf" + chr(0xE9)
    assert db.one("admin", "SELECT mg.folder_key(%s)", (f"{upper}/Menu.md",)) == "caf" + chr(0xC9)
    assert db.one("admin", "SELECT mg.folder_key(%s)", ("JOURNAL/Inbox/x.md",)) == "journal/inbox"
    db.add_note(f"{lower}/menu.md", "Reserved.", scope="finance")
    assert db.one("admin", "SELECT mg.folder_reserved(%s)", (f"Caf{chr(0xE9)}/new.md",)) is True
    assert db.one("admin", "SELECT mg.folder_reserved(%s)", (f"{upper}/new.md",)) is False  # the limit


def test_folder_key_is_for_the_owner_and_the_sync_and_folder_reserved_for_the_owner_alone(db, raises_pg):
    """A consumer gains nothing. The sync holds EXECUTE on mg.folder_key because the index on mg.notes has it
    evaluated for every row written, as the role that writes the row, and the sync holds INSERT and UPDATE there."""
    for signature, holders in (("mg.folder_key(text)", {"sync"}), ("mg.folder_reserved(text)", set())):
        assert db.one("admin", "SELECT has_function_privilege('public', %s, 'EXECUTE')", (signature,)) is False
        for who in ("proposer", "gate_alice", "gate_bob", "bob", "approver", "writer", "sync"):
            held = db.one("admin", "SELECT has_function_privilege(%s, %s, 'EXECUTE')", (db.role(who), signature))
            assert held is (who in holders), (signature, who)
            if who not in holders:
                with raises_pg(INSUFFICIENT_PRIVILEGE):
                    db.run(who, f"SELECT {signature.split('(')[0]}('Journal/day-one.md')")
    assert db.run("admin", "SELECT prosecdef, provolatile::text, proconfig FROM pg_proc WHERE oid = "
                           "'mg.folder_reserved(text)'::regprocedure") == [
        (False, "s", ["search_path=pg_catalog, mg, pg_temp"])]
    # What the grant is for: a row the sync writes itself, without mg.upsert_note.
    db.run("sync", "INSERT INTO mg.notes (path, scope, title, content) VALUES ('Journal/a.md', 'journal', 'A', 'a')")
    db.run("sync", "UPDATE mg.notes SET path = 'Journal/b.md' WHERE path = 'Journal/a.md'")
    db.run("admin", "REVOKE EXECUTE ON FUNCTION mg.folder_key(text) FROM mg_sync")
    try:
        with raises_pg(INSUFFICIENT_PRIVILEGE):
            db.run("sync", "INSERT INTO mg.notes (path, scope, title, content) VALUES ('Journal/c.md', 'journal', "
                           "'C', 'c')")
        assert db.one("sync", "SELECT mg.upsert_note('Journal/d.md', 'journal', 'D', 'd', now())") == "inserted"
    finally:
        db.apply_schema()
    db.run("sync", "INSERT INTO mg.notes (path, scope, title, content) VALUES ('Journal/c.md', 'journal', 'C', 'c')")


def test_the_views_answer_about_the_folder_as_the_function_does(db):
    """The approver's views cannot call mg.folder_key (a function in a view runs with the privileges of whoever
    reads the view), so they carry its body written out. Here the same targets are put to both."""
    notes = ["Journal/Inbox/reserved.md", "Caf" + chr(0xE9) + "/menu.md", "private.md", "Deep/er/still/x.md"]
    for i, path in enumerate(notes):
        db.add_note(path, "Reserved.", scope=("journal", "finance")[i % 2])
    db.add_note("Open/a.md", "Public.")
    targets = ["journal/INBOX/new.md", "Journal/Inbox/reserved.md", "Journal/new.md", "Journal/Inbox/deeper/new.md",
               "Cafe" + chr(0x301) + "/new.md", "CAFE" + chr(0x301) + "/x.md", "Cafe/new.md", "Top.md", "PRIVATE.md",
               "Open/a.md", "open/B.md", "Deep/er/still/y.md", "deep/ER/Still/y.md", "Deep/er/y.md", "Deep/y.md"]
    ids = [propose(db, target=target, who="gate_alice") for target in targets]
    by_function = [db.one("admin", "SELECT mg.folder_reserved(%s)", (target,)) for target in targets]
    assert by_function == [True, True, False, False, True, True, False, True, True, False, False, True, True, False,
                           False]
    in_view = "SELECT target_folder_reserved FROM mg.{} WHERE proposal_id = ANY(%s) ORDER BY proposal_id"
    assert [r[0] for r in db.run("approver", in_view.format("approval_queue"), (ids,))] == by_function
    for pid in ids:
        decide(db, pid, "approved", 1)
    assert [r[0] for r in db.run("approver", in_view.format("approved_unwritten"), (ids,))] == by_function
    # One row per proposal, however many reserved notes its folder holds.
    db.add_note("Journal/Inbox/second.md", "Reserved too.", scope="finance")
    assert db.one("approver", "SELECT count(*) FROM mg.approved_unwritten") == len(ids)
    # The keys of the notes, as the index holds them, are the function's.
    assert db.one("admin", "SELECT bool_and(mg.folder_key(path) = lower(normalize(coalesce(substring(path from "
                           "'^(.*)/'), ''), NFC))) FROM mg.notes") is True


def test_an_insert_that_does_not_come_through_propose_is_refused_not_approved(db, login, raises_pg):
    """The birth trigger runs as the inserting role. Nobody but the owner holds INSERT on mg.proposals; a role that
    was given it by mistake cannot ask the policy, the scopes or the notes, so its insert fails and nothing is
    born, approved or not."""
    db.run("admin", AUTO_RULE)
    stray = login("stray", "mg_proposer", "mg_scope_public")
    db.run("admin", sql.SQL("GRANT USAGE ON SCHEMA mg TO {0}; GRANT INSERT ON mg.proposals TO {0}; "
                            "GRANT USAGE ON SEQUENCE mg.proposals_id_seq TO {0}").format(sql.Identifier(stray)))
    with raises_pg(INSUFFICIENT_PRIVILEGE):
        db.run("stray", "INSERT INTO mg.proposals (body, target_path) VALUES ('x', %s)", (AUTO_TARGET,))
    assert db.one("admin", "SELECT count(*) FROM mg.proposals") == 0
    assert db.one("admin", "SELECT count(*) FROM mg.outcomes") == 0
    # Even with the guard's own function in its hands, the birth trigger is where it stops.
    db.run("admin", sql.SQL("GRANT EXECUTE ON FUNCTION mg.category(text), mg.proposals_guard() TO {0}; "
                            "GRANT SELECT ON mg.settings, mg.policy_rules, mg.proposals TO {0}").format(
                                sql.Identifier(stray)))
    with raises_pg(INSUFFICIENT_PRIVILEGE):
        db.run("stray", "INSERT INTO mg.proposals (body, target_path) VALUES ('x', %s)", (AUTO_TARGET,))
    assert db.one("admin", "SELECT count(*) FROM mg.proposals") == 0
    assert db.one("admin", "SELECT count(*) FROM mg.outcomes") == 0


def test_public_only_is_a_pinned_invoker_function_that_only_the_owner_may_call(db, raises_pg):
    signature = "mg.public_only(text)"
    assert db.run("admin", "SELECT prosecdef, provolatile::text, proconfig FROM pg_proc WHERE oid = %s::regprocedure",
                  (signature,)) == [(False, "s", ["search_path=pg_catalog, mg, pg_temp"])]
    assert db.one("admin", "SELECT has_function_privilege('public', %s, 'EXECUTE')", (signature,)) is False
    for who in ("proposer", "gate_alice", "bob", "approver", "writer", "sync"):
        assert db.one("admin", "SELECT has_function_privilege(%s, %s, 'EXECUTE')", (db.role(who), signature)) is False
        with raises_pg(INSUFFICIENT_PRIVILEGE):
            db.run(who, "SELECT mg.public_only(session_user)")


# ------------------------------- the approver's queue: where a proposal lands, and whether its author reads it

LANDING = "SELECT proposal_id, target_scope, consumer_reads_target FROM mg.{} ORDER BY proposal_id"
QUEUE_VIEWS = ("approval_queue", "approved_unwritten")


def test_the_approver_sees_where_a_proposal_lands_and_whether_its_author_reads_it(notes):
    db = notes
    cases = [
        ("gate_alice", "Finance/budget.md", ("finance", True)),  # an existing note in a scope its author reads
        ("gate_bob", "Finance/budget.md", ("finance", False)),  # ... and in one it does not: approving tells it things
        ("gate_bob", "Projects/roadmap.md", ("public", True)),
        ("proposer", "Projects/roadmap.md", ("public", False)),  # it may only propose: it reads not even `public`
        ("gate_alice", "Journal/day-one.md", ("journal", False)),
        ("gate_bob", "Projects/new-note.md", (None, None)),  # a new path: no note, or one not synced yet
    ]
    ids = [propose(db, target=target, who=who) for who, target, _ in cases]
    expected = [(pid, *landing) for pid, (_, _, landing) in zip(ids, cases)]
    assert db.run("approver", LANDING.format("approval_queue")) == expected
    assert db.run("approver", LANDING.format("approved_unwritten")) == []
    for pid in ids:
        decide(db, pid, "approved", 1)
    assert db.run("approver", LANDING.format("approval_queue")) == []
    assert db.run("approver", LANDING.format("approved_unwritten")) == expected
    # The answer follows the memberships and the notes of the moment the approver looks.
    db.run("admin", sql.SQL("GRANT mg_scope_journal TO {}").format(sql.Identifier(db.role("gate_alice"))))
    db.run("admin", "UPDATE mg.notes SET scope = 'finance' WHERE path = 'Projects/roadmap.md'")
    try:
        assert [row[1:] for row in db.run("approver", LANDING.format("approved_unwritten"))] == [
            ("finance", True), ("finance", False), ("finance", False), ("finance", False), ("journal", True),
            (None, None)]
    finally:
        db.run("admin", sql.SQL("REVOKE mg_scope_journal FROM {}").format(sql.Identifier(db.role("gate_alice"))))


def test_the_target_note_is_found_by_its_exact_path_compared_in_nfc(notes):
    db = notes
    composed, decomposed = "Projects/caf" + chr(0xE9) + ".md", "Projects/cafe" + chr(0x301) + ".md"
    db.add_note(composed, "Coffee.", scope="finance")  # paths in mg.notes are NFC
    cases = [
        (composed, ("finance", False)),
        (decomposed, ("finance", False)),  # the writer writes to the NFC form, so this is the same note
        ("finance/BUDGET.md", (None, None)),  # another letter case: no row, shown like a new note
        ("projects/roadmap.md", (None, None)),
        ("Projects/roadmap.md", ("public", True)),
        ("Elsewhere/new.md", (None, None)),
    ]
    ids = [propose(db, target=target, who="gate_bob") for target, _ in cases]
    assert db.run("approver", LANDING.format("approval_queue")) == [
        (pid, *landing) for pid, (_, landing) in zip(ids, cases)]
    # The third column is the one that sees the other letter case: it compares folders, in NFC and lower case.
    # `Finance/` and `Projects/` both hold a note of the scope finance; `Elsewhere/` holds nothing.
    assert [r[0] for r in db.run("approver", "SELECT target_folder_reserved FROM mg.approval_queue "
                                             "ORDER BY proposal_id")] == [True, True, True, True, True, False]


def test_a_proposer_dropped_after_proposing_shows_as_unknown_and_raises_nothing(notes, login):
    db = notes
    gone = login("gone", "mg_proposer", "mg_scope_public", "mg_scope_finance")
    waiting = propose(db, target="Finance/budget.md", who="gone")
    new = propose(db, target="Projects/new-note.md", who="gone")
    approved = propose(db, target="Projects/roadmap.md", who="gone")
    decide(db, approved, "approved", 1)
    assert db.run("approver", LANDING.format("approval_queue")) == [(waiting, "finance", True), (new, None, None)]
    assert db.run("approver", LANDING.format("approved_unwritten")) == [(approved, "public", True)]

    db._conns.pop("gone").close()
    db.run("admin", sql.SQL("DROP ROLE {}").format(sql.Identifier(gone)))
    with_consumer = "SELECT proposal_id, consumer, target_scope, consumer_reads_target FROM mg.{} ORDER BY proposal_id"
    assert db.run("approver", with_consumer.format("approval_queue")) == [
        (waiting, gone, "finance", None), (new, gone, None, None)]
    assert db.run("approver", with_consumer.format("approved_unwritten")) == [(approved, gone, "public", None)]
    # Every way of asking, also one that puts the new column in a condition: the planner has nothing to reorder.
    for view in QUEUE_VIEWS:
        assert db.run("approver", f"SELECT proposal_id FROM mg.{view} WHERE consumer_reads_target") == []
        assert len(db.run("approver", f"SELECT * FROM mg.{view} WHERE consumer_reads_target IS NULL")) in (1, 2)
    assert decide(db, waiting, "rejected", 1) == 2  # and the approver can still decide


def test_a_scope_whose_marker_role_is_missing_is_read_by_nobody(db):
    ghost = f"ghost{secrets.token_hex(3)}"
    db.run("admin", "INSERT INTO mg.scopes (name) VALUES (%s)", (ghost,))  # by hand: mg.scope_add makes the role
    assert db.one("admin", "SELECT count(*) FROM pg_roles WHERE rolname = %s", (f"mg_scope_{ghost}",)) == 0
    db.add_note("Ghost/note.md", "Nobody reads this.", scope=ghost)
    pid = propose(db, target="Ghost/note.md", who="gate_alice")
    assert db.run("approver", LANDING.format("approval_queue")) == [(pid, ghost, False)]
    assert public_only(db, db.role("gate_bob")) is True  # a scope nobody can be a member of takes nothing away


def test_the_two_columns_are_the_last_ones_and_need_no_privilege_on_the_notes(notes, raises_pg):
    db = notes
    before = {
        "approval_queue": ["proposal_id", "revision", "created_at", "consumer", "target_path", "body", "source",
                           "base_hash"],
        "approved_unwritten": ["proposal_id", "revision", "execution", "decided_by", "decided_at", "claimed_by",
                               "claimed_at", "failure_reason", "consumer", "target_path", "body"],
    }
    for view in QUEUE_VIEWS:
        columns = db.run("admin", "SELECT attname, atttypid::regtype::text FROM pg_attribute "
                                  "WHERE attrelid = %s::regclass AND attnum > 0 ORDER BY attnum", (f"mg.{view}",))
        added = [("target_scope", "text"), ("consumer_reads_target", "boolean")]
        if view == "approved_unwritten":  # what the approval queue shows, for whoever decides about a failed write
            added += [("base_hash", "text"), ("source", "text"), ("created_at", "timestamp with time zone")]
        added.append(("target_folder_reserved", "boolean"))
        assert [name for name, _ in columns[:-len(added)]] == before[view]
        assert columns[-len(added):] == added
        assert db.one("admin", "SELECT reloptions FROM pg_class WHERE oid = %s::regclass", (f"mg.{view}",)) == [
            "security_barrier=true"]
    approver = db.role("approver")
    assert db.one("admin", "SELECT has_any_column_privilege(%s, 'mg.notes', 'SELECT')", (approver,)) is False
    with raises_pg(INSUFFICIENT_PRIVILEGE):
        db.run("approver", "SELECT scope FROM mg.notes")
    pid = propose(db, target="Finance/budget.md", who="gate_bob")
    assert db.run("approver", LANDING.format("approval_queue")) == [(pid, "finance", False)]


def test_the_wider_views_replace_those_of_an_earlier_schema_in_place(notes):
    """An upgrade: CREATE OR REPLACE VIEW over the views as they were before the two columns, grants kept."""
    db = notes
    db.run("admin", """
        DROP VIEW mg.approval_queue, mg.approved_unwritten;
        CREATE VIEW mg.approval_queue WITH (security_barrier = true) AS
        SELECT p.id AS proposal_id, o.revision, p.created_at, p.consumer, p.target_path, p.body, p.source, p.base_hash
          FROM mg.proposals p JOIN mg.outcomes o ON o.proposal_id = p.id
         WHERE o.decision = 'pending';
        CREATE VIEW mg.approved_unwritten WITH (security_barrier = true) AS
        SELECT p.id AS proposal_id, o.revision, o.execution, o.decided_by, o.decided_at, o.claimed_by, o.claimed_at,
               o.failure_reason, p.consumer, p.target_path, p.body
          FROM mg.proposals p JOIN mg.outcomes o ON o.proposal_id = p.id
         WHERE o.decision = 'approved' AND o.execution IN ('queued', 'writing', 'failed');
        GRANT SELECT ON mg.approval_queue, mg.approved_unwritten TO mg_approver;
    """)
    first, second = propose(db, target="Finance/budget.md", who="gate_bob"), propose(db, who="gate_bob")
    decide(db, second, "approved", 1)
    assert len(db.run("approver", "SELECT * FROM mg.approval_queue")[0]) == 8
    db.apply_schema()
    assert db.run("approver", LANDING.format("approval_queue")) == [(first, "finance", False)]
    assert db.run("approver", LANDING.format("approved_unwritten")) == [(second, "public", True)]


def test_the_views_of_the_release_before_get_their_new_columns_in_place(notes):
    """An upgrade from the views that ended with the two columns: the new ones are added after them, nothing is
    dropped, the grants stay, and a query written for the old column order still reads the same columns."""
    db = notes
    landing = """
               n.scope AS target_scope,
               CASE WHEN n.scope IS NOT NULL AND c.oid IS NOT NULL
                    THEN coalesce(pg_has_role(c.oid, g.oid, 'MEMBER'), false) END AS consumer_reads_target
          FROM mg.proposals p
          JOIN mg.outcomes o ON o.proposal_id = p.id
          LEFT JOIN mg.notes n ON n.path = normalize(p.target_path, NFC)
          LEFT JOIN pg_catalog.pg_roles c ON c.rolname = p.consumer
          LEFT JOIN pg_catalog.pg_roles g ON g.rolname = 'mg_scope_' || n.scope"""
    db.run("admin", f"""
        DROP VIEW mg.approval_queue, mg.approved_unwritten;
        CREATE VIEW mg.approval_queue WITH (security_barrier = true) AS
        SELECT p.id AS proposal_id, o.revision, p.created_at, p.consumer, p.target_path, p.body, p.source,
               p.base_hash, {landing}
         WHERE o.decision = 'pending';
        CREATE VIEW mg.approved_unwritten WITH (security_barrier = true) AS
        SELECT p.id AS proposal_id, o.revision, o.execution, o.decided_by, o.decided_at, o.claimed_by, o.claimed_at,
               o.failure_reason, p.consumer, p.target_path, p.body, {landing}
         WHERE o.decision = 'approved' AND o.execution IN ('queued', 'writing', 'failed');
        GRANT SELECT ON mg.approval_queue, mg.approved_unwritten TO mg_approver;
    """)
    first, second = propose(db, target="Finance/new.md", who="gate_bob"), propose(db, who="gate_bob")
    decide(db, second, "approved", 1)
    old_rows = {view: db.run("approver", f"SELECT * FROM mg.{view}") for view in QUEUE_VIEWS}
    assert [len(old_rows[view][0]) for view in QUEUE_VIEWS] == [10, 13]
    oids = db.run("admin", "SELECT oid FROM pg_class WHERE relname = ANY(%s) ORDER BY relname", (list(QUEUE_VIEWS),))
    db.apply_schema()
    assert db.run("admin", "SELECT oid FROM pg_class WHERE relname = ANY(%s) ORDER BY relname",
                  (list(QUEUE_VIEWS),)) == oids  # replaced in place, not dropped
    new_rows = {view: db.run("approver", f"SELECT * FROM mg.{view}") for view in QUEUE_VIEWS}
    assert new_rows["approval_queue"] == [old_rows["approval_queue"][0] + (True,)]  # Finance/ holds the budget
    assert new_rows["approved_unwritten"][0][:13] == old_rows["approved_unwritten"][0]
    assert new_rows["approved_unwritten"][0][13:15] == (None, None)  # base_hash, source
    assert new_rows["approved_unwritten"][0][16] is False  # Projects/ holds public notes only
