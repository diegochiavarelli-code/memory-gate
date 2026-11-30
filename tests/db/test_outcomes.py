"""Outcomes: approval, claimed writes, compare-and-swap on the revision, append-only history."""

from __future__ import annotations

import threading

import psycopg2
import pytest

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
    pid = propose(db, target="Journal/inbox/idea.md")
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
