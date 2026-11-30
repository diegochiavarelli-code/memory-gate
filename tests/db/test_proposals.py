"""Proposals: the only write path for consumers."""

from __future__ import annotations

import pytest

INSUFFICIENT_PRIVILEGE = "42501"
CHECK_VIOLATION = "23514"
FORBIDDEN = "MG403"
CAP_REACHED = "MG429"
APPEND_ONLY = "MG405"


def propose(db, who, body="Add a line.", target="Projects/roadmap.md", source=None, key=None, base_hash=None):
    return db.one(who, "SELECT mg.propose(%s, %s, %s, %s, %s)", (body, target, source, key, base_hash))


@pytest.mark.parametrize(
    "query",
    [
        "INSERT INTO mg.proposals (body, target_path) VALUES ('x', 'Projects/x.md')",
        "INSERT INTO mg.outcomes (proposal_id) VALUES (1)",
        "SELECT * FROM mg.proposals",
        "SELECT * FROM mg.notes",
        "SELECT * FROM mg.readable_notes",
        "SELECT * FROM mg.policy_rules",
        "SELECT * FROM mg.outcomes",
        "SELECT * FROM mg.outcome_history",
        "SELECT * FROM mg.search('tomato')",
        "SELECT mg.category('Projects/x.md')",
        "SELECT nextval('mg.proposals_id_seq')",
    ],
)
def test_proposer_cannot_insert_directly_or_read_notes_and_proposals(notes, query, raises_pg):
    with raises_pg(INSUFFICIENT_PRIVILEGE):
        notes.run("proposer", query)


def test_propose_records_session_user_as_consumer(db):
    pid = propose(db, "proposer", body="Remember the tomatoes.", source="chat")
    row = db.run("admin", "SELECT consumer, body, target_path, source FROM mg.proposals WHERE id = %s", (pid,))
    assert row == [(db.role("proposer"), "Remember the tomatoes.", "Projects/roadmap.md", "chat")]


def test_consumer_cannot_be_spoofed_by_set_role(db):
    db.run("proposer", "SET ROLE mg_proposer")
    try:
        pid = propose(db, "proposer")
    finally:
        db.run("proposer", "RESET ROLE")
    assert db.one("admin", "SELECT consumer FROM mg.proposals WHERE id = %s", (pid,)) == db.role("proposer")


def test_idempotency_key_returns_same_id_and_single_row(db):
    first = propose(db, "proposer", key="k-1")
    second = propose(db, "proposer", key="k-1", body="A different body is ignored.")
    assert first == second
    assert db.one("admin", "SELECT count(*) FROM mg.proposals WHERE idempotency_key = 'k-1'") == 1
    assert db.one("admin", "SELECT count(*) FROM mg.outcomes") == 1
    assert propose(db, "proposer") != propose(db, "proposer")  # no key: always a new proposal


def test_idempotency_key_is_per_consumer(db):
    assert propose(db, "proposer", key="shared") != propose(db, "proposer2", key="shared")


def test_daily_cap_is_enforced_per_consumer(db, raises_pg):
    db.run("admin", "UPDATE mg.settings SET value = '3' WHERE key = 'daily_proposal_cap'")
    ids = [propose(db, "proposer", key=f"c-{i}") for i in range(3)]
    with raises_pg(CAP_REACHED):
        propose(db, "proposer", key="c-3")
    # A replay of a known key does not insert, so it still answers at the cap.
    assert propose(db, "proposer", key="c-0") == ids[0]
    # Another consumer has its own budget.
    propose(db, "proposer2")
    # Proposals older than 24 hours do not count (backdated by the owner with the guard off for the test).
    db.run("admin", "ALTER TABLE mg.proposals DISABLE TRIGGER proposals_immutable")
    db.run("admin", "UPDATE mg.proposals SET created_at = now() - interval '25 hours' WHERE id = %s", (ids[0],))
    db.run("admin", "ALTER TABLE mg.proposals ENABLE TRIGGER proposals_immutable")
    propose(db, "proposer", key="c-4")
    assert db.one("admin", "SELECT count(*) FROM mg.proposals WHERE consumer = %s", (db.role("proposer"),)) == 4


def test_default_daily_cap_is_thirty(db, raises_pg):
    assert db.one("admin", "SELECT value FROM mg.settings WHERE key = 'daily_proposal_cap'") == "30"
    for _ in range(30):
        propose(db, "proposer")
    with raises_pg(CAP_REACHED):
        propose(db, "proposer")


@pytest.mark.parametrize(
    "target",
    [
        "",
        "../outside.md",
        "Projects/../Finance/budget.md",
        "Projects/..",
        "/absolute/path.md",
        "Projects/line\nbreak.md",
        "Projects/tab\there.md",
        "Projects/nel\u0085here.md",
        "Projects/line\u2028separator.md",
        "Projects/paragraph\u2029separator.md",
        "./Finance/budget.md",
        "Projects//double.md",
        "Projects/trailing/",
        "Projects\\windows.md",
        "a" * 501,
    ],
)
def test_malformed_target_path_rejected(db, target, raises_pg):
    with raises_pg(CHECK_VIOLATION):
        propose(db, "proposer", target=target)
    assert db.one("admin", "SELECT count(*) FROM mg.proposals") == 0


@pytest.mark.parametrize(
    "target",
    [
        "Projects/My Notes/caf\u00e9.md",
        "Projects/My Notes/cafe\u0301.md",
        "Journal/2026-01-01 \u00e0 la carte.md",
        "Projects/\u6f22\u5b57.md",
        "Projects/a.b/c.md",
        "Projects/.hidden.md",
    ],
)
def test_ordinary_paths_with_spaces_and_accents_accepted(db, target):
    pid = propose(db, "proposer", target=target)
    assert db.one("admin", "SELECT target_path FROM mg.proposals WHERE id = %s", (pid,)) == target


@pytest.mark.parametrize("body", ["", "x" * 20001])
def test_body_length_limits(db, body, raises_pg):
    with raises_pg(CHECK_VIOLATION):
        propose(db, "proposer", body=body)


def test_bad_base_hash_rejected(db, raises_pg):
    with raises_pg(CHECK_VIOLATION):
        propose(db, "proposer", base_hash="not-a-hash")
    propose(db, "proposer", base_hash="0" * 64)


@pytest.mark.parametrize(
    "target", ["Finance/budget.md", "finance/budget.md", "FINANCE/new.md", "Finance/deep/er/note.md"]
)
def test_target_under_forbidden_prefix_rejected(db, target, raises_pg):
    db.run("admin", "INSERT INTO mg.policy_rules VALUES ('Finance/', 'forbidden')")
    with raises_pg(FORBIDDEN):
        propose(db, "proposer", target=target)
    assert db.one("admin", "SELECT count(*) FROM mg.proposals") == 0


def test_forbidden_prefix_does_not_catch_similar_names(db):
    db.run("admin", "INSERT INTO mg.policy_rules VALUES ('Finance/', 'forbidden')")
    propose(db, "proposer", target="Financial-ideas/note.md")


def test_longest_matching_prefix_wins(db):
    db.run(
        "admin",
        """
        INSERT INTO mg.policy_rules VALUES
          ('Journal/', 'forbidden'),
          ('Journal/inbox/', 'auto_approve'),
          ('Projects/', 'auto_approve'),
          ('Projects/private/', 'forbidden')
        """,
    )
    cases = {
        "Journal/day.md": "forbidden",
        "Journal/inbox/idea.md": "auto_approve",
        "journal/INBOX/idea.md": "auto_approve",
        "Projects/plan.md": "auto_approve",
        "Projects/private/plan.md": "forbidden",
        "Other/note.md": "needs_approval",
    }
    for target, expected in cases.items():
        assert db.one("admin", "SELECT mg.category(%s)", (target,)) == expected, target


def test_my_proposals_shows_only_own(db):
    mine = {propose(db, "proposer", key="a"), propose(db, "proposer", key="b")}
    propose(db, "proposer2", key="a")
    rows = db.run("proposer", "SELECT id, decision, execution, revision FROM mg.my_proposals()")
    assert {r[0] for r in rows} == mine
    assert all(r[1:] == ("pending", "none", 1) for r in rows)
    assert len(db.run("proposer2", "SELECT * FROM mg.my_proposals(30)")) == 1


def test_my_proposals_hides_bodies_and_failure_reasons(db):
    cols = [
        r[0]
        for r in db.run(
            "admin",
            "SELECT unnest(proargnames) FROM pg_proc WHERE oid = 'mg.my_proposals(integer)'::regprocedure",
        )
    ]
    assert "body" not in cols and "failure_reason" not in cols


def test_proposals_are_immutable_even_for_owner(db, raises_pg):
    pid = propose(db, "proposer")
    with raises_pg(APPEND_ONLY):
        db.run("admin", "UPDATE mg.proposals SET body = 'tampered' WHERE id = %s", (pid,))
    with raises_pg(APPEND_ONLY):
        db.run("admin", "DELETE FROM mg.proposals WHERE id = %s", (pid,))
    with raises_pg(APPEND_ONLY):
        db.run("admin", "TRUNCATE mg.proposals CASCADE")
    assert db.one("admin", "SELECT body FROM mg.proposals WHERE id = %s", (pid,)) == "Add a line."


def _concurrent_proposals(db, n, key=None):
    """n simultaneous mg.propose calls from separate connections of the same consumer."""
    import threading

    import psycopg2

    role, password = db.cluster.logins["proposer"]
    conns = [
        psycopg2.connect(**{**db.cluster.admin_params, "dbname": db.name, "user": role, "password": password})
        for _ in range(n)
    ]
    barrier = threading.Barrier(n)
    results: list = []

    def worker(conn, i):
        conn.autocommit = True
        barrier.wait()
        try:
            with conn.cursor() as cur:
                cur.execute("SELECT mg.propose(%s, %s, NULL, %s)", (f"body {i}", "Projects/x.md", key))
                results.append(("ok", cur.fetchone()[0]))
        except psycopg2.Error as exc:
            results.append(("error", exc.pgcode))

    threads = [threading.Thread(target=worker, args=(c, i)) for i, c in enumerate(conns)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    for c in conns:
        c.close()
    return results


def test_daily_cap_holds_under_concurrency(db):
    db.run("admin", "UPDATE mg.settings SET value = '5' WHERE key = 'daily_proposal_cap'")
    results = _concurrent_proposals(db, 12)
    assert sorted(r[0] for r in results).count("ok") == 5
    assert all(r == ("error", CAP_REACHED) for r in results if r[0] == "error")
    assert db.one("admin", "SELECT count(*) FROM mg.proposals") == 5


def test_idempotency_holds_under_concurrency(db):
    results = _concurrent_proposals(db, 8, key="same-key")
    assert {r[0] for r in results} == {"ok"}
    assert len({r[1] for r in results}) == 1
    assert db.one("admin", "SELECT count(*) FROM mg.proposals") == 1


def test_a_retry_at_the_cap_boundary_gets_its_proposal_not_the_cap(db):
    """One slot is left; the same call arrives many times at once with one idempotency key (a client retrying).
    One insert fills the cap; every other call must get that proposal's id, not "daily cap reached"."""
    db.run("admin", "UPDATE mg.settings SET value = '3' WHERE key = 'daily_proposal_cap'")
    for i in range(2):
        db.one("proposer", "SELECT mg.propose(%s, %s)", (f"earlier {i}", "Projects/x.md"))
    for attempt in range(5):
        results = _concurrent_proposals(db, 12, key="retry-me")
        assert {r[0] for r in results} == {"ok"}, (attempt, results)
        assert len({r[1] for r in results}) == 1
    assert db.one("admin", "SELECT count(*) FROM mg.proposals") == 3
