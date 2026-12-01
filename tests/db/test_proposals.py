"""Proposals: the only write path for consumers."""

from __future__ import annotations

import unicodedata

import psycopg2
import pytest

from memory_gate import admin

INSUFFICIENT_PRIVILEGE = "42501"
CHECK_VIOLATION = "23514"
UNIQUE_VIOLATION = "23505"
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


# A rule names a folder (it ends with "/") or one note (it ends with ".md"), in the shape of the start of a target
# path. Characters a file must not hold raw are written with chr().
GOOD_PREFIXES = ["Finance/", "a/", "Journal/assistant-log/", "MEMORY_POLICY.md", "Notes/Read me.MD", "x.Md", ".md",
                 "caf" + chr(0xE9) + "/", "a.md/", ".hidden/", "a'; DROP TABLE mg.notes; --/", "x" * 499 + "/",
                 "Fin" + chr(0x200B) + "ance/"]
BAD_PREFIXES = [
    "inbox", "Finance", "Journal/log", "a.txt", "a.mdx", "a.md ", "a.md.", "Finance/" + chr(0x200B),  # no ending
    "/", "/abs/", "a//", "a//b/", "./", "./a/", "a/./b/", ".",  # absolute, or an empty or "." segment
    "../a/", "a/../b/", "a..b/", "a" + chr(92) + "b/",  # what no target path can contain
    "a\nb/", "a" + chr(0x1B) + "[2K/", "a" + chr(0x7F) + "/", "a" + chr(0x85) + "/", "a" + chr(0x2028) + "/",
    "a" + chr(0x2029) + ".md",  # control characters, as in proposals_target_path_shape
    "", "x" * 500 + "/",  # the length, as before
]


@pytest.mark.parametrize("prefix", GOOD_PREFIXES)
def test_a_policy_prefix_that_is_a_folder_or_a_note_is_accepted(db, prefix):
    db.run("admin", "INSERT INTO mg.policy_rules VALUES (%s, 'forbidden')", (prefix,))
    assert admin.check_policy_prefix(prefix) == prefix  # the command accepts what the database accepts


@pytest.mark.parametrize("prefix", BAD_PREFIXES)
def test_a_policy_prefix_that_is_neither_is_refused_by_the_database_and_by_the_command(db, prefix, raises_pg):
    with raises_pg(CHECK_VIOLATION) as info:
        db.run("admin", "INSERT INTO mg.policy_rules VALUES (%s, 'auto_approve')", (prefix,))
    earlier_check = not 1 <= len(prefix) <= 500 or prefix.startswith("/")  # the two conditions of the column itself
    assert info.value.diag.constraint_name == (
        "policy_rules_path_prefix_check" if earlier_check else "policy_rules_path_prefix_shape")
    with raises_pg(CHECK_VIOLATION):  # and a rule cannot be turned into one
        db.run("admin", "INSERT INTO mg.policy_rules VALUES ('Kept/', 'forbidden')")
        db.run("admin", "UPDATE mg.policy_rules SET path_prefix = %s WHERE path_prefix = 'Kept/'", (prefix,))
    assert db.run("admin", "SELECT path_prefix FROM mg.policy_rules") == [("Kept/",)]
    with pytest.raises(admin.AdminRefused):
        admin.check_policy_prefix(prefix)


def test_a_folder_rule_does_not_cover_a_sibling_whose_name_starts_the_same(db, raises_pg):
    with raises_pg(CHECK_VIOLATION):  # as a raw string it covered inbox-private/ and inbox.md too
        db.run("admin", "INSERT INTO mg.policy_rules VALUES ('inbox', 'auto_approve')")
    db.run("admin", "INSERT INTO mg.policy_rules VALUES ('inbox/', 'auto_approve'), ('Log.md', 'forbidden')")
    cases = {
        "inbox/x.md": "auto_approve",
        "INBOX/sub/x.md": "auto_approve",
        "inbox-private/x.md": "needs_approval",
        "inboxes/x.md": "needs_approval",
        "inbox.md": "needs_approval",
        "Log.md": "forbidden",
        "log.MD": "forbidden",
        "Logbook.md": "needs_approval",
        "Log.md.old.md": "needs_approval",  # a note rule is one note: nothing that goes on after its name
        "Log.md/x.md": "needs_approval",  # nor a folder of that name
    }
    for target, expected in cases.items():
        assert db.one("admin", "SELECT mg.category(%s)", (target,)) == expected, target
    pid = propose(db, "proposer", target="inbox-private/x.md")
    assert db.run("admin", "SELECT decision, execution FROM mg.outcomes WHERE proposal_id = %s", (pid,)) == [
        ("pending", "none")]


def _apply_expecting_refusal(db):
    with pytest.raises(psycopg2.Error) as info:
        db.apply_schema()
    db.run("admin", "ROLLBACK")  # the file's own BEGIN left the session in a failed transaction
    return info.value


def test_applying_the_schema_stops_on_a_stored_rule_of_another_shape_and_rewrites_nothing(db):
    shape = "SELECT convalidated FROM pg_constraint WHERE conname = 'policy_rules_path_prefix_shape'"
    assert db.run("admin", shape) == [(True,)]
    # A database from before the constraint, with two rules it would refuse and one it accepts, and with the
    # mg.category of that time, which matched every rule as a prefix.
    db.run("admin", "ALTER TABLE mg.policy_rules DROP CONSTRAINT policy_rules_path_prefix_shape")
    db.run("admin", """
        CREATE OR REPLACE FUNCTION mg.category(p_target_path text) RETURNS text
        LANGUAGE sql STABLE SECURITY INVOKER SET search_path = pg_catalog, mg, pg_temp AS $$
          SELECT coalesce(
            (SELECT r.category FROM mg.policy_rules r
              WHERE starts_with(normalize(lower(p_target_path), NFC), normalize(lower(r.path_prefix), NFC))
              ORDER BY char_length(r.path_prefix) DESC, r.path_prefix LIMIT 1),
            'needs_approval')
        $$""")
    db.run("admin", "INSERT INTO mg.policy_rules VALUES ('inbox', 'auto_approve'), ('Finance/', 'forbidden'), "
                    "(%s, 'forbidden')", ("odd" + chr(0x1B) + "[2K" + chr(0xE9),))
    before = db.run("admin", "SELECT path_prefix, category FROM mg.policy_rules ORDER BY 1")

    error = _apply_expecting_refusal(db)
    assert error.pgcode == CHECK_VIOLATION
    assert error.diag.message_primary == ("mg.policy_rules: 2 rule(s) name neither a folder nor a note: "
                                          "'inbox' (auto_approve), 'odd?[2K?' (forbidden)")
    assert "end with '/'" in error.diag.message_detail and "'?' stands for" in error.diag.message_detail
    assert "Nothing was changed" in error.diag.message_hint and "'inbox/'" in error.diag.message_hint
    assert chr(0x1B) not in str(error) and chr(0xE9) not in str(error)  # nothing raw reaches the owner's terminal
    # Nothing was rewritten or removed, the file rolled back whole (the function of that time included), and the
    # rule still means what it meant.
    assert db.run("admin", "SELECT path_prefix, category FROM mg.policy_rules ORDER BY 1") == before
    assert db.run("admin", shape) == []
    assert db.one("admin", "SELECT mg.category('inbox-private/x.md')") == "auto_approve"

    # The owner decides what each rule was meant to be, and the schema applies.
    db.run("admin", "DELETE FROM mg.policy_rules WHERE path_prefix <> 'Finance/'")
    db.run("admin", "INSERT INTO mg.policy_rules VALUES ('inbox/', 'auto_approve')")
    db.apply_schema()
    assert db.run("admin", shape) == [(True,)]
    assert db.one("admin", "SELECT mg.category('inbox-private/x.md')") == "needs_approval"


def test_the_refusal_names_at_most_ten_rules_and_counts_them_all(db):
    db.run("admin", "ALTER TABLE mg.policy_rules DROP CONSTRAINT policy_rules_path_prefix_shape")
    db.run("admin", "INSERT INTO mg.policy_rules SELECT 'rule' || lpad(i::text, 2, '0'), 'forbidden' "
                    "FROM generate_series(1, 12) i")
    message = _apply_expecting_refusal(db).diag.message_primary
    assert message.startswith("mg.policy_rules: 12 rule(s) name neither a folder nor a note: 'rule01' (forbidden), ")
    assert message.endswith("'rule10' (forbidden), ...") and "rule11" not in message
    assert db.one("admin", "SELECT count(*) FROM mg.policy_rules") == 12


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


# ------------------------------------------------------ the daily cap and the isolation level of the caller

NOT_THIS_WAY = "0A000"  # feature_not_supported


def _session(db, who="proposer"):
    """A connection of its own for `who`, so that a transaction can be left open on it."""
    role, password = db.cluster.logins[who]
    return psycopg2.connect(**{**db.cluster.admin_params, "dbname": db.name, "user": role, "password": password})


@pytest.mark.parametrize("level", ["REPEATABLE READ", "SERIALIZABLE"])
def test_the_daily_cap_holds_against_a_session_whose_snapshot_is_older_than_the_other_proposals(db, raises_pg, level):
    """The guard counts the consumer's proposals after taking its lock. In read committed that count sees what was
    committed before the lock was granted; in a transaction that keeps one snapshot it sees the rows of the
    moment the transaction first looked, and a session that looked before the cap was filled went past it."""
    db.run("admin", "UPDATE mg.settings SET value = '2' WHERE key = 'daily_proposal_cap'")
    stale = _session(db)
    try:
        stale.set_session(isolation_level=level, autocommit=False)
        with stale.cursor() as cur:
            cur.execute("SELECT count(*) FROM mg.my_proposals()")  # the snapshot is taken here: no proposal yet
            assert cur.fetchone()[0] == 0
            # Other sessions of the same consumer fill the cap.
            first, second = propose(db, "proposer"), propose(db, "proposer")
            with raises_pg(NOT_THIS_WAY) as info:
                cur.execute("SELECT mg.propose('one too many', 'Projects/x.md')")
            assert "read committed" in info.value.diag.message_primary
            assert level.lower() in info.value.diag.message_primary
        stale.rollback()
        assert db.run("admin", "SELECT id FROM mg.proposals ORDER BY id") == [(first,), (second,)]
        # The same session, the ordinary way: it is refused by the cap like any other, and served under it.
        stale.set_session(isolation_level="READ COMMITTED", autocommit=False)
        with stale.cursor() as cur:
            with raises_pg(CAP_REACHED):
                cur.execute("SELECT mg.propose('one too many', 'Projects/x.md')")
            stale.rollback()
            db.run("admin", "UPDATE mg.settings SET value = '3' WHERE key = 'daily_proposal_cap'")
            cur.execute("SELECT mg.propose('the third', 'Projects/x.md')")
            third = cur.fetchone()[0]
        stale.commit()
    finally:
        stale.close()
    assert db.run("admin", "SELECT id FROM mg.proposals ORDER BY id") == [(first,), (second,), (third,)]


@pytest.mark.parametrize("level", ["REPEATABLE READ", "SERIALIZABLE"])
def test_propose_refuses_such_a_transaction_before_anything_else(db, raises_pg, level):
    """Also when nothing is at stake yet, and also for the replay of a known key: one answer, not one that depends
    on what the snapshot happens to hold."""
    known = propose(db, "proposer", key="k-1")
    conn = _session(db)
    try:
        conn.set_session(isolation_level=level, autocommit=False)
        with conn.cursor() as cur:
            for key in (None, "k-1", "k-2"):
                with raises_pg(NOT_THIS_WAY):
                    cur.execute("SELECT mg.propose('a line', 'Projects/x.md', NULL, %s)", (key,))
                conn.rollback()
    finally:
        conn.close()
    assert db.run("admin", "SELECT id FROM mg.proposals") == [(known,)]


@pytest.mark.parametrize("level", ["READ COMMITTED", "READ UNCOMMITTED"])
def test_an_ordinary_read_committed_proposal_still_works(db, level):
    """Read uncommitted is read committed in PostgreSQL: the count is as fresh, so it is served too."""
    conn = _session(db)
    try:
        conn.set_session(isolation_level=level, autocommit=False)
        with conn.cursor() as cur:
            cur.execute("SELECT mg.propose('a line', 'Projects/x.md')")
            pid = cur.fetchone()[0]
        conn.commit()
    finally:
        conn.close()
    assert propose(db, "proposer") > pid  # and so does the autocommit call every other test makes
    assert db.one("admin", "SELECT count(*) FROM mg.proposals") == 2


@pytest.mark.parametrize("level", ["REPEATABLE READ", "SERIALIZABLE"])
def test_the_owners_direct_insert_meets_the_same_refusal_in_the_guard(db, raises_pg, level):
    """Only the owner can insert without mg.propose; the guard trigger, which does the counting, refuses there."""
    params = {**db.cluster.admin_params, "dbname": db.name}
    owner = psycopg2.connect(**params)
    try:
        owner.set_session(isolation_level=level, autocommit=False)
        with owner.cursor() as cur, raises_pg(NOT_THIS_WAY):
            cur.execute("INSERT INTO mg.proposals (consumer, body, target_path) VALUES ('someone', 'x', 'a.md')")
        owner.rollback()
    finally:
        owner.close()
    assert db.one("admin", "SELECT count(*) FROM mg.proposals") == 0
    db.run("admin", "INSERT INTO mg.proposals (consumer, body, target_path) VALUES ('someone', 'x', 'a.md')")
    assert db.one("admin", "SELECT count(*) FROM mg.proposals") == 1


# ------------------------------------------------------- the daily cap and the age of the caller's transaction
#
# created_at is now(), the start of the transaction, and the cap counts the rows of the last 24 hours from there. A
# SQL client that opened read committed transactions on earlier days and kept them open dated its rows then,
# outside the window of every other session and of each other: the cap times the number of open transactions.

AGE_LIMIT = "> interval '1 minute'"
PROPOSE, GUARD = "mg.propose(text,text,text,text,text)", "mg.proposals_guard()"


def _definition(db, function):
    return db.one("admin", "SELECT pg_get_functiondef(%s::regprocedure)", (function,))


@pytest.fixture
def short_limit(db):
    """The two functions as the schema files define them, with one change made in this test database only: the
    age a transaction may have is one second instead of one minute, so that a test can outlive it without
    waiting a minute. The comparison, its place and the refusal are the shipped ones; that the shipped limit is
    one minute is checked on the text of the functions (the test below), not by waiting."""
    for function, times in ((PROPOSE, 1), (GUARD, 2)):
        text = _definition(db, function)
        assert text.count(AGE_LIMIT) == times and text.count("interval '") == times + (function == GUARD), function
        db.run("admin", text.replace(AGE_LIMIT, "> interval '1 second'"))
    return 1.3  # seconds: longer than the shortened limit


def test_the_limit_of_the_schema_is_one_minute_and_it_is_asked_before_anything_else(db):
    """In mg.propose right after the isolation level, before the idempotency key is looked up; in the guard at
    the top, and once more after the wait for the consumer's lock, which is where a transaction can grow old."""
    propose_text, guard_text = _definition(db, PROPOSE), _definition(db, GUARD)
    age = "clock_timestamp() - now() " + AGE_LIMIT
    assert propose_text.count(age) == 1 and guard_text.count(age) == 2
    assert (propose_text.index("transaction_isolation") < propose_text.index(age)
            < propose_text.index("p_idempotency_key IS"))
    lock, count = guard_text.index("pg_advisory_xact_lock"), guard_text.index("count(*)")
    assert guard_text.index(age) < guard_text.index("mg.category") < lock < guard_text.rindex(age) < count
    # A call the ordinary way is far from the limit, in the shipped functions.
    assert propose(db, "proposer") > 0


def test_a_transaction_that_has_been_open_for_a_while_cannot_propose(db, raises_pg, short_limit):
    known = propose(db, "proposer", key="k-1")
    old = _session(db)
    try:
        with old.cursor() as cur:
            cur.execute("SELECT pg_sleep(%s)", (short_limit,))  # the transaction is open from here
            for key in (None, "k-1", "k-2"):  # a new proposal, the replay of a known key, a new key: one answer
                with raises_pg(NOT_THIS_WAY) as info:
                    cur.execute("SELECT mg.propose('a line', 'Projects/x.md', NULL, %s)", (key,))
                assert info.value.diag.message_primary == (
                    "a proposal is made in a transaction of its own: this one has been open for more than one minute")
                assert "new transaction" in info.value.diag.message_hint
                old.rollback()
                cur.execute("SELECT pg_sleep(%s)", (short_limit,))
            old.rollback()
            # The same session in a transaction that just started is served.
            cur.execute("SELECT mg.propose('a line', 'Projects/x.md')")
            served = cur.fetchone()[0]
        old.commit()
    finally:
        old.close()
    assert db.run("admin", "SELECT id FROM mg.proposals ORDER BY id") == [(known,), (served,)]


def test_the_daily_cap_holds_against_transactions_opened_before_the_others_proposed(db, raises_pg, short_limit):
    """The case itself: several transactions opened early, then the cap filled by other sessions, then each of
    the early ones proposes. Each counted from its own start and saw an empty day."""
    db.run("admin", "UPDATE mg.settings SET value = '2' WHERE key = 'daily_proposal_cap'")
    early = [_session(db) for _ in range(3)]
    try:
        for conn in early:
            with conn.cursor() as cur:
                cur.execute("SELECT 1")  # read committed, open from now on
        with early[0].cursor() as cur:
            cur.execute("SELECT pg_sleep(%s)", (short_limit,))
        first, second = propose(db, "proposer"), propose(db, "proposer")
        for conn in early:
            with conn.cursor() as cur, raises_pg(NOT_THIS_WAY):
                cur.execute("SELECT mg.propose('one too many', 'Projects/x.md')")
            conn.rollback()
            with conn.cursor() as cur, raises_pg(CAP_REACHED):  # and in a new transaction the cap answers
                cur.execute("SELECT mg.propose('one too many', 'Projects/x.md')")
            conn.rollback()
    finally:
        for conn in early:
            conn.close()
    assert db.run("admin", "SELECT id FROM mg.proposals ORDER BY id") == [(first,), (second,)]


def test_a_transaction_that_grew_old_waiting_for_the_consumers_lock_is_refused_too(db, raises_pg, short_limit):
    """The check at the start is passed by a transaction that then waits: another session of the same consumer
    holds the lock the guard takes. When the lock comes, the start of the waiting transaction is as far back as
    the wait was long, so the guard asks again before it counts."""
    import threading

    known = propose(db, "proposer", key="k-1")
    holder, waiter = _session(db), _session(db)
    outcome: list = []

    def wait_and_propose():
        try:
            with waiter.cursor() as cur:
                cur.execute("SELECT mg.propose('waited', 'Projects/x.md')")
                outcome.append(cur.fetchone()[0])
        except psycopg2.Error as exc:
            outcome.append((exc.pgcode, exc.diag.message_primary))

    try:
        with holder.cursor() as cur:
            cur.execute("SELECT mg.propose('again', 'Projects/x.md', NULL, 'k-1')")  # a replay: the lock, no row
            assert cur.fetchone()[0] == known
            thread = threading.Thread(target=wait_and_propose)
            thread.start()
            cur.execute("SELECT pg_sleep(%s)", (short_limit,))
            assert thread.is_alive() and outcome == []  # still waiting for the lock
        holder.commit()
        thread.join(10)
        assert not thread.is_alive()
    finally:
        holder.close()
        waiter.close()
    assert outcome == [(NOT_THIS_WAY, "a proposal is made in a transaction of its own: this one has been open for "
                                      "more than one minute")]
    assert db.run("admin", "SELECT id FROM mg.proposals") == [(known,)]


def test_the_owners_direct_insert_in_an_old_transaction_meets_the_same_refusal_in_the_guard(db, raises_pg,
                                                                                            short_limit):
    owner = psycopg2.connect(**{**db.cluster.admin_params, "dbname": db.name})
    try:
        with owner.cursor() as cur:
            cur.execute("SELECT pg_sleep(%s)", (short_limit,))
            with raises_pg(NOT_THIS_WAY):
                cur.execute("INSERT INTO mg.proposals (consumer, body, target_path) VALUES ('someone', 'x', 'a.md')")
        owner.rollback()
        with owner.cursor() as cur:
            cur.execute("INSERT INTO mg.proposals (consumer, body, target_path) VALUES ('someone', 'x', 'a.md')")
        owner.commit()
    finally:
        owner.close()
    assert db.one("admin", "SELECT count(*) FROM mg.proposals") == 1


# ------------------------------------------------- one rule per folder or note, whatever its spelling or locale

E_ACUTE, COMBINING_ACUTE = chr(0xC9), chr(0x301)  # precomposed capital E with acute; the accent alone


def test_a_decomposed_capital_cannot_dodge_a_rule_where_lower_folds_ascii_only(db_c, raises_pg):
    """In a database of locale C, lower-casing before normalising turned 'E' + accent into a small letter and left
    the precomposed capital alone: the two forms of one folder name stopped matching, and the longer `forbidden`
    rule lost to the `auto_approve` rule around it."""
    db = db_c
    assert db.one("admin", "SELECT lower(%s)", (E_ACUTE,)) == E_ACUTE  # the premise: only ASCII folds here
    composed, decomposed = f"Inbox/{E_ACUTE}lite/", f"Inbox/E{COMBINING_ACUTE}lite/"
    db.run("admin", "INSERT INTO mg.policy_rules VALUES ('Inbox/', 'auto_approve'), (%s, 'forbidden')", (composed,))
    for folder in (composed, decomposed):
        assert db.one("admin", "SELECT mg.category(%s)", (folder + "x.md",)) == "forbidden", folder.encode()
        with raises_pg("MG403"):
            propose(db, "proposer", target=folder + "x.md")
    # A rule typed in decomposed form (a file manager's spelling) covers the composed paths as well.
    db.run("admin", "DELETE FROM mg.policy_rules")
    db.run("admin", "INSERT INTO mg.policy_rules VALUES (%s, 'forbidden')", (decomposed,))
    assert db.one("admin", "SELECT mg.category(%s)", (composed + "x.md",)) == "forbidden"
    assert db.one("admin", "SELECT mg.category(%s)", (f"Inbox/{E_ACUTE}lite.md",)) == "needs_approval"


def test_the_longest_rule_is_the_longest_as_compared_not_as_typed(db):
    """An outer rule typed in decomposed form has more characters than an inner rule typed composed."""
    syllable = chr(0xAC01)  # one Hangul syllable, three characters when decomposed
    outer = unicodedata.normalize("NFD", syllable * 3) + "/"
    inner = syllable * 3 + "/x/"
    assert len(outer) > len(inner)
    db.run("admin", "INSERT INTO mg.policy_rules VALUES (%s, 'auto_approve'), (%s, 'forbidden')", (outer, inner))
    assert db.one("admin", "SELECT mg.category(%s)", (inner + "n.md",)) == "forbidden"
    assert db.one("admin", "SELECT mg.category(%s)", (syllable * 3 + "/n.md",)) == "auto_approve"


@pytest.mark.parametrize("first, second", [
    ("Inbox/", "inbox/"),
    ("Notes/Log.md", "notes/log.MD"),
    (f"Caf{chr(0xE9)}/", f"Cafe{COMBINING_ACUTE}/"),
])
def test_two_rules_for_one_folder_or_note_in_two_spellings_are_refused(db, first, second, raises_pg):
    db.run("admin", "INSERT INTO mg.policy_rules VALUES (%s, 'auto_approve')", (first,))
    with raises_pg(UNIQUE_VIOLATION):
        db.run("admin", "INSERT INTO mg.policy_rules VALUES (%s, 'forbidden')", (second,))
    assert db.run("admin", "SELECT path_prefix, category FROM mg.policy_rules") == [(first, "auto_approve")]


def test_applying_the_schema_stops_on_stored_rules_that_differ_only_in_spelling_and_chooses_none(db):
    key = "SELECT count(*) FROM pg_indexes WHERE schemaname = 'mg' AND indexname = 'policy_rules_folded_key'"
    assert db.one("admin", key) == 1
    db.run("admin", "DROP INDEX mg.policy_rules_folded_key")  # a database from before the key
    db.run("admin", "INSERT INTO mg.policy_rules VALUES ('Inbox/', 'auto_approve'), ('inbox/', 'forbidden'), "
                    "('Finance/', 'forbidden'), (%s, 'forbidden'), (%s, 'auto_approve')",
           (f"Caf{chr(0xE9)}/", f"Cafe{COMBINING_ACUTE}/"))
    before = db.run("admin", "SELECT path_prefix, category FROM mg.policy_rules ORDER BY 1")

    error = _apply_expecting_refusal(db)
    assert error.pgcode == UNIQUE_VIOLATION and error.diag.constraint_name == "policy_rules_folded_key"
    message = error.diag.message_primary
    assert message.startswith("mg.policy_rules: 4 rule(s) name a folder or a note that another rule names in "
                              "another spelling: ")
    assert "'Inbox/' (auto_approve)" in message and "'inbox/' (forbidden)" in message and "Finance" not in message
    assert chr(0xE9) not in str(error) and COMBINING_ACUTE not in str(error)
    assert "no rule is chosen for you" in error.diag.message_hint
    assert db.run("admin", "SELECT path_prefix, category FROM mg.policy_rules ORDER BY 1") == before
    assert db.one("admin", key) == 0

    db.run("admin", "DELETE FROM mg.policy_rules WHERE path_prefix IN ('Inbox/', %s)", (f"Cafe{COMBINING_ACUTE}/",))
    db.apply_schema()
    assert db.one("admin", key) == 1
    assert db.one("admin", "SELECT mg.category('INBOX/x.md')") == "forbidden"
