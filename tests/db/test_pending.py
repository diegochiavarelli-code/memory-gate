"""memory-gate-pending against the test database: each output form, each exit code, --older-than, and that nothing
but role names, counts and times can come out of it, whatever the proposals and the role names contain."""

from __future__ import annotations

import json
import logging
import re
import secrets
from datetime import UTC, datetime, timedelta

import hostile
import psycopg2
import psycopg2.extensions
import pytest
from psycopg2 import sql

from memory_gate import pending

OLD = datetime(2026, 3, 2, 9, 15, 42, tzinfo=UTC)
WHEN = r"\d{4}-\d\d-\d\d \d\d:\d\d UTC"


def propose(db, who="proposer", body="Add a line about tomatoes.", target="Projects/roadmap.md", source=None):
    return db.one(who, "SELECT mg.propose(%s, %s, %s)", (body, target, source))


def backdated(db, consumer: str, created_at: datetime) -> int:
    """A pending proposal with a chosen age and consumer, inserted by the owner (mg.propose always says now)."""
    return db.one("admin", "INSERT INTO mg.proposals (consumer, body, target_path, created_at) "
                           "VALUES (%s, 'old text', 'Projects/roadmap.md', %s) RETURNING id", (consumer, created_at))


def run_pending(db, capsys, *argv, who="notifier", env=None):
    """(exit code, stdout, stderr) of memory-gate-pending as `who`."""
    code = pending.main(list(argv), {"MG_PENDING_DSN": db.dsn(who), **(env or {})})
    out, err = capsys.readouterr()
    return code, out, err


def test_nothing_pending_is_exit_0_in_every_form(db, notifier, capsys):
    assert run_pending(db, capsys) == (0, "no proposal waits for review\n", "")
    code, out, _ = run_pending(db, capsys, "--json")
    assert code == 0 and json.loads(out) == {"total": 0, "oldest": None, "older_than_minutes": 0, "consumers": []}
    assert run_pending(db, capsys, "--quiet") == (0, "", "")


def test_something_pending_is_exit_10_with_one_line(db, notifier, capsys):
    backdated(db, "alice", OLD)
    backdated(db, "alice", OLD + timedelta(days=1))
    backdated(db, "bob", OLD + timedelta(hours=1))
    assert run_pending(db, capsys) == (
        10, "3 proposals wait for review (oldest since 2026-03-02 09:15 UTC; alice 2, bob 1)\n", "")
    assert run_pending(db, capsys, "--quiet") == (10, "", "")


def test_the_line_names_real_consumers_most_proposals_first(db, notifier, capsys):
    propose(db, who="proposer2")
    propose(db)
    propose(db, target="Projects/ideas.md")
    code, out, _ = run_pending(db, capsys)
    assert code == 10
    assert re.fullmatch(rf"3 proposals wait for review \(oldest since {WHEN}; "
                        rf"{db.role('proposer')} 2, {db.role('proposer2')} 1\)\n", out), out


def test_one_proposal_reads_in_the_singular(db, notifier, capsys):
    backdated(db, "bob", OLD)
    assert run_pending(db, capsys)[1] == "1 proposal waits for review (oldest since 2026-03-02 09:15 UTC; bob 1)\n"


def test_json_is_one_object_with_total_oldest_and_each_consumer(db, notifier, capsys):
    backdated(db, "alice", OLD)
    backdated(db, "alice", OLD + timedelta(days=1))
    backdated(db, "bob", OLD + timedelta(hours=1))
    code, out, err = run_pending(db, capsys, "--json")
    assert code == 10 and err == "" and out.count("\n") == 1 and out.endswith("\n")
    assert json.loads(out) == {
        "total": 3, "oldest": "2026-03-02T09:15:42Z", "older_than_minutes": 0,
        "consumers": [{"consumer": "alice", "pending": 2, "oldest": "2026-03-02T09:15:42Z"},
                      {"consumer": "bob", "pending": 1, "oldest": "2026-03-02T10:15:42Z"}],
    }


def test_older_than_ignores_what_was_filed_a_moment_ago(db, notifier, capsys):
    propose(db)
    assert run_pending(db, capsys)[0] == 10
    assert run_pending(db, capsys, "--older-than", "30") == (
        0, "no proposal waits for review (for 30 minutes or more)\n", "")
    assert run_pending(db, capsys, "--older-than", "30", "--quiet") == (0, "", "")

    now = db.one("admin", "SELECT now()")
    backdated(db, "bob", now - timedelta(hours=2))
    code, out, _ = run_pending(db, capsys, "--older-than", "30")
    assert code == 10
    assert re.fullmatch(rf"1 proposal waits for review \(for 30 minutes or more; oldest since {WHEN}; bob 1\)\n", out)
    code, out, _ = run_pending(db, capsys, "--older-than", "30", "--json")
    data = json.loads(out)
    assert code == 10 and (data["total"], data["older_than_minutes"]) == (1, 30)
    assert [c["consumer"] for c in data["consumers"]] == ["bob"]
    assert run_pending(db, capsys, "--older-than", "600")[:2] == (
        0, "no proposal waits for review (for 600 minutes or more)\n")
    code, out, _ = run_pending(db, capsys, "--older-than", "0")
    assert code == 10 and out.startswith("2 proposals wait for review (oldest since ")


def test_decided_proposals_no_longer_wait(db, notifier, capsys):
    first, second = propose(db), propose(db)
    db.one("approver", "SELECT mg.decide(%s, 'approved', 1)", (first,))
    assert run_pending(db, capsys)[1].startswith("1 proposal waits for review (")
    db.one("approver", "SELECT mg.decide(%s, 'rejected', 1)", (second,))
    assert run_pending(db, capsys) == (0, "no proposal waits for review\n", "")


def test_an_approvers_role_works_too(db, capsys, caplog):
    propose(db)
    with caplog.at_level(logging.WARNING):
        code, out, _ = run_pending(db, capsys, who="approver")
    assert code == 10 and out.startswith("1 proposal waits for review (")
    assert caplog.text == ""  # the documented alternative to a notifier role: no warning


# ------------------------------------------------------------------------------------------ hostile content


def test_only_counts_appear_when_proposals_carry_hostile_text_and_paths(db, notifier, capsys):
    """Every storable text of the hostile corpus as a body and as a source, on hostile target paths. What comes
    out is compared whole: a role name, a number and a time leave no room for anything else."""
    db.run("admin", "UPDATE mg.settings SET value = '100000' WHERE key = 'daily_proposal_cap'")
    targets = ["Projects/zebra-path\u202e\u200b-marker.md", "Projects/\U000e0041zebra/[31m;rm -rf.md"]
    stored = 0
    for i, (_, text) in enumerate(hostile.TEXTS + hostile.MARKER_FORGERIES):
        if not hostile.storable(text) or not text or len(text) > 1000:
            continue
        propose(db, body=f"zebra-body {text}", target=targets[i % 2], source=f"zebra-source {text}"[:1000])
        stored += 1
    assert stored > 40
    oldest = db.one("admin", "SELECT min(created_at) FROM mg.proposals").astimezone(UTC)
    role = db.role("proposer")

    code, out, err = run_pending(db, capsys)
    assert (code, err) == (10, "")
    assert out == f"{stored} proposals wait for review (oldest since {oldest:%Y-%m-%d %H:%M} UTC; {role} {stored})\n"
    code, out, err = run_pending(db, capsys, "--json")
    assert (code, err) == (10, "")
    stamp = f"{oldest:%Y-%m-%dT%H:%M:%SZ}"
    assert json.loads(out) == {"total": stored, "oldest": stamp, "older_than_minutes": 0,
                               "consumers": [{"consumer": role, "pending": stored, "oldest": stamp}]}
    assert "zebra" not in out and "Projects" not in out and all(" " <= ch <= "~" for ch in out.rstrip("\n"))


def test_a_hostile_role_name_is_neutralised(db, notifier, capsys):
    """Consumer names are role names, and a role name may hold anything but NUL. A real role, logging in and
    proposing through mg.propose: the name is recorded as it is and shown as visible escapes."""
    name = f"e\x1b[2K\rno proposal waits\u202e\u200b\x7f\n{secrets.token_hex(3)}"
    password = secrets.token_urlsafe(24)
    db.run("admin", sql.SQL("CREATE ROLE {} LOGIN PASSWORD {} IN ROLE mg_proposer").format(
        sql.Identifier(name), sql.Literal(password)))
    try:
        conn = psycopg2.connect(**{**db.cluster.admin_params, "dbname": db.name, "user": name, "password": password})
        try:
            conn.autocommit = True
            with conn.cursor() as cur:
                cur.execute("SELECT mg.propose('harmless', 'Projects/roadmap.md')")
        finally:
            conn.close()
        assert db.one("admin", "SELECT consumer FROM mg.proposals") == name

        code, out, err = run_pending(db, capsys)
        assert (code, err) == (10, "") and out.count("\n") == 1
        for raw in ("\x1b", "\r", "\u202e", "\u200b", "\x7f"):
            assert raw not in out, repr(raw)
        shown = "e\\x1b[2K\\x0dno proposal waits\\u202e\\u200b\\x7f\\x0a" + name[-6:]
        assert re.fullmatch(rf"1 proposal waits for review \(oldest since {WHEN}; {re.escape(shown)} 1\)\n", out), out

        code, out, _ = run_pending(db, capsys, "--json")
        assert code == 10 and all(" " <= ch <= "~" for ch in out.rstrip("\n")) and out.count("\n") == 1
        assert json.loads(out)["consumers"][0]["consumer"] == name
    finally:
        db.run("admin", sql.SQL("DROP ROLE IF EXISTS {}").format(sql.Identifier(name)))


# ------------------------------------------------------------------------------------- refusals and errors


def test_a_superuser_dsn_is_refused(db, capsys, caplog):
    propose(db)
    admin_dsn = psycopg2.extensions.make_dsn(**{**db.cluster.admin_params, "dbname": db.name})
    for argv in ([], ["--json"], ["--quiet"]):
        with caplog.at_level(logging.DEBUG):
            code = pending.main(argv, {"MG_PENDING_DSN": admin_dsn})
        out, err = capsys.readouterr()
        assert code == 2 and out == "" and "superuser" in caplog.text
        assert admin_dsn not in caplog.text + err
        assert db.cluster.admin_params.get("password", "unset") not in caplog.text + err


@pytest.mark.parametrize("who", ["proposer", "bob", "sync", "writer", "gate_nobody"])
def test_a_role_that_may_not_read_the_summary_is_exit_1(db, capsys, caplog, who):
    propose(db)
    with caplog.at_level(logging.DEBUG):
        code, out, err = run_pending(db, capsys, who=who)
    assert code == 1 and out == ""
    assert "may not read the pending summary (is it a member of mg_notifier?)" in caplog.text
    assert db.cluster.logins[who][1] not in caplog.text + err and "postgresql://" not in caplog.text + err


def test_a_wrong_password_is_exit_1_and_is_not_shown(db, notifier, capsys, caplog):
    wrong = psycopg2.extensions.make_dsn(**{**db.cluster.admin_params, "dbname": db.name, "user": notifier,
                                            "password": "wrong-password-marker"})
    with caplog.at_level(logging.DEBUG):
        assert pending.main([], {"MG_PENDING_DSN": wrong}) == 1
    out, err = capsys.readouterr()
    assert out == "" and "wrong-password-marker" not in caplog.text + err
    assert "cannot connect with MG_PENDING_DSN" in caplog.text


def test_a_database_without_the_function_is_exit_1_with_the_file_to_apply(db, notifier, capsys, caplog):
    db.run("admin", "DROP FUNCTION mg.pending_summary(integer)")
    with caplog.at_level(logging.DEBUG):
        code, out, _ = run_pending(db, capsys)
    assert code == 1 and out == "" and "apply schema/004_pending.sql" in caplog.text


def test_a_role_with_more_memory_gate_roles_is_refused(db, notifier, capsys, caplog):
    propose(db)
    assert run_pending(db, capsys)[0] == 10
    db.run("admin", sql.SQL("GRANT mg_writer, mg_scope_finance TO {}").format(sql.Identifier(notifier)))
    with caplog.at_level(logging.WARNING):
        code, out, _ = run_pending(db, capsys)
    assert code == 2 and out == ""  # a configuration error: neither "nothing waits" nor "something waits"
    assert "also a member of 2 other Memory Gate role(s)" in caplog.text and "mg_notifier only" in caplog.text
    assert notifier not in caplog.text


def test_the_session_is_read_only_and_the_tool_changes_nothing(db, notifier, capsys, monkeypatch):
    propose(db)
    seen = {}
    real = pending.read_summary

    def spy(cur, older_than=0):
        cur.execute("SHOW transaction_read_only")
        seen["read_only"] = cur.fetchone()[0]
        return real(cur, older_than)

    monkeypatch.setattr(pending, "read_summary", spy)
    before = db.run("admin", "SELECT count(*), max(id) FROM mg.outcome_history")
    assert run_pending(db, capsys)[0] == 10
    assert seen == {"read_only": "on"}
    assert db.run("admin", "SELECT count(*), max(id) FROM mg.outcome_history") == before
