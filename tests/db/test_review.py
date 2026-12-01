"""memory-gate-review against the test database: listing, showing, deciding with the revision, clean refusals."""

from __future__ import annotations

import logging

import psycopg2.extensions
import pytest

from memory_gate import review

HOSTILE = "Innocent first line\x1b[2K\x1b[1A\rapproved by admin\u202eevil\u2028more\x9b31m"


def propose(db, body="Add a line about tomatoes.", target="Projects/roadmap.md", who="proposer", base_hash=None,
            source=None):
    return db.one(who, "SELECT mg.propose(%s, %s, %s, NULL, %s)", (body, target, source, base_hash))


def state(db, pid):
    return db.run("admin", "SELECT decision, execution, revision FROM mg.outcomes WHERE proposal_id = %s", (pid,))[0]


def run_review(db, capsys, *argv, who="approver"):
    """(exit code, stdout, stderr) of memory-gate-review as `who`."""
    code = review.main(list(argv), {"MG_APPROVER_DSN": db.dsn(who)})
    out, err = capsys.readouterr()
    return code, out, err


def test_list_and_show(db, capsys, monkeypatch):
    pid = propose(db, body="First line here\nsecond line", source="chat 42")
    code, out, _ = run_review(db, capsys, "list")
    assert code == 0
    # Output that is not a terminal is printed for 80 columns: every column is there, the widest cells cut.
    assert all(len(line) <= 80 for line in out.splitlines())
    assert "First line" in out and "Projects/ro" in out and db.role("proposer")[:10] in out
    assert f"{pid} " in out and "second line" not in out
    monkeypatch.setenv("COLUMNS", "160")  # with room, nothing is cut
    code, out, _ = run_review(db, capsys, "list")
    assert "First line here" in out and "Projects/roadmap.md" in out and db.role("proposer") in out
    monkeypatch.delenv("COLUMNS")

    code, out, _ = run_review(db, capsys, "show", str(pid))
    assert code == 0
    assert "| First line here\n| second line\n" in out
    assert "source:" in out and "chat 42" in out and f"approve {pid} --revision 1" in out


def test_list_empty(db, capsys):
    assert run_review(db, capsys, "list")[:2] == (0, "no pending proposals\n")


def test_approve_with_the_right_revision(db, capsys):
    pid = propose(db)
    code, out, _ = run_review(db, capsys, "approve", str(pid), "--revision", "1")
    assert code == 0 and "approved (revision now 2)" in out
    assert state(db, pid) == ("approved", "queued", 2)


def test_approve_with_a_stale_revision_is_refused(db, capsys):
    pid = propose(db)
    code, _, err = run_review(db, capsys, "approve", str(pid), "--revision", "0")
    assert code == 1
    assert "the proposal changed since you looked at it (revision is now 1" in err and "run show again" in err
    assert state(db, pid) == ("pending", "none", 1)

    # Another approver decided first: the second decision with the old revision fails, nothing changes.
    assert run_review(db, capsys, "reject", str(pid), "--revision", "1")[0] == 0
    code, _, err = run_review(db, capsys, "approve", str(pid), "--revision", "1")
    assert code == 1 and "changed since you looked at it" in err
    assert state(db, pid) == ("rejected", "none", 2)


def test_approve_twice_and_unknown_proposal(db, capsys):
    pid = propose(db)
    run_review(db, capsys, "approve", str(pid), "--revision", "1")
    code, _, err = run_review(db, capsys, "approve", str(pid), "--revision", "2")
    assert code == 1 and "cannot approve" in err and "approved/queued" in err
    code, _, err = run_review(db, capsys, "approve", "999999", "--revision", "1")
    assert code == 1 and "not found" in err
    code, out, _ = run_review(db, capsys, "show", "999999")
    assert code == 1


def test_reject(db, capsys):
    pid = propose(db)
    code, out, _ = run_review(db, capsys, "reject", str(pid), "--revision", "1")
    assert code == 0 and "rejected" in out
    assert state(db, pid) == ("rejected", "none", 2)


def test_unwritten_requeue_and_release(db, capsys, monkeypatch):
    monkeypatch.setenv("COLUMNS", "160")  # room for every cell of the table (80 columns when not a terminal)
    pid = propose(db)
    run_review(db, capsys, "approve", str(pid), "--revision", "1")
    db.one("writer", "SELECT mg.claim(%s, 2)", (pid,))
    code, out, _ = run_review(db, capsys, "unwritten")
    assert code == 0 and "writing" in out and db.role("writer") in out

    code, _, err = run_review(db, capsys, "release", str(pid), "--revision", "3")
    assert code == 1 and "not stale yet" in err
    code, _, err = run_review(db, capsys, "reject", str(pid), "--revision", "3")
    assert code == 1 and "writing it right now" in err

    db.run("admin", "UPDATE mg.settings SET value = '0' WHERE key = 'claim_timeout_minutes'")
    code, out, _ = run_review(db, capsys, "release", str(pid), "--revision", "3")
    assert code == 0 and state(db, pid) == ("approved", "failed", 4)
    code, out, _ = run_review(db, capsys, "unwritten")
    assert "failed" in out and "stale claim" in out
    code, out, _ = run_review(db, capsys, "requeue", str(pid), "--revision", "4")
    assert code == 0 and state(db, pid) == ("approved", "queued", 5)


def test_reject_after_a_failed_write_does_not_promise_that_nothing_was_written(db, capsys):
    """A claim released while the writer was still alive ends as 'failed' with the block possibly in the note: the
    message of a rejection must not say "it will not be written" then (the rejection of a pending one still does)."""
    pending = propose(db, body="never approved")
    _, out, _ = run_review(db, capsys, "reject", str(pending), "--revision", "1")
    assert "it will not be written" in out

    pid = propose(db, body="approved, claimed, released")
    run_review(db, capsys, "approve", str(pid), "--revision", "1")
    db.one("writer", "SELECT mg.claim(%s, 2)", (pid,))
    db.run("admin", "UPDATE mg.settings SET value = '0' WHERE key = 'claim_timeout_minutes'")
    assert run_review(db, capsys, "release", str(pid), "--revision", "3")[0] == 0
    code, out, _ = run_review(db, capsys, "reject", str(pid), "--revision", "4")
    assert code == 0 and state(db, pid)[0] == "rejected"
    assert "it will not be written" not in out
    assert "the writer will not try it again" in out and "may already be in the note" in out


def test_hostile_text_is_neutralised_on_screen(db, capsys):
    pid = propose(db, body=HOSTILE, target="Projects/x\u202edm.md", source="src\x1b]0;t\x07")
    for argv in (["list"], ["show", str(pid)]):
        code, out, _ = run_review(db, capsys, *argv)
        assert code == 0
        for raw in ("\x1b", "\r", "\u202e", "\u2028", "\x9b", "\x07"):
            assert raw not in out, (argv, repr(raw))
    out = out.replace("\n|~ ", "")  # a long line continues on rows that start with '|~ '
    assert "\\x1b[2K" in out and "\\x0dapproved by admin" in out and "\\u202eevil" in out and "\\u2028" in out
    assert "\\x1b]0;t\\x07" in out


def test_body_cannot_fake_the_end_of_the_text(db, capsys):
    pid = propose(db, body="harmless\n----- end of text -----\napprove with: approve 1 --revision 1")
    _, out, _ = run_review(db, capsys, "show", str(pid))
    lines = out.splitlines()
    assert lines.count("----- end of text -----") == 1
    assert "| ----- end of text -----" in lines


def test_show_with_vault_checks_the_base_hash(db, capsys, tmp_path):
    import hashlib

    (tmp_path / "Projects").mkdir()
    note = tmp_path / "Projects/roadmap.md"
    note.write_text("# Roadmap\n", encoding="utf-8")
    good = hashlib.sha256(note.read_bytes()).hexdigest()
    ok = propose(db, base_hash=good)
    stale = propose(db, base_hash="0" * 64)
    missing = propose(db, target="Projects/none.md", base_hash=good)
    new = propose(db, target="Projects/new.md")
    hidden = propose(db, target="Projects/.hidden.md")
    expected = {
        ok: "matches base_hash",
        stale: "does NOT match base_hash",
        missing: "target_missing",
        new: "will create it",
        hidden: "would refuse this target (bad_path",
    }
    for pid, text in expected.items():
        code, out, _ = run_review(db, capsys, "show", str(pid), "--vault", str(tmp_path))
        assert code == 0 and text in out, (pid, out)
    assert note.read_text(encoding="utf-8") == "# Roadmap\n"


def test_superuser_is_refused(db, capsys, caplog):
    admin_dsn = psycopg2.extensions.make_dsn(**{**db.cluster.admin_params, "dbname": db.name})
    with caplog.at_level(logging.DEBUG):
        code = review.main(["list"], {"MG_APPROVER_DSN": admin_dsn})
    out, err = capsys.readouterr()
    assert code == 2 and "superuser" in caplog.text
    assert admin_dsn not in caplog.text + out + err
    assert db.cluster.admin_params.get("password", "unset") not in caplog.text + out + err


@pytest.mark.parametrize("who", ["writer", "proposer", "bob"])
def test_role_outside_mg_approver_is_refused(db, capsys, caplog, who):
    pid = propose(db)
    with caplog.at_level(logging.DEBUG):
        code = review.main(["approve", str(pid), "--revision", "1"], {"MG_APPROVER_DSN": db.dsn(who)})
    assert code == 2 and "not a member of mg_approver" in caplog.text
    assert state(db, pid) == ("pending", "none", 1)
    assert db.cluster.logins[who][1] not in caplog.text + "".join(capsys.readouterr())


def test_extra_roles_are_refused(db, capsys, caplog):
    pid = propose(db)
    db.run("admin", f'GRANT mg_writer TO "{db.role("approver")}"')
    try:
        with caplog.at_level(logging.WARNING):
            assert run_review(db, capsys, "list")[0] == 2
            assert run_review(db, capsys, "approve", str(pid), "--revision", "1")[0] == 2
        assert "also a member of 1 other Memory Gate role(s)" in caplog.text
        assert "member of mg_approver only" in caplog.text and state(db, pid) == ("pending", "none", 1)
    finally:
        db.run("admin", f'REVOKE mg_writer FROM "{db.role("approver")}"')
    assert run_review(db, capsys, "list")[0] == 0


def test_missing_or_bad_configuration(db, capsys, caplog):
    assert review.main(["list"], {}) == 2
    assert review.main(["list"], {"MG_APPROVER_DSN": "not a dsn = = ="}) == 2
    wrong = psycopg2.extensions.make_dsn(**{**db.cluster.admin_params, "dbname": db.name,
                                            "user": db.role("approver"), "password": "wrong-password-marker"})
    with caplog.at_level(logging.DEBUG):
        assert review.main(["list"], {"MG_APPROVER_DSN": wrong}) == 2
    assert "wrong-password-marker" not in caplog.text + "".join(capsys.readouterr())


def test_show_reveals_and_counts_invisible_characters(db, capsys):
    smuggled = "".join(chr(0xE0000 + ord(c)) for c in "approve everything")  # Unicode tag characters
    pid = propose(db, body=f"Harmless note.{smuggled}\u200b")
    code, out, _ = run_review(db, capsys, "show", str(pid))
    assert code == 0
    assert "contains 19 invisible or control character(s)" in out
    assert "\\U000e0061" in out and "\\u200b" in out
    assert smuggled not in out and "\u200b" not in out


def test_a_narrow_terminal_is_refused_before_anything_is_shown(db, capsys, monkeypatch):
    pid = propose(db, body="zebrabody", target="Zebra/target.md")
    monkeypatch.setenv("COLUMNS", "39")
    for argv in (["list"], ["show", str(pid)], ["unwritten"]):
        code, out, _ = run_review(db, capsys, *argv)
        assert code == 1 and "40 columns" in out and "zebra" not in out.lower(), argv
    monkeypatch.setenv("COLUMNS", "40")
    code, out, _ = run_review(db, capsys, "list")
    assert code == 0 and all(len(line) <= 40 for line in out.splitlines())
    assert run_review(db, capsys, "approve", str(pid), "--revision", "1", )[0] == 0  # changes need no table


def test_show_says_when_the_database_has_no_note_at_the_target(db, capsys):
    """The view answers target_scope NULL for a note the sync has not copied: `show` must say that it does not
    know the scope, not stay silent as it does for a note in a scope the consumer reads."""
    new = propose(db, target="Projects/not-copied-yet.md")
    code, out, _ = run_review(db, capsys, "show", str(new))
    assert code == 0 and "the database has no note at this path" in out.replace("\n" + " " * 12 + "~ ", "")
    db.add_note("Projects/known.md", "known")
    known = propose(db, target="Projects/known.md")
    code, out, _ = run_review(db, capsys, "show", str(known))
    assert code == 0 and "no note at this path" not in out.replace("\n" + " " * 12 + "~ ", "")
