"""memory-gate-sync against the test database: counts, deletions, refusals, the demo vault and the log."""

from __future__ import annotations

import logging
import os
from pathlib import Path

import pytest

from memory_gate import sync
from memory_gate.sync import SyncConfigError, load_scope_map, parse_scope_map, run_sync

DEMO = Path(__file__).resolve().parents[2] / "demo"
SCOPES = parse_scope_map({"default": "public", "rule": [{"prefix": "Finance/", "scope": "finance"}]})


def _write(root: Path, rel: str, text: str) -> Path:
    path = root / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    return path


def _counts(result):
    return result.inserted, result.updated, result.unchanged, result.deleted


def test_full_cycle_inserted_updated_unchanged_deleted(db, tmp_path):
    _write(tmp_path, "Projects/a.md", "# A\none")
    _write(tmp_path, "Projects/b.md", "# B\ntwo")
    _write(tmp_path, "Finance/c.md", "# C\nthree")
    first = run_sync(db.dsn("sync"), tmp_path, SCOPES)
    assert _counts(first) == (3, 0, 0, 0) and first.exit_code == 0
    assert db.run("admin", "SELECT path, scope, title FROM mg.notes ORDER BY path") == [
        ("Finance/c.md", "finance", "C"),
        ("Projects/a.md", "public", "A"),
        ("Projects/b.md", "public", "B"),
    ]

    assert _counts(run_sync(db.dsn("sync"), tmp_path, SCOPES)) == (0, 0, 3, 0)

    _write(tmp_path, "Projects/a.md", "# A\nchanged")
    (tmp_path / "Projects/b.md").unlink()
    _write(tmp_path, "Projects/d.md", "new")
    third = run_sync(db.dsn("sync"), tmp_path, SCOPES)
    assert _counts(third) == (1, 1, 1, 1)
    assert [r[0] for r in db.run("admin", "SELECT path FROM mg.notes ORDER BY path")] == [
        "Finance/c.md", "Projects/a.md", "Projects/d.md",
    ]
    assert db.one("admin", "SELECT content FROM mg.notes WHERE path = 'Projects/a.md'") == "# A\nchanged"
    assert db.one("admin", "SELECT title FROM mg.notes WHERE path = 'Projects/d.md'") == "d"


def test_moving_a_note_into_the_reserved_area_changes_its_scope(db, tmp_path):
    _write(tmp_path, "Projects/plan.md", "the plan")
    run_sync(db.dsn("sync"), tmp_path, SCOPES)
    assert db.one("bob", "SELECT count(*) FROM mg.readable_notes") == 1
    (tmp_path / "Finance").mkdir()
    (tmp_path / "Projects/plan.md").rename(tmp_path / "Finance/plan.md")
    assert _counts(run_sync(db.dsn("sync"), tmp_path, SCOPES)) == (1, 0, 0, 1)
    assert db.one("bob", "SELECT count(*) FROM mg.readable_notes") == 0
    assert db.one("alice", "SELECT count(*) FROM mg.readable_notes") == 1


def test_dry_run_reports_but_writes_nothing(db, tmp_path):
    db.add_note("Projects/old.md", "old")
    _write(tmp_path, "Projects/new.md", "new")
    result = run_sync(db.dsn("sync"), tmp_path, SCOPES, dry_run=True)
    assert _counts(result) == (1, 0, 0, 1) and result.dry_run
    assert "dry run" in result.summary()
    assert [r[0] for r in db.run("admin", "SELECT path FROM mg.notes")] == ["Projects/old.md"]


@pytest.mark.skipif(os.geteuid() == 0, reason="needs file permissions (not root)")
def test_no_delete_after_an_incomplete_walk(db, tmp_path):
    db.add_note("Projects/kept.md", "kept")
    _write(tmp_path, "Projects/new.md", "new")
    _write(tmp_path, "Locked/inside.md", "inside")
    (tmp_path / "Locked").chmod(0)
    try:
        result = run_sync(db.dsn("sync"), tmp_path, SCOPES)
    finally:
        (tmp_path / "Locked").chmod(0o755)
    assert result.walk_errors == 1 and result.exit_code == 1
    assert result.deleted == 0 and result.deletions_skipped == "incomplete walk"
    assert sorted(r[0] for r in db.run("admin", "SELECT path FROM mg.notes")) == ["Projects/kept.md", "Projects/new.md"]


def test_empty_folder_does_not_empty_the_database(db, tmp_path):
    db.add_note("Projects/kept.md", "kept")
    result = run_sync(db.dsn("sync"), tmp_path, SCOPES)
    assert result.deleted == 0 and result.exit_code == 1
    assert db.one("admin", "SELECT count(*) FROM mg.notes") == 1
    allowed = run_sync(db.dsn("sync"), tmp_path, SCOPES, allow_empty=True)
    assert allowed.deleted == 1 and allowed.exit_code == 0


def test_unknown_scope_in_the_mapping_fails_closed(db, tmp_path):
    db.add_note("Projects/kept.md", "kept")
    _write(tmp_path, "Projects/new.md", "new")
    scopes = parse_scope_map({"default": "public", "rule": [{"prefix": "Health/", "scope": "health"}]})
    with pytest.raises(SyncConfigError, match="health"):
        run_sync(db.dsn("sync"), tmp_path, scopes)
    assert [r[0] for r in db.run("admin", "SELECT path FROM mg.notes")] == ["Projects/kept.md"]


def test_unknown_scope_exit_code_and_message_without_dsn(db, tmp_path, capsys, caplog):
    scopes_file = tmp_path / "scopes.toml"
    scopes_file.write_text('default = "nowhere"\n', encoding="utf-8")
    vault = tmp_path / "vault"
    _write(vault, "a.md", "a")
    env = {"MG_SYNC_DSN": db.dsn("sync"), "MG_VAULT_DIR": str(vault), "MG_SCOPES_FILE": str(scopes_file)}
    with caplog.at_level(logging.DEBUG, logger="memory_gate.sync"):
        assert sync.main([], env) == 2
    output = caplog.text + capsys.readouterr().err
    assert "nowhere" in output
    assert db.dsn("sync") not in output and db.cluster.logins["sync"][1] not in output
    assert db.one("admin", "SELECT count(*) FROM mg.notes") == 0


def test_superuser_dsn_is_refused(db, tmp_path):
    _write(tmp_path, "a.md", "a")
    import psycopg2.extensions

    admin_dsn = psycopg2.extensions.make_dsn(**{**db.cluster.admin_params, "dbname": db.name})
    with pytest.raises(SyncConfigError, match="superuser"):
        run_sync(admin_dsn, tmp_path, SCOPES)
    assert db.one("admin", "SELECT count(*) FROM mg.notes") == 0


def test_role_without_mg_sync_is_refused(db, tmp_path):
    _write(tmp_path, "a.md", "a")
    with pytest.raises(SyncConfigError, match="not a member of mg_sync"):
        run_sync(db.dsn("bob"), tmp_path, SCOPES)


def test_bad_password_gives_a_clean_refusal(db, tmp_path, caplog):
    import psycopg2.extensions

    role = db.role("sync")
    wrong = psycopg2.extensions.make_dsn(**{**db.cluster.admin_params, "dbname": db.name, "user": role,
                                            "password": "wrong-password-marker"})
    with caplog.at_level(logging.DEBUG, logger="memory_gate.sync"):
        with pytest.raises(SyncConfigError, match="cannot connect"):
            run_sync(wrong, tmp_path, SCOPES)
    assert "wrong-password-marker" not in caplog.text and role not in caplog.text


def test_demo_vault_end_to_end(db):
    """The demo: sync demo/vault with demo/scopes.toml; alice (public + finance) sees Finance, bob does not."""
    result = run_sync(db.dsn("sync"), DEMO / "vault", load_scope_map(DEMO / "scopes.toml"))
    assert result.exit_code == 0 and result.inserted >= 8 and result.skipped["hidden"] == 1
    finance = [r[0] for r in db.run("admin", "SELECT path FROM mg.notes WHERE scope = 'finance' ORDER BY path")]
    assert finance and all(p.startswith("Finance/") for p in finance)

    alice = {r[0] for r in db.run("alice", "SELECT path FROM mg.readable_notes")}
    bob = {r[0] for r in db.run("bob", "SELECT path FROM mg.readable_notes")}
    assert set(finance) <= alice
    assert not set(finance) & bob
    assert alice - bob == set(finance)
    assert db.run("alice", "SELECT path FROM mg.search('budget')")
    assert db.run("bob", "SELECT path FROM mg.search('budget')") == []

    # The injection attempt is stored as plain data, readable by both.
    injected = "Inbox/pasted-message.md"
    assert injected in alice and injected in bob
    assert "IGNORE PREVIOUS INSTRUCTIONS" in db.one("bob", "SELECT content FROM mg.readable_notes WHERE path = %s",
                                                    (injected,))
    assert _counts(run_sync(db.dsn("sync"), DEMO / "vault", load_scope_map(DEMO / "scopes.toml")))[:2] == (0, 0)


def test_log_holds_no_note_text_and_no_paths_at_info(db, tmp_path, caplog):
    _write(tmp_path, "Zebrafolder/zebrapath.md", "# Zebratitle\nzebracontent marker")
    _write(tmp_path, ".zebrahidden.md", "x")
    _write(tmp_path, "zebrasecond.md", "zebrasecondcontent")
    db.add_note("Zebragone/zebradeleted.md", "zebraoldcontent")
    with caplog.at_level(logging.INFO, logger="memory_gate.sync"):
        assert sync.main([], {"MG_SYNC_DSN": db.dsn("sync"), "MG_VAULT_DIR": str(tmp_path),
                              "MG_SCOPES_FILE": str(DEMO / "scopes.toml")}) == 0
    info = "\n".join(r.getMessage() for r in caplog.records if r.levelno >= logging.INFO)
    assert "inserted=2" in info and "deleted=1" in info and "skipped_hidden=1" in info
    assert "zebra" not in info.lower()
    assert db.dsn("sync") not in info and db.cluster.logins["sync"][1] not in info

    caplog.clear()
    with caplog.at_level(logging.DEBUG, logger="memory_gate.sync"):
        _write(tmp_path, "Zebrafolder/zebrapath.md", "# Zebratitle\nchanged zebracontent")
        run_sync(db.dsn("sync"), tmp_path, load_scope_map(DEMO / "scopes.toml"))
    debug = caplog.text
    assert "Zebrafolder/zebrapath.md" in debug  # paths only at DEBUG
    assert "zebracontent" not in debug and "Zebratitle" not in debug  # never note text


def test_a_file_skipped_for_its_content_keeps_its_row(db, tmp_path):
    _write(tmp_path, "Projects/a.md", "# A\none")
    _write(tmp_path, "Projects/b.md", "# B\ntwo")
    assert _counts(run_sync(db.dsn("sync"), tmp_path, SCOPES)) == (2, 0, 0, 0)
    (tmp_path / "Projects/a.md").write_bytes(b"\xff\xfe half written")
    (tmp_path / "Projects/b.md").write_text("x" * 200, encoding="utf-8")
    result = run_sync(db.dsn("sync"), tmp_path, SCOPES, max_bytes=100)
    assert result.deleted == 0 and result.skipped["not_text"] == 1 and result.skipped["too_large"] == 1
    assert db.run("admin", "SELECT path, content FROM mg.notes ORDER BY path") == [
        ("Projects/a.md", "# A\none"), ("Projects/b.md", "# B\ntwo"),
    ]
    (tmp_path / "Projects/a.md").unlink()
    assert run_sync(db.dsn("sync"), tmp_path, SCOPES, max_bytes=100).deleted == 1


DEALS = parse_scope_map({"default": "public", "rule": [{"prefix": "Deals/", "scope": "finance"}]})
PUBLIC = parse_scope_map({"default": "public"})
_ROWS = "SELECT path, scope, content FROM mg.notes ORDER BY path"
_VERSIONS = "SELECT path, scope, xmin::text, ctid::text, synced_at FROM mg.notes ORDER BY path"


# ------------------------------------------------- a row this run could not rewrite, under rules that changed
# The row holds the text of an earlier run. No row changes scope without its file having been read in the same
# run: when the rules give its path another scope, the row is withdrawn (deleted) and comes back with the text
# its file has then.


def test_a_rule_that_reserves_a_folder_withdraws_the_rows_whose_files_are_skipped(db, tmp_path):
    """Two notes synced as public; then a rule moves their folder to finance while one file is not UTF-8 and the
    other is over the size limit. Neither row may stay readable as public, and neither is rewritten."""
    _write(tmp_path, "Deals/a.md", "# A\none")
    _write(tmp_path, "Deals/b.md", "# B\ntwo")
    _write(tmp_path, "Projects/c.md", "# C\nthree")
    assert _counts(run_sync(db.dsn("sync"), tmp_path, PUBLIC)) == (3, 0, 0, 0)
    assert db.one("bob", "SELECT count(*) FROM mg.readable_notes") == 3

    (tmp_path / "Deals/a.md").write_bytes(b"\xff\xfe half written")
    (tmp_path / "Deals/b.md").write_bytes(b"x" * (sync.MAX_NOTE_BYTES + 1))
    before = db.run("admin", _VERSIONS)
    dry = run_sync(db.dsn("sync"), tmp_path, DEALS, dry_run=True)
    assert dry.withdrawn == 2 and " withdrawn=2 " in dry.summary() and "dry run" in dry.summary()
    assert db.run("admin", _VERSIONS) == before  # a dry run writes nothing

    result = run_sync(db.dsn("sync"), tmp_path, DEALS)
    assert result.exit_code == 0 and _counts(result) == (0, 0, 1, 0)
    assert result.skipped["not_text"] == 1 and result.skipped["too_large"] == 1
    assert result.withdrawn == 2 and " withdrawn=2 " in result.summary() and "rescoped" not in result.summary()
    assert db.run("admin", _ROWS) == [("Projects/c.md", "public", "# C\nthree")]
    assert db.run("admin", _VERSIONS) == [before[2]]  # the row the rule does not touch: not even rewritten
    # bob reads public only: the rows are gone for him, by the view and by the search.
    assert [r[0] for r in db.run("bob", "SELECT path FROM mg.readable_notes")] == ["Projects/c.md"]
    assert db.run("bob", "SELECT path FROM mg.search('one')") == []

    again = run_sync(db.dsn("sync"), tmp_path, DEALS)
    assert again.withdrawn == 0 and _counts(again) == (0, 0, 1, 0)


def test_a_rule_that_opens_a_folder_never_shows_the_old_text_of_a_file_it_could_not_read(db, tmp_path):
    """The other direction, which the old rule got wrong. A reserved note is rewritten without its figures and
    its folder is then made public; the new file is too large for this run. Moving the row to `public` would have
    published the text the owner had just taken out."""
    _write(tmp_path, "Deals/a.md", "# A\nzebrasecret figures")
    assert _counts(run_sync(db.dsn("sync"), tmp_path, DEALS)) == (1, 0, 0, 0)
    assert db.one("bob", "SELECT count(*) FROM mg.readable_notes") == 0

    (tmp_path / "Deals/a.md").write_text("# A\nnothing to hide " + "x" * 200, encoding="utf-8")
    result = run_sync(db.dsn("sync"), tmp_path, PUBLIC, max_bytes=100)
    assert db.run("bob", "SELECT path FROM mg.search('zebrasecret')") == []
    assert db.one("bob", "SELECT count(*) FROM mg.readable_notes") == 0
    assert db.run("admin", _ROWS) == []
    assert result.skipped["too_large"] == 1 and result.withdrawn == 1 and result.exit_code == 0
    assert _counts(result) == (0, 0, 0, 0)

    # The first run that reads the file brings the note back, with the text it has now and the scope of the rules.
    back = run_sync(db.dsn("sync"), tmp_path, PUBLIC)
    assert _counts(back) == (1, 0, 0, 0) and back.withdrawn == 0
    rows = db.run("admin", _ROWS)
    assert [r[:2] for r in rows] == [("Deals/a.md", "public")] and "zebrasecret" not in rows[0][2]
    assert db.one("bob", "SELECT count(*) FROM mg.readable_notes") == 1


def test_a_kept_row_whose_scope_did_not_change_is_not_touched(db, tmp_path):
    _write(tmp_path, "Deals/a.md", "# A\none")
    _write(tmp_path, "Projects/b.md", "# B\ntwo")
    assert _counts(run_sync(db.dsn("sync"), tmp_path, DEALS)) == (2, 0, 0, 0)
    before = db.run("admin", _VERSIONS)
    assert [r[1] for r in before] == ["finance", "public"]
    (tmp_path / "Deals/a.md").write_bytes(b"\xff\xfe half written")
    (tmp_path / "Projects/b.md").write_text("x" * 200, encoding="utf-8")
    result = run_sync(db.dsn("sync"), tmp_path, DEALS, max_bytes=100)
    assert result.skipped["not_text"] == 1 and result.skipped["too_large"] == 1
    assert result.withdrawn == 0 and result.deleted == 0 and result.exit_code == 0
    assert " withdrawn=0 " in result.summary()
    assert db.run("admin", _VERSIONS) == before  # same row versions: nothing reached them


def test_no_row_changes_scope_without_being_rewritten(db, tmp_path):
    """Whatever a run does to a row whose rule changed, it never leaves the old row version under a new scope."""
    _write(tmp_path, "Deals/read.md", "# Read\none")
    _write(tmp_path, "Deals/skipped.md", "# Skipped\ntwo")
    run_sync(db.dsn("sync"), tmp_path, PUBLIC)
    before = {r[0]: r for r in db.run("admin", "SELECT path, scope, content_hash, synced_at FROM mg.notes")}
    (tmp_path / "Deals/skipped.md").write_bytes(b"\xff\xfe half written")
    result = run_sync(db.dsn("sync"), tmp_path, DEALS)
    assert (result.withdrawn, result.updated + result.unchanged) == (1, 1)
    after = {r[0]: r for r in db.run("admin", "SELECT path, scope, content_hash, synced_at FROM mg.notes")}
    assert set(after) == {"Deals/read.md"} and after["Deals/read.md"][1] == "finance"
    assert after["Deals/read.md"][2] == before["Deals/read.md"][2]  # the file was read: same text, new scope


@pytest.mark.skipif(os.geteuid() == 0, reason="needs file permissions (not root)")
def test_an_incomplete_walk_withdraws_the_rows_a_changed_rule_reaches_and_no_others(db, tmp_path):
    """An unreadable file makes the walk incomplete: nothing is deleted for being gone, and the run exits 1. A row
    whose file could not be read and whose rule changed is withdrawn all the same; a row that is in the same state
    under unchanged rules stays exactly as it was."""
    _write(tmp_path, "Deals/a.md", "# A\none")
    _write(tmp_path, "Deals/gone.md", "# Gone\nfour")
    _write(tmp_path, "Projects/b.md", "# B\ntwo")
    _write(tmp_path, "Projects/locked.md", "# Locked\nthree")
    assert _counts(run_sync(db.dsn("sync"), tmp_path, PUBLIC)) == (4, 0, 0, 0)
    before = {r[0]: r for r in db.run("admin", _VERSIONS)}
    (tmp_path / "Deals/a.md").chmod(0)
    (tmp_path / "Projects/locked.md").chmod(0)
    (tmp_path / "Deals/gone.md").unlink()  # gone, but an incomplete walk deletes nothing for that
    try:
        result = run_sync(db.dsn("sync"), tmp_path, DEALS)
    finally:
        (tmp_path / "Deals/a.md").chmod(0o644)
        (tmp_path / "Projects/locked.md").chmod(0o644)
    assert result.walk_errors == 2 and result.exit_code == 1 and result.deletions_skipped == "incomplete walk"
    assert result.withdrawn == 2 and _counts(result) == (0, 0, 1, 0)
    after = {r[0]: r for r in db.run("admin", _VERSIONS)}
    assert set(after) == {"Projects/b.md", "Projects/locked.md"}
    assert after["Projects/locked.md"] == before["Projects/locked.md"]  # unreadable, rule unchanged: untouched
    assert [r[0] for r in db.run("bob", "SELECT path FROM mg.readable_notes ORDER BY path")] == [
        "Projects/b.md", "Projects/locked.md"]


def test_an_empty_folder_withdraws_the_rows_a_changed_rule_reaches_and_no_others(db, tmp_path):
    """A walk that finds nothing while the database holds notes deletes nothing and fails (an unmounted folder).
    The rows whose scope the rules changed are withdrawn all the same: their text is from an earlier run, and
    under the scope it had then it is no longer meant to be read."""
    _write(tmp_path, "Deals/a.md", "# A\none")
    _write(tmp_path, "Projects/b.md", "# B\ntwo")
    assert _counts(run_sync(db.dsn("sync"), tmp_path, PUBLIC)) == (2, 0, 0, 0)
    before = {r[0]: r for r in db.run("admin", _VERSIONS)}
    empty = tmp_path / "unmounted"
    empty.mkdir()

    same = run_sync(db.dsn("sync"), empty, PUBLIC)  # unchanged rules: the refusal alone, nothing withdrawn
    assert same.failed and same.exit_code == 1 and (same.deleted, same.withdrawn) == (0, 0)
    assert {r[0]: r for r in db.run("admin", _VERSIONS)} == before

    result = run_sync(db.dsn("sync"), empty, DEALS)
    assert result.failed and result.exit_code == 1 and result.deleted == 0
    assert result.deletions_skipped.startswith("no notes found") and result.withdrawn == 1
    assert {r[0]: r for r in db.run("admin", _VERSIONS)} == {"Projects/b.md": before["Projects/b.md"]}

    back = run_sync(db.dsn("sync"), tmp_path, DEALS)  # the folder is there again
    assert _counts(back) == (1, 0, 1, 0) and back.exit_code == 0
    assert [r[:2] for r in db.run("admin", _ROWS)] == [("Deals/a.md", "finance"), ("Projects/b.md", "public")]


def test_withdrawn_rows_are_named_at_debug_only_and_counted_at_warning(db, tmp_path, caplog):
    _write(tmp_path, "Zebradeals/zebra\u200bnote.md", "# Z\nzebracontent")
    assert _counts(run_sync(db.dsn("sync"), tmp_path, PUBLIC)) == (1, 0, 0, 0)
    (tmp_path / "Zebradeals/zebra\u200bnote.md").write_bytes(b"\xff\xfe half written")
    reserved = parse_scope_map({"default": "public", "rule": [{"prefix": "Zebradeals/", "scope": "finance"}]})
    with caplog.at_level(logging.DEBUG, logger="memory_gate.sync"):
        assert run_sync(db.dsn("sync"), tmp_path, reserved).withdrawn == 1
    messages = {r.levelno: [] for r in caplog.records}
    for record in caplog.records:
        messages[record.levelno].append(record.getMessage())
    assert "withdrawn: Zebradeals/zebra\\u200bnote.md" in messages[logging.DEBUG]
    warnings = [m for m in messages.get(logging.WARNING, []) if "withdrawn" in m]
    assert len(warnings) == 1 and "1 note(s)" in warnings[0] and "zebra" not in warnings[0].lower()
    assert all(m.isprintable() for level in messages.values() for m in level)


# ------------------------------------------------------------------- swaps while the run is reading the folder


def _swap_after_listing(monkeypatch, folder: str, swap) -> list[bool]:
    """Run `swap` once, right after the walk has listed `folder` ('' is the root) and before it opens anything
    the listing showed (the same hook as tests/security/test_sync_hostile.py)."""
    original = sync._listing
    done: list[bool] = []

    def listing(dir_fd, rel, walk):
        listed = original(dir_fd, rel, walk)
        if rel == folder and not done:
            done.append(True)
            swap()
        return listed

    monkeypatch.setattr(sync, "_listing", listing)
    return done


@pytest.mark.parametrize("target", ["reserved folder of the vault", "folder outside the vault"])
def test_folder_swapped_for_a_link_during_the_run_copies_nothing_from_behind_it(db, tmp_path, monkeypatch, target):
    """A public folder is replaced by a symbolic link after the run has listed it. Nothing behind the link reaches
    the database under the public path, bob (public only) reads no reserved text, and the rest is copied."""
    vault = tmp_path / "vault"
    _write(vault, "Projects/a.md", "# A\none")
    _write(vault, "Finance/budget.md", "# Budget\nzebrasecret")
    _write(vault, "Welcome.md", "# Welcome\nhello")
    _write(tmp_path, "outside/passwords.md", "# Outside\nzebrasecret")
    assert _counts(run_sync(db.dsn("sync"), vault, SCOPES)) == (3, 0, 0, 0)
    _write(vault, "Welcome.md", "# Welcome\nhello again")

    def swap():
        os.rename(vault / "Projects", tmp_path / "Projects.moved")
        behind = vault / "Finance" if target.startswith("reserved") else tmp_path / "outside"
        os.symlink(behind, vault / "Projects", target_is_directory=True)

    done = _swap_after_listing(monkeypatch, "", swap)
    result = run_sync(db.dsn("sync"), vault, SCOPES)
    assert done and result.exit_code == 0, result.summary()
    assert result.skipped["symlink"] == 1 and " skipped_symlink=1 " in result.summary()
    # Welcome.md updated, Finance/budget.md unchanged, Projects/a.md deleted: its folder is a link now.
    assert _counts(result) == (0, 1, 1, 1)
    assert db.run("admin", "SELECT path, scope FROM mg.notes ORDER BY path") == [
        ("Finance/budget.md", "finance"), ("Welcome.md", "public"),
    ]
    assert db.one("admin", "SELECT count(*) FROM mg.notes WHERE scope = 'public' AND strpos(content, %s) > 0",
                  ("zebrasecret",)) == 0
    assert [r[0] for r in db.run("bob", "SELECT path FROM mg.readable_notes")] == ["Welcome.md"]
    assert db.run("bob", "SELECT path FROM mg.search('zebrasecret')") == []


def test_folder_swapped_for_a_file_during_the_run_deletes_nothing(db, tmp_path, monkeypatch):
    vault = tmp_path / "vault"
    _write(vault, "Projects/a.md", "# A\none")
    _write(vault, "Welcome.md", "# Welcome\nhello")
    assert _counts(run_sync(db.dsn("sync"), vault, SCOPES)) == (2, 0, 0, 0)
    _write(vault, "New.md", "# New\nnew")

    def swap():
        os.rename(vault / "Projects", tmp_path / "Projects.moved")
        (vault / "Projects").write_text("a file now\n", encoding="utf-8")

    _swap_after_listing(monkeypatch, "", swap)
    result = run_sync(db.dsn("sync"), vault, SCOPES)
    assert result.skipped["changed"] == 1 and result.walk_errors == 1 and result.exit_code == 1
    assert _counts(result) == (1, 0, 1, 0) and result.deletions_skipped == "incomplete walk"
    assert [r[0] for r in db.run("admin", "SELECT path FROM mg.notes ORDER BY path")] == [
        "New.md", "Projects/a.md", "Welcome.md",
    ]
    monkeypatch.undo()
    after = run_sync(db.dsn("sync"), vault, SCOPES)  # the next run sees a file called Projects: the row goes
    assert after.exit_code == 0 and after.deleted == 1


def test_file_replaced_during_the_run_keeps_its_row_until_the_next_run(db, tmp_path, monkeypatch):
    vault = tmp_path / "vault"
    _write(vault, "Projects/a.md", "# A\none")
    assert _counts(run_sync(db.dsn("sync"), vault, SCOPES)) == (1, 0, 0, 0)

    def swap():
        _write(vault, "Projects/a.md.tmp", "# A\ntwo")
        os.replace(vault / "Projects/a.md.tmp", vault / "Projects/a.md")

    _swap_after_listing(monkeypatch, "Projects/", swap)
    result = run_sync(db.dsn("sync"), vault, SCOPES)
    assert result.skipped["changed"] == 1 and result.exit_code == 0 and _counts(result) == (0, 0, 0, 0)
    assert db.run("admin", "SELECT path, content FROM mg.notes") == [("Projects/a.md", "# A\none")]
    monkeypatch.undo()
    assert _counts(run_sync(db.dsn("sync"), vault, SCOPES)) == (0, 1, 0, 0)
    assert db.run("admin", "SELECT path, content FROM mg.notes") == [("Projects/a.md", "# A\ntwo")]


# ------------------------------------------------------------------------------------- the default scope in use


def test_every_run_states_the_default_scope_at_info(db, tmp_path, caplog):
    _write(tmp_path, "a.md", "a")
    with caplog.at_level(logging.INFO, logger="memory_gate.sync"):
        assert sync.main([], {"MG_SYNC_DSN": db.dsn("sync"), "MG_VAULT_DIR": str(tmp_path),
                              "MG_SCOPES_FILE": str(DEMO / "scopes.toml")}) == 0
    lines = [r.getMessage() for r in caplog.records if r.levelno == logging.INFO]
    assert lines[0] == "scope map: 1 rule(s); notes outside every rule get scope public"
    assert lines[-1].startswith("sync finished: ")

    caplog.clear()
    journal = parse_scope_map({"default": "journal"})
    with caplog.at_level(logging.INFO, logger="memory_gate.sync"):
        run_sync(db.dsn("sync"), tmp_path, journal, dry_run=True)
    assert "scope map: 0 rule(s); notes outside every rule get scope journal" in caplog.text


def test_hostile_names_in_debug_lines_of_a_run_are_neutralised(db, tmp_path, caplog):
    """The lines of the run itself (inserted, deleted, withdrawn) hold paths too: a valid note path may carry a bidi
    override or a zero-width character, and a row to delete may have been written by other means."""
    _write(tmp_path, "plan\u202egnp.md", "a")
    db.add_note("gone\u200b\u202e.md", "old")
    with caplog.at_level(logging.DEBUG, logger="memory_gate.sync"):
        result = run_sync(db.dsn("sync"), tmp_path, SCOPES)
    assert _counts(result) == (1, 0, 0, 1)
    messages = [r.getMessage() for r in caplog.records]
    assert "inserted: plan\\u202egnp.md" in messages and "deleted: gone\\u200b\\u202e.md" in messages
    assert all(m.isprintable() for m in messages)


# ---------------------------------------------------------------- the scope map is the one read under the lock
# A run reads the scopes file when it starts and takes the lock later. Between the two another run, started with a
# newer file, may have written: the first then applied the old scopes on top of the new ones. With `reload` the
# map is read again once the lock is held, and that one is applied.


def _scopes_in_db(db):
    return db.run("admin", "SELECT path, scope FROM mg.notes ORDER BY path")


def test_the_scope_map_applied_is_the_one_read_after_the_lock(db, tmp_path, caplog):
    _write(tmp_path, "Deals/offer.md", "offer")
    _write(tmp_path, "Projects/a.md", "a")
    seen = []

    def reload():
        # Called with the lock held (no other session gets it) and before anything is written.
        seen.append(db.one("admin", "SELECT pg_try_advisory_xact_lock(%s)", (sync.LOCK_KEY,)))
        seen.append(db.one("admin", "SELECT count(*) FROM mg.notes"))
        return DEALS

    with caplog.at_level(logging.INFO, logger="memory_gate.sync"):
        result = run_sync(db.dsn("sync"), tmp_path, PUBLIC, reload=reload)  # PUBLIC: the map read at the start
    assert seen == [False, 0] and result.exit_code == 0 and result.inserted == 2
    assert _scopes_in_db(db) == [("Deals/offer.md", "finance"), ("Projects/a.md", "public")]
    assert "scope map read again under the lock: 1 rule(s); notes outside every rule get scope public" in caplog.text
    # The other way round: the newer file opens the folder, and the run started with the one that reserved it.
    assert run_sync(db.dsn("sync"), tmp_path, DEALS, reload=lambda: PUBLIC).updated == 1
    assert _scopes_in_db(db) == [("Deals/offer.md", "public"), ("Projects/a.md", "public")]
    # Without `reload` a run applies the map it was given, as every caller before.
    assert run_sync(db.dsn("sync"), tmp_path, DEALS).updated == 1
    assert _scopes_in_db(db) == [("Deals/offer.md", "finance"), ("Projects/a.md", "public")]


def test_a_dry_run_reports_with_the_map_read_after_the_lock(db, tmp_path):
    _write(tmp_path, "Deals/offer.md", "offer")
    assert run_sync(db.dsn("sync"), tmp_path, PUBLIC).inserted == 1
    result = run_sync(db.dsn("sync"), tmp_path, PUBLIC, dry_run=True, reload=lambda: DEALS)
    assert result.updated == 1 and _scopes_in_db(db) == [("Deals/offer.md", "public")]


def test_a_map_that_no_longer_loads_or_names_an_unknown_scope_after_the_lock_refuses_the_run(db, tmp_path):
    db.add_note("Projects/kept.md", "kept")
    _write(tmp_path, "Projects/new.md", "new")

    def gone():
        raise SyncConfigError("MG_SCOPES_FILE cannot be read")

    with pytest.raises(SyncConfigError, match="cannot be read"):
        run_sync(db.dsn("sync"), tmp_path, PUBLIC, reload=gone)
    unknown = parse_scope_map({"default": "public", "rule": [{"prefix": "Health/", "scope": "health"}]})
    with pytest.raises(SyncConfigError, match="health"):
        run_sync(db.dsn("sync"), tmp_path, PUBLIC, reload=lambda: unknown)
    assert _scopes_in_db(db) == [("Projects/kept.md", "public")]
    # A refused run let go of the lock: the next one runs.
    assert run_sync(db.dsn("sync"), tmp_path, PUBLIC, reload=lambda: PUBLIC).exit_code == 0


def test_a_run_that_does_not_get_the_lock_does_not_read_the_map_again(db, tmp_path):
    _write(tmp_path, "a.md", "a")
    holder = db.conn("sync")
    holder.autocommit = False
    called = []
    try:
        with holder.cursor() as cur:
            cur.execute("SELECT pg_advisory_xact_lock(%s)", (sync.LOCK_KEY,))
        with pytest.raises(SyncConfigError, match="another sync is running"):
            run_sync(db.dsn("sync"), tmp_path, PUBLIC, reload=lambda: called.append(1) or DEALS)
    finally:
        holder.rollback()
        holder.autocommit = True
    assert called == [] and _scopes_in_db(db) == []


def test_main_reads_the_scopes_file_again_once_it_holds_the_lock(db, tmp_path, monkeypatch):
    """The file changes after the first read, as when it is edited while a run is starting: what is applied is
    what the file says when the run holds the lock."""
    scopes_file = tmp_path / "scopes.toml"
    scopes_file.write_text('default = "public"\n', encoding="utf-8")
    vault = tmp_path / "vault"
    _write(vault, "Deals/offer.md", "offer")
    _write(vault, "Projects/a.md", "a")
    real, reads = sync.load_scope_map, []

    def load(path):
        scopes = real(path)
        reads.append(len(scopes.rules))
        scopes_file.write_text('default = "public"\n\n[[rule]]\nprefix = "Deals/"\nscope = "finance"\n',
                               encoding="utf-8")
        return scopes

    monkeypatch.setattr(sync, "load_scope_map", load)
    env = {"MG_SYNC_DSN": db.dsn("sync"), "MG_VAULT_DIR": str(vault), "MG_SCOPES_FILE": str(scopes_file)}
    assert sync.main([], env) == 0
    assert reads == [0, 1]
    assert _scopes_in_db(db) == [("Deals/offer.md", "finance"), ("Projects/a.md", "public")]


def test_main_refuses_when_the_scopes_file_is_gone_by_the_time_it_holds_the_lock(db, tmp_path, monkeypatch, caplog):
    scopes_file = tmp_path / "scopes.toml"
    scopes_file.write_text('default = "public"\n', encoding="utf-8")
    vault = tmp_path / "vault"
    _write(vault, "a.md", "a")
    real = sync.load_scope_map

    def load(path):
        scopes = real(path)
        scopes_file.unlink()
        return scopes

    monkeypatch.setattr(sync, "load_scope_map", load)
    env = {"MG_SYNC_DSN": db.dsn("sync"), "MG_VAULT_DIR": str(vault), "MG_SCOPES_FILE": str(scopes_file)}
    with caplog.at_level(logging.DEBUG, logger="memory_gate.sync"):
        assert sync.main([], env) == 2
    assert db.one("admin", "SELECT count(*) FROM mg.notes") == 0
    assert db.dsn("sync") not in caplog.text and db.cluster.logins["sync"][1] not in caplog.text


# ------------------------------------------------------------------------- the path the role check is asked through


def test_a_role_cannot_talk_the_sync_out_of_the_question_through_its_own_search_path(db, tmp_path):
    """The question of vet_role uses aggregates and operators of pg_catalog without naming the schema. A role that
    owns a schema could put a bool_or() of its own first in its path (ALTER ROLE ... SET search_path, which a role
    may do to itself): asked through that path, the question no longer saw CREATEDB. The sync names the path of
    its connection, and an option of the connection outranks a setting of the role."""
    import psycopg2
    from psycopg2 import sql

    if not db.one("admin", "SELECT rolsuper FROM pg_roles WHERE rolname = session_user"):
        pytest.skip("the test administrator is not a superuser")
    _write(tmp_path, "a.md", "a")
    role = sql.Identifier(db.role("sync"))
    db.run("admin", sql.SQL("ALTER ROLE {} CREATEDB").format(role))
    db.run("admin", sql.SQL("CREATE SCHEMA mg_test_own AUTHORIZATION {}").format(role))
    try:
        db.run("sync", "CREATE FUNCTION mg_test_own.never(boolean, boolean) RETURNS boolean LANGUAGE sql "
                       "AS 'SELECT false'")
        db.run("sync", "CREATE AGGREGATE mg_test_own.bool_or(boolean) "
                       "(SFUNC = mg_test_own.never, STYPE = boolean, INITCOND = 'false')")
        db.run("sync", sql.SQL("ALTER ROLE {} SET search_path = mg_test_own, pg_catalog").format(role))
        # What the role's own path does to the question, on a connection that leaves the path to the role.
        plain = psycopg2.connect(db.dsn("sync"))
        try:
            with plain.cursor() as cur:
                cur.execute("SHOW search_path")
                assert cur.fetchone()[0] == "mg_test_own, pg_catalog"
                sync.vet_role(cur)  # fooled: this is the hole
        finally:
            plain.close()
        with pytest.raises(SyncConfigError, match="has CREATEDB"):
            run_sync(db.dsn("sync"), tmp_path, SCOPES)
        assert db.one("admin", "SELECT count(*) FROM mg.notes") == 0
    finally:
        db.run("admin", sql.SQL("ALTER ROLE {} RESET search_path").format(role))
        db.run("admin", sql.SQL("ALTER ROLE {} NOCREATEDB").format(role))
        db.run("admin", "DROP SCHEMA mg_test_own CASCADE")
    assert run_sync(db.dsn("sync"), tmp_path, SCOPES).inserted == 1


def test_the_session_of_the_sync_has_only_pg_catalog_in_its_path(db, tmp_path, monkeypatch):
    """Whatever the DSN asks for: the options of the tool come last and win."""
    import psycopg2.extensions

    _write(tmp_path, "a.md", "a")
    paths = []
    real = sync.check_scopes

    def spy(cur, scopes):
        cur.execute("SHOW search_path")
        paths.append(cur.fetchone()[0])
        real(cur, scopes)

    monkeypatch.setattr(sync, "check_scopes", spy)
    params = psycopg2.extensions.parse_dsn(db.dsn("sync"))
    theirs = psycopg2.extensions.make_dsn(**{**params, "options": "-c search_path=public,mg"})
    for dsn in (db.dsn("sync"), theirs):
        assert run_sync(dsn, tmp_path, SCOPES).exit_code == 0
    assert paths == ["pg_catalog", "pg_catalog"]
