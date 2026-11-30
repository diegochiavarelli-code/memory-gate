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
_ROWS = "SELECT path, scope, content FROM mg.notes ORDER BY path"


def test_a_new_scope_rule_reaches_rows_whose_file_is_skipped_for_its_content(db, tmp_path):
    """Two notes synced as public; then a rule moves their folder to finance while one file is not UTF-8 and the
    other is over the size limit. Both rows are kept, and both must leave the public scope in the same run."""
    _write(tmp_path, "Deals/a.md", "# A\none")
    _write(tmp_path, "Deals/b.md", "# B\ntwo")
    public = parse_scope_map({"default": "public"})
    assert _counts(run_sync(db.dsn("sync"), tmp_path, public)) == (2, 0, 0, 0)
    assert db.one("bob", "SELECT count(*) FROM mg.readable_notes") == 2

    (tmp_path / "Deals/a.md").write_bytes(b"\xff\xfe half written")
    (tmp_path / "Deals/b.md").write_bytes(b"x" * (sync.MAX_NOTE_BYTES + 1))
    dry = run_sync(db.dsn("sync"), tmp_path, DEALS, dry_run=True)
    assert dry.rescoped == 2 and "rescoped=2" in dry.summary()
    assert [r[1] for r in db.run("admin", _ROWS)] == ["public", "public"]

    result = run_sync(db.dsn("sync"), tmp_path, DEALS)
    assert result.exit_code == 0 and _counts(result) == (0, 0, 0, 0)
    assert result.skipped["not_text"] == 1 and result.skipped["too_large"] == 1
    assert result.rescoped == 2 and " rescoped=2 " in result.summary()
    assert db.run("admin", _ROWS) == [("Deals/a.md", "finance", "# A\none"), ("Deals/b.md", "finance", "# B\ntwo")]
    # bob reads public only: the rows are gone for him, by the view and by the search; alice (finance) keeps them.
    assert db.one("bob", "SELECT count(*) FROM mg.readable_notes") == 0
    assert db.run("bob", "SELECT path FROM mg.search('one')") == []
    assert db.one("alice", "SELECT count(*) FROM mg.readable_notes") == 2
    assert db.run("alice", "SELECT path FROM mg.search('one')") == [("Deals/a.md",)]

    assert run_sync(db.dsn("sync"), tmp_path, DEALS).rescoped == 0


def test_a_kept_row_whose_scope_did_not_change_is_not_touched(db, tmp_path):
    _write(tmp_path, "Deals/a.md", "# A\none")
    _write(tmp_path, "Projects/b.md", "# B\ntwo")
    assert _counts(run_sync(db.dsn("sync"), tmp_path, DEALS)) == (2, 0, 0, 0)
    versions = "SELECT path, scope, xmin::text, ctid::text, synced_at FROM mg.notes ORDER BY path"
    before = db.run("admin", versions)
    assert [r[1] for r in before] == ["finance", "public"]
    (tmp_path / "Deals/a.md").write_bytes(b"\xff\xfe half written")
    (tmp_path / "Projects/b.md").write_text("x" * 200, encoding="utf-8")
    result = run_sync(db.dsn("sync"), tmp_path, DEALS, max_bytes=100)
    assert result.skipped["not_text"] == 1 and result.skipped["too_large"] == 1
    assert result.rescoped == 0 and result.deleted == 0 and result.exit_code == 0
    assert db.run("admin", versions) == before  # same row versions: no UPDATE reached them


def test_a_rescoped_row_keeps_its_text_hash_and_dates(db, tmp_path):
    _write(tmp_path, "Deals/a.md", "# A\none")
    public = parse_scope_map({"default": "public"})
    run_sync(db.dsn("sync"), tmp_path, public)
    columns = "SELECT title, content, content_hash, tsv::text, modified_at, synced_at FROM mg.notes"
    before = db.run("admin", columns)
    (tmp_path / "Deals/a.md").write_bytes(b"\xff\xfe half written")
    assert run_sync(db.dsn("sync"), tmp_path, DEALS).rescoped == 1
    assert db.run("admin", columns) == before
    assert db.one("admin", "SELECT scope FROM mg.notes") == "finance"


@pytest.mark.skipif(os.geteuid() == 0, reason="needs file permissions (not root)")
def test_a_new_scope_rule_reaches_rows_whose_file_cannot_be_read(db, tmp_path):
    """An unreadable file makes the walk incomplete: nothing is deleted and the run exits 1, but the row must not
    stay readable under the scope of an earlier run."""
    _write(tmp_path, "Deals/a.md", "# A\none")
    _write(tmp_path, "Projects/b.md", "# B\ntwo")
    public = parse_scope_map({"default": "public"})
    assert _counts(run_sync(db.dsn("sync"), tmp_path, public)) == (2, 0, 0, 0)
    (tmp_path / "Deals/a.md").chmod(0)
    try:
        result = run_sync(db.dsn("sync"), tmp_path, DEALS)
    finally:
        (tmp_path / "Deals/a.md").chmod(0o644)
    assert result.walk_errors == 1 and result.exit_code == 1 and result.deletions_skipped == "incomplete walk"
    assert result.rescoped == 1 and _counts(result) == (0, 0, 1, 0)
    assert db.run("admin", _ROWS) == [("Deals/a.md", "finance", "# A\none"), ("Projects/b.md", "public", "# B\ntwo")]
    assert [r[0] for r in db.run("bob", "SELECT path FROM mg.readable_notes")] == ["Projects/b.md"]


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
    """The lines of the run itself (inserted, deleted, rescoped) hold paths too: a valid note path may carry a bidi
    override or a zero-width character, and a row to delete may have been written by other means."""
    _write(tmp_path, "plan\u202egnp.md", "a")
    db.add_note("gone\u200b\u202e.md", "old")
    with caplog.at_level(logging.DEBUG, logger="memory_gate.sync"):
        result = run_sync(db.dsn("sync"), tmp_path, SCOPES)
    assert _counts(result) == (1, 0, 0, 1)
    messages = [r.getMessage() for r in caplog.records]
    assert "inserted: plan\\u202egnp.md" in messages and "deleted: gone\\u200b\\u202e.md" in messages
    assert all(m.isprintable() for m in messages)
