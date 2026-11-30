"""The sync over a hostile vault, against the database: no crash, no escape, counts that add up, contents copied
exactly, and a second run that changes nothing."""

from __future__ import annotations

import hostile

from memory_gate.sync import ScopeMap, run_sync, walk_vault

MAX = 64 * 1024


def test_hostile_vault_syncs_cleanly(db, tmp_path):
    root = tmp_path / "vault"
    hostile.build_vault(root, tmp_path / "outside", MAX)
    walk = walk_vault(root, ScopeMap(default="public"), MAX)
    first = run_sync(db.dsn("sync"), root, ScopeMap(default="public"), max_bytes=MAX)
    assert first.exit_code == 0 and not first.failed, first.summary()
    refused = first.skipped["refused_by_db"]
    assert first.inserted == len(walk.notes) - refused and first.updated == first.deleted == 0
    rows = dict(db.run("admin", "SELECT path, content FROM mg.notes"))
    assert len(rows) == first.inserted
    for note in walk.notes:
        if note.path in rows:
            assert rows[note.path] == note.content
    for name, text in hostile.TEXTS:
        if hostile.storable(text):
            assert rows[f"Notes/{name}.md"] == text, name
    # Readers see the hostile notes as plain rows of their scope, nothing more.
    assert db.one("bob", "SELECT count(*) FROM mg.readable_notes") == first.inserted
    assert not (tmp_path / "outside" / "nothing.md").exists()

    second = run_sync(db.dsn("sync"), root, ScopeMap(default="public"), max_bytes=MAX)
    assert (second.inserted, second.updated, second.deleted) == (0, 0, 0)
    assert second.unchanged == first.inserted
