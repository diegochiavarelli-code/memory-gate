"""The sync role: writes the vault copy, nothing else."""

from __future__ import annotations

import pytest

INSUFFICIENT_PRIVILEGE = "42501"


def test_sync_can_insert_update_and_delete_notes(db):
    db.run("sync", "INSERT INTO mg.notes (path, scope, title, content) VALUES ('Projects/a.md', 'public', 'A', 'one')")
    db.run("sync", "UPDATE mg.notes SET scope = 'finance', content = 'two' WHERE path = 'Projects/a.md'")
    assert db.run("admin", "SELECT scope, content FROM mg.notes WHERE path = 'Projects/a.md'") == [("finance", "two")]
    hashes = db.run("sync", "SELECT path, content_hash FROM mg.notes")
    assert len(hashes) == 1 and len(hashes[0][1]) == 64
    db.run("sync", "DELETE FROM mg.notes WHERE path = 'Projects/a.md'")
    assert db.one("admin", "SELECT count(*) FROM mg.notes") == 0


def test_sync_upsert_note_reports_inserted_updated_unchanged(db):
    call = "SELECT mg.upsert_note(%s, %s, %s, %s, NULL)"
    assert db.one("sync", call, ("Projects/b.md", "public", "B", "one")) == "inserted"
    assert db.one("sync", call, ("Projects/b.md", "public", "B", "one")) == "unchanged"
    assert db.one("sync", call, ("Projects/b.md", "finance", "B", "two")) == "updated"
    assert db.run("admin", "SELECT scope, content FROM mg.notes WHERE path = 'Projects/b.md'") == [("finance", "two")]
    assert db.one("bob", "SELECT count(*) FROM mg.readable_notes WHERE path = 'Projects/b.md'") == 0


def test_sync_upsert_with_excluded_content_needs_the_function(db, raises_pg):
    with raises_pg(INSUFFICIENT_PRIVILEGE):
        db.run(
            "sync",
            """
            INSERT INTO mg.notes (path, content) VALUES ('Projects/a.md', 'x')
            ON CONFLICT (path) DO UPDATE SET content = EXCLUDED.content
            """,
        )


def test_sync_can_read_scopes(db):
    assert [r[0] for r in db.run("sync", "SELECT name FROM mg.scopes ORDER BY name")] == [
        "finance",
        "journal",
        "public",
    ]


@pytest.mark.parametrize(
    "query",
    [
        "SELECT content FROM mg.notes",
        "SELECT title FROM mg.notes",
        "SELECT tsv FROM mg.notes",
        "SELECT * FROM mg.notes",
        "SELECT * FROM mg.readable_notes",
        "SELECT * FROM mg.search('tomato')",
        "TRUNCATE mg.notes",
        "INSERT INTO mg.scopes (name) VALUES ('extra')",
        "SELECT mg.scope_add('extra')",
        "UPDATE mg.settings SET value = 'english' WHERE key = 'search_config'",
    ],
)
def test_sync_cannot_read_note_content_or_change_configuration(notes, query, raises_pg):
    with raises_pg(INSUFFICIENT_PRIVILEGE):
        notes.run("sync", query)


@pytest.mark.parametrize(
    "query",
    [
        "SELECT * FROM mg.proposals",
        "SELECT * FROM mg.outcomes",
        "SELECT * FROM mg.outcome_history",
        "SELECT * FROM mg.approval_queue",
        "SELECT * FROM mg.write_queue",
        "SELECT * FROM mg.approved_unwritten",
        "SELECT mg.propose('x', 'Projects/x.md')",
        "SELECT mg.decide(1, 'approved', 1)",
        "SELECT mg.requeue(1, 1)",
        "SELECT mg.mark_written(1, 1, 'x')",
        "SELECT mg.mark_failed(1, 1, 'x')",
        "SELECT * FROM mg.my_proposals()",
    ],
)
def test_sync_cannot_read_proposals_or_decide(db, query, raises_pg):
    db.one("proposer", "SELECT mg.propose('x', 'Projects/x.md')")
    with raises_pg(INSUFFICIENT_PRIVILEGE):
        db.run("sync", query)
