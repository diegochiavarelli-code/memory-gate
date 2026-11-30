"""Sync without a database: scope mapping, titles, paths and the skipping rules of the folder walk."""

from __future__ import annotations

import os
import unicodedata

import pytest

from memory_gate.sync import (
    ScopeMap,
    SyncConfigError,
    extract_title,
    load_scope_map,
    note_path,
    parse_scope_map,
    walk_vault,
)

MAP = parse_scope_map(
    {
        "default": "public",
        "rule": [
            {"prefix": "Finance/", "scope": "finance"},
            {"prefix": "Finance/Shared/", "scope": "public"},
            {"prefix": "Journal/", "scope": "journal"},
        ],
    }
)


# ------------------------------------------------------------------------------------------------ scope mapping


@pytest.mark.parametrize(
    ("path", "scope"),
    [
        ("Finance/budget.md", "finance"),
        ("finance/budget.md", "finance"),  # case-insensitive, like mg.policy_rules
        ("FINANCE/x.md", "finance"),
        ("Finance/Shared/list.md", "public"),  # longest prefix wins
        ("finance/shared/list.md", "public"),
        ("Journal/day.md", "journal"),
        ("Financial.md", "public"),
        ("Projects/Finance/x.md", "public"),  # prefixes match from the root only
        ("Welcome.md", "public"),
    ],
)
def test_scope_for(path, scope):
    assert MAP.scope_for(path) == scope


def test_scope_mapping_ignores_normalisation_form():
    rules = parse_scope_map({"rule": [{"prefix": unicodedata.normalize("NFD", "Café/"), "scope": "cafe"}]})
    assert rules.scope_for(unicodedata.normalize("NFC", "café/menu.md")) == "cafe"
    assert rules.default == "public"
    assert rules.scopes == {"public", "cafe"}


def test_scope_map_from_toml_file(tmp_path):
    f = tmp_path / "scopes.toml"
    f.write_text('default = "public"\n[[rule]]\nprefix = "Finance/"\nscope = "finance"\n', encoding="utf-8")
    assert load_scope_map(f) == ScopeMap(default="public", rules=(("finance/", "finance"),))


@pytest.mark.parametrize(
    "data",
    [
        {"defualt": "public"},  # typo: unknown key
        {"default": "Public"},
        {"default": ""},
        {"rule": {"prefix": "a/", "scope": "x"}},  # not an array of tables
        {"rule": [{"prefix": "a/"}]},
        {"rule": [{"prefix": "a/", "scope": "x", "extra": 1}]},
        {"rule": [{"prefix": "", "scope": "x"}]},
        {"rule": [{"prefix": " a/", "scope": "x"}]},
        {"rule": [{"prefix": "/abs/", "scope": "x"}]},
        {"rule": [{"prefix": "a\\b/", "scope": "x"}]},
        {"rule": [{"prefix": "a/", "scope": "bad-name"}]},
        {"rule": [{"prefix": "a/", "scope": "x"}, {"prefix": "A/", "scope": "y"}]},  # duplicate ignoring case
    ],
)
def test_invalid_scope_maps_are_refused(data):
    with pytest.raises(SyncConfigError):
        parse_scope_map(data)


def test_scope_file_errors_do_not_crash(tmp_path):
    with pytest.raises(SyncConfigError, match="cannot be read"):
        load_scope_map(tmp_path / "missing.toml")
    bad = tmp_path / "bad.toml"
    bad.write_text("default = ", encoding="utf-8")
    with pytest.raises(SyncConfigError, match="not valid TOML"):
        load_scope_map(bad)


# ------------------------------------------------------------------------------------------------------- titles


@pytest.mark.parametrize(
    ("text", "title"),
    [
        ("---\ntitle: From frontmatter\n---\n# Heading\n", "From frontmatter"),
        ('---\ntitle: "Quoted: yes"\n---\nbody', "Quoted: yes"),
        ("---\ntitle: 'single'\n...\nbody", "single"),
        ("---\ntags: [a]\n---\n# The heading\n", "The heading"),
        ("---\ntitle:\n---\n# Empty title falls through\n", "Empty title falls through"),
        ("intro\n## not this\n# This one #\n", "This one"),
        ("```\n# inside a fence\n```\n# After the fence\n", "After the fence"),
        ("\ufeff# With BOM\n", "With BOM"),
        ("no heading at all\n", "stem"),
        ("#no space is not a heading\n", "stem"),
        ("---\ntitle: never closed\n# Heading\n", "Heading"),  # unterminated frontmatter is just text
        ("", "stem"),
    ],
)
def test_extract_title(text, title):
    assert extract_title(text, "stem") == title


# -------------------------------------------------------------------------------------------------------- paths


def test_note_path_normalises_to_nfc():
    decomposed = unicodedata.normalize("NFD", "Journal/café.md")
    assert decomposed != "Journal/café.md"
    assert note_path(decomposed) == unicodedata.normalize("NFC", "Journal/café.md")


@pytest.mark.parametrize("path", ["", "a\x00b.md", "a\nb.md", "a\u2028b.md", "a\\b.md", "x..y.md", "a" * 501])
def test_note_path_refuses_shapes_the_database_would_refuse(path):
    assert note_path(path) is None


# --------------------------------------------------------------------------------------------------------- walk


def _write(root, rel, data: bytes | str = "# Title\nbody\n"):
    path = root / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    if isinstance(data, str):
        path.write_text(data, encoding="utf-8")
    else:
        path.write_bytes(data)
    return path


def test_walk_collects_markdown_with_scope_title_and_mtime(tmp_path):
    _write(tmp_path, "Welcome.md", "# Welcome\n")
    _write(tmp_path, "Finance/budget.md", "---\ntitle: Budget\n---\nnumbers\n")
    _write(tmp_path, "Projects/plan.MD", "no heading\n")
    _write(tmp_path, "Projects/image.png", b"\x89PNG")  # not Markdown: ignored, not counted
    os.utime(tmp_path / "Welcome.md", ns=(1_700_000_000_123_456_789, 1_700_000_000_123_456_789))
    walk = walk_vault(tmp_path, MAP)
    by_path = {n.path: n for n in walk.notes}
    assert set(by_path) == {"Welcome.md", "Finance/budget.md", "Projects/plan.MD"}
    assert by_path["Finance/budget.md"].scope == "finance"
    assert by_path["Finance/budget.md"].title == "Budget"
    assert by_path["Projects/plan.MD"].title == "plan"
    assert by_path["Welcome.md"].content == "# Welcome\n"
    stamp = by_path["Welcome.md"].modified_at
    assert stamp.utcoffset().total_seconds() == 0 and stamp.timestamp() == pytest.approx(1_700_000_000.123456)
    assert stamp.microsecond == 123456
    assert walk.complete and sum(walk.skipped.values()) == 0


def test_walk_skips_hidden_files_and_folders(tmp_path):
    _write(tmp_path, "visible.md")
    _write(tmp_path, ".hidden.md")
    _write(tmp_path, ".obsidian/workspace.md")
    _write(tmp_path, ".git/notes.md")
    _write(tmp_path, "Projects/.draft.md")
    walk = walk_vault(tmp_path, MAP)
    assert [n.path for n in walk.notes] == ["visible.md"]
    assert walk.skipped["hidden"] == 4


def test_walk_never_follows_symlinks(tmp_path):
    vault, outside = tmp_path / "vault", tmp_path / "outside"
    _write(outside, "secret.md", "# Outside the vault\n")
    _write(vault, "real.md")
    (vault / "link.md").symlink_to(outside / "secret.md")
    (vault / "linked-folder").symlink_to(outside, target_is_directory=True)
    (vault / "dangling.md").symlink_to(tmp_path / "nothing.md")
    walk = walk_vault(vault, MAP)
    assert [n.path for n in walk.notes] == ["real.md"]
    assert walk.skipped["symlink"] == 3
    assert all("Outside the vault" not in n.content for n in walk.notes)


def test_walk_skips_large_and_non_text_files(tmp_path):
    _write(tmp_path, "ok.md", "a" * 100)
    _write(tmp_path, "big.md", "a" * 101)
    _write(tmp_path, "latin1.md", "caf\xe9".encode("latin-1"))
    _write(tmp_path, "nul.md", b"text\x00more")
    walk = walk_vault(tmp_path, MAP, max_bytes=100)
    assert [n.path for n in walk.notes] == ["ok.md"]
    assert walk.skipped["too_large"] == 1
    assert walk.skipped["not_text"] == 2
    assert walk.complete


def test_walk_skips_bad_paths_without_crashing(tmp_path):
    _write(tmp_path, "fine.md")
    _write(tmp_path, "line\nbreak.md")
    _write(tmp_path, "two..dots.md")
    walk = walk_vault(tmp_path, MAP)
    assert [n.path for n in walk.notes] == ["fine.md"]
    assert walk.skipped["bad_path"] == 2


@pytest.mark.skipif(os.name != "posix" or os.geteuid() == 0, reason="needs file permissions (not root)")
def test_unreadable_folder_marks_the_walk_incomplete(tmp_path):
    _write(tmp_path, "fine.md")
    locked = tmp_path / "Locked"
    _write(tmp_path, "Locked/inside.md")
    locked.chmod(0)
    try:
        walk = walk_vault(tmp_path, MAP)
    finally:
        locked.chmod(0o755)
    assert [n.path for n in walk.notes] == ["fine.md"]
    assert not walk.complete and walk.errors == 1


def test_walk_of_the_demo_vault():
    from pathlib import Path

    demo = Path(__file__).resolve().parents[1] / "demo"
    walk = walk_vault(demo / "vault", load_scope_map(demo / "scopes.toml"))
    scopes = {n.path: n.scope for n in walk.notes}
    assert 8 <= len(scopes) <= 12
    assert {p for p, s in scopes.items() if s == "finance"} == {p for p in scopes if p.startswith("Finance/")}
    assert len([p for p in scopes if p.startswith("Finance/")]) >= 2
    assert walk.skipped["hidden"] == 1 and walk.complete
