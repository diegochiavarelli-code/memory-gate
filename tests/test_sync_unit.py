"""Sync without a database: scope mapping, titles, paths and the skipping rules of the folder walk."""

from __future__ import annotations

import logging
import os
import unicodedata

import pytest

from memory_gate import sync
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
    rules = parse_scope_map(
        {"default": "public", "rule": [{"prefix": unicodedata.normalize("NFD", "Café/"), "scope": "cafe"}]}
    )
    assert rules.scope_for(unicodedata.normalize("NFC", "café/menu.md")) == "cafe"
    assert rules.scope_for(unicodedata.normalize("NFD", "CAFÉ/menu.md")) == "cafe"
    assert rules.default == "public"
    assert rules.scopes == {"public", "cafe"}


def test_scope_map_from_toml_file(tmp_path):
    f = tmp_path / "scopes.toml"
    f.write_text('default = "public"\n[[rule]]\nprefix = "Finance/"\nscope = "finance"\n', encoding="utf-8")
    assert load_scope_map(f) == ScopeMap(default="public", rules=(("finance/", "finance"),))


@pytest.mark.parametrize(
    ("data", "message"),
    [
        ({"defualt": "public"}, "unknown key"),  # typo
        ({"default": "Public"}, "default must be a scope name"),
        ({"default": ""}, "default must be a scope name"),
        ({"default": "public", "rule": {"prefix": "a/", "scope": "x"}}, "array of tables"),
        ({"default": "public", "rule": [{"prefix": "a/"}]}, "exactly the keys"),
        ({"default": "public", "rule": [{"prefix": "a/", "scope": "x", "extra": 1}]}, "exactly the keys"),
        ({"default": "public", "rule": [{"prefix": "a/", "scope": "bad-name"}]}, "scope must match"),
    ],
)
def test_invalid_scope_maps_are_refused(data, message):
    with pytest.raises(SyncConfigError, match=message):
        parse_scope_map(data)


def test_a_scope_map_without_default_is_refused():
    """No implicit default: a file that forgets the key would make every note outside its rules public."""
    for data in ({}, {"rule": [{"prefix": "Finance/", "scope": "finance"}]}):
        with pytest.raises(SyncConfigError, match="default is missing"):
            parse_scope_map(data)
    with pytest.raises(TypeError):
        ScopeMap()  # no default in code either


def test_a_scopes_file_without_default_stops_the_run_before_anything_is_read(tmp_path, caplog):
    scopes_file = tmp_path / "scopes.toml"
    scopes_file.write_text('[[rule]]\nprefix = "Finance/"\nscope = "finance"\n', encoding="utf-8")
    env = {"MG_SYNC_DSN": "host=127.0.0.1 port=1 dbname=none user=none", "MG_VAULT_DIR": str(tmp_path),
           "MG_SCOPES_FILE": str(scopes_file)}
    with caplog.at_level(logging.INFO, logger="memory_gate.sync"):
        assert sync.main([], env) == 2
    assert "default is missing" in caplog.text and 'default = "public"' in caplog.text


@pytest.mark.parametrize(
    ("prefix", "stored"),
    [
        ("Finance/", "finance/"),  # a folder and everything below it
        ("Finance/Shared/", "finance/shared/"),
        ("Finance/budget.md", "finance/budget.md"),  # one note
        ("Notes/Plan.MD", "notes/plan.md"),  # the extension in any letter case
        ("README.md", "readme.md"),
        ("My Folder/", "my folder/"),
        ("Finance /", "finance /"),  # a folder name may end with a space; the prefix as a whole may not
        ("archive.md/", "archive.md/"),  # a folder may be called like a note
        (unicodedata.normalize("NFD", "Caf\xe9/"), "caf\xe9/"),  # stored in NFC
    ],
)
def test_accepted_prefix_forms(prefix, stored):
    rules = parse_scope_map({"default": "public", "rule": [{"prefix": prefix, "scope": "finance"}]})
    assert rules.rules == ((stored, "finance"),)


@pytest.mark.parametrize(
    ("prefix", "message"),
    [
        ("./Finance/", "empty or '.' segment"),  # matched no note: everything under Finance/ got the default
        ("Finance//", "empty or '.' segment"),  # the same
        ("finance", "must end with '/'"),  # also matched finance-old/x.md and financex/y.md
        ("Finance/notes.txt", "must end with '/'"),
        ("Finance/ ", "blank character at its start or end"),  # trailing space
        (" Finance/", "blank character at its start or end"),
        ("Finance/\t", "blank character at its start or end"),
        ("/Finance/", "without a leading '/'"),
        ("/", "without a leading '/'"),
        ("a\\b/", "not '\\\\'"),
        ("../Finance/", "contains '\\.\\.'"),
        ("Finance/../Private/", "contains '\\.\\.'"),
        ("Finance/./Shared/", "empty or '.' segment"),
        ("Finance//Shared/", "empty or '.' segment"),
        ("two..dots/", "contains '\\.\\.'"),  # note paths never contain '..', so no path matches
        (".obsidian/", "hidden file or folder"),
        ("Finance/.draft.md", "hidden file or folder"),
        ("Finance/\x1b[31m/", "not the start of a path a note can have"),
        ("line\nbreak/", "not the start of a path a note can have"),
        ("Fin\u2028ance/", "not the start of a path a note can have"),
        ("caf\udce9/", "not the start of a path a note can have"),  # a lone surrogate: not valid Unicode text
        ("a" * 497 + "/", "not the start of a path a note can have"),  # no room for a note name below it
        ("a" * 498 + ".md", "not the start of a path a note can have"),
        ("", "non-empty string"),
        (7, "non-empty string"),
        (["Finance/"], "non-empty string"),
    ],
)
def test_refused_prefix_forms(prefix, message):
    with pytest.raises(SyncConfigError, match=message) as refused:
        parse_scope_map({"default": "public", "rule": [{"prefix": "Welcome.md", "scope": "public"},
                                                       {"prefix": prefix, "scope": "finance"}]})
    text = str(refused.value)
    assert "scopes file: rule 2" in text  # named by its position in the file
    assert text.isprintable() and text.isascii()  # never by a content with odd characters
    assert "Finance/budget.md" in text or "remove the rule" in text  # and it says how to write it


def test_prefix_errors_quote_only_plain_prefixes():
    def message(prefix):
        with pytest.raises(SyncConfigError) as refused:
            parse_scope_map({"default": "public", "rule": [{"prefix": prefix, "scope": "finance"}]})
        return str(refused.value)

    assert message("finance").startswith('scopes file: rule 1 (prefix "finance"): ')
    assert message("Finance/ ").startswith('scopes file: rule 1 (prefix "Finance/ "): ')
    for odd in ("fin\x1b[2Jance", "fin\u202eance", "fin\u200bance", 'fin"ance', "x" * 61):
        assert message(odd).startswith("scopes file: rule 1: "), odd


def test_a_longest_prefix_of_exactly_the_limit_is_accepted():
    parse_scope_map({"default": "public", "rule": [{"prefix": "a" * 495 + "/", "scope": "finance"},
                                                   {"prefix": "b" * 497 + ".md", "scope": "finance"}]})


@pytest.mark.parametrize(
    "second",
    ["finance/", "FINANCE/", unicodedata.normalize("NFD", "Finance/")],
)
@pytest.mark.parametrize("scope", ["finance", "public"])
def test_two_rules_for_the_same_prefix_are_an_error_not_a_winner(second, scope):
    """Rules that differ only by letter case (or normalisation form) are one prefix written twice. Refused even
    when both name the same scope: 'one of them wins' would hide which, and the file has a mistake either way."""
    with pytest.raises(SyncConfigError, match="rule 2.*the same prefix as rule 1.*keep one of them"):
        parse_scope_map({"default": "public", "rule": [{"prefix": "Finance/", "scope": "finance"},
                                                       {"prefix": second, "scope": scope}]})


def test_two_rules_that_differ_only_by_normalisation_form_are_an_error():
    nfc, nfd = "Caf\xe9/", unicodedata.normalize("NFD", "Caf\xe9/")
    assert nfc != nfd
    with pytest.raises(SyncConfigError, match="the same prefix as rule 1"):
        parse_scope_map({"default": "public", "rule": [{"prefix": nfc, "scope": "finance"},
                                                       {"prefix": nfd, "scope": "journal"}]})


def test_a_folder_prefix_does_not_match_its_siblings_and_a_note_prefix_matches_one_note():
    rules = parse_scope_map({"default": "public", "rule": [{"prefix": "finance/", "scope": "finance"},
                                                           {"prefix": "Journal/2026.md", "scope": "journal"}]})
    assert rules.scope_for("Finance/x.md") == "finance"
    assert rules.scope_for("finance/deep/er/x.md") == "finance"
    for sibling in ("finance-old/x.md", "financex/y.md", "financex.md", "finance.md", "Projects/finance/x.md"):
        assert rules.scope_for(sibling) == "public", sibling
    assert rules.scope_for("Journal/2026.md") == "journal"
    assert rules.scope_for("journal/2026.MD") == "journal"
    for other in ("Journal/2026.md/inside.md", "Journal/2026.mdx.md", "Journal/2026.md.md", "Journal/20260.md",
                  "x/Journal/2026.md"):
        assert rules.scope_for(other) == "public", other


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
