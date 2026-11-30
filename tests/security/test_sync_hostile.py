"""The sync's folder walk over a hostile vault: hostile names and contents, symlink loops, a FIFO, NFD twins, a file
over the size limit, invalid UTF-8. The walk never crashes, never hangs on the FIFO, never leaves the vault, and its
counts add up against an independent walk of the same folder."""

from __future__ import annotations

import os
import stat
import unicodedata
from pathlib import Path

import hostile
import pytest
from hypothesis import given
from hypothesis import strategies as st

from memory_gate.sync import ScopeMap, note_path, walk_vault

MAX = 64 * 1024  # a small limit keeps the huge file small


def independent_count(root: Path) -> dict[str, int]:
    """What the walk should see, counted with os.walk and lstat only."""
    counts = {"markdown": 0, "symlink": 0, "hidden": 0}
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        here = Path(dirpath)
        for name in list(dirnames) + filenames:
            p = here / name
            if name.startswith("."):
                counts["hidden"] += 1
                continue
            mode = p.lstat().st_mode
            if stat.S_ISLNK(mode):
                counts["symlink"] += 1
            elif stat.S_ISREG(mode) and name.lower().endswith(".md"):
                counts["markdown"] += 1
        dirnames[:] = [d for d in dirnames if not d.startswith(".") and not (here / d).is_symlink()]
    return counts


@pytest.fixture
def hostile_vault(tmp_path):
    root = tmp_path / "vault"
    made = hostile.build_vault(root, tmp_path / "outside", MAX)
    return root, made


def test_hostile_vault_walk_is_clean_and_consistent(hostile_vault, tmp_path):
    root, made = hostile_vault
    before = sorted(p.name for p in (tmp_path / "outside").iterdir())
    walk = walk_vault(root, ScopeMap(), MAX)
    assert walk.errors == 0
    real_root = Path(os.path.realpath(root))
    paths = [n.path for n in walk.notes]
    assert len(paths) == len(set(paths))
    for note in walk.notes:
        assert note_path(note.path) == note.path
        assert not any(seg.startswith(".") for seg in note.path.split("/"))
        file = root / note.path
        assert stat.S_ISREG(os.lstat(file).st_mode)
        assert real_root in Path(os.path.realpath(file)).parents
        # A file system that keeps both spellings of a name (NFC and NFD, as on Linux) holds two files for one
        # note path: the walk copies one and counts the other as duplicate_path.
        spellings = [p for p in file.parent.iterdir()
                     if unicodedata.normalize("NFC", p.name) == file.name and not p.is_symlink() and p.is_file()]
        assert note.content in [p.read_bytes().decode("utf-8", errors="replace") for p in spellings]
    expected = independent_count(root)
    skipped = walk.skipped
    assert skipped["symlink"] == expected["symlink"] == made["symlinks"]
    assert skipped["hidden"] == expected["hidden"]
    assert len(walk.notes) + sum(skipped[r] for r in ("too_large", "not_text", "bad_path", "duplicate_path")) == (
        expected["markdown"])
    assert skipped["too_large"] >= 1 and skipped["not_text"] >= 4  # huge, not-utf8, nul, two lone surrogates
    assert sorted(p.name for p in (tmp_path / "outside").iterdir()) == before
    # The hostile contents were copied exactly, the marker-like names included.
    by_path = {n.path: n for n in walk.notes}
    for name, text in hostile.TEXTS:
        if hostile.storable(text):
            assert by_path[f"Notes/{name}.md"].content == text


def test_nfd_twin_is_counted_once(tmp_path):
    root = tmp_path / "vault"
    root.mkdir()
    nfc, nfd = "Citt\xe0.md", unicodedata.normalize("NFD", "Citt\xe0.md")
    (root / nfc).write_text("one\n", encoding="utf-8")
    try:
        with open(root / nfd, "x", encoding="utf-8") as fh:
            fh.write("two\n")
        twins = True
    except FileExistsError:  # a normalisation-insensitive file system (APFS): one file only
        twins = False
    walk = walk_vault(root, ScopeMap())
    assert [n.path for n in walk.notes] == [nfc]
    assert walk.skipped["duplicate_path"] == (1 if twins else 0)


def test_lone_surrogate_names_are_never_note_paths():
    """A file name that is not UTF-8 reaches Python as a str with lone surrogates (surrogateescape). Postgres cannot
    store it, and before the fix the sync crashed on it with UnicodeEncodeError (regression test)."""
    assert note_path("caf\udce9.md") is None
    assert note_path("Notes/plan\ud800.md") is None
    assert note_path("Notes/caf\xe9.md") == "Notes/caf\xe9.md"


NAME_CHARS = st.characters(codec="utf-8", exclude_characters="/\x00")


@given(st.lists(st.text(alphabet=NAME_CHARS, min_size=1, max_size=30), min_size=1, max_size=6, unique=True),
       st.text(max_size=300))
def test_generated_names_and_contents_never_crash_or_escape(tmp_path_factory, names, content):
    base = tmp_path_factory.mktemp("sync")
    root = base / "vault"
    root.mkdir()
    created = 0
    for name in names:
        try:
            with open(root / (name + ".md"), "x", encoding="utf-8") as fh:
                fh.write(content)
            created += 1
        except (OSError, ValueError):
            pass
    walk = walk_vault(root, ScopeMap())
    assert walk.errors == 0
    expected = independent_count(root)
    assert len(walk.notes) + sum(walk.skipped[r] for r in ("too_large", "not_text", "bad_path", "duplicate_path")) \
        == expected["markdown"]
    for note in walk.notes:
        assert note_path(note.path) == note.path and "/" not in note.path
        assert Path(os.path.realpath(root / note.path)).parent == Path(os.path.realpath(root))
