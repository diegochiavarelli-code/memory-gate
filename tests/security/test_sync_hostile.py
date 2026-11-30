"""The sync's folder walk over a hostile vault: hostile names and contents, symlink loops, a FIFO, NFD twins, a file
over the size limit, invalid UTF-8. The walk never crashes, never hangs on the FIFO, never leaves the vault, and its
counts add up against an independent walk of the same folder.

Then the races: a folder or a file that is swapped for a symbolic link (or for something else) after the walk has
listed it and before the walk opens it. The swap is made at a fixed point, by wrapping the function that lists a
folder, so the tests do not depend on timing."""

from __future__ import annotations

import logging
import os
import stat
import unicodedata
from pathlib import Path

import hostile
import pytest
from hypothesis import given
from hypothesis import strategies as st

from memory_gate import sync
from memory_gate.sync import ScopeMap, note_path, parse_scope_map, walk_vault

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
    walk = walk_vault(root, ScopeMap(default="public"), MAX)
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
    walk = walk_vault(root, ScopeMap(default="public"))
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
    walk = walk_vault(root, ScopeMap(default="public"))
    assert walk.errors == 0
    expected = independent_count(root)
    assert len(walk.notes) + sum(walk.skipped[r] for r in ("too_large", "not_text", "bad_path", "duplicate_path")) \
        == expected["markdown"]
    for note in walk.notes:
        assert note_path(note.path) == note.path and "/" not in note.path
        assert Path(os.path.realpath(root / note.path)).parent == Path(os.path.realpath(root))


# --------------------------------------------------------------------------------------------------------- races

RESERVED = parse_scope_map({"default": "public", "rule": [{"prefix": "Reserved/", "scope": "finance"}]})
SECRET = "the reserved text\n"


def _write(root: Path, rel: str, text: str = "# Title\nbody\n") -> Path:
    path = root / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    return path


def swap_after_listing(monkeypatch, folder: str, swap) -> list[bool]:
    """Arrange for `swap` to run once, right after the walk has listed `folder` (its path below the root, '' or
    'A/B/'). At that point every entry of the folder has been inspected: the walk knows its kind, device and inode
    and has not opened it yet. Returns a list that becomes non-empty when the swap has run."""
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


def open_descriptors() -> int:
    return len(os.listdir("/dev/fd"))


@pytest.fixture
def vault(tmp_path):
    """A vault with a public folder, a reserved folder, a note at the root; and a folder outside the vault."""
    root = tmp_path / "vault"
    _write(root, "Public/a.md", "public a\n")
    _write(root, "Public/Sub/b.md", "public b\n")
    _write(root, "Reserved/secret.md", SECRET)
    _write(root, "Reserved/Deep/secret2.md", SECRET)
    _write(root, "Welcome.md", "welcome\n")
    _write(tmp_path, "outside/secret.md", "outside the vault\n")
    _write(tmp_path, "outside/Sub/b.md", "outside the vault\n")
    return root


def test_folder_swapped_for_a_link_to_a_reserved_folder_is_not_followed(vault, tmp_path, monkeypatch):
    """Before the fix the walk kept the path of `Public` and listed it later: the notes of `Reserved` were copied
    a second time as Public/secret.md and Public/Deep/secret2.md, with the public scope."""
    def swap():
        os.rename(vault / "Public", tmp_path / "Public.moved")
        os.symlink(vault / "Reserved", vault / "Public", target_is_directory=True)

    before = open_descriptors()
    done = swap_after_listing(monkeypatch, "", swap)
    walk = walk_vault(vault, RESERVED)
    assert done and (vault / "Public").is_symlink()
    scopes = {n.path: n.scope for n in walk.notes}
    assert scopes == {"Reserved/secret.md": "finance", "Reserved/Deep/secret2.md": "finance", "Welcome.md": "public"}
    assert [n.path for n in walk.notes if n.scope == "public" and n.content == SECRET] == []
    assert walk.skipped["symlink"] == 1 and walk.errors == 0  # what the next run will say too: a link, skipped
    assert open_descriptors() == before


def test_folder_swapped_for_a_link_to_a_folder_outside_the_vault_is_not_followed(vault, tmp_path, monkeypatch):
    def swap():
        os.rename(vault / "Public", tmp_path / "Public.moved")
        os.symlink(tmp_path / "outside", vault / "Public", target_is_directory=True)

    done = swap_after_listing(monkeypatch, "", swap)
    walk = walk_vault(vault, RESERVED)
    assert done
    assert sorted(n.path for n in walk.notes) == ["Reserved/Deep/secret2.md", "Reserved/secret.md", "Welcome.md"]
    assert all("outside the vault" not in n.content for n in walk.notes)
    assert walk.skipped["symlink"] == 1 and walk.errors == 0


def test_folder_above_a_pending_folder_swapped_for_a_link_is_not_followed(vault, tmp_path, monkeypatch):
    """The swap is higher up: `Public/Sub` is already waiting to be walked when `Public` becomes a link to a folder
    that also has a `Sub`. The walk reaches a pending folder from the root again, step by step, so the first step
    is refused. The notes of `Public` itself were read from the folder the walk held open: the real one."""
    def swap():
        os.rename(vault / "Public", tmp_path / "Public.moved")
        os.symlink(tmp_path / "outside", vault / "Public", target_is_directory=True)

    done = swap_after_listing(monkeypatch, "Public/", swap)
    walk = walk_vault(vault, RESERVED)
    assert done
    by_path = {n.path: n.content for n in walk.notes}
    assert by_path["Public/a.md"] == "public a\n"
    assert "Public/Sub/b.md" not in by_path
    assert all("outside the vault" not in content for content in by_path.values())
    assert walk.skipped["symlink"] == 1 and walk.errors == 0


def test_file_swapped_for_a_link_after_the_listing_is_not_followed(vault, tmp_path, monkeypatch):
    def swap():
        os.unlink(vault / "Public/a.md")
        os.symlink(vault / "Reserved/secret.md", vault / "Public/a.md")

    before = open_descriptors()
    done = swap_after_listing(monkeypatch, "Public/", swap)
    walk = walk_vault(vault, RESERVED)
    assert done
    scopes = {n.path: n.scope for n in walk.notes}
    assert scopes == {"Welcome.md": "public", "Public/Sub/b.md": "public", "Reserved/secret.md": "finance",
                      "Reserved/Deep/secret2.md": "finance"}
    assert [n.path for n in walk.notes if n.scope == "public" and n.content == SECRET] == []
    assert walk.skipped["symlink"] == 1 and walk.errors == 0 and walk.kept == set()
    assert open_descriptors() == before


def test_root_file_swapped_for_a_link_to_the_outside_after_the_listing_is_not_followed(vault, tmp_path, monkeypatch):
    def swap():
        os.unlink(vault / "Welcome.md")
        os.symlink(tmp_path / "outside/secret.md", vault / "Welcome.md")

    swap_after_listing(monkeypatch, "", swap)
    walk = walk_vault(vault, RESERVED)
    assert "Welcome.md" not in {n.path for n in walk.notes} and len(walk.notes) == 4
    assert all("outside the vault" not in n.content for n in walk.notes)
    assert walk.skipped["symlink"] == 1 and walk.errors == 0


def test_folder_swapped_for_a_regular_file_is_skipped_and_the_rest_is_copied(vault, tmp_path, monkeypatch):
    def swap():
        os.rename(vault / "Public", tmp_path / "Public.moved")
        (vault / "Public").write_text("now a file\n", encoding="utf-8")

    before = open_descriptors()
    swap_after_listing(monkeypatch, "", swap)
    walk = walk_vault(vault, RESERVED)
    assert sorted(n.path for n in walk.notes) == ["Reserved/Deep/secret2.md", "Reserved/secret.md", "Welcome.md"]
    assert walk.skipped["changed"] == 1 and walk.skipped["symlink"] == 0
    assert walk.errors == 1 and not walk.complete  # the rows below Public/ are not deleted by this run
    assert open_descriptors() == before


def test_folder_swapped_for_another_folder_is_not_read(vault, tmp_path, monkeypatch):
    """The same name, another folder (another inode): not the folder the listing showed, so not read in this run."""
    def swap():
        os.rename(vault / "Public", tmp_path / "Public.moved")
        os.rename(tmp_path / "outside", vault / "Public")

    swap_after_listing(monkeypatch, "", swap)
    walk = walk_vault(vault, RESERVED)
    assert sorted(n.path for n in walk.notes) == ["Reserved/Deep/secret2.md", "Reserved/secret.md", "Welcome.md"]
    assert walk.skipped["changed"] == 1 and walk.errors == 1


def test_folder_removed_after_the_listing_makes_the_walk_incomplete(vault, tmp_path, monkeypatch):
    swap_after_listing(monkeypatch, "", lambda: os.rename(vault / "Public", tmp_path / "Public.moved"))
    walk = walk_vault(vault, RESERVED)
    assert sorted(n.path for n in walk.notes) == ["Reserved/Deep/secret2.md", "Reserved/secret.md", "Welcome.md"]
    assert walk.errors == 1 and sum(walk.skipped.values()) == 0


def test_file_replaced_after_the_listing_keeps_its_row_for_this_run(vault, monkeypatch):
    """An editor that saves by renaming puts another file (another inode) under the same name. It is not the file
    the listing showed: it is not read in this run, and its row is kept (walk.kept), not deleted."""
    def swap():
        (vault / "Public/a.md.tmp").write_text("saved again\n", encoding="utf-8")
        os.replace(vault / "Public/a.md.tmp", vault / "Public/a.md")

    swap_after_listing(monkeypatch, "Public/", swap)
    walk = walk_vault(vault, RESERVED)
    assert "Public/a.md" not in {n.path for n in walk.notes} and len(walk.notes) == 4
    assert walk.skipped["changed"] == 1 and walk.kept == {"Public/a.md"} and walk.complete
    monkeypatch.undo()
    again = walk_vault(vault, RESERVED)  # the next run copies it
    assert {n.path: n.content for n in again.notes}["Public/a.md"] == "saved again\n"


@pytest.mark.parametrize("kind", ["fifo", "folder"])
def test_file_swapped_for_a_fifo_or_a_folder_neither_hangs_nor_leaks(vault, monkeypatch, kind):
    def swap():
        os.unlink(vault / "Public/a.md")
        if kind == "fifo":
            os.mkfifo(vault / "Public/a.md")  # opening it without O_NONBLOCK would wait for a writer for ever
        else:
            os.mkdir(vault / "Public/a.md")

    before = open_descriptors()
    swap_after_listing(monkeypatch, "Public/", swap)
    walk = walk_vault(vault, RESERVED)
    assert "Public/a.md" not in {n.path for n in walk.notes} and len(walk.notes) == 4
    assert walk.skipped["changed"] == 1 and walk.errors == 0
    assert open_descriptors() == before


def test_the_walk_holds_a_bounded_number_of_descriptors_and_closes_them(tmp_path, monkeypatch):
    """A wide and deep vault: 40 folders side by side at three levels and a chain 60 folders deep. Pending folders
    are kept as names, not as descriptors: the walk holds the root, one folder and one more at any moment."""
    root = tmp_path / "vault"
    for i in range(40):
        _write(root, f"Wide{i:02d}/n.md")
        _write(root, f"Wide00/Mid{i:02d}/n.md")
        _write(root, f"Wide00/Mid00/Low{i:02d}/n.md")
    deep = "/".join(f"d{i}" for i in range(60))
    _write(root, f"{deep}/bottom.md")

    held: set[int] = set()
    peak = [0]
    real_open, real_dup, real_close = os.open, os.dup, os.close

    def track(fd: int) -> int:
        held.add(fd)
        peak[0] = max(peak[0], len(held))
        return fd

    def close(fd: int) -> None:
        held.discard(fd)
        real_close(fd)

    before = open_descriptors()
    monkeypatch.setattr(os, "open", lambda *a, **k: track(real_open(*a, **k)))
    monkeypatch.setattr(os, "dup", lambda fd: track(real_dup(fd)))
    monkeypatch.setattr(os, "close", close)
    walk = walk_vault(root, ScopeMap(default="public"))
    monkeypatch.undo()
    assert len(walk.notes) == 121 and walk.complete
    assert f"{deep}/bottom.md" in {n.path for n in walk.notes}
    assert held == set() and open_descriptors() == before
    assert peak[0] <= 3


def test_walk_order_is_deterministic(vault):
    first = [n.path for n in walk_vault(vault, RESERVED).notes]
    assert first == ["Welcome.md", "Public/a.md", "Public/Sub/b.md", "Reserved/secret.md", "Reserved/Deep/secret2.md"]
    assert [n.path for n in walk_vault(vault, RESERVED).notes] == first


# ------------------------------------------------------------------------------------------------- names in logs

ESC = "\x1b"


def test_hostile_names_in_debug_lines_are_neutralised(tmp_path, caplog):
    """A file name is written by whoever can write in the vault and is logged before it is validated. Raw, it could
    carry escape sequences that clear the screen or recolour the terminal, or a line break followed by a line that
    looks like another log record."""
    root = tmp_path / "vault"
    forged = "x\n2026-01-01 00:00:00 INFO memory_gate.sync sync finished: inserted=0"
    hostile_names = [
        f".hidden{ESC}[2J{ESC}[1;1H.md",  # logged as hidden
        f"clear{ESC}[2Jscreen.md",  # logged as a path of the wrong shape
        f"{forged}.md",
        "carriage\rreturn.md",
        f"title{ESC}]0;owned\x07.md",  # OSC: sets the window title
    ]
    made = 0
    root.mkdir()
    for name in hostile_names:
        try:
            (root / name).write_text("x\n", encoding="utf-8")
            made += 1
        except OSError:  # a file system that refuses the name
            pass
    assert made >= 3
    os.symlink("nowhere", root / f"link{ESC}[31m.md")  # logged as a symlink
    _write(root, "big\u202egnp.md", "a" * 200)  # a valid note path with a bidi override: logged as too large
    _write(root, f"Folder{ESC}[5m/.inside{ESC}[0m.md")  # the folder's name reaches the line of the hidden file
    try:  # a name that is not UTF-8 reaches Python with lone surrogates (Linux; APFS refuses it)
        fd = os.open(os.fsencode(str(root)) + b"/caf\xe9\x1b[1m.md", os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o644)
        os.close(fd)
        made += 1
    except OSError:
        pass

    with caplog.at_level(logging.DEBUG, logger="memory_gate.sync"):
        walk = walk_vault(root, ScopeMap(default="public"), max_bytes=100)
    assert walk.notes == [] and walk.errors == 0
    assert walk.skipped["hidden"] == 2 and walk.skipped["symlink"] == 1 and walk.skipped["too_large"] == 1
    assert walk.skipped["bad_path"] == made - 1
    messages = [r.getMessage() for r in caplog.records if r.name == "memory_gate.sync"]
    assert len(messages) == made + 3
    for message in messages:
        assert message.isprintable(), message  # one line, no control character, nothing invisible
        message.encode("utf-8")  # and no lone surrogate: any log handler can write it
    text = "\n".join(messages)
    assert "\\x1b[2J" in text and "\\x1b[31m" in text and "\\u202e" in text and "Folder\\x1b[5m/" in text
    assert "x\\x0a2026-01-01 00:00:00 INFO" in text  # the forged record stays inside the line of its file name
    assert not any(m.startswith("2026-01-01") for m in messages)


def test_a_name_that_is_not_utf8_is_logged_with_its_escapes():
    """Linux keeps file names that are not UTF-8; Python hands them over with lone surrogates, which a log handler
    cannot encode. They are escaped like the control characters next to them."""
    shown = sync._shown("caf\udce9\x1b[1m\u202e\nnext.md")
    assert shown == "caf\\udce9\\x1b[1m\\u202e\\x0anext.md"
    assert shown.isprintable() and shown.encode("utf-8")
    assert sync._shown("Finance/Caf\xe9 2026.md") == "Finance/Caf\xe9 2026.md"  # ordinary names are unchanged
