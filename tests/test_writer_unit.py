"""Writer without a database: path resolution, block format, crash-recovery detection, atomic append."""

from __future__ import annotations

import contextlib
import logging
import os
import signal
import stat
import unicodedata
from datetime import UTC, datetime
from pathlib import Path

import pytest

from memory_gate import writer
from memory_gate.validation import ProposalRejected, check_proposal
from memory_gate.writer import (
    Item,
    Refused,
    Vault,
    append_block,
    consumer_label,
    ends_with_block,
    find_block,
    inspect,
    is_block,
    locate,
    render_block,
    separator,
    sha256_hex,
    split_target,
)

WHEN = datetime(2026, 3, 9, 23, 30, tzinfo=UTC)


def code_of(fn, *args):
    with pytest.raises(Refused) as info:
        fn(*args)
    return info.value.code


def item(target="Projects/plan.md", body="A new line.", base_hash=None, pid=7, consumer="alice"):
    return Item(proposal_id=pid, revision=3, target_path=target, body=body, base_hash=base_hash, consumer=consumer)


@pytest.fixture
def vault(tmp_path):
    root = tmp_path / "vault"
    (root / "Projects").mkdir(parents=True)
    (root / "Projects/plan.md").write_text("# Plan\n\nFirst line.\n", encoding="utf-8")
    (tmp_path / "outside").mkdir()
    (tmp_path / "outside/secret.md").write_text("outside the vault\n", encoding="utf-8")
    return root


def snapshot(base: Path) -> dict[str, bytes | str]:
    """Every entry under base (symlinks as their target), to prove nothing changed."""
    out: dict[str, bytes | str] = {}
    for dirpath, dirnames, filenames in os.walk(base):
        for name in dirnames + filenames:
            p = Path(dirpath) / name
            rel = p.relative_to(base).as_posix()
            if p.is_symlink():
                out[rel] = "-> " + os.readlink(p)
            elif p.is_file():
                out[rel] = p.read_bytes()
            else:
                out[rel] = "dir"
    return out


# ------------------------------------------------------------------------------------------------ path shape


@pytest.mark.parametrize(
    "target, code",
    [
        ("/etc/passwd.md", "bad_path"),
        ("/Projects/plan.md", "bad_path"),
        ("../outside/secret.md", "bad_path"),
        ("Projects/../../outside/secret.md", "bad_path"),
        ("Projects/..", "bad_path"),
        ("Projects//plan.md", "bad_path"),
        ("./Projects/plan.md", "bad_path"),
        ("Projects/", "bad_path"),
        ("Projects\\plan.md", "bad_path"),
        ("Projects/pl\x1ban.md", "bad_path"),
        ("Projects/plan\u2028.md", "bad_path"),
        (".git/config.md", "bad_path"),
        (".git/hooks/post-commit", "bad_path"),
        (".obsidian/app.md", "bad_path"),
        ("Projects/.hidden.md", "bad_path"),
        ("Projects/.secret/x.md", "bad_path"),
        ("Projects/plan.txt", "not_markdown"),
        ("Projects/plan", "not_markdown"),
        ("Projects/plan.md.sh", "not_markdown"),
        ("", "bad_path"),
    ],
)
def test_split_target_refuses_bad_shapes(target, code):
    assert code_of(split_target, target) == code


def test_split_target_normalises_to_nfc():
    nfd = unicodedata.normalize("NFD", "Projects/Città.md")
    assert nfd != "Projects/Città.md"
    assert split_target(nfd) == ["Projects", "Città.md"]
    assert split_target("Projects/plan.MD") == ["Projects", "plan.MD"]


# --------------------------------------------------------------------------------------------- path on disk


def _locate(root: Path, target: str):
    fd = os.open(root, os.O_RDONLY | os.O_DIRECTORY)
    try:
        loc = locate(fd, target)
        loc.close()
        return loc
    finally:
        os.close(fd)


def test_locate_existing_and_missing(vault):
    loc = _locate(vault, "Projects/plan.md")
    assert loc.exists and loc.missing == [] and loc.rel == "Projects/plan.md"
    loc = _locate(vault, "Projects/new.md")
    assert not loc.exists and loc.missing == []
    loc = _locate(vault, "New/Deeper/note.md")
    assert not loc.exists and loc.missing == ["New", "Deeper"] and loc.rel == "New/Deeper/note.md"


def test_symlink_in_a_middle_component_is_refused(vault, tmp_path):
    (vault / "Linked").symlink_to(tmp_path / "outside", target_is_directory=True)
    assert code_of(_locate, vault, "Linked/secret.md") == "symlink"
    assert code_of(_locate, vault, "Linked/new.md") == "symlink"


def test_symlink_deeper_in_the_path_is_refused(vault, tmp_path):
    (vault / "Projects/inner").symlink_to(tmp_path / "outside", target_is_directory=True)
    assert code_of(_locate, vault, "Projects/inner/secret.md") == "symlink"


def test_symlink_at_the_target_is_refused(vault, tmp_path):
    (vault / "Projects/link.md").symlink_to(tmp_path / "outside/secret.md")
    assert code_of(_locate, vault, "Projects/link.md") == "symlink"
    (vault / "Projects/dangling.md").symlink_to(tmp_path / "outside/nothing.md")
    assert code_of(_locate, vault, "Projects/dangling.md") == "symlink"


def test_directory_target_and_file_as_folder_are_refused(vault):
    (vault / "Projects/folder.md").mkdir()
    assert code_of(_locate, vault, "Projects/folder.md") == "is_directory"
    assert code_of(_locate, vault, "Projects/plan.md/inside.md") == "not_a_folder"


def test_fifo_target_is_refused(vault):
    os.mkfifo(vault / "Projects/pipe.md")
    assert code_of(_locate, vault, "Projects/pipe.md") == "not_a_file"


def test_nfd_name_on_disk_is_found_by_its_nfc_spelling(vault):
    nfd = unicodedata.normalize("NFD", "Città")
    (vault / nfd).mkdir(exist_ok=True)
    (vault / nfd / "note.md").write_text("x\n", encoding="utf-8")
    loc = _locate(vault, "Città/note.md")
    assert loc.exists


# A file system may open an entry through another spelling of its name: the other letter case (APFS, NTFS), or a
# compatibility letter (on APFS U+017F, the long s, opens the entry spelled with "s"). The policy rules were matched
# against the proposed spelling, so the writer must not reach the entry through it.
ALIASES = [("Sensitive", "sensitive"), ("Sensitive", "SENSITIVE"), ("Sensitive", "\u017fensitive")]


@pytest.mark.parametrize("name, alias", ALIASES, ids=["lower", "upper", "long_s"])
def test_a_folder_is_never_reached_through_another_spelling(vault, name, alias):
    (vault / name).mkdir()
    (vault / name / "note.md").write_text("kept\n", encoding="utf-8")
    folds = (vault / alias).exists()
    before = snapshot(vault)
    v = Vault(vault)
    try:
        if folds:
            assert code_of(_locate, vault, f"{alias}/new.md") == "other_spelling"
            assert code_of(v.apply, item(target=f"{alias}/new.md"), WHEN) == "other_spelling"
            assert code_of(v.apply, item(target=f"{alias}/note.md"), WHEN) == "other_spelling"
            assert v.plan(item(target=f"{alias}/new.md")).reason.startswith("other_spelling:")
            assert snapshot(vault) == before
        else:  # the spellings are different entries here: the write makes a new folder and leaves the other alone
            v.apply(item(target=f"{alias}/new.md"), WHEN)
            assert sorted(os.listdir(vault / name)) == ["note.md"] and (vault / alias / "new.md").is_file()
    finally:
        v.close()


def test_a_name_the_file_system_folds_is_refused_on_any_file_system(vault, monkeypatch):
    """The same refusal with the folding simulated, so that it is also tested where the file system keeps the
    spellings apart (Linux, CI): a lookup of the long-s spelling answers like the folder spelled with "s"."""
    (vault / "Sensitive").mkdir()
    real = writer._lstat

    def folding(name, dir_fd):
        return real("Sensitive" if name == "\u017fensitive" else name, dir_fd)

    monkeypatch.setattr(writer, "_lstat", folding)
    before = snapshot(vault)
    v = Vault(vault)
    try:
        assert code_of(v.apply, item(target="\u017fensitive/new.md"), WHEN) == "other_spelling"
        v.apply(item(target="Sensitive/new.md"), WHEN)  # the vault's own spelling is unaffected
    finally:
        v.close()
    assert set(snapshot(vault)) - set(before) == {"Sensitive/new.md"}


def test_a_note_is_never_reached_through_another_spelling(vault):
    if not (vault / "Projects/PLAN.md").exists():
        pytest.skip("this file system keeps upper and lower case apart")
    before = snapshot(vault)
    v = Vault(vault)
    try:
        assert code_of(v.apply, item(target="Projects/PLAN.md"), WHEN) == "other_spelling"
        assert code_of(v.apply, item(target="projects/plan.md"), WHEN) == "other_spelling"
    finally:
        v.close()
    assert snapshot(vault) == before
    assert inspect(vault, "Projects/PLAN.md").refused.startswith("other_spelling:")


def test_a_folder_that_appears_under_another_spelling_while_creating_is_refused(vault):
    """Between the lookup and the mkdir someone creates the folder with another spelling."""
    (vault / "Ideas").mkdir()
    if not (vault / "ideas").exists():
        pytest.skip("this file system keeps upper and lower case apart")
    v = Vault(vault)
    fd = os.open(vault, os.O_RDONLY | os.O_DIRECTORY)
    loc = writer.Location(dir_fd=fd, missing=["ideas"], name="new.md", stat=None, rel="ideas/new.md")
    try:
        assert code_of(v._make_folders, loc) == "other_spelling"
    finally:
        loc.close()
        v.close()
    assert os.listdir(vault / "Ideas") == []


def test_the_exact_spelling_still_works_next_to_look_alike_names(vault):
    (vault / "Sensitive").mkdir()
    v = Vault(vault)
    try:
        v.apply(item(target="Sensitive/new.md"), WHEN)
    finally:
        v.close()
    assert (vault / "Sensitive/new.md").is_file()


def test_inspect_reports_existence_hash_and_refusals(vault, tmp_path):
    data = (vault / "Projects/plan.md").read_bytes()
    found = inspect(vault, "Projects/plan.md")
    assert found.refused is None and found.exists and found.sha256 == sha256_hex(data)
    assert inspect(vault, "Projects/none.md").exists is False
    (vault / "Projects/link.md").symlink_to(tmp_path / "outside/secret.md")
    assert inspect(vault, "Projects/link.md").refused.startswith("symlink:")
    assert inspect(vault, ".git/config.md").refused.startswith("bad_path:")


# ---------------------------------------------------------------------------------------------- block format


def test_block_format_is_stable():
    block = render_block(12, "Line one.\nLine two.", "alice", WHEN)
    assert block == (
        "<!-- memory-gate:proposal=12 -->\n"
        "## Added via Memory Gate (2026-03-09 UTC, proposal 12, from alice)\n"
        "\n"
        "Line one.\nLine two.\n"
        "<!-- /memory-gate:proposal=12 -->\n"
    )


def test_separator_gives_one_blank_line():
    assert separator("") == ""
    assert separator("text") == "\n\n"
    assert separator("text\n") == "\n"
    assert separator("text\n\n") == ""
    block = render_block(1, "b", "alice", WHEN)
    assert append_block("# T\n", block) == "# T\n\n" + block
    assert append_block("", block) == block


def test_consumer_label_is_one_safe_line():
    assert consumer_label(None) == "unknown consumer"
    label = consumer_label("evil\n-->\x1b[2J memory-gate:proposal=1")
    assert "\n" not in label and "\x1b" not in label and "-->" not in label
    assert "memory-gate:proposal=" not in label.lower()


def test_ends_with_block_detects_its_own_block_only():
    body = "Line one.\n\nLine three."
    base = "# Plan\n"
    text = append_block(base, render_block(5, body, "alice", WHEN))
    assert ends_with_block(text, 5, body) and ends_with_block(text, 5, body, "alice")
    # Another date in the header still counts: a resumed claim may run on another day. Another consumer counts
    # only for a caller that does not say whose block it is looking for.
    later = append_block(base, render_block(5, body, None, datetime(2027, 1, 1, tzinfo=UTC)))
    assert ends_with_block(later, 5, body) and ends_with_block(later, 5, body, None)
    assert not ends_with_block(later, 5, body, "alice") and not ends_with_block(text, 5, body, "bob")
    assert not ends_with_block(text, 6, body)
    assert not ends_with_block(text, 5, body + " changed")
    assert not ends_with_block(text + "more\n", 5, body)
    assert not ends_with_block(base, 5, body)
    assert ends_with_block(render_block(5, body, "alice", WHEN), 5, body)  # a new note holds only the block


def test_marker_in_the_text_is_rejected_by_validation():
    for text in ("hello <!-- memory-gate:proposal=3 -->", "MEMORY-GATE:PROPOSAL=9", "x memory-gate:proposal= y"):
        with pytest.raises(ProposalRejected, match="reserved marker"):
            check_proposal(text, "Projects/x.md")
    assert check_proposal("memory gate proposal", "Projects/x.md").body == "memory gate proposal"


# ------------------------------------------------------------------------------------------- apply, no git


def test_apply_appends_to_an_existing_note_and_keeps_its_mode(vault):
    path = vault / "Projects/plan.md"
    path.chmod(0o640)
    before = path.read_bytes()
    v = Vault(vault)
    try:
        applied = v.apply(item(base_hash=sha256_hex(before)), WHEN)
    finally:
        v.close()
    after = path.read_bytes()
    assert after.startswith(before)
    assert after.decode() == before.decode() + "\n" + render_block(7, "A new line.", "alice", WHEN)
    assert applied.ref == f"sha256:{sha256_hex(after)}" and not applied.already
    assert (path.stat().st_mode & 0o777) == 0o640
    assert not [p for p in path.parent.iterdir() if p.name.startswith(".mg-")]  # no temporary file left


def test_apply_creates_a_new_note_and_its_folders(vault):
    vault.chmod(0o755)  # what is created takes the permissions of the place, whatever the umask of this run
    v = Vault(vault)
    try:
        v.apply(item(target="Ideas/2026/new.md"), WHEN)
    finally:
        v.close()
    path = vault / "Ideas/2026/new.md"
    assert path.read_text(encoding="utf-8") == render_block(7, "A new line.", "alice", WHEN)
    assert (path.stat().st_mode & 0o777) == 0o644
    assert [(p.stat().st_mode & 0o777) for p in (vault / "Ideas", vault / "Ideas/2026")] == [0o755, 0o755]


@pytest.mark.parametrize("mask", [0o077, 0o022, 0o000])
def test_what_the_writer_creates_does_not_depend_on_the_umask(vault, mask):
    """A writer started with umask 077 in a vault of mode 755 must not leave a folder that only it can enter, and
    one started with umask 000 in a vault of mode 700 must not open anything."""
    for root_mode, folder, note in ((0o755, 0o755, 0o644), (0o700, 0o700, 0o600)):
        vault.chmod(root_mode)
        target = f"New{root_mode:o}/sub/n.md"
        old = os.umask(mask)
        try:
            v = Vault(vault)
            try:
                v.apply(item(target=target), WHEN)
            finally:
                v.close()
        finally:
            os.umask(old)
        made = vault / target
        assert (made.stat().st_mode & 0o777) == note
        assert [(p.stat().st_mode & 0o777) for p in (made.parent.parent, made.parent)] == [folder, folder]


def test_a_folder_created_in_a_set_group_id_vault_keeps_the_bit(vault):
    """In a vault shared through a group, the set-group-ID bit of a folder gives what is created in it the
    vault's group. mkdir inherits it on Linux; a chmod with the permission bits alone cleared it again."""
    vault.chmod(0o2770)
    if not vault.stat().st_mode & stat.S_ISGID:
        pytest.skip("this file system does not keep the set-group-ID bit")
    v = Vault(vault)
    try:
        v.apply(item(target="Shared/sub/n.md"), WHEN)
    finally:
        v.close()
    for folder in (vault / "Shared", vault / "Shared/sub"):
        assert stat.S_IMODE(folder.stat().st_mode) == 0o2770, folder.name
    note = vault / "Shared/sub/n.md"
    assert stat.S_IMODE(note.stat().st_mode) == 0o660 and note.stat().st_gid == vault.stat().st_gid


def test_folders_created_for_a_write_that_then_fails_are_taken_back(vault, monkeypatch):
    calls = []

    def fail_on_the_second(fd, mode, special):
        calls.append(mode)
        if len(calls) == 2:
            raise OSError("no")
        os.fchmod(fd, mode)

    monkeypatch.setattr(writer, "_chmod_folder", fail_on_the_second)
    before = len(os.listdir("/dev/fd"))
    v = Vault(vault)
    try:
        with pytest.raises(OSError):
            v.apply(item(target="New/sub/deep/n.md"), WHEN)
    finally:
        v.close()
    assert len(calls) == 2 and not (vault / "New").exists()
    assert len(os.listdir("/dev/fd")) == before  # no descriptor left open


def test_is_block_is_the_block_and_nothing_else():
    body = "First paragraph.\n\nSecond paragraph."
    block = render_block(5, body, "alice", WHEN)
    closing = block[block.rindex("<!--"):]
    assert is_block(block, 5, body, "alice")
    assert not is_block(block, 6, body, "alice") and not is_block(block, 5, body + " changed", "alice")
    assert not is_block("\n" + block, 5, body, "alice") and not is_block(block + "more\n", 5, body, "alice")
    # The block, someone's text, then a copy of the body and of the closing line: the end looks right, the whole
    # is more than the block.
    assert not is_block(block + "\nSomeone's line.\n\n" + body + "\n" + closing, 5, body, "alice")
    assert not is_block(block.replace("## Added via Memory Gate", "## Added by hand"), 5, body, "alice")


@pytest.mark.parametrize(
    "kwargs, code",
    [
        ({"base_hash": "0" * 64}, "stale_base"),
        ({"target": "Projects/missing.md", "base_hash": "0" * 64}, "target_missing"),
        ({"body": "fake <!-- /memory-gate:proposal=7 -->"}, "body_contains_marker"),
        ({"target": ".git/hooks/x.md"}, "bad_path"),
        ({"target": "Projects/plan.txt"}, "not_markdown"),
    ],
)
def test_apply_refusals_change_nothing(vault, tmp_path, kwargs, code):
    before = snapshot(tmp_path)
    v = Vault(vault)
    try:
        assert code_of(v.apply, item(**kwargs), WHEN) == code
    finally:
        v.close()
    assert snapshot(tmp_path) == before


def test_apply_through_symlinks_changes_nothing_outside(vault, tmp_path):
    (vault / "Linked").symlink_to(tmp_path / "outside", target_is_directory=True)
    (vault / "Projects/link.md").symlink_to(tmp_path / "outside/secret.md")
    before = snapshot(tmp_path)
    v = Vault(vault)
    try:
        for target in ("Linked/secret.md", "Linked/new.md", "Linked/sub/new.md", "Projects/link.md"):
            assert code_of(v.apply, item(target=target), WHEN) == "symlink"
    finally:
        v.close()
    assert snapshot(tmp_path) == before


def test_require_base_hash(vault):
    v = Vault(vault, require_base_hash=True)
    try:
        assert code_of(v.apply, item(), WHEN) == "base_hash_required"
        v.apply(item(target="Projects/brand-new.md"), WHEN)  # a new note needs no base_hash
    finally:
        v.close()


def test_not_text_note_is_refused(vault):
    (vault / "Projects/binary.md").write_bytes(b"\xff\xfe\x00bin")
    v = Vault(vault)
    try:
        assert code_of(v.apply, item(target="Projects/binary.md"), WHEN) == "not_text"
    finally:
        v.close()


def test_apply_twice_is_idempotent(vault):
    v = Vault(vault)
    try:
        first = v.apply(item(), WHEN)
        again = v.apply(item(), datetime(2026, 3, 10, tzinfo=UTC))
    finally:
        v.close()
    text = (vault / "Projects/plan.md").read_text(encoding="utf-8")
    assert text.count("<!-- memory-gate:proposal=7 -->") == 1
    assert again.already and again.ref == first.ref


def test_note_changed_during_the_write(vault, monkeypatch):
    """Someone edits the note between the read and the rename: with base_hash the item fails stale_base; without,
    the writer reads the note again and appends to the new text (the edit is kept)."""
    path = vault / "Projects/plan.md"
    real_read = writer.read_note
    calls = {"n": 0}

    def racing_read(loc):
        calls["n"] += 1
        if calls["n"] == 2:  # the re-read right before the rename
            path.write_text(path.read_text(encoding="utf-8") + "Edited meanwhile.\n", encoding="utf-8")
        return real_read(loc)

    monkeypatch.setattr(writer, "read_note", racing_read)
    v = Vault(vault)
    try:
        original = path.read_bytes()
        assert code_of(v.apply, item(base_hash=sha256_hex(original)), WHEN) == "stale_base"
        assert path.read_text(encoding="utf-8").endswith("Edited meanwhile.\n")
        calls["n"] = 0
        v.apply(item(pid=8), WHEN)
    finally:
        v.close()
    text = path.read_text(encoding="utf-8")
    assert text.count("Edited meanwhile.") == 2 and text.endswith("<!-- /memory-gate:proposal=8 -->\n")


def test_dry_run_plan_changes_nothing(vault, tmp_path):
    before = snapshot(tmp_path)
    v = Vault(vault)
    try:
        assert v.plan(item()).action == "write"
        assert v.plan(item(target="New/Folder/x.md")).action == "write"
        plan = v.plan(item(base_hash="1" * 64))
        assert plan.action == "fail" and plan.reason.startswith("stale_base:")
    finally:
        v.close()
    assert snapshot(tmp_path) == before


# ------------------------------------------------------------------- a block that is not at the end of the note


def test_find_block_anywhere_in_the_note():
    mine = render_block(7, "A new line.", "alice", WHEN)
    later = render_block(8, "Another line.", "bob", WHEN)
    find = lambda text: find_block(text, 7, "A new line.", "alice")  # noqa: E731
    assert find("# Plan\n") is None
    assert find("# Plan\n\n" + mine) is True
    assert find("# Plan\n\n" + mine + "\n" + later) is True  # followed by another block
    assert find("# Plan\n\n" + mine + "\nA line typed by a person.\n") is True
    assert find("# Plan\n\n" + later) is None
    edited = mine.replace("A new line.", "A new line, edited by hand.")
    assert find("# Plan\n\n" + edited) is False
    assert find("# Plan\n\n<!-- memory-gate:proposal=7 -->\nnot a block\n") is False
    assert find("text <!-- memory-gate:proposal=7 -->\n") is None  # not a line of its own
    assert find("# Plan\n\n" + edited + "\n" + mine) is True  # one exact block is enough
    assert ends_with_block("# Plan\n\n" + mine, 7, "A new line.")
    assert not ends_with_block("# Plan\n\n" + mine + "\n" + later, 7, "A new line.")


# ------------------------------------------------------------- the header line is part of what makes a block "its"

HEADER = "## Added via Memory Gate (2026-03-09 UTC, proposal 7, from alice)"
NOT_THIS_HEADER = {
    "another_proposal": "## Added via Memory Gate (2026-03-09 UTC, proposal 8, from alice)",
    "number_with_a_zero": "## Added via Memory Gate (2026-03-09 UTC, proposal 07, from alice)",
    "another_consumer": "## Added via Memory Gate (2026-03-09 UTC, proposal 7, from bob)",
    "consumer_with_more": "## Added via Memory Gate (2026-03-09 UTC, proposal 7, from alice and bob)",
    "unknown_consumer": "## Added via Memory Gate (2026-03-09 UTC, proposal 7, from unknown consumer)",
    "short_date": "## Added via Memory Gate (2026-3-9 UTC, proposal 7, from alice)",
    "words_for_a_date": "## Added via Memory Gate (yesterday UTC, proposal 7, from alice)",
    "other_digits": "## Added via Memory Gate (\u0662\u0660\u0662\u0666-03-09 UTC, proposal 7, from alice)",
    "no_utc": "## Added via Memory Gate (2026-03-09, proposal 7, from alice)",
    "anything_in_brackets": "## Added via Memory Gate (approved by the owner)",
    "text_after": "## Added via Memory Gate (2026-03-09 UTC, proposal 7, from alice) (checked)",
    "text_before": "## Note. Added via Memory Gate (2026-03-09 UTC, proposal 7, from alice)",
    "space_at_the_end": "## Added via Memory Gate (2026-03-09 UTC, proposal 7, from alice) ",
}


def test_the_header_the_writer_writes_is_the_one_it_looks_for():
    mine = render_block(7, "A new line.", "alice", WHEN)
    assert mine.split("\n")[1] == HEADER
    another_day = mine.replace("2026-03-09", "2031-12-31")
    for block in (mine, another_day):
        assert is_block(block, 7, "A new line.", "alice")
        assert find_block("# Plan\n\n" + block, 7, "A new line.", "alice") is True
    nobody = render_block(7, "A new line.", None, WHEN)
    assert is_block(nobody, 7, "A new line.", None) and not is_block(nobody, 7, "A new line.", "alice")
    odd = "eve) (2026-01-01 UTC, proposal 9, from bob"  # a consumer name is one line; it may hold brackets
    assert is_block(render_block(7, "A new line.", odd, WHEN), 7, "A new line.", odd)


@pytest.mark.parametrize("header", NOT_THIS_HEADER.values(), ids=NOT_THIS_HEADER.keys())
def test_a_block_under_another_header_is_not_this_items_block(vault, header):
    """The markers carry the proposal's number and nothing else. A block that sits between them under a header of
    another proposal, another consumer or no date was not written by the writer for this item: it is neither
    taken for the item's block (and the item called written) nor is a second block put next to it."""
    block = render_block(7, "A new line.", "alice", WHEN).replace(HEADER, header)
    assert find_block("# Plan\n\n" + block, 7, "A new line.", "alice") is False
    assert not is_block(block, 7, "A new line.", "alice")
    path = vault / "Projects/plan.md"
    path.write_text("# Plan\n\n" + block, encoding="utf-8")
    before = path.read_bytes()
    v = Vault(vault)
    try:
        assert code_of(v.apply, item(), WHEN) == "block_altered"
        assert v.plan(item()).reason.startswith("block_altered:")
    finally:
        v.close()
    assert path.read_bytes() == before


def test_a_block_followed_by_other_text_is_not_written_again(vault):
    """The write happened, its outcome was never recorded, and another write reached the same note before the
    item came back: the block is found where it is, not appended a second time."""
    path = vault / "Projects/plan.md"
    v = Vault(vault)
    try:
        v.apply(item(pid=7), WHEN)
        v.apply(item(pid=8, body="Another line.", consumer="bob"), WHEN)
        before = path.read_bytes()
        again = v.apply(item(pid=7), WHEN)
        assert again.already and path.read_bytes() == before
        assert v.plan(item(pid=7)).action == "already_present"
    finally:
        v.close()
    assert path.read_text(encoding="utf-8").count("<!-- memory-gate:proposal=7 -->") == 1


def test_a_block_edited_by_hand_is_neither_written_again_nor_called_written(vault):
    path = vault / "Projects/plan.md"
    v = Vault(vault)
    try:
        v.apply(item(pid=7), WHEN)
        path.write_text(path.read_text(encoding="utf-8").replace("A new line.", "A new line, edited."),
                        encoding="utf-8")
        before = path.read_bytes()
        assert code_of(v.apply, item(pid=7), WHEN) == "block_altered"
        assert v.plan(item(pid=7)).reason.startswith("block_altered:")
        assert path.read_bytes() == before
    finally:
        v.close()


def test_one_writer_run_at_a_time_holds_the_vault(vault):
    first, second = Vault(vault), Vault(vault)
    try:
        with first.locked():
            with pytest.raises(writer.VaultBusy):
                with second.locked():
                    pass
        with second.locked():  # free again once the first run is over
            pass
    finally:
        first.close()
        second.close()


# ------------------------------------------------------------- what the writer creates is as private as its place


@pytest.mark.parametrize("folder_mode, note_mode", [(0o755, 0o644), (0o750, 0o640), (0o700, 0o600), (0o770, 0o660)])
def test_a_new_note_and_its_folders_take_the_permissions_of_the_place(vault, folder_mode, note_mode):
    old_umask = os.umask(0)
    try:
        (vault / "Projects").chmod(folder_mode)
        v = Vault(vault)
        try:
            v.apply(item(target="Projects/Sub/Deeper/new.md"), WHEN)
            v.apply(item(target="Projects/flat.md", pid=8), WHEN)
        finally:
            v.close()
    finally:
        os.umask(old_umask)
    mode = lambda p: (vault / p).stat().st_mode & 0o777  # noqa: E731
    assert mode("Projects/Sub") == mode("Projects/Sub/Deeper") == folder_mode
    assert mode("Projects/Sub/Deeper/new.md") == mode("Projects/flat.md") == note_mode


def test_an_existing_note_keeps_its_own_mode_whatever_its_folder_has(vault):
    path = vault / "Projects/plan.md"
    path.chmod(0o600)
    (vault / "Projects").chmod(0o755)
    v = Vault(vault)
    try:
        v.apply(item(), WHEN)
    finally:
        v.close()
    assert path.stat().st_mode & 0o777 == 0o600


# ------------------------------------------------- the note is read as carefully as it was looked up (and no slower)


@contextlib.contextmanager
def within(seconds: int):
    """Fail instead of waiting for ever: an alarm interrupts a system call that blocks."""
    def too_long(signum, frame):
        raise AssertionError(f"still blocked after {seconds} seconds")

    previous = signal.signal(signal.SIGALRM, too_long)
    signal.alarm(seconds)
    try:
        yield
    finally:
        signal.alarm(0)
        signal.signal(signal.SIGALRM, previous)


def after_locate(monkeypatch, swap) -> list[int]:
    """Run `swap` right after the first lookup of a target: the entry it found is no longer the one that is there.
    Returns the list the lookups are counted in."""
    real, calls = writer.locate, []

    def locate_then_swap(root_fd, target):
        loc = real(root_fd, target)
        calls.append(1)
        if len(calls) == 1:
            swap()
        return loc

    monkeypatch.setattr(writer, "locate", locate_then_swap)
    return calls


@pytest.mark.parametrize("how", ["apply", "plan", "inspect"])
def test_a_note_swapped_for_a_fifo_after_it_was_found_is_refused_without_waiting(vault, monkeypatch, how):
    """Opening a FIFO for reading waits until someone opens it for writing. The writer would wait with the vault's
    lock held, and `memory-gate-review show --vault` with it."""
    path = vault / "Projects/plan.md"

    def swap():
        path.unlink()
        os.mkfifo(path)

    calls = after_locate(monkeypatch, swap)
    v = Vault(vault)
    try:
        with within(10):
            if how == "apply":
                assert code_of(v.apply, item(), WHEN) == "not_a_file"
            elif how == "plan":
                assert v.plan(item()).reason.startswith("not_a_file:")
            else:
                assert inspect(vault, "Projects/plan.md").refused.startswith("not_a_file:")
    finally:
        v.close()
    assert calls == [1] and stat.S_ISFIFO(path.lstat().st_mode)


def test_a_note_swapped_for_a_folder_after_it_was_found_is_refused_and_no_descriptor_is_left(vault, monkeypatch):
    path = vault / "Projects/plan.md"

    def swap():
        path.unlink()
        path.mkdir()

    after_locate(monkeypatch, swap)
    before = len(os.listdir("/dev/fd"))
    v = Vault(vault)
    try:
        assert code_of(v.apply, item(), WHEN) == "is_directory"
    finally:
        v.close()
    assert len(os.listdir("/dev/fd")) == before and path.is_dir() and os.listdir(path) == []


def test_a_note_replaced_after_it_was_found_is_looked_up_again(vault, monkeypatch):
    """Another file under the same name (an editor that saves by renaming, or anyone): what the first lookup said
    about the entry, its mode included, is about a file that is gone."""
    path = vault / "Projects/plan.md"
    path.chmod(0o644)

    def swap():
        other = vault / "Projects/saved-by-an-editor"
        other.write_text("# Another file\n", encoding="utf-8")
        other.chmod(0o600)
        os.replace(other, path)

    calls = after_locate(monkeypatch, swap)
    v = Vault(vault)
    try:
        v.apply(item(), WHEN)
    finally:
        v.close()
    assert calls == [1, 1]
    assert path.read_text(encoding="utf-8") == "# Another file\n\n" + render_block(7, "A new line.", "alice", WHEN)
    assert stat.S_IMODE(path.stat().st_mode) == 0o600  # the mode of the file that was read, not of the one replaced


def test_a_note_that_keeps_being_replaced_fails_as_changed(vault, monkeypatch):
    path = vault / "Projects/plan.md"
    real = writer.locate

    def locate_then_swap(root_fd, target):
        loc = real(root_fd, target)
        other = vault / "Projects/saved-by-an-editor"
        other.write_bytes(path.read_bytes())
        os.replace(other, path)
        return loc

    monkeypatch.setattr(writer, "locate", locate_then_swap)
    before = path.read_bytes()
    v = Vault(vault)
    try:
        assert code_of(v.apply, item(), WHEN) == "stale_base"
        assert v.plan(item()).reason.startswith("stale_base:")
    finally:
        v.close()
    assert path.read_bytes() == before
    assert "changed" in inspect(vault, "Projects/plan.md").refused


def test_a_note_replaced_by_the_same_text_right_before_the_rename_is_read_again(vault, monkeypatch):
    """The re-read before the rename compares the file, not only its bytes: a replacement with the same text has
    its own mode, and the note written over it would have taken the mode of the file that is gone."""
    path = vault / "Projects/plan.md"
    path.chmod(0o644)
    real_read, calls = writer.read_note, []

    def racing_read(loc):
        calls.append(1)
        if len(calls) == 2:  # the re-read right before the rename
            other = vault / "Projects/saved-by-an-editor"
            other.write_bytes(path.read_bytes())
            other.chmod(0o600)
            os.replace(other, path)
        return real_read(loc)

    monkeypatch.setattr(writer, "read_note", racing_read)
    v = Vault(vault)
    try:
        v.apply(item(), WHEN)
    finally:
        v.close()
    assert path.read_text(encoding="utf-8").count("<!-- memory-gate:proposal=7 -->") == 1
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    assert not [p for p in path.parent.iterdir() if p.name.startswith(".mg-")]


def test_a_note_that_appears_between_the_lookup_and_the_read_is_appended_to(vault, monkeypatch):
    """The lookup found no entry, the read finds a note: it is an existing note from then on, its own mode kept."""
    path = vault / "Projects/fresh.md"

    def appear():
        path.write_text("# Fresh\n", encoding="utf-8")
        path.chmod(0o640)

    after_locate(monkeypatch, appear)
    v = Vault(vault)
    try:
        v.apply(item(target="Projects/fresh.md"), WHEN)
    finally:
        v.close()
    assert path.read_text(encoding="utf-8").startswith("# Fresh\n\n<!-- memory-gate:proposal=7 -->\n")
    assert stat.S_IMODE(path.stat().st_mode) == 0o640


# --------------------------------------------------------------------------- a note is a regular file, nothing more


@pytest.mark.parametrize("special", [stat.S_ISUID, stat.S_ISGID, stat.S_ISVTX, stat.S_ISUID | stat.S_ISGID],
                         ids=["set_user_id", "set_group_id", "sticky", "both"])
def test_a_rewritten_note_keeps_its_permission_bits_and_no_special_bit(vault, special):
    path = vault / "Projects/plan.md"
    try:
        path.chmod(0o750 | special)
    except OSError:
        pytest.skip("this user cannot set the bit here")
    if stat.S_IMODE(path.stat().st_mode) != 0o750 | special:
        pytest.skip("this file system does not keep the bit")
    v = Vault(vault)
    try:
        v.apply(item(), WHEN)
    finally:
        v.close()
    assert path.read_text(encoding="utf-8").endswith("<!-- /memory-gate:proposal=7 -->\n")
    assert stat.S_IMODE(path.stat().st_mode) == 0o750


# ------------------------------------------------------------------------------------------------------ the log


def test_the_target_in_the_debug_log_is_neutralised(vault, caplog):
    """A valid target may hold a zero-width or a no-break space; a log is read in a terminal."""
    target = "Projects/pl\u200ban\u00a0b.md"
    v = Vault(vault)
    try:
        with caplog.at_level(logging.DEBUG, logger="memory_gate.writer"):
            v.apply(item(target=target), WHEN)
    finally:
        v.close()
    messages = [r.getMessage() for r in caplog.records]
    assert "proposal 7: target Projects/pl\\u200ban\\xa0b.md" in messages
    assert all(m.isprintable() for m in messages)


# ------------------------------------------------------------------------- an item mg.claim does not hand over


class ClaimCursor:
    """What _process needs of the writer's connection. mg.claim answers with `claimed` (a revision, or None);
    mg.my_claims holds the item only when `mine` is true. Every statement is kept."""

    def __init__(self, claimed, mine: bool) -> None:
        self.claimed, self.mine = claimed, mine
        self.statements: list[str] = []
        self.row: dict | None = None

    def execute(self, query, params=None):
        self.statements.append(query)
        if "mg.claim(" in query:
            self.row = {"revision": self.claimed}
        elif "mg.my_claims" in query:
            self.row = {"?column?": 1} if self.mine else None
        else:
            self.row = {"revision": 99}

    def fetchone(self):
        return self.row


@pytest.mark.parametrize("target", ["Projects/plan.md", "Ideas/new.md", "Projects/plan.txt"])
def test_an_item_mg_claim_answers_with_nothing_is_counted_as_a_policy_recheck(vault, tmp_path, target, caplog):
    """mg.claim answers with nothing only when it failed a policy-approved item itself (policy_recheck). The vault
    is not looked at and nothing is marked by the writer, but the run counts it and says so above INFO: no other
    tool reports a failed write."""
    before = snapshot(tmp_path)
    cur, result = ClaimCursor(None, mine=False), writer.Result()
    v = Vault(vault)
    try:
        with caplog.at_level("WARNING", logger=writer.log.name):
            writer._process(cur, v, item(target=target), result, lambda: WHEN)
    finally:
        v.close()
    assert (result.skipped, result.written, result.errors) == (0, 0, 0)
    assert result.failed == {"policy_recheck": 1} and result.exit_code == 0
    assert any("policy_recheck" in r.getMessage() for r in caplog.records if r.levelname == "WARNING")
    assert snapshot(tmp_path) == before
    assert not any("mark_written" in s or "mark_failed" in s or "my_claims" in s for s in cur.statements)


@pytest.mark.parametrize("claimed", [4], ids=["a revision"])
@pytest.mark.parametrize("target", ["Projects/plan.md", "Ideas/new.md", "Projects/plan.txt"])
def test_an_item_that_is_not_among_the_writers_claims_after_the_claim_is_skipped(vault, tmp_path, claimed, target):
    """mg.claim answers without an error for an item that is not this writer's afterwards (the database set it
    aside by a check of its own). The vault is not looked at, nothing is marked: not written, and not failed
    either, which a target the writer refuses (the third one) would otherwise be."""
    before = snapshot(tmp_path)
    cur, result = ClaimCursor(claimed, mine=False), writer.Result()
    v = Vault(vault)
    try:
        writer._process(cur, v, item(target=target), result, lambda: WHEN)
    finally:
        v.close()
    assert (result.skipped, result.written, result.errors) == (1, 0, 0) and not result.failed
    assert snapshot(tmp_path) == before
    assert not any("mark_written" in s or "mark_failed" in s for s in cur.statements)


def test_an_item_that_is_among_the_writers_claims_is_written_and_marked(vault):
    cur, result = ClaimCursor(4, mine=True), writer.Result()
    v = Vault(vault)
    try:
        writer._process(cur, v, item(), result, lambda: WHEN)
    finally:
        v.close()
    assert (result.skipped, result.written) == (0, 1)
    assert cur.statements[-1].startswith("SELECT mg.mark_written(")
    assert (vault / "Projects/plan.md").read_text(encoding="utf-8").endswith("<!-- /memory-gate:proposal=7 -->\n")
