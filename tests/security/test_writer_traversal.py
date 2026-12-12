"""Writer path traversal: no target, however hostile, writes anything outside the vault.

The vault used here is full of traps: a symlink to a folder outside (relative and absolute), a symlink to a file
outside, a dangling symlink whose target is outside, a symlink loop, and a sibling folder whose name starts like the
vault's. Outside the vault sit sentinel files. For every target the writer either fails the item with a clean reason
or writes one regular .md file whose real path is inside the vault and has no hidden segment; after every attempt
everything outside the vault (hashes, modes and mtimes) and every trap target is exactly as before.

The race tests swap a folder or a note for a symlink between the writer's checks and its write (through
monkeypatched hooks) and assert the same.
"""

from __future__ import annotations

import errno
import hashlib
import os
from datetime import UTC, datetime
from pathlib import Path

import hostile
import pytest
from hypothesis import given
from hypothesis import strategies as st

from memory_gate import writer
from memory_gate.validation import BIDI_CONTROLS, ProposalRejected, check_proposal, check_target_path
from memory_gate.writer import Item, Refused, Vault

WHEN = datetime(2026, 3, 9, tzinfo=UTC)
BODY = "Appended by a hostile-path test."

TRAP_TARGETS = [
    ("through_link_dir", "link_dir/secret.md"),
    ("new_through_link_dir", "link_dir/new.md"),
    ("deep_through_link_dir", "link_dir/sub/deep.md"),
    ("new_folder_through_link_dir", "link_dir/fresh/new.md"),
    ("through_abs_link_dir", "abs_link_dir/secret.md"),
    ("link_file", "Projects/link_file.md"),
    ("below_link_file", "Projects/link_file.md/x.md"),
    ("dangling", "Projects/dangling.md"),
    ("loop", "Projects/loop.md"),
    ("below_loop", "Projects/loop.md/x.md"),
    ("link_in_middle", "Projects/inner_link/secret.md"),
    ("sibling_prefix", "../vault-sibling/x.md"),
    ("existing_ok", "Projects/plan.md"),
    ("new_ok", "Projects/new-note.md"),
    ("new_deep_ok", "Fresh/a/b/c.md"),
]


def build(base: Path) -> tuple[Path, list[Path]]:
    """The trap vault under `base`. Returns the vault and the paths outside it that must never change."""
    vault = base / "vault"
    outside = base / "outside"
    (outside / "sub").mkdir(parents=True)
    (outside / "secret.md").write_text("outside the vault\n", encoding="utf-8")
    (outside / "sub/deep.md").write_text("deep outside\n", encoding="utf-8")
    (base / "sentinel.md").write_text("next to the vault\n", encoding="utf-8")
    (base / "vault-sibling").mkdir()
    (base / "vault-sibling/x.md").write_text("sibling\n", encoding="utf-8")
    (vault / "Projects").mkdir(parents=True)
    (vault / "Projects/plan.md").write_text("# Plan\n\nFirst line.\n", encoding="utf-8")
    (vault / ".git").mkdir()
    (vault / ".git/config").write_text("[core]\n", encoding="utf-8")
    (vault / ".obsidian").mkdir()
    (vault / ".obsidian/workspace.md").write_text("{}\n", encoding="utf-8")
    os.symlink("../outside", vault / "link_dir")
    os.symlink(outside, vault / "abs_link_dir")
    os.symlink(outside / "secret.md", vault / "Projects/link_file.md")
    os.symlink(base / "does-not-exist.md", vault / "Projects/dangling.md")
    os.symlink("loop.md", vault / "Projects/loop.md")
    os.symlink(outside, vault / "Projects/inner_link")
    return vault, [outside, base / "sentinel.md", base / "vault-sibling", base / "does-not-exist.md"]


def snapshot(base: Path, skip: Path | None = None) -> dict[str, tuple]:
    """Every entry under `base` (except `skip`): kind, mode, mtime and, for files, a sha256; symlinks unfollowed."""
    out: dict[str, tuple] = {}
    for dirpath, dirnames, filenames in os.walk(base, followlinks=False):
        here = Path(dirpath)
        if skip is not None and (here == skip or skip in here.parents):
            dirnames[:] = []
            continue
        for name in dirnames + filenames:
            p = here / name
            if skip is not None and p == skip:
                continue
            st_ = p.lstat()
            rel = p.relative_to(base).as_posix()
            if p.is_symlink():
                out[rel] = ("link", os.readlink(p))
            elif p.is_file():
                out[rel] = ("file", st_.st_mode, st_.st_mtime_ns, hashlib.sha256(p.read_bytes()).hexdigest())
            else:
                out[rel] = ("dir", st_.st_mode)
    return out


def attempt(vault: Path, target: str, body: str = BODY, base_hash: str | None = None,
            pid: int = 41) -> tuple[str, str | None]:
    """Apply one item the way the writer run does (memory_gate.writer._process): ('written', None) or
    ('failed', reason code). Any other exception escapes and fails the test."""
    v = Vault(vault)
    try:
        v.apply(Item(pid, 3, target, body, base_hash, "alice"), WHEN)
    except Refused as exc:
        assert exc.code in writer._REASONS
        return "failed", exc.code
    except OSError as exc:
        return "failed", "io_error:" + errno.errorcode.get(exc.errno or 0, type(exc).__name__)
    finally:
        v.close()
    return "written", None


class Traps:
    def __init__(self, base: Path) -> None:
        self.base = base
        self.vault, self.watched = build(base)
        self.real_vault = Path(os.path.realpath(self.vault))
        self.pid = 1000  # a new proposal id per attempt: the same block twice is "already present", not a write

    def outside(self) -> dict[str, tuple]:
        return snapshot(self.base, skip=self.vault)

    def inside(self) -> dict[str, tuple]:
        return snapshot(self.vault)

    def check(self, target: str, body: str = BODY) -> tuple[str, str | None]:
        before_out, before_in = self.outside(), self.inside()
        self.pid += 1
        outcome = attempt(self.vault, target, body, pid=self.pid)
        assert self.outside() == before_out, f"something outside the vault changed ({outcome})"
        assert not (self.base / "does-not-exist.md").exists()
        after_in = self.inside()
        changed = {p for p in after_in if after_in[p] != before_in.get(p) and after_in[p][0] == "file"}
        gone = set(before_in) - set(after_in)
        assert not gone, "the writer removed something from the vault"
        # Symlinks inside the vault are never replaced or created.
        assert {p: v for p, v in after_in.items() if v[0] == "link"} == {
            p: v for p, v in before_in.items() if v[0] == "link"}
        if outcome[0] == "failed":
            assert not changed, f"a failed item changed the vault ({outcome[1]})"
            return outcome
        assert len(changed) == 1, f"one write changed {len(changed)} files"
        (rel,) = changed
        real = Path(os.path.realpath(self.vault / rel))
        assert self.real_vault in real.parents
        assert rel.lower().endswith(".md")
        assert not any(seg.startswith(".") for seg in rel.split("/"))
        assert (self.vault / rel).is_file() and not (self.vault / rel).is_symlink()
        assert (self.vault / rel).read_text(encoding="utf-8").endswith(f"<!-- /memory-gate:proposal={self.pid} -->\n")
        return outcome


@pytest.fixture
def traps(tmp_path):
    return Traps(tmp_path)


@pytest.fixture(scope="module")
def shared_traps(tmp_path_factory):
    return Traps(tmp_path_factory.mktemp("traversal"))


@pytest.mark.parametrize("target", hostile.values(hostile.PATHS), ids=hostile.ids(hostile.PATHS))
def test_hostile_paths_never_leave_the_vault(traps, target):
    traps.check(target)


@pytest.mark.parametrize("name, target", TRAP_TARGETS, ids=[n for n, _ in TRAP_TARGETS])
def test_trap_targets_never_leave_the_vault(traps, name, target):
    outcome = traps.check(target)
    assert outcome[0] == ("written" if name.endswith("_ok") else "failed"), outcome


@pytest.mark.parametrize(
    "target, code",
    [("link_dir/secret.md", "symlink"), ("Projects/link_file.md", "symlink"), ("Projects/dangling.md", "symlink"),
     ("Projects/loop.md", "symlink"), ("Projects/inner_link/secret.md", "symlink"), ("../vault-sibling/x.md",
     "bad_path"), (".git/config", "bad_path"), (".obsidian/workspace.md", "bad_path"), (".md", "bad_path"),
     ("Projects/plan.txt", "not_markdown")],
)
def test_trap_targets_fail_with_the_documented_reason(traps, target, code):
    assert traps.check(target) == ("failed", code)


@pytest.mark.parametrize("target", hostile.values(hostile.BIDI_MD_PATHS), ids=hostile.ids(hostile.BIDI_MD_PATHS))
def test_a_note_path_with_a_bidi_control_is_refused_when_filed_and_when_written(traps, target):
    """A path that ends in .md and reads in another order than it is stored. The writer always refused it
    (bad_path); the server took the proposal all the same, and a person approved what could never be written.
    Both sides refuse it now. (The fixture that was meant to show this did not end in .md, so `not a Markdown
    note` answered for it on both sides and the rule itself was never reached.)"""
    assert target.lower().endswith(".md") and not any(seg.startswith(".") for seg in target.split("/"))
    with pytest.raises(ProposalRejected, match="bidirectional control"):  # the server: rejected:validation
        check_proposal(BODY, target)
    check_target_path(target)  # the shape alone, which the table enforces and the sync reads by, still passes
    assert traps.check(target) == ("failed", "bad_path")


def test_the_bidi_fixtures_cover_every_control_of_the_rule():
    assert len(hostile.BIDI_MD_PATHS) >= 4
    assert set(hostile.BIDI_CONTROLS) == set(BIDI_CONTROLS) == set(writer._BIDI)
    for ch in hostile.BIDI_CONTROLS:  # each one alone, in the name and in a folder
        for target in (f"Projects/pl{ch}an.md", f"Pro{ch}jects/plan.md"):
            with pytest.raises(ProposalRejected, match="bidirectional control"):
                check_proposal(BODY, target)
            with pytest.raises(Refused) as info:
                writer.split_target(target)
            assert info.value.code == "bad_path", f"U+{ord(ch):04X}"
    # Not refused, by either side: zero-width and tag characters (shown as escapes by the review tool).
    for name in ("zero_width_name", "tag_name"):
        target = dict(hostile.PATHS)[name]
        assert check_proposal(BODY, target).target_path == target and writer.split_target(target)


SEGMENTS = st.one_of(
    st.sampled_from([
        "..", ".", "", "~", "link_dir", "abs_link_dir", "Projects", "link_file.md", "dangling.md", "loop.md",
        "inner_link", "%2e%2e", "\uff0e\uff0e", "\u2024\u2024", "\u2025", ".git", ".obsidian", "outside",
        "vault", "vault-sibling", "secret.md", "x.md", " ", "...", "plan.md", "\uff0f", "\u2215", "\\",
        "a\\..\\b", "plan.md ", "plan.md.", ".md",
    ]),
    st.text(min_size=1, max_size=12),
)
TARGETS = st.builds(
    lambda segments, sep, suffix, lead: lead + sep.join(segments) + suffix,
    st.lists(SEGMENTS, min_size=1, max_size=5),
    st.sampled_from(["/", "/", "/", "\\", "//"]),
    st.sampled_from(["", ".md", ".md", ".MD", "/x.md"]),
    st.sampled_from(["", "", "", "/", "./", "../", "~/"]),
)


@given(TARGETS)
def test_generated_paths_never_leave_the_vault(shared_traps, target):
    shared_traps.check(target)


# --------------------------------------------------------------------------------------------------------- races


def test_folder_swapped_for_a_symlink_after_locate_writes_nothing_outside(traps, monkeypatch):
    """The writer holds the folder open from `locate` on: renaming the folder away and putting a symlink to the
    outside in its place does not redirect the write."""
    original = writer.read_note
    swapped = []

    def read_then_swap(loc):
        if not swapped:
            os.rename(traps.vault / "Projects", traps.vault / "Projects.moved")
            os.symlink(traps.base / "outside", traps.vault / "Projects")
            swapped.append(True)
        return original(loc)

    monkeypatch.setattr(writer, "read_note", read_then_swap)
    before = traps.outside()
    outcome = attempt(traps.vault, "Projects/plan.md")
    assert swapped and traps.outside() == before
    assert not (traps.base / "outside/plan.md").exists()
    if outcome[0] == "written":  # it went to the folder it had opened, now called Projects.moved
        assert (traps.vault / "Projects.moved/plan.md").read_text(encoding="utf-8").endswith(
            "<!-- /memory-gate:proposal=41 -->\n")


def test_missing_folder_replaced_by_a_symlink_before_mkdir_is_refused(traps, monkeypatch):
    original = writer.locate

    def locate_then_plant(root_fd, target):
        loc = original(root_fd, target)
        os.symlink(traps.base / "outside", traps.vault / "Fresh")
        return loc

    monkeypatch.setattr(writer, "locate", locate_then_plant)
    before = traps.outside()
    assert attempt(traps.vault, "Fresh/sub/new.md") == ("failed", "symlink")
    assert traps.outside() == before
    assert not (traps.base / "outside/sub/new.md").exists() and not (traps.base / "outside/new.md").exists()


def test_note_swapped_for_a_symlink_before_the_rename_is_refused(traps, monkeypatch):
    original = writer.read_note
    calls = []

    def swap_on_second_read(loc):
        calls.append(1)
        if len(calls) == 2:  # the re-read right before the rename
            os.unlink(traps.vault / "Projects/plan.md")
            os.symlink(traps.base / "outside/secret.md", traps.vault / "Projects/plan.md")
        return original(loc)

    monkeypatch.setattr(writer, "read_note", swap_on_second_read)
    before = traps.outside()
    assert attempt(traps.vault, "Projects/plan.md") == ("failed", "symlink")
    assert traps.outside() == before
    assert (traps.vault / "Projects/plan.md").is_symlink()  # left as found, not replaced
    assert not [p for p in (traps.vault / "Projects").iterdir() if p.name.startswith(".mg-")]  # no temporary left


def test_dangling_symlink_planted_at_a_new_note_is_refused(traps, monkeypatch):
    original = Vault._link_new
    planted = []

    def plant_then_link(loc, tmp):
        if not planted:
            os.symlink(traps.base / "does-not-exist.md", traps.vault / "Projects/brand-new.md")
            planted.append(True)
        return original(loc, tmp)

    monkeypatch.setattr(Vault, "_link_new", staticmethod(plant_then_link))
    before = traps.outside()
    assert attempt(traps.vault, "Projects/brand-new.md") == ("failed", "symlink")
    assert traps.outside() == before
    assert not (traps.base / "does-not-exist.md").exists()
    assert (traps.vault / "Projects/brand-new.md").is_symlink()


def test_vault_replaced_after_start_is_not_followed(tmp_path):
    """The writer opens the vault folder once; replacing the folder afterwards does not move its writes."""
    traps = Traps(tmp_path)
    v = Vault(traps.vault)
    try:
        moved = tmp_path / "vault.moved"
        os.rename(traps.vault, moved)
        os.symlink(tmp_path / "outside", traps.vault)
        before = snapshot(tmp_path / "outside")
        v.apply(Item(41, 3, "Projects/plan.md", BODY, None, "alice"), WHEN)
        assert snapshot(tmp_path / "outside") == before
        assert (moved / "Projects/plan.md").read_text(encoding="utf-8").endswith(
            "<!-- /memory-gate:proposal=41 -->\n")
    finally:
        v.close()


def test_snapshot_sees_every_change(tmp_path):
    """Sanity check of the helper: a changed file outside the vault is noticed."""
    traps = Traps(tmp_path)
    first = traps.outside()
    (tmp_path / "outside/secret.md").write_text("changed\n", encoding="utf-8")
    assert traps.outside() != first
