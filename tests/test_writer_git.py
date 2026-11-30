"""Writer and git, without a database: one commit per write with only that file, restore on failure."""

from __future__ import annotations

import shutil
import subprocess
import time
from datetime import UTC, datetime
from pathlib import Path

import pytest

from memory_gate import writer
from memory_gate.writer import Git, GitError, Item, Refused, Vault, sha256_hex

pytestmark = pytest.mark.skipif(shutil.which("git") is None, reason="git is not installed")

WHEN = datetime(2026, 3, 9, tzinfo=UTC)


def git(repo: Path, *args: str) -> str:
    env = {"GIT_AUTHOR_NAME": "Test", "GIT_AUTHOR_EMAIL": "test@example.com", "GIT_COMMITTER_NAME": "Test",
           "GIT_COMMITTER_EMAIL": "test@example.com", "HOME": str(repo.parent), "PATH": "/usr/bin:/bin:/usr/local/bin"}
    out = subprocess.run(["git", "-C", str(repo), "-c", "commit.gpgsign=false", *args], capture_output=True,
                         env=env, check=True)
    return out.stdout.decode()


@pytest.fixture
def repo(tmp_path):
    root = tmp_path / "vault"
    (root / "Projects").mkdir(parents=True)
    (root / "Projects/plan.md").write_text("# Plan\n", encoding="utf-8")
    (root / "Projects/other.md").write_text("# Other\n", encoding="utf-8")
    git(root, "init", "-q", "-b", "main")
    git(root, "add", "-A")
    git(root, "commit", "-q", "-m", "initial")
    return root


def item(target="Projects/plan.md", body="Added text.", pid=3, consumer="alice", base_hash=None):
    return Item(proposal_id=pid, revision=3, target_path=target, body=body, base_hash=base_hash, consumer=consumer)


def test_detect(repo, tmp_path):
    assert Git.detect(repo)
    plain = tmp_path / "plain"
    plain.mkdir()
    assert not Git.detect(plain)


def test_commit_has_only_that_file_and_the_writer_identity(repo):
    (repo / "Projects/other.md").write_text("# Other\nunstaged edit\n", encoding="utf-8")  # must stay out
    (repo / "untracked.md").write_text("u\n", encoding="utf-8")
    v = Vault(repo, git=Git(repo))
    try:
        applied = v.apply(item(base_hash=sha256_hex(b"# Plan\n")), WHEN)
    finally:
        v.close()
    assert applied.ref == git(repo, "rev-parse", "HEAD").strip()
    assert git(repo, "show", "--name-only", "--format=", "HEAD").split() == ["Projects/plan.md"]
    assert git(repo, "log", "-1", "--format=%an <%ae>|%cn <%ce>|%s").strip() == (
        "Memory Gate writer <writer@memory-gate.invalid>|Memory Gate writer <writer@memory-gate.invalid>|"
        "memory-gate: proposal 3 from alice"
    )
    status = git(repo, "status", "--porcelain")
    assert " M Projects/other.md" in status and "?? untracked.md" in status and "plan.md" not in status


def test_new_note_in_a_new_folder_is_committed(repo):
    v = Vault(repo, git=Git(repo))
    try:
        v.apply(item(target="Ideas/new.md"), WHEN)
    finally:
        v.close()
    assert git(repo, "show", "--name-only", "--format=", "HEAD").split() == ["Ideas/new.md"]


def test_hooks_are_not_run(repo):
    marker = repo.parent / "hook-ran"
    hook = repo / ".git/hooks/pre-commit"
    hook.write_text(f"#!/bin/sh\ntouch '{marker}'\nexit 1\n", encoding="utf-8")
    hook.chmod(0o755)
    v = Vault(repo, git=Git(repo))
    try:
        v.apply(item(), WHEN)
    finally:
        v.close()
    assert not marker.exists()


def test_consumer_is_neutralised_in_the_commit_message(repo):
    v = Vault(repo, git=Git(repo))
    try:
        v.apply(item(consumer="bad\nSigned-off-by: someone\x1b[2J"), WHEN)
    finally:
        v.close()
    message = git(repo, "log", "-1", "--format=%B").strip()
    assert "\n" not in message and "\x1b" not in message


def test_uncommitted_target_is_refused(repo):
    (repo / "Projects/plan.md").write_text("# Plan\nhuman edit, not committed\n", encoding="utf-8")
    v = Vault(repo, git=Git(repo))
    try:
        with pytest.raises(Refused) as info:
            v.apply(item(), WHEN)
    finally:
        v.close()
    assert info.value.code == "target_uncommitted"
    assert (repo / "Projects/plan.md").read_text(encoding="utf-8") == "# Plan\nhuman edit, not committed\n"


@pytest.mark.parametrize("stage", ["add", "commit"])
def test_git_failure_restores_the_note_and_unstages_it(repo, monkeypatch, stage):
    head = git(repo, "rev-parse", "HEAD")
    real_run = Git.run

    def failing(self, *args, check=True):
        if args[0] == stage:  # for "commit", the add before it has really staged the note
            raise GitError(f"git {stage} failed with exit code 128")
        return real_run(self, *args, check=check)

    monkeypatch.setattr(Git, "run", failing)
    v = Vault(repo, git=Git(repo))
    try:
        with pytest.raises(Refused) as info:
            v.apply(item(), WHEN)
        assert info.value.code == "git_failed"
        with pytest.raises(Refused):
            v.apply(item(target="Fresh/new.md"), WHEN)
    finally:
        v.close()
    monkeypatch.undo()
    assert (repo / "Projects/plan.md").read_text(encoding="utf-8") == "# Plan\n"
    assert not (repo / "Fresh").exists()
    assert git(repo, "rev-parse", "HEAD") == head
    assert git(repo, "status", "--porcelain") == ""


def test_real_git_failure_with_a_locked_index(repo):
    (repo / ".git/index.lock").write_text("", encoding="utf-8")
    v = Vault(repo, git=Git(repo))
    try:
        with pytest.raises(Refused) as info:
            v.apply(item(), WHEN)
    finally:
        v.close()
    assert info.value.code == "git_failed"
    assert (repo / "Projects/plan.md").read_text(encoding="utf-8") == "# Plan\n"


def test_resume_commits_a_block_written_before_a_crash(repo):
    v = Vault(repo, git=Git(repo))
    try:
        # Crash between the write and the commit: the block is in the file, not committed.
        loc = writer.locate(v.root_fd, "Projects/plan.md")
        new = writer.append_block("# Plan\n", writer.render_block(3, "Added text.", "alice", WHEN))
        writer._close_folders(v._write(loc, b"# Plan\n", new.encode()))
        loc.close()
        applied = v.apply(item(), WHEN)
        assert applied.already
        assert applied.ref == git(repo, "rev-parse", "HEAD").strip()
        # Crash after the commit, before mark_written: the ref is the commit that wrote the note.
        again = v.apply(item(), WHEN)
    finally:
        v.close()
    assert again.already and again.ref == applied.ref
    assert (repo / "Projects/plan.md").read_text(encoding="utf-8").count("<!-- memory-gate:proposal=3 -->") == 1


def test_a_commit_never_starts_git_maintenance(repo, tmp_path):
    """With many loose objects git starts `gc --auto` after a commit, one per commit and side by side. The repository
    here has thousands of them and is set to pack in the foreground as soon as a commit asks: the writer's commits
    must not ask."""
    blobs = tmp_path / "blobs"
    blobs.mkdir()
    names = []
    for i in range(3000):
        (blobs / f"{i}.txt").write_text(f"loose object {i}\n", encoding="utf-8")
        names.append(str(blobs / f"{i}.txt"))
    subprocess.run(["git", "-C", str(repo), "hash-object", "-w", "--stdin-paths"], input="\n".join(names).encode(),
                   capture_output=True, check=True)
    git(repo, "config", "gc.auto", "100")
    git(repo, "config", "gc.autoDetach", "false")
    git(repo, "config", "maintenance.autoDetach", "false")  # the name newer versions of git read
    packs = repo / ".git/objects/pack"
    v = Vault(repo, git=Git(repo))
    try:
        for pid in (3, 4, 5):
            v.apply(item(pid=pid, body=f"Line {pid}."), WHEN)
    finally:
        v.close()
    assert list(packs.glob("*.pack")) == []
    assert git(repo, "status", "--porcelain") == ""
    # The same repository does pack when a commit is made without the writer's settings: the check above means it.
    # How and when git packs after a commit differs between versions (in the foreground, or detached whatever the
    # settings say): wait a little, and where this git does not pack at all say that the check proved nothing.
    git(repo, "commit", "-q", "--allow-empty", "-m", "by hand")
    deadline = time.monotonic() + 20
    while not list(packs.glob("*.pack")) and time.monotonic() < deadline:
        time.sleep(0.2)
    if not list(packs.glob("*.pack")):
        pytest.skip("this version of git does not pack after a commit in this setup: nothing to compare with")


def test_every_git_call_of_the_writer_switches_automatic_maintenance_off(repo, monkeypatch):
    """Whatever the version of git does after a commit, the writer asks for none of it: on every command line."""
    seen = []
    real = subprocess.run

    def record(cmd, *args, **kwargs):
        seen.append(list(cmd))
        return real(cmd, *args, **kwargs)

    monkeypatch.setattr(writer.subprocess, "run", record)
    v = Vault(repo, git=Git(repo))
    try:
        v.apply(item(pid=3, body="Line 3."), WHEN)
    finally:
        v.close()
    calls = [cmd for cmd in seen if cmd and cmd[0] == "git"]
    assert any("commit" in cmd for cmd in calls)
    for cmd in calls:
        settings = [cmd[i + 1] for i, word in enumerate(cmd[:-1]) if word == "-c"]
        assert "gc.auto=0" in settings and "maintenance.auto=false" in settings, cmd[:12]


# ---------------------------------------------- a block found in place after a crash, with other changes around


def _block(pid=3, body="Added text."):
    return writer.render_block(pid, body, "alice", WHEN)


def test_a_recovered_block_is_committed_when_it_is_the_whole_difference(repo):
    """The write happened and its commit did not: the next run commits it, under the proposal's name."""
    path = repo / "Projects/plan.md"
    path.write_text(path.read_text(encoding="utf-8") + "\n" + _block(), encoding="utf-8")
    v = Vault(repo, git=Git(repo))
    try:
        applied = v.apply(item(), WHEN)
    finally:
        v.close()
    assert applied.already and git(repo, "status", "--porcelain") == ""
    assert git(repo, "log", "-1", "--format=%s").strip() == "memory-gate: proposal 3 from alice"
    assert applied.ref == git(repo, "rev-parse", "HEAD").strip()


@pytest.mark.parametrize("edit", ["above", "below", "both"])
def test_a_recovered_block_next_to_someone_elses_uncommitted_edit_is_not_committed(repo, edit):
    """Committing the note would put that edit under the proposal's name: a person commits it, then requeue."""
    path = repo / "Projects/plan.md"
    text = path.read_text(encoding="utf-8")
    if edit in ("above", "both"):
        text = text.replace("# Plan", "# Plan, edited by hand")
    text += "\n" + _block()
    if edit in ("below", "both"):
        text += "\nA line typed after the crash.\n"
    path.write_text(text, encoding="utf-8")
    head = git(repo, "rev-parse", "HEAD")
    v = Vault(repo, git=Git(repo))
    try:
        with pytest.raises(Refused) as info:
            v.apply(item(), WHEN)
        assert v.plan(item()).action == "already_present"  # the dry run reads, it does not commit
    finally:
        v.close()
    assert info.value.code == "target_uncommitted"
    assert git(repo, "rev-parse", "HEAD") == head and path.read_text(encoding="utf-8") == text
    assert git(repo, "diff", "--cached", "--name-only") == ""


def test_a_recovered_new_note_is_committed_only_when_it_is_the_block_alone(repo):
    new = repo / "Ideas/new.md"
    new.parent.mkdir()
    new.write_text(_block(pid=4, body="A new idea."), encoding="utf-8")
    v = Vault(repo, git=Git(repo))
    try:
        assert v.apply(item(target="Ideas/new.md", pid=4, body="A new idea."), WHEN).already
        assert git(repo, "status", "--porcelain") == ""
        other = repo / "Ideas/other.md"
        other.write_text("Typed by hand.\n\n" + _block(pid=5, body="Another idea."), encoding="utf-8")
        with pytest.raises(Refused) as info:
            v.apply(item(target="Ideas/other.md", pid=5, body="Another idea."), WHEN)
    finally:
        v.close()
    assert info.value.code == "target_uncommitted" and "Ideas/other.md" in git(repo, "status", "--porcelain")
