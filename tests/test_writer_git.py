"""Writer and git, without a database: one commit per write with only that file, restore on failure."""

from __future__ import annotations

import shutil
import subprocess
import time
import unicodedata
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


# The hooks git can run for the commands of one writer commit. A `pre-commit` hook proves nothing here: it belongs
# to `git commit`, and `commit-tree` never runs it. These two belong to the plumbing itself: `reference-transaction`
# runs when `update-ref` moves the branch, `post-index-change` when `read-tree` or `update-index` writes an index.
PLUMBING_HOOKS = ["reference-transaction", "post-index-change"]


def install_hooks(repo: Path) -> dict[str, Path]:
    """Each hook leaves a file behind when it runs, and fails: a hook that ran is seen, and felt."""
    ran = {}
    for name in PLUMBING_HOOKS:
        ran[name] = repo.parent / f"hook-ran-{name}"
        hook = repo / ".git/hooks" / name
        hook.write_text(f"#!/bin/sh\ntouch '{ran[name]}'\nexit 1\n", encoding="utf-8")
        hook.chmod(0o755)
    return ran


def test_hooks_are_not_run(repo, monkeypatch):
    ran = install_hooks(repo)
    seen = []
    real = subprocess.run

    def record(cmd, *args, **kwargs):
        seen.append(list(cmd))
        return real(cmd, *args, **kwargs)

    monkeypatch.setattr(writer.subprocess, "run", record)
    v = Vault(repo, git=Git(repo))
    try:
        applied = v.apply(item(), WHEN)
        v.apply(item(target="Ideas/new.md", pid=4), WHEN)
    finally:
        v.close()
    monkeypatch.undo()
    # Looked at before this test runs a git command of its own: `git status` writes the index, and its hook runs.
    assert not any(marker.exists() for marker in ran.values()), [n for n, m in ran.items() if m.exists()]
    for name in PLUMBING_HOOKS:
        (repo / ".git/hooks" / name).unlink()
    assert applied.ref == git(repo, "rev-parse", "HEAD~1").strip() and git(repo, "status", "--porcelain") == ""
    # Why they did not run: every command line of the writer points git at a hooks folder that holds none.
    calls = [cmd for cmd in seen if cmd and cmd[0] == "git"]
    assert {"update-ref", "update-index", "read-tree", "commit-tree"} <= {word for cmd in calls for word in cmd}
    for cmd in calls:
        settings = [cmd[i + 1] for i, word in enumerate(cmd[:-1]) if word == "-c"]
        assert "core.hooksPath=/dev/null" in settings, cmd[:12]


def test_the_hooks_of_that_test_do_run_for_the_same_commands_without_the_writers_setting(repo):
    """What makes the test above mean something: the same two commands, run by hand, do start these hooks. Where
    this version of git does not know one of them, the test above proved nothing about it, and this one says so."""
    ran = install_hooks(repo)
    head = git(repo, "rev-parse", "HEAD").strip()
    subprocess.run(["git", "-C", str(repo), "update-ref", "refs/heads/probe", head], capture_output=True, check=False)
    subprocess.run(["git", "-C", str(repo), "update-index", "--refresh"], capture_output=True, check=False)
    subprocess.run(["git", "-C", str(repo), "read-tree", head], capture_output=True, check=False)
    missing = [name for name, marker in ran.items() if not marker.exists()]
    if missing:
        pytest.skip(f"this version of git did not run {', '.join(missing)}: nothing to compare with")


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


# The commands of one commit, in the order Git.commit runs them. The real index is touched by none of them.
STAGES = ["hash-object", "read-tree", "update-index", "write-tree", "commit-tree", "update-ref"]


@pytest.mark.parametrize("stage", STAGES)
def test_git_failure_restores_the_note_and_stages_nothing(repo, monkeypatch, stage):
    head = git(repo, "rev-parse", "HEAD")
    real_run = Git.run

    def failing(self, *args, **kwargs):
        # hash-object is also what compares the note with the last commit before anything is written (without
        # -w, see the tests of skip-worktree below): here it is the one of the commit that fails, which stores.
        if args[0] == stage and (stage != "hash-object" or "-w" in args):
            raise GitError(f"git {stage} failed with exit code 128")
        return real_run(self, *args, **kwargs)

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


def test_real_git_failure_with_a_locked_branch(repo):
    """The branch cannot be moved (another git command holds it): nothing is committed and the note is put back."""
    head = git(repo, "rev-parse", "HEAD")
    (repo / ".git/refs/heads/main.lock").write_text("", encoding="utf-8")
    v = Vault(repo, git=Git(repo))
    try:
        with pytest.raises(Refused) as info:
            v.apply(item(), WHEN)
    finally:
        v.close()
    (repo / ".git/refs/heads/main.lock").unlink()
    assert info.value.code == "git_failed"
    assert (repo / "Projects/plan.md").read_text(encoding="utf-8") == "# Plan\n"
    assert git(repo, "rev-parse", "HEAD") == head and git(repo, "status", "--porcelain") == ""


def test_a_locked_index_does_not_undo_a_commit_that_was_made(repo, monkeypatch, caplog):
    """The commit is built without the work tree's index, which is only brought in step at the end. When that
    last step fails the commit exists all the same: the item is written, the note keeps its block, and the log
    says what to do."""
    monkeypatch.setattr(writer, "INDEX_RETRY_SECONDS", 0.01)
    (repo / ".git/index.lock").write_text("", encoding="utf-8")
    v = Vault(repo, git=Git(repo))
    try:
        with caplog.at_level("WARNING", logger="memory_gate.writer"):
            applied = v.apply(item(), WHEN)
    finally:
        v.close()
    (repo / ".git/index.lock").unlink()
    assert applied.ref == git(repo, "rev-parse", "HEAD").strip() and not applied.already
    written = (repo / "Projects/plan.md").read_bytes()
    assert written.endswith(b"<!-- /memory-gate:proposal=3 -->\n")
    assert git(repo, "show", "HEAD:Projects/plan.md").encode() == written
    assert "index" in caplog.text and "git reset" in caplog.text and "plan.md" not in caplog.text
    git(repo, "reset", "-q", "--", "Projects/plan.md")  # what the log line asks for
    assert git(repo, "status", "--porcelain") == ""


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
    assert any("commit-tree" in cmd for cmd in calls)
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


# ------------------------------------------------- a note that differs from the last commit by not being there


@pytest.mark.parametrize("gone", ["file", "folder", "git rm --cached"])
def test_a_tracked_note_missing_from_the_work_tree_is_not_recreated(repo, gone):
    """The note is in the last commit and not in the folder (deleted, or its folder moved away): a block written
    there would be committed as "every line of the note deleted, the block added"."""
    if gone == "file":
        (repo / "Projects/plan.md").unlink()
    elif gone == "folder":
        shutil.rmtree(repo / "Projects")
    else:
        git(repo, "rm", "-q", "--cached", "Projects/plan.md")
        (repo / "Projects/plan.md").unlink()
    head, status = git(repo, "rev-parse", "HEAD"), git(repo, "status", "--porcelain")
    v = Vault(repo, git=Git(repo))
    try:
        with pytest.raises(Refused) as info:
            v.apply(item(), WHEN)
        assert v.plan(item()).reason.startswith("target_uncommitted:")
    finally:
        v.close()
    assert info.value.code == "target_uncommitted"
    assert not (repo / "Projects/plan.md").exists() and (gone != "folder" or not (repo / "Projects").exists())
    assert git(repo, "rev-parse", "HEAD") == head and git(repo, "status", "--porcelain") == status
    assert git(repo, "show", "HEAD:Projects/plan.md") == "# Plan\n"


def test_a_path_in_neither_the_commit_nor_the_folder_is_still_a_new_note(repo):
    v = Vault(repo, git=Git(repo))
    try:
        assert v.plan(item(target="Projects/brand-new.md")).action == "write"
        applied = v.apply(item(target="Projects/brand-new.md"), WHEN)
    finally:
        v.close()
    assert git(repo, "show", "--name-status", "--format=", applied.ref).split() == ["A", "Projects/brand-new.md"]


# --------------------------------------------------------------- the commit is the bytes written, on the parent seen


def after_the_write(monkeypatch, action) -> list[bool]:
    """Run `action` once, between the writer's rename of the note and its commit."""
    real, done = Vault._write, []

    def write(self, loc, old, new):
        created = real(self, loc, old, new)
        if not done:
            done.append(True)
            action()
        return created

    monkeypatch.setattr(Vault, "_write", write)
    return done


def test_the_commit_holds_the_bytes_written_not_what_an_editor_saved_meanwhile(repo, monkeypatch):
    """An editor saves the note between the writer's rename and the commit. A commit that reads the work tree
    would put the editor's text, which nobody approved, under the proposal's name."""
    path = repo / "Projects/plan.md"
    expected = writer.append_block("# Plan\n", writer.render_block(3, "Added text.", "alice", WHEN)).encode()
    done = after_the_write(monkeypatch, lambda: path.write_bytes(path.read_bytes() + b"Typed in the editor.\n"))
    v = Vault(repo, git=Git(repo))
    try:
        applied = v.apply(item(), WHEN)
    finally:
        v.close()
    assert done and applied.ref == git(repo, "rev-parse", "HEAD").strip()
    assert git(repo, "show", "HEAD:Projects/plan.md").encode() == expected
    assert "Typed in the editor." not in git(repo, "show", "HEAD")
    # The editor's change is still there, as what it is: a change that is not committed.
    assert path.read_bytes() == expected + b"Typed in the editor.\n"
    assert git(repo, "status", "--porcelain") == " M Projects/plan.md\n"


def test_head_moved_between_the_checks_and_the_commit_fails_and_restores(repo, monkeypatch):
    """Another git operation commits while the writer is at work: the writer's commit was built on the commit it
    saw, so it is not made at all, and the note is put back."""
    def someone_commits():
        git(repo, "commit", "-q", "--allow-empty", "-m", "by someone else")

    done = after_the_write(monkeypatch, someone_commits)
    v = Vault(repo, git=Git(repo))
    try:
        with pytest.raises(Refused) as info:
            v.apply(item(), WHEN)
    finally:
        v.close()
    assert done and info.value.code == "git_failed"
    assert git(repo, "log", "--format=%s") == "by someone else\ninitial\n"
    assert (repo / "Projects/plan.md").read_text(encoding="utf-8") == "# Plan\n"
    assert git(repo, "status", "--porcelain") == ""


def test_the_first_commit_of_a_repository(tmp_path):
    root = tmp_path / "vault"
    root.mkdir()
    git(root, "init", "-q", "-b", "main")
    v = Vault(root, git=Git(root))
    try:
        applied = v.apply(item(target="Ideas/new.md"), WHEN)
        second = v.apply(item(target="Ideas/new.md", pid=4, body="More."), WHEN)
    finally:
        v.close()
    assert git(root, "rev-list", "--parents", "HEAD").split("\n")[:2] == [f"{second.ref} {applied.ref}", applied.ref]
    assert git(root, "ls-tree", "-r", "--name-only", "HEAD").split() == ["Ideas/new.md"]
    assert git(root, "symbolic-ref", "HEAD").strip() == "refs/heads/main" and git(root, "status", "--porcelain") == ""
    assert git(root, "show", "HEAD:Ideas/new.md").encode() == (root / "Ideas/new.md").read_bytes()


def test_a_vault_in_a_subfolder_of_the_repository(tmp_path):
    """Commands run in the vault folder; the paths inside a commit are those of the repository."""
    top = tmp_path / "repo"
    root = top / "notes"
    (root / "Projects").mkdir(parents=True)
    (root / "Projects/plan.md").write_text("# Plan\n", encoding="utf-8")
    (top / "README.txt").write_text("outside the vault\n", encoding="utf-8")
    git(top, "init", "-q", "-b", "main")
    git(top, "add", "-A")
    git(top, "commit", "-q", "-m", "initial")
    (top / "README.txt").write_text("outside the vault, edited\n", encoding="utf-8")
    v = Vault(root, git=Git(root))
    try:
        first = v.apply(item(), WHEN)
        v.apply(item(target="Ideas/new.md", pid=4), WHEN)
    finally:
        v.close()
    assert git(top, "show", "--name-only", "--format=", first.ref).split() == ["notes/Projects/plan.md"]
    assert git(top, "show", "--name-only", "--format=", "HEAD").split() == ["notes/Ideas/new.md"]
    assert git(top, "ls-tree", "-r", "--name-only", "HEAD").split() == [
        "README.txt", "notes/Ideas/new.md", "notes/Projects/plan.md"]
    assert git(top, "show", "HEAD:README.txt") == "outside the vault\n"
    assert git(top, "status", "--porcelain") == " M README.txt\n"


def test_the_clean_filters_of_the_path_apply_as_git_add_would_apply_them(tmp_path):
    """A repository that stores its notes with LF line ends (`text` in .gitattributes): the blob is what `git add`
    would have stored for these bytes, so the note does not show as changed afterwards. The attribute is set for
    the path inside the repository, which is not the path inside the vault."""
    top = tmp_path / "repo"
    root = top / "notes"
    (root / "Projects").mkdir(parents=True)
    (top / ".gitattributes").write_text("notes/Projects/*.md text\n", encoding="utf-8")
    (root / "Projects/plan.md").write_bytes(b"# Plan\r\n")
    git(top, "init", "-q", "-b", "main")
    git(top, "add", "-A")
    git(top, "commit", "-q", "-m", "initial")
    v = Vault(root, git=Git(root))
    try:
        v.apply(item(body="One line.\r\nAnother."), WHEN)
    finally:
        v.close()
    assert b"One line.\r\nAnother." in (root / "Projects/plan.md").read_bytes()
    blob = subprocess.run(["git", "-C", str(top), "cat-file", "blob", "HEAD:notes/Projects/plan.md"],
                          capture_output=True, check=True).stdout
    assert b"\r" not in blob and b"One line.\nAnother.\n" in blob
    assert git(top, "status", "--porcelain") == ""


def test_an_executable_note_keeps_its_mode_in_the_commit(repo):
    (repo / "Projects/plan.md").chmod(0o755)
    git(repo, "update-index", "--chmod=+x", "Projects/plan.md")
    git(repo, "commit", "-q", "-m", "executable")
    v = Vault(repo, git=Git(repo))
    try:
        v.apply(item(), WHEN)
        v.apply(item(target="Projects/fresh.md", pid=4), WHEN)
    finally:
        v.close()
    listed = [line.split() for line in git(repo, "ls-tree", "-r", "HEAD").splitlines()]  # mode, type, id, path
    assert {path: mode for mode, _, _, path in listed} == {
        "Projects/plan.md": "100755", "Projects/other.md": "100644", "Projects/fresh.md": "100644"}
    assert git(repo, "status", "--porcelain") == ""


ODD_NAMES = ["a,b.md", "-rf.md", ":(glob)*.md", "two  spaces.md", "100644,x.md", "Citt\u00e0.md",
             unicodedata.normalize("NFD", "Perch\u00e9.md"), "--path=x.md", "!important.md", "#tag.md"]


def test_names_that_look_like_options_or_patterns_are_committed_as_names(repo):
    """The path reaches git inside arguments (`--path=`, `--cacheinfo mode,id,path`) and after `--`: a comma, a
    leading dash or pathspec magic in a name must stay part of the name. Existing notes and new ones."""
    for name in ODD_NAMES:
        (repo / "Projects" / name).write_text("# Note\n", encoding="utf-8")
    git(repo, "add", "-A")
    git(repo, "commit", "-q", "-m", "odd names")
    listed = git(repo, "-c", "core.quotePath=false", "ls-tree", "-r", "--name-only", "-z", "HEAD")
    v = Vault(repo, git=Git(repo))
    try:
        for pid, name in enumerate(ODD_NAMES, start=10):
            target = "Projects/" + unicodedata.normalize("NFC", name)
            applied = v.apply(item(target=target, pid=pid), WHEN)
            assert git(repo, "rev-parse", "HEAD").strip() == applied.ref, name
            assert git(repo, "status", "--porcelain") == "", name
            new = v.apply(item(target="New/" + unicodedata.normalize("NFC", name), pid=pid + 100), WHEN)
            assert len(git(repo, "show", "--name-only", "--format=", "-z", new.ref).split("\0")) == 2, name
    finally:
        v.close()
    # Every commit changed one path that was already there, or added one under New/: no second spelling of a name.
    after = git(repo, "-c", "core.quotePath=false", "ls-tree", "-r", "--name-only", "-z", "HEAD").split("\0")
    assert [p for p in after if not p.startswith("New/")] == listed.split("\0")
    assert len([p for p in after if p.startswith("New/")]) == len(ODD_NAMES)
    assert git(repo, "status", "--porcelain") == ""


def test_an_update_of_the_branch_that_reports_a_failure_after_moving_it_is_a_commit(repo, monkeypatch):
    """git is killed, or times out, right after it moved the branch: the commit exists. Putting the old text back
    then would leave the note behind its own commit."""
    real_run = Git.run
    fired: list[str] = []

    def moved_then_failed(self, *args, **kwargs):
        done = real_run(self, *args, **kwargs)
        if args[0] == "update-ref":
            fired.append(git(repo, "rev-parse", "HEAD").strip())  # the branch as git left it before "failing"
            raise subprocess.TimeoutExpired("git update-ref", 120)
        return done

    head = git(repo, "rev-parse", "HEAD").strip()
    monkeypatch.setattr(Git, "run", moved_then_failed)
    v = Vault(repo, git=Git(repo))
    try:
        applied = v.apply(item(), WHEN)
    finally:
        v.close()
    monkeypatch.undo()
    # The failure was injected, once, and after the branch had moved: without this the test passes on a writer
    # that never calls update-ref at all.
    assert len(fired) == 1 and fired[0] != head and fired == [applied.ref]
    assert applied.ref == git(repo, "rev-parse", "HEAD").strip()
    assert git(repo, "show", "HEAD:Projects/plan.md").encode() == (repo / "Projects/plan.md").read_bytes()
    assert git(repo, "status", "--porcelain") == ""


def test_a_new_note_at_a_path_git_ignores_is_not_committed(repo):
    """`git add` refused such a path, and the note went back to not existing; a commit built without `git add`
    must not put into the history a folder its owner keeps out of it."""
    (repo / ".gitignore").write_text("Private/\n", encoding="utf-8")
    git(repo, "add", ".gitignore")
    git(repo, "commit", "-q", "-m", "ignore")
    head = git(repo, "rev-parse", "HEAD")
    v = Vault(repo, git=Git(repo))
    try:
        with pytest.raises(Refused) as info:
            v.apply(item(target="Private/diary.md"), WHEN)
    finally:
        v.close()
    assert info.value.code == "git_failed" and not (repo / "Private").exists()
    assert git(repo, "rev-parse", "HEAD") == head and git(repo, "status", "--porcelain") == ""


# --------------------------------------------------------------------------- recovery: what is committed, and when


def test_recovery_commits_the_bytes_it_verified_not_what_is_on_disk_a_moment_later(repo):
    path = repo / "Projects/plan.md"
    verified = ("# Plan\n\n" + _block()).encode()
    path.write_bytes(verified)

    def claim_asked() -> bool:  # the last thing before the commit: an editor saves right then
        path.write_bytes(verified + b"Typed after the check.\n")
        return True

    v = Vault(repo, git=Git(repo))
    try:
        applied = v.apply(item(), WHEN, claim_asked)
    finally:
        v.close()
    assert applied.already and applied.ref == git(repo, "rev-parse", "HEAD").strip()
    assert git(repo, "show", "HEAD:Projects/plan.md").encode() == verified
    assert git(repo, "status", "--porcelain") == " M Projects/plan.md\n"


def test_recovery_does_not_commit_once_the_claim_is_lost(repo):
    """The block is in the note and not committed, and the claim was released meanwhile: the item is no longer
    this writer's, so nothing is committed under its name."""
    path = repo / "Projects/plan.md"
    path.write_text("# Plan\n\n" + _block(), encoding="utf-8")
    head = git(repo, "rev-parse", "HEAD")
    v = Vault(repo, git=Git(repo))
    try:
        with pytest.raises(writer._Lost):
            v.apply(item(), WHEN, lambda: False)
    finally:
        v.close()
    assert git(repo, "rev-parse", "HEAD") == head
    assert git(repo, "status", "--porcelain") == " M Projects/plan.md\n"


# ------------------------------------------------------ a path git knows under another spelling (letter case)
#
# The commit is built with plumbing commands, and those compare paths byte for byte. A file system that folds
# letter case (APFS and HFS+ as macOS formats them, NTFS, exFAT) does not: there `note.md` in the last commit and
# `Note.md` in the folder are one file. A block written to `Note.md` was then committed as a second path next to
# the old one, and the note's own uncommitted edit went into the proposal's commit with it.


def folds_case(folder: Path) -> bool:
    """Whether the file system under `folder` opens a file under another letter case of its name."""
    probe = folder / "mg-case-probe"
    probe.write_text("x", encoding="utf-8")
    try:
        return (folder / "MG-CASE-PROBE").exists()
    finally:
        probe.unlink()


def rename(old: Path, new: Path) -> None:
    """A rename that changes letter case only, in two steps: in one step some systems call it no change."""
    between = old.with_name(old.name + ".mg-renaming")
    old.rename(between)
    between.rename(new)


@pytest.fixture
def folding(repo):
    """The repository of `repo` as git sets it up on a file system that folds letter case: core.ignorecase on.
    On such a file system `git init` has switched it on already. On one that keeps `Note.md` and `note.md` apart
    it is switched on here, which is the state of a vault copied there from a Mac together with its .git folder:
    git then takes the two spellings for one path exactly as it does on the Mac, so the tests below mean the same
    thing on both."""
    git(repo, "config", "core.ignorecase", "true")
    return repo


def tree(repo: Path) -> list[str]:
    return [p for p in git(repo, "-c", "core.quotePath=false", "ls-tree", "-r", "--name-only", "-z", "HEAD").split("\0")
            if p]


def refused_and_untouched(repo: Path, targets: list[str]) -> None:
    head, before = git(repo, "rev-parse", "HEAD"), tree(repo)
    files = {p: p.read_bytes() for p in sorted(repo.rglob("*.md"))}
    v = Vault(repo, git=Git(repo))
    try:
        for target in targets:
            with pytest.raises(Refused) as info:
                v.apply(item(target=target), WHEN)
            assert info.value.code == "target_uncommitted", target
            assert v.plan(item(target=target)).reason.startswith("target_uncommitted:"), target
    finally:
        v.close()
    assert git(repo, "rev-parse", "HEAD") == head and tree(repo) == before
    assert {p: p.read_bytes() for p in sorted(repo.rglob("*.md"))} == files


def test_a_note_renamed_in_letter_case_outside_git_is_not_committed_as_a_second_path(folding):
    rename(folding / "Projects/plan.md", folding / "Projects/Plan.md")
    refused_and_untouched(folding, ["Projects/Plan.md"])
    assert tree(folding) == ["Projects/other.md", "Projects/plan.md"]


def test_a_folder_renamed_in_letter_case_outside_git_is_not_committed_as_a_second_folder(folding):
    """The existing note below the renamed folder, and a new one: both would have opened a second folder in the
    commit, `projects/` next to `Projects/`."""
    rename(folding / "Projects", folding / "projects")
    refused_and_untouched(folding, ["projects/plan.md", "projects/brand-new.md", "projects/Deeper/brand-new.md"])
    assert not (folding / "projects/brand-new.md").exists() and not (folding / "projects/Deeper").exists()


def test_an_uncommitted_edit_of_a_note_renamed_in_letter_case_is_not_committed_with_the_block(folding):
    """git answers "nothing changed" when asked about `Plan.md`: for git the edit belongs to `plan.md`."""
    rename(folding / "Projects/plan.md", folding / "Projects/Plan.md")
    (folding / "Projects/Plan.md").write_text("# Plan\nA person's edit, not committed.\n", encoding="utf-8")
    refused_and_untouched(folding, ["Projects/Plan.md"])
    assert "A person's edit" not in git(folding, "show", "HEAD")
    assert (folding / "Projects/Plan.md").read_text(encoding="utf-8") == "# Plan\nA person's edit, not committed.\n"


def test_a_tracked_note_missing_from_the_folder_is_not_recreated_under_another_letter_case(folding):
    """In the commit as `plan.md`, deleted from the folder, proposed as `Plan.md`: where letter case is folded the
    commit would hold two paths that are one file on the next checkout."""
    (folding / "Projects/plan.md").unlink()
    refused_and_untouched(folding, ["Projects/Plan.md"])
    assert not (folding / "Projects/Plan.md").exists()


@pytest.mark.parametrize("held_by", ["the last commit", "the index only"])
def test_the_commit_itself_refuses_a_path_git_holds_under_another_spelling(folding, held_by):
    """Git.commit is also called from recovery, and time passes between the check and the commit: the commit makes
    the comparison again, on the tree it is about to build and on the work tree's index, and makes no commit."""
    if held_by == "the index only":
        (folding / "Projects/draft.md").write_text("# Draft\n", encoding="utf-8")
        git(folding, "add", "Projects/draft.md")
    name = "Plan.md" if held_by == "the last commit" else "Draft.md"
    head, status = git(folding, "rev-parse", "HEAD"), git(folding, "status", "--porcelain")
    g = Git(folding)
    with pytest.raises(GitError):
        g.commit(f"Projects/{name}", b"# Plan\n\nblock\n", "memory-gate: proposal 3 from alice", head.strip(),
                 branch=g.branch())
    with pytest.raises(GitError):
        g.commit(f"projects/{name.lower()}", b"# Plan\n\nblock\n", "memory-gate: proposal 3 from alice", head.strip(),
                 branch=g.branch())
    assert git(folding, "rev-parse", "HEAD") == head and git(folding, "status", "--porcelain") == status
    assert tree(folding) == ["Projects/other.md", "Projects/plan.md"]


def test_a_vault_below_a_repository_folder_renamed_in_letter_case(tmp_path):
    """The folders above the vault are part of every path in the commit: `Notes/` in the folder, `notes/` in git."""
    top = tmp_path / "repo"
    (top / "notes/Projects").mkdir(parents=True)
    (top / "notes/Projects/plan.md").write_text("# Plan\n", encoding="utf-8")
    git(top, "init", "-q", "-b", "main")
    git(top, "config", "core.ignorecase", "true")
    git(top, "add", "-A")
    git(top, "commit", "-q", "-m", "initial")
    rename(top / "notes", top / "Notes")
    head = git(top, "rev-parse", "HEAD")
    v = Vault(top / "Notes", git=Git(top / "Notes"))
    try:
        for target in ("Projects/plan.md", "Ideas/new.md"):
            with pytest.raises(Refused) as info:
                v.apply(item(target=target), WHEN)
            assert info.value.code == "target_uncommitted", target
    finally:
        v.close()
    assert git(top, "rev-parse", "HEAD") == head and tree(top) == ["notes/Projects/plan.md"]
    assert not (top / "Notes/Ideas").exists()


def test_the_same_spelling_and_a_composed_or_decomposed_form_of_it_are_not_another_spelling(folding):
    """What is refused is another letter case, never the name itself: not the note as git has it, not a new note
    next to it, and not a name whose accents are stored decomposed in the folder and composed by git (macOS)."""
    decomposed = unicodedata.normalize("NFD", "Caffè.md")
    (folding / "Projects" / decomposed).write_text("# Note\n", encoding="utf-8")
    git(folding, "add", "-A")
    git(folding, "commit", "-q", "-m", "accent")
    before = tree(folding)
    g = Git(folding)
    assert not g.spelled_otherwise("Projects/plan.md") and not g.spelled_otherwise("Projects/planning.md")
    assert not g.spelled_otherwise("Ideas/plan.md") and not g.spelled_otherwise(f"Projects/{decomposed}")
    assert not g.spelled_otherwise("Projects/Caffè.md") and g.spelled_otherwise("Projects/CAFFÈ.md")
    v = Vault(folding, git=Git(folding))
    try:
        v.apply(item(target="Projects/Caffè.md"), WHEN)
        v.apply(item(target="Projects/plan.md", pid=4), WHEN)
    finally:
        v.close()
    assert tree(folding) == before and git(folding, "status", "--porcelain") == ""


def test_where_letter_case_is_kept_apart_two_spellings_are_two_notes(repo):
    """A file system that keeps `plan.md` and `Plan.md` apart, and a git that was told so (core.ignorecase off, as
    `git init` leaves it there): they are two notes, and each is written and committed as itself."""
    if folds_case(repo):
        pytest.skip("this file system folds letter case: `plan.md` and `Plan.md` cannot both exist here")
    (repo / "Projects/Plan.md").write_text("# Another plan\n", encoding="utf-8")
    git(repo, "add", "-A")
    git(repo, "commit", "-q", "-m", "second spelling")
    v = Vault(repo, git=Git(repo))
    try:
        first = v.apply(item(target="Projects/Plan.md"), WHEN)
        v.apply(item(target="Projects/plan.md", pid=4), WHEN)
        v.apply(item(target="projects/plan.md", pid=5), WHEN)  # a new folder, next to Projects/
    finally:
        v.close()
    assert git(repo, "show", "--name-only", "--format=", first.ref).split() == ["Projects/Plan.md"]
    assert tree(repo) == ["Projects/Plan.md", "Projects/other.md", "Projects/plan.md", "projects/plan.md"]
    assert git(repo, "status", "--porcelain") == ""


def test_one_file_under_two_spellings_is_found_even_when_git_was_told_that_case_matters(repo):
    """core.ignorecase off on a file system that folds (a vault copied from Linux with its .git folder): the file
    system is asked too. A name git tracks that opens the very file the target opens is another spelling of it."""
    if not folds_case(repo):
        pytest.skip("this file system keeps `plan.md` and `Plan.md` apart: no name opens another name's file")
    git(repo, "config", "core.ignorecase", "false")
    rename(repo / "Projects/plan.md", repo / "Projects/Plan.md")
    assert Git(repo).spelled_otherwise("Projects/Plan.md") and not Git(repo).spelled_otherwise("Projects/other.md")
    refused_and_untouched(repo, ["Projects/Plan.md"])


# ------------------------------------------------------- the claim is asked once more right before the branch moves


def answers(*given: bool):
    """A claim that answers the writer's questions in this order, and says how often it was asked."""
    left, asked = list(given), []

    def still_claimed() -> bool:
        asked.append(len(asked))
        return left.pop(0)

    return still_claimed, asked


@pytest.mark.parametrize("target", ["Projects/plan.md", "Fresh/deep/new.md"])
def test_a_claim_lost_between_the_write_and_the_commit_takes_the_note_back(repo, target):
    """The claim is the writer's own before the write and released while the commit is being built: nothing is
    committed under the item's name, and the vault is as it was before."""
    head = git(repo, "rev-parse", "HEAD")
    still_claimed, asked = answers(True, False)
    v = Vault(repo, git=Git(repo))
    try:
        with pytest.raises(writer._Lost):
            v.apply(item(target=target), WHEN, still_claimed)
    finally:
        v.close()
    assert len(asked) == 2  # before the write, and right before the branch would have moved
    assert git(repo, "rev-parse", "HEAD") == head and git(repo, "status", "--porcelain") == ""
    assert (repo / "Projects/plan.md").read_text(encoding="utf-8") == "# Plan\n" and not (repo / "Fresh").exists()


def test_recovery_does_not_commit_when_the_claim_is_lost_right_before_the_branch_moves(repo):
    """A block found in place and not committed: the claim is still the writer's when recovery asks, and gone when
    the commit is about to be made. No commit; the note is not this run's to take back (it did not write it)."""
    path = repo / "Projects/plan.md"
    path.write_text("# Plan\n\n" + _block(), encoding="utf-8")
    head = git(repo, "rev-parse", "HEAD")
    still_claimed, asked = answers(True, False)
    v = Vault(repo, git=Git(repo))
    try:
        with pytest.raises(writer._Lost):
            v.apply(item(), WHEN, still_claimed)
    finally:
        v.close()
    assert len(asked) == 2 and git(repo, "rev-parse", "HEAD") == head
    assert path.read_text(encoding="utf-8") == "# Plan\n\n" + _block()
    assert git(repo, "status", "--porcelain") == " M Projects/plan.md\n"


def test_a_database_that_fails_at_the_last_question_about_the_claim_leaves_no_commit_and_no_block(repo):
    """Whether the claim is still the writer's cannot be asked (the connection is gone): the commit is not made,
    and the note goes back, because an item nobody can vouch for must not stay written."""
    import psycopg2

    head, calls = git(repo, "rev-parse", "HEAD"), []

    def still_claimed() -> bool:
        calls.append(1)
        if len(calls) > 1:
            raise psycopg2.OperationalError("connection lost")
        return True

    v = Vault(repo, git=Git(repo))
    try:
        with pytest.raises(psycopg2.OperationalError):
            v.apply(item(), WHEN, still_claimed)
    finally:
        v.close()
    assert git(repo, "rev-parse", "HEAD") == head and git(repo, "status", "--porcelain") == ""
    assert (repo / "Projects/plan.md").read_text(encoding="utf-8") == "# Plan\n"


# ----------------------------------------------- a run that stopped after its commit and before the index was put right


class Killed(BaseException):
    """Stands for a process that dies: nothing in the writer catches it."""


def killed_at_the_index_step(monkeypatch) -> list[int]:
    """The next commit stops between `update-ref` and the update of the index, once."""
    real, done = Git._index_in_step, []

    def die_once(self, mode, blob, path):
        if not done:
            done.append(1)
            raise Killed()
        return real(self, mode, blob, path)

    monkeypatch.setattr(Git, "_index_in_step", die_once)
    return done


@pytest.mark.parametrize("target, status", [("Projects/plan.md", "MM Projects/plan.md\n"),
                                            ("Ideas/new.md", "D  Ideas/new.md\n?? Ideas/\n")])
def test_a_run_killed_between_the_commit_and_the_index_is_recorded_as_written(repo, monkeypatch, target, status):
    """The branch has moved, the index has not. The next run used to compare the note with HEAD, find no
    difference to commit and record a written and committed proposal as failed (target_uncommitted). It now finds
    the block committed, puts the index entry of that note right, and answers with the commit. No `git reset`."""
    done = killed_at_the_index_step(monkeypatch)
    v = Vault(repo, git=Git(repo))
    try:
        with pytest.raises(Killed):
            v.apply(item(target=target), WHEN)
        head = git(repo, "rev-parse", "HEAD").strip()
        assert done and git(repo, "status", "--porcelain") == status  # the index still holds the note as it was
        assert git(repo, "log", "-1", "--format=%s").strip() == "memory-gate: proposal 3 from alice"
        assert v.plan(item(target=target)).action == "already_present"
        again = v.apply(item(target=target), WHEN)
    finally:
        v.close()
    assert again.already and again.ref == head == git(repo, "rev-parse", "HEAD").strip()
    assert git(repo, "status", "--porcelain") == ""
    assert git(repo, "show", f"HEAD:{target}").encode() == (repo / target).read_bytes()


def test_an_index_that_could_not_be_updated_is_put_right_by_the_run_that_finds_the_block(repo, monkeypatch):
    """The other way into the same state: the update of the index gave up (another git command held it), and the
    outcome could not be recorded afterwards. The claim is still open, and the next run converges by itself."""
    monkeypatch.setattr(writer, "INDEX_RETRY_SECONDS", 0.01)
    (repo / ".git/index.lock").write_text("", encoding="utf-8")
    v = Vault(repo, git=Git(repo))
    try:
        first = v.apply(item(), WHEN)
        (repo / ".git/index.lock").unlink()
        assert git(repo, "status", "--porcelain") == "MM Projects/plan.md\n"
        again = v.apply(item(), WHEN)
    finally:
        v.close()
    assert again.already and again.ref == first.ref == git(repo, "rev-parse", "HEAD").strip()
    assert git(repo, "status", "--porcelain") == ""


def test_a_change_a_person_staged_for_a_committed_note_is_not_taken_for_the_writers_own_index_entry(repo):
    """The same picture for `git status` (the index differs from HEAD, the file does not), another cause: a person
    staged a version of the note and then put the file back. What the index holds is not what the commit before
    the block's held, so it is theirs: left as it is, and the item waits for a person (target_uncommitted)."""
    path = repo / "Projects/plan.md"
    v = Vault(repo, git=Git(repo))
    try:
        v.apply(item(), WHEN)
        committed = path.read_bytes()
        path.write_bytes(committed + b"Staged by a person.\n")
        git(repo, "add", "Projects/plan.md")
        path.write_bytes(committed)
        staged = git(repo, "diff", "--cached")
        with pytest.raises(Refused) as info:
            v.apply(item(), WHEN)
    finally:
        v.close()
    assert info.value.code == "target_uncommitted"
    assert "Staged by a person." in staged and git(repo, "diff", "--cached") == staged


@pytest.mark.parametrize("moved", [True, False], ids=["the branch had moved", "the branch had not moved"])
def test_a_git_that_cannot_say_whether_the_branch_moved_leaves_the_note_and_the_next_run_finishes(repo, monkeypatch,
                                                                                               moved):
    """`update-ref` fails, and so does the look at the branch that follows. Whether the commit exists is then not
    known: the note must not be put back (it may be committed), and the next run must end with one commit that
    holds the block, whichever of the two happened."""
    real_run = Git.run
    state = {"update_ref_failed": False, "look_failed": False}

    def run(self, *args, **kwargs):
        if args[0] == "update-ref" and not state["update_ref_failed"]:
            state["update_ref_failed"] = True
            if moved:
                real_run(self, *args, **kwargs)
            raise subprocess.TimeoutExpired("git update-ref", 120)
        if args[0] == "rev-parse" and state["update_ref_failed"] and not state["look_failed"]:
            state["look_failed"] = True
            raise subprocess.TimeoutExpired("git rev-parse", 120)
        return real_run(self, *args, **kwargs)

    start = git(repo, "rev-parse", "HEAD").strip()
    monkeypatch.setattr(Git, "run", run)
    v = Vault(repo, git=Git(repo))
    try:
        with pytest.raises(writer._CommitUnknown):
            v.apply(item(), WHEN)
        monkeypatch.undo()
        assert state == {"update_ref_failed": True, "look_failed": True}
        assert (git(repo, "rev-parse", "HEAD").strip() != start) is moved
        written = (repo / "Projects/plan.md").read_bytes()
        assert written.endswith(b"<!-- /memory-gate:proposal=3 -->\n")  # not put back
        again = v.apply(item(), WHEN)
    finally:
        v.close()
    assert again.already and again.ref == git(repo, "rev-parse", "HEAD").strip()
    assert git(repo, "rev-list", "--count", "HEAD").strip() == "2" and git(repo, "status", "--porcelain") == ""
    assert git(repo, "show", "HEAD:Projects/plan.md").encode() == written == (repo / "Projects/plan.md").read_bytes()


def test_the_refusal_for_staged_changes_says_how_to_look_and_what_an_interrupted_run_leaves(repo):
    """"Commit or unstage them first" was the wrong advice for the writer's own stale index entry: a commit of it
    takes an approved block out of the note."""
    (repo / "Projects/plan.md").write_text("# Plan\nstaged\n", encoding="utf-8")
    git(repo, "add", "Projects/plan.md")
    v = Vault(repo, git=Git(repo))
    try:
        with pytest.raises(writer.WriterConfigError) as info:
            writer._check_staged(v.git, [], v)
        writer._check_staged(v.git, ["Projects/plan.md"], v)  # the note of an unfinished claim of this writer
    finally:
        v.close()
    message = str(info.value)
    assert "1 staged change(s)" in message and "git diff --cached" in message
    assert "git reset -q -- <path>" in message and "interrupted" in message
    assert "plan.md" not in message  # no path, as before


@pytest.mark.parametrize("failure", [GitError("git diff failed with exit code 128"),
                                     subprocess.TimeoutExpired("git diff", 120), FileNotFoundError("git")],
                         ids=["exit code", "timeout", "no git"])
def test_a_git_that_cannot_list_the_staged_changes_refuses_the_run_cleanly(repo, monkeypatch, failure):
    """Outside any handler this was a traceback: it is a refused configuration, with a message and exit code 2."""
    def run(self, *args, **kwargs):
        raise failure

    v = Vault(repo, git=Git(repo))
    monkeypatch.setattr(Git, "run", run)
    try:
        with pytest.raises(writer.WriterConfigError, match="could not list the staged changes"):
            writer._check_staged(v.git, ["Projects/plan.md"], v)
    finally:
        v.close()


def test_a_git_that_cannot_name_the_vaults_folder_in_the_repository_refuses_the_run_cleanly(repo, monkeypatch):
    """The second question of the same check (`rev-parse --show-prefix`), asked only when something is staged."""
    (repo / "Projects/plan.md").write_text("# Plan\nstaged\n", encoding="utf-8")
    git(repo, "add", "Projects/plan.md")
    real_run = Git.run

    def run(self, *args, **kwargs):
        if args[0] == "rev-parse":
            raise GitError("git rev-parse failed with exit code 128")
        return real_run(self, *args, **kwargs)

    v = Vault(repo, git=Git(repo))
    monkeypatch.setattr(Git, "run", run)
    try:
        with pytest.raises(writer.WriterConfigError, match="could not list the staged changes"):
            writer._check_staged(v.git, [], v)
    finally:
        v.close()


# ------------------------------------------------------------ what `git status` is told not to look at (W-C)


def flagged(repo: Path, how: str) -> None:
    git(repo, "update-index", f"--{how}", "Projects/plan.md")


@pytest.mark.parametrize("how, change", [("skip-worktree", "edited"), ("assume-unchanged", "edited"),
                                         ("skip-worktree", "absent"), ("assume-unchanged", "absent")])
def test_a_note_git_status_does_not_look_at_is_compared_with_the_commit_by_the_writer(repo, how, change):
    """`git status` is silent for a path flagged skip-worktree or assume-unchanged. A person's uncommitted edit of
    such a note went into the proposal's commit, and a tracked note missing from the folder was replaced by the
    block alone. The writer compares the bytes it read with the commit itself."""
    path = repo / "Projects/plan.md"
    flagged(repo, how)
    if change == "edited":
        path.write_text("# Plan\nA person's edit, not committed.\n", encoding="utf-8")
    else:
        path.unlink()
    assert git(repo, "status", "--porcelain") == ""  # the premise: git reports nothing
    head = git(repo, "rev-parse", "HEAD")
    v = Vault(repo, git=Git(repo))
    try:
        with pytest.raises(Refused) as info:
            v.apply(item(), WHEN)
        assert v.plan(item()).reason.startswith("target_uncommitted:")
    finally:
        v.close()
    assert info.value.code == "target_uncommitted" and git(repo, "rev-parse", "HEAD") == head
    assert git(repo, "show", "HEAD:Projects/plan.md") == "# Plan\n"
    if change == "edited":
        assert path.read_text(encoding="utf-8") == "# Plan\nA person's edit, not committed.\n"
    else:
        assert not path.exists()


@pytest.mark.parametrize("how", ["skip-worktree", "assume-unchanged"])
def test_a_flagged_note_that_is_what_the_commit_holds_is_still_written_and_committed(repo, how):
    flagged(repo, how)
    v = Vault(repo, git=Git(repo))
    try:
        applied = v.apply(item(), WHEN)
    finally:
        v.close()
    assert applied.ref == git(repo, "rev-parse", "HEAD").strip()
    assert git(repo, "show", "HEAD:Projects/plan.md").encode() == (repo / "Projects/plan.md").read_bytes()
    assert git(repo, "diff", "--cached", "--name-only") == ""


def test_a_comparison_with_the_commit_that_fails_writes_nothing(repo, monkeypatch):
    """The comparison is a git command of its own (`hash-object` without -w). When it fails nothing was written
    yet, so there is nothing to put back: the run records git_failed for a GitError that leaves apply()."""
    real_run = Git.run

    def run(self, *args, **kwargs):
        if args[0] == "hash-object" and "-w" not in args:
            raise GitError("git hash-object failed with exit code 128")
        return real_run(self, *args, **kwargs)

    head = git(repo, "rev-parse", "HEAD")
    monkeypatch.setattr(Git, "run", run)
    v = Vault(repo, git=Git(repo))
    try:
        with pytest.raises(GitError):
            v.apply(item(), WHEN)
        assert v.plan(item()).reason.startswith("git_failed:")
    finally:
        v.close()
    monkeypatch.undo()
    assert (repo / "Projects/plan.md").read_text(encoding="utf-8") == "# Plan\n"
    assert git(repo, "rev-parse", "HEAD") == head and git(repo, "status", "--porcelain") == ""


# ------------------------------------------------------------------ the branch the commit lands on (W-D)


def test_head_switched_to_another_branch_at_the_same_commit_fails_and_restores(repo, monkeypatch):
    """`update-ref HEAD new old` compares commit ids. With two branches at one commit, a HEAD switched between the
    checks and the commit passed that comparison, and the commit landed on a branch the writer never looked at."""
    git(repo, "branch", "other")
    head = git(repo, "rev-parse", "HEAD").strip()
    done = after_the_write(monkeypatch, lambda: git(repo, "symbolic-ref", "HEAD", "refs/heads/other"))
    v = Vault(repo, git=Git(repo))
    try:
        with pytest.raises(Refused) as info:
            v.apply(item(), WHEN)
    finally:
        v.close()
    assert done and info.value.code == "git_failed"
    assert git(repo, "symbolic-ref", "HEAD").strip() == "refs/heads/other"
    assert git(repo, "rev-parse", "main").strip() == head == git(repo, "rev-parse", "other").strip()
    assert (repo / "Projects/plan.md").read_text(encoding="utf-8") == "# Plan\n"
    assert git(repo, "status", "--porcelain") == ""


def test_recovery_does_not_commit_onto_a_branch_head_was_switched_to(repo):
    """The same for a block found in place: the commit that recovery makes is tied to the branch it started on."""
    git(repo, "branch", "other")
    head = git(repo, "rev-parse", "HEAD").strip()
    path = repo / "Projects/plan.md"
    path.write_text("# Plan\n\n" + _block(), encoding="utf-8")
    switched = []

    def still_claimed() -> bool:  # asked after the branch was read: someone switches right then
        if not switched:
            switched.append(git(repo, "symbolic-ref", "HEAD", "refs/heads/other"))
        return True

    v = Vault(repo, git=Git(repo))
    try:
        with pytest.raises(Refused) as info:
            v.apply(item(), WHEN, still_claimed)
    finally:
        v.close()
    assert switched and info.value.code == "git_failed"
    assert git(repo, "rev-parse", "main").strip() == head == git(repo, "rev-parse", "other").strip()
    assert path.read_text(encoding="utf-8") == "# Plan\n\n" + _block()


def test_a_detached_head_is_committed_to_as_before(repo):
    git(repo, "checkout", "-q", "--detach")
    main = git(repo, "rev-parse", "main").strip()
    assert Git(repo).branch() == "detached"
    v = Vault(repo, git=Git(repo))
    try:
        applied = v.apply(item(), WHEN)
    finally:
        v.close()
    assert applied.ref == git(repo, "rev-parse", "HEAD").strip() != main == git(repo, "rev-parse", "main").strip()
    assert git(repo, "status", "--porcelain") == ""


def test_the_branch_is_named_in_full(repo):
    assert Git(repo).branch() == "refs/heads/main"


# ---------------------------------------------------------- recovery: only the writer's own bytes, only a commit (W-E)


@pytest.mark.parametrize("between", ["\n\n", "\n\n\n", ""], ids=["two newlines", "three newlines", "none"])
def test_a_recovered_block_is_committed_only_after_the_separator_the_writer_puts_there(repo, between):
    """After '# Plan\\n' the writer appends one newline and the block. Any other number of newlines before the
    block was typed by someone: it is a difference of its own, and not this proposal's to commit."""
    path = repo / "Projects/plan.md"
    text = "# Plan\n" + between + _block()
    path.write_text(text, encoding="utf-8")
    head = git(repo, "rev-parse", "HEAD")
    v = Vault(repo, git=Git(repo))
    try:
        if not between:  # the block's first line is then not a line of its own after a blank one: still found
            assert writer.find_block(text, 3, "Added text.", "alice") is True
        with pytest.raises(Refused) as info:
            v.apply(item(), WHEN)
    finally:
        v.close()
    assert info.value.code == "target_uncommitted"
    assert git(repo, "rev-parse", "HEAD") == head and path.read_text(encoding="utf-8") == text


def test_a_recovered_new_note_with_a_newline_before_the_block_is_not_committed(repo):
    new = repo / "Ideas/new.md"
    new.parent.mkdir()
    new.write_text("\n" + _block(pid=4, body="A new idea."), encoding="utf-8")
    head = git(repo, "rev-parse", "HEAD")
    v = Vault(repo, git=Git(repo))
    try:
        with pytest.raises(Refused) as info:
            v.apply(item(target="Ideas/new.md", pid=4, body="A new idea."), WHEN)
    finally:
        v.close()
    assert info.value.code == "target_uncommitted" and git(repo, "rev-parse", "HEAD") == head


@pytest.mark.parametrize("command", ["log", "ls-tree", "hash-object"])
def test_a_git_that_fails_while_looking_for_a_committed_block_is_git_failed_not_written(repo, monkeypatch, command):
    """The block is in the note and committed. A `git log` that failed was answered with "sha256:<hash of the
    file>" as the reference: the item was recorded as written with something that is no commit."""
    v = Vault(repo, git=Git(repo))
    try:
        first = v.apply(item(), WHEN)
        real_run = Git.run

        def run(self, *args, **kwargs):
            if args[0] == command:
                raise GitError(f"git {command} failed with exit code 128")
            return real_run(self, *args, **kwargs)

        monkeypatch.setattr(Git, "run", run)
        v.git = Git(repo)  # nothing remembered from the first write
        with pytest.raises(Refused) as info:
            v.apply(item(), WHEN)
        monkeypatch.undo()
        again = v.apply(item(), WHEN)
    finally:
        v.close()
    assert info.value.code == "git_failed"
    assert again.already and again.ref == first.ref and not again.ref.startswith("sha256:")


def test_a_git_that_cannot_read_the_committed_note_does_not_take_it_for_a_new_one(repo, monkeypatch):
    """The block is in the note and not committed. `git show` failing used to read as "the commit does not have
    this note": the whole note was then compared with nothing. A failure is git_failed."""
    path = repo / "Projects/plan.md"
    path.write_text("# Plan\n\n" + _block(), encoding="utf-8")
    head = git(repo, "rev-parse", "HEAD")
    real_run = Git.run

    def run(self, *args, **kwargs):
        if args[0] == "cat-file":
            raise GitError("git cat-file failed with exit code 128")
        return real_run(self, *args, **kwargs)

    monkeypatch.setattr(Git, "run", run)
    v = Vault(repo, git=Git(repo))
    try:
        with pytest.raises(Refused) as info:
            v.apply(item(), WHEN)
    finally:
        v.close()
    assert info.value.code == "git_failed" and git(repo, "rev-parse", "HEAD") == head


def test_committed_bytes_tells_a_path_that_is_not_in_the_commit_from_a_git_that_failed(repo, monkeypatch):
    g = Git(repo)
    head = git(repo, "rev-parse", "HEAD").strip()
    assert g.committed_bytes(head, "Projects/plan.md") == b"# Plan\n"
    assert g.committed_bytes(head, "Projects/not-there.md") is None and g.committed_bytes(None, "x.md") is None
    with pytest.raises(GitError):
        g.committed_bytes("0" * 40, "Projects/plan.md")  # no such commit: a failure, not "not there"
    monkeypatch.setattr(Git, "run", lambda self, *a, **k: (_ for _ in ()).throw(GitError("git failed")))
    with pytest.raises(GitError):
        Git(repo).committed_bytes(head, "Projects/plan.md")


@pytest.mark.parametrize("content", ["the block alone", "text and the block"])
def test_an_ignored_note_that_holds_the_block_is_refused_like_a_new_note_there(repo, content):
    """`git status` says nothing about an ignored file, so recovery took the note for committed and recorded the
    item as written, with a reference that was no commit. The normal path refuses a note at an ignored path
    (git_failed): so does recovery."""
    (repo / ".gitignore").write_text("Private/\n", encoding="utf-8")
    git(repo, "add", ".gitignore")
    git(repo, "commit", "-q", "-m", "ignore")
    note = repo / "Private/diary.md"
    note.parent.mkdir()
    text = ("" if content == "the block alone" else "Dear diary.\n\n") + _block()
    note.write_text(text, encoding="utf-8")
    head = git(repo, "rev-parse", "HEAD")
    assert git(repo, "status", "--porcelain") == ""
    v = Vault(repo, git=Git(repo))
    try:
        with pytest.raises(Refused) as info:
            v.apply(item(target="Private/diary.md"), WHEN)
    finally:
        v.close()
    assert info.value.code == "git_failed"
    assert git(repo, "rev-parse", "HEAD") == head and note.read_text(encoding="utf-8") == text


# ------------------------------------------------------------- git by default: only when git can be asked (W-F)


@pytest.fixture
def no_repository_above(tmp_path):
    if writer._git_entry_above(tmp_path):
        pytest.skip("the temporary folder of this test run is itself below a .git entry")
    plain = tmp_path / "plain"
    plain.mkdir()
    return plain


def test_without_a_repository_the_default_stays_no_git_also_when_git_is_missing(no_repository_above):
    assert writer._use_git(no_repository_above, None) is False
    assert writer._use_git(no_repository_above, None, "no-such-git-command") is False
    assert writer._use_git(no_repository_above, False, "no-such-git-command") is False


def test_a_work_tree_is_detected_and_used_by_default(repo):
    assert writer._use_git(repo, None) is True and writer._use_git(repo, True) is True
    (repo / "Deeper/still").mkdir(parents=True)
    assert writer._use_git(repo / "Deeper/still", None) is True
    assert writer._use_git(repo, False) is False


@pytest.mark.parametrize("where", ["the vault", "a folder above it"])
def test_a_git_that_is_missing_refuses_the_run_of_a_vault_under_git(repo, where):
    """"git is not installed" used to be answered like "this is no repository": the vault was written without one
    commit, and nothing said so."""
    vault = repo if where == "the vault" else repo / "Projects"
    with pytest.raises(writer.WriterConfigError) as info:
        writer._use_git(vault, None, "no-such-git-command")
    assert "--no-git" in str(info.value) and ".git entry" in str(info.value)
    assert writer._use_git(vault, False, "no-such-git-command") is False  # said in so many words: no commits
    with pytest.raises(writer.WriterConfigError, match="--git was given"):
        writer._use_git(vault, True, "no-such-git-command")
    # The run itself: refused before it connects to anything.
    with pytest.raises(writer.WriterConfigError, match="--no-git"):
        writer.run_writer("postgresql://nobody@not-used.invalid/none", vault, git_executable="no-such-git-command")


@pytest.mark.parametrize("failure", [subprocess.TimeoutExpired("git rev-parse", 120), OSError("exec failed")],
                         ids=["timeout", "os error"])
def test_a_git_that_cannot_be_asked_refuses_the_run_of_a_vault_under_git(repo, monkeypatch, failure):
    def run(self, *args, **kwargs):
        raise failure

    monkeypatch.setattr(Git, "run", run)
    with pytest.raises(writer.WriterConfigError, match="--no-git"):
        writer._use_git(repo, None)


def test_a_repository_git_refuses_to_read_refuses_the_run(no_repository_above):
    """What a work tree owned by another user looks like to the writer (git answers "dubious ownership" and exit
    code 128), made here with a `.git` entry that git cannot read: the entry is there, git says no."""
    (no_repository_above / ".git").write_text("gitdir: /nonexistent/memory-gate-test\n", encoding="utf-8")
    assert not Git.detect(no_repository_above)
    with pytest.raises(writer.WriterConfigError, match="--no-git"):
        writer._use_git(no_repository_above, None)
    assert writer._use_git(no_repository_above, False) is False


def test_the_command_line_answers_a_missing_git_with_exit_code_2(repo, monkeypatch, caplog):
    monkeypatch.setattr(writer.shutil, "which", lambda name: None)
    env = {"MG_WRITER_DSN": "postgresql://nobody@not-used.invalid/none", "MG_VAULT_DIR": str(repo)}
    with caplog.at_level("ERROR", logger="memory_gate.writer"):
        assert writer.main([], env) == 2
    assert "--no-git" in caplog.text and str(repo) not in caplog.text
