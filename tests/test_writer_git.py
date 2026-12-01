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


# The commands of one commit, in the order Git.commit runs them. The real index is touched by none of them.
STAGES = ["hash-object", "read-tree", "update-index", "write-tree", "commit-tree", "update-ref"]


@pytest.mark.parametrize("stage", STAGES)
def test_git_failure_restores_the_note_and_stages_nothing(repo, monkeypatch, stage):
    head = git(repo, "rev-parse", "HEAD")
    real_run = Git.run

    def failing(self, *args, **kwargs):
        if args[0] == stage:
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
        g.commit(f"Projects/{name}", b"# Plan\n\nblock\n", "memory-gate: proposal 3 from alice", head.strip())
    with pytest.raises(GitError):
        g.commit(f"projects/{name.lower()}", b"# Plan\n\nblock\n", "memory-gate: proposal 3 from alice", head.strip())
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
