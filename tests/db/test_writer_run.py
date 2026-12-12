"""memory-gate-writer against the test database: the write cycle, refusals, races, crash recovery, git, logs."""

from __future__ import annotations

import contextlib
import hashlib
import logging
import os
import shutil
import subprocess
import threading
from datetime import UTC, datetime
from pathlib import Path

import psycopg2.extensions
import pytest

from memory_gate import review, sync, writer
from memory_gate.sync import load_scope_map, run_sync
from memory_gate.writer import WriterConfigError, run_writer

DEMO = Path(__file__).resolve().parents[2] / "demo"
HAS_GIT = shutil.which("git") is not None
needs_git = pytest.mark.skipif(not HAS_GIT, reason="git is not installed")


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def propose(db, body="Plant basil next to the tomatoes.", target="Projects/plan.md", who="proposer",
            base_hash=None):
    return db.one(who, "SELECT mg.propose(%s, %s, NULL, NULL, %s)", (body, target, base_hash))


def approve(db, pid):
    rev = db.one("approver", "SELECT revision FROM mg.approval_queue WHERE proposal_id = %s", (pid,))
    return db.one("approver", "SELECT mg.decide(%s, 'approved', %s)", (pid, rev))


def outcome(db, pid):
    return db.run(
        "admin",
        "SELECT decision, execution, written_ref, failure_reason FROM mg.outcomes WHERE proposal_id = %s",
        (pid,),
    )[0]


def git(repo: Path, *args: str) -> str:
    env = {**{k: v for k, v in os.environ.items() if not k.startswith("GIT_")},
           "GIT_AUTHOR_NAME": "Test", "GIT_AUTHOR_EMAIL": "test@example.com",
           "GIT_COMMITTER_NAME": "Test", "GIT_COMMITTER_EMAIL": "test@example.com"}
    return subprocess.run(["git", "-C", str(repo), "-c", "commit.gpgsign=false", *args], capture_output=True,
                          env=env, check=True).stdout.decode()


@pytest.fixture
def vault(tmp_path):
    root = tmp_path / "vault"
    (root / "Projects").mkdir(parents=True)
    (root / "Projects/plan.md").write_text("# Plan\n\nWater daily.\n", encoding="utf-8")
    (tmp_path / "outside").mkdir()
    (tmp_path / "outside/target.md").write_text("outside\n", encoding="utf-8")
    return root


@pytest.fixture
def repo(vault):
    git(vault, "init", "-q", "-b", "main")
    git(vault, "add", "-A")
    git(vault, "commit", "-q", "-m", "initial")
    return vault


def write(db, vault, who="writer", **kwargs):
    kwargs.setdefault("git", False)
    return run_writer(db.dsn(who), vault, **kwargs)


# ------------------------------------------------------------------------------------------------ the cycle


def test_new_note_is_created(db, vault):
    pid = propose(db, target="Ideas/herbs.md")
    approve(db, pid)
    result = write(db, vault)
    assert (result.written, result.exit_code) == (1, 0)
    text = (vault / "Ideas/herbs.md").read_text(encoding="utf-8")
    assert text.startswith(f"<!-- memory-gate:proposal={pid} -->\n## Added via Memory Gate (")
    assert f"from {db.role('proposer')})" in text and "Plant basil next to the tomatoes.\n" in text
    decision, execution, ref, reason = outcome(db, pid)
    assert (decision, execution, reason) == ("approved", "written", None)
    assert ref == f"sha256:{sha((vault / 'Ideas/herbs.md').read_bytes())}"


def test_append_with_matching_base_hash(db, vault):
    before = (vault / "Projects/plan.md").read_bytes()
    pid = propose(db, base_hash=sha(before))
    approve(db, pid)
    assert write(db, vault).written == 1
    after = (vault / "Projects/plan.md").read_bytes()
    assert after.startswith(before) and after.endswith(f"<!-- /memory-gate:proposal={pid} -->\n".encode())
    assert outcome(db, pid)[1] == "written"


def test_pending_and_rejected_proposals_are_never_written(db, vault):
    propose(db, target="Ideas/pending.md")
    rejected = propose(db, target="Ideas/rejected.md")
    db.one("approver", "SELECT mg.decide(%s, 'rejected', 1)", (rejected,))
    assert write(db, vault).written == 0
    assert not (vault / "Ideas").exists()


@pytest.mark.parametrize(
    "target, base, code",
    [
        ("Projects/plan.md", "0" * 64, "stale_base"),
        ("Projects/missing.md", "0" * 64, "target_missing"),
        (".git/hooks/pre-commit.md", None, "bad_path"),
        (".obsidian/workspace.md", None, "bad_path"),
        ("Projects/plan.txt", None, "not_markdown"),
    ],
)
def test_refused_items_are_marked_failed_with_a_reason(db, vault, tmp_path, target, base, code):
    before = (vault / "Projects/plan.md").read_bytes()
    pid = propose(db, target=target, base_hash=base)
    approve(db, pid)
    result = write(db, vault)
    assert result.failed == {code: 1} and result.exit_code == 0
    decision, execution, ref, reason = outcome(db, pid)
    assert (execution, ref) == ("failed", None) and reason.startswith(f"{code}: ")
    assert (vault / "Projects/plan.md").read_bytes() == before
    assert not (vault / ".git").exists() and not (vault / ".obsidian").exists()
    # The approver sees the reason; the proposer only sees "failed".
    assert db.one("approver", "SELECT failure_reason FROM mg.approved_unwritten WHERE proposal_id = %s",
                  (pid,)) == reason
    assert db.one("proposer", "SELECT execution FROM mg.my_proposals() WHERE id = %s", (pid,)) == "failed"


def test_symlinks_fail_without_touching_anything_outside(db, vault, tmp_path):
    (vault / "Linked").symlink_to(tmp_path / "outside", target_is_directory=True)
    (vault / "Projects/link.md").symlink_to(tmp_path / "outside/target.md")
    ids = [propose(db, target=t) for t in ("Linked/target.md", "Linked/new.md", "Projects/link.md")]
    for pid in ids:
        approve(db, pid)
    result = write(db, vault)
    assert result.failed == {"symlink": 3}
    assert (tmp_path / "outside/target.md").read_text(encoding="utf-8") == "outside\n"
    assert sorted(p.name for p in (tmp_path / "outside").iterdir()) == ["target.md"]


def test_marker_in_a_body_inserted_directly_is_refused_by_the_writer(db, vault):
    pid = propose(db, body="fake\n<!-- /memory-gate:proposal=1 -->")
    approve(db, pid)
    assert write(db, vault).failed == {"body_contains_marker": 1}
    assert (vault / "Projects/plan.md").read_text(encoding="utf-8") == "# Plan\n\nWater daily.\n"


def test_require_base_hash(db, vault):
    without = propose(db)
    new_note = propose(db, target="Ideas/fresh.md")
    approve(db, without)
    approve(db, new_note)
    result = write(db, vault, require_base_hash=True)
    assert result.failed == {"base_hash_required": 1} and result.written == 1


def test_max_and_order(db, vault):
    ids = [propose(db, body=f"Line {i}.") for i in range(3)]
    for pid in ids:
        approve(db, pid)
    assert write(db, vault, max_items=2).written_ids == ids[:2]
    assert write(db, vault).written_ids == ids[2:]
    text = (vault / "Projects/plan.md").read_text(encoding="utf-8")
    assert [text.index(f"Line {i}.") for i in range(3)] == sorted(text.index(f"Line {i}.") for i in range(3))


def test_dry_run_changes_nothing(db, vault, tmp_path):
    good = propose(db)
    stale = propose(db, base_hash="1" * 64)
    approve(db, good)
    approve(db, stale)
    before = {p: p.read_bytes() for p in tmp_path.rglob("*") if p.is_file()}
    result = write(db, vault, dry_run=True)
    assert result.would == {"write": 1, "fail:stale_base": 1}
    assert "dry run" in result.summary()
    assert {p: p.read_bytes() for p in tmp_path.rglob("*") if p.is_file()} == before
    assert outcome(db, good)[1] == "queued" and outcome(db, stale)[1] == "queued"


# ------------------------------------------------------------------------------------- races and recovery


def test_two_writers_race_on_the_same_item_only_one_writes(db, vault, monkeypatch):
    """Writer A has read the queue; writer B claims and writes the item first. A's claim fails and is skipped.

    On one machine the vault's lock keeps two runs apart; B stands for a writer on another machine (same folder
    over a network share), where that lock does not reach: the claim in the database is what decides."""
    pid = propose(db)
    approve(db, pid)
    original = writer._process
    state = {"b_ran": False}

    def a_then_b(cur, vault_obj, item, result, now):
        if not state["b_ran"]:
            state["b_ran"] = True
            monkeypatch.setattr(writer, "_process", original)
            monkeypatch.setattr(writer.Vault, "locked", contextlib.nullcontext)  # another machine: no shared lock
            other = run_writer(db.dsn("writer2"), vault, git=False)
            assert other.written == 1
        return original(cur, vault_obj, item, result, now)

    monkeypatch.setattr(writer, "_process", a_then_b)
    result = run_writer(db.dsn("writer"), vault, git=False)
    assert (result.written, result.skipped, result.exit_code) == (0, 1, 0)
    text = (vault / "Projects/plan.md").read_text(encoding="utf-8")
    assert text.count(f"<!-- memory-gate:proposal={pid} -->") == 1
    assert db.one("admin", "SELECT claimed_by FROM mg.outcomes WHERE proposal_id = %s", (pid,)) == db.role("writer2")


def test_two_writers_in_parallel_write_each_item_once(db, vault):
    ids = [propose(db, body=f"Parallel line {i}.", target=f"Projects/{'plan' if i % 2 else 'other'}.md")
           for i in range(8)]
    for pid in ids:
        approve(db, pid)
    results = {}
    barrier = threading.Barrier(2)

    def go(who):
        barrier.wait()
        results[who] = run_writer(db.dsn(who), vault, git=False)

    threads = [threading.Thread(target=go, args=(w,)) for w in ("writer", "writer2")]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert sum(r.written for r in results.values()) == 8
    assert all(r.exit_code == 0 and not r.failed for r in results.values())
    text = (vault / "Projects/plan.md").read_text(encoding="utf-8") + (vault / "Projects/other.md").read_text(
        encoding="utf-8")
    for i, pid in enumerate(ids):
        assert text.count(f"<!-- memory-gate:proposal={pid} -->") == 1 and text.count(f"Parallel line {i}.") == 1
    assert db.one("admin", "SELECT count(*) FROM mg.outcomes WHERE execution = 'written'") == 8


def test_crash_after_claim_before_write_is_resumed(db, vault):
    pid = propose(db)
    rev = approve(db, pid)
    db.one("writer", "SELECT mg.claim(%s, %s)", (pid, rev))  # the writer died right after claiming
    assert write(db, vault, who="writer2").written == 0  # another writer does not touch it
    result = write(db, vault)
    assert (result.resumed, result.written, result.already_present) == (1, 1, 0)
    text = (vault / "Projects/plan.md").read_text(encoding="utf-8")
    assert text.count(f"<!-- memory-gate:proposal={pid} -->") == 1
    assert f"from {db.role('proposer')})" in text  # mg.my_claims carries the consumer


def test_crash_after_write_before_mark_written_is_not_written_twice(db, vault, monkeypatch):
    pid = propose(db)
    approve(db, pid)
    real_finish = writer._finish

    def crash(*args, **kwargs):
        raise KeyboardInterrupt("simulated crash before mark_written")

    monkeypatch.setattr(writer, "_finish", crash)
    with pytest.raises(KeyboardInterrupt):
        write(db, vault)
    monkeypatch.setattr(writer, "_finish", real_finish)
    assert outcome(db, pid)[1] == "writing"
    result = write(db, vault)
    assert (result.resumed, result.written, result.already_present) == (1, 1, 1)
    text = (vault / "Projects/plan.md").read_text(encoding="utf-8")
    assert text.count(f"<!-- memory-gate:proposal={pid} -->") == 1
    assert outcome(db, pid)[2] == f"sha256:{sha((vault / 'Projects/plan.md').read_bytes())}"


def test_claim_released_after_the_write_is_reported_and_recovered(db, vault, monkeypatch):
    """A slow writer loses its claim after writing: mark_written is refused (exit 1); after a requeue the next
    run finds the block in place and marks it written without a second copy."""
    pid = propose(db)
    approve(db, pid)
    db.run("admin", "UPDATE mg.settings SET value = '0' WHERE key = 'claim_timeout_minutes'")
    real_apply = writer.Vault.apply

    def apply_then_release(self, item, now, still_claimed=lambda: True):
        applied = real_apply(self, item, now, still_claimed)
        rev = db.one("approver", "SELECT revision FROM mg.approved_unwritten WHERE proposal_id = %s", (pid,))
        db.one("approver", "SELECT mg.release_stale(%s, %s)", (pid, rev))
        return applied

    monkeypatch.setattr(writer.Vault, "apply", apply_then_release)
    result = write(db, vault)
    monkeypatch.undo()
    assert (result.errors, result.exit_code) == (1, 1)
    assert outcome(db, pid)[1:] == ("failed", None, "stale claim")
    rev = db.one("approver", "SELECT revision FROM mg.approved_unwritten WHERE proposal_id = %s", (pid,))
    db.one("approver", "SELECT mg.requeue(%s, %s)", (pid, rev))
    again = write(db, vault)
    assert (again.written, again.already_present) == (1, 1)
    assert (vault / "Projects/plan.md").read_text(encoding="utf-8").count(f"proposal={pid} -->") == 2  # open+close


def test_a_write_whose_outcome_was_lost_is_found_after_other_writes_to_the_note(db, vault, monkeypatch):
    """The claim is released after the write, another proposal is written to the same note, then the first comes
    back: its block is no longer at the end of the note, and must still be found there, not appended again."""
    first = propose(db, body="First line.")
    approve(db, first)
    db.run("admin", "UPDATE mg.settings SET value = '0' WHERE key = 'claim_timeout_minutes'")
    real_apply = writer.Vault.apply

    def apply_then_release(self, item, now, still_claimed=lambda: True):
        applied = real_apply(self, item, now, still_claimed)
        rev = db.one("approver", "SELECT revision FROM mg.approved_unwritten WHERE proposal_id = %s", (first,))
        db.one("approver", "SELECT mg.release_stale(%s, %s)", (first, rev))
        return applied

    monkeypatch.setattr(writer.Vault, "apply", apply_then_release)
    assert write(db, vault).errors == 1
    monkeypatch.undo()
    second = propose(db, body="Second line.")
    approve(db, second)
    assert write(db, vault).written_ids == [second]
    rev = db.one("approver", "SELECT revision FROM mg.approved_unwritten WHERE proposal_id = %s", (first,))
    db.one("approver", "SELECT mg.requeue(%s, %s)", (first, rev))
    again = write(db, vault)
    assert (again.written, again.already_present, again.written_ids) == (1, 1, [first])
    text = (vault / "Projects/plan.md").read_text(encoding="utf-8")
    assert text.count(f"<!-- memory-gate:proposal={first} -->") == 1 and text.count("First line.") == 1
    assert text.index("First line.") < text.index("Second line.")
    assert outcome(db, first)[:2] == ("approved", "written")


def test_a_second_run_does_nothing_while_one_holds_the_vault(db, vault):
    """A writer with the same role would see the first run's open claims in mg.my_claims and resume them."""
    pid = propose(db)
    rev = approve(db, pid)
    db.one("writer", "SELECT mg.claim(%s, %s)", (pid, rev))  # what a run at work looks like to a second one
    holder = writer.Vault(vault)
    try:
        with holder.locked():
            result = write(db, vault)
            assert result.busy and (result.resumed, result.written, result.errors, result.exit_code) == (0, 0, 0, 0)
            assert "another writer run" in result.summary()
            assert write(db, vault, dry_run=True).would  # a plan can still be made
    finally:
        holder.close()
    assert outcome(db, pid)[1] == "writing" and "proposal=" not in (vault / "Projects/plan.md").read_text()
    assert write(db, vault).written_ids == [pid]


# --------------------------------------------------------------------------------------------------- git


@needs_git
def test_git_commit_per_write(db, repo):
    (repo / "Projects/unrelated.md").write_text("not committed\n", encoding="utf-8")
    pid = propose(db)
    approve(db, pid)
    result = write(db, repo, git=None)  # auto-detected
    assert result.written == 1
    head = git(repo, "rev-parse", "HEAD").strip()
    assert outcome(db, pid)[2] == head
    assert git(repo, "show", "--name-only", "--format=", "HEAD").split() == ["Projects/plan.md"]
    assert git(repo, "log", "-1", "--format=%an <%ae>%n%s").strip().splitlines() == [
        "Memory Gate writer <writer@memory-gate.invalid>",
        f"memory-gate: proposal {pid} from {db.role('proposer')}",
    ]
    assert "?? Projects/unrelated.md" in git(repo, "status", "--porcelain")


@needs_git
def test_git_failure_marks_failed_and_restores(db, repo):
    (repo / ".git/refs/heads/main.lock").write_text("", encoding="utf-8")  # the branch cannot be moved
    head = git(repo, "rev-parse", "HEAD")
    pid = propose(db)
    approve(db, pid)
    result = write(db, repo, git=True)
    assert result.failed == {"git_failed": 1}
    assert (repo / "Projects/plan.md").read_text(encoding="utf-8") == "# Plan\n\nWater daily.\n"
    (repo / ".git/refs/heads/main.lock").unlink()
    assert git(repo, "rev-parse", "HEAD") == head and git(repo, "status", "--porcelain") == ""


@needs_git
def test_a_locked_index_leaves_the_commit_made_and_the_item_written(db, repo, monkeypatch, caplog):
    """The commit does not go through the work tree's index, which is only brought in step afterwards. When that
    fails the item is written all the same, with its commit; the log says so, and the next run refuses to start
    until the index is put right (it would see a staged change it did not make)."""
    monkeypatch.setattr(writer, "INDEX_RETRY_SECONDS", 0.01)
    (repo / ".git/index.lock").write_text("", encoding="utf-8")
    pid = propose(db)
    approve(db, pid)
    with caplog.at_level(logging.ERROR, logger="memory_gate.writer"):
        result = write(db, repo, git=True)
    (repo / ".git/index.lock").unlink()
    assert (result.written, result.errors, result.exit_code) == (1, 0, 0) and not result.failed
    assert outcome(db, pid)[1:3] == ("written", git(repo, "rev-parse", "HEAD").strip())
    assert git(repo, "show", "HEAD:Projects/plan.md").encode() == (repo / "Projects/plan.md").read_bytes()
    assert "git reset" in caplog.text and "plan.md" not in caplog.text

    second = propose(db, body="A second line.")
    approve(db, second)
    with pytest.raises(WriterConfigError, match="staged change"):
        write(db, repo, git=True)
    git(repo, "reset", "-q", "--", "Projects/plan.md")
    assert git(repo, "status", "--porcelain") == ""
    assert write(db, repo, git=True).written_ids == [second]


class Killed(BaseException):
    """Stands for a writer process that dies: nothing in the writer catches it."""


@needs_git
def test_a_run_killed_after_its_commit_and_before_the_index_ends_written_on_the_next_run(db, repo, monkeypatch):
    """The process dies between `update-ref` and the update of the index. The claim stays open, the branch holds
    the block, the index holds the note as it was. The next run resumes the claim, finds the block committed, puts
    the index right and records the commit: before, it recorded this written proposal as failed
    (target_uncommitted), and only a `git reset` by hand let anything else be written."""
    pid = propose(db)
    approve(db, pid)
    real = writer.Git._index_in_step
    died = []

    def die_once(self, mode, blob, path):
        if not died:
            died.append(1)
            raise Killed()
        return real(self, mode, blob, path)

    monkeypatch.setattr(writer.Git, "_index_in_step", die_once)
    with pytest.raises(Killed):
        write(db, repo, git=True)
    head = git(repo, "rev-parse", "HEAD").strip()
    assert died and outcome(db, pid)[1] == "writing"
    assert git(repo, "status", "--porcelain") == "MM Projects/plan.md\n"
    assert git(repo, "log", "-1", "--format=%s").strip() == f"memory-gate: proposal {pid} from {db.role('proposer')}"

    second = propose(db, body="A second line.")
    approve(db, second)
    result = write(db, repo, git=True)  # no `git reset` in between
    assert (result.resumed, result.written, result.already_present, result.errors) == (1, 2, 1, 0)
    assert not result.failed and result.written_ids == [pid, second]
    assert outcome(db, pid)[1:] == ("written", head, None)
    assert git(repo, "status", "--porcelain") == ""
    assert git(repo, "rev-list", "--count", "HEAD").strip() == "3"  # initial, the first block, the second block
    text = (repo / "Projects/plan.md").read_text(encoding="utf-8")
    assert text.count(f"<!-- memory-gate:proposal={pid} -->") == 1 and git(repo, "show", "HEAD:Projects/plan.md") == text


@needs_git
def test_a_git_that_cannot_say_whether_the_commit_was_made_leaves_the_claim_open(db, repo, monkeypatch, caplog):
    """`update-ref` times out after moving the branch, and the look at the branch fails too. The item is neither
    written nor failed: the run ends with exit code 1, and the next one records the commit that was made."""
    pid = propose(db)
    approve(db, pid)
    real_run = writer.Git.run
    state = {"moved": False, "look_failed": False}

    def run(self, *args, **kwargs):
        if args[0] == "update-ref" and not state["moved"]:
            state["moved"] = True
            real_run(self, *args, **kwargs)
            raise subprocess.TimeoutExpired("git update-ref", 120)
        if args[0] == "rev-parse" and state["moved"] and not state["look_failed"]:
            state["look_failed"] = True
            raise subprocess.TimeoutExpired("git rev-parse", 120)
        return real_run(self, *args, **kwargs)

    monkeypatch.setattr(writer.Git, "run", run)
    with caplog.at_level(logging.ERROR, logger="memory_gate.writer"):
        result = write(db, repo, git=True)
    monkeypatch.undo()
    assert state == {"moved": True, "look_failed": True}
    assert (result.written, result.errors, result.exit_code) == (0, 1, 1) and not result.failed
    assert outcome(db, pid)[1] == "writing"  # not marked failed: the commit may exist (here it does)
    assert "could not say whether the commit was made" in caplog.text and "plan.md" not in caplog.text
    head = git(repo, "rev-parse", "HEAD").strip()
    again = write(db, repo, git=True)
    assert (again.resumed, again.written, again.already_present, again.exit_code) == (1, 1, 1, 0)
    assert outcome(db, pid)[1:3] == ("written", head) and git(repo, "status", "--porcelain") == ""


@needs_git
def test_a_claim_released_while_the_commit_is_built_leaves_no_commit_and_no_block(db, repo, monkeypatch):
    """The approver releases the claim after the note was written and before the branch moves. The writer asks
    once more right before `update-ref`: nothing is committed, the note is taken back, the item is skipped."""
    pid = propose(db)
    approve(db, pid)
    db.run("admin", "UPDATE mg.settings SET value = '0' WHERE key = 'claim_timeout_minutes'")
    real_run = writer.Git.run
    released = []

    def run(self, *args, **kwargs):
        done = real_run(self, *args, **kwargs)
        if args[0] == "commit-tree" and not released:  # every command of the commit but the last has run
            rev = db.one("approver", "SELECT revision FROM mg.approved_unwritten WHERE proposal_id = %s", (pid,))
            released.append(db.one("approver", "SELECT mg.release_stale(%s, %s)", (pid, rev)))
        return done

    monkeypatch.setattr(writer.Git, "run", run)
    head = git(repo, "rev-parse", "HEAD")
    result = write(db, repo, git=True)
    monkeypatch.undo()
    assert released and (result.skipped, result.written, result.errors, result.exit_code) == (1, 0, 0, 0)
    assert git(repo, "rev-parse", "HEAD") == head and git(repo, "status", "--porcelain") == ""
    assert (repo / "Projects/plan.md").read_text(encoding="utf-8") == "# Plan\n\nWater daily.\n"
    assert outcome(db, pid)[1:] == ("failed", None, "stale claim")


@needs_git
def test_a_block_found_in_place_is_not_committed_once_the_claim_was_released(db, repo, monkeypatch):
    """The writer died between the write and the commit, and the approver released its claim. A run that had
    already read the claim finds the block in place: it must ask whether the claim is still its own before it
    commits under the proposal's name, as it asks before a write."""
    pid = propose(db)
    rev = approve(db, pid)
    db.one("writer", "SELECT mg.claim(%s, %s)", (pid, rev))
    path = repo / "Projects/plan.md"
    block = writer.render_block(pid, "Plant basil next to the tomatoes.", db.role("proposer"), datetime.now(UTC))
    path.write_text(path.read_text(encoding="utf-8") + "\n" + block, encoding="utf-8")
    db.run("admin", "UPDATE mg.settings SET value = '0' WHERE key = 'claim_timeout_minutes'")
    real_apply = writer.Vault.apply

    def release_then_apply(self, item, now, still_claimed=lambda: True):
        now_rev = db.one("approver", "SELECT revision FROM mg.approved_unwritten WHERE proposal_id = %s", (pid,))
        db.one("approver", "SELECT mg.release_stale(%s, %s)", (pid, now_rev))
        return real_apply(self, item, now, still_claimed)

    monkeypatch.setattr(writer.Vault, "apply", release_then_apply)
    head = git(repo, "rev-parse", "HEAD")
    result = write(db, repo, git=True)
    monkeypatch.undo()
    assert (result.resumed, result.skipped, result.written, result.errors) == (1, 1, 0, 0)
    assert git(repo, "rev-parse", "HEAD") == head
    assert git(repo, "status", "--porcelain") == " M Projects/plan.md\n"
    assert outcome(db, pid)[1:] == ("failed", None, "stale claim")


@needs_git
def test_staged_changes_refuse_the_run(db, repo):
    (repo / "Projects/plan.md").write_text("# Plan\nstaged by a person\n", encoding="utf-8")
    git(repo, "add", "Projects/plan.md")
    pid = propose(db, target="Ideas/x.md")
    approve(db, pid)
    with pytest.raises(WriterConfigError, match="staged change") as info:
        write(db, repo, git=True)
    # What to do is said for both causes: a person's staged change, and the index entry an interrupted run leaves.
    assert "git diff --cached" in str(info.value) and "git reset -q -- <path>" in str(info.value)
    assert outcome(db, pid)[1] == "queued"
    assert writer.main([], {"MG_WRITER_DSN": db.dsn("writer"), "MG_VAULT_DIR": str(repo)}) == 2


@needs_git
def test_a_git_that_fails_at_the_start_of_a_run_is_a_refused_configuration_not_a_traceback(db, repo, monkeypatch):
    pid = propose(db)
    approve(db, pid)
    real_run = writer.Git.run

    def run(self, *args, **kwargs):
        if args[0] == "diff":
            raise writer.GitError("git diff failed with exit code 128")
        return real_run(self, *args, **kwargs)

    monkeypatch.setattr(writer.Git, "run", run)
    with pytest.raises(WriterConfigError, match="could not list the staged changes"):
        write(db, repo, git=True)
    assert writer.main(["--git"], {"MG_WRITER_DSN": db.dsn("writer"), "MG_VAULT_DIR": str(repo)}) == 2
    assert outcome(db, pid)[1] == "queued"


@needs_git
def test_git_requested_outside_a_work_tree_is_refused(db, vault):
    with pytest.raises(WriterConfigError, match="not inside a git work tree"):
        write(db, vault, git=True)


# ----------------------------------------------------------------------------------------- roles and logs


def test_superuser_is_refused(db, vault, caplog):
    pid = propose(db)
    approve(db, pid)
    admin_dsn = psycopg2.extensions.make_dsn(**{**db.cluster.admin_params, "dbname": db.name})
    with pytest.raises(WriterConfigError, match="superuser"):
        run_writer(admin_dsn, vault, git=False)
    with caplog.at_level(logging.DEBUG):
        assert writer.main(["--no-git"], {"MG_WRITER_DSN": admin_dsn, "MG_VAULT_DIR": str(vault)}) == 2
    assert admin_dsn not in caplog.text and db.cluster.admin_params.get("password", "unset") not in caplog.text
    assert outcome(db, pid)[1] == "queued"


@pytest.mark.parametrize("who", ["approver", "proposer", "sync"])
def test_role_outside_mg_writer_is_refused(db, vault, who):
    with pytest.raises(WriterConfigError, match="not a member of mg_writer"):
        write(db, vault, who=who)


def test_configuration_errors(db, vault, tmp_path):
    assert writer.main([], {}) == 2
    assert writer.main([], {"MG_WRITER_DSN": db.dsn("writer")}) == 2
    assert writer.main([], {"MG_WRITER_DSN": db.dsn("writer"), "MG_VAULT_DIR": str(tmp_path / "nope")}) == 2
    assert writer.main(["--max", "0"], {"MG_WRITER_DSN": db.dsn("writer"), "MG_VAULT_DIR": str(vault)}) == 2


def test_logs_hold_no_text_and_no_paths_at_info(db, vault, caplog):
    ok = propose(db, body="zebrabody secret words", target="Zebrafolder/zebranote.md")
    bad = propose(db, body="zebrastale words", target="Projects/plan.md", base_hash="2" * 64)
    approve(db, ok)
    approve(db, bad)
    env = {"MG_WRITER_DSN": db.dsn("writer"), "MG_VAULT_DIR": str(vault)}
    with caplog.at_level(logging.INFO, logger="memory_gate"):
        assert writer.main(["--no-git"], env) == 0
    info = "\n".join(r.getMessage() for r in caplog.records if r.levelno >= logging.INFO)
    assert "written=1" in info and "stale_base=1" in info and f"proposal {ok}: written" in info
    assert "zebra" not in info.lower() and "plan.md" not in info and str(vault) not in info
    assert db.dsn("writer") not in info and db.cluster.logins["writer"][1] not in info

    caplog.clear()
    third = propose(db, body="zebradebug words", target="Zebrafolder/zebranote.md")
    approve(db, third)
    with caplog.at_level(logging.DEBUG, logger="memory_gate"):
        assert writer.main(["--no-git"], {**env, "MG_LOG_LEVEL": "DEBUG"}) == 0
    assert "Zebrafolder/zebranote.md" in caplog.text  # paths only at DEBUG
    assert "zebradebug" not in caplog.text and "zebrabody" not in caplog.text  # never the text


# ------------------------------------------------------------------------------------------- end to end


@needs_git
def test_end_to_end_on_a_copy_of_the_demo_vault(db, tmp_path, capsys, monkeypatch):
    """propose (alice) -> review approve -> writer (git) -> sync -> alice reads the block; bob never sees Finance,
    not even after a write into Finance."""
    vault = tmp_path / "vault"
    shutil.copytree(DEMO / "vault", vault)
    git(vault, "init", "-q", "-b", "main")
    git(vault, "add", "-A")
    git(vault, "commit", "-q", "-m", "demo vault")
    scopes = load_scope_map(DEMO / "scopes.toml")
    assert run_sync(db.dsn("sync"), vault, scopes).exit_code == 0

    base = db.one("gate_alice", "SELECT content_hash FROM mg.readable_notes WHERE path = 'Finance/budget.md'")
    assert db.run("gate_bob", "SELECT 1 FROM mg.readable_notes WHERE path = 'Finance/budget.md'") == []
    finance = propose(db, body="Set aside ten units for a rain barrel.", target="Finance/budget.md",
                      who="gate_alice", base_hash=base)
    public = propose(db, body="Add a column for rainfall.", target="Projects/garden-planner.md", who="gate_bob")

    env = {"MG_APPROVER_DSN": db.dsn("approver")}
    monkeypatch.setenv("COLUMNS", "160")  # `list` cuts its rows at the width it prints for: room for whole paths
    assert review.main(["list"], env) == 0
    listing = capsys.readouterr().out
    assert "Finance/budget.md" in listing and "Projects/garden-planner.md" in listing
    for pid in (finance, public):
        assert review.main(["approve", str(pid), "--revision", "1"], env) == 0

    assert writer.main([], {"MG_WRITER_DSN": db.dsn("writer"), "MG_VAULT_DIR": str(vault)}) == 0
    assert git(vault, "rev-list", "--count", "HEAD").strip() == "3"
    assert git(vault, "status", "--porcelain") == ""
    assert sync.main([], {"MG_SYNC_DSN": db.dsn("sync"), "MG_VAULT_DIR": str(vault),
                          "MG_SCOPES_FILE": str(DEMO / "scopes.toml")}) == 0

    budget = db.one("gate_alice", "SELECT content FROM mg.readable_notes WHERE path = 'Finance/budget.md'")
    assert f"<!-- memory-gate:proposal={finance} -->" in budget and "rain barrel" in budget
    planner = db.one("gate_bob", "SELECT content FROM mg.readable_notes WHERE path = 'Projects/garden-planner.md'")
    assert "Add a column for rainfall." in planner
    assert db.run("gate_bob", "SELECT path FROM mg.readable_notes WHERE path LIKE 'Finance/%'") == []
    assert db.run("gate_bob", "SELECT path FROM mg.search('barrel')") == []
    assert db.one("gate_bob", "SELECT execution FROM mg.my_proposals() WHERE id = %s", (public,)) == "written"
    assert (DEMO / "vault/Finance/budget.md").read_text(encoding="utf-8").count("memory-gate") == 0
