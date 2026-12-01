"""Writer: apply approved proposals to the vault folder, append-only, one at a time.

Start: memory-gate-writer [--once] [--max N] [--git | --no-git] [--require-base-hash] [--dry-run]
Configuration (environment):
    MG_WRITER_DSN   Postgres DSN of a LOGIN role that is a member of mg_writer (and nothing more). A superuser is
                    refused.
    MG_VAULT_DIR    the vault root folder (the same folder the sync reads).
    MG_LOG_LEVEL    DEBUG, INFO (default), WARNING, ERROR.

One run (`--once`, the only mode: run it from cron, a systemd timer or by hand) first resumes the items this role
claimed and never finished (mg.my_claims), then takes the write queue in proposal order. For each item:
mg.claim -> apply to the vault -> mg.mark_written(written_ref) or mg.mark_failed(reason). A claim lost to another
writer is skipped and counted, not an error.

What "apply" means (append-only; nothing in an existing note is ever changed or removed):

    <existing text, unchanged><separator: enough newlines for one blank line>
    <!-- memory-gate:proposal=ID -->
    ## Added via Memory Gate (YYYY-MM-DD UTC, proposal ID, from CONSUMER)

    <approved text, exactly as approved>
    <!-- /memory-gate:proposal=ID -->

A missing note is created with just the block (and its folders, inside the vault). See BLOCK_FORMAT_VERSION.

Checks, each one a failure with a reason code (the reason is visible to the approver, never to the proposer):
    bad_path, not_markdown    the target is absolute, has '..', a segment starting with '.' (.git, .obsidian),
                              control characters, or does not end in .md
    symlink                   a folder on the way or the note itself is a symbolic link (checked with lstat for
                              every component, then opened with O_NOFOLLOW relative to the parent folder)
    not_a_folder, is_directory, not_a_file, ambiguous_path (two spellings of one name, NFC and NFD)
    other_spelling            a component exists in the vault only under another spelling: the file system
                              folds upper and lower case, or a look-alike letter, onto it. The policy matched
                              the proposed spelling, so the write is refused instead of landing in that entry
    body_contains_marker      the text contains 'memory-gate:proposal=' or the heading 'Added via Memory Gate (',
                              also spelled with look-alikes (it could
                              fake a block; see validation.marker_form)
    target_missing            base_hash is set but the note does not exist
    stale_base                the note's sha256 differs from base_hash, or the note changed while being written
    base_hash_required        --require-base-hash and the proposal has no base_hash for an existing note
    too_large, not_text       the existing note is over MAX_NOTE_BYTES or not UTF-8
    block_altered             the note already has a block marked with this proposal's id whose text differs
    target_uncommitted        (git) the note has changes that are not committed
    git_failed                (git) add or commit failed: the note is restored and unstaged
    io_error                  the file system refused (the errno name is in the reason)

Writes are atomic: a hidden temporary file in the same folder, fsync, then rename over the note (an existing note
keeps its mode; a new note takes the permissions of its folder, without the execute bits, and is linked into place
without overwriting anything). The note is re-read
right before the rename, and if it changed in the meantime the write is retried (no base_hash) or fails stale_base.
Writers on the same vault and machine are serialised with flock on the vault folder.

Crash recovery: if a note already ends with the exact block of the item (marker, header line, same text), nothing
is written again and the item is marked written. This covers a crash between the write and mark_written.

Git (on with --git, off with --no-git, by default on when the vault is inside a git work tree): each write is
committed alone, `git add -- PATH` and `git commit -- PATH`, hooks disabled, author and committer
"Memory Gate writer <writer@memory-gate.invalid>", message "memory-gate: proposal ID from CONSUMER". written_ref is
the commit id; without git it is "sha256:<hash of the new file>". The run refuses to start (exit 2) when the work
tree has staged changes other than the notes of this writer's own unfinished claims.

Log: counts and proposal ids at INFO; paths at DEBUG only; never the text of a proposal or of a note.
Exit codes: 0 every item was written or marked failed; 1 something could not be finished (database error, or a
mark_written refused after the vault was changed: see the log); 2 configuration refused.
"""

from __future__ import annotations

import argparse
import errno
import fcntl
import hashlib
import logging
import os
import re
import secrets
import shutil
import stat
import subprocess
import sys
import unicodedata
from collections import Counter
from collections.abc import Callable, Iterator, Mapping
from contextlib import contextmanager
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import psycopg2
import psycopg2.extras

from .roles import RoleRefused, connect, db_error, vet_role
from .sync import note_path
from .terminal import neutralise
from .validation import RESERVED_MARKER
from .validation import contains_block_heading as _contains_block_heading
from .validation import contains_marker as _contains_marker

log = logging.getLogger("memory_gate.writer")

MARKER = RESERVED_MARKER  # "memory-gate:proposal="; also refused in proposals by validation.check_proposal
BLOCK_FORMAT_VERSION = 1
MAX_NOTE_BYTES = 16 * 1_048_576
GIT_NAME = "Memory Gate writer"
GIT_EMAIL = "writer@memory-gate.invalid"
UNKNOWN_CONSUMER = "unknown consumer"


def _folder_mode(dir_fd: int) -> int:
    """The permission bits of the folder a new entry is created in. A new folder gets the same, a new note the same
    without the execute bits: what the writer creates is as private as the place it is created in (a fixed 0644
    made a note readable by every local user inside a vault that was not)."""
    return stat.S_IMODE(os.fstat(dir_fd).st_mode) & 0o777


def _inherited_bits(dir_fd: int) -> int:
    """Set-group-ID and sticky bit of a folder, for a folder created in it. In a vault shared through a group the
    set-group-ID bit is what gives new notes the vault's group: a folder created without it would hold notes of
    the writer's own group, closed to the others or open to the wrong ones."""
    return stat.S_IMODE(os.fstat(dir_fd).st_mode) & (stat.S_ISGID | stat.S_ISVTX)


ATTEMPTS = 3  # re-reads when a note without base_hash changes while it is being written

# Lost claims: another writer took the item, or the approver changed it, between the queue read and the claim.
_LOST = {"MG409", "MG422", "MG423", "MG404"}
_BIDI = frozenset("\u200e\u200f\u061c\u202a\u202b\u202c\u202d\u202e\u2066\u2067\u2068\u2069")
_NO_HARDLINK = {errno.EPERM, errno.EXDEV, errno.EMLINK, errno.ENOTSUP, errno.EOPNOTSUPP}
_REASONS = {
    "bad_path": "the target path is not a plain relative path inside the vault",
    "not_markdown": "the target is not a .md note",
    "symlink": "a folder on the way or the note itself is a symbolic link",
    "not_a_folder": "a component of the target path is a file, not a folder",
    "is_directory": "the target is a folder",
    "not_a_file": "the target is not a regular file",
    "ambiguous_path": "two names in the vault match the target path (NFC and NFD spellings)",
    "other_spelling": "a folder or note on the target path exists only under another spelling (letter case or a "
                      "look-alike letter); use the spelling the vault has",
    "block_altered": "the note already has a block marked with this proposal's id, and it is not this proposal's "
                     "text (edited, or marked by hand): look at the note before deciding again",
    "body_contains_marker": "the text contains the reserved marker 'memory-gate:proposal=' or the heading of a "
                            "writer's block ('Added via Memory Gate (')",
    "target_missing": "base_hash is set but the note does not exist",
    "stale_base": "the note changed after the proposal",
    "base_hash_required": "the note exists and the proposal has no base_hash (--require-base-hash)",
    "too_large": "the note is too large",
    "not_text": "the note is not UTF-8 text",
    "target_uncommitted": "the note has changes that are not committed to git",
    "git_failed": "git failed; the note was left as it was before the write",
    "io_error": "the file system refused the write",
}


class WriterConfigError(RuntimeError):
    """The run cannot start. The message names the problem, never a DSN or a secret."""


class Refused(Exception):
    """An item cannot be applied. `code` is the reason code; `reason` is what mark_failed records."""

    def __init__(self, code: str, extra: str | None = None) -> None:
        self.code = code
        text = _REASONS.get(code, code)
        self.reason = f"{code}: {text}" + (f" ({extra})" if extra else "")
        super().__init__(self.reason)


class VaultBusy(Exception):
    """Another writer run holds the vault's lock on this machine."""


class _Changed(Exception):
    """The note changed between the read and the rename."""


# ------------------------------------------------------------------------------------------------- block format


def consumer_label(consumer: str | None) -> str:
    """The consumer as it appears in a header line or a commit message: one line, no controls, no marker."""
    label = neutralise(consumer or UNKNOWN_CONSUMER, single_line=True)
    label = re.sub(re.escape(MARKER), "memory-gate:proposal\\=", label, flags=re.IGNORECASE)
    return label.replace("-->", "--\\>")[:200]


def contains_marker(text: str) -> bool:
    """The same checks as validation.check_proposal: the marker and the heading of a block, also spelled with
    look-alikes."""
    return _contains_marker(text) or _contains_block_heading(text)


def render_block(proposal_id: int, body: str, consumer: str | None, when: datetime) -> str:
    """The block for one proposal, from its opening marker to the newline after the closing marker."""
    date = when.astimezone(UTC).strftime("%Y-%m-%d")
    return (
        f"<!-- {MARKER}{proposal_id} -->\n"
        f"## Added via Memory Gate ({date} UTC, proposal {proposal_id}, from {consumer_label(consumer)})\n"
        "\n"
        f"{body}\n"
        f"<!-- /{MARKER}{proposal_id} -->\n"
    )


def separator(existing: str) -> str:
    """Newlines to put before the block: one blank line after existing text, nothing in an empty note."""
    if not existing or existing.endswith("\n\n"):
        return ""
    return "\n" if existing.endswith("\n") else "\n\n"


def append_block(existing: str, block: str) -> str:
    return existing + separator(existing) + block


def find_block(text: str, proposal_id: int, body: str) -> bool | None:
    """Whether `text` already holds the block of this proposal, anywhere in the note.

    True: the whole block is there (any date and consumer in the header), so there is nothing to write. None: the
    note has no line that opens a block for this proposal. False: such a line is there, but what follows is not this
    proposal's block (someone edited it, or the line was put there by hand): appending a second block with the same
    id would be wrong, and so would calling the item written.

    The block need not be the last thing in the note. A write whose outcome was never recorded (a crash, or a
    claim released while the writer was still at work) can be followed by other writes to the same note before the
    item comes back; looking only at the end of the note then appended the same block twice."""
    opening = f"<!-- {MARKER}{proposal_id} -->\n"
    tail = f"\n{body}\n<!-- /{MARKER}{proposal_id} -->\n"
    seen = False
    start = text.find(opening)
    while start >= 0:
        if start == 0 or text[start - 1] == "\n":  # the marker is a line of its own
            seen = True
            header, sep, rest = text[start + len(opening):].partition("\n\n")
            if (sep and header.startswith("## Added via Memory Gate (") and header.endswith(")")
                    and "\n" not in header and ("\n" + rest).startswith(tail)):
                return True
        start = text.find(opening, start + 1)
    return False if seen else None


def is_block(text: str, proposal_id: int, body: str) -> bool:
    """True when `text` is exactly the block of this proposal, from its opening marker to the newline after the
    closing one, and nothing else."""
    opening = f"<!-- {MARKER}{proposal_id} -->\n"
    if not text.startswith(opening):
        return False
    header, sep, rest = text[len(opening):].partition("\n\n")
    return (bool(sep) and header.startswith("## Added via Memory Gate (") and header.endswith(")")
            and "\n" not in header and rest == f"{body}\n<!-- /{MARKER}{proposal_id} -->\n")


def ends_with_block(text: str, proposal_id: int, body: str) -> bool:
    """True when `text` ends with the block of this proposal (any date and consumer in the header)."""
    tail = f"\n{body}\n<!-- /{MARKER}{proposal_id} -->\n"
    return text.endswith(tail) and find_block(text[text.rfind(f"<!-- {MARKER}{proposal_id} -->\n"):],
                                              proposal_id, body) is True


# ---------------------------------------------------------------------------------------------- path resolution


def split_target(target: str) -> list[str]:
    """Shape checks on a target path; returns its NFC segments. Raises Refused(bad_path | not_markdown)."""
    if not isinstance(target, str) or target.startswith("/"):
        raise Refused("bad_path", "absolute")
    path = note_path(target)  # NFC, plus the same shape rules as the proposals table and the sync
    if path is None:
        raise Refused("bad_path")
    segments = path.split("/")
    if any(s.startswith(".") for s in segments):
        raise Refused("bad_path", "hidden segment")
    if any(ch in _BIDI for ch in path):  # a file name that reads differently from what it is
        raise Refused("bad_path", "bidi control character")
    if not segments[-1].lower().endswith(".md"):
        raise Refused("not_markdown")
    return segments


def _lstat(name: str, dir_fd: int) -> os.stat_result | None:
    try:
        return os.stat(name, dir_fd=dir_fd, follow_symlinks=False)
    except FileNotFoundError:
        return None


def _entry(dir_fd: int, segment: str) -> tuple[str, os.stat_result] | None:
    """The on-disk name of `segment` in the folder, matched like the sync matches names (NFC), and its lstat.

    An exact NFC match among the entries wins; two entries that both normalise to `segment` are ambiguous. None
    when the folder has no such entry.

    With no entry spelled like the segment, the name must not resolve either. If it does, the file system folded
    it onto an entry with another spelling: letter case, or a compatibility letter (on APFS U+017F, the long s,
    opens the entry spelled with "s"). The policy rules were matched against the proposed spelling, with the
    database's own idea of lower case, so that entry may be one the proposal was not allowed to reach."""
    matches = [n for n in os.listdir(dir_fd) if unicodedata.normalize("NFC", n) == segment]
    if len(matches) > 1:
        raise Refused("ambiguous_path")
    if not matches:
        if _lstat(segment, dir_fd) is not None:
            raise Refused("other_spelling")
        return None
    st = _lstat(matches[0], dir_fd)
    return None if st is None else (matches[0], st)


def _open_folder(name: str, dir_fd: int, expected: os.stat_result) -> int:
    try:
        fd = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=dir_fd)
    except OSError as exc:
        if exc.errno in (errno.ELOOP, errno.ENOTDIR):
            raise Refused("symlink") from None
        raise
    st = os.fstat(fd)
    if (st.st_dev, st.st_ino) != (expected.st_dev, expected.st_ino) or not stat.S_ISDIR(st.st_mode):
        os.close(fd)  # swapped between lstat and open
        raise Refused("symlink")
    return fd


@dataclass
class Location:
    """Where a target lives. `dir_fd` is the deepest existing folder on the way (the note's folder when every
    folder exists); `missing` are the folders still to create below it; `name` is the note's on-disk name."""

    dir_fd: int
    missing: list[str]
    name: str
    stat: os.stat_result | None  # the note's lstat, None when it does not exist
    rel: str  # on-disk relative path (POSIX), for git and DEBUG logs

    @property
    def exists(self) -> bool:
        return self.stat is not None

    def close(self) -> None:
        try:
            os.close(self.dir_fd)
        except OSError:
            pass


def locate(root_fd: int, target: str) -> Location:
    """Resolve `target` inside the vault, component by component, never following a symlink."""
    segments = split_target(target)
    dir_fd = os.dup(root_fd)
    on_disk: list[str] = []
    try:
        for i, segment in enumerate(segments[:-1]):
            found = _entry(dir_fd, segment)
            if found is None:
                rest = segments[i:-1]
                return Location(dir_fd, rest, segments[-1], None, "/".join(on_disk + segments[i:]))
            name, st = found
            if stat.S_ISLNK(st.st_mode):
                raise Refused("symlink")
            if not stat.S_ISDIR(st.st_mode):
                raise Refused("not_a_folder")
            child = _open_folder(name, dir_fd, st)
            os.close(dir_fd)
            dir_fd = child
            on_disk.append(name)
        found = _entry(dir_fd, segments[-1])
        if found is None:
            return Location(dir_fd, [], segments[-1], None, "/".join(on_disk + [segments[-1]]))
        name, st = found
        if stat.S_ISLNK(st.st_mode):
            raise Refused("symlink")
        if stat.S_ISDIR(st.st_mode):
            raise Refused("is_directory")
        if not stat.S_ISREG(st.st_mode):
            raise Refused("not_a_file")
        return Location(dir_fd, [], name, st, "/".join(on_disk + [name]))
    except BaseException:
        os.close(dir_fd)
        raise


def read_note(loc: Location) -> bytes | None:
    """The note's bytes (None when it does not exist), opened with O_NOFOLLOW relative to its folder."""
    if loc.missing:
        return None
    try:
        fd = os.open(loc.name, os.O_RDONLY | os.O_NOFOLLOW, dir_fd=loc.dir_fd)
    except FileNotFoundError:
        return None
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise Refused("symlink") from None
        raise
    with os.fdopen(fd, "rb") as fh:
        st = os.fstat(fh.fileno())
        if stat.S_ISDIR(st.st_mode):
            raise Refused("is_directory")
        if not stat.S_ISREG(st.st_mode):
            raise Refused("not_a_file")
        data = fh.read(MAX_NOTE_BYTES + 1)
    if len(data) > MAX_NOTE_BYTES:
        raise Refused("too_large")
    return data


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


@dataclass(frozen=True)
class Inspection:
    """Read-only view of a target, for `memory-gate-review show --vault`."""

    refused: str | None  # reason when the writer would refuse the path
    exists: bool = False
    sha256: str | None = None


def inspect(vault: Path, target: str) -> Inspection:
    """Whether the writer accepts the target path, whether the note exists and its sha256. Changes nothing."""
    try:
        root_fd = os.open(vault, os.O_RDONLY | os.O_DIRECTORY)
    except OSError:
        return Inspection(refused="the vault folder cannot be opened")
    try:
        loc = locate(root_fd, target)
        try:
            data = read_note(loc)
        finally:
            loc.close()
    except Refused as exc:
        return Inspection(refused=exc.reason)
    except OSError as exc:
        return Inspection(refused=f"io_error: {_REASONS['io_error']} ({errno.errorcode.get(exc.errno or 0, '?')})")
    finally:
        os.close(root_fd)
    return Inspection(refused=None, exists=data is not None, sha256=None if data is None else sha256_hex(data))


# ------------------------------------------------------------------------------------------------------- items


@dataclass
class Item:
    proposal_id: int
    revision: int
    target_path: str
    body: str
    base_hash: str | None
    consumer: str | None
    resumed: bool = False


@dataclass
class Applied:
    ref: str
    already: bool = False  # the block was already there (crash recovery): nothing written


@dataclass
class Plan:
    """What would happen to an item (dry run)."""

    action: str  # "write", "already_present" or "fail"
    reason: str | None = None


# --------------------------------------------------------------------------------------------------------- git


class GitError(RuntimeError):
    pass


def _git_env() -> dict[str, str]:
    env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
    env.update(
        GIT_TERMINAL_PROMPT="0",
        GIT_LITERAL_PATHSPECS="1",  # a note named ':(glob)*.md' is a file name, not a pathspec
        GIT_AUTHOR_NAME=GIT_NAME,
        GIT_AUTHOR_EMAIL=GIT_EMAIL,
        GIT_COMMITTER_NAME=GIT_NAME,
        GIT_COMMITTER_EMAIL=GIT_EMAIL,
        LC_ALL="C",
    )
    return env


class Git:
    """git in the vault work tree. Hooks, signing, fsmonitor and automatic maintenance are off for every call.

    Automatic maintenance: after a commit git may start `git gc --auto` (or `git maintenance run --auto`) in the
    background. In a repository with many loose objects, as right after a vault's first `git add`, every commit of
    a run started one more, they ran side by side and each wrote its own pack: 200 writes filled a disk. The
    writer never starts it; packing the vault's repository is the owner's job (`git gc`, see the docs)."""

    def __init__(self, vault: Path, executable: str = "git") -> None:
        self.vault = vault
        self.executable = executable

    def run(self, *args: str, check: bool = True) -> subprocess.CompletedProcess:
        cmd = [
            self.executable, "-C", str(self.vault),
            "-c", "core.hooksPath=/dev/null", "-c", "commit.gpgsign=false", "-c", "core.fsmonitor=false",
            "-c", "gc.auto=0", "-c", "maintenance.auto=false",
            *args,
        ]
        proc = subprocess.run(cmd, capture_output=True, env=_git_env(), timeout=120, check=False)
        if check and proc.returncode != 0:
            # The command name only: git's own messages can quote paths.
            raise GitError(f"git {args[0]} failed with exit code {proc.returncode}")
        return proc

    @staticmethod
    def detect(vault: Path, executable: str = "git") -> bool:
        if shutil.which(executable) is None:
            return False
        try:
            proc = Git(vault, executable).run("rev-parse", "--is-inside-work-tree", check=False)
        except (OSError, subprocess.SubprocessError):
            return False
        return proc.returncode == 0 and proc.stdout.strip() == b"true"

    def prefix(self) -> str:
        """The vault's path inside the repository ('' at the top level), with a trailing '/'."""
        return self.run("rev-parse", "--show-prefix").stdout.decode("utf-8", "surrogateescape").strip()

    def staged(self) -> list[str]:
        """Repository-relative paths with staged changes."""
        out = self.run("diff", "--cached", "--name-only", "-z", "--no-renames").stdout
        return [p.decode("utf-8", "surrogateescape") for p in out.split(b"\0") if p]

    def dirty(self, rel: str) -> bool:
        """The note differs from HEAD in the index or the work tree, or is untracked."""
        out = self.run("status", "--porcelain=v1", "-z", "--untracked-files=all", "--ignored=no", "--", rel).stdout
        return bool(out.strip(b"\0"))

    def has_head(self) -> bool:
        return self.run("rev-parse", "--verify", "-q", "HEAD", check=False).returncode == 0

    def commit(self, rel: str, message: str) -> str:
        self.run("add", "--", rel)
        self.run("commit", "-q", "--no-verify", "-m", message, "--", rel)
        return self.head()

    def head(self) -> str:
        return self.run("rev-parse", "HEAD").stdout.decode().strip()

    def last_commit_of(self, rel: str) -> str | None:
        out = self.run("log", "-1", "--format=%H", "--", rel, check=False).stdout.decode().strip()
        return out or None

    def head_bytes(self, rel: str) -> bytes | None:
        """The note as of the last commit, or None when it is not in it (a new note, or a repository without one)."""
        proc = self.run("show", f"HEAD:./{rel}", check=False)
        return proc.stdout if proc.returncode == 0 else None

    def commit_that_added(self, rel: str, text: str) -> str | None:
        """The newest commit that changed how often `text` occurs in the note: for a block's opening marker, the
        commit that wrote the block."""
        out = self.run("log", "-1", "--format=%H", f"-S{text}", "--", rel, check=False).stdout.decode().strip()
        return out or None

    def unstage(self, rel: str) -> None:
        if self.has_head():
            self.run("reset", "-q", "--", rel, check=False)
        else:
            self.run("rm", "--cached", "-q", "--ignore-unmatch", "--", rel, check=False)


def commit_message(item: Item) -> str:
    return f"memory-gate: proposal {item.proposal_id} from {consumer_label(item.consumer)}"


# ------------------------------------------------------------------------------------------------------- vault


class Vault:
    """The vault folder, opened once. Every operation is relative to the root folder descriptor."""

    def __init__(self, root: Path, *, git: Git | None = None, require_base_hash: bool = False) -> None:
        try:
            self.root_fd = os.open(root, os.O_RDONLY | os.O_DIRECTORY)
        except OSError:
            raise WriterConfigError("MG_VAULT_DIR is not a readable folder") from None
        self.root = root
        self.git = git
        self.require_base_hash = require_base_hash

    def close(self) -> None:
        os.close(self.root_fd)

    @contextmanager
    def locked(self) -> Iterator[None]:
        """One writer run at a time on this vault and this machine (flock on the root folder, held for the whole
        run). Raises VaultBusy at once when another run holds it.

        For the whole run, not for each write: a second writer with the same database role would otherwise read
        the first one's open claims in mg.my_claims and "resume" items that are being written right now."""
        try:
            fcntl.flock(self.root_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise VaultBusy from None
        try:
            yield
        finally:
            fcntl.flock(self.root_fd, fcntl.LOCK_UN)

    # -- checks shared by plan() and apply()

    def _check(self, item: Item, loc: Location, data: bytes | None) -> str:
        """Checks before writing; returns the current text ('' for a new note). Raises Refused."""
        if data is None:
            if item.base_hash:
                raise Refused("target_missing")
            return ""
        if item.base_hash and sha256_hex(data) != item.base_hash:
            raise Refused("stale_base")
        if not item.base_hash and self.require_base_hash:
            raise Refused("base_hash_required")
        try:
            text = data.decode("utf-8")
        except UnicodeDecodeError:
            raise Refused("not_text") from None
        if "\x00" in text:
            raise Refused("not_text")
        return text

    def _already(self, item: Item, data: bytes | None) -> bool:
        if data is None:
            return False
        try:
            found = find_block(data.decode("utf-8"), item.proposal_id, item.body)
        except UnicodeDecodeError:
            return False
        if found is False:
            raise Refused("block_altered")
        return found is True

    def plan(self, item: Item) -> Plan:
        """Dry run: what apply() would do, without creating, writing or committing anything."""
        try:
            if contains_marker(item.body):
                raise Refused("body_contains_marker")
            loc = locate(self.root_fd, item.target_path)
            try:
                data = read_note(loc)
                if self._already(item, data):
                    return Plan("already_present")
                self._check(item, loc, data)
                if self.git and data is not None and self.git.dirty(loc.rel):
                    raise Refused("target_uncommitted")
            finally:
                loc.close()
        except Refused as exc:
            return Plan("fail", exc.reason)
        except OSError as exc:
            return Plan("fail", Refused("io_error", errno.errorcode.get(exc.errno or 0, type(exc).__name__)).reason)
        except (GitError, subprocess.SubprocessError):
            return Plan("fail", Refused("git_failed", "git status").reason)
        return Plan("write")

    # -- apply

    def apply(self, item: Item, now: datetime, still_claimed: Callable[[], bool] = lambda: True) -> Applied:
        """Append the item's block to its note. Raises Refused (mark the item failed) or OSError/GitError."""
        if contains_marker(item.body):
            raise Refused("body_contains_marker")
        for attempt in range(ATTEMPTS):
            loc = locate(self.root_fd, item.target_path)
            try:
                log.debug("proposal %d: target %s", item.proposal_id, loc.rel)
                data = read_note(loc)
                if self._already(item, data):
                    return Applied(ref=self._ref_for_existing(item, loc, data), already=True)
                text = self._check(item, loc, data)
                if self.git and data is not None and self.git.dirty(loc.rel):
                    raise Refused("target_uncommitted")
                new = append_block(text, render_block(item.proposal_id, item.body, item.consumer, now))
                if not still_claimed():
                    raise _Lost()
                new_bytes = new.encode("utf-8")
                try:
                    created = self._write(loc, data, new_bytes)
                except _Changed:
                    if item.base_hash or attempt == ATTEMPTS - 1:
                        raise Refused("stale_base") from None
                    log.debug("proposal %d: the note changed during the write; reading it again", item.proposal_id)
                    continue
                try:
                    if self.git is None:
                        return Applied(ref=f"sha256:{sha256_hex(new_bytes)}")
                    try:
                        return Applied(ref=self.git.commit(loc.rel, commit_message(item)))
                    except (GitError, OSError, subprocess.SubprocessError):
                        self._restore(loc, data, new_bytes, created)
                        raise Refused("git_failed") from None
                finally:
                    _close_folders(created)
            finally:
                loc.close()
        raise Refused("stale_base")  # not reached

    def _ref_for_existing(self, item: Item, loc: Location, data: bytes) -> str:
        """written_ref for a block that is already in the note (crash recovery)."""
        if self.git is None:
            return f"sha256:{sha256_hex(data)}"
        if self.git.dirty(loc.rel):
            # The write happened and its commit did not. Committed here only when the block is all that separates
            # the note from its last commit: anything else in the difference is someone's uncommitted edit, which
            # is not this proposal's to commit under its name.
            committed = self.git.head_bytes(loc.rel)
            try:
                text = data.decode("utf-8")
                before = "" if committed is None else committed.decode("utf-8")
            except UnicodeDecodeError:
                raise Refused("target_uncommitted") from None
            added = text[len(before):].lstrip("\n") if text.startswith(before) else ""
            if not is_block(added, item.proposal_id, item.body):
                raise Refused("target_uncommitted")
            try:
                return self.git.commit(loc.rel, commit_message(item))
            except (GitError, OSError, subprocess.SubprocessError):
                self.git.unstage(loc.rel)
                raise Refused("git_failed") from None
        # The block may sit in the middle of the note by now, under later commits: its own commit is the one that
        # brought its marker in, not the note's latest.
        marker = f"<!-- {MARKER}{item.proposal_id} -->"
        return (self.git.commit_that_added(loc.rel, marker) or self.git.last_commit_of(loc.rel)
                or f"sha256:{sha256_hex(data)}")

    def _make_folders(self, loc: Location) -> list[tuple[int, str]]:
        """Create the missing folders; loc.dir_fd becomes the note's folder. Returns (parent fd, name) pairs of
        the folders created, deepest last, for cleanup."""
        created: list[tuple[int, str]] = []
        try:
            for name in loc.missing:
                mode, special, made = _folder_mode(loc.dir_fd), _inherited_bits(loc.dir_fd), False
                try:
                    os.mkdir(name, mode, dir_fd=loc.dir_fd)
                    made = True
                    created.append((os.dup(loc.dir_fd), name))
                except FileExistsError:
                    # Created meanwhile by someone else: fine when it is spelled like this, checked like any folder
                    # below. Under another spelling it is a different entry of the vault (see _entry).
                    if not any(unicodedata.normalize("NFC", n) == name for n in os.listdir(loc.dir_fd)):
                        raise Refused("other_spelling") from None
                st = _lstat(name, loc.dir_fd)
                if st is None or stat.S_ISLNK(st.st_mode):
                    raise Refused("symlink")
                if not stat.S_ISDIR(st.st_mode):
                    raise Refused("not_a_folder")
                child = _open_folder(name, loc.dir_fd, st)
                if made:
                    # Exactly the bits of the folder it is in: mkdir alone narrows them by the umask of this
                    # process, and a folder more private than its vault is closed to the sync or to a person who
                    # reads there. A chmod with the permission bits alone would also clear the set-group-ID bit
                    # that mkdir inherits on Linux.
                    try:
                        _chmod_folder(child, mode, special)
                    except BaseException:
                        os.close(child)
                        raise
                os.close(loc.dir_fd)
                loc.dir_fd = child
        except BaseException:
            # What was created on the way is taken back: an empty folder left behind would be a change to the
            # vault that no proposal asked for.
            _remove_folders(created)
            _close_folders(created)
            raise
        loc.missing = []
        return created

    def _write(self, loc: Location, old: bytes | None, new: bytes) -> list[tuple[int, str]]:
        """Atomic write of `new` over the note, which must still hold `old` (None: must still not exist).
        Returns the folders created on the way (parent descriptor, name): the caller closes them with
        _close_folders. On failure they are removed and closed here."""
        created = self._make_folders(loc) if loc.missing else []
        try:
            mode = (_folder_mode(loc.dir_fd) & 0o666) | 0o600 if old is None else stat.S_IMODE(loc.stat.st_mode)
            tmp: str | None = f".mg-{secrets.token_hex(6)}.tmp"  # hidden: the sync never copies it
            fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=loc.dir_fd)
            try:
                with os.fdopen(fd, "wb") as fh:
                    fh.write(new)
                    fh.flush()
                    os.fchmod(fh.fileno(), mode)
                    os.fsync(fh.fileno())
                # Re-read right before the rename: someone may have edited the note since we read it.
                if old is None:
                    if _lstat(loc.name, loc.dir_fd) is not None:
                        raise _Changed()
                    self._link_new(loc, tmp)
                else:
                    if read_note(loc) != old:
                        raise _Changed()
                    os.rename(tmp, loc.name, src_dir_fd=loc.dir_fd, dst_dir_fd=loc.dir_fd)
                    tmp = None
            finally:
                if tmp is not None:
                    try:
                        os.unlink(tmp, dir_fd=loc.dir_fd)
                    except FileNotFoundError:
                        pass
            os.fsync(loc.dir_fd)
        except BaseException:
            _remove_folders(created)
            _close_folders(created)
            raise
        return created

    @staticmethod
    def _link_new(loc: Location, tmp: str) -> None:
        """Put a new note in place without overwriting a file that appeared meanwhile."""
        try:
            os.link(tmp, loc.name, src_dir_fd=loc.dir_fd, dst_dir_fd=loc.dir_fd, follow_symlinks=False)
        except FileExistsError:
            raise _Changed() from None
        except OSError as exc:
            if exc.errno not in _NO_HARDLINK:
                raise
            # No hard links on this file system: last check, then rename (a tiny window remains).
            if _lstat(loc.name, loc.dir_fd) is not None:
                raise _Changed() from None
            os.rename(tmp, loc.name, src_dir_fd=loc.dir_fd, dst_dir_fd=loc.dir_fd)

    def _restore(self, loc: Location, old: bytes | None, new: bytes, created: list[tuple[int, str]]) -> None:
        """Undo a write whose commit failed, but only if the note still holds what we wrote; then unstage it."""
        try:
            if read_note(loc) != new:
                log.warning("the note changed after a failed commit: left as it is")
            elif old is None:
                os.unlink(loc.name, dir_fd=loc.dir_fd)
                _remove_folders(created)
            else:
                loc.stat = os.stat(loc.name, dir_fd=loc.dir_fd, follow_symlinks=False)
                _close_folders(self._write(loc, new, old))
        except (OSError, Refused, _Changed) as exc:
            log.error("could not restore a note after a failed commit (%s)", type(exc).__name__)
        if self.git is not None:
            try:
                self.git.unstage(loc.rel)
            except (GitError, OSError, subprocess.SubprocessError):
                log.error("could not unstage a note after a failed commit")


def _chmod_folder(fd: int, mode: int, special: int) -> None:
    """Permission bits plus the inherited special bits. Some systems refuse the set-group-ID bit to a process
    that is not in the folder's group: then the permission bits alone, which is what mkdir would have left."""
    if special:
        try:
            os.fchmod(fd, mode | special)
            return
        except PermissionError:
            pass
    os.fchmod(fd, mode)


def _remove_folders(created: list[tuple[int, str]]) -> None:
    """Remove folders created for a new note, deepest first (only if empty)."""
    for parent, name in reversed(created):
        try:
            os.rmdir(name, dir_fd=parent)
        except OSError:
            pass


def _close_folders(created: list[tuple[int, str]]) -> None:
    for parent, _ in created:
        try:
            os.close(parent)
        except OSError:
            pass
    created.clear()


class _Lost(Exception):
    """The claim is no longer ours (released as stale or taken over) before the vault was touched."""


# ------------------------------------------------------------------------------------------------- the run


@dataclass
class Result:
    written: int = 0
    already_present: int = 0  # part of written: block found in place (crash recovery), nothing written
    failed: Counter = field(default_factory=Counter)  # by reason code
    skipped: int = 0  # claims lost to another writer or to the approver
    resumed: int = 0
    errors: int = 0
    dry_run: bool = False
    busy: bool = False  # another run held the vault's lock: this one did nothing
    would: Counter = field(default_factory=Counter)  # dry run: write, already_present, fail:<code>
    written_ids: list[int] = field(default_factory=list)
    failed_ids: list[int] = field(default_factory=list)

    @property
    def exit_code(self) -> int:
        return 1 if self.errors else 0

    def summary(self) -> str:
        if self.dry_run:
            parts = " ".join(f"{k}={v}" for k, v in sorted(self.would.items())) or "nothing"
            return f"dry run, nothing claimed or written: {parts}"
        if self.busy:
            return "writer did nothing: another writer run holds this vault"
        failed = sum(self.failed.values())
        by_reason = ",".join(f"{k}={v}" for k, v in sorted(self.failed.items()))
        line = (
            f"writer finished: written={self.written} (already_present={self.already_present}) failed={failed}"
            f"{' (' + by_reason + ')' if by_reason else ''} skipped={self.skipped} resumed={self.resumed} "
            f"errors={self.errors}"
        )
        if self.written_ids:
            line += " written_ids=" + ",".join(map(str, self.written_ids))
        if self.failed_ids:
            line += " failed_ids=" + ",".join(map(str, self.failed_ids))
        return line


def _items(cur: Any, query: str, resumed: bool) -> list[Item]:
    cur.execute(query)
    return [
        Item(
            proposal_id=r["proposal_id"],
            revision=r["revision"],
            target_path=r["target_path"],
            body=r["body"],
            base_hash=r["base_hash"],
            consumer=r.get("consumer"),
            resumed=resumed,
        )
        for r in cur.fetchall()
    ]


def _pgcode(exc: psycopg2.Error) -> str:
    return getattr(exc, "pgcode", None) or "-"


def _check_staged(git: Git, own_targets: list[str], vault: Vault) -> None:
    """Refuse to run when the work tree has staged changes, except notes of this writer's unfinished claims."""
    staged = git.staged()
    if not staged:
        return
    prefix = git.prefix()
    allowed: set[str] = set()
    for target in own_targets:
        try:
            loc = locate(vault.root_fd, target)
        except (Refused, OSError):
            continue
        allowed.add(prefix + loc.rel)
        loc.close()
    if set(staged) - allowed:
        raise WriterConfigError(
            f"the vault work tree has {len(set(staged) - allowed)} staged change(s): commit or unstage them first "
            "(the writer commits one note at a time and must not include anything else)"
        )


def run_writer(
    dsn: str,
    vault_dir: Path,
    *,
    git: bool | None = None,
    dry_run: bool = False,
    max_items: int | None = None,
    require_base_hash: bool = False,
    now: Callable[[], datetime] = lambda: datetime.now(UTC),
    git_executable: str = "git",
) -> Result:
    """One writer run. Raises WriterConfigError when the run is refused before anything is claimed."""
    if not vault_dir.is_dir():
        raise WriterConfigError("MG_VAULT_DIR is not a readable folder")
    detected = Git.detect(vault_dir, git_executable) if git is not False else False
    use_git = detected if git is None else git
    if use_git and not detected:
        raise WriterConfigError("--git was given but MG_VAULT_DIR is not inside a git work tree (or git is missing)")
    try:
        conn = connect(dsn, "MG_WRITER_DSN", "memory-gate-writer")
    except RoleRefused as exc:
        raise WriterConfigError(str(exc)) from None

    result = Result(dry_run=dry_run)
    vault: Vault | None = None
    try:
        with conn.cursor() as plain:
            try:
                vet_role(plain, "mg_writer", "MG_WRITER_DSN")
            except RoleRefused as exc:
                raise WriterConfigError(str(exc)) from None
        cur = conn.cursor(cursor_factory=psycopg2.extras.RealDictCursor)
        vault = Vault(vault_dir, git=Git(vault_dir, git_executable) if use_git else None,
                      require_base_hash=require_base_hash)
        log.info("writer starting: git=%s dry_run=%s require_base_hash=%s", "on" if use_git else "off",
                 dry_run, require_base_hash)

        if dry_run:  # reads only: no lock, so that a plan can be made while a run is at work
            _run_items(cur, vault, result, dry_run, max_items, now)
        else:
            try:
                with vault.locked():
                    _run_items(cur, vault, result, dry_run, max_items, now)
            except VaultBusy:
                result.busy = True
                log.info("another writer run holds this vault: nothing claimed, nothing written")
    except psycopg2.Error as exc:
        db_error(log, exc, "writer")
        result.errors += 1
    finally:
        if vault is not None:
            vault.close()
        conn.close()
    return result


def _run_items(cur: Any, vault: Vault, result: Result, dry_run: bool, max_items: int | None,
               now: Callable[[], datetime]) -> None:
    resumed = _items(cur, "SELECT * FROM mg.my_claims ORDER BY proposal_id", resumed=True)
    if vault.git is not None:
        _check_staged(vault.git, [i.target_path for i in resumed], vault)
    queued = _items(cur, "SELECT * FROM mg.write_queue ORDER BY proposal_id", resumed=False)
    handled = 0
    for item in resumed + queued:
        if max_items is not None and handled >= max_items:
            break
        handled += 1
        if dry_run:
            plan = vault.plan(item)
            key = plan.action if plan.action != "fail" else f"fail:{plan.reason.split(':', 1)[0]}"
            result.would[key] += 1
            log.info("dry run: proposal %d would %s", item.proposal_id, key.replace("fail:", "fail with "))
            continue
        _process(cur, vault, item, result, now)


def _process(cur: Any, vault: Vault, item: Item, result: Result, now: Callable[[], datetime]) -> None:
    pid = item.proposal_id
    if item.resumed:
        result.resumed += 1
        revision = item.revision
        log.info("proposal %d: resuming an unfinished claim", pid)
    else:
        try:
            cur.execute("SELECT mg.claim(%s, %s) AS revision", (pid, item.revision))
            revision = cur.fetchone()["revision"]
        except psycopg2.Error as exc:
            if _pgcode(exc) in _LOST:
                result.skipped += 1
                log.info("proposal %d: claim lost (sqlstate=%s), skipped", pid, _pgcode(exc))
                return
            raise

    def still_claimed() -> bool:
        cur.execute("SELECT 1 FROM mg.my_claims WHERE proposal_id = %s AND revision = %s", (pid, revision))
        return cur.fetchone() is not None

    try:
        applied = vault.apply(item, now(), still_claimed)
    except _Lost:
        result.skipped += 1
        log.warning("proposal %d: the claim was released before the write; vault not touched", pid)
        return
    except Refused as exc:
        _finish(cur, pid, revision, result, failed=exc)
        return
    except (GitError, subprocess.SubprocessError):
        _finish(cur, pid, revision, result, failed=Refused("git_failed", "git status"))
        return
    except OSError as exc:
        name = errno.errorcode.get(exc.errno or 0, type(exc).__name__)
        _finish(cur, pid, revision, result, failed=Refused("io_error", name))
        return
    _finish(cur, pid, revision, result, applied=applied)


def _finish(cur: Any, pid: int, revision: int, result: Result, *, applied: Applied | None = None,
            failed: Refused | None = None) -> None:
    try:
        if applied is not None:
            cur.execute("SELECT mg.mark_written(%s, %s, %s)", (pid, revision, applied.ref))
            result.written += 1
            result.written_ids.append(pid)
            if applied.already:
                result.already_present += 1
            log.info("proposal %d: written%s", pid, " (block already present)" if applied.already else "")
        else:
            cur.execute("SELECT mg.mark_failed(%s, %s, %s)", (pid, revision, failed.reason))
            result.failed[failed.code] += 1
            result.failed_ids.append(pid)
            log.info("proposal %d: failed %s", pid, failed.code)
    except psycopg2.Error as exc:
        result.errors += 1
        # The vault may already hold the block: a later run finds it in place and marks the item written.
        log.error("proposal %d: the database refused to record the outcome (sqlstate=%s)%s", pid, _pgcode(exc),
                  "; the vault was changed" if applied is not None and not applied.already else "")


# ---------------------------------------------------------------------------------------------------------- CLI


def _require(env: Mapping[str, str], key: str) -> str:
    value = env.get(key, "").strip()
    if not value:
        raise WriterConfigError(f"{key} is missing or empty")
    return value


def main(argv: list[str] | None = None, env: Mapping[str, str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="memory-gate-writer",
        description="Apply approved Memory Gate proposals to the vault, append-only (configuration from "
        "MG_WRITER_DSN and MG_VAULT_DIR).",
    )
    parser.add_argument("--once", action="store_true", help="process the queue once and exit (the default)")
    parser.add_argument("--max", type=int, metavar="N", help="handle at most N items in this run")
    group = parser.add_mutually_exclusive_group()
    group.add_argument("--git", dest="git", action="store_true", default=None,
                       help="commit each write (default: on when the vault is inside a git work tree)")
    group.add_argument("--no-git", dest="git", action="store_false", help="never use git")
    parser.add_argument("--require-base-hash", action="store_true",
                        help="fail proposals without base_hash when the target note exists")
    parser.add_argument("--dry-run", action="store_true", help="claim nothing, write nothing, report the plan")
    args = parser.parse_args(argv)
    env = os.environ if env is None else env

    level = env.get("MG_LOG_LEVEL", "INFO").strip().upper() or "INFO"
    if level not in ("DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"):
        print("memory-gate-writer: MG_LOG_LEVEL must be DEBUG, INFO, WARNING, ERROR or CRITICAL", file=sys.stderr)
        return 2
    logging.basicConfig(level=level, format="%(asctime)s %(levelname)s %(name)s %(message)s")
    log.setLevel(level)
    if args.max is not None and args.max < 1:
        log.error("refused: --max must be at least 1")
        return 2

    try:
        dsn = _require(env, "MG_WRITER_DSN")
        vault = Path(_require(env, "MG_VAULT_DIR"))
        result = run_writer(dsn, vault, git=args.git, dry_run=args.dry_run, max_items=args.max,
                            require_base_hash=args.require_base_hash)
    except WriterConfigError as exc:
        log.error("refused: %s", exc)
        return 2
    (log.warning if result.exit_code else log.info)("%s", result.summary())
    return result.exit_code


def cli() -> None:
    sys.exit(main())


if __name__ == "__main__":
    cli()
