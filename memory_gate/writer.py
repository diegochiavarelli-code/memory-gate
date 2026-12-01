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
                              (other bytes, or another file under the same name)
    base_hash_required        --require-base-hash and the proposal has no base_hash for an existing note
    too_large, not_text       the existing note is over MAX_NOTE_BYTES or not UTF-8
    block_altered             the note already has a block marked with this proposal's id whose text or header
                              line differs
    target_uncommitted        (git) the note differs from the last commit: changed, not tracked yet, in the
                              commit and missing from the folder, or renamed (git has the note, or a folder on the
                              way to it, under another letter case than the folder has)
    git_failed                (git) the commit could not be made, the branch moved meanwhile, or git holds the
                              path under another spelling by then: the note is restored
    io_error                  the file system refused (the errno name is in the reason)

Writes are atomic: a hidden temporary file in the same folder, fsync, then rename over the note (an existing note
keeps its nine permission bits and no set-user-ID, set-group-ID or sticky bit; a new note takes the permissions of
its folder, without the execute bits, and is linked into place without overwriting anything). The note is opened
without following a link and without waiting (a FIFO put in its place is refused, not waited for), and it must be
the file the lookup found. It is re-read right before the rename, and if it changed in the meantime (other bytes,
or another file under its name) the write is retried (no base_hash) or fails stale_base.
Writers on the same vault and machine are serialised with flock on the vault folder.

Crash recovery: if a note already holds the exact block of the item (marker, the header line the writer writes for
this proposal and this consumer, whatever its date, and the same text), nothing is written again and the item is
marked written. This covers a crash between the write and mark_written.

Git (on with --git, off with --no-git, by default on when the vault is inside a git work tree): each write is
committed alone, and the commit is built from the bytes the writer wrote, not from what the note's file holds a
moment later: `git hash-object` of those bytes, a tree made in a temporary index from the commit the checks saw,
`git commit-tree`, then `git update-ref`, which moves the branch only if it is still at that commit. The work
tree's own index is brought in step for that one path at the very end. Hooks disabled, author and committer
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
import tempfile
import time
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
INDEX_ATTEMPTS = 3  # tries to bring git's index in step after a commit (another git command may hold its lock)
INDEX_RETRY_SECONDS = 0.3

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
                     "text under this proposal's header (edited, or marked by hand): look at the note before "
                     "deciding again",
    "body_contains_marker": "the text contains the reserved marker 'memory-gate:proposal=' or the heading of a "
                            "writer's block ('Added via Memory Gate (')",
    "target_missing": "base_hash is set but the note does not exist",
    "stale_base": "the note changed after the proposal",
    "base_hash_required": "the note exists and the proposal has no base_hash (--require-base-hash)",
    "too_large": "the note is too large",
    "not_text": "the note is not UTF-8 text",
    "target_uncommitted": "the note differs from the last git commit (changed, not committed yet, missing from "
                          "the folder, or renamed: git has it, or a folder on the way to it, under another letter "
                          "case)",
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


def _shown(path: str) -> str:
    """A path as a log line may hold it, like the sync's: one line, every control, format and invisible character
    as a visible escape (a target is chosen by a consumer, a file name by whoever can write in the vault, and a
    log is read in a terminal), and the lone surrogates of a name that is not UTF-8 escaped too."""
    return neutralise(path, single_line=True).encode("utf-8", "backslashreplace").decode("utf-8")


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


class _AnyConsumer:
    """Stands for "whatever consumer the header names" in ends_with_block."""


ANY_CONSUMER = _AnyConsumer()
_HEADING = "## Added via Memory Gate ("
_HEADER_DATE = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}")  # ASCII digits only: `\d` would take any script's


def _is_header(line: str, proposal_id: int, consumer: str | None | _AnyConsumer) -> bool:
    """True when `line` is the header render_block() writes for this proposal and this consumer, on any date.

    The markers around a block carry the proposal's number only, and anyone who can write in the vault can type
    them. The header is what a reader sees of a block: one that names another proposal or another consumer, or
    has anything else between its brackets, is not a line the writer wrote for this item, and a block under it is
    not this item's block. So nothing looser than the writer's own line is accepted."""
    if not line.startswith(_HEADING):
        return False
    date, rest = line[len(_HEADING):len(_HEADING) + 10], line[len(_HEADING) + 10:]
    if _HEADER_DATE.fullmatch(date) is None:
        return False
    start = f" UTC, proposal {proposal_id}, from "
    if isinstance(consumer, _AnyConsumer):
        return rest.startswith(start) and rest.endswith(")") and len(rest) > len(start) + 1 and "\n" not in rest
    return rest == f"{start}{consumer_label(consumer)})"


def find_block(text: str, proposal_id: int, body: str, consumer: str | None | _AnyConsumer) -> bool | None:
    """Whether `text` already holds the block of this proposal, anywhere in the note.

    True: the whole block is there, under the header the writer writes for this proposal and this consumer (any
    date: a resumed claim may run on another day), so there is nothing to write. None: the note has no line that
    opens a block for this proposal. False: such a line is there, but what follows is not this proposal's block
    (someone edited it, the header is another one, or the line was put there by hand): appending a second block
    with the same id would be wrong, and so would calling the item written.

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
            if sep and _is_header(header, proposal_id, consumer) and ("\n" + rest).startswith(tail):
                return True
        start = text.find(opening, start + 1)
    return False if seen else None


def is_block(text: str, proposal_id: int, body: str, consumer: str | None) -> bool:
    """True when `text` is exactly the block of this proposal, from its opening marker to the newline after the
    closing one, under the header the writer writes for this proposal and this consumer, and nothing else."""
    opening = f"<!-- {MARKER}{proposal_id} -->\n"
    if not text.startswith(opening):
        return False
    header, sep, rest = text[len(opening):].partition("\n\n")
    return (bool(sep) and _is_header(header, proposal_id, consumer)
            and rest == f"{body}\n<!-- /{MARKER}{proposal_id} -->\n")


def ends_with_block(text: str, proposal_id: int, body: str,
                    consumer: str | None | _AnyConsumer = ANY_CONSUMER) -> bool:
    """True when `text` ends with the block of this proposal (any date in the header; any consumer too, unless
    one is given). The writer itself never asks without the consumer: this is for whoever checks a note from
    outside and knows the proposal's number and text only."""
    tail = f"\n{body}\n<!-- /{MARKER}{proposal_id} -->\n"
    return text.endswith(tail) and find_block(text[text.rfind(f"<!-- {MARKER}{proposal_id} -->\n"):],
                                              proposal_id, body, consumer) is True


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
    folder exists); `missing` are the folders still to create below it; `name` is the note's on-disk name.

    `stat` says which file the note is: the lstat of the lookup at first, then the fstat of the file read_note()
    actually read, then that of the file the writer put in its place. Every later read is compared with it."""

    dir_fd: int
    missing: list[str]
    name: str
    stat: os.stat_result | None  # the note as a file (kind, device, inode, mode); None when it does not exist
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


def _read_at_most(fd: int, limit: int) -> bytes:
    chunks: list[bytes] = []
    while limit > 0:
        chunk = os.read(fd, min(limit, 1 << 20))
        if not chunk:
            break
        chunks.append(chunk)
        limit -= len(chunk)
    return b"".join(chunks)


def read_note(loc: Location) -> bytes | None:
    """The note's bytes (None when it does not exist), read only if it is still the file `loc` says it is.

    Opened relative to its folder, like the sync opens a note. O_NOFOLLOW: an entry swapped for a symbolic link
    since the lookup is not followed. O_NONBLOCK: one swapped for a FIFO does not make the open wait for a writer
    that never comes, with the vault's lock held (it has no effect on reading a regular file). Then the descriptor
    is compared with what the lookup or the last read saw: another kind of file is refused, another file under
    the same name raises _Changed, and the caller looks the target up again. On success `loc.stat` is the fstat
    of the file that was read, so that its mode, not the mode of an entry that may be gone, is what a rewrite
    keeps."""
    if loc.missing:
        return None
    try:
        fd = os.open(loc.name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=loc.dir_fd)
    except FileNotFoundError:
        return None
    except OSError as exc:
        if exc.errno in (errno.ELOOP, errno.EMLINK):  # a symbolic link: Linux says ELOOP, FreeBSD EMLINK
            raise Refused("symlink") from None
        raise
    try:
        # Checked before anything is read, and closed here on every path.
        st = os.fstat(fd)
        if stat.S_ISDIR(st.st_mode):
            raise Refused("is_directory")
        if not stat.S_ISREG(st.st_mode):
            raise Refused("not_a_file")
        if loc.stat is not None and (st.st_dev, st.st_ino) != (loc.stat.st_dev, loc.stat.st_ino):
            raise _Changed()
        data = _read_at_most(fd, MAX_NOTE_BYTES + 1)
    finally:
        os.close(fd)
    if len(data) > MAX_NOTE_BYTES:
        raise Refused("too_large")
    loc.stat = st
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
        for _ in range(ATTEMPTS):
            loc = locate(root_fd, target)
            try:
                data = read_note(loc)
            except _Changed:  # replaced between the lookup and the read: look it up again
                continue
            finally:
                loc.close()
            return Inspection(refused=None, exists=data is not None,
                              sha256=None if data is None else sha256_hex(data))
        return Inspection(refused="the note changed while it was being read; look again")
    except Refused as exc:
        return Inspection(refused=exc.reason)
    except OSError as exc:
        return Inspection(refused=f"io_error: {_REASONS['io_error']} ({errno.errorcode.get(exc.errno or 0, '?')})")
    finally:
        os.close(root_fd)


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


def _caseless(name: str) -> str:
    """A name with letter case and the form of its accents taken out (Unicode case folding of the decomposed
    name): two names are compared with this when the question is whether a file system that folds letter case
    takes them for one. It folds at least what such a file system folds: git's own comparison under
    core.ignorecase looks at the letters A to Z only, APFS at every cased letter."""
    return unicodedata.normalize("NFC", unicodedata.normalize("NFD", name).casefold())


def _one_file(folder: str, name: str, other: str) -> bool:
    """Whether the two names open the very same entry of `folder`: the file system's own answer to "is this the
    same name". False when either one opens nothing."""
    try:
        a = os.stat(os.path.join(folder, name), follow_symlinks=False)
        b = os.stat(os.path.join(folder, other), follow_symlinks=False)
    except (OSError, ValueError):
        return False
    return (a.st_dev, a.st_ino) == (b.st_dev, b.st_ino)


class Git:
    """git in the vault work tree. Hooks, signing, fsmonitor and automatic maintenance are off for every call.

    Automatic maintenance: after a commit git may start `git gc --auto` (or `git maintenance run --auto`) in the
    background. In a repository with many loose objects, as right after a vault's first `git add`, every commit of
    a run started one more, they ran side by side and each wrote its own pack: 200 writes filled a disk. The
    writer never starts it; packing the vault's repository is the owner's job (`git gc`, see the docs)."""

    def __init__(self, vault: Path, executable: str = "git") -> None:
        self.vault = vault
        self.executable = executable
        self._prefix: str | None = None
        self._ignorecase: bool | None = None

    def run(self, *args: str, check: bool = True, env: Mapping[str, str] | None = None,
            stdin: bytes | None = None) -> subprocess.CompletedProcess:
        cmd = [
            self.executable, "-C", str(self.vault),
            "-c", "core.hooksPath=/dev/null", "-c", "commit.gpgsign=false", "-c", "core.fsmonitor=false",
            "-c", "gc.auto=0", "-c", "maintenance.auto=false",
            *args,
        ]
        proc = subprocess.run(cmd, capture_output=True, env={**_git_env(), **(env or {})}, input=stdin, timeout=120,
                              check=False)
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
        if self._prefix is None:
            out = self.run("rev-parse", "--show-prefix").stdout.decode("utf-8", "surrogateescape")
            self._prefix = out.removesuffix("\n")
        return self._prefix

    def staged(self) -> list[str]:
        """Repository-relative paths with staged changes."""
        out = self.run("diff", "--cached", "--name-only", "-z", "--no-renames").stdout
        return [p.decode("utf-8", "surrogateescape") for p in out.split(b"\0") if p]

    def dirty(self, rel: str) -> bool:
        """The note differs from HEAD in the index or the work tree (changed, or in HEAD and missing from the
        folder), or is untracked, or git has it under another spelling than `rel` (see spelled_otherwise: a rename
        that was not committed is a difference too, and one `git status` does not report for this path). False
        for a path that is in neither and collides with nothing: a note that does not exist yet."""
        out = self.run("status", "--porcelain=v1", "-z", "--untracked-files=all", "--ignored=no", "--", rel).stdout
        return bool(out.strip(b"\0")) or self.spelled_otherwise(rel)

    def ignorecase(self) -> bool:
        """core.ignorecase: whether git itself takes two letter cases of a path for one path. `git init` and
        `git clone` set it after trying the file system out."""
        if self._ignorecase is None:
            proc = self.run("config", "--type=bool", "--get", "core.ignorecase", check=False)
            if proc.returncode not in (0, 1):  # 1: not set, which git reads as false
                raise GitError(f"git config failed with exit code {proc.returncode}")
            self._ignorecase = proc.stdout.strip() == b"true"
        return self._ignorecase

    def _held(self, commit: str | None = None, index: Mapping[str, str] | None = None) -> set[str]:
        """Every path of `commit`, or with no commit every path of an index (the work tree's own, or the one
        `index` names), as git spells it and from the top of the repository.

        The whole list, and compared here: git's own lookups cannot be asked. `git ls-files -- Note.md` and
        `git ls-tree HEAD -- Note.md` answer nothing for a path held as `note.md`, with core.ignorecase on too
        (tried with git 2.54 on APFS), and `:(icase)` folds A to Z only. A list of some thousand paths costs a few
        milliseconds; the index is read in full by every git command anyway."""
        if commit is not None:
            out = self.run("ls-tree", "-r", "-z", "--name-only", "--full-tree", commit).stdout
        else:
            # ':(top)' is the whole repository whatever folder git runs in. It is the only pathspec of the call
            # and it is ours, so switching the literal reading off for this call lets no file name through.
            out = self.run("ls-files", "-z", "--cached", "--full-name", "--", ":(top)",
                           env={"GIT_LITERAL_PATHSPECS": "0", **(index or {})}).stdout
        return {p.decode("utf-8", "surrogateescape") for p in out.split(b"\0") if p}

    def _another_spelling(self, path: str, held: set[str]) -> bool:
        """Whether `held` (paths as git spells them) has `path`, or a folder on the way to it, under a spelling
        that is not the one `path` has, and that is the same name where this vault lives.

        Folder by folder from the top of the repository, because one renamed folder is enough: `Inbox/a.md` in
        the vault and `inbox/a.md` in git. At each step the names git holds in that folder are sorted in three:

            the name itself       equal once both are composed (NFC). On macOS git stores the composed form of a
                                  name whatever form the folder has, and the two are the same name to every part
                                  of this writer: never refused. Two such names held side by side are refused:
                                  one of them is not the note
            a name that differs   in letter case only (_caseless): another spelling when git says that it folds
                                  letter case (core.ignorecase, which it sets after trying the file system out),
                                  or when the file system says so itself, because both names open the same file.
                                  The first covers a note that is not in the folder, where nothing can be opened;
                                  the second a repository whose setting does not match its file system
            every other name      another note or folder

        Where neither git nor the file system folds letter case, `Note.md` next to `note.md` are two notes and
        nothing is refused."""
        ours = path.split("/")
        top = os.path.join(str(self.vault), *[".."] * self.prefix().count("/"))
        level: list[str] | set[str] = held
        for depth, name in enumerate(ours):
            below: dict[str, list[str]] = {}
            for held_path in level:
                head, slash, rest = held_path.partition("/")
                inside = below.setdefault(head, [])
                if slash:
                    inside.append(rest)
            composed, caseless = unicodedata.normalize("NFC", name), _caseless(name)
            same = [n for n in below if unicodedata.normalize("NFC", n) == composed]
            if len(same) > 1:
                return True
            folder = os.path.join(top, *ours[:depth])
            for other in below:
                if other not in same and _caseless(other) == caseless:
                    if self.ignorecase() or _one_file(folder, name, other):
                        return True
            if not same:
                return False  # git has nothing under this name: nothing below it to compare
            level = below[same[0]]
        return False

    def spelled_otherwise(self, rel: str) -> bool:
        """Whether git tracks the note `rel`, or a folder on the way to it, under another spelling than this one:
        in its index or in the commit HEAD is at.

        The plumbing commands of commit() compare paths byte for byte, and so does `git status -- PATH`. On a
        file system that folds letter case (macOS as shipped) a note committed as `note.md` and renamed to
        `Note.md` outside git is for git still `note.md`, unchanged: status asked about `Note.md` answered
        "clean", the path was taken for a new one, and the commit held `note.md` with the old text next to
        `Note.md` with the block, plus whatever uncommitted edit the renamed note carried. git must know the
        target under exactly the spelling the writer uses, or not at all."""
        held = self._held()
        parent = self.parent()
        if parent is not None:
            held |= self._held(parent)
        return self._another_spelling(self.prefix() + rel, held)

    def parent(self) -> str | None:
        """The commit HEAD is at now: the one the next commit is built on. None in a repository without a commit."""
        proc = self.run("rev-parse", "--verify", "-q", "HEAD^{commit}", check=False)
        return self._object_id(proc) if proc.returncode == 0 else None

    def _tracked_mode(self, commit: str, path: str) -> str | None:
        """The mode the repository path has in `commit` (100644 or 100755), None when the commit has no such path.
        Anything else there (a folder, a symbolic link, a submodule) is not a note to write over."""
        # For a path that does not end with '/', ls-tree answers with that one entry or with nothing. The name it
        # prints is not compared: on macOS git stores and prints the composed spelling of a name whatever
        # spelling it was asked with.
        meta, tab, _ = self.run("ls-tree", "-z", "--full-tree", commit, "--", path).stdout.partition(b"\t")
        if not tab:
            return None
        mode = meta.split(b" ")[0].decode("ascii", "replace")
        if mode not in ("100644", "100755"):
            raise GitError("the path is not a regular file in the last commit")
        return mode

    def _ignored(self, rel: str) -> bool:
        """Whether git's ignore rules match the note's path. `git check-ignore` refuses to run with literal
        pathspecs switched on, so they are off for this one call and the path starts with './': a name is then
        never read as pathspec magic (which starts with ':'), and the command matches paths, not patterns."""
        proc = self.run("check-ignore", "-q", "--", f"./{rel}", check=False, env={"GIT_LITERAL_PATHSPECS": "0"})
        if proc.returncode not in (0, 1):
            raise GitError(f"git check-ignore failed with exit code {proc.returncode}")
        return proc.returncode == 0

    def commit(self, rel: str, data: bytes, message: str, parent: str | None) -> str:
        """Commit `data` as the note `rel`, alone, on top of `parent` (None: the repository's first commit), and
        return the id of the new commit. Raises GitError (or what subprocess raises) when no commit was made.

        The commit is built from `data` with plumbing commands, never from the work tree. `git add` followed by
        `git commit -- PATH` takes whatever the note's file holds at that instant: an editor that saved the note
        between the writer's rename and the commit had its text committed under the proposal's name, without
        anyone having approved it. And a commit made that way lands on whatever HEAD is by then. So:

            hash-object -w --path   the blob of exactly these bytes. --path makes the clean filters and line-end
                                    rules configured for the note apply, as `git add` would apply them (the
                                    vault's git configuration is trusted, see the docs); it is the path inside
                                    the vault, because git runs there and resolves it like any path it is given
            read-tree, update-index --cacheinfo, write-tree
                                    the tree of `parent` with this one path replaced, made in an index of its own
                                    in a folder only this user can read, removed afterwards. The work tree's index
                                    is not read and not written: nothing a person has staged can slip in
            commit-tree             the commit, with the writer's name as author and committer
            update-ref HEAD new parent
                                    moves the branch only if it is still at `parent` (or, for a first commit,
                                    only if it still does not exist). If another git command moved it since the
                                    writer read it, nothing is committed: the objects written stay unreferenced

        Only then is the work tree's index brought in step for this one path, so that `git status` is clean when
        the file still holds `data` and shows a later edit as what it is, a change that is not committed. A failure
        of this last step leaves the commit made and is reported in the log, not raised.

        The mode in the tree is the one the path has in `parent`, 100644 for a new note. A new note at a path that
        git ignores is refused, as `git add` refused it: the owner keeps that path out of the history.

        Refused as well, before any commit object exists: a path that the tree about to be committed, or the
        work tree's index, holds under another spelling (_another_spelling). Vault.apply has asked already
        (dirty), but this method is also called from recovery, time passes between the question and the commit,
        and `update-index --cacheinfo` adds `Note.md` next to `note.md` without a word."""
        path = self.prefix() + rel
        mode = self._tracked_mode(parent, path) if parent is not None else None
        if mode is None and self._ignored(rel):
            raise GitError("the note's path is ignored by git")
        mode = mode or "100644"
        blob = self._object_id(self.run("hash-object", "-w", f"--path={rel}", "--stdin", stdin=data))
        with tempfile.TemporaryDirectory(prefix="memory-gate-index-") as private:  # created with mode 0700
            index = {"GIT_INDEX_FILE": os.path.join(private, "index")}
            if parent is not None:
                self.run("read-tree", parent, env=index)
            self.run("update-index", "--add", "--cacheinfo", f"{mode},{blob},{path}", env=index)
            # The private index is now `parent` plus this one path: looked at as it came out, so that a second
            # spelling is seen whichever of git's own conversions of the argument produced it.
            if self._another_spelling(path, self._held(index=index)) or self._another_spelling(path, self._held()):
                raise GitError("git holds the note's path under another spelling")
            tree = self._object_id(self.run("write-tree", env=index))
        new = self._object_id(self.run("commit-tree", tree, *(["-p", parent] if parent is not None else []),
                                       "--no-gpg-sign", "-m", message))
        try:
            # An empty old value means "the reference must not exist": the form for a branch without a commit.
            self.run("update-ref", "-m", message, "HEAD", new, parent or "")
        except (GitError, OSError, subprocess.SubprocessError):
            # A refusal moved nothing. A git that was killed or timed out may have moved the branch first: look,
            # because a commit that exists must not be answered by putting the old text back.
            if self.parent() != new:
                raise
        self._index_in_step(mode, blob, path)
        return new

    @staticmethod
    def _object_id(proc: subprocess.CompletedProcess) -> str:
        out = proc.stdout.decode("ascii", "replace").strip()
        if re.fullmatch(r"[0-9a-f]{40}(?:[0-9a-f]{24})?", out) is None:
            raise GitError("git did not answer with an object id")
        return out

    def _index_in_step(self, mode: str, blob: str, path: str) -> None:
        """After a commit: the work tree's index holds, for this one path, what was committed. Another git command
        (an editor's `git status` in the background) may hold the index for a moment, hence the few tries."""
        for attempt in range(INDEX_ATTEMPTS):
            if attempt:
                time.sleep(INDEX_RETRY_SECONDS)
            try:
                self.run("update-index", "--add", "--cacheinfo", f"{mode},{blob},{path}")
                return
            except (GitError, OSError, subprocess.SubprocessError):
                continue
        # The commit exists and its id is recorded: this is not a failure of the item. What is left is an index
        # that still holds the note as it was, which git shows as a staged change undoing the block.
        log.error("a note was committed, but git's index could not be updated for it (is another git command "
                  "running in the vault?): `git status` shows the note as changed, and the next writer run "
                  "refuses to start, until `git reset -q -- <the note>` is run in the vault")

    def last_commit_of(self, rel: str) -> str | None:
        out = self.run("log", "-1", "--format=%H", "--", rel, check=False).stdout.decode().strip()
        return out or None

    def committed_bytes(self, commit: str | None, rel: str) -> bytes | None:
        """The note as `commit` has it, or None when it is not in it (a new note, or a repository without one)."""
        if commit is None:
            return None
        proc = self.run("show", f"{commit}:./{rel}", check=False)
        return proc.stdout if proc.returncode == 0 else None

    def commit_that_added(self, rel: str, text: str) -> str | None:
        """The newest commit that changed how often `text` occurs in the note: for a block's opening marker, the
        commit that wrote the block."""
        out = self.run("log", "-1", "--format=%H", f"-S{text}", "--", rel, check=False).stdout.decode().strip()
        return out or None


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
            found = find_block(data.decode("utf-8"), item.proposal_id, item.body, item.consumer)
        except UnicodeDecodeError:
            return False
        if found is False:
            raise Refused("block_altered")
        return found is True

    def _uncommitted(self, loc: Location) -> bool:
        """With git: the target differs from the last commit in any way. A note that is in the commit and not in
        the folder (deleted, or its folder moved away) differs too: written as a new note it would be committed
        as "every line deleted, the block added". So does a note, or a folder on the way to it, that git has
        under another letter case than the folder (renamed outside git on a file system that folds case): its
        block would be committed as a second path next to the old one. A path that is in neither, under any
        spelling, is a new note, and not a difference."""
        return self.git is not None and self.git.dirty(loc.rel)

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
                if self._uncommitted(loc):
                    raise Refused("target_uncommitted")
            finally:
                loc.close()
        except Refused as exc:
            return Plan("fail", exc.reason)
        except _Changed:  # another file under the note's name since the lookup: a run would look it up again
            return Plan("fail", Refused("stale_base").reason)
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
                log.debug("proposal %d: target %s", item.proposal_id, _shown(loc.rel))
                # Read before the note and before every check: the commit is built on this one, and is not made
                # if the branch has moved by then, so it lands on the state the checks below saw or not at all.
                parent = self.git.parent() if self.git is not None else None
                try:
                    data = read_note(loc)
                except _Changed:
                    # Another file under the note's name since the lookup. Nothing was checked yet, so the target
                    # is simply looked up again, base_hash or not.
                    if attempt == ATTEMPTS - 1:
                        raise Refused("stale_base") from None
                    log.debug("proposal %d: the note was replaced after it was found; looking again",
                              item.proposal_id)
                    continue
                if self._already(item, data):
                    return Applied(ref=self._ref_for_existing(item, loc, data, parent, still_claimed), already=True)
                text = self._check(item, loc, data)
                if self._uncommitted(loc):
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
                        return Applied(ref=self.git.commit(loc.rel, new_bytes, commit_message(item), parent))
                    except (GitError, OSError, subprocess.SubprocessError):
                        # No commit was made (Git.commit raises only then): the note goes back to what it was.
                        self._restore(loc, data, new_bytes, created)
                        raise Refused("git_failed") from None
                finally:
                    _close_folders(created)
            finally:
                loc.close()
        raise Refused("stale_base")  # not reached

    def _ref_for_existing(self, item: Item, loc: Location, data: bytes, parent: str | None,
                          still_claimed: Callable[[], bool]) -> str:
        """written_ref for a block that is already in the note (crash recovery)."""
        if self.git is None:
            return f"sha256:{sha256_hex(data)}"
        if self.git.dirty(loc.rel):
            # The write happened and its commit did not. Committed here only when the block is all that separates
            # the note from its last commit: anything else in the difference is someone's uncommitted edit, which
            # is not this proposal's to commit under its name.
            committed = self.git.committed_bytes(parent, loc.rel)
            try:
                text = data.decode("utf-8")
                before = "" if committed is None else committed.decode("utf-8")
            except UnicodeDecodeError:
                raise Refused("target_uncommitted") from None
            added = text[len(before):].lstrip("\n") if text.startswith(before) else ""
            if not is_block(added, item.proposal_id, item.body, item.consumer):
                raise Refused("target_uncommitted")
            # A commit is a change made under the item's name, like a write: not without the claim. An item whose
            # claim was released while this writer was away is someone else's to finish, or nobody's.
            if not still_claimed():
                raise _Lost()
            try:
                # The bytes that were just compared, not the file: what it holds a moment later was not.
                return self.git.commit(loc.rel, data, commit_message(item), parent)
            except (GitError, OSError, subprocess.SubprocessError):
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
            if old is None:
                mode = (_folder_mode(loc.dir_fd) & 0o666) | 0o600
            else:
                # The nine permission bits of the file that was read (loc.stat is its fstat, see read_note), and
                # none of the special ones: a note is a regular file of text, and a set-user-ID or set-group-ID
                # bit that someone put on it is not carried over to a file with other content.
                mode = stat.S_IMODE(loc.stat.st_mode) & 0o777
            tmp: str | None = f".mg-{secrets.token_hex(6)}.tmp"  # hidden: the sync never copies it
            fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=loc.dir_fd)
            try:
                with os.fdopen(fd, "wb") as fh:
                    fh.write(new)
                    fh.flush()
                    os.fchmod(fh.fileno(), mode)
                    os.fsync(fh.fileno())
                    written = os.fstat(fh.fileno())
                # Re-read right before the rename: someone may have edited the note since we read it, or put
                # another file under its name (read_note raises _Changed for that).
                if old is None:
                    if _lstat(loc.name, loc.dir_fd) is not None:
                        raise _Changed()
                    self._link_new(loc, tmp)
                else:
                    if read_note(loc) != old:
                        raise _Changed()
                    os.rename(tmp, loc.name, src_dir_fd=loc.dir_fd, dst_dir_fd=loc.dir_fd)
                    tmp = None
                loc.stat = written  # the note is this file from now on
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
        """Undo a write whose commit was not made, but only if the note is still the file we wrote, holding what
        we wrote. Nothing was staged for the commit (see Git.commit), so there is nothing to unstage."""
        try:
            try:
                ours = read_note(loc) == new
            except _Changed:  # another file under the note's name by now
                ours = False
            if not ours:
                log.warning("the note changed after a failed commit: left as it is")
            elif old is None:
                os.unlink(loc.name, dir_fd=loc.dir_fd)
                _remove_folders(created)
            else:
                _close_folders(self._write(loc, new, old))
        except (OSError, Refused, _Changed) as exc:
            log.error("could not restore a note after a failed commit (%s)", type(exc).__name__)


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
    """The claim is no longer ours (released as stale or taken over): asked right before the write, and before a
    commit made for a block found in place. This run did not touch the vault."""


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
