"""Sync: copy a folder of Markdown notes into mg.notes, one transaction per run.

Start: memory-gate-sync [--dry-run] [--allow-empty]
Configuration (environment):
    MG_SYNC_DSN      Postgres DSN of a LOGIN role that is a member of mg_sync (and nothing more). A superuser is
                     refused: it is a member of every role, and the sync must not run with more than it needs.
    MG_VAULT_DIR     the vault root folder.
    MG_SCOPES_FILE   TOML file mapping path prefixes to scopes, for example:
                         default = "public"
                         [[rule]]
                         prefix = "Finance/"
                         scope = "finance"
                     A prefix is a path from the vault root that ends with '/' (a folder and everything below it)
                     or with '.md' (one note). The longest matching prefix wins, ignoring case and Unicode
                     normalisation form (like mg.policy_rules). `default`, the scope of the notes outside every
                     rule, must be written in the file. Every scope named here must already exist in mg.scopes,
                     or the run stops. The file is read at the start and once more when the run holds the lock
                     that keeps two runs apart: the second reading is the one applied.
    MG_LOG_LEVEL     DEBUG, INFO (default), WARNING, ERROR.

What is copied: every regular `*.md` file under the root, except hidden files and folders (any name starting with
'.', such as .git or .obsidian), symbolic links (never followed, files or folders), files over MAX_NOTE_BYTES, files
that are not UTF-8 text, and paths outside the shape the proposal table accepts (see validation.check_target_path).
Each of these is counted, never fatal.

How the folder is read: through directory descriptors, never through paths. The root is opened once; a subfolder is
opened relative to its parent's descriptor without following a link, and only if it is still the folder (device
and inode) its parent's listing showed; a file is opened relative to its folder's descriptor in the same way. A
folder or file that was swapped for a symbolic link, or for anything else, between the listing and the open is
skipped and counted (symlink, changed), so nothing behind a link is ever copied under the path of the link.

Deletion: rows whose file is no longer in the folder are deleted, but only after a complete walk. A file that is
still there but skipped for its content (too large, not text, refused by the database), or because it was replaced
while the run was reading the folder (changed), keeps its old row. If any folder or file could not be read, or a
folder was replaced by something that is not a link, the run writes what it read and deletes nothing. A walk that
finds no notes at all while the database holds some is treated the same way (an unmounted or wrong folder must not
empty the database), unless --allow-empty is given.

Rows this run could not rewrite, under rules that changed: a row that this run neither wrote nor deleted (a kept
row, or any row after a run that deleted nothing) holds the text of an earlier run. When the rules now give its
path another scope than the one it is stored with, the row is withdrawn: deleted, and counted (withdrawn=N). It
comes back, with the text its file has then and the scope of the rules, at the first run that reads the file. No
row ever changes scope without its file having been read in the same run. This also happens after an incomplete
walk and when the folder was found empty: the rule about what may be read comes before the one about what is kept.

Log: counts only, and the default scope in use. Paths appear at DEBUG level only, with control and invisible
characters made visible; note text, DSNs and database error messages never appear.

Exit codes: 0 complete; 1 incomplete (walk errors or a database error: see the log); 2 configuration refused.
"""

from __future__ import annotations

import argparse
import errno
import logging
import os
import stat
import sys
import tomllib
import unicodedata
from collections import Counter
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import psycopg2
import psycopg2.errorcodes
import psycopg2.extensions

from .roles import RoleRefused
from .roles import vet_role as roles_vet_role
from .terminal import neutralise
from .validation import MAX_TARGET_PATH, ProposalRejected, check_target_path

log = logging.getLogger("memory_gate.sync")

MAX_NOTE_BYTES = 1_048_576
SCOPE_NAME_CHARS = "abcdefghijklmnopqrstuvwxyz0123456789_"
SKIP_REASONS = ("hidden", "symlink", "changed", "too_large", "not_text", "bad_path", "duplicate_path",
                "refused_by_db")
# The advisory lock key keeps two syncs from interleaving their upserts and deletes (any 64-bit constant).
LOCK_KEY = 0x6D675F73796E63  # "mg_sync"
_EPOCH = datetime(1970, 1, 1, tzinfo=UTC)

# Errors that mean "the database refuses this one row", not "the database is broken": the row is skipped.
_ROW_REFUSED = {
    psycopg2.errorcodes.CHECK_VIOLATION,
    psycopg2.errorcodes.STRING_DATA_RIGHT_TRUNCATION,
    psycopg2.errorcodes.CHARACTER_NOT_IN_REPERTOIRE,
    psycopg2.errorcodes.UNTRANSLATABLE_CHARACTER,
    psycopg2.errorcodes.INVALID_PARAMETER_VALUE,
    psycopg2.errorcodes.PROGRAM_LIMIT_EXCEEDED,
}


class SyncConfigError(RuntimeError):
    """The run cannot start. The message names the problem, never a DSN or a secret."""


# --------------------------------------------------------------------------------------------------------- scopes


def _fold(text: str) -> str:
    """Comparison form of a path or prefix: NFC, then Python's str.lower().

    This is not the folding the database applies to policy rules (mg.category in the schema), although both are
    written "NFC, then lower". str.lower() follows Unicode: it lowers every cased letter. The database's lower()
    follows the database's locale: under the `C` locale it lowers the ASCII letters and nothing else. So the two
    agree on ASCII and can disagree on any other letter: a prefix "École/" in the scopes file matches the note
    "école/x.md" here, while a policy rule with the same prefix, in a `C` database, does not match that path. A
    vault whose folder names differ only in the case of a non-ASCII letter can therefore get one answer from the
    scope map and another from the policy rules."""
    return unicodedata.normalize("NFC", text).lower()


def _valid_scope_name(name: Any) -> bool:
    return (
        isinstance(name, str)
        and 1 <= len(name) <= 31
        and name[0].isascii()
        and name[0].isalpha()
        and name[0].islower()
        and all(c in SCOPE_NAME_CHARS for c in name)
    )


def _shown(name: str) -> str:
    """A file name or path as a log line may hold it: one line, with every control, format and invisible character
    as a visible escape (a name is chosen by whoever can write in the vault, and a log is read in a terminal), and
    the lone surrogates of a name that is not UTF-8 escaped too, so that any log handler can encode the line."""
    return neutralise(name, single_line=True).encode("utf-8", "backslashreplace").decode("utf-8")


@dataclass(frozen=True)
class ScopeMap:
    """Which scope a note path gets. `default` has no default value here either: whoever builds a map says which
    scope the notes outside every rule get."""

    default: str
    # (folded prefix, scope), longest prefix first. A prefix that ends with '/' is a folder and matches every path
    # below it; any other prefix is the path of one note and matches that path only.
    rules: tuple[tuple[str, str], ...] = ()

    def scope_for(self, path: str) -> str:
        folded = _fold(path)
        for prefix, scope in self.rules:
            if folded.startswith(prefix) if prefix.endswith("/") else folded == prefix:
                return scope
        return self.default

    @property
    def scopes(self) -> set[str]:
        return {self.default} | {scope for _, scope in self.rules}


_PREFIX_FORMS = ('write a folder and everything below it as "Finance/" and one note as "Finance/budget.md", from '
                 "the vault root")


def _rule(i: int, prefix: Any) -> str:
    """How an error message names rule `i`: by its position in the file, with its prefix only when that is short
    and has nothing in it that a terminal or a reader could take for something else."""
    plain = (
        isinstance(prefix, str)
        and 0 < len(prefix) <= 60
        and '"' not in prefix
        and _shown(prefix) == prefix
    )
    return f'scopes file: rule {i} (prefix "{prefix}")' if plain else f"scopes file: rule {i}"


def _canonical_prefix(i: int, prefix: Any) -> str:
    """The prefix of rule `i` in the form note paths have (NFC), or SyncConfigError.

    A prefix follows the grammar of a note path (see note_path) and ends with '/' or '.md'. Everything else is
    refused, because it would be accepted and then do something else than it says: './Finance/' and 'Finance//'
    match no note at all, so the notes they were written for would get the default scope; 'finance' without the
    slash would also match 'finance-old/x.md' and 'financex.md'."""
    rule = _rule(i, prefix)
    if not isinstance(prefix, str) or not prefix:
        raise SyncConfigError(f"{rule}: prefix must be a non-empty string: {_PREFIX_FORMS}")
    if prefix != prefix.strip():
        raise SyncConfigError(f"{rule}: prefix has a space or another blank character at its start or end: remove "
                              f"it ({_PREFIX_FORMS})")
    if prefix.startswith("/"):
        raise SyncConfigError(f"{rule}: prefix must be relative to the vault root, without a leading '/': "
                              f"{_PREFIX_FORMS}")
    if "\\" in prefix:
        raise SyncConfigError(f"{rule}: prefix must use '/' between folders, not '\\': {_PREFIX_FORMS}")
    folder = prefix.endswith("/")
    body = prefix[:-1] if folder else prefix
    segments = body.split("/")
    if ".." in prefix or any(segment in ("", ".") for segment in segments):
        raise SyncConfigError(f"{rule}: prefix has an empty or '.' segment, or contains '..' (as in './Finance/', "
                              f"'Finance//' or '../Finance/'): no note path matches it; {_PREFIX_FORMS}")
    if any(segment.startswith(".") for segment in segments):
        raise SyncConfigError(f"{rule}: prefix names a hidden file or folder (a name that starts with '.'), which "
                              "the sync never copies: remove the rule")
    if not (folder or prefix.lower().endswith(".md")):
        raise SyncConfigError(f"{rule}: prefix must end with '/' (a folder and everything below it) or with '.md' "
                              f"(one note); without the '/' it would also match other names that start the same "
                              f"way: {_PREFIX_FORMS}")
    path = note_path(body)
    # A folder prefix must leave room for the shortest note name below it ('a.md'), or no path can match it.
    if path is None or (folder and len(path) + len("/a.md") > MAX_TARGET_PATH):
        raise SyncConfigError(f"{rule}: prefix is not the start of a path a note can have (a control or line-"
                              f"separator character, text that is not valid Unicode, or more than "
                              f"{MAX_TARGET_PATH} characters): {_PREFIX_FORMS}")
    return path + "/" if folder else path


def parse_scope_map(data: Mapping[str, Any]) -> ScopeMap:
    """Validate the parsed TOML. Unknown keys are errors: a typo must not silently map notes to the default."""
    unknown = set(data) - {"default", "rule"}
    if unknown:
        raise SyncConfigError("scopes file: unknown key(s) "
                              f"{', '.join(sorted(_shown(str(key)) for key in unknown))} (expected default, rule)")
    if "default" not in data:
        # No implicit default: a file that forgets the key must not make every note outside its rules public.
        raise SyncConfigError('scopes file: default is missing: write the scope of the notes outside every rule, '
                              'for example default = "public"')
    default = data["default"]
    if not _valid_scope_name(default):
        raise SyncConfigError("scopes file: default must be a scope name matching ^[a-z][a-z0-9_]{0,30}$")
    rules_raw = data.get("rule", [])
    if not isinstance(rules_raw, list):
        raise SyncConfigError("scopes file: rule must be an array of tables ([[rule]])")
    rules: dict[str, tuple[int, str]] = {}  # folded prefix -> (position of its rule, scope)
    for i, rule in enumerate(rules_raw, start=1):
        if not isinstance(rule, dict) or set(rule) != {"prefix", "scope"}:
            raise SyncConfigError(f"scopes file: rule {i} must have exactly the keys prefix and scope")
        prefix, scope = rule["prefix"], rule["scope"]
        folded = _fold(_canonical_prefix(i, prefix))
        if not _valid_scope_name(scope):
            raise SyncConfigError(f"{_rule(i, prefix)}: scope must match ^[a-z][a-z0-9_]{{0,30}}$")
        if folded in rules:
            # Also when both rules name the same scope: two spellings of one prefix are a mistake to correct, and
            # "one of them wins" would hide which.
            raise SyncConfigError(f"{_rule(i, prefix)}: the same prefix as rule {rules[folded][0]} (prefixes are "
                                  "compared ignoring letter case and Unicode normalisation form): keep one of them")
        rules[folded] = (i, scope)
    ordered = tuple(sorted(((prefix, scope) for prefix, (_, scope) in rules.items()),
                           key=lambda item: (-len(item[0]), item[0])))
    return ScopeMap(default=default, rules=ordered)


def load_scope_map(path: str | os.PathLike[str]) -> ScopeMap:
    try:
        with open(path, "rb") as fh:
            data = tomllib.load(fh)
    except OSError:
        raise SyncConfigError("MG_SCOPES_FILE cannot be read") from None
    except tomllib.TOMLDecodeError as exc:
        raise SyncConfigError(f"MG_SCOPES_FILE is not valid TOML ({exc})") from None
    return parse_scope_map(data)


# ------------------------------------------------------------------------------------------------ notes on disk


def note_path(relative: str) -> str | None:
    """The database path of a file: POSIX, NFC. None when the shape would be refused (same rules as proposal
    target paths, so every synced note can later be the target of a proposal)."""
    path = unicodedata.normalize("NFC", relative)
    if "\x00" in path:
        return None
    try:
        check_target_path(path)
    except ProposalRejected:
        return None
    return path


def _unquote(value: str) -> str:
    value = value.strip()
    if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
        value = value[1:-1].strip()
    return value


def extract_title(text: str, stem: str) -> str:
    """Frontmatter `title:` if present, else the first `# ` heading outside code fences, else the file stem."""
    lines = text.lstrip("\ufeff").splitlines()
    body_start = 0
    if lines and lines[0].strip() == "---":
        for i in range(1, len(lines)):
            if lines[i].strip() in ("---", "..."):
                body_start = i + 1
                for line in lines[1:i]:
                    if line.startswith("title:"):
                        title = _unquote(line[len("title:"):])
                        if title:
                            return title[:500]
                break
    fence = None
    for line in lines[body_start:]:
        stripped = line.strip()
        if stripped.startswith(("```", "~~~")):
            marker = stripped[:3]
            fence = None if fence == marker else (fence or marker)
            continue
        if fence is None and line.startswith("# "):
            title = line[2:].strip().rstrip("#").strip()
            if title:
                return title[:500]
    return unicodedata.normalize("NFC", stem)


def _mtime(st: os.stat_result) -> datetime:
    # Whole microseconds from the integer nanoseconds: the same file always gives the same timestamp, which is what
    # lets mg.upsert_note answer 'unchanged'.
    return _EPOCH + timedelta(microseconds=st.st_mtime_ns // 1000)


@dataclass(frozen=True)
class Note:
    path: str
    scope: str
    title: str
    content: str
    modified_at: datetime = field(compare=False)


@dataclass
class Walk:
    notes: list[Note] = field(default_factory=list)
    skipped: Counter = field(default_factory=Counter)
    errors: int = 0  # folders or files that could not be read: the walk is incomplete
    # Paths of files that exist but were skipped for their content (too large, not text, refused by the database):
    # their database row, if any, is kept as it was rather than deleted, so a file caught mid-write or grown past
    # the limit does not vanish from the copy.
    kept: set[str] = field(default_factory=set)

    @property
    def complete(self) -> bool:
        return self.errors == 0


# The walk reads the folder through directory descriptors, never through paths. A path is resolved again by the
# kernel at every use: between the moment a folder is listed and the moment the walk goes into it, a process that
# can write in the vault could rename the folder away and put a symbolic link in its place, and everything behind
# the link (a reserved folder of the vault, or a folder outside it) would be copied under the path of the link,
# with that path's scope. O_NOFOLLOW on the file alone does not help: it protects the last component only. So
# every folder is opened relative to its parent's descriptor without following a link, and only if it is still
# the folder the listing showed; every file is opened relative to its folder's descriptor in the same way.
#
# A folder waiting to be walked is kept as the steps that lead to it from the root (name, device, inode), not as
# an open descriptor: a wide vault would otherwise hold one descriptor per pending folder. When its turn comes it
# is opened again from the root descriptor, step by step, each step checked like the first time. At any moment the
# walk holds the root, one folder and one more descriptor (the next step, the listing or a file).

_Step = tuple[str, int, int]  # a folder's name in its parent, and the device and inode the parent's listing showed


class _NotFollowed(Exception):
    """A folder or file is no longer what the listing showed. `reason` is the skip counter: 'symlink' when a
    symbolic link is there now, 'changed' for anything else (another file or folder, another kind of file)."""

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


def _same_file(st: os.stat_result, dev: int, ino: int) -> bool:
    return (st.st_dev, st.st_ino) == (dev, ino)


def _open_folder(name: str, dir_fd: int, dev: int, ino: int) -> int:
    """Open the subfolder `name` of the folder held as `dir_fd`, if it is still the folder the listing showed."""
    try:
        fd = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=dir_fd)
    except OSError as exc:
        if exc.errno in (errno.ELOOP, errno.EMLINK):  # a symbolic link: Linux says ELOOP, FreeBSD EMLINK
            raise _NotFollowed("symlink") from None
        if exc.errno != errno.ENOTDIR:
            raise
        # ENOTDIR is a file on every system, and on macOS a symbolic link too: look once more to name it in the
        # count. Only the counter depends on this second look; nothing was opened.
        try:
            now = os.stat(name, dir_fd=dir_fd, follow_symlinks=False)
        except OSError:
            raise _NotFollowed("changed") from None
        raise _NotFollowed("symlink" if stat.S_ISLNK(now.st_mode) else "changed") from None
    try:
        st = os.fstat(fd)
    except BaseException:
        os.close(fd)
        raise
    if not (stat.S_ISDIR(st.st_mode) and _same_file(st, dev, ino)):
        os.close(fd)  # another folder under the same name: swapped between the listing and the open
        raise _NotFollowed("changed")
    return fd


def _open_steps(root_fd: int, steps: tuple[_Step, ...]) -> int:
    """A descriptor of the folder that `steps` lead to from the root; the caller closes it. Raises _NotFollowed
    when a step is no longer the folder it was, OSError when one cannot be opened."""
    fd = os.dup(root_fd)
    try:
        for name, dev, ino in steps:
            parent, fd = fd, _open_folder(name, fd, dev, ino)
            os.close(parent)
    except BaseException:
        os.close(fd)
        raise
    return fd


def _listing(dir_fd: int, rel: str, walk: Walk) -> list[tuple[str, os.stat_result]]:
    """What the folder held as `dir_fd` contains now: its entries sorted by name, each with its lstat, which is
    the identity (kind, device, inode) every later open is compared with. Hidden entries are counted and left out;
    an entry that cannot be inspected makes the walk incomplete. `rel` is the folder's path below the root ('' or
    'Projects/2026/'), for the DEBUG lines only."""
    try:
        with os.scandir(dir_fd) as it:
            names = sorted(entry.name for entry in it)
    except OSError as exc:
        walk.errors += 1
        log.warning("cannot list a folder (%s); deletions disabled for this run", type(exc).__name__)
        log.debug("unreadable folder: %s", _shown(rel or "."))
        return []
    listed: list[tuple[str, os.stat_result]] = []
    for name in names:
        if name.startswith("."):
            walk.skipped["hidden"] += 1
            log.debug("skip hidden: %s", _shown(rel + name))
            continue
        try:
            listed.append((name, os.stat(name, dir_fd=dir_fd, follow_symlinks=False)))
        except OSError as exc:
            walk.errors += 1
            log.warning("cannot inspect an entry (%s); deletions disabled for this run", type(exc).__name__)
            log.debug("unreadable entry: %s", _shown(rel + name))
    return listed


def walk_vault(root: Path, scopes: ScopeMap, max_bytes: int = MAX_NOTE_BYTES) -> Walk:
    walk = Walk()
    try:
        # The root itself is trusted (a symbolic link there is followed, once, here); everything below it is not.
        root_fd = os.open(root, os.O_RDONLY | os.O_DIRECTORY)
    except OSError as exc:
        walk.errors += 1
        log.warning("cannot open the vault folder (%s); deletions disabled for this run", type(exc).__name__)
        return walk
    try:
        _walk(root_fd, scopes, max_bytes, walk)
    finally:
        os.close(root_fd)
    return walk


def _walk(root_fd: int, scopes: ScopeMap, max_bytes: int, walk: Walk) -> None:
    seen: set[str] = set()
    stack: list[tuple[_Step, ...]] = [()]
    while stack:
        steps = stack.pop()
        rel = "".join(f"{name}/" for name, _, _ in steps)
        try:
            fd = _open_steps(root_fd, steps)
        except _NotFollowed as skip:
            walk.skipped[skip.reason] += 1
            if skip.reason == "symlink":
                # What a listing would say from now on: the link is skipped and whatever was copied from the
                # folder that stood here is, on a complete walk, deleted like any note whose file is gone.
                log.debug("skip symlink (a folder when it was listed): %s", _shown(rel))
            else:
                # Not a link: the folder was replaced by another one or by a file while the walk was running.
                # The rows below it cannot be told apart from rows whose files are gone, so nothing is deleted.
                walk.errors += 1
                log.warning("a folder changed between its listing and its reading; skipped, deletions disabled "
                            "for this run")
                log.debug("skip changed folder: %s", _shown(rel))
            continue
        except OSError as exc:
            walk.errors += 1
            log.warning("cannot list a folder (%s); deletions disabled for this run", type(exc).__name__)
            log.debug("unreadable folder: %s", _shown(rel or "."))
            continue
        subfolders: list[tuple[_Step, ...]] = []
        try:
            for name, st in _listing(fd, rel, walk):
                if stat.S_ISLNK(st.st_mode):
                    walk.skipped["symlink"] += 1
                    log.debug("skip symlink: %s", _shown(rel + name))
                    continue
                if stat.S_ISDIR(st.st_mode):
                    subfolders.append((*steps, (name, st.st_dev, st.st_ino)))
                    continue
                if not (stat.S_ISREG(st.st_mode) and name.lower().endswith(".md")):
                    continue
                path = note_path(rel + name)
                if path is None:
                    walk.skipped["bad_path"] += 1
                    log.debug("skip path shape: %s", _shown(rel + name))
                    continue
                if path in seen:  # two spellings (NFC and NFD) of the same name on a file system that keeps both
                    walk.skipped["duplicate_path"] += 1
                    log.debug("skip duplicate path: %s", _shown(path))
                    continue
                if st.st_size > max_bytes:
                    walk.skipped["too_large"] += 1
                    walk.kept.add(path)
                    log.debug("skip too large: %s", _shown(path))
                    continue
                note = _read_note(fd, name, st, path, scopes, max_bytes, walk)
                if note is not None:
                    seen.add(path)
                    walk.notes.append(note)
        finally:
            os.close(fd)
        stack.extend(reversed(subfolders))


def _read_at_most(fd: int, limit: int) -> bytes:
    chunks: list[bytes] = []
    while limit > 0:
        chunk = os.read(fd, min(limit, 1 << 20))
        if not chunk:
            break
        chunks.append(chunk)
        limit -= len(chunk)
    return b"".join(chunks)


def _read_note(dir_fd: int, name: str, listed: os.stat_result, path: str, scopes: ScopeMap, max_bytes: int,
               walk: Walk) -> Note | None:
    """The note `name` of the folder held as `dir_fd`, read only if it is still the file the listing showed."""
    try:
        # O_NOFOLLOW: a file swapped for a symbolic link after the listing is not followed. O_NONBLOCK: one swapped
        # for a FIFO does not block the open for ever (it has no effect on reading a regular file).
        fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=dir_fd)
    except OSError as exc:
        if exc.errno in (errno.ELOOP, errno.EMLINK):
            walk.skipped["symlink"] += 1
            log.debug("skip symlink (a file when it was listed): %s", _shown(path))
            return None
        walk.errors += 1
        log.warning("cannot read a file (%s); deletions disabled for this run", type(exc).__name__)
        log.debug("unreadable file: %s", _shown(path))
        return None
    try:
        try:
            # The descriptor is checked before anything is read from it, and closed here on every path (a Python
            # file object would refuse a folder without closing the descriptor it was given).
            st = os.fstat(fd)
            same = stat.S_ISREG(st.st_mode) and _same_file(st, listed.st_dev, listed.st_ino)
            data = _read_at_most(fd, max_bytes + 1) if same else b""
        finally:
            os.close(fd)
    except OSError as exc:
        walk.errors += 1
        log.warning("cannot read a file (%s); deletions disabled for this run", type(exc).__name__)
        log.debug("unreadable file: %s", _shown(path))
        return None
    if not same:
        # Another file under the same name (an editor that saves by renaming does this), or no longer a regular
        # file. It is not read in this run; its row, if any, stays as it was until the next one.
        walk.skipped["changed"] += 1
        walk.kept.add(path)
        log.debug("skip changed file: %s", _shown(path))
        return None
    if len(data) > max_bytes:
        walk.skipped["too_large"] += 1
        walk.kept.add(path)
        log.debug("skip too large: %s", _shown(path))
        return None
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        text = None
    if text is None or "\x00" in text:  # Postgres text cannot hold NUL
        walk.skipped["not_text"] += 1
        walk.kept.add(path)
        log.debug("skip not UTF-8 text: %s", _shown(path))
        return None
    title = extract_title(text, Path(path).stem)
    return Note(path=path, scope=scopes.scope_for(path), title=title, content=text, modified_at=_mtime(st))


# ------------------------------------------------------------------------------------------------- database side


@dataclass
class Result:
    inserted: int = 0
    updated: int = 0
    unchanged: int = 0
    deleted: int = 0
    withdrawn: int = 0  # rows this run could not rewrite, deleted because the rules give their path another scope
    skipped: Counter = field(default_factory=Counter)
    walk_errors: int = 0
    deletions_skipped: str | None = None  # why nothing was deleted, when that happened
    dry_run: bool = False
    failed: bool = False

    @property
    def exit_code(self) -> int:
        return 1 if self.failed or self.walk_errors else 0

    def summary(self) -> str:
        skipped = " ".join(f"skipped_{r}={self.skipped.get(r, 0)}" for r in SKIP_REASONS)
        head = "dry run, nothing written:" if self.dry_run else "sync finished:"
        line = (
            f"{head} inserted={self.inserted} updated={self.updated} unchanged={self.unchanged} "
            f"deleted={self.deleted} withdrawn={self.withdrawn} {skipped} walk_errors={self.walk_errors}"
        )
        if self.deletions_skipped:
            line += f" deletions=skipped({self.deletions_skipped})"
        return line


def _db_error(exc: psycopg2.Error, what: str) -> None:
    # Only the class and SQLSTATE: error messages can quote values, DSN parts or note text.
    log.error("%s failed: class=%s sqlstate=%s", what, type(exc).__name__, getattr(exc, "pgcode", None) or "-")


def vet_role(cur: Any) -> None:
    """The rule of every tool (roles.vet_role), for mg_sync: refuse a role that cannot use the group, and a role
    that is, or is a member of, anything more than it (an attribute such as SUPERUSER or CREATEDB, another mg_*
    role, a predefined pg_* role, the owner of schema mg, a membership WITH ADMIN OPTION, a role that holds in
    schema mg a privilege the group does not, or that owns something there, a role that may SET
    session_replication_role), the group itself given LOGIN, and a session in which session_replication_role is
    not 'origin' (the trigger that computes the hash and the search index of a note would not fire). A superuser
    is a member of every role: the sync would run with every privilege, the owner's and the readers' included. A
    sync role that is also a reader with scopes would read the text it is only meant to copy."""
    try:
        roles_vet_role(cur, "mg_sync", "MG_SYNC_DSN")
    except RoleRefused as exc:
        raise SyncConfigError(str(exc)) from None


def check_scopes(cur: Any, scopes: ScopeMap) -> None:
    cur.execute("SELECT name FROM mg.scopes")
    known = {r[0] for r in cur.fetchall()}
    missing = sorted(scopes.scopes - known)
    if missing:
        raise SyncConfigError(
            f"scope(s) named in MG_SCOPES_FILE do not exist in mg.scopes: {', '.join(missing)} "
            "(the owner registers a scope with mg.scope_add)"
        )


def run_sync(
    dsn: str,
    vault: Path,
    scopes: ScopeMap,
    *,
    dry_run: bool = False,
    allow_empty: bool = False,
    max_bytes: int = MAX_NOTE_BYTES,
    statement_timeout_ms: int = 60_000,
    reload: Callable[[], ScopeMap] | None = None,
) -> Result:
    """One sync run. Raises SyncConfigError when the run is refused before anything is written.

    `reload`, when given, reads the scope map again; it is called once, right after this run has taken the lock
    that keeps two runs apart and before anything is read from the folder or written. The map it returns is the
    one the run applies, in place of `scopes`. Without it a run applied the map it had read before it held the
    lock: a run that started with the old file could write its scopes after a run that had already applied the
    new one. It may raise SyncConfigError (a file that no longer loads): the run is refused, nothing is written."""
    if not vault.is_dir():
        raise SyncConfigError("MG_VAULT_DIR is not a readable folder")
    # On every run, also a refused one: the scope that a note outside every rule gets is the one line of the scopes
    # file that widens what readers see without naming a folder.
    log.info("scope map: %d rule(s); notes outside every rule get scope %s", len(scopes.rules), _shown(scopes.default))
    try:
        # The operator's own session options first, ours last so that they win (as in db.py). search_path is ours
        # too, as for the server and the other tools: every statement of the sync names its schema, but the
        # question vet_role asks uses functions and operators of pg_catalog without naming it, and a role may set
        # a path of its own (ALTER ROLE ... SET search_path) that puts another schema in front of pg_catalog.
        theirs = psycopg2.extensions.parse_dsn(dsn).get("options") or ""
        ours = f"-c statement_timeout={statement_timeout_ms} -c lock_timeout=10000 -c search_path=pg_catalog"
        conn = psycopg2.connect(
            dsn, connect_timeout=10, application_name="memory-gate-sync", options=f"{theirs} {ours}".strip()
        )
    except psycopg2.Error as exc:
        _db_error(exc, "connecting to the database")
        raise SyncConfigError("cannot connect with MG_SYNC_DSN (see the error class above)") from None

    result = Result(dry_run=dry_run)
    try:
        conn.autocommit = False
        with conn.cursor() as cur:
            vet_role(cur)
            check_scopes(cur, scopes)
            cur.execute("SELECT pg_catalog.pg_try_advisory_xact_lock(%s)", (LOCK_KEY,))
            if not cur.fetchone()[0]:
                raise SyncConfigError("another sync is running on this database")
            if reload is not None:
                # From here to the end of the transaction no other run writes: the map read now is the newest
                # one any run has applied or will apply before this one ends.
                scopes = reload()
                log.info("scope map read again under the lock: %d rule(s); notes outside every rule get scope %s",
                         len(scopes.rules), _shown(scopes.default))
                check_scopes(cur, scopes)

            # Walk only after the checks: a refused run does not touch the folder.
            walk = walk_vault(vault, scopes, max_bytes)
            result.skipped.update(walk.skipped)
            result.walk_errors = walk.errors

            written: set[str] = set()
            for note in walk.notes:
                cur.execute("SAVEPOINT note")
                try:
                    cur.execute(
                        "SELECT mg.upsert_note(%s, %s, %s, %s, %s)",
                        (note.path, note.scope, note.title, note.content, note.modified_at),
                    )
                except psycopg2.Error as exc:
                    if getattr(exc, "pgcode", None) not in _ROW_REFUSED:
                        raise
                    cur.execute("ROLLBACK TO SAVEPOINT note")
                    result.skipped["refused_by_db"] += 1
                    walk.kept.add(note.path)
                    log.warning("the database refused one note (sqlstate=%s); skipped", exc.pgcode)
                    log.debug("refused note: %s", _shown(note.path))
                    continue
                outcome = cur.fetchone()[0]
                if outcome not in ("inserted", "updated", "unchanged"):
                    raise RuntimeError("mg.upsert_note returned an unexpected value")
                cur.execute("RELEASE SAVEPOINT note")
                written.add(note.path)
                setattr(result, outcome, getattr(result, outcome) + 1)
                log.debug("%s: %s", outcome, _shown(note.path))

            cur.execute("SELECT path, scope FROM mg.notes")
            present = dict(cur.fetchall())
            gone = sorted(set(present) - {n.path for n in walk.notes} - walk.kept)
            if not walk.complete:
                result.deletions_skipped = "incomplete walk"
            elif not walk.notes and not walk.kept and present and not allow_empty:
                result.deletions_skipped = "no notes found; use --allow-empty to empty the database"
                result.failed = True
            elif gone:
                cur.execute("DELETE FROM mg.notes WHERE path = ANY(%s)", (gone,))
                result.deleted = cur.rowcount
                for path in gone:
                    log.debug("deleted: %s", _shown(path))
                    del present[path]

            # Every row that stays without having been written by this run (its file was skipped for its content
            # or could not be read, or nothing was deleted) holds the text of an earlier run under the scope of
            # an earlier run. While the rules still give its path that scope, it stays as it is. When they give
            # it another one, there is no right scope for the old text:
            #   - left where it is, a note that a new rule reserves stays readable under the old scope for as
            #     long as its file cannot be copied;
            #   - moved to the new scope, which is what this code did before, a note whose rule was widened
            #     becomes readable there with the old text: the owner takes the figures out of a note, makes its
            #     folder public, the new file is too large for this run, and the figures are public.
            # So the row is withdrawn: deleted here, and inserted again, with the text its file has then and the
            # scope the rules give it, by the first run that reads the file (mg.upsert_note sets the scope of
            # every note it writes). No row changes scope without its file having been read in the same run.
            # This is done whatever was decided about deletions above, after an incomplete walk and for a folder
            # found empty too: those rules protect the copy from a folder that is not there, this one protects
            # the text from a reader it is not for. An error here fails the whole run (nothing is written).
            withdrawn = sorted(path for path, scope in present.items()
                               if path not in written and scopes.scope_for(path) != scope)
            if withdrawn:
                cur.execute("DELETE FROM mg.notes WHERE path = ANY(%s)", (withdrawn,))
                result.withdrawn = cur.rowcount
                log.warning("%d note(s) %s from the database: the rules give their path another scope and their "
                            "file was not read in this run; they come back when it is", result.withdrawn,
                            "would be withdrawn" if dry_run else "withdrawn")
                for path in withdrawn:
                    log.debug("withdrawn: %s", _shown(path))
        if dry_run:
            conn.rollback()
        else:
            conn.commit()
    except SyncConfigError:
        conn.rollback()
        raise
    except psycopg2.Error as exc:
        _db_error(exc, "sync")
        conn.rollback()
        result = Result(dry_run=dry_run, failed=True, skipped=result.skipped, walk_errors=result.walk_errors,
                        deletions_skipped="database error, nothing written")
    finally:
        conn.close()
    return result


# ---------------------------------------------------------------------------------------------------------- CLI


def _require(env: Mapping[str, str], key: str) -> str:
    value = env.get(key, "").strip()
    if not value:
        raise SyncConfigError(f"{key} is missing or empty")
    return value


def main(argv: list[str] | None = None, env: Mapping[str, str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="memory-gate-sync",
        description="Copy a folder of Markdown notes into Memory Gate (configuration from MG_SYNC_DSN, "
        "MG_VAULT_DIR, MG_SCOPES_FILE).",
    )
    parser.add_argument("--dry-run", action="store_true", help="report what would change, write nothing")
    parser.add_argument("--allow-empty", action="store_true",
                        help="allow a run that finds no notes to delete every note in the database")
    args = parser.parse_args(argv)
    env = os.environ if env is None else env

    level = env.get("MG_LOG_LEVEL", "INFO").strip().upper() or "INFO"
    if level not in ("DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"):
        print("memory-gate-sync: MG_LOG_LEVEL must be DEBUG, INFO, WARNING, ERROR or CRITICAL", file=sys.stderr)
        return 2
    logging.basicConfig(level=level, format="%(asctime)s %(levelname)s %(name)s %(message)s")
    log.setLevel(level)

    try:
        dsn = _require(env, "MG_SYNC_DSN")
        try:
            psycopg2.extensions.parse_dsn(dsn)
        except psycopg2.ProgrammingError:
            raise SyncConfigError("MG_SYNC_DSN is not a valid Postgres connection string") from None
        vault = Path(_require(env, "MG_VAULT_DIR"))
        scopes_file = _require(env, "MG_SCOPES_FILE")
        scopes = load_scope_map(scopes_file)
        result = run_sync(dsn, vault, scopes, dry_run=args.dry_run, allow_empty=args.allow_empty,
                          reload=lambda: load_scope_map(scopes_file))
    except SyncConfigError as exc:
        log.error("refused: %s", exc)
        return 2
    (log.warning if result.exit_code else log.info)("%s", result.summary())
    return result.exit_code


def cli() -> None:
    sys.exit(main())


if __name__ == "__main__":
    cli()
