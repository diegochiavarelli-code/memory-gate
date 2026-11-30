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
                     The longest matching prefix wins, ignoring case and Unicode normalisation form (like
                     mg.policy_rules). Every scope named here must already exist in mg.scopes, or the run stops.
    MG_LOG_LEVEL     DEBUG, INFO (default), WARNING, ERROR.

What is copied: every regular `*.md` file under the root, except hidden files and folders (any name starting with
'.', such as .git or .obsidian), symbolic links (never followed, files or folders), files over MAX_NOTE_BYTES, files
that are not UTF-8 text, and paths outside the shape the proposal table accepts (see validation.check_target_path).
Each of these is counted, never fatal.

Deletion: rows whose file is no longer in the folder are deleted, but only after a complete walk. A file that is
still there but skipped for its content (too large, not text, refused by the database) keeps its old row. If any folder or
file could not be read, the run writes what it read and deletes nothing. A walk that finds no notes at all while the
database holds some is treated the same way (an unmounted or wrong folder must not empty the database), unless
--allow-empty is given.

Scope of the rows that stay: a row this run neither wrote nor deleted (a kept row, or any row after a run that
deleted nothing) keeps its text but gets the scope the rules give its path now. The scope depends on the path only,
so a new rule takes effect on every row in the same run, whether or not its file could be copied (rescoped=N).

Log: counts only. Paths appear at DEBUG level only; note text, DSNs and database error messages never appear.

Exit codes: 0 complete; 1 incomplete (walk errors or a database error: see the log); 2 configuration refused.
"""

from __future__ import annotations

import argparse
import logging
import os
import sys
import tomllib
import unicodedata
from collections import Counter
from collections.abc import Iterator, Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import psycopg2
import psycopg2.errorcodes
import psycopg2.extensions

from .validation import ProposalRejected, check_target_path

log = logging.getLogger("memory_gate.sync")

MAX_NOTE_BYTES = 1_048_576
SCOPE_NAME_CHARS = "abcdefghijklmnopqrstuvwxyz0123456789_"
SKIP_REASONS = ("hidden", "symlink", "too_large", "not_text", "bad_path", "duplicate_path", "refused_by_db")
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
    """Comparison form of a path or prefix: NFC, then case-folded (lower) like mg.category in the schema."""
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


@dataclass(frozen=True)
class ScopeMap:
    default: str = "public"
    rules: tuple[tuple[str, str], ...] = ()  # (folded prefix, scope), longest prefix first

    def scope_for(self, path: str) -> str:
        folded = _fold(path)
        for prefix, scope in self.rules:
            if folded.startswith(prefix):
                return scope
        return self.default

    @property
    def scopes(self) -> set[str]:
        return {self.default} | {scope for _, scope in self.rules}


def parse_scope_map(data: Mapping[str, Any]) -> ScopeMap:
    """Validate the parsed TOML. Unknown keys are errors: a typo must not silently map notes to the default."""
    unknown = set(data) - {"default", "rule"}
    if unknown:
        raise SyncConfigError(f"scopes file: unknown key(s) {', '.join(sorted(unknown))} (expected default, rule)")
    default = data.get("default", "public")
    if not _valid_scope_name(default):
        raise SyncConfigError("scopes file: default must be a scope name matching ^[a-z][a-z0-9_]{0,30}$")
    rules_raw = data.get("rule", [])
    if not isinstance(rules_raw, list):
        raise SyncConfigError("scopes file: rule must be an array of tables ([[rule]])")
    rules: dict[str, str] = {}
    for i, rule in enumerate(rules_raw, start=1):
        if not isinstance(rule, dict) or set(rule) != {"prefix", "scope"}:
            raise SyncConfigError(f"scopes file: rule {i} must have exactly the keys prefix and scope")
        prefix, scope = rule["prefix"], rule["scope"]
        if not isinstance(prefix, str) or not prefix.strip() or prefix != prefix.strip():
            raise SyncConfigError(
                f"scopes file: rule {i}: prefix must be a non-empty string without surrounding spaces"
            )
        if prefix.startswith("/") or "\\" in prefix:
            raise SyncConfigError(f"scopes file: rule {i}: prefix must be relative to the vault root and use '/'")
        if not _valid_scope_name(scope):
            raise SyncConfigError(f"scopes file: rule {i}: scope must match ^[a-z][a-z0-9_]{{0,30}}$")
        folded = _fold(prefix)
        if folded in rules:
            raise SyncConfigError(f"scopes file: rule {i}: the same prefix (ignoring case) appears twice")
        rules[folded] = scope
    ordered = tuple(sorted(rules.items(), key=lambda item: (-len(item[0]), item[0])))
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


def _entries(folder: Path, walk: Walk) -> Iterator[os.DirEntry]:
    try:
        with os.scandir(folder) as it:
            entries = sorted(it, key=lambda e: e.name)
    except OSError as exc:
        walk.errors += 1
        log.warning("cannot list a folder (%s); deletions disabled for this run", type(exc).__name__)
        log.debug("unreadable folder: %s", folder)
        return iter(())
    return iter(entries)


def walk_vault(root: Path, scopes: ScopeMap, max_bytes: int = MAX_NOTE_BYTES) -> Walk:
    walk = Walk()
    seen: set[str] = set()
    stack = [root]
    while stack:
        folder = stack.pop()
        subfolders: list[Path] = []
        for entry in _entries(folder, walk):
            rel = Path(entry.path).relative_to(root).as_posix()
            if entry.name.startswith("."):
                walk.skipped["hidden"] += 1
                log.debug("skip hidden: %s", rel)
                continue
            try:
                if entry.is_symlink():
                    walk.skipped["symlink"] += 1
                    log.debug("skip symlink: %s", rel)
                    continue
                if entry.is_dir(follow_symlinks=False):
                    subfolders.append(Path(entry.path))
                    continue
                if not (entry.is_file(follow_symlinks=False) and entry.name.lower().endswith(".md")):
                    continue
                st = entry.stat(follow_symlinks=False)
            except OSError as exc:
                walk.errors += 1
                log.warning("cannot inspect an entry (%s); deletions disabled for this run", type(exc).__name__)
                log.debug("unreadable entry: %s", rel)
                continue
            path = note_path(rel)
            if path is None:
                walk.skipped["bad_path"] += 1
                log.debug("skip path shape: %r", rel)
                continue
            if path in seen:  # two spellings (NFC and NFD) of the same name on a file system that keeps both
                walk.skipped["duplicate_path"] += 1
                log.debug("skip duplicate path: %s", path)
                continue
            if st.st_size > max_bytes:
                walk.skipped["too_large"] += 1
                walk.kept.add(path)
                log.debug("skip too large: %s", path)
                continue
            note = _read_note(Path(entry.path), path, st, scopes, max_bytes, walk)
            if note is not None:
                seen.add(path)
                walk.notes.append(note)
        stack.extend(reversed(subfolders))
    return walk


def _read_note(file: Path, path: str, st: os.stat_result, scopes: ScopeMap, max_bytes: int, walk: Walk) -> Note | None:
    try:
        # O_NOFOLLOW: if the file was swapped for a symlink after the scan, opening fails instead of following it.
        fd = os.open(file, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
        with os.fdopen(fd, "rb") as fh:
            data = fh.read(max_bytes + 1)
    except OSError as exc:
        walk.errors += 1
        log.warning("cannot read a file (%s); deletions disabled for this run", type(exc).__name__)
        log.debug("unreadable file: %s", path)
        return None
    if len(data) > max_bytes:
        walk.skipped["too_large"] += 1
        walk.kept.add(path)
        log.debug("skip too large: %s", path)
        return None
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        text = None
    if text is None or "\x00" in text:  # Postgres text cannot hold NUL
        walk.skipped["not_text"] += 1
        walk.kept.add(path)
        log.debug("skip not UTF-8 text: %s", path)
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
    rescoped: int = 0  # rows this run could not rewrite, moved to the scope the rules give their path now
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
            f"deleted={self.deleted} rescoped={self.rescoped} {skipped} walk_errors={self.walk_errors}"
        )
        if self.deletions_skipped:
            line += f" deletions=skipped({self.deletions_skipped})"
        return line


def _db_error(exc: psycopg2.Error, what: str) -> None:
    # Only the class and SQLSTATE: error messages can quote values, DSN parts or note text.
    log.error("%s failed: class=%s sqlstate=%s", what, type(exc).__name__, getattr(exc, "pgcode", None) or "-")


def vet_role(cur: Any) -> None:
    """Refuse a superuser (it is a member of every role: the sync would run with every privilege, the owner's
    and the readers' included) and a role that is not a member of mg_sync."""
    cur.execute("SELECT r.rolsuper FROM pg_catalog.pg_roles r WHERE r.rolname = session_user")
    row = cur.fetchone()
    if row is None or row[0]:
        raise SyncConfigError("MG_SYNC_DSN logs in as a superuser: use a LOGIN role that is a member of mg_sync only")
    cur.execute(
        "SELECT pg_catalog.pg_has_role(session_user, 'mg_sync', 'USAGE') "
        "FROM pg_catalog.pg_roles WHERE rolname = 'mg_sync'"
    )
    row = cur.fetchone()
    if row is None or not row[0]:
        raise SyncConfigError("MG_SYNC_DSN logs in as a role that is not a member of mg_sync")
    cur.execute(
        r"SELECT count(*) FROM pg_catalog.pg_roles g "
        r"WHERE g.rolname LIKE 'mg\_%' AND g.rolname <> 'mg_sync' "
        r"AND pg_catalog.pg_has_role(session_user, g.oid, 'USAGE')"
    )
    extra = cur.fetchone()[0]
    if extra:
        log.warning("the sync role is also a member of %d other Memory Gate role(s): it should hold mg_sync only",
                    extra)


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
) -> Result:
    """One sync run. Raises SyncConfigError when the run is refused before anything is written."""
    if not vault.is_dir():
        raise SyncConfigError("MG_VAULT_DIR is not a readable folder")
    try:
        # The operator's own session options first, ours last so that they win (as in db.py).
        theirs = psycopg2.extensions.parse_dsn(dsn).get("options") or ""
        ours = f"-c statement_timeout={statement_timeout_ms} -c lock_timeout=10000"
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
                    log.debug("refused note: %s", note.path)
                    continue
                outcome = cur.fetchone()[0]
                if outcome not in ("inserted", "updated", "unchanged"):
                    raise RuntimeError("mg.upsert_note returned an unexpected value")
                cur.execute("RELEASE SAVEPOINT note")
                written.add(note.path)
                setattr(result, outcome, getattr(result, outcome) + 1)
                log.debug("%s: %s", outcome, note.path)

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
                    log.debug("deleted: %s", path)
                    del present[path]

            # Every row that stays without having been written by this run (its file was skipped for its content
            # or could not be read, or nothing was deleted) still carries the scope of an earlier run. The scope
            # depends on the path only, so the current rules are applied to it here: without this, a note that a
            # new rule moves to a reserved scope would stay readable under the old one for as long as its file
            # cannot be copied. Only the scope changes; an error here fails the whole run (nothing is written).
            moves: dict[str, list[str]] = {}
            for path, scope in present.items():
                if path not in written and scopes.scope_for(path) != scope:
                    moves.setdefault(scopes.scope_for(path), []).append(path)
            for scope, paths in sorted(moves.items()):
                cur.execute("UPDATE mg.notes SET scope = %s WHERE path = ANY(%s) AND scope <> %s",
                            (scope, sorted(paths), scope))
                result.rescoped += cur.rowcount
                for path in sorted(paths):
                    log.debug("rescoped: %s", path)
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
        scopes = load_scope_map(_require(env, "MG_SCOPES_FILE"))
        result = run_sync(dsn, vault, scopes, dry_run=args.dry_run, allow_empty=args.allow_empty)
    except SyncConfigError as exc:
        log.error("refused: %s", exc)
        return 2
    (log.warning if result.exit_code else log.info)("%s", result.summary())
    return result.exit_code


def cli() -> None:
    sys.exit(main())


if __name__ == "__main__":
    cli()
