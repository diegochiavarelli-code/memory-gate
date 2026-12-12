# The sync

`memory-gate-sync` copies a folder of Markdown notes into `mg.notes` in one transaction and exits. Run it from
cron, a systemd timer or a file watcher. The folder is the source of truth; the database is a copy.

    memory-gate-sync [--dry-run] [--allow-empty]

## Configuration

| Variable | Meaning |
|---|---|
| `MG_SYNC_DSN` | Postgres DSN of a LOGIN role that is a member of `mg_sync` only |
| `MG_VAULT_DIR` | the vault root folder |
| `MG_SCOPES_FILE` | TOML file mapping path prefixes to scopes |
| `MG_LOG_LEVEL` | `DEBUG`, `INFO` (default), `WARNING`, `ERROR` or `CRITICAL` |

The role is vetted before anything is read. It is refused when it cannot use `mg_sync`, and when it is, or is a
member of, anything more: a superuser or another privileged attribute, another `mg_*` role (a tool's group, a
reader with scopes), a predefined `pg_*` role, the owner of schema `mg`, a membership held with the admin option,
the right to set `session_replication_role`; so is the group `mg_sync` itself given LOGIN, and a session in which
triggers do not fire. Memberships that are not inherited count. The session runs with `search_path=pg_catalog`.
Two runs on the same database do not overlap: the second one is refused ("another sync is running on this
database"). The scopes file is read again once the run holds that lock (log line `scope map read again under the
lock`): the rules applied are those of the moment the run starts copying, not those it read at start-up while
another run still held the lock.

`mg_sync` can write notes but cannot read their text back. It reads only the key columns (`path`, `scope`,
`content_hash`, `modified_at`, `synced_at`), and may call `mg.folder_key`, which the folder index uses. The text
it sends travels in its own statements, which another session of the same role sees in `pg_stat_activity`
(Y9 in the [threat model](threat-model.md#known-limitations)).

## The scopes file

```toml
default = "public"

[[rule]]
prefix = "Finance/"
scope = "finance"
```

- `default` is required: it is the scope of every note outside the rules, and a file without it is refused. There
  is no implicit default, so a file cannot make notes public by leaving a line out. Every run states it in the log
  at `INFO`: `scope map: 1 rule(s); notes outside every rule get scope public`.
- A prefix is a path from the vault root, written like a note path, in one of two forms:

  | Form | Example | Matches |
  |---|---|---|
  | ends with `/` | `Finance/` | the folder and everything below it: `Finance/budget.md`, `Finance/2026/q1.md` |
  | ends with `.md` (in any letter case) | `Finance/budget.md` | that one note |

  Anything else is refused, with the position of the rule in the file and the form to use. `finance` without the
  slash is refused because it would also match `finance-old/x.md` and `financex.md`; `./Finance/` and `Finance//`
  are refused because no note path starts like that, and the notes they were written for would silently get
  `default`. The same goes for a leading `/`, a `\`, a `.` or `..` segment, a `..` anywhere, a control character,
  a space at the start or the end of the prefix, a name that starts with `.` (hidden files and folders are never
  copied), and a prefix too long for any note path.
- The longest matching prefix wins, ignoring letter case and Unicode normalisation form: `Finance/`, `finance/`
  and `FINANCE/` are the same prefix. Because a folder prefix ends with `/`, it never matches a sibling whose
  name only starts the same way.
- A prefix may appear only once. Two rules that differ only by letter case or normalisation form are the same
  prefix written twice, and the file is refused (also when both name the same scope): which of the two would win
  is not something to guess.
- Every scope named in the file must already exist (`SELECT mg.scope_add('finance', '...')` as the owner),
  otherwise the run stops before touching anything.
- Unknown keys are errors, and a rule has exactly `prefix` and `scope`.

`demo/scopes.toml` is the file of the demo.

## What is copied

Every regular file under the root whose name ends in `.md` (in any case), with:

- its path relative to the root (POSIX separators, Unicode NFC);
- its title: frontmatter `title:`, else the first `# ` heading outside code fences, else the file name;
- its modification time;
- its scope, from the scopes file.

The folder is read through directory descriptors, never through paths. The root is opened once; each subfolder is
opened relative to its parent's descriptor without following a link, and only if it is still the folder (same
device and inode) that its parent's listing showed; each file is opened relative to its folder's descriptor in the
same way and checked again once open. A folder or file that is swapped for a symbolic link between the listing and
the open is therefore not followed: nothing behind a link, inside or outside the vault, is copied under the path
of the link. Folders waiting to be read are kept as names, not as open descriptors, so a wide or deep vault needs
three descriptors at most. The root itself is trusted: if `MG_VAULT_DIR` is a symbolic link it is followed once,
at the start.

Skipped and counted, never fatal:

| Counter | What |
|---|---|
| `skipped_hidden` | files and folders whose name starts with `.` (`.git`, `.obsidian`, the writer's temporary files) |
| `skipped_symlink` | symbolic links, to files or to folders: never followed, also when the link took the place of a real file or folder while the run was reading the vault |
| `skipped_changed` | a file or folder that was replaced by something else than a link between its listing and its reading (another file under the same name, as when an editor saves by renaming; a folder that became a file). A file keeps its row and is copied by the next run; a folder makes the run incomplete (see Deletions) |
| `skipped_too_large` | files over 1 MiB |
| `skipped_not_text` | files that are not UTF-8 text, or contain a NUL character |
| `skipped_bad_path` | paths the proposal table would refuse: control characters, `\`, `..`, longer than 500 characters, names that are not valid Unicode |
| `skipped_duplicate_path` | a second spelling (NFC and NFD) of a name already copied |
| `skipped_refused_by_db` | a note the database refused (the SQLSTATE is logged) |

A file that is still there but skipped for its content (too large, not text, refused by the database), or because
it was replaced while the run was reading its folder (`skipped_changed`), keeps the row it had: a file caught in
the middle of a write does not vanish from the copy.

## Rows that stay follow the current rules

A row can outlive a run without being written by it: its file was skipped for its content (above), or the run
deleted nothing (below). Such a row holds old text. It stays as long as the scopes file still gives its path the
scope it has. When the rules now give that path another scope, the row is withdrawn: deleted from the database
and counted as `withdrawn`. It comes back, with the text of the file and the right scope, at the first run that
reads the file. So no row changes scope without its file having been read in the same run: a new rule that
reserves a folder takes effect at once, also on a note whose file can no longer be copied, and a rule that opens
a folder never shows readers the old text of a file the run could not read.

This holds whatever the run: also after an incomplete walk, and when the folder is empty. A wrong scopes file
together with an unmounted vault therefore withdraws every row whose scope would change; the next good run
brings them back.

## Deletions

Notes whose file is gone are deleted from the database, but only after a complete walk:

- if any folder or file could not be read, or a folder was replaced by another folder or by a file while the run
  was reading the vault, the run writes what it read, deletes no row for a missing file and exits 1 (a row whose
  path the rules now give another scope is still withdrawn, see above);
- if the folder holds no notes at all while the database does, no row is deleted for its missing file and the run
  exits 1: an
  unmounted or wrong folder must not empty the database. Pass `--allow-empty` to empty it on purpose.

`--dry-run` runs everything in a transaction that is rolled back, and reports the counts.

## Output and exit codes

The log holds counts only, after one line that states the default scope in use:

    scope map: 1 rule(s); notes outside every rule get scope public
    sync finished: inserted=10 updated=0 unchanged=0 deleted=0 withdrawn=0 skipped_hidden=2 skipped_symlink=0 skipped_changed=0 skipped_too_large=0 skipped_not_text=0 skipped_bad_path=0 skipped_duplicate_path=0 skipped_refused_by_db=0 walk_errors=0

Paths appear only at `DEBUG`, on one line each and with control, invisible and bidirectional characters shown as
escapes (`\x1b`, `\u202e`): a file name cannot draw on the terminal or forge a log line. Note text, DSNs and
database error messages never appear.

| Exit code | Meaning |
|---|---|
| 0 | complete |
| 1 | incomplete: walk errors, a database error (nothing written), or a refusal to empty the database |
| 2 | refused before anything was written: a variable missing, an invalid scopes file, an unknown scope, a superuser or a role outside `mg_sync`, no connection, another sync running |

## Scheduling

A written block becomes readable only after the next sync, so run the sync after the writer, and often enough
for the notes people edit by hand. See [operations.md](operations.md#scheduling).

## Known limitations

Y1 to Y10 in the [threat model](threat-model.md#sync): every run reads the whole folder, the copy is one-way and
the folder wins, a move or rename is a delete plus an insert, paths are case-sensitive in the database, only
`title:` is read from the frontmatter and scope comes from the path only, a file changed during the run may be
copied half-written until the next run, a note that grows past 1 MiB (the writer appends up to 16 MiB) is no
longer copied, a hard link is read like any other file, the sync's credential decides the scope of every
note, and an incomplete run deletes nothing, so a moved note keeps its old row until a complete one.
