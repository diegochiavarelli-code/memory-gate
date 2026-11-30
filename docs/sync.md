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

The role is vetted before anything is read: a superuser is refused, a role that is not a member of `mg_sync` is
refused, and a role that also holds other `mg_*` roles gets a warning. Two runs on the same database do not
overlap: the second one is refused ("another sync is running on this database").

`mg_sync` can write notes but cannot read their text back. It reads only the key columns (`path`, `scope`,
`content_hash`, `modified_at`, `synced_at`).

## The scopes file

```toml
default = "public"

[[rule]]
prefix = "Finance/"
scope = "finance"
```

- The longest matching prefix wins, ignoring case and Unicode normalisation form. Notes that match no rule get
  `default` (`public` when the key is missing).
- Every scope named in the file must already exist (`SELECT mg.scope_add('finance', '...')` as the owner),
  otherwise the run stops before touching anything.
- Unknown keys are errors, a rule has exactly `prefix` and `scope`, and a prefix may appear only once.
- A prefix is relative to the vault root and uses `/`.

`demo/scopes.toml` is the file of the demo.

## What is copied

Every regular file under the root whose name ends in `.md` (in any case), with:

- its path relative to the root (POSIX separators, Unicode NFC);
- its title: frontmatter `title:`, else the first `# ` heading outside code fences, else the file name;
- its modification time;
- its scope, from the scopes file.

Skipped and counted, never fatal:

| Counter | What |
|---|---|
| `skipped_hidden` | files and folders whose name starts with `.` (`.git`, `.obsidian`, the writer's temporary files) |
| `skipped_symlink` | symbolic links, to files or to folders: never followed |
| `skipped_too_large` | files over 1 MiB |
| `skipped_not_text` | files that are not UTF-8 text, or contain a NUL character |
| `skipped_bad_path` | paths the proposal table would refuse: control characters, `\`, `..`, longer than 500 characters, names that are not valid Unicode |
| `skipped_duplicate_path` | a second spelling (NFC and NFD) of a name already copied |
| `skipped_refused_by_db` | a note the database refused (the SQLSTATE is logged) |

A file that is still there but skipped for its content (too large, not text, refused by the database) keeps the
row it had: a file caught in the middle of a write does not vanish from the copy.

## Rows that stay follow the current rules

A row can outlive a run without being written by it: its file was skipped for its content (above), or the run
deleted nothing (below). Such a row keeps its title, text and dates, but not its scope. The scope depends on the
path only, so every run gives each remaining row the scope the scopes file gives its path now, and counts the rows
it moved as `rescoped`. A new rule that moves a folder to a reserved scope therefore takes effect on every row in
the same run, also on a note whose file can no longer be copied; without this the old row would stay readable
under its old scope. A row whose scope is already right is not touched.

If the database refuses such a change, the whole run fails with exit code 1 and writes nothing.

## Deletions

Notes whose file is gone are deleted from the database, but only after a complete walk:

- if any folder or file could not be read, the run writes what it read, deletes nothing and exits 1 (the rows
  that stay still get their current scope);
- if the folder holds no notes at all while the database does, nothing is deleted and the run exits 1: an
  unmounted or wrong folder must not empty the database. Pass `--allow-empty` to empty it on purpose.

`--dry-run` runs everything in a transaction that is rolled back, and reports the counts.

## Output and exit codes

The log holds counts only:

    sync finished: inserted=10 updated=0 unchanged=0 deleted=0 rescoped=0 skipped_hidden=2 skipped_symlink=0 skipped_too_large=0 skipped_not_text=0 skipped_bad_path=0 skipped_duplicate_path=0 skipped_refused_by_db=0 walk_errors=0

Paths appear only at `DEBUG`. Note text, DSNs and database error messages never appear.

| Exit code | Meaning |
|---|---|
| 0 | complete |
| 1 | incomplete: walk errors, a database error (nothing written), or a refusal to empty the database |
| 2 | refused before anything was written: a variable missing, an invalid scopes file, an unknown scope, a superuser or a role outside `mg_sync`, no connection, another sync running |

## Scheduling

A written block becomes readable only after the next sync, so run the sync after the writer, and often enough
for the notes people edit by hand. See [operations.md](operations.md#scheduling).

## Known limitations

Y1 to Y6 in the [threat model](threat-model.md#sync): every run reads the whole folder, the copy is one-way and
the folder wins, a move or rename is a delete plus an insert, paths are case-sensitive in the database, only
`title:` is read from the frontmatter and scope comes from the path only, and a file changed during the run may be
copied half-written until the next run.
