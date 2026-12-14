# Changelog

Notable changes, newest first. Version numbers follow the package version in `pyproject.toml`.

## 0.1.1 — 2026-12-14

No change to the package code or the schema.

- Prepared for the MCP Registry as `io.github.diegochiavarelli-code/memory-gate`: the README carries the registry's
  ownership line, and `server.json` describes the package in local stdio mode for a consumer named `assistant`.
- The README opens with a recording of the demo; the tape that makes it is in `demo/recording/`.
- Issue templates; `SECURITY.md` covers the latest release.

## 0.1.0 — 2026-12-12

The first version, on PyPI as `memory-gate` and as images on the GitHub container registry.

### Database schema (`schema/`)

- Scopes as marker roles (`mg_scope_<name>`), and `mg.readable_notes`, a `security_barrier` view that filters on
  the scopes of the role that logged in.
- Six group roles with minimal privileges: `mg_reader`, `mg_sync`, `mg_proposer`, `mg_approver`, `mg_writer`,
  `mg_notifier`.
- Immutable proposals with idempotency keys, a path policy (`needs_approval`, `auto_approve`, `forbidden`) and a
  daily cap per consumer, which holds for SQL clients too (`mg.propose` works in a fresh read committed
  transaction only). A policy rule names a folder (`Name/`) or one note (`Name.md`), and `auto_approve` decides alone only
  for a proposer that reads nothing but the scope `public` and can do nothing more than a consumer, and never
  when the folder of the target holds a note the database keeps in another scope; `mg.claim` asks again and
  fails such an item with `policy_recheck`. One rule per folder or note: a second one in another spelling
  (letter case, Unicode form) is refused. `mg.scope_add` refuses a marker role that can log in.
- Outcomes with a revision-checked state machine, a claim for the writer, and an append-only history.
- Every file can be re-applied, by a dedicated owner that is not a superuser; it resets the attributes of the
  group roles, and stops with the `ALTER ROLE` to run when one of them holds an attribute only a superuser can
  take away, or any attribute of a group the owner holds no admin option on (PostgreSQL 16 and later).

### Tools (`memory_gate/`)

- `memory-gate`: MCP server over streamable HTTP with bearer tokens, one database role per consumer, and the tools
  `search`, `fetch`, `recent`, `propose`, `my_proposals`. `fetch` returns a bounded slice (`offset`, `max_chars`:
  default 20,000, at most 200,000) and says how long the note is. On every connection the server refuses a
  consumer whose role can do more than a consumer: the role or any role it is a member of has a privileged
  attribute, is a predefined `pg_*` role, a tool's group or the owner, or holds in schema `mg` anything outside
  the written list of a consumer's privileges, holds a membership with the admin option, or runs in a session
  where triggers do not fire. `propose` refuses a target with a bidirectional control character, and answers the
  database's refusal of a transaction that is not a fresh read committed one (`0A000`) as busy, not as an
  internal error. `my_proposals` carries an untrusted-data notice.
- `memory-gate --stdio --consumer NAME`: local stdio mode for one consumer, without a token; the client holds
  that consumer's database credential.
- `memory-gate-admin`: setup as the schema owner without typing SQL (schema, scopes, consumers, services, path
  policy); secrets go to mode-600 files, and the server receives only a SCRAM-SHA-256 verifier. The lists show
  scopes as the read wall counts them, memberships that are not inherited included. The schema files
  ship inside the package, the image installs from `uv.lock`, and `release.yml` publishes on a `v*` tag.
- `memory-gate-sync`: one-way copy of a folder of Markdown notes into the database, with scopes by path prefix.
  The folder is read through directory descriptors: a folder or file swapped for a symbolic link during a run is
  never followed. A prefix must end with `/` (a folder) or `.md` (one note), and `default` must be written in the
  scopes file. A row never changes scope without its file having been read in the same run: when the rules give
  another scope to a note the run could not read, its row is withdrawn until it can. Its session pins
  `search_path`, and the scopes file is read again once the run holds its lock.
- `memory-gate-review`: terminal tool for the approver, with proposal text neutralised for the terminal, no row
  of any view left to the terminal to wrap, and warnings when a proposal targets a note its author cannot read,
  when a new note would land in a folder that holds reserved notes, for literal look-alikes of its own escapes
  and for marks that cover letters. The width is the real terminal's (`COLUMNS` only narrows it); `show --vault`
  checks `base_hash` for approved items too.
- Every tool refuses to run with a database role that is more than a member of its own group, the group itself
  given LOGIN, a membership with the admin option, the right to set `session_replication_role`, or a session in
  which triggers do not fire.
- `memory-gate-writer`: append-only writer with path checks that never follow symbolic links nor reach a folder
  through another spelling of its name, `base_hash` checks, crash recovery and one git commit per write, built
  from the bytes written and on top of the commit the writer saw. The claim and the branch are asked again right
  before the branch moves; a tracked note is compared with the commit by content (skip-worktree and
  assume-unchanged included); recovery repairs its own index entry and never records anything but a commit under
  git; git failures at start are exit 2. Without `--git` or `--no-git`, a vault under a `.git` that git cannot use
  is refused (exit 2) instead of written without commits: pass `--git` to scheduled runs.
- `memory-gate-pending`: says whether proposals wait (exit 0 or 10) for a scheduled job; `mg_notifier` may call
  only `mg.pending_summary()` (counts and times). Consumer names are cut by terminal columns.
- `memory-gate-verify`: read-only verifier of the catalog, the privilege matrix, the memberships, the effective
  privileges of every role (attributes, predefined roles, the admin option and `session_replication_role`
  through every membership), stored settings, ownership, grant options, row level security, extra triggers, the
  exact `search_path` of every function, rewrite rules, the `auto_approve` rules against the expected file, and
  live probes as each consumer that must reach the same database.

### Governance kit (`kit/`)

- Templates: a vault schema, a memory policy in three forms (document, SQL, expected file).
- Guard hooks for coding agents: one against reading secret-like files, one against direct changes to the vault.
- A read-only vault linter.
- A database backup script and a restore test that restores into a throwaway container and compares.

### Demo, tests, documentation

- `demo/`: the whole loop in Docker Compose with an invented vault.
- A test suite with a shared corpus of hostile inputs and property-based tests; a map from each threat to its
  tests in `docs/threat-tests.md`.
- Documentation in `docs/`, checked against the code by `tests/test_docs.py`.

### Known gaps

No TLS, no OAuth, no rate limits, no web interface, no vector search, one vault per deployment, no Windows
support. The full list is in `docs/threat-model.md`.
