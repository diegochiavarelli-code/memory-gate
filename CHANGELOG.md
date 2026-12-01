# Changelog

Notable changes, newest first. Version numbers follow the package version in `pyproject.toml`.

## 0.1.0 — unreleased

The first version. Nothing has been published yet; this is what exists on `main`.

### Database schema (`schema/`)

- Scopes as marker roles (`mg_scope_<name>`), and `mg.readable_notes`, a `security_barrier` view that filters on
  the scopes of the role that logged in.
- Six group roles with minimal privileges: `mg_reader`, `mg_sync`, `mg_proposer`, `mg_approver`, `mg_writer`,
  `mg_notifier`.
- Immutable proposals with idempotency keys, a path policy (`needs_approval`, `auto_approve`, `forbidden`) and a
  daily cap per consumer. A policy rule names a folder (`Name/`) or one note (`Name.md`), and `auto_approve`
  decides alone only for a proposer that reads nothing but the scope `public`. One rule per folder or note:
  a second one in another spelling (letter case, Unicode form) is refused.
- Outcomes with a revision-checked state machine, a claim for the writer, and an append-only history.
- Every file can be re-applied, by a dedicated owner that is not a superuser.

### Tools (`memory_gate/`)

- `memory-gate`: MCP server over streamable HTTP with bearer tokens, one database role per consumer, and the tools
  `search`, `fetch`, `recent`, `propose`, `my_proposals`. `fetch` returns a bounded slice (`offset`, `max_chars`:
  default 20,000, at most 200,000) and says how long the note is. On every connection the server refuses a
  consumer whose role is more than a consumer (a superuser, a privileged attribute, a tool role, the owner).
- `memory-gate --stdio --consumer NAME`: local stdio mode for one consumer, without a token; the client holds
  that consumer's database credential.
- `memory-gate-admin`: setup as the schema owner without typing SQL (schema, scopes, consumers, services, path
  policy); secrets go to mode-600 files, and the server receives only a SCRAM-SHA-256 verifier. The schema files
  ship inside the package, the image installs from `uv.lock`, and `release.yml` publishes on a `v*` tag.
- `memory-gate-sync`: one-way copy of a folder of Markdown notes into the database, with scopes by path prefix.
  The folder is read through directory descriptors: a folder or file swapped for a symbolic link during a run is
  never followed. A prefix must end with `/` (a folder) or `.md` (one note), and `default` must be written in the
  scopes file.
- `memory-gate-review`: terminal tool for the approver, with proposal text neutralised for the terminal, and a
  warning when a proposal targets a note its author cannot read.
- `memory-gate-writer`: append-only writer with path checks that never follow symbolic links nor reach a folder
  through another spelling of its name, `base_hash` checks, crash recovery and one git commit per write.
- `memory-gate-pending`: says whether proposals wait (exit 0 or 10) for a scheduled job; `mg_notifier` may call
  only `mg.pending_summary()` (counts and times).
- `memory-gate-verify`: read-only verifier of the catalog, the privilege matrix, the memberships, the effective
  privileges of every role, rewrite rules, and live probes as each consumer.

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
