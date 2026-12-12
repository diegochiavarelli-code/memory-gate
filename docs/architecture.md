# Architecture

How the pieces fit, what the database holds, and why it is built this way. For what each piece does not cover, see
the [threat model](threat-model.md).

## Components

| Component | What it is | Runs as | Reference |
|---|---|---|---|
| Vault folder | a folder of Markdown notes, usually a git work tree: the source of truth | files on one machine | [`kit/VAULT_SCHEMA.md`](../kit/VAULT_SCHEMA.md) |
| `memory-gate-sync` | copies the folder into `mg.notes`, one transaction per run | a LOGIN role in `mg_sync` | [sync.md](sync.md) |
| Postgres, schema `mg` | notes by scope, proposals, outcomes, history, path policy | owned by a dedicated owner role | [`schema/README.md`](../schema/README.md) |
| `memory-gate` | the MCP server: five tools over HTTP, or over standard input and output for one local consumer | one LOGIN role per consumer | [server.md](server.md) |
| `memory-gate-review` | the terminal tool of the person who approves | a LOGIN role in `mg_approver` | [review-and-writer.md](review-and-writer.md) |
| `memory-gate-writer` | appends approved proposals to the vault | a LOGIN role in `mg_writer` | [review-and-writer.md](review-and-writer.md) |
| `memory-gate-pending` | tells a scheduled job whether proposals wait: one line and an exit code | a LOGIN role in `mg_notifier`, or the approver's | [review-and-writer.md](review-and-writer.md#knowing-that-something-waits) |
| `memory-gate-verify` | read-only check that a live database still enforces the wall | the owner, plus each consumer for probes | [verify.md](verify.md) |
| Governance kit | policy templates, guard hooks for coding agents, a vault linter, backup with a restore test | independent of the package | [`kit/README.md`](../kit/README.md) |

```mermaid
flowchart LR
    vault[("Vault folder (Markdown, git)")]
    sync["memory-gate-sync"]
    db[("Postgres, schema mg")]
    server["memory-gate (MCP server)"]
    a1["Assistant A: public + finance"]
    a2["Assistant B: public"]
    person["Person: memory-gate-review"]
    writer["memory-gate-writer"]
    pending["memory-gate-pending"]
    verify["memory-gate-verify"]

    vault -->|"read"| sync
    sync -->|"upsert notes"| db
    db -->|"notes of the caller's scopes"| server
    server -->|"search, fetch, recent"| a1
    server -->|"search, fetch, recent"| a2
    a1 -.->|"propose"| server
    a2 -.->|"propose"| server
    server -.->|"insert proposal"| db
    db -.->|"approval queue"| person
    db -.->|"how many wait, since when"| pending
    person -.->|"approve or reject"| db
    db -.->|"write queue"| writer
    writer -.->|"append block, commit"| vault
    verify -->|"read-only checks"| db
```

Solid arrows are the read path, dotted arrows the write path. The two meet only in the vault folder: a written
block becomes readable after the next sync. `memory-gate-pending` is what a scheduled job runs to learn that the
approval queue is not empty; telling the person is done by the operator's own tools, outside Memory Gate.

## Data model

Everything is in schema `mg`. PUBLIC has no access to it.

### Notes

`mg.notes` is a copy of the vault: `path` (primary key, relative to the vault root), `scope`, `title`, `content`,
`content_hash` (sha256 of the content, hex), `tsv` (the full-text index), `modified_at` (the file's modification
time) and `synced_at`. `content_hash` and `tsv` are recomputed by a trigger on every insert and update, so the
sync cannot supply a wrong hash.

Nobody but the owner can select from `mg.notes`. Consumers read `mg.readable_notes`, a `security_barrier` view that
keeps only the rows for which `mg.can_read(scope)` is true.

### Scopes are marker roles

A scope is a row in `mg.scopes` plus a NOLOGIN role named `mg_scope_<name>` that holds no privilege at all.
Membership is the permission: `mg.can_read('finance')` is true when the role that **logged in** (`session_user`) is a
member of `mg_scope_finance`. Granting a scope is `GRANT mg_scope_finance TO alice`; taking it away is `REVOKE`.

A note's scope comes from its path, through the prefix rules of the sync (`MG_SCOPES_FILE`). Moving a note to
another folder can change who reads it.

### Proposals

`mg.proposals` holds one row per proposal: `id`, `created_at`, `consumer`, `body` (1 to 20,000 characters),
`target_path`, `source`, `idempotency_key`, `base_hash`. A consumer adds a row only through `mg.propose()`, which
records `session_user` as the consumer: the caller cannot name another one. Rows are immutable: triggers refuse
`UPDATE`, `DELETE` and `TRUNCATE`, for the owner too.

A path policy (`mg.policy_rules`, longest matching prefix wins, case and Unicode normalisation ignored) gives each
target path a category when the proposal is made:

| Category | Effect |
|---|---|
| `needs_approval` (default) | the proposal waits for a person |
| `auto_approve` | the proposal of a consumer that reads nothing but `public` and is no more than a consumer goes straight to the write queue, decided by `policy`, unless the folder of its target holds a note the database keeps in another scope (asked again when the writer claims it: `policy_recheck`); every other proposal waits for a person |
| `forbidden` | `mg.propose()` fails with `MG403` |

### Outcomes and their states

`mg.outcomes` holds the current state of each proposal: a `decision`, an `execution`, a `revision` that goes up
by one on every change, who decided, who claimed, `written_ref` and `failure_reason`.

```mermaid
stateDiagram-v2
    state "pending / none" as pending
    state "approved / queued" as queued
    state "approved / writing" as writing
    state "approved / written" as written
    state "approved / failed" as failed
    state "rejected / none" as rejected

    [*] --> pending: propose
    [*] --> queued: propose on an auto_approve path, reading only public
    pending --> queued: decide approved
    pending --> rejected: decide rejected
    queued --> writing: claim
    queued --> rejected: decide rejected
    writing --> written: mark_written
    writing --> failed: mark_failed or release_stale
    failed --> queued: requeue
    failed --> rejected: decide rejected
    written --> [*]
    rejected --> [*]
```

The same in words:

- `pending/none` becomes `approved/queued` or `rejected/none` when the approver decides.
- `approved/queued` becomes `approved/writing` when a writer claims it. Until then it can still be rejected.
- `approved/writing` becomes `approved/written` or `approved/failed`, and only the writer that claimed it can say
  which. A claimed write cannot be rejected: the writer may already be changing the vault.
- If the writer died, the approver releases the claim once it is older than `claim_timeout_minutes` (default 15):
  the item becomes `approved/failed` with reason `stale claim`.
- `approved/failed` goes back to the queue (`requeue`) or is rejected.
- `approved/written` and `rejected/none` are final. Nothing ever returns to `pending`.

Every change is a compare-and-swap: the caller passes the revision it saw, and a change against another revision
fails with `MG409` and changes nothing. The transition rules are a trigger on the table, so they hold for the
functions and for the owner alike.

### History

`mg.outcome_history` gets one row when an outcome is created and one per change, with the login role that made it
(`actor`) and the time. Triggers refuse `UPDATE`, `DELETE` and `TRUNCATE`. Together with the immutable proposals
this is the record: what was proposed, by which consumer, who approved it, which writer wrote it, and under which
reference (a git commit id, or `sha256:<hash>` without git).

## Why database roles and `session_user`

The rule "this assistant may read these notes" is checked by Postgres, not by the server.

- **One place to get it right.** A filter in application code has to be repeated in every query and every new
  tool. Here a consumer's connection cannot select from `mg.notes` at all; it can only use a view that filters.
  A wrong query in the server cannot return a row that the consumer's role may not read.
- **The server holds no privilege of its own.** It has no database account. For each call it connects as the
  calling consumer's LOGIN role and closes the connection afterwards. What remains for the server to get right is
  which consumer is calling; that is checked in two places (the token, and the request the token arrived on).
  In the local stdio mode there is one consumer per process, fixed at start, and the process holds that
  consumer's DSN alone.
- **`session_user`, not `current_user`.** Inside a `SECURITY DEFINER` function `current_user` is the function's
  owner, who can read everything. `session_user` stays the role that authenticated. `SET ROLE` can only switch to
  a role the login role is already a member of, so it cannot widen what `session_user` grants.
- **Checkable from outside.** Roles, memberships and grants are catalog rows. `memory-gate-verify` compares them
  with an expected file and probes the database as each consumer.

The cost:

- one LOGIN role per consumer, and no connection pooler that shares a role (D7);
- one short connection per tool call, no pool, so the server is not built for high request rates;
- roles are cluster-wide, so one Memory Gate database per Postgres cluster (D2);
- a database superuser and the schema owner are outside the wall (D3).

## Why writes are append-only

An assistant never changes a note. It can only ask for text to be added, and a person decides.

- **A person can review an addition.** A block of text for a named note is something a person can read in a
  terminal and judge. A diff against a note that may have changed since is not.
- **Nothing is lost by a wrong approval.** The writer adds a marked block at the end of a note and never touches
  the text above it. Undoing a write is removing one block, or reverting one git commit.
- **Provenance stays in the note.** Each block carries its proposal id, the date and the consumer. The id leads to
  the proposal, its source and the approval.
- **One writer, one rule.** A single program with one job is small enough to test against hostile paths and
  hostile text.

The cost: an assistant cannot correct, move or delete anything (W2). Those stay human acts. Notes that receive many
additions grow at the end and need a person to fold the blocks into the text now and then.

## Who may do what

The privilege table is in [`schema/README.md`](../schema/README.md#roles). In short:

| Role | Reads | Changes |
|---|---|---|
| consumer (`mg_reader`, scopes, optionally `mg_proposer`) | notes of its scopes; its own proposals without text or failure reason | inserts proposals |
| sync (`mg_sync`) | scopes, and the key columns of notes, never their text | notes |
| approver (`mg_approver`) | pending proposals; approved ones not yet written | decisions, requeue, release |
| notifier (`mg_notifier`) | per consumer, how many proposals wait and since when; no text, path, source or id | nothing |
| writer (`mg_writer`) | the write queue and its own claims | claim, written, failed; the vault folder |
| owner | everything | scopes, policy rules, settings, grants; it cannot rewrite proposals or history (triggers refuse) |

No role combines reading notes, deciding and writing. Each program holds this about its own role: the server
refuses, on every connection, a consumer that can do more than a consumer, and the review tool, the writer, the
sync and the notifier refuse to run with a role that is more than a member of their own group (a privileged
attribute, another `mg_*` role, a predefined role, the owner, or a privilege in schema `mg` that the group does
not have). The verifier
fails when a consumer holds `mg_sync`, `mg_approver`, `mg_writer` or `mg_notifier`.

## Design decisions and trade-offs

| Decision | Why | What it costs |
|---|---|---|
| The folder is the source of truth; the database is a copy | notes stay plain files a person edits with any tool; the copy can be rebuilt | a written block is readable only after the next sync; proposals and decisions exist only in the database and need a backup |
| Scope comes from the path | one rule a person can see in the file tree | no per-note scope (Y5); moving a note changes who reads it |
| A hidden note answers like a missing one | a consumer must not learn that a path exists | harder debugging: "not found" has two meanings |
| Full-text search in Postgres, no embeddings | nothing leaves the database; no model or key to run | no semantic search; a sequential scan of readable notes (D4) |
| Static bearer tokens, one per consumer | small, testable, no authorization server to run | no OAuth, no expiry; clients that only speak OAuth cannot connect ([connecting-clients.md](connecting-clients.md)) |
| A local stdio mode for one consumer, without a token | clients that start their servers as child processes can connect; the consumer is fixed when the process starts | the client's configuration holds a database credential, so the server's own checks can be bypassed by connecting directly; the database's cannot ([server.md](server.md#what-changes-in-the-trust-model)) |
| Approval in a terminal tool | the smallest surface on which to make hostile text visible | no web interface, no notifications (W8) |
| The approval queue is observable, not announced | `memory-gate-pending` gives a scheduled job counts and an exit code through a role that can read nothing else; the channel (mail, chat, desktop) is the operator's own tool, so no network code and no channel secret live here | one more thing to schedule; the job repeats itself until the queue is empty |
| Every decision carries the revision the person saw | an approval cannot land on a state the person did not look at | the revision has to be typed |
| One git commit per write | each write can be found and reverted alone | notes with uncommitted changes wait for a person (W5) |
| A separate verifier with its own copy of the privilege matrix | drift is caught by something that does not trust the schema files | a change to the grants has to be made in two places |
| No daemon for sync and writer | they run from cron or a timer and exit; nothing to keep alive | latency is the schedule's interval |
