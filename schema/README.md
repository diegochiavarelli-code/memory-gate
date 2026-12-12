# Database schema

PostgreSQL 16 or later. Everything lives in schema `mg`; PUBLIC has no access to it. The data model and the
reasons behind it are in [`docs/architecture.md`](../docs/architecture.md).

## Applying

Apply as the role that will own all objects (a dedicated owner with `CREATEROLE`, or a superuser), in order, from
this folder:

```sh
psql "$OWNER_DSN" -v ON_ERROR_STOP=1 -f 001_core.sql -f 002_proposals.sql -f 003_outcomes.sql -f 004_pending.sql
```

Each file runs in one transaction and can be re-applied: settings and data are kept, privileges of the project
roles are reset to the values below, and a group role that was given `LOGIN` or `CREATEROLE` loses it again. A
group that was given `SUPERUSER`, `REPLICATION` or `BYPASSRLS` (or `CREATEDB`, when the owner does not have it
itself) is beyond what an owner that is not a superuser may undo: the file stops, changes nothing and says which
`ALTER ROLE` a superuser must run. On PostgreSQL 16 and later the same holds for any attribute, `LOGIN` included,
of a group the owner holds no admin option on (a group that a superuser created before the owner applied the
files). The files are also inside the installed package, and
`memory-gate-admin schema apply` applies every numbered file in order without a checkout. A production setup, with
the owner role and the login roles, is in [`docs/operations.md`](../docs/operations.md#installing).

## Roles

All project roles are `NOLOGIN` groups. A consumer is a `LOGIN` role made a member of the groups it needs, for
example `CREATE ROLE alice LOGIN PASSWORD '...' IN ROLE mg_reader, mg_proposer, mg_scope_public;`. Do not give a
login role a name that starts with `mg_`: the verifier treats every `mg_*` role as a group.

| Role | May do | May not do |
|---|---|---|
| `mg_scope_<name>` | marker: membership makes notes of scope `<name>` visible | anything on its own |
| `mg_reader` | `SELECT` on `mg.readable_notes`, `mg.search()`, `mg.can_read()`, `mg.search_config()` | read `mg.notes`, proposals, queues |
| `mg_sync` | `INSERT`/`UPDATE`/`DELETE` on `mg.notes`, `mg.upsert_note()`, `mg.search_config()`, `mg.folder_key()`, read `mg.scopes` and the key columns of `mg.notes` (`path`, `scope`, `content_hash`, `modified_at`, `synced_at`) | read note text, proposals or queues; decide |
| `mg_proposer` | `mg.propose()`, `mg.my_proposals()` (own proposals only) | read notes, other proposals, queues |
| `mg_approver` | `mg.approval_queue`, `mg.approved_unwritten`, `mg.decide()`, `mg.requeue()`, `mg.release_stale()`, `mg.pending_summary()` | claim or mark writes, see `mg.write_queue` |
| `mg_writer` | `mg.write_queue`, `mg.my_claims`, `mg.claim()`, `mg.mark_written()`, `mg.mark_failed()` | decide, requeue, see the approval queue |
| `mg_notifier` | `mg.pending_summary()`: per consumer with pending proposals, how many and the time of the oldest | read a proposal's text, target path, source or id; read notes or queues; decide or write |
| owner | `mg.scope_add()`, `mg.policy_rules`, `mg.settings` | change proposals or history (triggers refuse, owner included) |

Every group also has `USAGE` on schema `mg`, and nothing else: `memory-gate-verify` (see
[`docs/verify.md`](../docs/verify.md)) checks a live database against exactly this table, and fails on any extra or
missing privilege.

`mg.search_config()` and `mg.folder_key()` are in the row of the sync for one reason: a row written to `mg.notes`
has them evaluated as the role that writes it, the first by the trigger that derives the hash and the search
index, the second by the index on the folder of a note (`notes_folder_key_idx`). `mg.folder_key(path)` reads
nothing: it returns everything before the last `/` of its argument, in NFC and lower case.

## Pending summary

`mg.pending_summary(p_older_than_minutes integer DEFAULT 0)` returns one row per consumer that has pending
proposals: `consumer text, pending bigint, oldest timestamptz` (the oldest `created_at` among those counted).
With a number of minutes, only proposals created at least that long ago are counted. It is what
`memory-gate-pending` calls, for a job that tells the approver that something waits
([`docs/review-and-writer.md`](../docs/review-and-writer.md#knowing-that-something-waits)). `SECURITY DEFINER`,
executable by `mg_notifier` and `mg_approver` only. `004_pending.sql` is applied last and takes away everything
else `mg_notifier` may have been given in `mg`.

## Write cycle

`approved/queued` → `claim` → `approved/writing` → `mark_written` or `mark_failed` (only by the claiming writer). A
claimed write cannot be rejected; a claim older than `claim_timeout_minutes` can be released by the approver to
`approved/failed`, then requeued or rejected. Every change is compare-and-swap on `revision`. The full state
diagram is in [`docs/architecture.md`](../docs/architecture.md#outcomes-and-their-states).

`mg.claim()` returns the new revision. For one kind of item it returns `NULL` instead and hands nothing over: an
item that the policy approved (`decided_by = 'policy'`) and that nobody has touched since (revision 1), when the
folder of its target has come to hold a note of a scope other than `public` since the proposal was made. In the
same call the item goes `queued` → `writing` → `failed` with `failure_reason = 'policy_recheck'` (two history
rows, both by the writer's login), and waits in `mg.approved_unwritten` for the approver, who rejects it or, having
read it, requeues it. A requeued item is not asked again, and nothing returns to `pending`. A writer that gets
`NULL` holds no claim: `mg.my_claims` has no row for it, and `mg.mark_written()` and `mg.mark_failed()` refuse.

## Scopes, path policy, settings

New scope: `SELECT mg.scope_add('finance', 'Money notes');` then `GRANT mg_scope_finance TO alice;`.

Path policy: rows in `mg.policy_rules` (`needs_approval`, `auto_approve`, `forbidden`); the longest matching
prefix wins, ignoring case and Unicode normalisation form. No match means `needs_approval`. A folder or a note
has one rule: a second one that differs only in letter case or normalisation form is refused (the unique key
`policy_rules_folded_key`), and rules stored that way stop `002_proposals.sql` until the owner removes one.

A prefix names a folder or one note, never a raw string: it ends with `/` (`Journal/log/`: the folder and
everything below it) or with `.md` in any letter case (`MEMORY_POLICY.md`), and has the shape of the start of a
target path (relative, no `..`, no backslash, no control character, no empty or `.` segment). A folder rule
covers every path below the folder; a note rule covers that path only (`Log.md` covers neither `Log.md.old.md`
nor `Logbook.md`). A raw string such as `inbox` would also cover `inbox-private/x.md`, which is why it is refused. The constraint `policy_rules_path_prefix_shape`
refuses anything else, and `memory-gate-admin policy set` refuses it first.

Upgrading a database that holds a rule of another shape: `002_proposals.sql` stops with an error that names the
rules (up to ten; a character outside printable ASCII is shown as `?`) and rolls back. No rule is rewritten for
you, because turning `inbox` into `inbox/` would change what is forbidden, or written without a person, behind
your back. Remove each rule and add it again in the form you mean (`memory-gate-admin policy unset inbox`, then
`policy set inbox/ ...`, or `DELETE` and `INSERT`), and apply again. `memory-gate-admin schema apply` shows the
SQLSTATE of that error (`23514`) and what to do, not the rules: `memory-gate-admin policy list` shows them.

`auto_approve` is for proposers that read nothing but `public`. A proposal under an `auto_approve` prefix is
approved by the policy (`decided_by = 'policy'`) only when `mg.public_only()` is true for its consumer: the role
exists, the scope `public` is registered and has its marker role, the role is a member of no other registered
scope (as `mg.can_read` asks: indirect and `WITH INHERIT FALSE` memberships count), and neither the role nor any
role it is a member of is more than a consumer: no privileged attribute (`SUPERUSER`, `BYPASSRLS`, `CREATEROLE`,
`REPLICATION`, `CREATEDB`), no predefined `pg_*` role, no group of a tool, not the owner of the schema, and
nothing in schema `mg` beyond a consumer's privileges. Those are a list written in the function, not read from
the catalog (a yardstick read from the catalog moves with the mistake it should catch): `SELECT` on
`mg.readable_notes`, `EXECUTE` on `mg.can_read`, `mg.search`, `mg.search_config`, `mg.propose` and
`mg.my_proposals`, none of them with the grant option, no table, view, sequence or function owned, and no right
to set `session_replication_role`, and no membership held `WITH ADMIN OPTION` in any role. The server asks the
same of every consumer on every connection. And the folder of the target must not hold a note that `mg.notes` has
in a scope other than `public` (`mg.folder_reserved()`): text nobody read does not land in a reserved note, nor
beside one. The folder is everything before the last `/` of the path, compared in NFC and lower case
(`mg.folder_key()`), so another letter case of a reserved note's path is in the same folder, and so is a new note
in a folder of reserved notes; only that folder is asked, not the ones above or below it, and only the notes the
sync has copied are seen. Every other proposal under such a prefix is born `pending` and waits for a person,
exactly as under `needs_approval`: a consumer that reads a reserved scope could carry its text into a note
everybody reads. The check is made when the proposal is made (D6, D14), and the question about the folder is asked
once more when the writer claims the item (see [Write cycle](#write-cycle)); the proposer sees `pending`, as for
any proposal that waits.

`mg.propose` works in a read committed transaction of its own, and refuses (`0A000`) any other isolation level
and a transaction that has been open for more than one minute: the daily cap is counted after a lock, only at
that level does the count see what the other sessions committed while this one waited, and a proposal is dated
at the start of its transaction. `mg.scope_add` refuses (`0P000`) a scope whose marker role already exists and can log in
or has a privileged attribute.

## What the approver sees about the target

`mg.approval_queue` and `mg.approved_unwritten` both have three columns about where the text lands:

| Column | Meaning |
|---|---|
| `target_scope` | the scope of the note at `target_path` in `mg.notes`; `NULL` when there is no such note (a new note, or one not synced yet) |
| `consumer_reads_target` | whether the proposing role is a member of that scope's marker role; `NULL` when `target_scope` is `NULL` or the role no longer exists; `false` when the scope has no marker role |
| `target_folder_reserved` | whether the folder of `target_path` holds a note of a scope other than `public`; never `NULL`. It is the last column of both views |

`mg.approval_queue` ends with these three. `mg.approved_unwritten` has the first two after `body`, then
`base_hash`, `source` and `created_at` of the proposal (what the approval queue shows, for whoever decides about a
failed write), then `target_folder_reserved`. Columns are only ever added at the end of a view.

`false` in `consumer_reads_target` deserves a second look: approving tells the author, through `written` or
`failed` in its own list, that the note exists and, when it sent a `base_hash`, whether it guessed the content
(D1). The note is found by its exact path, compared in NFC as the writer does. A target that differs from a note's
path in letter case only matches nothing and shows `NULL` in the first two columns; the writer refuses it
(`other_spelling`) when the vault holds the path only under the other spelling. `target_folder_reserved` is the
column that sees it: it compares folders, in NFC and lower case, and is `true` for such a target and for a new
note in a folder of reserved notes. It is the question automatic approval asks, so `true` is why a proposal under
an `auto_approve` prefix waits in the queue, or failed with `policy_recheck`. All three reflect the notes and the
memberships of the moment the view is read.

Settings, in `mg.settings` (owner only):

| Key | Default | Meaning |
|---|---|---|
| `search_config` | `simple` | the text search configuration; after a change run `UPDATE mg.notes SET content = content;` |
| `daily_proposal_cap` | `30` | proposals per consumer per 24 hours |
| `claim_timeout_minutes` | `15` | age after which the approver may release a writer's claim |

## Error codes

Errors raised by the schema carry their own SQLSTATE:

| SQLSTATE | Meaning |
|---|---|
| `MG403` | the target path is under a `forbidden` prefix |
| `MG404` | unknown proposal |
| `MG405` | a change to an append-only table |
| `MG409` | stale revision |
| `MG422` | transition not allowed |
| `MG423` | claimed by another writer |
| `MG429` | daily proposal cap reached |

Three refusals use standard codes: `0A000` (`mg.propose` in a transaction that is not read committed, or that
has been open for more than one minute), `0P000` (`mg.scope_add` over a marker role that can log in or has a
privileged attribute) and `42501` (applying the schema as a role that may not take an attribute away from a
group role: a privileged one, or any one of a group it holds no admin option on).

`failure_reason` is written by the writer (`mg.mark_failed`), with two values that the database writes itself:
`stale claim` (`mg.release_stale`) and `policy_recheck` (`mg.claim`, see [Write cycle](#write-cycle)).

## Known limitations

D1 to D17 in the [threat model](../docs/threat-model.md#known-limitations): the outcome of an approved proposal
as an oracle on notes its author cannot read, cluster-wide roles, immutability that the owner or a superuser can
switch off, a search that does not use the GIN index, permissive idempotency, a category fixed when the proposal
is made, no shared-role pooler, a slow writer that can lose its claim, policy prefixes that match letter case only
as far as the database's `lower()` does, a catalog that every login role can read, a `forbidden` answer that
tells which prefixes are forbidden, proposal ids from one sequence, response times that are not equalised, and a credential that
`memory-gate-admin` issues without a look at the role.
