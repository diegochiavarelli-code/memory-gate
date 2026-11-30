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
roles are reset to the values below. The files are also inside the installed package, and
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
| `mg_sync` | `INSERT`/`UPDATE`/`DELETE` on `mg.notes`, `mg.upsert_note()`, `mg.search_config()`, read `mg.scopes` and the key columns of `mg.notes` (`path`, `scope`, `content_hash`, `modified_at`, `synced_at`) | read note text, proposals or queues; decide |
| `mg_proposer` | `mg.propose()`, `mg.my_proposals()` (own proposals only) | read notes, other proposals, queues |
| `mg_approver` | `mg.approval_queue`, `mg.approved_unwritten`, `mg.decide()`, `mg.requeue()`, `mg.release_stale()`, `mg.pending_summary()` | claim or mark writes, see `mg.write_queue` |
| `mg_writer` | `mg.write_queue`, `mg.my_claims`, `mg.claim()`, `mg.mark_written()`, `mg.mark_failed()` | decide, requeue, see the approval queue |
| `mg_notifier` | `mg.pending_summary()`: per consumer with pending proposals, how many and the time of the oldest | read a proposal's text, target path, source or id; read notes or queues; decide or write |
| owner | `mg.scope_add()`, `mg.policy_rules`, `mg.settings` | change proposals or history (triggers refuse, owner included) |

Every group also has `USAGE` on schema `mg`, and nothing else: `memory-gate-verify` (see
[`docs/verify.md`](../docs/verify.md)) checks a live database against exactly this table, and fails on any extra or
missing privilege.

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

## Scopes, path policy, settings

New scope: `SELECT mg.scope_add('finance', 'Money notes');` then `GRANT mg_scope_finance TO alice;`.

Path policy: rows in `mg.policy_rules` (`needs_approval`, `auto_approve`, `forbidden`); the longest matching
prefix wins, ignoring case and Unicode normalisation form. No match means `needs_approval`.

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

## Known limitations

D1 to D10 in the [threat model](../docs/threat-model.md#known-limitations): the oracle in `auto_approve` areas,
cluster-wide roles, immutability that the owner or a superuser can switch off, a search that does not use the GIN
index, permissive idempotency, a category fixed when the proposal is made, no shared-role pooler, a slow
writer that can lose its claim, policy prefixes that match letter case only as far as the database's `lower()`
does, and a catalog that every login role can read.
