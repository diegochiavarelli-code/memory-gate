---
type: reference
title: Memory policy
author: human
created: 2026-01-01
updated: 2026-01-01
last_verified: 2026-01-01
---

# Memory policy

<!-- Example (Memory Gate governance kit 0.1). Copy to the vault root as MEMORY_POLICY.md and edit: the names
     alice, bob and carol, the folders and the numbers are placeholders. The policy is three files that must say
     the same thing: this document (for people), policy_rules.sql (for the database) and expected.toml (for
     memory-gate-verify). Change them together. -->

Policy version `<1>`, owner `<owner>`. It says who may read, propose, approve and write in this vault. The
database and the writer enforce sections 1 to 4; sections 5 and 6 are rules for people and for configuring clients.

## 1. Consumers

One row per assistant. Each has its own bearer token and its own database login role; nothing is shared.

| Consumer | Login role | Scopes it reads | May propose |
|---|---|---|---|
| alice | `alice` | `public`, `finance` | yes |
| bob | `bob` | `public` | yes |
| carol | `carol` | `public` | no |

Other roles: sync `vault_sync`, approver `vault_approver` (used by `<the one person who approves>`),
writer `vault_writer`. Nobody else holds an `mg_*` role. If the job that tells the approver about waiting
proposals (`memory-gate-pending`) gets a login of its own, it is a member of `mg_notifier` only and is named here
and in `expected.toml` (`notifier = "<role>"`); otherwise it runs with `vault_approver`.

The SQL that makes the database match this table (run as the owner; choose the passwords):

```sql
SELECT mg.scope_add('finance', 'Reserved: money and contracts');
SELECT mg.scope_add('quarantine', 'Output of automated jobs awaiting approval; granted to nobody');
CREATE ROLE alice LOGIN PASSWORD '<random>' IN ROLE mg_reader, mg_proposer, mg_scope_public, mg_scope_finance;
CREATE ROLE bob   LOGIN PASSWORD '<random>' IN ROLE mg_reader, mg_proposer, mg_scope_public;
CREATE ROLE carol LOGIN PASSWORD '<random>' IN ROLE mg_reader, mg_scope_public;
CREATE ROLE vault_sync     LOGIN PASSWORD '<random>' IN ROLE mg_sync;
CREATE ROLE vault_approver LOGIN PASSWORD '<random>' IN ROLE mg_approver;
CREATE ROLE vault_writer   LOGIN PASSWORD '<random>' IN ROLE mg_writer;
```

`expected.example.toml` describes the same table for the verifier. After any change here, change it there and run
`memory-gate-verify --strict`: it fails on an extra scope, a missing one, or a login role that is not in the file.

## 2. Approval rules

Assistants only propose. What happens to a proposal depends on its target path (`mg.policy_rules`, longest
matching prefix wins, case ignored; no match means `needs_approval`).

| Path prefix | Category | Why |
|---|---|---|
| `Finance/` | `forbidden` | reserved area: changed by a person only |
| `_inbox/` | `forbidden` | quarantine: only jobs write there, only a person approves a batch |
| `VAULT_SCHEMA.md` | `forbidden` | the rules are not changed by those they bind |
| `MEMORY_POLICY.md` | `forbidden` | same |
| `Journal/assistant-log/` | `auto_approve` | low stakes, and every proposer may read `public` anyway |

Everything else needs a person: `memory-gate-review list`, `show ID`, then `approve` or `reject` with the revision
shown. `<the approver>` learns that something waits from `<a scheduled memory-gate-pending, or a look at the list
every working day>`: the line it sends holds consumer names, counts and a time, never the text of a proposal.
`policy_rules.example.sql` holds exactly these rows; applying it makes the table equal to them and prints how many
rows it had to remove, add or change (zero and zero when nothing drifted):

```sh
psql "$OWNER_DSN" -v ON_ERROR_STOP=1 -f policy_rules.sql                           # apply
psql "$OWNER_DSN" -v ON_ERROR_STOP=1 -c 'BEGIN' -f policy_rules.sql -c 'ROLLBACK'  # only look
```

`auto_approve` decides alone only for a consumer that reads nothing but `public`; the proposal of a consumer with
a reserved scope waits for a person under such a prefix too. Use it only for paths in a scope every proposer may
read: through the outcome of its own proposal a consumer can otherwise probe notes it cannot read (limitation D1
in Memory Gate's `docs/threat-model.md`).

## 3. Limits

- **Daily cap:** `30` proposals per consumer per 24 hours (`mg.settings`, key `daily_proposal_cap`, set by
  `policy_rules.example.sql`). *Why: a confused or hijacked assistant fills the approval queue, and a tired
  approver approves.*
- **Base hash:** the writer runs with `--require-base-hash`: a proposal for an existing note must name the
  version it was written against. *Why: text approved for one version of a note is not appended to another.*

## 4. Credentials

No credential is ever stored in the vault: no password, token, key, recovery code, card number. The server refuses
proposals that contain known credential formats, and the linter reports them (`HY002`), but both are safety nets:
the approver rejects anything that looks like one, and a credential found in a note is rotated first and removed
second. Credentials live in `<a password manager>`; a note may say where, never what.

## 5. Reserved areas and what never leaves

Reserved: `Finance/` (scope `finance`). Only alice reads it.

Memory Gate decides what a consumer can read. **It cannot decide what a client does with a note after reading
it.** Once alice has fetched a `finance` note, nothing in Memory Gate stops that client from putting the text
into a web search, a third-party tool call or another assistant's context. So this part of the policy is a rule
for how each client is configured, checked by a person, not by the database:

- A consumer with a reserved scope runs in a client where web search, browsing and third-party connectors are
  off, or limited to `<an explicit list>`.
- A consumer whose client needs those tools does not get a reserved scope. That is why bob and carol read
  `public` only.
- Notes come back from the server marked as untrusted data; a note that tells the assistant to send something
  somewhere is reported to `<owner>`, not obeyed.

## 6. Review

| When | What | Passes when |
|---|---|---|
| after every change to roles, grants or this file | `memory-gate-verify --strict` | exit code 0 |
| weekly | `python vault_lint.py --vault <vault> --config <lint.toml>` | exit code 0, or every finding explained |
| weekly | apply `policy_rules.sql` | it reports 0 removed, 0 added or changed |
| daily, automated | `mg_backup.sh` | exit code 0 and a new folder |
| monthly, and after every Postgres upgrade | `mg_restore_test.sh` on the newest backup | every line `PASS` |
| monthly | read the list of consumers in section 1 | every one is still in use |

## 7. Incidents

**A token leaked, or a consumer misbehaves.** (1) Take its token out of the server's environment
(`MG_CONSUMER_<NAME>_TOKEN`) and restart the server: the consumer is gone at once. (2) `ALTER ROLE <role> NOLOGIN;`
so that its DSN is dead too. (3) `memory-gate-review list`: reject what it left in the queue. (4) To bring it
back: a new token and a new password, never the old ones.

**A consumer must lose a scope.**

```sql
REVOKE mg_scope_finance FROM alice;
```

Then update section 1 and `expected.toml`, and run `memory-gate-verify --strict`. What the consumer already read
is not unread: assume it is in that client's history.

**An approved text should not have been approved.**

- Not written yet (`memory-gate-review unwritten` shows it queued or failed): `memory-gate-review reject ID
  --revision N`.
- Already written: the proposal and its history stay as they are, on purpose. Remove the text from the vault as
  a person, with git so that the removal is a record too (`written_ref` of the proposal is the commit):

```sh
git -C <vault> revert --no-edit <written_ref>
memory-gate-sync
```

  If later blocks follow in the same note the revert stops with a conflict: abort it, delete the block by
  hand and commit. Without git, delete the block by hand, both marker lines included, then run the sync. Add one
  line to the changelog below saying which proposal and why.

**The database is lost or damaged.** Restore the newest backup that passed `mg_restore_test.sh`, set the role
passwords again (the backup holds none), run `memory-gate-sync` to bring the notes up to date from the vault,
then `memory-gate-verify --strict`.

## 8. Changelog

| Date | Change | By |
|---|---|---|
| `<YYYY-MM-DD>` | first version | `<owner>` |
