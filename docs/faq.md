# Questions

## Why not let assistants write directly?

Because a shared memory is only useful if you can trust what is in it, and an assistant can be wrong, or can be
talked into writing something by a web page or a pasted message it read. With direct writes, one bad run
changes notes that every other assistant then reads as fact, and nothing says which lines a machine wrote.

Here an assistant can only propose text for a named note. A person reads the proposal in a tool that makes hidden
characters visible, and approves or rejects it. One writer appends the approved text as a marked block. The note
keeps a visible trace of what was added, by which assistant, under which proposal, and the database keeps who
approved it. The price is latency and a person's time. See
[architecture.md](architecture.md#why-writes-are-append-only).

## Why Postgres?

Because the permission check should not live in application code. Postgres already has roles, memberships and
views that filter by the role that logged in. Each assistant gets its own login role; a note is visible when that
role is a member of the note's scope role. A query bug in the server cannot return a row the role may not read,
and the whole arrangement can be inspected from outside with catalog queries, which is what `memory-gate-verify`
does. See [architecture.md](architecture.md#why-database-roles-and-session_user).

The same database also gives transactions for the proposal workflow and full-text search, so there is one thing to
run and back up. Other back ends are not planned.

## Does it do vector search?

No. `search` is Postgres full-text search: it matches words, not meaning, and by default without stemming. A query
for "car" does not find a note that only says "automobile", or one that only says "cars". There are no embeddings
and no model calls anywhere in the project.

## Can two writers run?

One writer per vault is the supported setup. Two writers on the same machine do not write an item twice: the
database lets only one of them claim it, and they take turns on the folder with a file lock. Two writers on
different machines that share a vault (for example over a network file system) are not supported.

## What happens when a note changes after a proposal?

It depends on whether the proposal named the version it was written against.

- With `base_hash` (the `content_hash` returned by `fetch`): the writer compares it with the note on disk. If the
  note changed, the write fails with `stale_base`, the approver sees the reason, and nothing is written. The
  assistant proposes again against the new version.
- Without `base_hash`: the text is appended to whatever the note contains now. Nothing is lost, but the text may
  no longer fit. Run the writer with `--require-base-hash` to fail such proposals when the note exists.

The approval itself does not look at the note: a proposal can be approved and still fail at the write. With
`memory-gate-review show <id> --vault <dir>` the approver sees beforehand whether the hash still matches.

## What does an assistant see of a scope it lacks?

Nothing. `search` and `recent` return only notes of its scopes. `fetch` of a note in another scope answers
`not found`, with the same text as for a note that does not exist, so the assistant cannot tell whether a path
exists. It cannot list scopes, and it sees its own proposals only.

Two limits to this: answer times are not equalised (D13), and the outcome of a proposal that was approved, by a
person or by an `auto_approve` rule, can leak whether a hidden note exists (D1 in the
[threat model](threat-model.md#reading)). The review tool warns the approver when a proposal targets a note its
author cannot read.

## Can an assistant edit or delete a note?

No. A proposal adds a block at the end of a note, or creates a note. Editing, moving and deleting are done by a
person, in the vault folder.

## Is every proposal read by a person?

By default, yes. The owner can mark path prefixes `auto_approve` in `mg.policy_rules`; proposals for those paths
go to the writer without a person when the proposer reads nothing but the `public` scope and the folder of the
target holds no note of another scope, and the record says they were decided by `policy`. A proposer that reads a reserved scope waits for a person there too: it could
carry reserved text into a note everybody reads. There are no such rules unless the owner adds them.
