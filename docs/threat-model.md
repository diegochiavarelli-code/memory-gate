# Threat model

What Memory Gate protects, from whom, how, and what is left over. The test map is
[`threat-tests.md`](threat-tests.md): each threat below links to the row that names the tests. This page also holds
every known limitation of the project in one place, by category.

Nothing here has been audited by a third party. The evidence is the test suite and the verifier, no more.

## Assets

| Asset | Where it lives | What matters |
|---|---|---|
| The notes | the vault folder (source of truth), copied into `mg.notes` | a consumer reads only its scopes; nothing changes without an approval |
| The reserved scopes | notes whose scope only some consumers are granted | their text, their titles, their paths and their existence stay hidden from the others |
| The record | `mg.proposals`, `mg.outcomes`, `mg.outcome_history` | who proposed what, who decided, what was written; never rewritten |
| The wall | roles, memberships and grants in Postgres | stays as the policy says, and drift is noticed |
| Credentials | bearer tokens and DSNs in the server's environment (in stdio mode, one consumer's DSN in the client's configuration) | never in logs, error messages or proposals |
| The approver's attention | the person who runs `memory-gate-review` | sees the whole proposal, and is not flooded |

## Actors

| Actor | What it can do | In scope |
|---|---|---|
| A consumer assistant | call the five tools with its own token; it may be wrong, or follow bad instructions | yes |
| A malicious note or web page | put text where an assistant will later read it (a pasted message, a synced file, a page the assistant browsed before proposing) | yes |
| A compromised or confused consumer | use a stolen token, or a hijacked model, to read as much as possible and to push proposals | yes |
| A careless operator | grant a scope by mistake, reuse a role, run a tool as a superuser, leave a grant behind | yes: mistakes are refused or detected, not prevented |
| A coding agent on the vault machine | read and write files with a shell, without going through the server | partly: the guard hooks are heuristics, file permissions are the boundary |
| An attacker with operating system access, the schema owner, or a database superuser | read every scope, disable triggers, edit the vault | **no**: outside the wall by design |

## Trust boundaries

1. **MCP client to server.** HTTP with one bearer token per consumer. The token is the identity. Everything a
   client sends is untrusted. In local stdio mode there is no token: the process serves one consumer, and the
   client that starts it holds that consumer's database credential (S8).
2. **Server to Postgres.** The server opens one short connection per call, as the consumer's own LOGIN role. The
   database decides what that role may read and whether it may propose. The server holds no privilege of its own.
3. **Between database roles.** Reader, proposer, approver, writer and sync each hold the minimum; the owner holds the
   rest (see [`schema/README.md`](../schema/README.md)).
4. **Proposal to approver.** A proposal is untrusted text shown to a person in a terminal.
5. **Writer to vault folder.** The writer is the only program that changes notes. A target path and a note body are
   untrusted.
6. **Vault folder to sync.** File names and file contents are untrusted; the sync reads them and copies them.
7. **The vault machine.** Programs with a shell there are not behind the server at all.
8. **After a read.** Once a client has a note, Memory Gate has no say in what the client does with it.

## Threats

`T` numbers are the rows of [`threat-tests.md`](threat-tests.md). `S1`, `D3` and so on are the limitations listed in
the next section.

| Threat | Actor | Mitigation | Evidence | Residual risk |
|---|---|---|---|---|
| Reading a scope without membership | consumer, compromised consumer | `mg.readable_notes` filters on the scopes of `session_user`; no direct read of `mg.notes`; a hidden note answers like a missing one | [T1](threat-tests.md#t1) | response times (D13); the oracle on approved proposals (D1); a client that writes its own SQL sees the executor's counts (D10); search results and `recent` list paths and titles of readable notes only, but a readable note may itself mention a hidden one |
| Acting as another consumer | consumer, compromised consumer | one token per consumer, compared in constant time; the database records `session_user`, never a parameter | [T2](threat-tests.md#t2) | a stolen token is that consumer until it is revoked; no token expiry or rotation aid |
| Instructions hidden in a note | malicious note or page | notes come back as data in a fixed JSON frame with an untrusted-data notice | [T3](threat-tests.md#t3) | the notice is advice to a model, not a control: a model may still follow the text. The damage is bounded to what that consumer can read and to proposals a person must approve. Where the owner set `auto_approve`, the policy alone approves for a consumer that reads nothing but `public`: its text then reaches a note with no person reading it, and every assistant that reads that note meets it (D1); exfiltration through the client's other tools is not bounded (K2) |
| A proposal that hides part of itself from the approver | compromised consumer, malicious page | every field is neutralised for the terminal; each line of the text is prefixed; invisible characters are counted | [T4](threat-tests.md#t4) | persuasive but visible text; homoglyphs in ordinary words; unusual tab stops |
| A proposal changed after it was read | compromised consumer | proposals are immutable; every decision is compare-and-swap on `revision` | [T5](threat-tests.md#t5) | the owner or a superuser can drop the triggers (D3) |
| A write outside the vault folder | compromised consumer | shape checks on the path; every component checked without following symbolic links; writes relative to held folder descriptors | [T6](threat-tests.md#t6) | hard links that already point outside; bind mounts and network file systems; the vault root itself (W7); a folder moved while a run holds it open (W12) |
| Overwriting a person's edits | consumer, careless operator | append-only blocks; `base_hash`; re-read before the rename; with git, one commit per write | [T7](threat-tests.md#t7) | W1, W3 |
| Forging the writer's marker | compromised consumer | one shared check that reads the text as a person or a model would | [T8](threat-tests.md#t8) | W9 |
| A secret in a proposal | consumer | credential filter before the database; messages name the kind, never the value | [T9](threat-tests.md#t9) | S5 |
| Leaks through logs and errors | careless operator | one metadata line per call; database errors reduced to class and SQLSTATE; fixed client messages | [T10](threat-tests.md#t10) | logs of the proxy, of Postgres and of the client; SDK validation messages echo the caller's own input to that caller |
| A tool running with too much privilege | careless operator | every tool refuses a superuser login; the server checks each connection and refuses a role that can do more than a consumer: it, or a role it is a member of, holds a privileged attribute, is a predefined `pg_*` role, a tool's group or the schema's owner, or holds in schema `mg` anything outside the written list of a consumer's privileges ([server.md](server.md)); the server also refuses a role that holds a membership with the admin option, or a session in which triggers do not fire (`session_replication_role` other than `origin`); the review tool, the writer, the sync and the notifier refuse a role that is more than a member of their own group: a privileged attribute, the group itself given LOGIN, another `mg_*` role, a predefined role, the owner, a membership with the admin option, the right to set `session_replication_role`, a session not in `origin`, or a privilege in schema `mg` that the group does not have; the verifier fails on all of these, for each configured role and every role it is a member of, and on a stored `session_replication_role` | [T11](threat-tests.md#t11) | D3, V3; the check of the tools compares with their group as granted today (a grant to the group itself or to PUBLIC is not seen) and does not look at grant options, at the admin option that another role holds on the group, or at types |
| Privileges granted by mistake | careless operator | each schema file revokes PUBLIC and resets the project roles; the verifier compares with the documented matrix | [T12](threat-tests.md#t12) | privileges outside schema `mg`; default privileges for future objects; V1, V2, V4 |
| Replays | consumer | `(consumer, idempotency_key)` is unique and returns the first proposal | [T13](threat-tests.md#t13) | D5, S6 |
| Flooding the server or the approver | compromised consumer | length limits; a daily proposal cap per consumer; statement timeout; a cap on connections | [T14](threat-tests.md#t14) | S2, S3: an authenticated consumer can still slow the others down |
| Eavesdropping | network attacker | none in the server | [T15](threat-tests.md#t15) | S1 |
| A change reaches the vault without an approval | consumer, compromised consumer | consumer roles can only insert a proposal; only the approver's decision moves it to the write queue; the writer reads nothing but that queue | [T16](threat-tests.md#t16) | paths the owner marked `auto_approve`, for proposers that read nothing but `public` and folders that hold no note known to be reserved, asked again when the writer claims the item (D1, D6, D14); a person who approves without reading; direct edits of the vault folder by whoever may write it |
| An approved proposal is written twice | careless operator | a claim is compare-and-swap; a block already in place is recorded, not written again; a file lock on the vault | [T17](threat-tests.md#t17) | W4, D8 |
| The record is rewritten | compromised consumer, careless operator | triggers refuse changes to proposals and history, for the owner too; every change adds a history row with the login role | [T18](threat-tests.md#t18) | D3; the history is not signed or chained |
| A coding agent reads secrets on the vault machine | coding agent | `kit/hooks/guard_secrets.py` | [T19](threat-tests.md#t19) | H1 to H10 |
| A coding agent edits the vault directly | coding agent | `kit/hooks/guard_vault_writes.py` | [T20](threat-tests.md#t20) | H1 to H10 |
| A backup that does not restore | careless operator | manifest and restore test in `kit/backup/` | [T21](threat-tests.md#t21) | B1 to B5 |
| The database drifts from the written policy | careless operator | policy in three files kept in step; `memory-gate-verify --strict` | [T22](threat-tests.md#t22) | K1, D6: nothing runs the checks for you |
| The vault stops following its schema | careless operator, coding agent | `kit/lint/vault_lint.py` | [T23](threat-tests.md#t23) | K5 |

## Known limitations

One list for the whole repository. The letter says where the item comes from: **S** server, **Y** sync, **W**
review tool and writer, **D** database schema, **V** verifier, **K** kit, **H** guard hooks, **B** backup.
Component documents point here.

### Outside the wall by design

- **D3 Immutability is not tamper-proof.** The append-only triggers stop mistakes and compromised application
  roles, not the owner or a superuser, who can drop or disable triggers. Superusers also see every scope.
- **V3 The owner and superusers are outside the wall.** They can change or disable anything. The verifier fails
  when a configured role is one of them, or a member of one of them, and warns about any other role that is a
  member of one of them (an administrator; a failure with `--strict`).
- **D2 Roles are cluster-wide.** `mg_*` roles, scope roles included, are shared by every database on the server:
  run one Memory Gate database per cluster, or separate clusters. Membership of a scope role counts whether or
  not its privileges are inherited (`pg_has_role(..., 'MEMBER')`): a role granted `mg_scope_x` with
  `INHERIT FALSE`, or through another role, reads scope `x`; so does one granted with the admin option alone (`INHERIT FALSE, SET FALSE`). The verifier
  reports memberships the same way, and `memory-gate-admin consumer list` marks such a scope `(not inherited)`.
  A role that holds a membership with the admin option can pass it on: the server refuses such a consumer, the
  policy does not approve for it, and the verifier fails on it.
- **D10 The catalog is readable.** A role that can log in reads PostgreSQL's own catalog: the names of the scope
  roles, who is a member of what, and the planner's row estimates of the tables. It also sees how its own queries
  ran: `EXPLAIN ANALYZE` on `mg.readable_notes` prints the rows the scope filter removed, so a query for one path
  says whether a hidden note exists there, and a query for a folder says how many it holds. A hidden note answers
  like a missing one in the tools of the server (with the one exception D1 describes for `propose` under an
  `auto_approve` prefix), not to a client that writes its own SQL. Over HTTP a
  consumer never holds its DSN (the server does), so this matters to someone who obtained one, and to a client in
  stdio mode (S8).
- **D7 No shared-role pooler.** Visibility follows `session_user`: every consumer must log in as its own role. A
  pooler that logs in once and then uses `SET ROLE` would see the union of all scopes.
- **S9 The check for one role per consumer compares text.** The server refuses to start when the DSNs of two
  consumers name the same host, port, database and user. Two spellings of one server (`localhost` and
  `127.0.0.1`, a port written out and left to its default) are not recognised as the same: two consumer names
  can then log in as one role and read the same scopes. Give every consumer its own LOGIN role;
  `memory-gate-verify` proves which role each DSN of its expected file logs in as (V2).
- **S10 The server holds every consumer's credential.** It has no database account of its own, so its
  environment carries the DSN and the token of each consumer for as long as it runs. Whoever reads the memory or
  the environment of that process (the same user on the machine, a core dump, a flaw in the server) reads every
  scope and proposes as anyone. Run it under a user of its own and keep its environment file private.
- **K2 A client is not controlled after a read.** A consumer with a reserved scope can pass what it read to a web
  search or another tool. The policy template says how to configure clients; nothing here verifies it.
- **K1 The written rules are not enforced.** `VAULT_SCHEMA.md` and the policy are documents. The database, the
  writer, the guards and the linter each enforce or check a part; the rest is the owner's discipline.

### Transport and availability

- **S1 No TLS.** The server speaks plain HTTP. Run it behind a reverse proxy that terminates TLS; never send
  bearer tokens over an unencrypted network.
- **S2 No throttling, and only the SDK's body limit.** Failed logins are not throttled (a laptop answered about
  6,000 wrong tokens per second from one client), idle and slow connections are never cut off, and the only limit
  on request bodies is the MCP SDK's own (it answered 413 above about 4 MB when measured, without buffering the
  body). Tokens are long random strings, so guessing one is not practical, but rate limits, size limits and
  time-outs belong in the reverse proxy.
- **S3 Shared connection slots.** The limit on database connections is shared by all consumers. A consumer that
  floods the server can make the others wait or get "busy": with one consumer running 15 searches at a time on
  10,000 notes, another consumer's `fetch` went from 20 ms to about one second.
- **S8 In stdio mode the client holds a database credential.** `memory-gate --stdio` needs the DSN of the
  consumer's role in the client's configuration, so whoever controls that client can connect to the database
  directly as that role. The database still enforces the scopes and accepts only proposals, and the writer still
  refuses its marker and heading; the server's own checks (the credential filter above all, the early marker and
  path refusals, the statement timeout, the call log, the `fetch` size limit) are skipped. Use HTTP mode when the
  client is not trusted with a database credential.
- **S4 No Host-header check.** The DNS-rebinding protection of the MCP SDK is off: every request needs a bearer
  token, which a web page cannot supply, and the check gets in the way behind a reverse proxy.

### Reading

- **D1 The outcome of an approved proposal is an oracle.** A proposer may target paths in scopes it cannot read.
  Once such a proposal is approved, by a person or by the policy, `my_proposals` shows whether the write ended
  `written` or `failed`: with a guessed `base_hash` the proposer can test the content of a note it cannot read,
  and with a path below a note's name it can learn whether the note exists. `memory-gate-review show` warns the
  approver when the target is a note in a scope its author cannot read, and when a new note would land in a
  folder that holds reserved notes; it has no way to know the scope of a note that is not in the database yet
  (it says so), and under `auto_approve` nobody reads a warning. The policy does not approve by itself a
  proposal whose target folder holds a note that the database keeps in a scope other than `public` (the folder
  compared in NFC and in lower case, as far as the database folds letters): that proposal waits for a person, so
  a new note beside reserved notes waits, and so does another spelling of a reserved note. The answer to
  `propose` (`pending` where `approved` was expected) tells the proposer at once that the folder holds such a
  note. The question is asked again when the writer claims the item: if a reserved note appeared there in the
  meantime the item ends `failed` with `policy_recheck` and waits for a person to `requeue` it. The proposer sees
  `failed` in `my_proposals`, without the reason; the writer's run counts it and logs a warning, the approver sees
  it in `unwritten`, and `memory-gate-pending` does not count failed writes. A `--dry-run` of the writer cannot
  foresee it and reports such an item as a write. Still written with no person reading it: a folder that holds no reserved note the database knows
  of (a folder reserved only in the sync's rules, notes not copied yet: a new file, a note over 1 MiB, a row
  withdrawn because the rules changed while its file could not be read), and the folders above or below a
  reserved one, which the question does not look at; assistants that read the scope the sync gives such a note
  afterwards will read text nobody reviewed. Use `auto_approve` only for folders whose notes are all `public`. A
  holder of a consumer's DSN learns the same answers without leaving a trace, by proposing inside a transaction
  it rolls back (D10 describes the stronger oracle such a client already has).
- **D13 Response times are not equalised.** A hidden note answers like a missing one in text and in code, but
  nothing pads the time of a call: `fetch` of a hidden path and of a missing one, or a proposal aimed at each, may
  take different times. The difference was not measured.
- **D4 Search does not use the GIN index.** Behind `security_barrier`, `@@` is not leakproof, so `mg.search` scans
  every readable note. Fine up to a few thousand notes: on a laptop, a search over 10,000 notes (280 MiB) took 0.2
  to 0.5 seconds, against well under a millisecond with the index.

### Proposing and approving

- **S5 The credential filter is a safety net.** It recognises common formats (keys, tokens, passwords in URLs, card
  numbers). The person who approves proposals is the control.
- **S6 `replayed` is information.** `propose` reports `replayed` by comparing timestamps inside one transaction. It
  is information for the client, not a security property.
- **S7 Optional arguments are strings.** `source`, `idempotency_key` and `base_hash` are declared as strings
  (default empty): an explicit `null` still means "not given", but the tool schema shows them as strings, not as
  nullable.
- **D5 Permissive idempotency.** The same key with a different body returns the existing id, without an error.
- **D6 Category is fixed at birth, with one question asked again.** A policy rule added later does not affect
  proposals already queued; nor does a change to the proposer's roles. The one exception: an item the policy
  approved is asked again, when the writer first claims it, whether its folder now holds a reserved note (D1,
  `policy_recheck`). Whether the proposer still reads nothing but `public` is not asked again (D14), and an item
  a person requeued is not asked again either.
- **D14 "Reads nothing but `public`" is a photograph.** The policy approves by itself only for a role that, when
  it proposes, is a member of no other scope and can do nothing more than a consumer. The database does not know
  what the role could read a minute earlier: a consumer whose reserved scope was just revoked passes, and the
  assistant behind it may still hold what it read. Remove the `auto_approve` rules, or disable the login, before
  taking a scope away from a consumer that proposes under them.
- **D15 A consumer is recorded by the name of its role.** Proposals, claims and the history store role names. A
  role renamed with `ALTER ROLE ... RENAME` no longer sees its proposals, and a new role given the old name sees
  them and inherits their idempotency keys. Do not rename or reuse the names of consumer roles.
- **D16 The lock of a consumer's proposals can be taken by anyone.** `mg.propose` takes an advisory lock named
  after the consumer for the length of its transaction. Any role that can log in can take the same lock and hold
  it: that consumer's proposals then wait and fail with a timeout. It delays, it neither reads nor writes. Over
  HTTP nobody holds a DSN; this matters to a client in stdio mode and to a stolen credential.
- **D17 A new credential is issued without a look at the role.** `memory-gate-admin consumer rotate` and
  `service rotate` refuse the owner, a superuser and a role that is no part of Memory Gate, then set a new
  password for the role as it is today. They do not check what the role has become since it was created: a
  membership, an attribute or a privilege granted by hand. The server and the tools make that check at every
  connection and refuse such a role, and the verifier reports it; `rotate` itself says nothing.
- **D9 Letter case is compared in three places, by three rules.** Policy rules are compared in the database, on
  `lower()` of both sides after NFC, which follows the database's locale: with the C locale only ASCII letters
  fold (`memory-gate-admin schema apply` says so when it is the case). The sync compares the prefixes of its
  scope map with Python's lower-casing, which follows Unicode whatever the database does. The file system has its
  own rule, and no locale folds everything a file system may (on APFS the long s, U+017F, opens a folder spelled
  with `s`). So a spelling the database does not fold is not matched by a `forbidden` or `auto_approve` rule and
  gets the default, or the rule of an enclosing prefix, while the sync may still give the note the scope of the
  folder as the rule spells it. The writer refuses such a path when it exists in the vault only under another
  spelling (`other_spelling`); where nothing exists yet, a file system that keeps the spellings apart gets a new
  folder under the spelling proposed. Name the folders of policy rules and of reserved scopes with ASCII letters,
  or use a database whose locale folds the letters you use.
- **D11 The `forbidden` answer is a probe.** A proposal under a `forbidden` prefix is refused at once (`MG403`)
  and is not stored, so the daily cap does not count it: a proposer can find out, without limit, which prefixes
  the owner marked `forbidden`. The answer depends on the rules only, never on the notes: it does not say whether
  anything exists below a prefix.
- **D12 Proposal ids come from one sequence.** A proposer sees the ids of its own proposals. The gaps between
  them say roughly how many proposals, refused attempts included, all consumers together made in between.
- **W8 A terminal tool for one person.** `memory-gate-review` has no web interface, and Memory Gate sends no
  notification: `memory-gate-pending` only lets a scheduled job see that proposals wait, and delivery is the
  operator's. A member of `mg_notifier` learns which consumers have pending proposals, how many and since when.
  Names are neutralised for a terminal, not for chat markup.
- **W9 The look-alike table is small.** The marker and heading checks cover the characters of the marker and of
  the heading only (their Cyrillic and Greek look-alikes, capitals included), not every Unicode confusable, and
  the Markdown it sees through is inline and reference links, character references, tags, HTML comments and
  emphasis, each read by a rule of its own and not by a Markdown parser. So the check is a filter for the plain
  cases, not a wall: a character reference inside a link title, an address, a comment or an attribute, one
  construct inside another (a comment opener in a link title, a `](` in an attribute), text that a browser hides
  or sets apart (`<style>`, `<script>`, `<textarea>`, `<template>`, the `hidden` attribute, a `style` attribute
  such as `display:none`, a comment closed with `--!>`), wikilinks, footnotes, image descriptions, a
  zero for an "o" and brackets other than the listed look-alikes of `(` all pass. A person who approves sees the
  raw text in `show`; under `auto_approve` nobody does. A block is added at the end of a note, but Markdown reads
  the note as a whole: a link definition in a block (`[name]: address`) gives a target to a `[text][name]` written
  higher up that had none, and an unclosed tag or code fence higher up swallows the block. The check does not
  look at the note the block will join. It cannot fool the
  writer's own parsing, which compares exact ASCII. The heading line of a block (`## Added via Memory Gate (...)`)
  is text for people, not proof of where a block came from: the proof is the pair of marker comments with the
  proposal id, the record in the database and, with git, the commit that added the block.
- **W10 The review tool escapes by rule and by list.** It shows as escapes every control, format, unassigned
  and private-use character, every space other than the plain one, and a list of letters that are drawn as
  nothing. A font may draw other characters as blanks or alike; and it cuts long lines by an estimate of the
  terminal's width (emoji, characters of ambiguous width and symbols count as two columns, a combining mark as
  one), which a terminal with unusual fonts or settings may not share: the tool knows the widths of the Unicode
  version its Python was built with, and a character that a later version made wide and that is not a symbol
  would be counted narrow. Right-to-left letters and Arabic-Indic digits are announced with a warning, not reordered: digits and
  punctuation next to them may be drawn in another order than they are stored (a path or a source that contains
  them is shown a second time with every non-ASCII character escaped). That warning is in `show` only: `list`
  and `unwritten` print paths with right-to-left letters without it. Text that spells one of the tool's escapes
  literally (a `\u202e` typed as six characters) looks like an escaped character: `show` counts and announces
  it. Marks that cover or enclose a letter, and stacks of three or more marks on one letter, are announced by
  count, not removed. Invisible and right-to-left characters are allowed in the names of notes (real languages
  need them); bidirectional controls are refused in a target when the proposal is filed and when it is written.
  On a terminal the width is the terminal's own, and `COLUMNS` can only make it smaller. The tool refuses to print on a terminal
  narrower than 40 columns, and when its output is not UTF-8 it shows every character outside ASCII as an
  escape. `approve` and `reject` answer with the number and the revision, not with the path
  again: the revision is what binds the decision to the proposal that `show` printed.

### Writing to the vault

- **W1 No `base_hash`, no check.** Proposals without `base_hash` are appended without any check of what the note
  contains now. Appending destroys nothing, but the text may no longer fit the note. Use `--require-base-hash` to
  fail them when the note exists.
- **W2 Append-only.** A proposal can add a block at the end of a note, not edit, move or delete anything. Changes
  inside a note are made by a person.
- **W3 A small race with editors.** The re-read before the rename narrows, but cannot close, the window in which
  another program can change the note; an editor that writes the note in that window loses its change to the
  rename. With git the previous content is in the history, and the commit of a proposal holds exactly the bytes
  the writer wrote, on top of the commit it saw: a change saved after the rename stays in the work tree,
  uncommitted, and a branch that moved in between fails the write (`git_failed`). So does a HEAD switched to
  another branch in between, also one at the same commit: the branch is read again right before the commit is
  put in place, and a switch after that last read is not seen.
- **W4 One writer per vault.** One run at a time holds the vault (`flock`), on one machine only. Two writers on
  different machines sharing a vault (for example over a network file system) are not supported: the claim in
  the database still lets only one of them write an item, but a writer that shares its database role with another
  could resume the other's unfinished claim.
- **W5 Git and file attributes.** With git, a note that differs from the last commit (changed, staged, deleted
  from the folder without a commit, or renamed in letter case only where the file system folds case) fails
  `target_uncommitted` and waits for a person to commit (then `requeue`). One case of the last kind is seen only
  at the commit: a repository with `core.ignorecase` off on a file system that folds case, when the tracked note
  is gone and a note is proposed under the other spelling. The note is written, the commit is refused, the note
  is taken back and the item fails `git_failed`. The writer does not trust `git status` for a tracked note: it
  compares the bytes it read with the blob of the commit, so a note git is told not to look at (skip-worktree,
  assume-unchanged, sparse checkout) is refused the same way when it differs; a clean filter that does not give
  the same output twice makes every write to a tracked note fail `target_uncommitted`. A run stopped between its
  commit and the update of the index leaves a staged entry that shows the block as removed: for a claim still
  open the next run repairs it and records `written`; otherwise the run refuses to start and names
  `git diff --cached` and `git reset -q -- <path>`. A change a person stages on that note in the same instant is
  not told apart from the writer's entry and is refused, not dropped. When git cannot say whether the branch
  moved, the note is left as written and the claim open (exit 1), and the next run finishes it. Under git,
  recovery never records anything but a commit: a git failure while it looks, or an ignored file that holds the
  block, is `git_failed`. A writer that dies after its commit and before `mark_written`, followed by a person who
  edits the note without committing, leaves an item recorded `failed` (`target_uncommitted`) although its block
  is in a commit: commit the edit, then `requeue`, and the next run records it written. The writer switches git's automatic maintenance off for its own
  commits: packing the repository (`git gc`) is the owner's job. Only the permission bits of a note are kept on rewrite, not its owner, its
  set-user-ID, set-group-ID or sticky bits, or its extended attributes and ACLs: a note protected by an ACL alone
  loses that protection at the first write.
- **W11 The git configuration of the vault is trusted.** For its own git calls the writer switches off hooks,
  signing, the file system monitor and automatic maintenance. The rest of the configuration of the repository
  and of the user applies: above all, a clean filter named in `.gitattributes` and defined in the configuration
  runs, as the writer's user, when the writer hashes a note: for its commit, when it compares the note with the
  commit before writing (`--dry-run` included) and during recovery. A proposal cannot create either file (a target is
  a `.md` note with no hidden segment); whoever can write the `.git/config` of the vault can run commands as
  the writer.
- **W6 Leftover temporary files.** A crash in the middle of a write can leave a hidden `.mg-*.tmp` file next to the
  note. The sync ignores it (hidden), git shows it as untracked; delete it.
- **W7 The vault root is trusted.** The writer trusts the folder given in `MG_VAULT_DIR` (a symlink there is
  followed once, at startup); only paths below it are checked, and the folders above it are trusted as they
  are. Without `--git` or `--no-git`, a `.git` entry in the vault folder or in any folder above it that git does
  not confirm as a work tree refuses the run (exit 2) instead of writing without commits; a vault under a `.git`
  that git will not reach (another mount) needs `--no-git`. Scheduled runs should pass `--git`.
- **W12 The vault must hold still during a run.** The writer and the sync reach a folder through a descriptor
  opened step by step without following links. A descriptor follows the folder, not its name: someone who can
  write the vault and renames a folder while a run holds it open has the writer put the note where the folder
  went (a commit still names the old path), and has the sync give the notes found there the scope of the old
  path. On a file system without hard links a new note is put in place with a check followed by a rename: a file
  created by someone else in between is replaced. Both need a program that writes the vault at that moment.
- **W13 Nothing ties a database to its vault.** The writer and the sync take the database from their DSN and the
  folder from `MG_VAULT_DIR`, and neither side carries a mark of the other. A writer pointed at the vault of
  another installation writes this database's approved proposals into that vault, and with git commits them
  there; a sync pointed at another vault replaces the notes of the database with the notes of that folder. Each
  tool checks its role and its folder, not that the two belong together: that is the operator's job (one
  environment file per installation, never edited by parts). A shared identity is planned for 0.2.
- **D8 A slow writer can lose its claim.** If a claim is released as stale while the writer is still alive, the
  vault may already be changed when its `mark_written` is refused, and the record will say `failed`. Keep
  `claim_timeout_minutes` well above the real duration of a write. The writer re-reads `mg.my_claims` right before
  it touches the vault, and with git once more right before it moves the branch: a claim lost by then means no
  commit, the note is put back and the item is skipped. This narrows the window, it does not close it: between
  the last question and the move of the branch, and between that and `mark_written`, a release can still land,
  and the commit then stands for an item recorded `failed` (claim and commit under one lock is planned for 0.2).
  `requeue` the item and the next run finds the block in place and marks it written without writing again. An
  item that `mg.claim` hands back but that is not among the writer's claims is skipped before the vault is looked
  at. A `claim_timeout_minutes` of 0 releases every claim at once: the verifier warns about it.

### Sync

- **Y1 Whole-folder runs.** Each run reads the whole folder and calls `mg.upsert_note` for every note; fine for
  thousands of notes, not built for hundreds of thousands.
- **Y2 One-way, last writer wins.** The folder is the source of truth, and a note changed in the database by other
  means is overwritten on the next run.
- **Y3 A move is a delete plus an insert.** The note's history in proposals (`target_path`, `base_hash`) does not
  follow a moved or renamed file.
- **Y4 Case-sensitive paths.** Paths are case-sensitive in the database. On a case-insensitive file system,
  renaming `plan.md` to `Plan.md` is a delete plus an insert.
- **Y5 Frontmatter is barely read.** Only `title:` is read, with a small line parser (no YAML library).
  Frontmatter stays part of the note text, and other keys (tags, aliases) are not used. A per-note scope in the
  frontmatter is not supported: scope comes from the path only.
- **Y6 Files in flux.** A file changed while the run reads it may be copied half-written; the next run fixes it.
  A file replaced during the run is skipped (`skipped_changed`), keeps its row and is copied by the next run.
- **Y7 A note over 1 MiB is no longer copied.** The writer appends to notes of up to 16 MiB; the sync copies
  notes of up to 1 MiB. A note that grows past 1 MiB keeps the row it had (`skipped_too_large`): readers see the
  old text, and a `base_hash` taken from it no longer matches the file. Split the note.
- **Y8 A hard link is read like any file.** The sync never follows a symbolic link, but a note that is a hard
  link to a file outside the vault is a regular file: it is copied, with the scope of its path. Whoever can
  create files in the vault can put there any text they can read anyway; a hard link adds the files they can
  link without being able to read them, where the operating system allows that (on Linux, with
  `fs.protected_hardlinks` off) and the user that runs the sync can read them.
- **Y9 The sync's credential decides every scope.** The database takes the scope of a note from the sync: the
  rules that map folders to scopes live in the sync's file, not in the database, and no history of scope changes
  is kept. Whoever holds `MG_SYNC_DSN` can make any note `public`, and can replace or delete any note in the
  database. The role has no privilege to read the text of a note, but that is not a wall around the text: while a
  sync runs, another session logged in with the same credential sees the running statements in
  `pg_stat_activity`, and they carry the text of the notes being copied (up to `track_activity_query_size`, 1024
  bytes by default). Guard it like the vault itself.
- **Y10 An incomplete run deletes nothing.** When a folder cannot be read, the run copies what it can and deletes
  no row, so that an unreadable folder does not empty the database. A note moved to another folder in the
  meantime is then in the database twice, and its old row keeps the scope of the old path until a complete run.
  A row whose file was not read and whose path the rules now give another scope is withdrawn from the database
  instead, whatever the run: it comes back when its file is read. The rules file is read again once the run
  holds its lock, so a run that read the file before another run finished applies the rules as they are when it
  starts copying, not as they were when it started.

### Verifier

- **V1 An empty scope proves little.** A probe that sees 0 notes of a scope proves little when the scope is empty:
  with the owner as admin, the line says how many notes the forbidden scopes hold.
- **V2 The server's configuration is not checked.** The verifier checks the database. That each server token maps
  to the DSN named in the expected file is the operator's job (the probes do prove that each DSN logs in as the
  role in the file and reaches the same database as `MG_VERIFY_ADMIN_DSN`: same name, same schema, same server
  start). A consumer of the file without a DSN gets a warning of its own: nothing proves its login.
- **V4 One moment in time.** It reads the state when it runs. Run it again after every change.
- **V5 Bodies are not compared.** The verifier checks that the read views exist with `security_barrier`, that the
  triggers exist with their shape and function and that there is no other trigger, that every `SECURITY DEFINER`
  function pins `search_path` to exactly `pg_catalog, mg, pg_temp`, that every object belongs to the schema's
  owner, that no table has row level security, that the `auto_approve` rules are the ones the expected file
  lists, and who may use each object. It does not compare the text of functions, views and triggers with the
  shipped schema, nor constraints, indexes and columns, nor whether a function is still `SECURITY DEFINER`: one
  that the owner replaced with a weaker one passes. Stored settings are read from `pg_db_role_setting` only, not
  from `postgresql.conf` or `ALTER SYSTEM`.

### Kit

Each item is described in full where the piece is documented; the kit is meant to be copied without this page.

- **K3 The guards are heuristics**, not a sandbox. File permissions are the boundary.
- **K4 The backup covers the database, not the vault folder**, and does not encrypt.
- **K5 The linter checks form, not truth or intent.** A note that is wrong, or that tries to talk an assistant
  into something in plain visible words, passes.

Guard hooks, [`kit/hooks/README.md`](../kit/hooks/README.md#known-bypasses) ("Known bypasses"):

- **H1** A script written elsewhere, then run.
- **H2** Encoded or computed names.
- **H3** Recursive reads of a folder that holds a secret; only folders named `secrets/` are covered.
- **H4** Single variables (`echo $API_TOKEN`) and credential-printing commands that are not on the guard's list; only
  whole-environment dumps and the listed commands are blocked.
- **H5** Loading a secret file, then printing what was loaded.
- **H6** Other tools and other machines (MCP tools that read files, `ssh`, container mounts, a fetch of a local URL).
- **H7** Programs the vault guard has no rule for (among them `patch` and unknown unpackers run in a folder that
  contains the vault), writes through an interpreter script file, and inline programs that hide that they write or
  where the file name comes from.
- **H8** Hard links into the vault made beforehand, links made by programs other than `ln`, `link` and `cp -l`/`-s`,
  and paths that reach it through a mount the guard cannot see.
- **H9** Shell features outside the parsed subset (arrays, parameter edits, `zsh` glob qualifiers, dotfile globbing).
- **H10** Races between the guard's look at the file system and the command.

Backup, [`kit/backup/README.md`](../kit/backup/README.md#proving-it-restores) ("What it does not prove"):

- **B1** That the vault folder is backed up: it is not in this backup at all.
- **B2** That the backup is recent, stored somewhere safe, or readable by whoever will need it.
- **B3** That the restored wall is complete in every detail: for that, restore for real and run
  `memory-gate-verify --strict`.
- **B4** That a backup written by a compromised machine is honest: manifest and dump come from the same place.
- **B5** That passwords, the server's tokens and its configuration are saved: none of them is in the database.

Two more facts about the backup belong here: the dump holds every note of every scope in clear text, and with
`PGPASSWORD` and Docker the password is in the environment of a short-lived client container.

## What is not claimed

- No confidentiality against the operating system user that runs the tools, the schema owner, or a superuser.
- No protection against a language model that decides to follow instructions it read.
- No control over a client after it has read a note.
- No encryption in transit or at rest: both are the deployment's job.
- No third-party audit.
