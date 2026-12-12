# Reviewing and writing

A proposal goes through two tools, each with its own LOGIN role. A person approves or rejects it with
`memory-gate-review`. One writer, `memory-gate-writer`, applies the approved ones to the vault folder. A third,
small one, `memory-gate-pending`, lets a scheduled job see that a proposal waits for the person.

## The review tool

### Configuration

| Variable | Meaning |
|---|---|
| `MG_APPROVER_DSN` | Postgres DSN of a LOGIN role that is a member of `mg_approver` only |
| `MG_LOG_LEVEL` | `DEBUG`, `INFO`, `WARNING` (default), `ERROR` or `CRITICAL` |

The role is refused when it cannot use `mg_approver`, and when it is, or is a member of, anything more: a
superuser or another privileged attribute (`BYPASSRLS`, `CREATEROLE`, `REPLICATION`, `CREATEDB`), another `mg_*`
role (the group of another tool, `mg_reader`, `mg_proposer`, a scope), a predefined `pg_*` role, the owner of
schema `mg`, a membership held with the admin option, the right to set `session_replication_role`; so is the
tool's group itself given LOGIN, and a session in which triggers do not fire. Memberships that are not inherited
count. No role combines reading notes, deciding and writing: each
tool refuses to run with a role that does.

### Commands

```sh
memory-gate-review list                       # pending: id, revision, created, consumer, target, length, first line
memory-gate-review show 12 --vault DIR        # every field and the full text; --vault is optional
memory-gate-review approve 12 --revision 1
memory-gate-review reject 12 --revision 1
memory-gate-review unwritten                  # approved, not written: queued, writing, failed (with the reason)
memory-gate-review requeue 12 --revision 4    # a failed write goes back to the queue
memory-gate-review release 12 --revision 3    # a stale claim (the writer died) becomes a failed write
```

The revision is mandatory for every change. It is the one you saw in `list`, `show` or `unwritten`. If the
proposal changed since (another approver decided, the writer claimed it), the change is refused with "the
proposal changed since you looked at it (revision is now X, state S), run show again" and nothing happens.

`reject` also works on an approved write that is queued or failed. It does not work while the writer holds the
item (`approved/writing`). `release` works only once the claim is older than `claim_timeout_minutes` (default 15).

With `--vault DIR`, `show` also says, read-only, whether the target note exists, whether its sha256 still matches
the proposal's `base_hash`, and whether the writer would refuse the target path. Without it, `show` says that the
note itself is not shown and not compared. The comparison is the same for a pending proposal and for an approved
one that is not written yet (`mg.approved_unwritten` carries `base_hash`, `source` and the creation time too;
against a database whose views do not have these columns yet, `show` leaves those rows out).

After a write failed, `reject` answers "the writer will not try it again", not "it will not be written": when the
failure was a released claim, the block may already be in the note (D8), and a rejection changes the record, not
the vault.

### What the approver sees

Everything shown that comes from a proposal (text, target path, source, consumer, failure reason) is neutralised
for the terminal. Escape sequences, other control characters (newline and tab excepted), format and bidi controls,
zero-width characters, Unicode tag characters, variation selectors, private-use and unassigned code points, the
line and paragraph separators, every space other than the plain one (no-break, typographic, ideographic) and the
letters that are drawn as nothing (Hangul fillers, the braille blank and a few more) appear as visible escapes
such as `\x1b`, `\u202e` or `\U000e0041`. Every line of the text is prefixed with `| `. A line longer than the
terminal is cut by the tool itself, and its further rows are prefixed with `|~ `: left to the terminal, a long
line would wrap into rows without a prefix, and a text padded with spaces could draw rows that look like the
tool's own. The labelled fields (`target_path`, `source` and the others) are cut the same way, with further rows
that start with `~ ` under the value. Emoji and characters of ambiguous width count as two columns and a
combining mark as one, so a row is cut early rather than late. The tool's own lines are cut the same way: no
line of `show` is left to the terminal to wrap. So a proposal cannot hide part of itself or imitate the lines
around it. When the output is not UTF-8 (a `C` or Latin-1 locale), every character outside ASCII is shown as an
escape, so that what is measured is what is printed; `show` says so in a `note` row.

The tables of `list` and `unwritten` follow the same rule: cells are measured in terminal columns, the free-text
columns (consumer, target, first line, failure) give way first, and a row that would still pass the right margin
is cut there and ends with `...`, so that no row wraps. On a narrow terminal the tables are trimmed hard: widen it, or
read the proposal with `show`. On a terminal narrower than 40 columns `list`, `show` and `unwritten` print
nothing but a line that says so, and exit 1. The width is asked of the terminal itself, and is at most 200
columns. On a terminal the `COLUMNS` environment variable can only make it narrower: a larger value (exported by a
shell profile, or left from a wider window) is not believed, because rows cut for a terminal that is not there
are wrapped by the one that is. When the output is not a terminal the width is `COLUMNS` when it is set and 80
columns otherwise; set `COLUMNS` for a script that reads the tables.

`show` adds a warning:

- when the text contains invisible or control characters, with their number;
- when the text, the target path or the source contain literal sequences that look like the tool's own escapes (a
  backslash, then `x`, `u` or `U` and hexadecimal digits, such as the six characters `\u202e`), with their
  number: the tool shows the hidden character U+202E and those six characters the same way, so where one appears
  the proposal may hold either;
- when the text, the target path or the source contain combining marks that strike through or enclose the
  character before them (the enclosing marks, and the overlay marks: canonical combining class 1, such as U+0334
  to U+0338, U+20D2, U+20D3 and U+20D8 to U+20DA), or a character that carries three or more combining marks, with their numbers:
  a terminal may draw such marks over the characters around them or leave them out;
- when it contains the writer's reserved marker or the heading of a block;
- when the text, the target path or the source contain right-to-left letters (Hebrew, Arabic) or Arabic-Indic
  digits: a terminal may
  draw the digits and punctuation next to them in another order than they are stored. A target path or a source
  with such characters is followed by a row `escaped`, the same value with every non-ASCII character written as an
  escape, which no terminal reorders;
- when the text contains an HTML comment, which a Markdown viewer hides and an assistant reading the note still
  sees;
- when the target note is in a scope its author cannot read: once approved, the outcome tells the consumer that
  the note exists and, if it sent a `base_hash`, whether that matches the note (D1).

When the database has no note at the target path (a new note, or one the sync has not copied yet), `show` says so
in a `note` row: the scope the note will get is decided by the sync's rules for that path, which the review tool
does not know. What the database does know is said in a warning: when the folder of the target holds notes in a
scope other than `public` (`target_folder_reserved` in the two queue views), a new note there may be given that
scope by the sync.

The `source` field is free text from the consumer and is shown as such (`(stated by the consumer) ...`): it
proves nothing about where a text comes from.

### Exit codes

| Exit code | Meaning |
|---|---|
| 0 | done |
| 1 | refused by the database: stale revision, transition not allowed, proposal not found or not in a queue |
| 2 | configuration refused: `MG_APPROVER_DSN` missing, a role that cannot use `mg_approver` or is more than an approver, no connection, `--vault` not a folder |

## Knowing that something waits

Nothing announces a new proposal, and Memory Gate sends no message of its own. `memory-gate-pending` makes the
approval queue observable by a scheduled job instead: it prints one line and exits with a code that says whether
there is something to tell. How the news reaches the approver (mail, a chat room, a desktop notification) is left
to your own tools; the role, the schedule and three recipes are in
[operations.md](operations.md#being-told-that-a-proposal-waits).

| Variable | Meaning |
|---|---|
| `MG_PENDING_DSN` | Postgres DSN of a LOGIN role that is a member of `mg_notifier` only. The login role of an approver works too. A role that is more than one of the two is refused, as by the other tools |
| `MG_LOG_LEVEL` | `DEBUG`, `INFO`, `WARNING` (default), `ERROR` or `CRITICAL` |

```sh
memory-gate-pending [--json | --quiet] [--older-than MINUTES]
```

    3 proposals wait for review (oldest since 2026-03-02 09:15 UTC; alice 2, bob 1)
    no proposal waits for review

| Option | Meaning |
|---|---|
| `--json` | one JSON object instead of the line: `total`, `oldest`, `older_than_minutes` and `consumers`, a list of `consumer`, `pending`, `oldest`. Times are UTC, `2026-03-02T09:15:42Z`; `oldest` is `null` when nothing waits |
| `--quiet` | print nothing on standard output: the exit code is the answer. Errors still go to standard error |
| `--older-than MINUTES` | count only proposals that have been pending for at least that long, so that a job can leave alone what was filed a moment ago. The line then says so: `(for 30 minutes or more; ...)` |

| Exit code | Meaning |
|---|---|
| 0 | nothing waits |
| 10 | something waits |
| 1 | database or permission error: no connection, the role may not call `mg.pending_summary()`, or `schema/004_pending.sql` was not applied |
| 2 | configuration or usage error: `MG_PENDING_DSN` missing or not a connection string, a role that is more than a notifier or an approver (a superuser, both groups, any other role on top), an unknown option, `--older-than` not a number from 0 up |

So `memory-gate-pending || <your notifier>` in a crontab runs the notifier when something waits, and also when
the check itself is broken; a script that needs to tell the two apart looks for 10.

What the job can learn is of the kind the line shows, and no more. A member of `mg_notifier` may call one
function, `mg.pending_summary()`, which returns for each consumer with pending proposals its role name, how many
wait and the time of the oldest (asked with different ages, also roughly when each was made). It cannot read a
proposal's text, target path, source or id, nor notes, decisions or writes, so none of these can end up in a mail
or a chat room through this job. It counts proposals that wait for a decision and nothing else: an approved
item whose write failed, `policy_recheck` included, shows in `memory-gate-review unwritten`, not here. Consumer names are database role
names: in the line they are neutralised like everything the review tool shows, and in the JSON object every
control and non-ASCII character is a `\u` escape. The line lists the eight consumers with the most proposals and
sums up the rest, and cuts a name that takes more than 64 terminal columns once neutralised (a fullwidth letter
or an emoji counts as two); the JSON object lists all, whole. The session is read-only.

The tool keeps no state: it says the same thing on every run until the queue is empty. It does not look at
approved proposals that failed to be written; `memory-gate-review unwritten` shows those.

## The writer

### Configuration

| Variable | Meaning |
|---|---|
| `MG_WRITER_DSN` | Postgres DSN of a LOGIN role that is a member of `mg_writer` only; same vetting as the review tool |
| `MG_VAULT_DIR` | the vault root folder (the folder the sync reads) |
| `MG_LOG_LEVEL` | `DEBUG`, `INFO` (default), `WARNING`, `ERROR` or `CRITICAL` |

```sh
memory-gate-writer [--once] [--max N] [--git | --no-git] [--require-base-hash] [--dry-run]
```

| Option | Meaning |
|---|---|
| `--once` | process the queue once and exit; the default and the only mode |
| `--max N` | handle at most N items in this run |
| `--git`, `--no-git` | commit each write, or never use git. Pass `--git` for a vault under git: a run that cannot use git is then refused. With neither, git is used when it says that the vault is inside a work tree; see [Git](#git) for what happens when it cannot say |
| `--require-base-hash` | fail proposals without `base_hash` when the target note exists |
| `--dry-run` | claim nothing, write nothing, report what would happen. It does not call `mg.claim`, so it reports "write" for an item the database would set aside there (`policy_recheck`) |

One run first resumes the items this role claimed and never finished, then takes the write queue in proposal
order. For each item: `mg.claim`, apply to the vault, then `mg.mark_written` or `mg.mark_failed`. A claim lost to
another writer or to the approver is skipped and counted, and so is an item that is not among the writer's claims
after `mg.claim` answered with a revision. An item for which `mg.claim` answers with nothing was set aside by
the database (`policy_recheck` below): it is counted as failed under that reason and logged as a warning. In
both cases the vault is not looked at for it. Run the writer from cron, a timer or by hand.

### Block format

Writes are append-only. The approved text goes at the end of the target note, after one blank line, as a block
(format version 1):

    <!-- memory-gate:proposal=12 -->
    ## Added via Memory Gate (2026-03-02 UTC, proposal 12, from alice)

    <the approved text, exactly as approved>
    <!-- /memory-gate:proposal=12 -->

- A missing note is created with just the block, and its folders inside the vault. A new folder takes the
  permissions of the folder it is created in, a new note the same without the execute bits: what the writer creates
  is as private as the place it is created in. A new folder also keeps the set-group-ID and sticky bits of the
  folder it is in, so that a vault shared through a group stays shared.
- Existing text is never changed or removed.
- The consumer's name in the header line is one neutralised line.
- A text containing `memory-gate:proposal=`, or the heading `Added via Memory Gate (`, is refused, by the server
  when it is proposed and by the writer, so a proposal cannot fake a block or the visible heading of one. The check reads the text the way a person or a language model would: after
  compatibility normalisation, without invisible characters, combining marks, terminal escape sequences and
  whitespace, case folded, and with look-alike dashes and letters folded to ASCII: the Cyrillic and Greek letters
  that are drawn like a letter of the marker or of the heading as a small letter or as a capital (a Cyrillic or
  Greek capital M reads as `M`). So `MEMORY-GATE: PROPOSAL=`, a fullwidth spelling or one split by zero-width
  characters is refused too. The same holds for the text as a Markdown viewer would show it: character
  references (`&#40;`, `&lpar;`) decoded, and emphasis, inline code, HTML comments, HTML tags (also with a `>`
  inside a quoted attribute) and the addresses of links removed (inline links, also with a title, with escaped
  or nested parentheses or a line ending in the address, and reference-style links with their definitions), and
  with the bracket characters that are drawn like `(` read as one, so `**Added** via Memory Gate &#40;` and
  `Added [via][1] Memory Gate (` are refused. Each construct is read by a rule of its own, not by a Markdown
  parser: the check stops the plain cases, and W9 lists what still passes.
  The heading is still text for people: what proves where a block came from is the pair of marker comments, the
  record and, with git, the commit (W9).

### Failure reasons

Before writing, the writer fails the item when one of these holds. The approver sees the reason in `unwritten`;
the proposer sees only `failed`.

| Reason | When |
|---|---|
| `bad_path` | the target is absolute, contains `..`, has a segment starting with `.` (so `.git/...` and `.obsidian/...` are impossible), control or bidi characters, or is not valid Unicode. The server refuses the same paths when a proposal is filed, the bidi controls included (U+202A to U+202E, U+2066 to U+2069, U+200E, U+200F, U+061C); the writer checks again, for a proposal that reached the table another way |
| `not_markdown` | the target does not end in `.md` |
| `symlink` | a folder on the way, or the note itself, is a symbolic link (checked with `lstat` for every component, opened with `O_NOFOLLOW` relative to its parent) |
| `not_a_folder` | a component of the path is a file |
| `is_directory` | the target is a folder |
| `not_a_file` | the target is not a regular file |
| `ambiguous_path` | two spellings (NFC and NFD) of the same name exist |
| `other_spelling` | a folder or the note exists only under another spelling (letter case, or a look-alike letter the file system folds onto it); the writer never writes through such a name, because the policy rules were matched against the proposed spelling |
| `body_contains_marker` | the text contains the reserved marker or the heading of a block, or a look-alike of either |
| `target_missing` | `base_hash` is set but the note does not exist |
| `stale_base` | the note's sha256 differs from `base_hash`, or the note changed while it was being written, or another file was put under its name while the writer was reading it |
| `base_hash_required` | `--require-base-hash` and a proposal without `base_hash` targets an existing note |
| `too_large` | the note is over 16 MiB |
| `not_text` | the note is not UTF-8 text |
| `block_altered` | the note already has a block marked with this proposal's id, and its text is not the proposal's, or its header line is not the one the writer writes for this proposal and this consumer |
| `target_uncommitted` | with git: the note differs from the last commit: changed, staged, not committed yet, in the commit and missing from the folder, or tracked by git under another letter case than the one in the folder (a rename that was not committed). The writer compares the note's bytes with the commit itself, so a note that `git status` is told not to look at (`skip-worktree`, `assume-unchanged`, a sparse checkout) is not taken for unchanged |
| `git_failed` | with git: the commit could not be made, the branch moved or `HEAD` was switched to another branch while the note was being written, git holds the path under another spelling at the moment of the commit, a note is at a path git ignores, or a git command failed while a block found in place was looked up; a note this run wrote is restored and nothing is staged |
| `io_error` | the file system refused (the errno name is in the reason) |

Two more reasons are written by the database, not by the writer: `stale claim`, when the approver releases a
claim, and `policy_recheck`, for an item that the policy approved by itself and whose folder got a note in a scope
other than `public` before the writer took it. The policy would not approve that item today, so no writer applies
it: the approver may `requeue` it, which is then the approver's own decision to have it written, or reject it.

After the cause is fixed, the approver sends the item back with `requeue`, or rejects it.

### How a write is made

Paths are normalised to NFC, like the sync does. Each write goes to a hidden temporary file in the same folder, is
flushed to disk and renamed over the note. An existing note keeps its nine permission bits (no set-user-ID,
set-group-ID or sticky bit); a new note is linked into place without overwriting anything. The note is opened
without following a link and without waiting (a note swapped for a named pipe is refused, not waited for), and
it must be the very file the lookup found: when another file was put under its name meanwhile, the writer looks
the target up again. The note is read again right before the rename: if it changed, a proposal with `base_hash`
fails `stale_base`, one without is appended to the new text (three attempts, then `stale_base`).
One run at a time works on a vault: a run holds a lock on the vault folder (`flock`) from start to end, and a
second run started meanwhile on the same machine does nothing and exits 0 (`writer did nothing: another writer
run holds this vault`). `--dry-run` takes no lock.

### Git

On with `--git`, off with `--no-git`. For a vault under git, pass `--git`: the run is then refused when git cannot
be used, instead of depending on what a detection finds. With neither option the writer asks git whether the vault
is inside a work tree and uses git when it says yes. When git does not say yes and the vault folder, or a folder
above it, has a `.git` entry (git is not installed, it failed or timed out, or it refuses a repository owned by
another user), the run is refused (exit 2) with a message that names the two ways out: repair git, or pass
`--no-git`. Without any `.git` entry above the vault the run goes on without commits, as for any folder that is
not a repository.

Each write is committed alone by "Memory Gate writer <writer@memory-gate.invalid>" with the message
`memory-gate: proposal 12 from alice` (hooks, signing, fsmonitor and git's automatic maintenance disabled).
`written_ref` is the commit id. Without git, `written_ref` is `sha256:<hash of the new file>`.

The commit is built from the bytes the writer wrote, not from the file as it is a moment later, and on top of
the commit the writer saw before it touched the note (`git hash-object`, a private temporary index,
`git commit-tree`, then `git update-ref` with the old value). So a change that an editor saves right after the
write is not swept into the proposal's commit: it stays in the folder as an uncommitted change. And when the
branch moved in between (someone committed or pulled), nothing is committed, the note is restored and the item
fails `git_failed`. The same when `HEAD` was switched to another branch in between, also to one at the same
commit: the writer reads the name of the branch with the commit, and reads it again right before `git update-ref`.
A new note at a path that git ignores is not committed: the item fails `git_failed`.

Right before `git update-ref` the writer also asks the database once more whether the claim is still its own. If
the approver released it while the commit was being built, nothing is committed, the note is put back and the item
is skipped (it is no longer this writer's to mark). This narrows the time in which a released claim still gets its
commit; it does not close it, because the answer and the update of the branch are two steps (D8).

The index is brought in step with the commit at the end. If another program holds the index locked at that
moment, the write still counts and the log says so. What is left is an index that holds the note as it was, which
`git status` shows as a staged change that takes the block out again: do not commit it. `git reset -q -- <the
note>` puts it right, and until then the next run refuses to start (staged changes). The one case the writer
repairs by itself is an item whose claim is still open, see [crash recovery](#crash-recovery).

When `git update-ref` fails and git then cannot say where the branch is (it timed out twice, or was killed), the
writer does not know whether the commit was made. It puts nothing back and marks nothing: the claim stays open,
the run exits 1, and the next run finds the block in place and finishes the item, with the commit that exists or
with a new one.

The writer never starts `git gc`: after a commit git would start one in the background by itself, and in a
repository with many loose objects (right after a vault's first `git add`) every commit of a run started one
more, side by side, each writing its own pack. Pack the vault's repository yourself (`git gc`, once after the
first commit and then now and again).

The writer refuses to start (exit 2) when the work tree has staged changes, other than the notes of its own
unfinished claims; the message says to look at them with `git diff --cached` first, because after an interrupted
run a staged change can be the writer's own index entry left behind (see above), and committing that one would
take an approved block out of its note. It refuses as well when git cannot list the staged changes. `--git` on a
folder that is not inside a work tree, or without the `git` command, is refused too.

### Crash recovery

If the note already holds the exact block of an item (marker, the header line the writer writes for this
proposal and this consumer with any date, same text), anywhere in the note, nothing is written again and the item
is marked written. With git, the item is recorded with a commit that holds the block, never with a hash of the
file. An uncommitted note is committed first only when the block is the whole difference from its last commit,
after exactly the blank line the writer puts before a block, and only while the writer still holds the claim;
when the difference holds anything else (someone's edit next to the block, or other blank lines before it), the
item fails `target_uncommitted` and a person commits. A note that holds the block at a path git ignores fails
`git_failed`, like a new note there, and so does a git command that fails while the block's commit is looked up.
If the note holds a block
marked with the item's id whose text is not the item's (edited by hand, or a marker typed in), the item fails
`block_altered`: a second block with the same id would be wrong, and so would calling it written. This covers:

- a crash after the claim and before the write: the next run resumes the claim and writes;
- a crash between the write and `mark_written`: the next run finds the block and only records it;
- with git, a crash between the commit and the update of the index (or an index that could not be updated,
  followed by an outcome that could not be recorded): the next run finds the block committed, sees that the index
  still holds the note as it was before that commit, puts that one entry right and records the commit. No
  `git reset` is needed. An index entry that holds anything else for the note was staged by a person: it is left
  alone and the item fails `target_uncommitted`;
- a claim released as stale after the write: the run that lost the claim exits 1, and after `requeue` the next
  run finds the block and records it.

### Output and exit codes

The log has counts and proposal ids at `INFO`:

    writer finished: written=1 (already_present=0) failed=0 skipped=0 resumed=0 errors=0 written_ids=1

Failures are counted by reason, for example `failed=1 (stale_base=1)`. Paths appear only at `DEBUG`. The text of a
proposal or a note never appears.

| Exit code | Meaning |
|---|---|
| 0 | every item was written or marked failed |
| 1 | something could not be finished: a database error, the outcome could not be recorded after the vault was changed, or git could not say whether a commit was made (the next run recovers each of these) |
| 2 | configuration refused: a variable missing, a role that cannot use `mg_writer` or is more than a writer, no connection, the vault not a folder, staged changes or a git that cannot list them, a vault under git while git cannot be asked (without `--no-git`), `--git` outside a work tree, `--max` below 1 |

## Undoing a write

A proposal and its history are never changed. To take an approved text out of the vault, a person removes it:
with git, `git -C <vault> revert --no-edit <written_ref>` (it conflicts when later blocks follow in the same note:
then delete the block by hand and commit); without git, delete the block by hand, both marker lines included. Then
run the sync. See [operations.md](operations.md#an-approved-text-should-not-have-been-approved).

## Known limitations

W1 to W13 and D8 in the [threat model](threat-model.md#known-limitations): proposals without `base_hash` are
appended without a check, writes are append-only, a small race with editors remains, one writer per vault and
machine, uncommitted notes wait for a person, a crash can leave a hidden temporary file, the vault root itself is
trusted, the review tool is a terminal tool and nothing sends a notification (`memory-gate-pending` only makes the
queue observable), the look-alike table covers the marker's own characters, the review tool escapes by rule and by
list, the git configuration of the vault is trusted (clean filters run as the writer's user), the vault must
hold still during a run (a folder renamed while it is open, a file system without hard links), nothing ties a
database to its vault, and a slow writer can lose its claim.
