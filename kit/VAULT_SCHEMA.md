---
type: reference
title: Vault schema
author: human
created: 2026-01-01
updated: 2026-01-01
last_verified: 2026-01-01
---

# Vault schema

<!-- Template (Memory Gate governance kit 0.1). Copy this file to the root of your vault as VAULT_SCHEMA.md,
     replace everything in <angle brackets> and the dates above, delete what you do not use, and keep it short:
     a rule nobody reads is not a rule. It is an ordinary note: the sync copies it, so assistants can read the
     rules they are held to, and the linter checks it like any other note. -->

Schema version `<1>`, owner `<owner>`.

## 1. Purpose and source of truth

This vault is the long-term memory of `<owner>`: `<one sentence on what belongs here>`.

- **The folder of Markdown files is the only source of truth.** The Memory Gate database is a copy that
  `memory-gate-sync` rebuilds from the folder; what an assistant "remembers" elsewhere does not count.
  *Why: one place to correct a fact, one place to back up.*
- **One fact, one note.** Other notes link to it instead of repeating it. *Why: a copied fact goes stale in the
  copy nobody remembers.*
- **Assistants read through Memory Gate and write only as proposals** (section 6). *Why: every change by a machine
  passes one person and leaves a record.*

## 2. Areas and scopes

An area is a first-level folder. Each area maps to exactly one Memory Gate scope through the prefix rules of the
sync (`MG_SCOPES_FILE`); an assistant reads an area only if its database role is a member of `mg_scope_<scope>`.

| Area (folder) | What lives there | Scope | Read by |
|---|---|---|---|
| `Projects/` | `<active work>` | `public` | `<every assistant>` |
| `People/` | `<one note per person>` | `public` | `<every assistant>` |
| `Journal/` | `<dated entries>` | `public` | `<every assistant>` |
| `Finance/` | `<money, contracts>` | `finance` (reserved) | `<assistant A only>` |
| `_inbox/` | output of automated jobs awaiting approval (section 7) | `quarantine` | nobody |

Anything not listed gets the default scope `<public>`. *Why a table: scope follows the path and nothing else, so
moving a note between areas changes who can read it. Check this table before you move one.*

## 3. Note types

| `type` | One note is | Lives in |
|---|---|---|
| `project` | one piece of work with a goal and an end | `Projects/` |
| `person` | one person | `People/` |
| `decision` | one decision, with its date and reasons | `<Projects/ or Decisions/>` |
| `meeting` | one meeting: who, what was decided, what is open | `<Meetings/>` |
| `reference` | facts looked up elsewhere, with the source | `<Reference/>` |
| `journal` | one dated entry | `Journal/` |
| `index` | a hub that only links to other notes | anywhere |
| `note` | anything else | anywhere |

*Why few types: a type is only useful if the linter and the reader can rely on it.* This list and `types` in the
linter configuration must be the same.

## 4. Frontmatter

Every curated note starts with a frontmatter block. Simple `key: value` lines only (lists as `[a, b]` or `- item`
lines): the sync and the linter read it with a line parser, not a YAML library.

| Field | Required | Value | Why |
|---|---|---|---|
| `type` | yes | one of section 3 | tells reader and linter what to expect |
| `title` | recommended | free text | the title shown by search (else the first heading, else the file name) |
| `author` | recommended | `human` or `assistant` | who wrote the note as a whole |
| `source` | when `author: assistant` | a URL, a document, a meeting, a proposal id | nothing written by a machine without a trail |
| `confidence` | optional | `low`, `medium`, `high` | how much to rely on it |
| `created`, `updated` | recommended | `YYYY-MM-DD` | age of the content |
| `last_verified` | recommended for facts | `YYYY-MM-DD` | the last time a person checked it is still true |
| `contradicts` | optional | a link, or a list of links | see section 8 |

```
---
type: decision
title: Raised beds instead of containers
author: human
source: meeting with Bob on 2026-01-08
confidence: high
created: 2026-01-09
updated: 2026-01-09
last_verified: 2026-01-09
contradicts: [[Projects/container-garden]]
---
```

## 5. Provenance

Every line an assistant contributed must be traceable to an approval.

- **Blocks.** The Memory Gate writer appends approved text at the end of a note and never touches the text above.
  A block is: an opening HTML comment line that carries the proposal id, a heading line "Added via Memory Gate
  (date UTC, proposal id, from consumer)", a blank line, the approved text, and a closing comment line with the
  same id. The exact format is in Memory Gate's `docs/review-and-writer.md`. The id leads to the proposal, its
  `source`, who approved it and when (`memory-gate-review`, tables `mg.proposals` and `mg.outcome_history`), and
  with git to one commit. *Why: "who said this, and who let it in" must have an answer.*
- **Do not edit inside a block, and never type a marker line by hand**, not even as an example (which is why this
  file describes the format in words). To correct an approved text, write the correction below the block, or move
  the text out of the block into the note and delete both marker lines: it is then yours. *Why: a block that no
  longer matches its proposal is a false record, and the linter treats any other spelling of a marker as
  suspicious.*
- **A note written entirely by an assistant** carries `author: assistant` and a `source`.

## 6. The writing boundary

Assistants never write files in this vault. They call `propose`; the path policy in `mg.policy_rules` (longest
matching prefix wins) decides what happens next. The rules of this vault are kept in `<MEMORY_POLICY.md>`:

| Category | Paths | What happens |
|---|---|---|
| `needs_approval` (default) | everything not listed below | a person approves or rejects with `memory-gate-review` |
| `auto_approve` | `<none, or e.g. Journal/assistant-log/>` | written without a person when the proposer reads nothing but `public` (any other proposer's proposal waits); only for areas every proposer may read anyway |
| `forbidden` | `<Finance/>`, `_inbox/`, `VAULT_SCHEMA.md` | the proposal is refused at once |

Always a person, never a proposal: editing or deleting existing text, moving or renaming notes, anything in a
reserved area, this file. *Why: a proposal can only append, so everything else stays a human act by design.*
Coding agents that run on the machine where the vault lives are kept out by the guard hooks of the kit and by
file permissions, not by this document.

## 7. Quarantine

Output of scheduled or automated jobs (digests, transcripts, imports) does not go into curated folders.

- A job writes into its own batch folder `_inbox/<job>-<YYYY-MM-DD>/`, with a manifest `_manifest.md`:

```
---
job: weekly-digest
created: 2026-01-10
approved: pending
items: 4
---
What this batch is and where it came from.
```

- `approved` is `pending`, `yes` or `no`. Only a person changes it. After `yes` the person moves the notes to
  their area and gives them frontmatter; after `no` the batch is deleted.
- `_inbox/` maps to a scope no assistant is granted, and is `forbidden` for proposals.

*Why: a job that writes straight into the vault turns one bad run into many wrong notes that look curated.*

## 8. Contradictions

When a new fact disagrees with an existing note, **mark it, do not overwrite it**: the new note (or block) gets
a `contradicts` field that links the other note, and one line saying what differs; the old note stays until a
person decides which is right, then the loser is corrected and the field removed. *Why: silent replacement
destroys the evidence that there was a disagreement, and the newer statement is not always the true one.*

## 9. What the linter checks

`vault_lint.py` from the Memory Gate kit (read-only) checks exactly this list; `--list-checks` prints it. Notes
under a quarantine folder are checked for HY and MG only. A check can be switched off in the linter
configuration, with the reason written here.

| Id | Reported when |
|---|---|
| `FM001` | the note has no frontmatter block |
| `FM002` | the frontmatter is not valid: block not closed, a line that is not `key: value`, a duplicate key |
| `FM003` | `type` is missing or is not one of the configured note types |
| `FM004` | `created`, `updated` or `last_verified` is not a date, is in the future, or `updated` is before `created` |
| `FM005` | `author: assistant` without a `source` |
| `FM006` | `author` is not `human` or `assistant`, or `confidence` is not `low`, `medium` or `high` |
| `LK001` | a wikilink `[[...]]` points to a note or file that does not exist |
| `LK002` | a relative Markdown link points to a file that does not exist, or outside the vault |
| `LK003` | orphan: no other note links to this one (hub notes and exempt folders excluded) |
| `ST001` | `last_verified` is older than `stale_days` |
| `MG001` | a Memory Gate block is not balanced: an opening marker without its closing marker, or the reverse |
| `MG002` | a Memory Gate marker has an id that is not a number |
| `MG003` | Memory Gate blocks are nested, or one id appears twice in the note |
| `MG004` | a Memory Gate marker or block is not in the documented format |
| `MG005` | a look-alike spelling of the Memory Gate marker (suspicious) |
| `HY001` | invisible or control characters in the note (counted) |
| `HY002` | the file looks like a credential, or the note contains one |
| `HY003` | the note is not UTF-8 text |
| `HY004` | the note is larger than `max_note_bytes` |
| `HY005` | a symbolic link inside the vault |
| `QR001` | a quarantine batch has been `approved: pending` for more than `quarantine_days` |
| `QR002` | a quarantine batch has no valid manifest, or a note sits in the quarantine folder outside a batch |
| `IO001` | a folder or file could not be read |

Settings of this vault: `stale_days = <180>`, `quarantine_days = <14>`, hubs `<index, readme>`, reserved prefixes
`<Finance/>` (findings there are counted, never printed). Switched off: `<none>`.

## 10. Changing this schema

- This file is changed by `<owner>` only, by hand, never through a proposal (it is `forbidden` in section 6).
- Every change bumps the version at the top, updates `updated`, and adds one line below.
- A change to areas, scopes or types is made in the same sitting in the sync's scopes file, `mg.policy_rules`,
  the verifier's expected file and the linter configuration; then run `memory-gate-verify` and the linter.
  *Why: four files describe the same wall, and they only protect while they agree.*

| Date | Change | Why |
|---|---|---|
| `<YYYY-MM-DD>` | first version | |
