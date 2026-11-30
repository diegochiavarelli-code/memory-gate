# Governance kit (v0.1)

Memory Gate enforces its boundaries in the database and in the writer. This kit is what a person needs *around*
it to run a vault that several assistants share: written rules, guard rails for coding agents on the vault's
machine, a linter, and backups that are proven to restore. Every piece works alone; take what you need.

| Piece | What it is for | Install |
|---|---|---|
| [`VAULT_SCHEMA.md`](VAULT_SCHEMA.md) | the "constitution" of a vault: areas and scopes, note types, frontmatter, provenance, who may write what, quarantine for automated output, contradictions | copy to the vault root, replace the `<placeholders>` |
| [`MEMORY_POLICY.example.md`](MEMORY_POLICY.example.md), [`policy_rules.example.sql`](policy_rules.example.sql), [`expected.example.toml`](expected.example.toml) | one policy in three forms that must agree: for people, for the database (`mg.policy_rules`, the daily cap), for `memory-gate-verify` | copy all three, edit together; apply the SQL as the owner; point `MG_VERIFY_EXPECTED` at the TOML |
| [`hooks/`](hooks/README.md) | two guards for agentic coding tools: one keeps the agent from reading secret-like files, one from changing the vault except through proposals | copy a script and `guard.toml`, register it as a pre-tool hook |
| [`lint/vault_lint.py`](lint/vault_lint.py) | read-only linter: frontmatter, links, orphans, stale notes, the writer's blocks, look-alike markers, hidden characters, credentials, quarantine, symlinks | copy the file; `python vault_lint.py --vault DIR --config lint.toml` |
| [`backup/`](backup/README.md) | `mg_backup.sh` dumps the database with a manifest; `mg_restore_test.sh` restores it into a throwaway container and compares | run from cron; needs `psql`/`pg_dump` or Docker |

The Python pieces are single files, standard library only (Python 3.11+), and do not import `memory_gate`. The
shell pieces are POSIX `sh`. Nothing in the kit needs the Memory Gate package installed, and nothing in the
package needs the kit.

## How the pieces fit

```
          people                        coding agents on the same machine        assistants (MCP clients)
            |                                      |                                      |
   VAULT_SCHEMA.md, MEMORY_POLICY.md        hooks/guard_*.py                       Memory Gate server
   (the rules, in words)                    (no secrets, no direct writes)         (scoped reads, proposals)
            |                                      |                                      |
            +--------------------- the vault folder + the database -----------------------+
                                       |                         |
                              lint/vault_lint.py          backup/mg_backup.sh
                              (does the vault follow      backup/mg_restore_test.sh
                               its schema?)               (can the record be restored?)
```

A weekly routine that uses all of it (the policy template has the full table):

```sh
memory-gate-verify --strict                                        # the wall is what the policy says
psql "$OWNER_DSN" -v ON_ERROR_STOP=1 -f policy_rules.sql           # 0 removed, 0 changed: no drift
python vault_lint.py --vault ~/Vault --config lint.toml            # the vault follows its schema
mg_restore_test.sh "$(ls -d /var/backups/memory-gate/mg-backup-* | tail -n 1)"   # the newest backup restores
```

## The linter

```sh
python kit/lint/vault_lint.py --vault ~/Vault --config lint.toml [--format json] [--today 2026-01-15]
python kit/lint/vault_lint.py --list-checks
```

    LK001 Projects/plan.md:14: broken wikilink [[garden-plna]]
    MG005 Inbox/pasted.md:3: 1 look-alike spelling(s) of the Memory Gate marker
    ST001 People/bob.md: last verified 412 days ago (limit 180)
    reserved areas (names withheld): FM003 x2, LK003 x5
    vault-lint: 10 finding(s), 231 note(s) checked

- The checks are the table in section 9 of `VAULT_SCHEMA.md`; a test keeps that table and the linter identical.
  Each has a stable id and can be switched off (`disable`). [`lint/lint.example.toml`](lint/lint.example.toml)
  lists every setting.
- It never writes, never follows a symbolic link, skips hidden folders like the sync does, and opens regular
  files only.
- Findings under `reserved_prefixes` are reduced to a count per check: no file name, no text. The output of a
  run can be pasted into a chat without leaking what a reserved area holds.
- Everything it prints from a note or a file name is escaped (control characters, bidi overrides, invisible
  characters become visible), so a hostile file name cannot rewrite your terminal.
- Exit codes: 0 no findings, 1 findings, 2 usage or configuration error.
- It checks form, not truth or intent: a note that is wrong, or that tries to talk an assistant into something
  in plain visible words, passes. The demo vault's `Inbox/pasted-message.md` is such a note, on purpose; with
  `demo/lint.toml` the demo vault lints clean.

## What the kit does not do

These are K1 to K5 in [`docs/threat-model.md`](../docs/threat-model.md#known-limitations), where every known
limitation of the project is listed. They are repeated here because the kit is meant to be copied on its own.

- **It does not enforce the written rules.** `VAULT_SCHEMA.md` and the policy are documents. The database,
  the writer, the guards and the linter each enforce or check a part; the rest is the owner's discipline.
- **It cannot control a client after a read.** A consumer with a reserved scope can pass what it read to a web
  search or another tool. The policy template says how to configure clients; nothing here verifies it.
- **The guards are heuristics**, with a list of known bypasses in `hooks/README.md`. File permissions are the
  boundary.
- **The backup covers the database, not the vault folder**, and does not encrypt.
- **The linter checks form, not truth or intent** (see "The linter" above).

Not included in v0.1, possible later:

- a scheduled health sentinel (sync ran, queue not stuck, newest backup recent, verifier and linter green) that
  reports to one place;
- an encrypted file backup of the vault folder itself;
- an end-of-session capture hook that turns what an agent learned into proposals;
- adapters of the guards for agents other than Claude Code;
- a `--fix` mode for the linter (it is read-only by design, and will stay able to run that way).
