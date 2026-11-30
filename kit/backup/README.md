# Backup with a proven restore

Two shell scripts (POSIX `sh`, tested with bash 3.2 and dash on macOS and with busybox `sh` on Linux):

| Script | Does |
|---|---|
| `mg_backup.sh OUT_DIR` | dumps the Memory Gate database into `OUT_DIR/mg-backup-<UTC time>/` with a manifest |
| `mg_restore_test.sh BACKUP_DIR` | restores that backup into a throwaway container without a network and compares it with the manifest |

A backup nobody has restored is a hope. The second script turns it into a fact, and it is cheap enough (about
ten seconds for a small database) to run after every backup or at least every month.

## What needs backing up, and what these scripts cover

| Where | Holds | Covered here |
|---|---|---|
| The vault folder | the notes: the source of truth | **No.** Back it up with its own tool: a git remote, or a file backup |
| Postgres, `mg.notes` | a copy of the notes, rebuilt by `memory-gate-sync` | yes, but you could also rebuild it |
| Postgres, `mg.proposals`, `mg.outcomes`, `mg.outcome_history` | every proposal, every decision, who approved what and when | **yes, and this is the only copy** |
| Postgres, roles and memberships | who reads which scope: the wall itself | yes, without passwords |
| Postgres, `mg.policy_rules`, `mg.settings`, `mg.scopes` | the path policy, the limits | yes |

So: lose the database without a backup and the notes survive, but the record of what was proposed and approved
is gone, and the wall has to be rebuilt by hand. Lose the vault without its own backup and nothing here helps
beyond a stale copy of the note text.

**The dump contains every note of every scope in clear text.** A reserved scope is not reserved inside
`db.dump`. Keep `OUT_DIR` where you would keep the vault (same disk encryption, same people), and encrypt a
backup before it leaves the machine, for example `tar -C OUT_DIR -cf - mg-backup-<time> | age -r <recipient> >
mg-backup-<time>.tar.age`. Encryption at rest is your job; the scripts only set modes 700 and 600. To run the
restore test on an encrypted copy, decrypt it into a private folder first.

## Running a backup

Connect as a role that can read all of schema `mg`: its owner, or better a login role made for backups that is a
member of `pg_read_all_data` and owns nothing (`CREATE ROLE vault_backup LOGIN PASSWORD '...' IN ROLE
pg_read_all_data;`; the tests back up as such a role, and do not name it `mg_...`: the verifier takes those
names for group roles). Either way this role reads every scope, so its password is as sensitive as the owner's.
The connection comes from the standard libpq environment and from nowhere else; there is no password option, so
a password cannot land in the process list or in a log of this script.

```sh
export PGHOST=db.internal.example PGPORT=5432 PGUSER=vault_owner PGDATABASE=memorygate
export PGPASSFILE=~/.pgpass            # a line `host:port:database:user:password`, mode 600
kit/backup/mg_backup.sh /var/backups/memory-gate --keep 14
```

    mg_backup: PostgreSQL 17.2, database memorygate, pg_dump 17.2 (local tools)
    mg_backup: state: notes=412 proposals=57 outcomes=57 history=203 scopes=3 policy_rules=5
    mg_backup: wrote /var/backups/memory-gate/mg-backup-20260110T031500Z
    mg_backup: kept the newest 14 backup(s), removed 1

- **Client tools.** `psql`, `pg_dump` and `pg_dumpall` are used from this machine when they are at least as new
  as the server; otherwise (or with `--docker`) they run from the image `postgres:<server major>-alpine`. The
  trade-off: Docker needs no client installed and always matches the server, but the container has to reach the
  database. With `PGHOST=localhost` the script uses the host's network on Linux and `host.docker.internal` on
  Docker Desktop; for a database in a Compose network pass `--docker-network <network>`, and for one whose port
  is not published at all `--docker-network container:<database container>`. A socket folder in `PGHOST` only
  works with local tools.
- **Passwords.** Prefer `PGPASSFILE` (with Docker it is mounted read-only into the client container). With
  `PGPASSWORD` and Docker, the value is in the environment of the short-lived client container, where anyone
  who may talk to the Docker daemon could read it; such a user is root on the machine anyway, but know it.
- **Consistency.** The state in the manifest is read before and after the dump; if the database changed in
  between, the dump is taken again (three attempts, then the script fails and asks for a quieter moment).
- **Roles come without passwords** (`pg_dumpall --roles-only --no-role-passwords`): no password hash is in the
  backup, and after a real restore you set the passwords of the login roles again.
- **Retention.** `--keep N` removes the oldest folders named `mg-backup-<time>` that hold a `manifest.json`, and
  nothing else in `OUT_DIR`.
- A failed run leaves nothing behind; exit code 0 means a complete folder was written.

## Proving it restores

```sh
kit/backup/mg_restore_test.sh /var/backups/memory-gate/mg-backup-20260110T031500Z
```

    PASS manifest: format 1, PostgreSQL 17.2, database memorygate, made 2026-01-10T03:15:00Z
    PASS file db.dump: 2381020 bytes, sha256 as in the manifest
    PASS file roles.sql: 2210 bytes, sha256 as in the manifest
    PASS server: throwaway PostgreSQL 17.2 from postgres:17-alpine, no network
    PASS roles: restored, 8 mg_* group and scope role(s), no passwords
    PASS restore: pg_restore finished without errors
    PASS notes_count: 412
    ...
    PASS notes_sha256: matches the manifest
    PASS proposals_sha256: matches the manifest
    PASS outcomes_sha256: matches the manifest
    PASS catalog_sha256: matches the manifest
    PASS privileges: nothing in schema mg is granted to PUBLIC
    PASS schema: 5 views, 24 functions, 11 triggers, all enabled
    restore test: 24 passed, 0 failed

It needs Docker and the backup folder, nothing else. Docker starts an image it already has without looking for a
newer one: keep the image at least as new as the server that made the backup (`docker pull postgres:<major>-alpine`).
A dump can hold something that only a later minor release understands; when the restore fails on an older
server, the failure line says so. It never connects to the live database: it unsets every
`PG*` variable, its only database is a container started with `--network none`, and that container, its volume
and the temporary files are removed on every way out, an interruption included.

**What a pass proves:** the two files are the ones the backup wrote; PostgreSQL of that version can restore
them from nothing; the restored database has the same number of notes, proposals, decisions and history rows,
the same notes (path and content hash), the same proposals (id, text, target, consumer), the same decisions,
the same views, functions and triggers in schema `mg`, every trigger enabled, and nothing granted to PUBLIC.

**What it does not prove** (B1 to B5 in the project's `docs/threat-model.md`):

- That the **vault folder** is backed up. It is not in this backup at all (see the table above).
- That the backup is recent, stored somewhere safe, or readable by whoever will need it. Check the date in the
  first line and where `OUT_DIR` lives.
- That the restored wall is complete in every detail: for that, restore for real and run
  `memory-gate-verify --strict` (login roles have no passwords until you set them).
- That a backup written by a compromised machine is honest: manifest and dump come from the same place.
- That passwords, the server's tokens and its configuration are saved: none of them is in the database.

## Scheduling

Back up daily, test the newest backup at least monthly and after every PostgreSQL upgrade. Examples (adapt the
paths; `mg-backup.env` holds the `PG*` settings as plain `NAME=value` lines and is mode 600):

```sh
# cron: every night at 03:15, and a restore test on the first of the month
15 3 * * *  set -a; . /etc/mg-backup.env; set +a; /opt/memory-gate/kit/backup/mg_backup.sh /var/backups/memory-gate --keep 14 --quiet
30 4 1 * *  /opt/memory-gate/kit/backup/mg_restore_test.sh "$(ls -d /var/backups/memory-gate/mg-backup-* | tail -n 1)" || echo "Memory Gate restore test FAILED"
```

```ini
# systemd: /etc/systemd/system/mg-backup.service (pair it with a mg-backup.timer, OnCalendar=*-*-* 03:15:00)
[Service]
Type=oneshot
EnvironmentFile=/etc/mg-backup.env
ExecStart=/opt/memory-gate/kit/backup/mg_backup.sh /var/backups/memory-gate --keep 14 --quiet
```

```sh
# launchd (macOS): one line that writes and loads a daily job at 03:15
/usr/libexec/PlistBuddy -c 'Add :Label string org.example.mg-backup' -c 'Add :ProgramArguments array' -c 'Add :ProgramArguments:0 string /bin/sh' -c 'Add :ProgramArguments:1 string -c' -c 'Add :ProgramArguments:2 string "set -a; . ~/.config/mg-backup.env; set +a; /opt/memory-gate/kit/backup/mg_backup.sh ~/Backups/memory-gate --keep 14 --quiet"' -c 'Add :StartCalendarInterval dict' -c 'Add :StartCalendarInterval:Hour integer 3' -c 'Add :StartCalendarInterval:Minute integer 15' ~/Library/LaunchAgents/org.example.mg-backup.plist && launchctl bootstrap gui/$(id -u) ~/Library/LaunchAgents/org.example.mg-backup.plist
```

A scheduled job that fails silently is the usual way backups die: make the job's failure reach you (cron mail,
`OnFailure=` in systemd, or a check that the newest folder is younger than two days).

## The demo

With the demo running (`docs/demo.md` in the repository, after `docker compose ... up -d`), back up its
database and prove the backup. The first command runs `mg_backup.sh` in a one-shot service of the `tools` profile,
with the client tools of the `postgres` image and the demo's own credentials; the second runs on your machine:

```sh
mkdir -p demo/backups
docker compose -f demo/docker-compose.yml --env-file demo/.env run --rm --user "$(id -u):$(id -g)" backup
kit/backup/mg_restore_test.sh "$(ls -d demo/backups/mg-backup-* | tail -n 1)"
rm -rf demo/backups        # it holds the demo notes of every scope
```

## Why shell

The work is running `pg_dump`, `pg_dumpall`, `psql` and `docker` in the right order and cleaning up after them,
which is what a shell is for, and a database host often has no Python 3.12. The cost is the manifest: it is
written one key per line so that `sed` can read it back, and the restore test refuses a manifest it cannot read
that way. Both scripts pass `shellcheck -s sh`. The SQL that computes the state is the same text in both
(`tests/kit/test_backup_restore.py` checks it).
