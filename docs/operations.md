# Operations

What it takes to run Memory Gate for real: a checklist, what to schedule, what to watch, and what to do when
something goes wrong. Setting up is one command per step (`memory-gate-admin`); running is still manual in v0.1:
there is no dashboard, and Memory Gate sends no notification itself (a scheduled job can tell you that a proposal
waits, with a tool of your own).

Values in `<angle brackets>` are yours to fill in. Role names such as `vault_owner` are examples.

## Production checklist

- [ ] PostgreSQL 16 or later, one Memory Gate database per cluster (roles are cluster-wide).
- [ ] A dedicated owner role with `CREATEROLE` that is **not** a superuser owns the database and applies the
      schema (`memory-gate-admin` refuses a superuser unless told otherwise).
- [ ] One LOGIN role per consumer, and one each for the sync, the approver and the writer (and for the job that
      watches the approval queue, if it does not run as the approver). No shared roles, no superusers, no
      connection pooler that shares a login.
- [ ] No LOGIN role has a name that starts with `mg_`: the verifier treats every `mg_*` role as a group.
- [ ] One random bearer token per consumer, at least 32 characters.
- [ ] The server listens on `127.0.0.1` behind a reverse proxy that terminates TLS and limits request rate and
      body size.
- [ ] Each tool has its own environment file, mode 600, readable only by the user that runs it. The owner's DSN is
      in none of them.
- [ ] The vault folder is a git work tree with a remote, writable by the writer's user only (and by the people
      who edit notes).
- [ ] An expected file for the verifier describes every consumer; `memory-gate-verify --strict` exits 0.
- [ ] Sync, writer, verifier, backup, restore test and linter are scheduled, and a failed job reaches a person.
- [ ] The database backup and the vault have separate backups, both stored like the vault itself.
- [ ] `memory-gate-pending` is scheduled and its line reaches the approver, or a person looks at
      `memory-gate-review list` regularly: Memory Gate itself announces nothing.

## Installing

Two SQL statements need a superuser and stay manual. Everything after them is one `memory-gate-admin` command per
step. No step shows a password or a token: they are generated, written to an environment file of mode 600, and
appear nowhere else.

### Package

Python 3.12 or later. Each of these gives the seven commands: `memory-gate`, `memory-gate-admin`,
`memory-gate-sync`, `memory-gate-review`, `memory-gate-writer`, `memory-gate-verify` and `memory-gate-pending`.

| From | How |
|---|---|
| the repository, without a checkout | `uvx --from git+https://github.com/diegochiavarelli-code/memory-gate memory-gate-admin --help` runs one command; `uv tool install git+https://github.com/diegochiavarelli-code/memory-gate` installs all six |
| a checkout | `uv sync --no-dev`; the commands are then in `.venv/bin/` (the examples below assume that folder is on the `PATH`) |
| Docker | `docker build -t memory-gate .` builds the server image from the lock file; `--target tools` adds git for the writer. Both hold every command: `docker run --rm -e MG_OWNER_DSN memory-gate memory-gate-admin schema status`. A tagged release pushes `ghcr.io/diegochiavarelli-code/memory-gate:<version>` and `:<version>-tools`; none has been tagged yet |
| PyPI | `pip install memory-gate`, **once published on PyPI**: it is not there yet |

The schema files are inside the package, so `memory-gate-admin schema apply` needs no checkout.

### Database

As a superuser, once:

```sql
CREATE ROLE vault_owner LOGIN CREATEROLE;
CREATE DATABASE memorygate OWNER vault_owner;
```

Give the owner its password with `\password vault_owner` in `psql`: a password typed in a `CREATE ROLE`
statement can end up in the shell history and in the server log.

Everything else runs as that owner. Keep its DSN in a file of mode 600 that only you can read, and load it into
the shell for the session; it belongs in no tool's environment:

```sh
# /etc/memory-gate/owner.env holds one line:
# MG_OWNER_DSN=postgresql://vault_owner:<owner password>@<host>:5432/memorygate
set -a; . /etc/memory-gate/owner.env; set +a

memory-gate-admin schema apply
memory-gate-admin scope add finance --description "Reserved: money and contracts"
memory-gate-admin consumer add alice --scopes finance
memory-gate-admin consumer add bob
memory-gate-admin service add sync vault_sync
memory-gate-admin service add approver vault_approver
memory-gate-admin service add writer vault_writer
memory-gate-admin service add notifier vault_notifier   # optional: the job that watches the approval queue
```

| Command | What it does |
|---|---|
| `memory-gate-admin schema apply` | applies every packaged schema file in order. Safe to repeat. On the first installation it also closes the database to PUBLIC (`REVOKE ALL ON DATABASE ... FROM PUBLIC`), so that only roles let in by name can connect; `--keep-public` leaves that out, for a database other applications share. Later runs never touch the privileges of the database |
| `memory-gate-admin schema status` | says whether schema `mg` is installed, who owns it and whether PUBLIC may connect; exit code 1 when it is not installed. Like `schema apply`, it adds a line when the database lower-cases ASCII letters only (a `C` locale): policy rules then match other letters case-sensitively ([D9](threat-model.md#known-limitations)) |
| `memory-gate-admin scope add NAME` | registers a scope and its marker role `mg_scope_NAME`; `memory-gate-admin scope list` shows the scopes with the number of notes in each |
| `memory-gate-admin consumer add NAME` | creates the consumer's LOGIN role, in `mg_reader`, `mg_proposer` and the scope `public`, plus the scopes of `--scopes a,b` (they must be registered). `--read-only` leaves out `mg_proposer`, `--no-public` the scope `public`. Writes its token and DSN to a file |
| `memory-gate-admin service add KIND NAME` | the same for a tool: `KIND` is `sync`, `approver` or `writer`, and the role is a member of that one group. Writes its DSN to a file |
| `memory-gate-admin consumer list`, `memory-gate-admin service list` | the roles and the `mg_*` roles they hold (names only). Scopes are listed as the read wall counts them: a scope or a group held through a membership that carries neither `INHERIT` nor `SET` is shown too, marked `(not inherited)`. Roles are cluster-wide: the column `connects` says whether a role may connect to this database |

`NAME` is a lower-case letter followed by lower-case letters, digits or `_`, and does not start with `mg_` or
`pg_`. For a consumer it is also the `<NAME>` of its variables and its name in the verifier's expected file.

`MG_OWNER_DSN` must not log in as a superuser: a superuser passes every privilege check in the cluster, so a file
that holds its DSN is worth the whole server, and no check of the wall applies to what it owns. For a test server
or the demo, `--allow-superuser` goes on anyway.

### Environment files

`add` writes one file per role, in the current folder unless `--env-file PATH` says otherwise. The file is created
with mode 600 and is never overwritten: if it exists, the command stops before changing anything. Run the command
in a folder that is not a git work tree and that no assistant reads. The kit's guard for coding agents
([`kit/hooks/`](../kit/hooks/README.md)) treats files named `*.env` as secrets by default, like `.env` and `.env.*`.

| Command | Default file | Variables | Where the lines go |
|---|---|---|---|
| `consumer add alice` | `mg-consumer-alice.env` | `MG_CONSUMER_ALICE_TOKEN`, `MG_CONSUMER_ALICE_DSN` | the server's environment file; the token also to alice's client |
| `service add sync vault_sync` | `mg-sync-vault_sync.env` | `MG_SYNC_DSN` | the sync's environment file, next to `MG_VAULT_DIR` and `MG_SCOPES_FILE` |
| `service add approver vault_approver` | `mg-approver-vault_approver.env` | `MG_APPROVER_DSN` | the environment of the person who approves |
| `service add writer vault_writer` | `mg-writer-vault_writer.env` | `MG_WRITER_DSN` | the writer's environment file, next to `MG_VAULT_DIR` |

The lines are plain `NAME=value`, read the same way by a shell (`set -a; . file; set +a`), by Docker
(`--env-file`) and by systemd (`EnvironmentFile=`). The server reads all its consumers from one environment, so
put their files together, without widening the mode:

```sh
( umask 077; cat mg-consumer-alice.env mg-consumer-bob.env > /etc/memory-gate/server.env )
```

Then remove the single files, or keep them where only you can read them. Give each token to its client over a
channel you trust; it is the consumer's whole identity. `.env.example` lists the other settings of each tool.

In Docker the command runs as uid 10001 and writes inside the container: mount a folder that user can write, and
name the file there with `--env-file`.

The DSN in a file takes host, port and database from `MG_OWNER_DSN` (and its `sslmode`, when it names one). When
the role will connect from another machine than the one you are on, say so: `--host db.internal --port 5432`.

The password never reaches the database in clear: the command computes the SCRAM-SHA-256 verifier itself and sends
only that, so the statement in the server log holds no password. If the client library cannot compute it, the
command stops; it does not fall back to sending the password.

Each command changes the database in one transaction, and writes the file after the commit. If the file cannot be
written at that point (a full disk), the role exists and nobody knows its password: the command says so, exits 3,
and `rotate` (below) sets a new one. Exit codes: 0 done; 1 the database refused or failed and nothing was changed;
2 refused before anything was attempted; 3 the role was changed but the file was not written.

### Rotating, disabling, removing

```sh
memory-gate-admin consumer rotate alice --env-file /etc/memory-gate/alice-new.env
memory-gate-admin service rotate vault_writer --env-file /etc/memory-gate/writer-new.env
memory-gate-admin consumer disable alice
memory-gate-admin service disable vault_writer
```

- `memory-gate-admin consumer rotate NAME` sets a new password and makes a new token, in a new file. The old
  password stops working at once. The old token works until the server is restarted with the two new lines: a
  consumer has exactly one token, so there is no overlap period. `memory-gate-admin service rotate NAME` sets a
  new password for a tool.
- To change only a token, replace `MG_CONSUMER_<NAME>_TOKEN` in the server's environment file with a new random
  value (`python3 -c "import secrets; print(secrets.token_urlsafe(32))"`) and restart the server. To change only
  a password, `\password <role>` in `psql` as the owner, then update the DSN where it is used.
- `disable` is `ALTER ROLE ... NOLOGIN`: new connections are refused, the role and its memberships stay. The
  server opens a connection per call, so a disabled consumer is out at its next call. `rotate --enable` lets the
  role in again, with a new password.
- Removing a role stays manual, on purpose: it cannot be undone. As the owner:

  ```sql
  REVOKE ALL ON DATABASE memorygate FROM alice;
  DROP ROLE alice;
  ```

  The proposals a consumer made keep its name. Do not give that name to another consumer later: `my_proposals`
  goes by the name, and the new role would see them as its own.

`rotate` and `disable` touch only roles that hold a Memory Gate group, never the owner or a superuser.

### Path policy

```sh
memory-gate-admin policy set Finance/ forbidden
memory-gate-admin policy set Journal/assistant-log/ auto_approve
memory-gate-admin policy unset Journal/assistant-log/
memory-gate-admin policy list
```

The longest matching prefix wins; a path that matches none needs approval. A rule applies to proposals made after
it is set. A prefix ends with `/` (a folder and everything below it) or with `.md` (that one note); anything
else is refused, and so is a second rule for the same folder or note in another spelling (letter case, Unicode
form). `auto_approve` writes without a person, only for a consumer that reads nothing but `public` and is no
more than a consumer, and not when the folder of the target holds a note the database keeps in another scope
(those proposals still wait; the question is asked again when the writer claims the item, and an item whose
folder got such a note in the meantime fails with `policy_recheck` and waits for `requeue`). List every
`auto_approve` prefix under the top-level `auto_approve` key of the verifier's expected file: a rule it does not
list fails the verifier. It prints a warning: use it only for folders whose notes are all `public`
([D1, D14](threat-model.md#known-limitations)). `policy unset` takes the prefix exactly as it is stored, also
a rule stored by an older version in a shape that is refused today (`policy list` shows control characters as
escapes: type the characters themselves). If you keep the policy as a file
([`kit/policy_rules.example.sql`](../kit/policy_rules.example.sql) makes the table equal to the file), change the
file too, or the next scheduled run undoes the command.

### What the commands do

The same steps by hand, for reading the command's work or for doing without it. `psql` needs a checkout for the
schema files:

```sql
-- schema apply: psql "$MG_OWNER_DSN" -v ON_ERROR_STOP=1 -f schema/001_core.sql -f schema/002_proposals.sql
--               -f schema/003_outcomes.sql -f schema/004_pending.sql (every numbered file, in order), and on
--               the first installation:
REVOKE ALL ON DATABASE memorygate FROM PUBLIC;

-- scope add finance --description "Reserved: money and contracts"
SELECT mg.scope_add('finance', 'Reserved: money and contracts');

-- consumer add alice --scopes finance
CREATE ROLE alice LOGIN INHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
GRANT mg_reader, mg_proposer, mg_scope_public, mg_scope_finance TO alice;
ALTER ROLE alice PASSWORD 'SCRAM-SHA-256$...';  -- the verifier; by hand, \password alice does the same
GRANT CONNECT ON DATABASE memorygate TO alice;

-- service add sync vault_sync (approver: mg_approver, writer: mg_writer)
CREATE ROLE vault_sync LOGIN INHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
GRANT mg_sync TO vault_sync;
ALTER ROLE vault_sync PASSWORD 'SCRAM-SHA-256$...';
GRANT CONNECT ON DATABASE memorygate TO vault_sync;

-- consumer disable alice
ALTER ROLE alice NOLOGIN;

-- policy set Finance/ forbidden
INSERT INTO mg.policy_rules (path_prefix, category) VALUES ('Finance/', 'forbidden')
ON CONFLICT (path_prefix) DO UPDATE SET category = EXCLUDED.category;
```

`kit/MEMORY_POLICY.example.md` keeps the list of consumers and scopes as a written policy.

On PostgreSQL 16 `CREATEROLE` alone does not let a role grant or change another: the owner needs `ADMIN OPTION`
on it, which it has on every role it created. On a database set up by hand, or by a superuser, the command stops
and prints the one statement a superuser must run (`GRANT <role> TO <owner> WITH ADMIN OPTION, INHERIT FALSE, SET
FALSE`).

The role for the job that tells the approver that proposals wait is optional; see
[Being told that a proposal waits](#being-told-that-a-proposal-waits).

### Reverse proxy

The server speaks plain HTTP and has no rate limit and no body limit of its own. Put a proxy in front that:

- terminates TLS and forwards only `/mcp` (and `/health` if you monitor through it);
- limits the request rate per client address, which also throttles token guessing;
- limits the request body (a proposal is at most 20,000 characters; 256 kB is generous);
- does not log the `Authorization` header and does not cache.

A minimal nginx site, as an example (the file goes where your nginx includes sites inside `http {}`):

```nginx
limit_req_zone $binary_remote_addr zone=memorygate:10m rate=5r/s;

server {
    listen 443 ssl;
    server_name memory.example.com;
    ssl_certificate     /etc/ssl/memory.example.com/fullchain.pem;
    ssl_certificate_key /etc/ssl/memory.example.com/privkey.pem;

    client_max_body_size 256k;

    location = /mcp {
        limit_req zone=memorygate burst=20 nodelay;
        proxy_pass http://127.0.0.1:8000;
        proxy_http_version 1.1;
        proxy_set_header Host $host;
        proxy_read_timeout 60s;
    }
    location = /health {
        proxy_pass http://127.0.0.1:8000;
    }
    location / {
        return 404;
    }
}
```

Keep `MG_HOST` at `127.0.0.1` (or a private address only the proxy reaches). Clients that connect from a vendor's
cloud need the proxy on the public internet; see [connecting-clients.md](connecting-clients.md).

### Verify before the first client connects

Each `add` prints the lines that describe the new role in the verifier's expected file
([verify.md](verify.md#the-expected-file)). Collect them in one file, then:

```sh
set -a; . /etc/memory-gate/server.env; set +a
export MG_VERIFY_ADMIN_DSN="$MG_OWNER_DSN"
export MG_VERIFY_EXPECTED=/etc/memory-gate/expected.toml
memory-gate-verify --strict
```

The verifier reads `MG_CONSUMER_ALICE_DSN` and the like from the server's file and probes as each consumer.

## Scheduling

Sync, writer, verifier and the pending check run once and exit. Example crontab; each `.env` file holds
`NAME=value` lines and is mode 600:

```sh
# m h dom mon dow   command
*/10 * * * *     set -a; . /etc/memory-gate/writer.env; set +a; memory-gate-writer --git
2-59/10 * * * *  set -a; . /etc/memory-gate/sync.env; set +a; memory-gate-sync
30 6 * * *       set -a; . /etc/memory-gate/verify.env; set +a; memory-gate-verify --strict || echo "Memory Gate verify FAILED"
0 7 * * 1        python3 /opt/memory-gate/kit/lint/vault_lint.py --vault /srv/vault --config /etc/memory-gate/lint.toml || echo "Memory Gate lint has findings"
*/15 8-19 * * 1-5  /usr/local/bin/mg-pending-notify
```

| Job | How often | Why |
|---|---|---|
| `memory-gate-writer` | every few minutes | approved proposals reach the vault. Pass `--git` for a vault under git (the checklist above asks for one): a run that cannot use git is then refused with exit code 2, instead of depending on a detection. Without the option the writer asks git, and refuses to run when the vault has a `.git` entry and git cannot answer; `--no-git` says that no commits are wanted. Add `--require-base-hash` to fail additions to an existing note that do not name the version they were written against |
| `memory-gate-sync` | after the writer, and as often as people edit notes | the database copy follows the folder; a written block is readable after the next sync |
| `memory-gate-verify --strict` | daily, and after every change to roles or grants | drift is noticed |
| `memory-gate-pending`, in a script that delivers its line ([below](#being-told-that-a-proposal-waits)) | every few minutes, in the hours when someone can answer | a waiting proposal reaches the approver. It keeps no state: the job says so again on every run until the queue is empty |
| `kit/backup/mg_backup.sh` | daily | proposals and decisions exist only in the database |
| `kit/backup/mg_restore_test.sh` | monthly, and after every PostgreSQL upgrade | a backup that was never restored is a hope |
| `kit/lint/vault_lint.py` | weekly | the vault still follows its schema |
| apply `policy_rules.sql` | weekly | the path policy still equals the written one |

Backup scheduling, with systemd and launchd examples, is in
[`kit/backup/README.md`](../kit/backup/README.md#scheduling). The server needs no access to the vault folder; the
sync needs to read it; only the writer's user needs to write it.

### Being told that a proposal waits

`memory-gate-pending` ([reference](review-and-writer.md#knowing-that-something-waits)) prints one line and exits
10 when proposals wait, 0 when none does. It sends nothing: a job runs it and hands the line to a tool you
already have.

**The role.** As the owner, give the job a login that can count the queue and do nothing else:
`memory-gate-admin service add notifier vault_notifier` creates it and writes `MG_PENDING_DSN` to a file of mode
600. By hand:

```sql
CREATE ROLE vault_notifier LOGIN PASSWORD '<password>' IN ROLE mg_notifier;
GRANT CONNECT ON DATABASE memorygate TO vault_notifier;
```

Name it in the expected file (`notifier = "vault_notifier"` under `[roles]`) and run `memory-gate-verify
--strict`. Its DSN goes in `/etc/memory-gate/pending.env`, mode 600, as `MG_PENDING_DSN=postgresql://...`. The
approver's own DSN works there too, without a new role, when the job runs where the approver's environment file
already is. A job on another machine, or one that talks to a third party, should not carry a login that can
approve.

**The job.** A script, so that the crontab line holds no address and no secret:

```sh
#!/bin/sh
# /usr/local/bin/mg-pending-notify: silent unless proposals wait or the check itself fails.
set -a; . /etc/memory-gate/pending.env; set +a
line=$(memory-gate-pending --older-than 10)
status=$?
[ "$status" -eq 0 ] && exit 0
[ "$status" -eq 10 ] || line="Memory Gate: the pending check failed (exit $status)"
# ... then one of the three recipes below, which reads "$line"
```

`--older-than 10` leaves alone what was filed in the last ten minutes, for an approver who is already at the
terminal. The job repeats its line on every run while something waits. To be told only when the line changes (a
proposal arrived or was decided), put this before the recipe, with a path the job's user can write:

```sh
last=/var/lib/memory-gate/pending.last
[ "$line" = "$(cat "$last" 2>/dev/null)" ] && exit 0
printf '%s\n' "$line" > "$last"
```

**Recipe 1, mail**, with any `mail` command that reads the text on standard input:

```sh
printf '%s\n' "$line" | mail -s "Memory Gate: proposals wait" approver@example.com
```

**Recipe 2, a chat webhook.** The address of an incoming webhook is a secret: whoever has it can post. Keep it in
a file that only the job's user can read, in curl's own configuration format, so that it is on no command line
(the process list shows those) and in no crontab (cron logs each line it runs). `/etc/memory-gate/webhook.curl`,
mode 600, holds one line:

```
url = "https://chat.example.com/hooks/<the secret part>"
```

```sh
printf '%s' "$line" \
  | python3 -c 'import json, sys; print(json.dumps({"text": sys.stdin.read()}))' \
  | curl --silent --fail --max-time 20 --config /etc/memory-gate/webhook.curl \
      --header 'Content-Type: application/json' --data-binary @- >/dev/null 2>&1 \
  || echo "Memory Gate: the chat notification failed" >&2
```

curl's answer and its error messages are thrown away, because an error message can quote the address; the job
reports only that the delivery failed. `{"text": ...}` is the body most chat webhooks take: adjust it to yours.

**Recipe 3, a desktop notification**, for a job that runs in the approver's own session (a systemd user timer on
Linux, a launchd agent on macOS; a system crontab has no desktop to talk to). No address is involved:

```sh
notify-send "Memory Gate" "$line"
osascript -e 'on run argv' -e 'display notification (item 1 of argv) with title "Memory Gate"' -e 'end run' "$line"
```

The first line is for Linux, the second for macOS. In all three the DSN stays in the environment file and never
on a command line. What leaves the machine is the line: role names of consumers, counts and a time, never the
text or the target of a proposal, which the job's role cannot read.

## Upgrading

1. Back up the database and run the restore test.
2. Update the code (`git pull`, then `uv sync --no-dev`; or rebuild the image; or upgrade the installed package).
3. Re-apply the schema as the owner: `memory-gate-admin schema apply`. It takes every schema file of the new
   version, in order. Each file runs in one transaction and can be re-applied: settings and data are kept, and
   the privileges of the `mg_*` groups are reset to the documented values. Memberships of your login roles and
   the privileges of the database are not touched. A database that lacks a schema file of the new version fails
   the verifier (`mg_notifier` and its grants, for example, are part of the matrix).
4. Restart the server.
5. Run `memory-gate-verify --strict`.

A grant added by hand to an `mg_*` group does not survive step 3. That is intended.

## What to monitor

| Signal | Where | Act when |
|---|---|---|
| the server answers | `GET /health` (says only that the process runs, not that the database is reachable) | it does not |
| failed calls | server log: `outcome=error:busy`, `error:unavailable`, `error:timeout`, `error:internal` | they repeat |
| a misconfigured consumer | server log: `error:privileged_role`, `error:not_permitted` | at once |
| rejected tokens | server log: `access denied: missing or invalid bearer token`; the proxy's 401 and 429 counts | they come in bursts |
| the sync | its exit code (1 is incomplete, 2 is refused) and `walk_errors`, `skipped_*` in its summary | exit code not 0, or the last good run is old |
| the writer | its exit code and `failed=`, `errors=` in its summary | exit code 1, or failures |
| the queues | `memory-gate-review list` and `memory-gate-review unwritten`; exit code 10 of `memory-gate-pending --older-than <minutes>` for the first | proposals wait longer than you promised; an item stays `writing` or `failed` |
| the wall | exit code of `memory-gate-verify --strict` | not 0 |
| backups | age of the newest `mg-backup-*` folder; the monthly restore test | older than two days; a `FAIL` line |
| the vault | exit code of the linter | findings you cannot explain |

## Incidents

### A token leaked, or a consumer misbehaves

1. Take its token out of the server's environment (`MG_CONSUMER_<NAME>_TOKEN` and `_DSN`) and restart the server.
   The consumer is gone at once.
2. Make its DSN dead too, as the owner (`ALTER ROLE alice NOLOGIN`):

   ```sh
   memory-gate-admin consumer disable alice
   ```

3. `memory-gate-review list`, and reject what it left in the queue. `memory-gate-review unwritten` shows what was
   approved and not yet written.
4. To bring it back: a new token and a new password, never the old ones.
   `memory-gate-admin consumer rotate alice --enable` makes both, in a new environment file.

What the consumer already read is not unread. Assume it is in that client's history.

### A consumer must lose a scope

```sql
REVOKE mg_scope_finance FROM alice;
```

It takes effect on the consumer's next call. Then update the written policy and the expected file, and run
`memory-gate-verify --strict`.

### An approved text should not have been approved

Not written yet (`memory-gate-review unwritten` shows it `queued` or `failed`):

```sh
memory-gate-review reject <id> --revision <revision>
```

Already written: the proposal and its history stay as they are, on purpose. A person removes the text from the
vault. With git, every write is one commit, and the commit id is the proposal's `written_ref`. Find it by the
commit message, revert it, and sync:

```sh
git -C <vault> log --format='%H %s' --grep='^memory-gate: proposal <id> from '
git -C <vault> revert --no-edit <commit id>
memory-gate-sync
```

If later blocks were appended to the same note, `git revert` stops with a conflict. Run
`git -C <vault> revert --abort`, delete the block by hand, both marker lines included, and commit the note (the
writer refuses a note with uncommitted changes). Without git, delete the block by hand, then run the sync.

### The writer stopped in the middle

`memory-gate-review unwritten` shows the item as `writing`. Run the writer again: it resumes its own unfinished
claims first, and if the block is already in the note it only records it. If that writer will not come back, wait
until the claim is older than `claim_timeout_minutes` (default 15), then:

```sh
memory-gate-review release <id> --revision <revision>
memory-gate-review requeue <id> --revision <revision>
```

### A write failed

`memory-gate-review unwritten` gives the reason ([list](review-and-writer.md#failure-reasons)). Fix the cause
(commit the note, resolve the path), then `requeue`; or `reject`. A `stale_base` proposal was written against an
older version of the note: reject it and let the assistant propose again.

### A credential was found in a note

Rotate the credential first, remove it from the note second. A note may say where a credential lives, never what
it is.

## Restoring from a backup

A backup folder holds `db.dump` (`pg_dump --format=custom`), `roles.sql` (roles and memberships, without
passwords) and a manifest. Prefer the newest backup that passed `mg_restore_test.sh`.

As a superuser of the new cluster (`<backup>` is the `mg-backup-<time>` folder):

```sh
psql -X -d postgres -f <backup>/roles.sql
createdb -O vault_owner memorygate
pg_restore --exit-on-error -d memorygate <backup>/db.dump
```

`roles.sql` reports an error for every role that already exists (the superuser itself, at least); that is
expected. Then:

1. Set the passwords of the login roles again: the backup holds none. `memory-gate-admin consumer rotate <name>`
   and `memory-gate-admin service rotate <name>` make new ones, in new environment files; `\password <role>` in
   `psql` sets one by hand.
2. Apply the database-level privileges again; they are not in the dump:

   ```sql
   REVOKE ALL ON DATABASE memorygate FROM PUBLIC;
   GRANT CONNECT ON DATABASE memorygate TO alice, bob, vault_sync, vault_approver, vault_writer;
   ```

   Add `vault_notifier` to the list if you have one.

3. Run `memory-gate-sync` to bring the notes up to date from the vault folder.
4. Run `memory-gate-verify --strict`.
5. Put the tokens and DSNs back in the server's environment. They are not in the database and not in the backup.

If the vault folder was lost too, restore it from its own backup (a git remote, or a file backup) first. The
database backup does not replace it: it holds note text as of the last sync, without the files.
