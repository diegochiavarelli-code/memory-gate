# Operations

What it takes to run Memory Gate for real: a checklist, what to schedule, what to watch, and what to do when
something goes wrong. Operations are manual in v0.1: there is no installer, no dashboard and no notification.

Values in `<angle brackets>` are yours to fill in. Role names such as `vault_owner` are examples.

## Production checklist

- [ ] PostgreSQL 16 or later, one Memory Gate database per cluster (roles are cluster-wide).
- [ ] A dedicated owner role with `CREATEROLE` that is **not** a superuser applies the schema.
- [ ] One LOGIN role per consumer, and one each for the sync, the approver and the writer. No shared roles, no
      superusers, no connection pooler that shares a login.
- [ ] No LOGIN role has a name that starts with `mg_`: the verifier treats every `mg_*` role as a group.
- [ ] One random bearer token per consumer, at least 32 characters.
- [ ] The server listens on `127.0.0.1` behind a reverse proxy that terminates TLS and limits request rate and
      body size.
- [ ] Each tool has its own environment file, mode 600, readable only by the user that runs it.
- [ ] The vault folder is a git work tree with a remote, writable by the writer's user only (and by the people
      who edit notes).
- [ ] An expected file for the verifier describes every consumer; `memory-gate-verify --strict` exits 0.
- [ ] Sync, writer, verifier, backup, restore test and linter are scheduled, and a failed job reaches a person.
- [ ] The database backup and the vault have separate backups, both stored like the vault itself.
- [ ] A person looks at `memory-gate-review list` regularly: nothing announces a new proposal.

## Installing

### Database

As a superuser, once:

```sql
CREATE ROLE vault_owner LOGIN CREATEROLE PASSWORD '<owner password>';
CREATE DATABASE memorygate OWNER vault_owner;
```

As the owner (`OWNER_DSN` is `postgresql://vault_owner:<owner password>@<host>:5432/memorygate`), from the
repository root:

```sh
psql "$OWNER_DSN" -v ON_ERROR_STOP=1 -f schema/001_core.sql -f schema/002_proposals.sql -f schema/003_outcomes.sql
```

Then the scopes and the login roles, still as the owner. `kit/MEMORY_POLICY.example.md` keeps this list as a
written policy:

```sql
SELECT mg.scope_add('finance', 'Reserved: money and contracts');

CREATE ROLE alice LOGIN PASSWORD '<password>' IN ROLE mg_reader, mg_proposer, mg_scope_public, mg_scope_finance;
CREATE ROLE bob   LOGIN PASSWORD '<password>' IN ROLE mg_reader, mg_proposer, mg_scope_public;
CREATE ROLE vault_sync     LOGIN PASSWORD '<password>' IN ROLE mg_sync;
CREATE ROLE vault_approver LOGIN PASSWORD '<password>' IN ROLE mg_approver;
CREATE ROLE vault_writer   LOGIN PASSWORD '<password>' IN ROLE mg_writer;

REVOKE ALL ON DATABASE memorygate FROM PUBLIC;
GRANT CONNECT ON DATABASE memorygate TO alice, bob, vault_sync, vault_approver, vault_writer;
```

A password typed in a `CREATE ROLE` statement can end up in the shell history and in the server log. Create the
role without one and set it with `\password <role>` in `psql` if that matters to you.

### Package

Python 3.12 or later. From a checkout:

```sh
uv sync --no-dev
.venv/bin/memory-gate-verify --help
```

The five commands are then in `.venv/bin/`: `memory-gate`, `memory-gate-sync`, `memory-gate-review`,
`memory-gate-writer` and `memory-gate-verify`. The examples below assume that folder is on the `PATH` of the user
that runs them. Other ways: `pip install .` into an environment of your own, or the `Dockerfile` (the default
target is the server; the `tools` target adds git for the writer).

### Tokens

One per consumer:

```sh
python3 -c "import secrets; print(secrets.token_urlsafe(32))"
```

Put the token and the consumer's DSN in the server's environment file (`.env.example` is the template), mode 600.
Give the token to the client over a channel you trust; it is the consumer's whole identity.

**Rotating a token**: replace `MG_CONSUMER_<NAME>_TOKEN`, restart the server, update the client. The old token
stops working at the restart. A consumer has exactly one token, so there is no overlap period.

**Rotating a database password**: `\password <role>` as the owner, update the DSN in the environment file of the
tool that uses it, restart the server if it is a consumer's.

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

Write the expected file ([verify.md](verify.md#the-expected-file)), then:

```sh
export MG_VERIFY_ADMIN_DSN="$OWNER_DSN"
export MG_VERIFY_EXPECTED=/etc/memory-gate/expected.toml
export MG_CONSUMER_ALICE_DSN="postgresql://alice:<password>@<host>:5432/memorygate"
export MG_CONSUMER_BOB_DSN="postgresql://bob:<password>@<host>:5432/memorygate"
memory-gate-verify --strict
```

## Scheduling

Sync, writer and verifier run once and exit. Example crontab; each `.env` file holds `NAME=value` lines and is
mode 600:

```sh
# m h dom mon dow   command
*/10 * * * *     set -a; . /etc/memory-gate/writer.env; set +a; memory-gate-writer
2-59/10 * * * *  set -a; . /etc/memory-gate/sync.env; set +a; memory-gate-sync
30 6 * * *       set -a; . /etc/memory-gate/verify.env; set +a; memory-gate-verify --strict || echo "Memory Gate verify FAILED"
0 7 * * 1        python3 /opt/memory-gate/kit/lint/vault_lint.py --vault /srv/vault --config /etc/memory-gate/lint.toml || echo "Memory Gate lint has findings"
```

| Job | How often | Why |
|---|---|---|
| `memory-gate-writer` | every few minutes | approved proposals reach the vault. Add `--require-base-hash` to fail additions to an existing note that do not name the version they were written against |
| `memory-gate-sync` | after the writer, and as often as people edit notes | the database copy follows the folder; a written block is readable after the next sync |
| `memory-gate-verify --strict` | daily, and after every change to roles or grants | drift is noticed |
| `kit/backup/mg_backup.sh` | daily | proposals and decisions exist only in the database |
| `kit/backup/mg_restore_test.sh` | monthly, and after every PostgreSQL upgrade | a backup that was never restored is a hope |
| `kit/lint/vault_lint.py` | weekly | the vault still follows its schema |
| apply `policy_rules.sql` | weekly | the path policy still equals the written one |

Backup scheduling, with systemd and launchd examples, is in
[`kit/backup/README.md`](../kit/backup/README.md#scheduling). The server needs no access to the vault folder; the
sync needs to read it; only the writer's user needs to write it.

## Upgrading

1. Back up the database and run the restore test.
2. Update the code (`git pull`, then `uv sync --no-dev`, or rebuild the image).
3. Re-apply the three schema files as the owner, with the same command as for installing. Each file runs in one
   transaction and can be re-applied: settings and data are kept, and the privileges of the `mg_*` groups are
   reset to the documented values. Memberships of your login roles are not touched.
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
| the queues | `memory-gate-review list` and `memory-gate-review unwritten` | proposals wait longer than you promised; an item stays `writing` or `failed` |
| the wall | exit code of `memory-gate-verify --strict` | not 0 |
| backups | age of the newest `mg-backup-*` folder; the monthly restore test | older than two days; a `FAIL` line |
| the vault | exit code of the linter | findings you cannot explain |

## Incidents

### A token leaked, or a consumer misbehaves

1. Take its token out of the server's environment (`MG_CONSUMER_<NAME>_TOKEN` and `_DSN`) and restart the server.
   The consumer is gone at once.
2. Make its DSN dead too, as the owner:

   ```sql
   ALTER ROLE alice NOLOGIN;
   ```

3. `memory-gate-review list`, and reject what it left in the queue. `memory-gate-review unwritten` shows what was
   approved and not yet written.
4. To bring it back: a new token and a new password (`ALTER ROLE alice LOGIN;` then `\password alice`), never the
   old ones.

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

1. Set the passwords of the login roles again (`\password <role>`): the backup holds none.
2. Apply the database-level privileges again; they are not in the dump:

   ```sql
   REVOKE ALL ON DATABASE memorygate FROM PUBLIC;
   GRANT CONNECT ON DATABASE memorygate TO alice, bob, vault_sync, vault_approver, vault_writer;
   ```

3. Run `memory-gate-sync` to bring the notes up to date from the vault folder.
4. Run `memory-gate-verify --strict`.
5. Put the tokens and DSNs back in the server's environment. They are not in the database and not in the backup.

If the vault folder was lost too, restore it from its own backup (a git remote, or a file backup) first. The
database backup does not replace it: it holds note text as of the last sync, without the files.
