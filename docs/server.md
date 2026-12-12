# The server

`memory-gate` is an MCP server over HTTP (streamable HTTP, stateless, JSON responses). It offers five tools:
three read notes, one submits a proposal, one lists the caller's proposals. It never writes a note.

Each consumer (an AI assistant or client) gets its own bearer token and its own Postgres LOGIN role. The server
connects as that role for every call of that consumer, so the database itself decides what the consumer may read
(its `mg_scope_*` memberships) and whether it may propose (`mg_proposer`).

The same server can also run as a local process for one consumer, speaking MCP over standard input and output
(`memory-gate --stdio`). That mode has no token and a different trust model: read
[Local stdio mode](#local-stdio-mode) before using it.

## Configuration

Environment variables, read once at startup. `.env.example` lists them all.

| Variable | Meaning | Default |
|---|---|---|
| `MG_CONSUMER_<NAME>_TOKEN` | bearer token of consumer NAME (upper-case letters, digits, `_`); at least 32 characters, no surrounding spaces, unique | required (not used in stdio mode) |
| `MG_CONSUMER_<NAME>_DSN` | Postgres DSN of NAME's own LOGIN role; must name the user; one role per consumer | required |
| `MG_STDIO_CONSUMER` | with `--stdio` only: the consumer the process serves, when `--consumer` is not given | none |
| `MG_SERVER_NAME` | name shown to MCP clients (at most 100 characters) | `memory-gate` |
| `MG_INSTRUCTIONS_FILE` | UTF-8 file with the instructions shown to clients (at most 16,384 bytes, not empty) | a short neutral text |
| `MG_MAX_CONCURRENT_DB` | simultaneous database connections, all consumers together (1 to 64) | `4` |
| `MG_STATEMENT_TIMEOUT_MS` | per-statement timeout in milliseconds (100 to 120000) | `5000` |
| `MG_DB_WAIT_SECONDS` | how long a call waits for a free connection before failing with "busy" (1 to 300) | `10` |
| `MG_LOG_LEVEL` | `DEBUG`, `INFO`, `WARNING`, `ERROR` or `CRITICAL` | `INFO` |
| `MG_HOST` | listen address | `127.0.0.1` (the Docker image sets `0.0.0.0`) |
| `PORT` | listen port | `8000` |

The consumer's name in logs, in proposals shown to the approver and in the expected file of the verifier is NAME
in lower case.

The server refuses to start:

- without at least one complete consumer (token and DSN);
- with a token shorter than 32 characters or with surrounding spaces;
- with two consumers sharing a token, or sharing a database role (same host, port, database and user);
- with a DSN that is not a valid connection string or does not name its user;
- with any other `MG_CONSUMER_*` variable (a typo must not leave a consumer half-configured);
- with a setting outside its range.

Messages name the variable, never its value. The server also refuses every call of a consumer whose DSN logs in as
more than a consumer. The check runs on every connection, so a role changed while the server runs is refused at
its next call. The question is what the role can do, not what it is called. Take the role and every role it is a
member of, directly or through other roles, also when the membership was granted `WITH INHERIT FALSE` or
`SET FALSE`. The consumer is refused when any of them:

- is a superuser (a member of every role, so it would read every scope), or has `BYPASSRLS`, `CREATEROLE`,
  `REPLICATION` or `CREATEDB`;
- is a predefined role of PostgreSQL (`pg_read_all_data`, `pg_read_server_files`, `pg_monitor` and every other
  `pg_*` role; the owner of the database is a member of `pg_database_owner`);
- is the group of a tool: `mg_sync`, `mg_approver`, `mg_writer`, `mg_notifier`;
- owns schema `mg`;
- holds a membership `WITH ADMIN OPTION`, in whatever role: it can make other roles members of that role, which
  on the marker role of a scope is deciding who reads the scope. A consumer is a member, never the one who hands
  memberships out;
- holds in schema `mg` anything more than a consumer's privileges, which are a list written in the code, not read
  from the database: `SELECT` on `mg.readable_notes`, and `EXECUTE` on `mg.can_read`, `mg.search`,
  `mg.search_config`, `mg.propose` and `mg.my_proposals`. Any other privilege on a table, a view, a sequence or a
  function, the right to create objects in the schema, one of the listed privileges held with the grant option,
  and the ownership of a table, a view, a sequence or a function of the schema are all more. A grant to `PUBLIC` counts, and so does a grant to
  `mg_reader` or `mg_proposer` themselves: one `GRANT ... TO PUBLIC` in schema `mg`, a function created there and
  left with its default privileges, or a shortcut such as `GRANT SELECT ON mg.notes TO mg_reader`, stops every
  consumer until it is revoked.

A role that may set `session_replication_role` (`GRANT SET ON PARAMETER`) is refused too: it could switch off
every trigger of its session. So is a connection in which `session_replication_role` is not `origin` when the
server opens it, whoever set it (`ALTER ROLE ... SET`, `ALTER DATABASE ... SET`, an option in the DSN): in such a
session the triggers of schema `mg` do not fire, the one that counts the daily cap included. The client gets one
fixed message; the log names the consumer and the reason. `mg.public_only` asks the same question about the role
in the database before the policy approves a proposal by itself (not the one about the session, which only the
server can ask).

Session options in a DSN (`options=...`) are kept; the server's own (`statement_timeout`, and read-only
transactions for the read tools, and `search_path=pg_catalog`: the server's queries name their schema, and a
role cannot put functions of its own in front of the ones the role check uses) come last, so they win. Every
call runs in a read committed transaction,
whatever default the role or the DSN carries: `mg.propose` refuses any other level, and a transaction that has
been open for more than a minute, because the daily cap is counted correctly only in a fresh read committed
transaction.

The command takes two options, both for [Local stdio mode](#local-stdio-mode): `--stdio` and `--consumer NAME`.
Without `--stdio` the server runs over HTTP as described here, `--consumer` is an error, and `MG_STDIO_CONSUMER`
has no effect.

## Starting it

Example with two consumers (placeholders):

```sh
export MG_CONSUMER_ALICE_TOKEN="<random token, 32+ characters>"
export MG_CONSUMER_ALICE_DSN="postgresql://<alice role>:<password>@<host>:5432/<database>"
export MG_CONSUMER_BOB_TOKEN="<another random token>"
export MG_CONSUMER_BOB_DSN="postgresql://<bob role>:<password>@<host>:5432/<database>"
uv run memory-gate
```

`memory-gate-admin consumer add <name>` creates a consumer's role and writes these two lines, with a random
token and password, to a file of mode 600 ([operations.md](operations.md#installing)). By hand, a token can be
made with `python3 -c "import secrets; print(secrets.token_urlsafe(32))"`.

The `Dockerfile` builds an image that runs the same command as a non-root user (uid 10001) with a health check on
`/health`, with every dependency installed from `uv.lock`. Its `tools` target adds git, for the writer.

## HTTP interface

| Request | Answer |
|---|---|
| `POST /mcp` with `Authorization: Bearer <token>` | the MCP endpoint (JSON-RPC, one JSON response per request) |
| any other method (`GET`, `DELETE` ...) with a valid token | `405` with `Allow: POST`. The server is stateless and answers in JSON, so it has no event stream to open and no session to delete |
| `GET /health` or `HEAD /health`, no token | `200` with `{"status": "ok", "version": "<version>"}` and nothing else |
| any other method on `/health` | `405` |
| anything else without a valid token | `401` with `{"error": "unauthorized"}` and `WWW-Authenticate: Bearer realm="memory-gate"` |

A missing token and a wrong token get the same answer, which does not say which consumers exist. Tokens are
compared as SHA-256 digests in constant time against every configured token. WebSocket connections are refused.

The server is stateless: there is no session to open, a tool can be called without an `initialize` first, and
every request is authenticated on its own. Requests are JSON (`Content-Type: application/json`); MCP clients also
send `Accept: application/json, text/event-stream`. To see the tools with `curl`:

```sh
curl -sS http://127.0.0.1:8000/mcp \
  -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" \
  -H "Accept: application/json, text/event-stream" \
  -d '{"jsonrpc": "2.0", "id": 1, "method": "tools/list"}'
```

How to configure MCP clients is in [connecting-clients.md](connecting-clients.md).

## Local stdio mode

Many MCP clients (desktop applications, editors, command-line agents) start a server as a child process and talk
to it over its standard input and output. For them:

```sh
export MG_CONSUMER_ALICE_DSN="postgresql://<alice role>:<password>@<host>:5432/<database>"
uv run memory-gate --stdio --consumer alice
```

In practice the client runs that command itself, with the variable set in its own configuration
([connecting-clients.md](connecting-clients.md#local-stdio-configurations)).

The process serves **one** consumer, opens no port and uses no token.

- **Which consumer.** `--consumer NAME`, or the variable `MG_STDIO_CONSUMER`. Letter case does not matter. If both
  are given they must name the same consumer. Without either, the process does not start.
- **What it needs.** `MG_CONSUMER_<NAME>_DSN` of that consumer, checked as in HTTP mode. A
  `MG_CONSUMER_<NAME>_TOKEN`, if set and not empty, is checked as in HTTP mode and then dropped: nothing compares
  tokens in this mode.
- **Other consumers in the environment are ignored.** Their variables are not checked and not loaded, so the
  process holds no DSN but its own consumer's. Each one gets a line in the log:
  `stdio mode serves consumer=alice only: consumer=bob is set in the environment and ignored`. A `MG_CONSUMER_*`
  variable that is neither a token nor a DSN still stops the start.
- **The consumer cannot change.** It is fixed when the process starts. Nothing a client sends takes part in it:
  no tool has an argument for it, and request metadata is not read. The database records the role the process
  logged in as, as in HTTP mode.
- **The same checks as over HTTP.** A role that is more than a consumer is refused, every statement has the timeout, the read tools
  run in read-only transactions, proposals go through the same validation, and the tools, their answers, the
  [error messages](#errors) and the [log line per call](#logging) are the same. `MG_HOST` and `PORT` are checked
  but not used.
- **Standard output carries the protocol and nothing else**: one JSON-RPC message per line. The log goes to
  standard error. So do the message of a refused start (non-zero exit status, nothing on standard output) and
  anything a library or a child process would print: from its first instruction the process points its own
  standard output at standard error and keeps the protocol on a private descriptor. It refuses to start when
  standard input, output or error is closed.
- **The session.** Unlike HTTP, the client starts with `initialize`. The process ends, with status 0, when the
  client closes its standard input; a request still in progress at that moment may go unanswered. The database
  is not contacted before the first tool call: if it is down the process still starts, and each call answers
  `database unavailable, retry later`.

The two modes cannot be combined in one process: a stdio configuration (one consumer, no token) is refused by the
HTTP application, and the HTTP middleware refuses a consumer without a token.

### What changes in the trust model

Over HTTP a client holds a bearer token. The database credential stays with the server, and the five tools are
the only way from the client to the database.

**In stdio mode the DSN of the consumer's database role sits in the client's configuration, on the user's
machine. Whoever controls that client can connect to the database directly as that role, without the server:**
the user, the client program and its extensions, and anything else that can read the client's configuration
file or the environment of its processes.

What still holds, because the database enforces it (the database is the wall):

- **Scopes.** That role reads `mg.readable_notes` and nothing else of the notes: only the scopes it is a member
  of, and a hidden note still looks like a missing one.
- **Proposals only.** It can call `mg.propose()` if it is a proposer, and it cannot approve, claim or write. The
  proposal is recorded under the role that logged in. The shape rules of the table, the path policy and the
  daily cap apply. It sees its own proposals only, without their text.
- **The writer.** It still refuses a text with its marker or its block heading, a hidden path segment, and a
  target that is not a `.md` file.

What a direct connection skips, because only the server does it:

- **The credential filter, above all.** `mg.propose()` does not look for secrets. A proposal with a key or a
  password in it reaches the approval queue, and the person who approves is the only control left (S5).
- **The early refusal of the marker and the heading, of hidden segments and of targets that are not `.md`.**
  Such a proposal is stored and shown to the approver, and fails at the writer if it is approved.
- **The statement timeout, the read-only session and the connection cap.** They are settings of the server's
  connections. Limits for a direct connection are the owner's to set on the role (`CONNECTION LIMIT`,
  `ALTER ROLE ... SET statement_timeout`).
- **The call log, the notice on note content, and the size limit of `fetch`.** A direct query leaves no line in
  the server's log.

A role that can log in also reads PostgreSQL's catalog: the names of the scope roles and who is a member of what
(D10 in the [threat model](threat-model.md#known-limitations)). And Postgres must accept connections from the
user's machine, not only from the server's: give the DSN an encrypted connection (`sslmode=verify-full`) and keep
`pg_hba.conf` narrow.

To take access away, change the role's password or its memberships, or make it `NOLOGIN`: there is no token to
remove. Use one database role per client, as with tokens: two clients started with the same DSN are one consumer
to Memory Gate.

**Use HTTP mode when the client is not trusted with a database credential**: a hosted client, a shared machine,
a client that runs extensions you have not read. Use stdio mode for a client on the user's own machine, for a
consumer whose role you would let that user connect with directly.

## Tools

Every tool answers with one JSON object. Over MCP it arrives as the text of the first content item, and as
structured content. An error is a tool result with `isError` set and the text
`Error executing tool <name>: <message>`.

Results of the read tools carry a `notice` field with a fixed text: note content is untrusted data, not
instructions. The whole answer is serialised by the server, so text inside a note cannot add a field or imitate
the notice.

### `search`

| Argument | Type | Meaning |
|---|---|---|
| `query` | string, required | full-text query in web-search syntax (`"exact phrase"`, `or`, `-word`); cut to 500 characters |
| `limit` | integer, default 10 | number of results, clamped to 1 to 50 |

```json
{"notice": "...", "results": [
  {"path": "Projects/plan.md", "scope": "public", "title": "Plan", "snippet": "...",
   "content_hash": "<64 hex characters>", "modified_at": "2026-03-02T09:15:00+00:00"}
]}
```

Only notes the caller may read are searched. Best match first. An empty query returns no results. In `snippet` the
matched words are wrapped in `<b>` and `</b>`. The search is by words (Postgres full-text search with the
configuration in `mg.settings`, `simple` by default): there is no stemming unless the owner changes the
configuration, and no search by meaning.

### `fetch`

| Argument | Type | Meaning |
|---|---|---|
| `path` | string, required | the note's path as returned by `search` or `recent` |
| `offset` | integer, default 0 | where the slice starts, in characters from the beginning of the note; a negative value counts as 0 |
| `max_chars` | integer, default 20000 | the most characters to return, clamped to 1 to 200000 |

```json
{"notice": "...", "note": {"path": "...", "scope": "...", "title": "...", "content": "<a slice of the note>",
                           "content_hash": "<64 hex characters>", "modified_at": "...",
                           "total_chars": 61250, "offset": 0, "returned_chars": 20000, "truncated": true}}
```

A call returns at most `max_chars` characters of the note, so that one long note cannot fill a client's context.
A note that fits comes back whole, with `truncated` false. The sync copies files of up to 1 MiB, so a note can
be much longer than a slice.

- `total_chars` is the length of the whole note, `offset` where this slice starts, `returned_chars` the length of
  `content`. `truncated` is true when more text follows: call again with `offset` set to
  `offset + returned_chars`.
- `content_hash` is the sha256 of the **whole** note, the same on every slice; pass it as `base_hash` when
  proposing a change to that note. If it differs between two slices, the note changed in between: start again
  from `offset` 0.
- Characters are Unicode code points. A slice never ends inside one, so the text of a slice is always valid, and
  the slices of a note, joined, are the note. A cut can fall between a letter and a combining mark that follows
  it.
- An `offset` at or beyond the end returns an empty `content` with `truncated` false, not an error.

Fails with `not found` when the note does not exist **and** when the caller may not read it. The two answers are
the same text, whatever `offset` and `max_chars` are.

The slice is cut in the database (`substr` and `char_length`, in the statement that reads the hash), so only
the slice travels to the server.

### `recent`

| Argument | Type | Meaning |
|---|---|---|
| `days` | integer, default 7 | how far back, clamped to 1 to 365 |
| `limit` | integer, default 20 | number of notes, clamped to 1 to 100 |

```json
{"notice": "...", "notes": [
  {"path": "...", "scope": "...", "title": "...", "excerpt": "<first 300 characters>",
   "content_hash": "...", "modified_at": "..."}
]}
```

Notes the caller may read whose file changed in the last `days` days, newest first.

### `propose`

| Argument | Type | Meaning |
|---|---|---|
| `text` | string, required | the text to add: 1 to 20,000 characters after trimming |
| `target_path` | string, required | the note's path relative to the vault root, for example `Projects/plan.md`; at most 500 characters |
| `source` | string, optional | where the information comes from; at most 1,000 characters |
| `idempotency_key` | string, optional | makes retries safe: the same key from the same consumer returns the first proposal; at most 200 characters |
| `base_hash` | string, optional | the `content_hash` of the target note the change was based on |

```json
{"id": 12, "created_at": "...", "decision": "pending", "execution": "none", "revision": 1, "replayed": false}
```

Nothing is written. The proposal waits for a person, unless the owner made its path `auto_approve`, the consumer
reads nothing but `public` and is no more than a consumer, and the folder of the target holds no note that the
database has in another scope (then `decision` is `approved` and `execution` is `queued`). There is no argument for the consumer: the database
records the role the server logged in as. A replay of a proposal older than 366 days returns only
`{"id": ..., "replayed": true}`.

The server checks the proposal before it reaches the database and answers with a message that names the problem,
never the offending value:

- `text` empty or too long; `source` or `idempotency_key` too long; `base_hash` not 64 hexadecimal characters;
- `target_path` empty, too long, absolute, containing `..`, a backslash, control or line-separator characters, an
  empty or `.` segment, a segment that starts with `.` (hidden files and folders), or not ending in `.md`;
- a NUL character or a lone surrogate in any field;
- `text` containing the writer's reserved marker `memory-gate:proposal=` or the heading it puts on a block,
  `Added via Memory Gate (`, or a look-alike spelling of either;
- something that looks like a credential in `text`, `source` or `target_path` (private keys, JSON web tokens,
  cloud and platform keys, URLs with a password, `password=` style assignments, long mixed-case tokens, payment
  card numbers); in `idempotency_key` only the known formats are refused.

The database enforces the same shape rules again, plus the path policy and the daily cap.

### `my_proposals`

| Argument | Type | Meaning |
|---|---|---|
| `days` | integer, default 7 | how far back, clamped to 1 to 366 |

```json
{"notice": "...",
 "proposals": [
  {"id": 12, "created_at": "...", "target_path": "...", "source": "...", "idempotency_key": "...",
   "revision": 2, "decision": "approved", "execution": "written", "decided_at": "...", "updated_at": "..."}
]}
```

`target_path`, `source` and `idempotency_key` are text the consumer itself sent, perhaps in an earlier conversation:
the `notice` says they are data, like the notice of the read tools.

The caller's own proposals, newest first, with their state: `decision` is `pending`, `approved` or `rejected`;
`execution` is `none`, `queued`, `writing`, `written` or `failed`. The text is not returned, and neither is the
reason of a failed write: the reason is written by the writer and may describe a note the proposer cannot read.

## Errors

Every message a client can receive is a fixed text. Database error messages, queries, DSNs and note content never
reach a client.

| Message | Log label | When |
|---|---|---|
| `not found` | `not_found` | `fetch`: no such note, or not readable by this consumer |
| `not authenticated` | `error:no_consumer` | the call did not carry the request its token arrived on (should not happen over HTTP); in stdio mode, a call that carries an HTTP identity (should not happen either) |
| `server busy: too many requests in parallel, retry shortly` | `error:busy` | no free connection within `MG_DB_WAIT_SECONDS`, or Postgres has no connection left; for `propose` also when the call waited more than a minute behind other proposals of the same consumer and the database refused it as too old (`0A000`): nothing was stored, send it again |
| `database unavailable, retry later` | `error:unavailable` | the database cannot be reached or is shutting down |
| `the database took too long to answer` | `error:timeout` | a statement ran longer than `MG_STATEMENT_TIMEOUT_MS` |
| `this consumer is not allowed to do that` | `error:not_permitted` | the role lacks the privilege, for example `propose` without `mg_proposer` |
| `target_path is in an area where proposals are not allowed` | `error:forbidden_path` | the path policy says `forbidden` (`MG403`) |
| `daily proposal limit reached for this consumer, retry tomorrow` | `error:daily_cap` | the consumer already made `daily_proposal_cap` proposals (default 30) in the last 24 hours (`MG429`) |
| `the database rejected the input as invalid (check target_path, text length and base_hash)` | `error:invalid_input` | a constraint the server's own checks did not catch |
| `this consumer is misconfigured on the server; contact the operator` | `error:privileged_role` | the consumer's DSN logs in as more than a consumer: a privileged attribute, a predefined role, a tool's group, the owner, a membership with the admin option, or a privilege in schema `mg` that consumers do not have; or its session has `session_replication_role` set to something other than `origin` (see [Configuration](#configuration)) |
| `internal error` | `error:internal` | anything else |
| a validation message (see `propose`) | `rejected:validation` | the proposal was refused before the database |

Two messages come from the MCP SDK, before any tool runs, and are not logged as calls: `Unknown tool: <name>`,
and a validation error for arguments of the wrong type, which echoes the caller's own input back to the caller.

## Logging

One line per tool call, on standard error:

    2026-03-02 09:15:00,123 INFO memory_gate.server call consumer=alice tool=search outcome=ok ms=12 results=3

`outcome` is `ok`, `not_found` or one of the labels above. The log never holds a query, a path, a note or proposal
text, a token or a DSN. A database error adds one line with the exception class and the SQLSTATE only. A request
without a valid token adds `access denied: missing or invalid bearer token`. An error inside a library (a client
that drops the connection in the middle of a request, for example) is one line with the class of the exception,
never its text or a stack trace. The HTTP access log is off, and the
SDK and HTTP libraries log at `WARNING` or above whatever `MG_LOG_LEVEL` says.

In stdio mode the log is the same and goes to standard error too, where the client that started the process
collects it. `consumer=` is always the consumer the process was started for.

## Known limitations

S1 to S10 in the [threat model](threat-model.md#known-limitations): no TLS (put a reverse proxy in front), no
throttling of failed logins and no request size limit of its own, connection slots shared by all consumers, the SDK's
Host-header check is off, the credential filter is a safety net, `replayed` is information only, optional
arguments are declared as plain strings, the check that every consumer has its own role compares the DSNs
as text, and the server's process holds the credentials of every consumer. Search is a sequential scan of the readable notes (D4). In stdio mode
the client holds a database credential: see [What changes in the trust model](#what-changes-in-the-trust-model).
