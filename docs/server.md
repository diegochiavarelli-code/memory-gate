# The server

`memory-gate` is an MCP server over HTTP (streamable HTTP, stateless, JSON responses). It offers five tools:
three read notes, one submits a proposal, one lists the caller's proposals. It never writes a note.

Each consumer (an AI assistant or client) gets its own bearer token and its own Postgres LOGIN role. The server
connects as that role for every call of that consumer, so the database itself decides what the consumer may read
(its `mg_scope_*` memberships) and whether it may propose (`mg_proposer`).

## Configuration

Environment variables, read once at startup. `.env.example` lists them all.

| Variable | Meaning | Default |
|---|---|---|
| `MG_CONSUMER_<NAME>_TOKEN` | bearer token of consumer NAME (upper-case letters, digits, `_`); at least 32 characters, no surrounding spaces, unique | required |
| `MG_CONSUMER_<NAME>_DSN` | Postgres DSN of NAME's own LOGIN role; must name the user; one role per consumer | required |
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
a Postgres superuser: a superuser is a member of every role, so it would read every scope.

Session options in a DSN (`options=...`) are kept; the server's own (`statement_timeout`, and read-only
transactions for the read tools) come last, so they win.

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

```json
{"notice": "...", "note": {"path": "...", "scope": "...", "title": "...", "content": "<the whole note>",
                           "content_hash": "<64 hex characters>", "modified_at": "..."}}
```

Fails with `not found` when the note does not exist **and** when the caller may not read it. The two answers are
the same text. `content_hash` is the sha256 of the note; pass it as `base_hash` when proposing a change to that
note.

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

Nothing is written. The proposal waits for a person, unless the owner made its path `auto_approve`
(then `decision` is `approved` and `execution` is `queued`). There is no argument for the consumer: the database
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
{"proposals": [
  {"id": 12, "created_at": "...", "target_path": "...", "source": "...", "idempotency_key": "...",
   "revision": 2, "decision": "approved", "execution": "written", "decided_at": "...", "updated_at": "..."}
]}
```

The caller's own proposals, newest first, with their state: `decision` is `pending`, `approved` or `rejected`;
`execution` is `none`, `queued`, `writing`, `written` or `failed`. The text is not returned, and neither is the
reason of a failed write: the reason is written by the writer and may describe a note the proposer cannot read.

## Errors

Every message a client can receive is a fixed text. Database error messages, queries, DSNs and note content never
reach a client.

| Message | Log label | When |
|---|---|---|
| `not found` | `not_found` | `fetch`: no such note, or not readable by this consumer |
| `not authenticated` | `error:no_consumer` | the call did not carry the request its token arrived on (should not happen over HTTP) |
| `server busy: too many requests in parallel, retry shortly` | `error:busy` | no free connection within `MG_DB_WAIT_SECONDS`, or Postgres has no connection left |
| `database unavailable, retry later` | `error:unavailable` | the database cannot be reached or is shutting down |
| `the database took too long to answer` | `error:timeout` | a statement ran longer than `MG_STATEMENT_TIMEOUT_MS` |
| `this consumer is not allowed to do that` | `error:not_permitted` | the role lacks the privilege, for example `propose` without `mg_proposer` |
| `target_path is in an area where proposals are not allowed` | `error:forbidden_path` | the path policy says `forbidden` (`MG403`) |
| `daily proposal limit reached for this consumer, retry tomorrow` | `error:daily_cap` | the consumer already made `daily_proposal_cap` proposals (default 30) in the last 24 hours (`MG429`) |
| `the database rejected the input as invalid (check target_path, text length and base_hash)` | `error:invalid_input` | a constraint the server's own checks did not catch |
| `this consumer is misconfigured on the server; contact the operator` | `error:privileged_role` | the consumer's DSN logs in as a superuser |
| `internal error` | `error:internal` | anything else |
| a validation message (see `propose`) | `rejected:validation` | the proposal was refused before the database |

Two messages come from the MCP SDK, before any tool runs, and are not logged as calls: `Unknown tool: <name>`,
and a validation error for arguments of the wrong type, which echoes the caller's own input back to the caller.

## Logging

One line per tool call, on standard error:

    2026-03-02 09:15:00,123 INFO memory_gate.server call consumer=alice tool=search outcome=ok ms=12 results=3

`outcome` is `ok`, `not_found` or one of the labels above. The log never holds a query, a path, a note or proposal
text, a token or a DSN. A database error adds one line with the exception class and the SQLSTATE only. A request
without a valid token adds `access denied: missing or invalid bearer token`. The HTTP access log is off, and the
SDK and HTTP libraries log at `WARNING` or above whatever `MG_LOG_LEVEL` says.

## Known limitations

S1 to S7 in the [threat model](threat-model.md#known-limitations): no TLS (put a reverse proxy in front), no
throttling of failed logins and no request size limit, connection slots shared by all consumers, the SDK's
Host-header check is off, the credential filter is a safety net, `replayed` is information only, optional
arguments are declared as plain strings. Search is a sequential scan of the readable notes (D4).
