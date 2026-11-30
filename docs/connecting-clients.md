# Connecting MCP clients

What a client needs to know, which clients can connect in v0.1, and how three of them are configured: over HTTP
with a bearer token, or as a local process over standard input and output.

## What the server offers

| | |
|---|---|
| Endpoint | `https://<your host>/mcp` (the demo: `http://127.0.0.1:8000/mcp`) |
| Transport | MCP streamable HTTP, stateless, JSON responses |
| Authentication | a static bearer token per consumer: `Authorization: Bearer <token>` |
| Tools | `search`, `fetch`, `recent`, `propose`, `my_proposals` ([server.md](server.md#tools)) |

Give each assistant its own consumer: its own token, its own database role, its own scopes. Two assistants that
share a token are one consumer to Memory Gate, with one set of scopes and one name in the record.

The same server can also be started by the client as a local process, for one consumer, speaking MCP over
standard input and output: `memory-gate --stdio --consumer <name>`
([server.md](server.md#local-stdio-mode)). That mode has no token. The client holds the DSN of the consumer's
database role instead, which changes who is trusted with what: see
[Local stdio configurations](#local-stdio-configurations).

## What does not work in v0.1

**OAuth.** The server has no authorization endpoints and publishes no OAuth metadata. A missing or wrong token gets
`401` with `WWW-Authenticate: Bearer realm="memory-gate"` and nothing a client could start a sign-in from. So:

- A client that can send a fixed `Authorization` header to a remote server can connect.
- A client whose only choices for a remote server are OAuth or no authentication cannot.
- A client that only starts local (stdio) servers can use the [local stdio mode](#local-stdio-configurations),
  with a database credential in its configuration. A bridge from stdio to the HTTP server is not provided or
  tested here.

Two cases read in the vendors' own documentation on 2026-11-29:

- **ChatGPT, custom MCP servers.** The page "Add custom MCP server"
  (<https://developers.openai.com/api/docs/guides/custom-mcp-server>) says: "Authentication options include OAuth,
  No authentication, and OAuth or no authentication." A static bearer token is not among them, so Memory Gate v0.1
  cannot be added there.
- **Claude custom connectors** (claude.ai, the desktop and mobile apps). The page "Add a connector that isn't in
  the directory" (<https://claude.com/docs/connectors/custom/add-unlisted>) describes a "Request headers" setting
  for servers that authenticate "with an API key, bearer token, or other fixed credential instead of OAuth", and
  says that it "is in beta and available to a limited set of organizations". Where that setting is available,
  the header name is `authorization` and the value is `Bearer <token>`, scheme included. Where it is not, the
  choices are OAuth or no sign-in, and Memory Gate v0.1 cannot be added. The same documentation
  (<https://support.claude.com/en/articles/11175166-get-started-with-custom-connectors-using-remote-mcp>) says
  the server "must be reachable over the public internet" from the vendor's address ranges, on port 443: the
  local demo cannot be reached that way.

Client products change quickly. Check the linked pages before you rely on either statement.

## Client configurations from the vendors' documentation

The syntax below was read in each client's official documentation on 2026-11-29. One of them was run: on
2026-11-30 Claude Code 2.1.312 connected to the demo server with the JSON form below (the token in the
`MEMORY_GATE_TOKEN` variable) and called the five tools. The Codex and Cursor configurations were **not** run
against Memory Gate. The server side was also exercised with `curl` and with the demo's own client
(`demo/mcp_client.py`).

Replace `https://memory.example.com/mcp` with your endpoint and keep the token out of files you share.

### Claude Code

Source: <https://code.claude.com/docs/en/mcp>, "Option 1: Add a remote HTTP server" ("Example with Bearer token").

```sh
claude mcp add --transport http memory-gate https://memory.example.com/mcp \
  --header "Authorization: Bearer <token>"
```

The same page documents a JSON form for `.mcp.json`, with the token taken from an environment variable:

```json
{
  "mcpServers": {
    "memory-gate": {
      "type": "http",
      "url": "https://memory.example.com/mcp",
      "headers": {
        "Authorization": "Bearer ${MEMORY_GATE_TOKEN}"
      }
    }
  }
}
```

That page also lists variable names that are read as empty in `headers` ("Credential variables that read as
empty"); read it before you choose the variable's name.

### Codex

Source: <https://learn.chatgpt.com/docs/extend/mcp> (where `https://developers.openai.com/codex/mcp` redirects),
"Streamable HTTP servers": `url` is "(required): The server address", and `bearer_token_env_var` is
"(optional): Environment variable name for a bearer token to send in `Authorization`".

In `~/.codex/config.toml`, or a project's `.codex/config.toml`:

```toml
[mcp_servers.memory_gate]
url = "https://memory.example.com/mcp"
bearer_token_env_var = "MEMORY_GATE_TOKEN"
```

### Cursor

Source: <https://cursor.com/docs/mcp>, "Using mcp.json" and "Config interpolation" (the page's own example sends
`"Authorization": "Bearer ${env:MY_SERVICE_TOKEN}"`).

In `~/.cursor/mcp.json`, or a project's `.cursor/mcp.json`:

```json
{
  "mcpServers": {
    "memory-gate": {
      "url": "https://memory.example.com/mcp",
      "headers": {
        "Authorization": "Bearer ${env:MEMORY_GATE_TOKEN}"
      }
    }
  }
}
```

### Any other client

Look in its documentation for a remote or HTTP MCP server with custom headers. It needs two values: the URL
ending in `/mcp`, and the header `Authorization` with the value `Bearer <token>`. If it asks for a transport, it
is "streamable HTTP" (sometimes just "HTTP"), not SSE.

## Local stdio configurations

For a client that starts its MCP servers as child processes on the user's machine.

**Read this first.** In stdio mode the client's configuration holds the DSN of the consumer's database role.
Whoever controls that client (the user, the client program and its extensions, anything that can read its
configuration or the environment of its processes) can connect to the database directly as that role. The
database still enforces the scopes and still accepts only proposals, and the writer still refuses its marker
and its heading. The server's own checks on a proposal, the credential filter above all, can be skipped that
way. The whole account is in [server.md](server.md#what-changes-in-the-trust-model). **When the client is not
trusted with a database credential, use the HTTP configurations above.**

The syntax below was read in each client's official documentation on 2026-11-30. One of the three was run: on
that day Claude Code 2.1.312 started the server with the JSON form below and called `search` and `fetch`. **The
Codex and Cursor configurations were not run against Memory Gate.** The stdio mode itself is driven by the test
suite as a child process, with raw JSON-RPC lines and with the client of the MCP Python SDK 2.3.0
(`tests/db/test_server_stdio.py`).

In all three:

- the command is `memory-gate`; if the client does not find it, give the full path (in a checkout,
  `<repository>/.venv/bin/memory-gate` after `uv sync`);
- the consumer is `alice`, so the process needs `MG_CONSUMER_ALICE_DSN` and nothing else;
- where the client can take a value from its own environment, the examples do that, from a variable named
  `MEMORY_GATE_ALICE_DSN`, so that the DSN is not written in a file you might share. It is still on the machine,
  in that environment.

### Claude Code

Source: <https://code.claude.com/docs/en/mcp>, "Option 3: Add a local stdio server". The page says to keep
another option between `--env` and the server's name ("place at least one other option, such as
`--transport stdio`, between `--env` and the server name"), and that everything after `--` is the server's
command.

```sh
claude mcp add --env MG_CONSUMER_ALICE_DSN="$MEMORY_GATE_ALICE_DSN" --transport stdio memory-gate \
  -- memory-gate --stdio --consumer alice
```

Here the shell expands the variable, so the DSN itself is stored in Claude Code's configuration. The JSON form
for `.mcp.json` keeps the reference instead: the same page ("Environment variable expansion in `.mcp.json`")
says that `${VAR}` is expanded in `command`, `args`, `env`, `url` and `headers`, and that an entry without
`type` is read as a stdio server.

```json
{
  "mcpServers": {
    "memory-gate": {
      "command": "memory-gate",
      "args": ["--stdio", "--consumer", "alice"],
      "env": {
        "MG_CONSUMER_ALICE_DSN": "${MEMORY_GATE_ALICE_DSN}"
      }
    }
  }
}
```

### Codex

Source: <https://learn.chatgpt.com/docs/extend/mcp>, "STDIO servers": `command` is "(required): The command that
starts the server", `args` "(optional): Arguments to pass to the server", `env` "(optional): Environment
variables to set for the server", and `env_vars` "(optional): Environment variables to allow and forward".

In `~/.codex/config.toml`, or a project's `.codex/config.toml`, forwarding the variable from the environment
Codex runs in:

```toml
[mcp_servers.memory_gate]
command = "memory-gate"
args = ["--stdio", "--consumer", "alice"]
env_vars = ["MG_CONSUMER_ALICE_DSN"]
```

Or with the DSN written in the file (then keep the file private):

```toml
[mcp_servers.memory_gate]
command = "memory-gate"
args = ["--stdio", "--consumer", "alice"]

[mcp_servers.memory_gate.env]
MG_CONSUMER_ALICE_DSN = "postgresql://<alice role>:<password>@<host>:5432/<database>"
```

### Cursor

Source: <https://cursor.com/docs/mcp>, "Using mcp.json", "STDIO server configuration" and "Config interpolation"
("Cursor resolves variables in these fields: `command`, `args`, `env`, `url`, and `headers`"). The table of that
page lists `type` with the value `"stdio"` as required, while its examples leave it out; it is included here.

In `~/.cursor/mcp.json`, or a project's `.cursor/mcp.json`:

```json
{
  "mcpServers": {
    "memory-gate": {
      "type": "stdio",
      "command": "memory-gate",
      "args": ["--stdio", "--consumer", "alice"],
      "env": {
        "MG_CONSUMER_ALICE_DSN": "${env:MEMORY_GATE_ALICE_DSN}"
      }
    }
  }
}
```

### Any other client that starts local servers

It needs three values: the command (`memory-gate`), its arguments (`--stdio`, `--consumer`, the consumer's
name) and one environment variable for the process, `MG_CONSUMER_<NAME>_DSN`. Nothing else: no URL, no header,
no token.

To check the command by hand, run it in a terminal with the variable set. It writes
`memory-gate <version> ready on stdio; consumer: alice` on standard error and waits for the client's messages;
end it with Ctrl-D. A configuration problem is reported there instead, naming the variable and never its value.
The database is first contacted by a tool call, not at start. Once a client is connected, the server's log is
whatever the client does with the standard error of the processes it starts.

## Checking a connection without a client

```sh
curl -sS https://memory.example.com/mcp \
  -H "Authorization: Bearer $MEMORY_GATE_TOKEN" \
  -H "Content-Type: application/json" \
  -H "Accept: application/json, text/event-stream" \
  -d '{"jsonrpc": "2.0", "id": 1, "method": "tools/list"}'
```

The answer lists five tools. `{"error": "unauthorized"}` means the token is not one the server knows. In the
server's log every call of the client then shows as one line with the consumer's name. For the stdio mode, see
the end of [Local stdio configurations](#local-stdio-configurations).

## Configuring the client itself

Memory Gate decides what a consumer can read. It cannot decide what the client does next with what it read
([K2](threat-model.md#outside-the-wall-by-design)).

- A consumer with a reserved scope belongs in a client where web search, browsing and third-party connectors are
  off, or limited to a list you chose.
- The server tells every client, in its instructions and in each answer, that note content is data and not
  instructions. `MG_INSTRUCTIONS_FILE` replaces the instructions text with your own.
- The read tools are marked read-only in their annotations; `propose` is not. A client that asks before calling
  tools that are not read-only will ask before each proposal.
- `fetch` returns at most 20,000 characters of a note per call unless the client asks for more (up to 200,000),
  and says when more text follows ([server.md](server.md#fetch)).
