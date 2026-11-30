# Connecting MCP clients

What a client needs to know, which clients can connect in v0.1, and how three of them are configured.

## What the server offers

| | |
|---|---|
| Endpoint | `https://<your host>/mcp` (the demo: `http://127.0.0.1:8000/mcp`) |
| Transport | MCP streamable HTTP, stateless, JSON responses |
| Authentication | a static bearer token per consumer: `Authorization: Bearer <token>` |
| Tools | `search`, `fetch`, `recent`, `propose`, `my_proposals` ([server.md](server.md#tools)) |

Give each assistant its own consumer: its own token, its own database role, its own scopes. Two assistants that
share a token are one consumer to Memory Gate, with one set of scopes and one name in the record.

## What does not work in v0.1

**OAuth.** The server has no authorization endpoints and publishes no OAuth metadata. A missing or wrong token gets
`401` with `WWW-Authenticate: Bearer realm="memory-gate"` and nothing a client could start a sign-in from. So:

- A client that can send a fixed `Authorization` header to a remote server can connect.
- A client whose only choices for a remote server are OAuth or no authentication cannot.
- A client that only starts local (stdio) servers needs a bridge from stdio to HTTP. None is provided or tested
  here.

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

## Checking a connection without a client

```sh
curl -sS https://memory.example.com/mcp \
  -H "Authorization: Bearer $MEMORY_GATE_TOKEN" \
  -H "Content-Type: application/json" \
  -H "Accept: application/json, text/event-stream" \
  -d '{"jsonrpc": "2.0", "id": 1, "method": "tools/list"}'
```

The answer lists five tools. `{"error": "unauthorized"}` means the token is not one the server knows. In the
server's log every call of the client then shows as one line with the consumer's name.

## Configuring the client itself

Memory Gate decides what a consumer can read. It cannot decide what the client does next with what it read
([K2](threat-model.md#outside-the-wall-by-design)).

- A consumer with a reserved scope belongs in a client where web search, browsing and third-party connectors are
  off, or limited to a list you chose.
- The server tells every client, in its instructions and in each answer, that note content is data and not
  instructions. `MG_INSTRUCTIONS_FILE` replaces the instructions text with your own.
- The read tools are marked read-only in their annotations; `propose` is not. A client that asks before calling
  tools that are not read-only will ask before each proposal.
