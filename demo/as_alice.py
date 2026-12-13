"""Fetch one note as alice through the MCP server and print the blocks Memory Gate added to it."""

import sys

from mcp_client import base_url, clients, read_env

env = read_env()
alice = next(c for c in clients(env, base_url(env)) if c.name == "alice")
ok, payload = alice.call("fetch", path=sys.argv[1])
if not ok:
    sys.exit(f"alice: {payload}")
lines = payload["note"]["content"].splitlines()
start = next(i for i, line in enumerate(lines) if line.startswith("<!-- memory-gate:proposal="))
print("\n".join(lines[start:]))
