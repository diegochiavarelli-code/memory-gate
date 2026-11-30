"""Small helpers shared by demo/try.py and demo/loop.py (standard library only).

The bearer tokens are read from demo/.env and never printed. The server URL is http://127.0.0.1:<MG_DEMO_PORT>,
or MG_DEMO_URL if set.
"""

from __future__ import annotations

import json
import os
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

HERE = Path(__file__).resolve().parent


def read_env(path: Path = HERE / ".env") -> dict[str, str]:
    values: dict[str, str] = {}
    try:
        lines = path.read_text(encoding="utf-8").splitlines()
    except OSError:
        sys.exit("demo/.env not found: run demo/setup.sh first")
    for line in lines:
        line = line.strip()
        if line and not line.startswith("#") and "=" in line:
            key, value = line.split("=", 1)
            values[key.strip()] = value.strip()
    return values


def base_url(env: dict[str, str]) -> str:
    port = os.environ.get("MG_DEMO_PORT") or env.get("MG_DEMO_PORT") or "8000"
    return os.environ.get("MG_DEMO_URL") or f"http://127.0.0.1:{port}"


class Client:
    def __init__(self, base: str, name: str, token: str) -> None:
        self.base, self.name, self._token = base, name, token
        self._id = 0

    def __repr__(self) -> str:  # never show the token
        return f"Client({self.name})"

    def call(self, tool: str, **arguments) -> tuple[bool, object]:
        """(ok, payload): payload is the decoded JSON result, or the error text when the tool refused."""
        self._id += 1
        body = {"jsonrpc": "2.0", "id": self._id, "method": "tools/call",
                "params": {"name": tool, "arguments": arguments}}
        request = urllib.request.Request(
            f"{self.base}/mcp",
            data=json.dumps(body).encode(),
            method="POST",
            headers={
                "Authorization": f"Bearer {self._token}",
                "Accept": "application/json, text/event-stream",
                "Content-Type": "application/json",
            },
        )
        try:
            with urllib.request.urlopen(request, timeout=15) as response:
                reply = json.load(response)
        except urllib.error.HTTPError as exc:
            sys.exit(f"{self.name}: HTTP {exc.code} from the server")
        result = reply["result"]
        text = result["content"][0]["text"] if result.get("content") else ""
        if result.get("isError"):
            return False, text
        return True, json.loads(text)


def clients(env: dict[str, str], base: str) -> tuple[Client, Client]:
    try:
        return Client(base, "alice", env["MG_DEMO_ALICE_TOKEN"]), Client(base, "bob", env["MG_DEMO_BOB_TOKEN"])
    except KeyError:
        sys.exit("demo/.env has no tokens: run demo/setup.sh --force")


def wait_for(base: str) -> str:
    for _ in range(60):
        try:
            with urllib.request.urlopen(f"{base}/health", timeout=2) as response:
                return json.load(response).get("version", "?")
        except (urllib.error.URLError, OSError, ValueError):
            time.sleep(1)
    sys.exit(f"the server at {base} does not answer: is `docker compose ... up` running?")
