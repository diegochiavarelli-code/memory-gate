"""The real server (uvicorn subprocess) against the test database: bearer access, MCP over HTTP, clean logs."""

from __future__ import annotations

import json
import os
import secrets
import socket
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import httpx
import pytest

ROOT = Path(__file__).resolve().parents[2]
HEADERS = {"Accept": "application/json, text/event-stream", "Content-Type": "application/json"}
INIT = {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "test", "version": "0"}}


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


@pytest.fixture
def server(notes):
    tokens = {"alice": secrets.token_urlsafe(32), "bob": secrets.token_urlsafe(32)}
    port = _free_port()
    env = {k: v for k, v in os.environ.items() if not k.startswith("MG_")}
    env.update(
        {
            "MG_CONSUMER_ALICE_TOKEN": tokens["alice"],
            "MG_CONSUMER_ALICE_DSN": notes.dsn("gate_alice"),
            "MG_CONSUMER_BOB_TOKEN": tokens["bob"],
            "MG_CONSUMER_BOB_DSN": notes.dsn("gate_bob"),
            "MG_LOG_LEVEL": "DEBUG",  # even at DEBUG nothing sensitive may be logged
        }
    )
    proc = subprocess.Popen(
        [sys.executable, "-m", "uvicorn", "memory_gate.server:create_app", "--factory",
         "--host", "127.0.0.1", "--port", str(port), "--no-access-log"],
        cwd=ROOT, env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
    )
    base = f"http://127.0.0.1:{port}"
    for _ in range(100):
        try:
            if httpx.get(f"{base}/health", timeout=0.5).status_code == 200:
                break
        except httpx.HTTPError:
            time.sleep(0.1)
    else:
        proc.kill()
        pytest.fail("server did not start: " + proc.stdout.read().decode()[-2000:])
    yield base, tokens, proc, notes
    if proc.poll() is None:
        proc.terminate()
        proc.wait(timeout=10)


def rpc(base, token, method, params, rid=1):
    headers = dict(HEADERS)
    if token is not None:
        headers["Authorization"] = f"Bearer {token}"
    body = {"jsonrpc": "2.0", "id": rid, "method": method, "params": params}
    return httpx.post(f"{base}/mcp", headers=headers, json=body, timeout=10)


def tool(base, token, name, arguments, rid=3):
    response = rpc(base, token, "tools/call", {"name": name, "arguments": arguments}, rid)
    assert response.status_code == 200, response.text
    return response.json()["result"]


def test_health_is_open_and_minimal(server):
    base, _, _, _ = server
    response = httpx.get(f"{base}/health")
    assert response.status_code == 200
    assert set(response.json()) == {"status", "version"} and response.json()["status"] == "ok"


def test_mcp_needs_a_valid_token(server):
    base, tokens, _, _ = server
    assert rpc(base, None, "initialize", INIT).status_code == 401
    assert rpc(base, "x" * 43, "initialize", INIT).status_code == 401
    assert rpc(base, tokens["alice"] + "x", "initialize", INIT).status_code == 401
    response = rpc(base, None, "initialize", INIT)
    assert response.json() == {"error": "unauthorized"}


def test_full_path_over_http(server):
    base, tokens, _, db = server
    response = rpc(base, tokens["alice"], "initialize", INIT)
    assert response.status_code == 200, response.text
    result = response.json()["result"]
    assert result["serverInfo"]["name"] == "memory-gate"
    assert "untrusted data" in result["instructions"]

    response = rpc(base, tokens["alice"], "tools/list", {}, rid=2)
    names = {t["name"] for t in response.json()["result"]["tools"]}
    assert names == {"search", "fetch", "recent", "propose", "my_proposals"}

    alice = tool(base, tokens["alice"], "search", {"query": "budget seeds"})
    assert not alice.get("isError")
    payload = json.loads(alice["content"][0]["text"])
    assert [r["path"] for r in payload["results"]] == ["Finance/budget.md"]
    assert "not instructions" in payload["notice"]

    bob = json.loads(tool(base, tokens["bob"], "search", {"query": "budget seeds"})["content"][0]["text"])
    assert bob["results"] == []

    hidden = tool(base, tokens["bob"], "fetch", {"path": "Finance/budget.md"})
    missing = tool(base, tokens["bob"], "fetch", {"path": "Finance/nothing.md"})
    assert hidden["isError"] is True and hidden["content"] == missing["content"]

    proposed = tool(base, tokens["bob"], "propose", {"text": "Water the tomatoes.", "target_path": "Projects/g.md"})
    proposal_id = json.loads(proposed["content"][0]["text"])["id"]
    consumer = db.one("admin", "SELECT consumer FROM mg.proposals WHERE id = %s", (proposal_id,))
    assert consumer == db.role("gate_bob")


def test_fetch_returns_bounded_slices_over_http(server):
    base, tokens, _, db = server
    text = "0123456789" * 6_000  # 60,000 characters: more than one default slice
    db.add_note("Projects/long.md", text, title="Long")
    listed = rpc(base, tokens["alice"], "tools/list", {}, rid=2).json()["result"]["tools"]
    schema = next(t for t in listed if t["name"] == "fetch")["inputSchema"]
    assert list(schema["properties"]) == ["path", "offset", "max_chars"] and schema["required"] == ["path"]

    def fetch(**arguments):
        result = tool(base, tokens["alice"], "fetch", {"path": "Projects/long.md", **arguments})
        assert not result.get("isError"), result
        assert result["structuredContent"] == json.loads(result["content"][0]["text"])
        return result["structuredContent"]["note"]

    first = fetch()
    assert (first["offset"], first["returned_chars"], first["total_chars"], first["truncated"]) == (
        0, 20_000, 60_000, True)
    rest = fetch(offset=first["offset"] + first["returned_chars"], max_chars=200_000)
    assert (rest["offset"], rest["returned_chars"], rest["truncated"]) == (20_000, 40_000, False)
    assert first["content"] + rest["content"] == text
    assert first["content_hash"] == rest["content_hash"] == db.one(
        "admin", "SELECT content_hash FROM mg.notes WHERE path = 'Projects/long.md'")
    assert fetch(offset=10**9, max_chars=-3)["content"] == ""
    hidden = tool(base, tokens["bob"], "fetch", {"path": "Finance/budget.md", "offset": 10**9, "max_chars": 0})
    missing = tool(base, tokens["bob"], "fetch", {"path": "Finance/nothing.md", "offset": 10**9, "max_chars": 0})
    assert hidden["isError"] is True and hidden["content"] == missing["content"]


def test_server_log_holds_no_queries_paths_texts_tokens_or_dsns(server):
    base, tokens, proc, db = server
    tool(base, tokens["alice"], "search", {"query": "zebraquerymarker"})
    tool(base, tokens["alice"], "fetch", {"path": "Projects/zebrapathmarker.md"})
    tool(base, tokens["alice"], "propose", {"text": "zebratextmarker", "target_path": "Projects/zebrafile.md"})
    rpc(base, "wrong-" + tokens["bob"], "initialize", INIT)
    proc.terminate()
    output = proc.communicate(timeout=10)[0].decode()
    assert "call consumer=alice tool=search outcome=ok" in output
    assert "access denied" in output
    for leak in ("zebraquerymarker", "zebrapathmarker", "zebratextmarker", "zebrafile", tokens["alice"],
                 tokens["bob"], db.dsn("gate_alice"), db.cluster.logins["gate_alice"][1],
                 db.cluster.logins["gate_bob"][1]):
        assert leak not in output


def test_interleaved_consumers_never_swap_identity(server):
    base, tokens, _, db = server

    def one(i):
        name = ("alice", "bob")[i % 2]
        arguments = {"text": f"note from {name} number {i}", "target_path": f"Projects/c{i}.md"}
        result = tool(base, tokens[name], "propose", arguments, rid=i + 10)
        assert not result.get("isError"), result
        return name, json.loads(result["content"][0]["text"])["id"]

    with ThreadPoolExecutor(max_workers=8) as pool:
        done = list(pool.map(one, range(24)))
    recorded = dict(db.run("admin", "SELECT id, consumer FROM mg.proposals"))
    assert len(recorded) == 24
    for name, proposal_id in done:
        assert recorded[proposal_id] == db.role(f"gate_{name}")
    for name in ("alice", "bob"):
        mine = json.loads(tool(base, tokens[name], "my_proposals", {})["content"][0]["text"])["proposals"]
        assert sorted(p["id"] for p in mine) == sorted(i for n, i in done if n == name)


def test_get_on_the_mcp_endpoint_is_refused_at_once(server):
    base, tokens, _, _ = server
    started = time.monotonic()
    response = httpx.get(f"{base}/mcp", headers={"Authorization": f"Bearer {tokens['alice']}",
                                                 "Accept": "text/event-stream"}, timeout=5)
    assert response.status_code == 405 and response.headers["allow"] == "POST"
    assert time.monotonic() - started < 3  # no idle event stream is held open
