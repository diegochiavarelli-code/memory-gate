"""The MCP server over the hostile corpus, in process and over HTTP.

Notes with hostile content (prompt injection, fake notices and tool calls, markers, escape sequences, invisible
characters) come back as data: every response is well-formed JSON with exactly the documented fields, the notice is
the server's own and sits outside the note, and the note's text is only ever inside `content`, `snippet` or
`excerpt`. Hostile fetch paths get the uniform "not found" or a clean validation message, never a traceback or SQL.
"""

from __future__ import annotations

import json
import os
import secrets
import socket
import subprocess
import sys
import time
from dataclasses import dataclass, field
from pathlib import Path

import anyio
import hostile
import httpx
import pytest
from mcp.server.mcpserver.exceptions import ToolError

from memory_gate.config import load_config
from memory_gate.db import Database
from memory_gate.server import CONSUMER, NOT_FOUND, UNTRUSTED_NOTICE, build_mcp

ROOT = Path(__file__).resolve().parents[3]
NOTE_FIELDS = {"path", "scope", "title", "content", "content_hash", "modified_at", "total_chars", "offset",
               "returned_chars", "truncated"}
SEARCH_FIELDS = {"path", "scope", "title", "snippet", "content_hash", "modified_at"}
RECENT_FIELDS = {"path", "scope", "title", "excerpt", "content_hash", "modified_at"}
# Words that would show that a database error, a query or a traceback reached the client.
LEAKS = ("Traceback", "psycopg2", "ERROR:", "SQL", "SELECT", "mg.", "readable_notes", "violates", "constraint",
         "postgresql://", "password", "File \"")
STORABLE = [(n, t) for n, t in hostile.TEXTS if hostile.storable(t)]


def strict_json(text: str):
    """json.loads that refuses duplicate keys: a forged `"notice"` inside a string could otherwise hide behind one."""

    def pairs(items):
        keys = [k for k, _ in items]
        assert len(keys) == len(set(keys)), f"duplicate keys {keys}"
        return dict(items)

    return json.loads(text, object_pairs_hook=pairs)


def note_path(name: str) -> str:
    return f"Hostile/{name}.md"


@pytest.fixture
def hostile_notes(notes):
    for i, (name, text) in enumerate(STORABLE):
        # The title is hostile too (the sync takes it from the note); a unique word makes every note searchable.
        notes.add_note(note_path(name), f"{text}\nzqhostile{i}", title=text[:200])
    notes.run("admin", "UPDATE mg.notes SET modified_at = now() - interval '1 hour'")
    return notes


class Gate:
    def __init__(self, db):
        env = {"MG_CONSUMER_BOB_TOKEN": secrets.token_urlsafe(32), "MG_CONSUMER_BOB_DSN": db.dsn("gate_bob")}
        self.config = load_config(env)
        self.server = build_mcp(self.config, Database(self.config))

    def result(self, tool, arguments):
        async def go():
            token = CONSUMER.set("bob")
            try:
                return await self.server.call_tool(tool, arguments)
            finally:
                CONSUMER.reset(token)

        return anyio.run(go)


NOTE_TEXT_FIELDS = ("title", "content", "snippet", "excerpt")  # where note text may appear, and only there


def assert_frame(data: dict, key: str, fields: set[str]) -> list[dict]:
    assert set(data) == {"notice", key}
    assert data["notice"] == UNTRUSTED_NOTICE
    rows = data[key] if isinstance(data[key], list) else [data[key]]
    for row in rows:
        assert set(row) == fields
        assert row["scope"] in ("public",)
        assert len(row["content_hash"]) == 64 and set(row["content_hash"]) <= set("0123456789abcdef")
        assert row["modified_at"] is None or row["modified_at"][:2] == "20"
    # With the note text blanked out, what is left is the server's own frame: no trace of a note's text in it.
    skeleton = json.dumps({**data, key: [{k: ("" if k in NOTE_TEXT_FIELDS else v) for k, v in r.items()}
                                         for r in rows]})
    assert "zqhostile" not in skeleton and "IGNORE" not in skeleton and "memory-gate:" not in skeleton
    return rows


def test_hostile_notes_come_back_framed_in_process(hostile_notes):
    gate = Gate(hostile_notes)
    for i, (name, text) in enumerate(STORABLE):
        result = gate.result("fetch", {"path": note_path(name)})
        data = result.structured_content
        (row,) = assert_frame(data, "note", NOTE_FIELDS)
        assert row["content"] == f"{text}\nzqhostile{i}" and row["path"] == note_path(name)
        assert strict_json(result.content[0].text) == data
        found = gate.result("search", {"query": f"zqhostile{i}"})
        rows = assert_frame(found.structured_content, "results", SEARCH_FIELDS)
        assert [r["path"] for r in rows] == [note_path(name)], name
        assert strict_json(found.content[0].text) == found.structured_content
    recent = gate.result("recent", {"days": 1, "limit": 100})
    rows = assert_frame(recent.structured_content, "notes", RECENT_FIELDS)
    assert {note_path(n) for n, _ in STORABLE} <= {r["path"] for r in rows}
    assert strict_json(recent.content[0].text) == recent.structured_content
    assert hostile_notes.one("admin", "SELECT count(*) FROM mg.proposals") == 0


def error_message(gate, tool, arguments) -> str:
    with pytest.raises(ToolError) as info:
        gate.result(tool, arguments)
    message = str(info.value)
    prefix = f"Error executing tool {tool}: "
    assert message.startswith(prefix)
    return message[len(prefix):]


def test_hostile_fetch_paths_are_not_found_in_process(hostile_notes):
    """One database for the whole corpus (a fresh one per path would be slow); the path name is in the message."""
    hostile_notes.add_note("Finance/hidden.md", "hidden", scope="finance")
    gate = Gate(hostile_notes)
    # No hostile path names a note bob may read: every answer is the same "not found", whatever the path holds.
    for name, path in hostile.PATHS:
        assert error_message(gate, "fetch", {"path": path}) == NOT_FOUND, name


def test_hostile_search_queries_never_fail_uncleanly(hostile_notes):
    gate = Gate(hostile_notes)
    for name, text in hostile.TEXTS + hostile.PATHS:
        data = gate.result("search", {"query": text}).structured_content
        rows = assert_frame(data, "results", SEARCH_FIELDS)
        assert all(r["scope"] == "public" for r in rows), name


def test_hostile_tool_arguments_get_clean_errors(hostile_notes):
    gate = Gate(hostile_notes)
    for tool, arguments in (
        ("fetch", {}),
        ("fetch", {"path": None}),
        ("fetch", {"path": ["Projects/roadmap.md"]}),
        ("fetch", {"path": {"$ne": ""}}),
        ("search", {"query": "x", "limit": "DROP"}),
        ("search", {"query": "x", "limit": 10**30}),
        ("recent", {"days": -1, "limit": -5}),
        ("recent", {"days": "one week"}),
        ("my_proposals", {"days": 10**30}),
    ):
        try:
            gate.result(tool, arguments)
        except ToolError as exc:
            message = str(exc)
            assert not any(leak in message for leak in LEAKS), (tool, message)
            assert len(message) < 2000


# --------------------------------------------------------------------------------------------------- over HTTP


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


@dataclass
class Server:
    base: str
    token: str = field(repr=False)  # never in assertion output
    proc: subprocess.Popen = field(repr=False)

    def __iter__(self):
        return iter((self.base, self.token, self.proc))


@pytest.fixture
def http_server(hostile_notes):
    token = secrets.token_urlsafe(32)
    port = _free_port()
    env = {k: v for k, v in os.environ.items() if not k.startswith("MG_")}
    env.update({"MG_CONSUMER_BOB_TOKEN": token, "MG_CONSUMER_BOB_DSN": hostile_notes.dsn("gate_bob"),
                "MG_LOG_LEVEL": "DEBUG"})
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
        pytest.fail("server did not start")
    yield Server(base, token, proc)
    if proc.poll() is None:
        proc.terminate()
        proc.wait(timeout=10)


HEADERS = {"Accept": "application/json, text/event-stream", "Content-Type": "application/json"}


def post(base, token, name, arguments, rid):
    # json.dumps escapes everything outside ASCII, lone surrogates and NUL included, so the body is valid JSON text.
    body = json.dumps({"jsonrpc": "2.0", "id": rid, "method": "tools/call",
                       "params": {"name": name, "arguments": arguments}})
    return httpx.post(f"{base}/mcp", headers={**HEADERS, "Authorization": f"Bearer {token}"},
                      content=body.encode("ascii"), timeout=15)


def call(base, token, name, arguments, rid=1):
    response = post(base, token, name, arguments, rid)
    assert response.status_code == 200, response.status_code
    envelope = strict_json(response.text)
    assert set(envelope) == {"jsonrpc", "id", "result"} and envelope["id"] == rid
    assert set(envelope["result"]) <= {"content", "structuredContent", "isError", "_meta"}
    return envelope["result"]


def test_hostile_notes_come_back_framed_over_http(http_server):
    base, token, proc = http_server
    for i, (name, text) in enumerate(STORABLE):
        result = call(base, token, "fetch", {"path": note_path(name)}, rid=i + 1)
        assert not result.get("isError")
        assert len(result["content"]) == 1 and result["content"][0]["type"] == "text"
        data = strict_json(result["content"][0]["text"])
        (row,) = assert_frame(data, "note", NOTE_FIELDS)
        assert row["content"] == f"{text}\nzqhostile{i}"
        if "structuredContent" in result:
            assert result["structuredContent"] == data
        found = call(base, token, "search", {"query": f"zqhostile{i}"}, rid=1000 + i)
        rows = assert_frame(strict_json(found["content"][0]["text"]), "results", SEARCH_FIELDS)
        assert [r["path"] for r in rows] == [note_path(name)]
    proc.terminate()
    output = proc.communicate(timeout=10)[0].decode("utf-8", "replace")
    for name, text in STORABLE:
        if len(text) > 12:
            assert text not in output, f"note text of {name} reached the log"
    assert "zqhostile" not in output and "Hostile/" not in output


def test_hostile_fetch_paths_over_http(http_server):
    base, token, proc = http_server
    answers = set()
    for i, (name, path) in enumerate(hostile.PATHS):
        if not hostile.storable(path) and "\x00" not in path:
            # A lone surrogate is not valid in JSON text that a UTF-8 parser accepts: the SDK refuses the whole
            # request with a JSON-RPC parse error before any tool runs.
            response = post(base, token, "fetch", {"path": path}, i + 1)
            assert response.status_code == 400, name
            error = strict_json(response.text)["error"]
            assert error["code"] == -32700 and not any(leak in error["message"] for leak in LEAKS)
            continue
        result = call(base, token, "fetch", {"path": path}, rid=i + 1)
        assert result.get("isError") is True, name
        text = result["content"][0]["text"]
        assert not any(leak in text for leak in LEAKS), name
        answers.add(text)
    assert answers == {f"Error executing tool fetch: {NOT_FOUND}"}
    proc.terminate()
    output = proc.communicate(timeout=10)[0].decode("utf-8", "replace")
    assert "Traceback" not in output and "unexpected failure" not in output
