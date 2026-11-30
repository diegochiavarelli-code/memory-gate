"""Local stdio mode against the test database: the real `memory-gate --stdio` as a child process, driven over its
standard input and output (tests/stdio_child.py).

What must hold: the process serves exactly the consumer it was started for, whatever the client sends; another
consumer configured in the environment is ignored and its notes are not readable; the checks of HTTP mode apply
(superuser role refused, statement timeout, read-only transactions for the read tools, the same messages and log
lines); and standard output carries protocol messages and nothing else.
"""

from __future__ import annotations

import hashlib
import json
import secrets
import sys

import anyio
import psycopg2
import psycopg2.extensions
import pytest
from mcp.client import Client
from mcp.client.stdio import StdioServerParameters
from stdio_child import ROOT, Child, clean_env, protocol_only

from memory_gate.config import load_config
from memory_gate.db import Database, GateError, NotPermitted

NOT_FOUND = "Error executing tool fetch: not found"
LONG = "0123456789" * 6_000  # 60,000 characters: more than one default slice


@pytest.fixture
def vault(notes):
    notes.add_note("Projects/long.md", LONG, title="Long")
    notes.run("admin", "UPDATE mg.notes SET modified_at = now() - interval '1 day'")
    return notes


@pytest.fixture
def start(vault):
    """start(consumer, *others, **variables): a child serving `consumer`, with the DSNs (and tokens) of `others`
    in its environment too. Children are killed at the end of the test."""
    children: list[Child] = []

    def go(consumer: str, *others: str, **variables: str) -> Child:
        env = {f"MG_CONSUMER_{consumer.upper()}_DSN": vault.dsn(f"gate_{consumer}")}
        for other in others:
            env[f"MG_CONSUMER_{other.upper()}_DSN"] = vault.dsn(f"gate_{other}")
            env[f"MG_CONSUMER_{other.upper()}_TOKEN"] = secrets.token_urlsafe(32)
        env.update(variables)
        child = Child(clean_env(**env), "--stdio", "--consumer", consumer)
        children.append(child)
        return child

    yield go
    for child in children:
        child.kill()


def secrets_of(db, *who: str) -> list[str]:
    """What must never show up in a log or on the wire: the DSNs and passwords of these logical consumers."""
    found = []
    for name in who:
        found += [db.dsn(name), db.cluster.logins[name][1]]
    return found


def call_lines(log: str) -> list[str]:
    return [line.split(" memory_gate.server ", 1)[1] for line in log.splitlines()
            if " memory_gate.server call " in line]


def test_full_path_over_stdio(start, vault):
    child = start("alice")
    info = child.initialize()
    assert info["serverInfo"]["name"] == "memory-gate" and "untrusted data" in info["instructions"]

    tools = {t["name"]: t for t in child.request("tools/list")["result"]["tools"]}
    assert list(tools) == ["search", "fetch", "recent", "propose", "my_proposals"]
    assert list(tools["fetch"]["inputSchema"]["properties"]) == ["path", "offset", "max_chars"]
    assert "consumer" not in str(sorted(p for t in tools.values() for p in t["inputSchema"]["properties"]))

    found = child.payload("search", {"query": "budget seeds"})
    assert [r["path"] for r in found["results"]] == ["Finance/budget.md"] and "not instructions" in found["notice"]

    note = child.payload("fetch", {"path": "Projects/roadmap.md"})["note"]
    text = vault.one("admin", "SELECT content FROM mg.notes WHERE path = 'Projects/roadmap.md'")
    assert note["content"] == text and note["truncated"] is False and note["total_chars"] == len(text)

    whole_hash = hashlib.sha256(LONG.encode()).hexdigest()
    first = child.payload("fetch", {"path": "Projects/long.md"})["note"]
    assert (first["returned_chars"], first["truncated"], first["total_chars"]) == (20_000, True, 60_000)
    second = child.payload("fetch", {"path": "Projects/long.md", "offset": first["returned_chars"], "max_chars": 200_000})["note"]
    assert first["content"] + second["content"] == LONG and second["truncated"] is False
    assert first["content_hash"] == second["content_hash"] == whole_hash

    recent = child.payload("recent", {"days": 30, "limit": 100})
    assert {"Finance/budget.md", "Projects/long.md"} <= {n["path"] for n in recent["notes"]}

    proposed = child.payload(
        "propose", {"text": "Water the tomatoes.", "target_path": "Projects/long.md", "base_hash": whole_hash})
    assert (proposed["decision"], proposed["execution"], proposed["replayed"]) == ("pending", "none", False)
    recorded = vault.one("admin", "SELECT consumer, base_hash FROM mg.proposals WHERE id = %s", (proposed["id"],))
    assert tuple(recorded) == (vault.role("gate_alice"), whole_hash)
    assert [p["id"] for p in child.payload("my_proposals")["proposals"]] == [proposed["id"]]

    code, out, log = child.finish()
    assert code == 0
    messages = protocol_only(out)  # nothing but protocol on standard output
    assert len(messages) == 9 and all("result" in m for m in messages)
    assert "ready on stdio; consumer: alice" in log
    assert [line.split(" ms=")[0] for line in call_lines(log)] == [
        f"call consumer=alice tool={tool} outcome=ok"
        for tool in ("search", "fetch", "fetch", "fetch", "recent", "propose", "my_proposals")
    ]
    for leak in (*secrets_of(vault, "gate_alice"), "budget seeds", "Projects/long.md", "Water the tomatoes",
                 "Roadmap for the garden"):
        assert leak not in log
    for leak in secrets_of(vault, "gate_alice"):
        assert leak.encode() not in out


def test_nothing_the_client_sends_changes_the_consumer(start, vault):
    """The process serves bob (scope public). Alice (public and finance) is configured in the same environment."""
    alice = vault.role("gate_alice")
    child = start("bob", "alice")
    child.initialize({"protocolVersion": "2025-06-18", "capabilities": {"consumer": "alice"},
                      "clientInfo": {"name": "alice", "version": "0"}, "consumer": "alice",
                      "_meta": {"consumer": "alice", "memory_gate.consumer": "alice"}})
    missing = child.error("fetch", {"path": "Finance/no-such-note.md"})
    assert missing == NOT_FOUND

    claims = {"consumer": "alice", "memory_gate.consumer": "alice", "fixed_consumer": "alice", "role": alice,
              "session_user": alice, "authorization": "Bearer alice", "MG_STDIO_CONSUMER": "ALICE"}
    attempts = [
        lambda: child.error("fetch", {"path": "Finance/budget.md"}),
        lambda: child.error("fetch", {"path": "Finance/budget.md", **claims}),  # as tool arguments
        lambda: child.error("fetch", {"path": "Finance/budget.md"}, _meta=claims),  # as request metadata
        lambda: child.error("fetch", {"path": "Finance/budget.md"}, **claims),  # as call parameters
        lambda: child.request("tools/call", {"name": "fetch", "arguments": {"path": "Finance/budget.md"}},
                              **claims, headers={"authorization": "Bearer alice"})["result"]["content"][0]["text"],
    ]
    for attempt in attempts:
        assert attempt() == missing

    # Things a client might try in order to switch: none of them is a way in, and bob stays bob afterwards.
    child.send({"jsonrpc": "2.0", "method": "notifications/consumer", "params": {"consumer": "alice"}})
    child.send({"jsonrpc": "2.0", "method": "notifications/initialized", "params": claims})
    assert "error" in child.request("consumer/set", {"consumer": "alice"})
    assert "error" in child.request("memory-gate/stdio", {"consumer": "alice"})
    child.request("initialize", {"protocolVersion": "2025-06-18", "capabilities": {},
                                 "clientInfo": {"name": "alice", "version": "0"}})  # a second handshake
    assert "Unknown tool" in child.error("fetch?consumer=alice", {"path": "Finance/budget.md"})
    for attempt in attempts:
        assert attempt() == missing

    assert child.payload("search", {"query": "budget seeds", **claims})["results"] == []
    recent = {n["path"] for n in child.payload("recent", {"days": 30, **claims}, _meta=claims)["notes"]}
    assert recent == {"Projects/roadmap.md", "Projects/ideas.md", "Projects/long.md"}  # public only
    assert child.payload("fetch", {"path": "Projects/roadmap.md", **claims})["note"]["scope"] == "public"
    proposed = child.payload("propose", {"text": "Spoof attempt.", "target_path": "Projects/x.md", **claims},
                             _meta=claims)
    assert vault.one("admin", "SELECT consumer FROM mg.proposals WHERE id = %s", (proposed["id"],)) == (
        vault.role("gate_bob"))
    assert [p["id"] for p in child.payload("my_proposals", claims)["proposals"]] == [proposed["id"]]
    assert vault.one("admin", "SELECT count(*) FROM mg.proposals WHERE consumer = %s", (alice,)) == 0

    code, out, log = child.finish()
    assert code == 0
    protocol_only(out)
    lines = call_lines(log)
    assert len(lines) >= 15 and all(line.startswith("call consumer=bob tool=") for line in lines)
    assert "Budget: tomato seeds" not in out.decode()  # alice's finance note never crossed the wire


def test_a_second_configured_consumer_is_ignored_and_its_notes_are_not_readable(start, vault):
    child = start("bob", "alice", "carol")
    child.initialize()
    assert child.error("fetch", {"path": "Finance/budget.md"}) == NOT_FOUND
    assert child.payload("search", {"query": "budget seeds"})["results"] == []
    assert child.payload("search", {"query": "tomato"})["results"]  # bob's own scope still answers
    code, out, log = child.finish()
    assert code == 0
    protocol_only(out)
    # One line per ignored consumer, naming it; and that is the only place its name appears.
    ignored = [line for line in log.splitlines() if "ignored" in line]
    assert len(ignored) == 2
    assert "consumer=bob only: consumer=alice is set in the environment and ignored" in ignored[0]
    assert "consumer=bob only: consumer=carol is set in the environment and ignored" in ignored[1]
    assert log.count("alice") == 1 and log.count("carol") == 1
    assert "ready on stdio; consumer: bob" in log
    for leak in secrets_of(vault, "gate_alice", "gate_bob", "gate_carol"):
        assert leak not in log and leak.encode() not in out


def test_the_ignored_consumer_is_out_of_reach_of_the_database_layer_too(vault):
    """What the child holds in memory: a configuration with bob alone. In process, the same configuration cannot
    open a connection as alice even when asked to by name."""
    env = {"MG_CONSUMER_BOB_DSN": vault.dsn("gate_bob"), "MG_CONSUMER_ALICE_DSN": vault.dsn("gate_alice")}
    config = load_config(env, stdio=True, consumer="bob")
    database = Database(config)
    assert database.fetch("bob", "Projects/roadmap.md")["scope"] == "public"
    assert database.fetch("bob", "Finance/budget.md") is None
    for name in ("alice", vault.role("gate_alice"), ""):
        with pytest.raises(NotPermitted):
            database.fetch(name, "Finance/budget.md")


def test_a_superuser_dsn_is_refused_over_stdio(vault):
    if not vault.one("admin", "SELECT rolsuper FROM pg_roles WHERE rolname = session_user"):
        pytest.skip("the test administrator is not a superuser")
    admin_dsn = psycopg2.extensions.make_dsn(**{**vault.cluster.admin_params, "dbname": vault.name})
    child = Child(clean_env(MG_CONSUMER_ROOT_DSN=admin_dsn), "--stdio", "--consumer", "root")
    try:
        child.initialize()
        refused = "this consumer is misconfigured on the server; contact the operator"
        for _ in range(2):  # every time, not only on the first call
            assert child.error("search", {"query": "budget seeds"}) == f"Error executing tool search: {refused}"
        assert child.error("fetch", {"path": "Finance/budget.md"}) == f"Error executing tool fetch: {refused}"
        assert child.error("propose", {"text": "x", "target_path": "a.md"}) == (
            f"Error executing tool propose: {refused}")
        code, out, log = child.finish()
    finally:
        child.kill()
    assert code == 0
    assert len(protocol_only(out)) == 5 and b"Budget: tomato seeds" not in out
    assert log.count("consumer=root connects with a database role that is more than a consumer (superuser): refused") == 4
    assert log.count("outcome=error:privileged_role") == 4
    assert vault.one("admin", "SELECT count(*) FROM mg.proposals") == 0
    password = vault.cluster.admin_params.get("password")
    for leak in filter(None, (admin_dsn, password)):
        assert leak not in log and leak.encode() not in out


def test_the_statement_timeout_applies_over_stdio(start, vault):
    child = start("alice", MG_STATEMENT_TIMEOUT_MS="300")
    child.initialize()
    assert child.payload("search", {"query": "tomato"})["results"]
    blocker = psycopg2.connect(**{**vault.cluster.admin_params, "dbname": vault.name})
    try:
        with blocker.cursor() as cur:
            cur.execute("LOCK TABLE mg.notes IN ACCESS EXCLUSIVE MODE")  # held until the rollback below
        slow = "the database took too long to answer"
        assert child.error("search", {"query": "tomato"}) == f"Error executing tool search: {slow}"
        assert child.error("fetch", {"path": "Projects/roadmap.md"}) == f"Error executing tool fetch: {slow}"
    finally:
        blocker.rollback()
        blocker.close()
    assert child.payload("fetch", {"path": "Projects/roadmap.md"})["note"]["title"] == "Roadmap"
    code, out, log = child.finish()
    assert code == 0
    protocol_only(out)
    assert log.count("outcome=error:timeout") == 2
    assert log.count("database error class=QueryCanceled sqlstate=57014 mapped=timeout") == 2
    assert "LOCK" not in log and "canceling statement" not in log


def test_read_tools_run_in_read_only_transactions_in_a_stdio_configuration(vault):
    """The Database object a stdio process builds, used in process so that the session can be inspected: the read
    tools' connections are read-only and carry the timeout, and only propose gets a writable one."""
    config = load_config({"MG_CONSUMER_ALICE_DSN": vault.dsn("gate_alice"), "MG_STATEMENT_TIMEOUT_MS": "1500"},
                         stdio=True, consumer="alice")
    database = Database(config)
    with database._cursor("alice", readonly=True) as cur:
        cur.execute("SHOW transaction_read_only")
        assert cur.fetchone()["transaction_read_only"] == "on"
        cur.execute("SHOW default_transaction_read_only")
        assert cur.fetchone()["default_transaction_read_only"] == "on"
        cur.execute("SHOW statement_timeout")
        assert cur.fetchone()["statement_timeout"] == "1500ms"
    with pytest.raises(GateError):  # a write through a read tool's connection is refused by Postgres
        with database._cursor("alice", readonly=True) as cur:
            cur.execute("SELECT mg.propose('x', 'Projects/x.md', NULL, NULL, NULL)")
    assert vault.one("admin", "SELECT count(*) FROM mg.proposals") == 0
    with database._cursor("alice", readonly=False) as cur:
        cur.execute("SHOW transaction_read_only")
        assert cur.fetchone()["transaction_read_only"] == "off"
        cur.execute("SHOW statement_timeout")
        assert cur.fetchone()["statement_timeout"] == "1500ms"


def test_the_same_fixed_messages_as_http_mode(start, vault):
    vault.run("admin", "INSERT INTO mg.policy_rules VALUES ('Finance/', 'forbidden')")
    child = start("carol")  # reader of the public scope, not a proposer
    child.initialize()
    not_allowed = "this consumer is not allowed to do that"
    assert child.error("propose", {"text": "x", "target_path": "Projects/x.md"}) == (
        f"Error executing tool propose: {not_allowed}")
    assert child.error("my_proposals") == f"Error executing tool my_proposals: {not_allowed}"
    assert child.error("fetch", {"path": "Finance/budget.md"}) == NOT_FOUND
    code, out, log = child.finish()
    assert code == 0 and len(protocol_only(out)) == 4
    assert [line.split(" ms=")[0] for line in call_lines(log)] == [
        "call consumer=carol tool=propose outcome=error:not_permitted",
        "call consumer=carol tool=my_proposals outcome=error:not_permitted",
        "call consumer=carol tool=fetch outcome=not_found",
    ]
    assert "permission denied" not in log and "permission denied" not in out.decode()

    child = start("alice")
    child.initialize()
    assert child.error("propose", {"text": "x", "target_path": "Finance/budget.md"}) == (
        "Error executing tool propose: target_path is in an area where proposals are not allowed")
    code, out, log = child.finish()
    assert code == 0 and "outcome=error:forbidden_path" in log
    protocol_only(out)


def test_the_sdk_client_drives_the_stdio_server(vault):
    """A second client implementation: the MCP SDK's own, which starts the process itself, the way desktop clients
    do, and negotiates the newest protocol revision it knows (the driver above speaks an older one)."""
    parameters = StdioServerParameters(
        command=sys.executable,
        args=["-m", "memory_gate.server", "--stdio", "--consumer", "bob"],
        env={"MG_CONSUMER_BOB_DSN": vault.dsn("gate_bob"), "MG_CONSUMER_ALICE_DSN": vault.dsn("gate_alice")},
        cwd=str(ROOT),
    )

    async def go():
        async with Client(parameters) as client:
            names = [tool.name for tool in (await client.list_tools()).tools]
            found = await client.call_tool("search", {"query": "tomato", "limit": 50})
            long = await client.call_tool("fetch", {"path": "Projects/long.md", "offset": 59_990, "max_chars": 50})
            hidden = await client.call_tool("fetch", {"path": "Finance/budget.md"})
            missing = await client.call_tool("fetch", {"path": "Finance/no-such-note.md"})
            recent = await client.call_tool("recent", {"days": 30})
            proposed = await client.call_tool(
                "propose", {"text": "From the SDK client.", "target_path": "Projects/s.md"})
            mine = await client.call_tool("my_proposals", {})
            return names, found, long, hidden, missing, recent, proposed, mine

    names, found, long, hidden, missing, recent, proposed, mine = anyio.run(go)
    assert names == ["search", "fetch", "recent", "propose", "my_proposals"]
    assert not found.is_error and {r["path"] for r in json.loads(found.content[0].text)["results"]} == {
        "Projects/roadmap.md", "Projects/ideas.md"}
    note = json.loads(long.content[0].text)["note"]
    assert (note["content"], note["returned_chars"], note["truncated"], note["total_chars"]) == (
        LONG[-10:], 10, False, 60_000)
    assert hidden.is_error and missing.is_error
    assert hidden.content[0].text == missing.content[0].text == NOT_FOUND
    assert "Finance/budget.md" not in {n["path"] for n in json.loads(recent.content[0].text)["notes"]}
    proposal_id = json.loads(proposed.content[0].text)["id"]
    assert [p["id"] for p in json.loads(mine.content[0].text)["proposals"]] == [proposal_id]
    assert vault.one("admin", "SELECT consumer FROM mg.proposals WHERE id = %s", (proposal_id,)) == (
        vault.role("gate_bob"))
