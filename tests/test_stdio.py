"""Local stdio mode, without a database: the fixed consumer, the two identity modes that cannot be mixed, the
refusals at start, and standard output that carries the protocol and nothing else.

The child-process tests run the real `memory-gate --stdio` (tests/stdio_child.py). The tests against a database
are in tests/db/test_server_stdio.py.
"""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace

import anyio
import pytest
from mcp.server.mcpserver.exceptions import ToolError
from stdio_child import COMMAND, ROOT, Child, clean_env, protocol_only

from memory_gate.config import Config, ConfigError, Consumer, load_config
from memory_gate.db import Database, NotPermitted
from memory_gate.server import (
    CONSUMER,
    SCOPE_KEY,
    BearerAuth,
    build_mcp,
    create_app,
    fixed_consumer_identity,
    serve_stdio,
)

TOKEN_A = "alice-" + "a" * 40
TOKEN_B = "bob-" + "b" * 40
DSN_A = "host=db.example.test dbname=vault user=alice password=secret-a"
DSN_B = "host=db.example.test dbname=vault user=bob password=secret-b"
# A port nothing listens on: the database is "down" without waiting for a timeout.
DSN_DOWN = "host=127.0.0.1 port=1 dbname=vault user=alice password=topsecretvalue"
ALL_TOOLS = (
    ("search", {"query": "tomato", "limit": 3}),
    ("fetch", {"path": "Projects/roadmap.md", "offset": 0, "max_chars": 10}),
    ("recent", {"days": 3, "limit": 2}),
    ("propose", {"text": "Water the tomatoes.", "target_path": "Projects/garden.md"}),
    ("my_proposals", {"days": 3}),
)


def http_config() -> Config:
    return load_config({"MG_CONSUMER_ALICE_TOKEN": TOKEN_A, "MG_CONSUMER_ALICE_DSN": DSN_A,
                        "MG_CONSUMER_BOB_TOKEN": TOKEN_B, "MG_CONSUMER_BOB_DSN": DSN_B})


def stdio_config(consumer: str = "alice") -> Config:
    env = {"MG_CONSUMER_ALICE_DSN": DSN_A, "MG_CONSUMER_BOB_DSN": DSN_B, "MG_CONSUMER_BOB_TOKEN": TOKEN_B}
    return load_config(env, stdio=True, consumer=consumer)


class Recorder:
    """Stands in for the Database: records which consumer each call ran as."""

    def __init__(self) -> None:
        self.calls: list[tuple[str, str]] = []

    def search(self, consumer, query, limit=10):
        self.calls.append(("search", consumer))
        return []

    def fetch(self, consumer, path, offset=0, max_chars=20_000):
        self.calls.append(("fetch", consumer))
        return None

    def recent(self, consumer, days=7, limit=20):
        self.calls.append(("recent", consumer))
        return []

    def propose(self, consumer, proposal):
        self.calls.append(("propose", consumer))
        return {"id": 1, "replayed": True}

    def my_proposals(self, consumer, days=7):
        self.calls.append(("my_proposals", consumer))
        return []


def call(server, tool, arguments, as_variable=None):
    """Call a tool in process, optionally with the HTTP middleware's context variable set."""

    async def go():
        token = CONSUMER.set(as_variable)
        try:
            return await server.call_tool(tool, arguments)
        finally:
            CONSUMER.reset(token)

    return anyio.run(go)


# ------------------------------------------------------------------------------- the two modes cannot be mixed


def test_a_fixed_consumer_never_builds_an_http_server():
    with pytest.raises(ValueError, match="per-request identity"):
        build_mcp(stdio_config(), Recorder(), require_request=True, fixed_consumer="alice")
    with pytest.raises(ValueError, match="per-request identity"):
        build_mcp(http_config(), Recorder(), require_request=True, fixed_consumer="alice")
    # A fixed consumer needs a stdio configuration: over an HTTP one the Database would hold every consumer's DSN.
    with pytest.raises(ValueError, match="stdio configuration"):
        build_mcp(http_config(), Recorder(), fixed_consumer="alice")
    with pytest.raises(ValueError, match="stdio configuration"):
        build_mcp(stdio_config("alice"), Recorder(), fixed_consumer="bob")
    with pytest.raises(ValueError, match="stdio configuration"):
        build_mcp(stdio_config("alice"), Recorder(), fixed_consumer="")


def test_a_stdio_configuration_never_builds_a_per_request_server_or_an_http_app():
    for require_request in (False, True):
        with pytest.raises(ValueError, match="fixed consumer"):
            build_mcp(stdio_config(), Recorder(), require_request=require_request)
    with pytest.raises(ConfigError, match="cannot be served over HTTP"):
        create_app(stdio_config())
    with pytest.raises(ConfigError):
        serve_stdio(http_config(), sys.stderr)  # and the other way round: stdio never serves an HTTP configuration


def test_the_http_middleware_refuses_a_consumer_without_a_token():
    async def app(scope, receive, send):
        raise AssertionError("never reached")

    for tokens in ({"alice": ""}, {"alice": TOKEN_A, "bob": ""}, {"alice": "short"}, {}):
        with pytest.raises(ValueError, match="needs a token"):
            BearerAuth(app, tokens)
    with pytest.raises(ConfigError):  # and no configuration with such a consumer exists outside stdio mode
        Config(consumers=(Consumer("alice", "", DSN_A),))


# ---------------------------------------------------------------------------------------- the fixed consumer


def _with_request(scope):
    return SimpleNamespace(request_context=SimpleNamespace(request=SimpleNamespace(scope=scope)))


class _NoRequest:
    @property
    def request_context(self):
        raise ValueError("Context is not available outside of a request")


def test_fixed_identity_is_the_fixed_consumer_or_nothing():
    assert fixed_consumer_identity(None, "alice") == "alice"
    assert fixed_consumer_identity(_NoRequest(), "alice") == "alice"
    assert fixed_consumer_identity(SimpleNamespace(request_context=SimpleNamespace(request=None)), "alice") == "alice"
    # A transport request attached to the call means HTTP reached a server built for stdio: refused, whatever the
    # request claims, the fixed consumer's own name included.
    for scope in ({}, {SCOPE_KEY: "bob"}, {SCOPE_KEY: "alice"}):
        assert fixed_consumer_identity(_with_request(scope), "alice") is None
    # So does the context variable of the HTTP middleware, whoever it names.
    for name in ("bob", "alice", ""):
        token = CONSUMER.set(name)
        try:
            assert fixed_consumer_identity(None, "alice") is None
            assert fixed_consumer_identity(_NoRequest(), "alice") is None
        finally:
            CONSUMER.reset(token)


def test_every_tool_of_a_fixed_server_runs_as_the_fixed_consumer(caplog):
    caplog.set_level("INFO")
    recorder = Recorder()
    server = build_mcp(stdio_config("alice"), recorder, fixed_consumer="alice")
    for tool, arguments in ALL_TOOLS:
        try:
            call(server, tool, {**arguments, "consumer": "bob", "fixed_consumer": "bob", "_meta": {"consumer": "bob"}})
        except ToolError as exc:
            assert str(exc) == "Error executing tool fetch: not found"
    assert recorder.calls == [(tool, "alice") for tool, _ in ALL_TOOLS]
    lines = [r.getMessage() for r in caplog.records if r.name == "memory_gate.server"]
    assert len(lines) == 5 and all(line.startswith("call consumer=alice tool=") for line in lines)


def test_a_fixed_server_refuses_calls_that_carry_the_http_identity(caplog):
    caplog.set_level("INFO")
    recorder = Recorder()
    server = build_mcp(stdio_config("alice"), recorder, fixed_consumer="alice")
    for name in ("bob", "alice"):
        for tool, arguments in ALL_TOOLS:
            with pytest.raises(ToolError) as info:
                call(server, tool, arguments, as_variable=name)
            assert str(info.value) == f"Error executing tool {tool}: not authenticated"
    assert recorder.calls == []  # no tool ran, as bob or as anyone
    lines = [r.getMessage() for r in caplog.records if r.name == "memory_gate.server"]
    # The log names the consumer the process serves, never the one the stray variable named.
    assert len(lines) == 10 and all("consumer=alice" in line and "outcome=error:no_consumer" in line for line in lines)


def test_a_fixed_server_exposed_over_http_by_mistake_runs_no_tool(caplog):
    """Not something the package does (create_app refuses a stdio configuration). If someone wrapped a server
    built for stdio in the SDK's HTTP application, without any access control, the calls would arrive with a
    transport request attached: every one is refused, none runs as the fixed consumer."""
    from mcp.server.transport_security import TransportSecuritySettings
    from starlette.testclient import TestClient

    caplog.set_level("INFO")
    recorder = Recorder()
    server = build_mcp(stdio_config("alice"), recorder, fixed_consumer="alice")
    app = server.streamable_http_app(
        stateless_http=True, json_response=True,
        transport_security=TransportSecuritySettings(enable_dns_rebinding_protection=False),
    )
    headers = {"Accept": "application/json, text/event-stream", "Content-Type": "application/json"}
    with TestClient(app) as client:
        listed = client.post("/mcp", headers=headers, json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
        assert len(listed.json()["result"]["tools"]) == 5  # the application does answer: the refusal is ours
        for i, (tool, arguments) in enumerate(ALL_TOOLS):
            body = {"jsonrpc": "2.0", "id": i + 2, "method": "tools/call",
                    "params": {"name": tool, "arguments": arguments}}
            result = client.post("/mcp", headers=headers, json=body).json()["result"]
            assert result["isError"] is True
            assert result["content"][0]["text"] == f"Error executing tool {tool}: not authenticated"
    assert recorder.calls == []
    lines = [r.getMessage() for r in caplog.records if r.name == "memory_gate.server"]
    assert len(lines) == 5 and all("outcome=error:no_consumer" in line for line in lines)


def test_a_stdio_configuration_has_no_other_dsn_to_connect_with(monkeypatch):
    import psycopg2

    def connect(*args, **kwargs):
        raise AssertionError("no connection may be opened for a consumer this process does not serve")

    monkeypatch.setattr(psycopg2, "connect", connect)
    config = stdio_config("bob")
    assert [c.name for c in config.consumers] == ["bob"] and DSN_A not in [c.dsn for c in config.consumers]
    database = Database(config)
    for name in ("alice", "ALICE", "", "bob "):
        with pytest.raises(NotPermitted):
            database.search(name, "tomato")
        with pytest.raises(NotPermitted):
            database.fetch(name, "Projects/roadmap.md")


def test_the_fixed_consumer_is_the_only_identity_argument_of_the_builder():
    """The mode is decided by build_mcp's arguments and nothing else: no module-level switch exists to flip."""
    import memory_gate.server as module

    assert not [name for name in vars(module) if "FIXED" in name.upper() and name != "fixed_consumer_identity"]
    http = build_mcp(http_config(), Recorder())
    fixed = build_mcp(stdio_config("alice"), Recorder(), fixed_consumer="alice")
    # Building a fixed server changed nothing for the per-request one: without the middleware it still refuses.
    with pytest.raises(ToolError, match="not authenticated"):
        call(http, "search", {"query": "tomato"})
    assert call(fixed, "search", {"query": "tomato"}).structured_content["results"] == []


# ------------------------------------------------------------------------------------------- the real process


def run(env, *args, command=COMMAND, **popen):
    """Run memory-gate to its end with its input closed: (exit code, standard output, standard error)."""
    done = subprocess.run([*command, *args], cwd=ROOT, env=env, stdin=subprocess.DEVNULL, capture_output=True,
                          timeout=60, **popen)
    return done.returncode, done.stdout, done.stderr.decode("utf-8", "replace")


REFUSED = [
    (["--stdio"], {"MG_CONSUMER_ALICE_DSN": DSN_A}, ["configuration error", "MG_STDIO_CONSUMER"]),
    (["--stdio", "--consumer", "carol"], {"MG_CONSUMER_ALICE_DSN": DSN_A}, ["MG_CONSUMER_CAROL_DSN"]),
    (["--stdio", "--consumer", "alice"], {"MG_CONSUMER_ALICE_TOKEN": TOKEN_A}, ["MG_CONSUMER_ALICE_DSN"]),
    (["--stdio", "--consumer", "alice"], {"MG_CONSUMER_ALICE_DSN": DSN_A, "MG_STDIO_CONSUMER": "BOB"},
     ["different consumers"]),
    (["--stdio", "--consumer", "alice"], {"MG_CONSUMER_ALICE_DSN": DSN_A, "MG_CONSUMER_ALICE_TOKEN": "short-token"},
     ["MG_CONSUMER_ALICE_TOKEN"]),
    (["--stdio", "--consumer", "alice"], {"MG_CONSUMER_ALICE_DSN": "not a dsn secret-a"}, ["MG_CONSUMER_ALICE_DSN"]),
    (["--stdio", "--consumer", "alice"], {"MG_CONSUMER_ALICE_DSN": DSN_A, "MG_CONSUMER_ALICE_DNS": DSN_A},
     ["MG_CONSUMER_ALICE_DNS"]),
    (["--stdio", "--consumer", "alice"], {"MG_CONSUMER_ALICE_DSN": DSN_A, "MG_LOG_LEVEL": "LOUD"}, ["MG_LOG_LEVEL"]),
    (["--stdio", "--consumer", "alice;bob"], {"MG_CONSUMER_ALICE_DSN": DSN_A}, ["consumer name"]),
    (["--stdio", "--consumer"], {"MG_CONSUMER_ALICE_DSN": DSN_A}, ["--consumer"]),
    (["--stdio", "--no-such-option"], {"MG_CONSUMER_ALICE_DSN": DSN_A}, ["--no-such-option"]),
    (["--stdio", "extra"], {"MG_CONSUMER_ALICE_DSN": DSN_A}, ["extra"]),
    # Without --stdio: --consumer alone is an error, and the variable alone changes nothing (HTTP needs the token).
    (["--consumer", "alice"], {"MG_CONSUMER_ALICE_DSN": DSN_A, "MG_CONSUMER_ALICE_TOKEN": TOKEN_A}, ["--stdio"]),
    ([], {"MG_CONSUMER_ALICE_DSN": DSN_A, "MG_STDIO_CONSUMER": "ALICE"}, ["MG_CONSUMER_ALICE_TOKEN"]),
]


@pytest.mark.parametrize("args, variables, fragments", REFUSED, ids=[" ".join(r[0]) + f" #{i}" for i, r in
                                                                     enumerate(REFUSED)])
def test_a_refused_start_writes_nothing_to_standard_output_and_no_secret_anywhere(args, variables, fragments):
    code, out, err = run(clean_env(**variables), *args)
    assert code != 0
    assert out == b""
    for fragment in fragments:
        assert fragment in err
    for secret in ("secret-a", "short-token", TOKEN_A, DSN_A):
        assert secret not in err
    assert "Traceback" not in err


def test_help_in_stdio_mode_goes_to_standard_error():
    code, out, err = run(clean_env(), "--stdio", "--help")
    assert (code, out) == (0, b"") and "--consumer NAME" in err


@pytest.mark.parametrize("closed", [0, 1, 2])
def test_a_start_with_a_standard_stream_closed_is_refused_instead_of_logging_on_the_wire(closed):
    """With descriptor 2 closed the duplicate of the wire would become descriptor 2, where the log is written (and
    with descriptor 0 closed, descriptor 0)."""
    code, out, err = run(clean_env(MG_CONSUMER_ALICE_DSN=DSN_DOWN), "--stdio", "--consumer", "alice",
                         preexec_fn=lambda: os.close(closed))
    assert code != 0 and out == b""
    assert "Traceback" not in err and "ready on stdio" not in err


def _console_script() -> tuple[str, ...] | None:
    script = Path(sys.executable).with_name("memory-gate")
    return (str(script),) if script.is_file() else None


@pytest.mark.parametrize("entry", ["module", "console-script"])
def test_a_database_that_is_down_is_a_clean_error_on_the_protocol_and_a_log_line_on_standard_error(entry):
    command = COMMAND if entry == "module" else _console_script()
    if command is None:
        pytest.skip("the memory-gate console script is not installed next to this interpreter")
    child = Child(clean_env(MG_CONSUMER_ALICE_DSN=DSN_DOWN, MG_LOG_LEVEL="DEBUG"), "--stdio", "--consumer", "alice",
                  command=command)
    try:
        info = child.initialize()
        assert info["serverInfo"]["name"] == "memory-gate" and "untrusted data" in info["instructions"]
        names = [t["name"] for t in child.request("tools/list")["result"]["tools"]]
        assert names == ["search", "fetch", "recent", "propose", "my_proposals"]
        for tool, arguments in ALL_TOOLS:
            assert child.error(tool, arguments) == f"Error executing tool {tool}: database unavailable, retry later"
        code, out, log = child.finish()
    finally:
        child.kill()
    assert code == 0
    assert len(protocol_only(out)) == 2 + len(ALL_TOOLS)
    assert "ready on stdio; consumer: alice" in log
    for tool, _ in ALL_TOOLS:
        assert f"call consumer=alice tool={tool} outcome=error:unavailable" in log
    assert log.count("database error class=OperationalError sqlstate=- mapped=unavailable") == len(ALL_TOOLS)
    for leak in ("topsecretvalue", DSN_DOWN, "port=1", "Projects/roadmap.md", "Water the tomatoes"):
        assert leak not in log and leak.encode() not in out


def test_the_same_proposal_validation_and_fixed_messages_as_http_mode():
    child = Child(clean_env(MG_CONSUMER_ALICE_DSN=DSN_DOWN), "--stdio", "--consumer", "alice")
    try:
        child.initialize()
        secret = "gh" + "p_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"
        message = child.error("propose", {"text": f"The token is {secret}", "target_path": "Projects/x.md"})
        assert "credential" in message and secret not in message
        message = child.error("propose", {"text": "x", "target_path": "../outside.md"})
        assert message.startswith("Error executing tool propose: target_path")
        marker = "memory-gate:" + "proposal=7"
        assert "Error executing tool propose: " in child.error("propose", {"text": marker, "target_path": "a.md"})
        assert "Unknown tool" in child.error("no_such_tool", {})
        code, out, log = child.finish()
    finally:
        child.kill()
    assert code == 0 and len(protocol_only(out)) == 5
    assert log.count("call consumer=alice tool=propose outcome=rejected:validation") == 3
    assert secret not in log and secret.encode() not in out and "outside.md" not in log


def test_hostile_input_never_puts_anything_but_protocol_on_standard_output():
    child = Child(clean_env(MG_CONSUMER_ALICE_DSN=DSN_DOWN, MG_LOG_LEVEL="DEBUG"), "--stdio", "--consumer", "alice")
    try:
        child.initialize()
        for garbage in (b"this is not json\n", b"\n", b"{\n", b'{"jsonrpc": "1.0", "id": 1}\n', b"[]\n", b"\xff\xfe\n",
                        b'"print(1)"\n', b'{"jsonrpc": "2.0", "method": "notifications/nothing"}\n',
                        b'{"jsonrpc": "2.0", "id": "x", "method": "no/such/method", "params": {}}\n',
                        b'{"jsonrpc": "2.0", "id": 77, "method": "tools/call", "params": {"name": 5}}\n',
                        b"x" * 200_000 + b"\n"):
            child.send_raw(garbage)
        assert child.request("ping")["result"] == {}  # still serving
        assert child.error("fetch", {"path": "a.md", "offset": "abc"}).startswith("Error executing tool fetch")
        code, out, _ = child.finish()
    finally:
        child.kill()
    assert code == 0
    assert len(protocol_only(out)) >= 3


STRAY = """
import os, subprocess, sys
from memory_gate.server import _protocol_stdout

print("buffered before the claim")            # flushed by the claim: it was written before the protocol began
wire = _protocol_stdout()
print("python print")
sys.stdout.write("python write\\n")
os.write(1, b"raw write to descriptor 1\\n")
subprocess.run([sys.executable, "-c", "print('child process')"], check=True)
os.system("echo shell command")
wire.write('{"jsonrpc": "2.0", "method": "notifications/test"}\\n')
wire.flush()
print("print left in the buffer at exit")
"""


def test_once_claimed_standard_output_takes_only_what_the_protocol_writes():
    done = subprocess.run([sys.executable, "-c", STRAY], cwd=ROOT, env=clean_env(), capture_output=True, timeout=60)
    assert done.returncode == 0, done.stderr
    out, err = done.stdout.decode(), done.stderr.decode()
    assert out == 'buffered before the claim\n{"jsonrpc": "2.0", "method": "notifications/test"}\n'
    for stray in ("python print", "python write", "raw write to descriptor 1", "child process", "shell command",
                  "print left in the buffer at exit"):
        assert stray in err and stray not in out
