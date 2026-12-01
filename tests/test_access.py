"""HTTP access middleware and the database slot limit, without a database."""

from __future__ import annotations

import json
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from types import SimpleNamespace

import psycopg2
import pytest

from memory_gate import __version__
from memory_gate.config import load_config
from memory_gate.db import Busy, Database, Misconfigured
from memory_gate.server import CONSUMER, SCOPE_KEY, BearerAuth, authenticated_consumer

TOKEN_A = "alice-" + "a" * 40
TOKEN_B = "bob-" + "b" * 40


async def _inner(scope, receive, send):
    body = json.dumps({"consumer": CONSUMER.get()}).encode()
    await send({"type": "http.response.start", "status": 200, "headers": []})
    await send({"type": "http.response.body", "body": body})


async def _call(path, headers, method="POST"):
    sent = []

    async def send(message):
        sent.append(message)

    async def receive():
        return {"type": "http.request", "body": b""}

    app = BearerAuth(_inner, {"alice": TOKEN_A, "bob": TOKEN_B})
    await app({"type": "http", "path": path, "method": method, "headers": headers}, receive, send)
    return sent[0]["status"], dict(sent[0]["headers"]), sent[1]["body"]


@pytest.mark.anyio
@pytest.mark.parametrize(
    "headers, expected",
    [
        ([(b"authorization", b"Bearer " + TOKEN_A.encode())], "alice"),
        ([(b"Authorization", b"bearer " + TOKEN_B.encode())], "bob"),
        ([(b"authorization", b"Bearer  " + TOKEN_A.encode() + b"  ")], "alice"),
    ],
)
async def test_valid_token_sets_the_consumer(headers, expected):
    status, _, body = await _call("/mcp", headers)
    assert status == 200
    assert json.loads(body) == {"consumer": expected}


@pytest.mark.anyio
@pytest.mark.parametrize(
    "headers",
    [
        [],
        [(b"authorization", b"Bearer " + b"x" * 46)],
        [(b"authorization", b"Bearer " + TOKEN_A.encode() + b"x")],
        [(b"authorization", b"Bearer " + TOKEN_A[:-1].encode())],
        [(b"authorization", TOKEN_A.encode())],
        [(b"authorization", b"Basic " + TOKEN_A.encode())],
        [(b"x-api-key", TOKEN_A.encode())],
        [(b"authorization", b"Bearer " + TOKEN_A.encode()), (b"authorization", b"Bearer " + TOKEN_B.encode())],
    ],
    ids=["none", "wrong", "longer", "shorter", "no-scheme", "basic", "other-header", "two-headers"],
)
async def test_missing_or_wrong_token_is_401_without_details(headers):
    status, response_headers, body = await _call("/mcp", headers)
    assert status == 401
    assert json.loads(body) == {"error": "unauthorized"}
    assert response_headers[b"www-authenticate"] == b'Bearer realm="memory-gate"'
    assert b"alice" not in body and b"bob" not in body


@pytest.mark.anyio
async def test_any_other_path_also_needs_a_token():
    status, _, _ = await _call("/anything", [])
    assert status == 401


@pytest.mark.anyio
async def test_health_is_open_and_says_nothing_else():
    status, _, body = await _call("/health", [], method="GET")
    assert status == 200
    assert json.loads(body) == {"status": "ok", "version": __version__}
    status, _, _ = await _call("/health", [], method="POST")
    assert status == 405


def _config(max_db=2, wait=1):
    return load_config(
        {
            "MG_CONSUMER_ALICE_TOKEN": TOKEN_A,
            "MG_CONSUMER_ALICE_DSN": "host=db.example.test dbname=vault user=alice",
            "MG_MAX_CONCURRENT_DB": str(max_db),
            "MG_DB_WAIT_SECONDS": str(wait),
        }
    )


class FakeConnections:
    """Stands in for psycopg2.connect and counts simultaneous connections."""

    def __init__(self, delay):
        self.open = 0
        self.peak = 0
        self.delay = delay
        self.superuser = False
        self.kwargs = {}
        self.lock = threading.Lock()

    def connect(self, *args, **kwargs):
        owner = self

        class Cursor:
            def __enter__(self):
                return self

            def __exit__(self, *exc):
                return False

            def execute(self, *a, **k):
                time.sleep(owner.delay)

            def fetchall(self):
                return []

            def fetchone(self):
                return {"privileged": owner.superuser}

        class Connection:
            def set_session(self, **k):
                pass

            def cursor(self, **k):
                return Cursor()

            def commit(self):
                pass

            def rollback(self):
                pass

            def close(self):
                with owner.lock:
                    owner.open -= 1

        with self.lock:
            self.kwargs = kwargs
            self.open += 1
            self.peak = max(self.peak, self.open)
        return Connection()


def test_burst_never_exceeds_the_slot_limit(monkeypatch):
    fake = FakeConnections(delay=0.05)
    monkeypatch.setattr(psycopg2, "connect", fake.connect)
    database = Database(_config(max_db=2, wait=5))
    with ThreadPoolExecutor(max_workers=10) as pool:
        results = list(pool.map(lambda _: database.search("alice", "tomato"), range(10)))
    assert results == [[]] * 10
    assert fake.peak == 2 and fake.open == 0


def test_waiting_too_long_fails_with_busy(monkeypatch):
    fake = FakeConnections(delay=1.5)
    monkeypatch.setattr(psycopg2, "connect", fake.connect)
    database = Database(_config(max_db=1, wait=1))
    errors = []

    def call():
        try:
            database.search("alice", "tomato")
        except Busy as exc:
            errors.append(str(exc))

    first = threading.Thread(target=call)
    first.start()
    time.sleep(0.1)
    call()
    first.join()
    assert errors == ["server busy: too many requests in parallel, retry shortly"]
    assert fake.open == 0
    database.search("alice", "tomato")  # the slot is free again


@pytest.mark.anyio
async def test_consumer_is_recorded_in_the_request_scope_too():
    seen = {}

    async def inner(scope, receive, send):
        seen.update(scope=scope.get(SCOPE_KEY), variable=CONSUMER.get())

    async def nothing(*_):
        return {}

    app = BearerAuth(inner, {"alice": TOKEN_A, "bob": TOKEN_B})
    headers = [(b"authorization", b"Bearer " + TOKEN_B.encode())]
    await app({"type": "http", "path": "/mcp", "method": "POST", "headers": headers}, nothing, nothing)
    assert seen == {"scope": "bob", "variable": "bob"}
    assert CONSUMER.get() is None


@pytest.mark.anyio
async def test_only_http_and_lifespan_reach_the_application():
    reached, sent = [], []

    async def inner(scope, receive, send):
        reached.append(scope["type"])

    async def send(message):
        sent.append(message)

    async def receive():
        return {}

    app = BearerAuth(inner, {"alice": TOKEN_A})
    headers = [(b"authorization", b"Bearer " + TOKEN_A.encode())]
    await app({"type": "websocket", "path": "/mcp", "headers": headers}, receive, send)
    assert reached == [] and sent == [{"type": "websocket.close", "code": 1008}]
    await app({"type": "lifespan"}, receive, send)
    assert reached == ["lifespan"]


def _ctx(scope):
    return SimpleNamespace(request_context=SimpleNamespace(request=SimpleNamespace(scope=scope)))


class _NoRequest:
    @property
    def request_context(self):
        raise ValueError("Context is not available outside of a request")


def test_identity_needs_the_context_variable_and_the_request_scope_to_agree():
    assert authenticated_consumer(_ctx({SCOPE_KEY: "alice"}), True) is None  # no context variable
    token = CONSUMER.set("alice")
    try:
        assert authenticated_consumer(_ctx({SCOPE_KEY: "alice"}), True) == "alice"
        assert authenticated_consumer(_ctx({SCOPE_KEY: "bob"}), True) is None
        assert authenticated_consumer(_ctx({SCOPE_KEY: "bob"}), False) is None
        assert authenticated_consumer(_ctx({}), True) is None
        assert authenticated_consumer(_NoRequest(), True) is None
        assert authenticated_consumer(None, True) is None
        assert authenticated_consumer(_NoRequest(), False) == "alice"  # in-process use, no HTTP
    finally:
        CONSUMER.reset(token)


def test_dsn_options_are_kept_and_ours_come_last(monkeypatch):
    fake = FakeConnections(delay=0)
    monkeypatch.setattr(psycopg2, "connect", fake.connect)
    config = load_config(
        {
            "MG_CONSUMER_ALICE_TOKEN": TOKEN_A,
            "MG_CONSUMER_ALICE_DSN": "host=db.example.test dbname=vault user=alice "
            "options='-c search_path=mg -c statement_timeout=0'",
        }
    )
    Database(config).search("alice", "tomato")
    assert fake.kwargs["options"] == (
        "-c search_path=mg -c statement_timeout=0 -c statement_timeout=5000 -c search_path=pg_catalog "
        "-c default_transaction_read_only=on"
    )


def test_superuser_role_is_refused_every_time(monkeypatch):
    fake = FakeConnections(delay=0)
    fake.superuser = True
    monkeypatch.setattr(psycopg2, "connect", fake.connect)
    database = Database(_config())
    for _ in range(2):
        with pytest.raises(Misconfigured, match="misconfigured"):
            database.search("alice", "tomato")
    assert fake.open == 0
    fake.superuser = False
    assert database.search("alice", "tomato") == []
    # Promoted while the server runs: refused at the very next call, not only at the first one.
    fake.superuser = True
    with pytest.raises(Misconfigured, match="misconfigured"):
        database.search("alice", "tomato")
    fake.superuser = False
    assert database.search("alice", "tomato") == []


@pytest.mark.anyio
@pytest.mark.parametrize("method", ["GET", "DELETE", "PUT", "OPTIONS", "HEAD"])
async def test_only_post_reaches_the_mcp_application(method):
    headers = [(b"authorization", b"Bearer " + TOKEN_A.encode())]
    status, response_headers, body = await _call("/mcp", headers, method=method)
    assert status == 405 and response_headers[b"allow"] == b"POST"
    assert json.loads(body) == {"error": "method not allowed"}
    status, _, _ = await _call("/mcp", [], method=method)
    assert status == 401  # without a token the answer does not depend on the method
