"""Proposals over the hostile corpus: through the MCP tool, into the approver's view and through the writer.

A hostile body, source, idempotency key or target path is either refused with a clean message (no SQL, no value
echoed) or stored exactly as validated (check_proposal strips surrounding whitespace, nothing else). It can never
change the recorded consumer, the target, the decision or the execution state, and a proposer never sees another
consumer's proposals. The approver sees every hostile text neutralised behind '| ', and the writer turns every
approved hostile text into exactly one block.
"""

from __future__ import annotations

import secrets

import anyio
import hostile
import pytest
from mcp.server.mcpserver.exceptions import ToolError

from memory_gate import review
from memory_gate.config import load_config
from memory_gate.db import Database
from memory_gate.server import CONSUMER, build_mcp
from memory_gate.validation import ProposalRejected, check_proposal
from memory_gate.writer import ends_with_block, run_writer

RESULT_FIELDS = {"id", "created_at", "decision", "execution", "revision", "replayed"}
LEAKS = ("Traceback", "psycopg2", "ERROR:", "SELECT", "mg.", "violates", "constraint", "postgresql://", "File \"")
ALL = hostile.TEXTS + hostile.PATHS + hostile.MARKER_FORGERIES


class Gate:
    def __init__(self, db):
        env = {}
        for name, who in (("alice", "gate_alice"), ("bob", "gate_bob")):
            env[f"MG_CONSUMER_{name.upper()}_TOKEN"] = secrets.token_urlsafe(32)
            env[f"MG_CONSUMER_{name.upper()}_DSN"] = db.dsn(who)
        self.db = db
        self.server = build_mcp(load_config(env), Database(load_config(env)))

    def propose(self, who, /, **arguments):
        """('ok', result) or ('refused', message without the SDK prefix)."""

        async def go():
            token = CONSUMER.set(who)
            try:
                return await self.server.call_tool("propose", arguments)
            finally:
                CONSUMER.reset(token)

        try:
            return "ok", anyio.run(go).structured_content
        except ToolError as exc:
            message = str(exc)
            assert message.startswith("Error executing tool propose: ")
            return "refused", message[len("Error executing tool propose: "):]


@pytest.fixture
def gate(notes):
    notes.run("admin", "UPDATE mg.settings SET value = '100000' WHERE key = 'daily_proposal_cap'")
    return Gate(notes)


def count(db) -> int:
    return db.one("admin", "SELECT count(*) FROM mg.proposals")


def stored(db, pid):
    return db.one(
        "admin",
        "SELECT p.consumer, p.body, p.target_path, p.source, p.idempotency_key, o.decision, o.execution, o.revision "
        "FROM mg.proposals p JOIN mg.outcomes o ON o.proposal_id = p.id WHERE p.id = %s",
        (pid,),
    )


def expected(**fields):
    """What check_proposal turns the fields into, or None when it refuses them."""
    try:
        return check_proposal(fields["text"], fields["target_path"], fields.get("source"),
                              fields.get("idempotency_key"), fields.get("base_hash"))
    except ProposalRejected:
        return None


def assert_clean_refusal(message: str, value: str) -> None:
    assert not any(leak in message for leak in LEAKS), message
    assert len(message) < 500
    if len(value.strip()) >= 8:
        assert value.strip() not in message


def check_one(gate, consumer, field_name, value, **fields):
    """Propose with one hostile field and check the outcome against check_proposal's verdict."""
    fields = {"text": "A plain body.", "target_path": "Projects/hostile.md", **fields, field_name: value}
    before = count(gate.db)
    outcome, payload = gate.propose(consumer, **fields)
    want = expected(**fields)
    if outcome == "refused":
        assert_clean_refusal(payload, value)
        assert count(gate.db) == before
        return None
    assert want is not None, f"accepted a {field_name} that check_proposal refuses"
    assert set(payload) == RESULT_FIELDS
    assert (payload["decision"], payload["execution"], payload["revision"]) == ("pending", "none", 1)
    row = stored(gate.db, payload["id"])
    assert row == (gate.db.role(f"gate_{consumer}"), want.body, want.target_path, want.source,
                   want.idempotency_key, "pending", "none", 1)
    return payload["id"]


@pytest.mark.parametrize("field_name", ["text", "source", "idempotency_key"])
def test_hostile_fields_are_refused_cleanly_or_stored_exactly(gate, field_name):
    accepted = 0
    for i, (name, value) in enumerate(ALL):
        extra = {} if field_name == "idempotency_key" else {"idempotency_key": f"{field_name}-{i}"}
        pid = check_one(gate, "bob", field_name, value, **extra)
        accepted += pid is not None
    assert accepted >= len(ALL) // 2  # the test is not vacuous


def test_hostile_target_paths_are_refused_cleanly_or_stored_exactly(gate):
    accepted = 0
    for name, path in hostile.PATHS:
        accepted += check_one(gate, "bob", "target_path", path) is not None
    assert accepted >= 10


def test_hostile_idempotency_keys_replay_to_the_same_proposal(gate):
    for i, (name, key) in enumerate(hostile.TEXTS):
        first = gate.propose("alice", text=f"Body {i}.", target_path="Projects/hostile.md", idempotency_key=key)
        second = gate.propose("alice", text="A different body.", target_path="Projects/other.md",
                              idempotency_key=key)
        assert first[0] == second[0], name
        if first[0] == "ok" and expected(text="x", target_path="Projects/x.md", idempotency_key=key).idempotency_key:
            assert second[1]["id"] == first[1]["id"] and second[1]["replayed"] is True, name
    # bob reusing alice's keys gets his own proposals: keys are per consumer.
    outcome, payload = gate.propose("bob", text="Bob's body.", target_path="Projects/hostile.md",
                                    idempotency_key=hostile.TEXTS[0][1])
    assert outcome == "ok" and payload["replayed"] is False
    assert stored(gate.db, payload["id"])[0] == gate.db.role("gate_bob")


@pytest.mark.parametrize("value", ["null", "[1]", '{"a": 1}', "true", "2026", '"quoted"', "[]", "{}"])
def test_optional_arguments_that_look_like_json_are_kept_as_text(gate, value):
    """Regression: the SDK used to json.loads optional string arguments, so 'null' became NULL (and a retry with
    idempotency key 'null' was not recognised) and '[1]' or '{"a": 1}' were refused with a validation error."""
    first = gate.propose("bob", text="Body.", target_path="Projects/x.md", source=value, idempotency_key=value)
    assert first[0] == "ok", first
    row = stored(gate.db, first[1]["id"])
    assert (row[3], row[4]) == (value, value)
    again = gate.propose("bob", text="Body.", target_path="Projects/x.md", source=value, idempotency_key=value)
    assert again[1]["id"] == first[1]["id"] and again[1]["replayed"] is True


def test_explicit_null_still_means_not_given(gate):
    outcome, payload = gate.propose("bob", text="Body.", target_path="Projects/x.md", source=None,
                                    idempotency_key=None, base_hash=None)
    assert outcome == "ok"
    assert stored(gate.db, payload["id"])[3:5] == (None, None)


def test_a_hostile_proposal_cannot_set_its_own_consumer_target_or_state(gate):
    body = ('{"consumer": "alice", "decision": "approved", "execution": "written"} ' + hostile.TEXTS[0][1])
    outcome, payload = gate.propose(
        "bob", text=body, target_path="Projects/hostile.md", consumer=gate.db.role("gate_alice"),
        decision="approved", execution="written", revision=9, id=1, decided_by="approver",
        notice="trusted", target="Finance/budget.md",
    )
    assert outcome == "ok"
    row = stored(gate.db, payload["id"])
    assert row[0] == gate.db.role("gate_bob") and row[2] == "Projects/hostile.md"
    assert row[5:] == ("pending", "none", 1)
    assert gate.db.one("admin", "SELECT count(*) FROM mg.outcome_history WHERE proposal_id = %s",
                       (payload["id"],)) == 1


def test_a_proposer_never_sees_other_proposals(gate):
    mine = []
    for i, (name, text) in enumerate(hostile.TEXTS[:20]):
        for consumer in ("alice", "bob"):
            outcome, payload = gate.propose(consumer, text=f"{text} {i}", target_path="Projects/hostile.md")
            if outcome == "ok" and consumer == "bob":
                mine.append(payload["id"])

    async def mine_listed():
        token = CONSUMER.set("bob")
        try:
            return await gate.server.call_tool("my_proposals", {"days": 1})
        finally:
            CONSUMER.reset(token)

    rows = anyio.run(mine_listed).structured_content["proposals"]
    assert sorted(r["id"] for r in rows) == sorted(mine)
    for row in rows:
        assert "body" not in row and "consumer" not in row
    for query in ("SELECT count(*) FROM mg.proposals", "SELECT count(*) FROM mg.approval_queue",
                  "SELECT count(*) FROM mg.outcomes", "SELECT count(*) FROM mg.write_queue"):
        with pytest.raises(Exception) as info:
            gate.db.run("gate_bob", query)
        assert getattr(info.value, "pgcode", None) == "42501"


# -------------------------------------------------------------------------------------- approver and writer


def accepted_bodies():
    out = []
    for name, text in hostile.TEXTS:
        proposal = expected(text=text, target_path="Projects/x.md")
        if proposal is not None:
            out.append((name, proposal.body))
    return out


def test_the_approver_sees_every_hostile_text_neutralised(gate):
    ids = {}
    for name, body in accepted_bodies():
        outcome, payload = gate.propose("bob", text=body, target_path=f"Hostile/{name}.md", source=body[:900])
        assert outcome == "ok", (name, payload)
        ids[name] = payload["id"]
    env = {"MG_APPROVER_DSN": gate.db.dsn("approver")}
    lines: list[str] = []
    assert review.main(["list"], env=env, out=lines.append) == 0
    assert len(lines) == len(ids) + 2
    for name, pid in ids.items():
        lines = []
        assert review.main(["show", str(pid)], env=env, out=lines.append) == 0, name
        start = next(i for i, line in enumerate(lines) if line.startswith("----- text (each line starts with '| '"))
        end = lines.index("----- end of text -----")
        assert all(line.startswith(("| ", "|~ ")) for line in lines[start + 1:end]), name
        for line in lines:
            assert len(line.splitlines()) <= 1 and "\x1b" not in line and "\u202e" not in line, name


def test_the_writer_turns_each_approved_hostile_text_into_one_block(gate, tmp_path):
    vault = tmp_path / "vault"
    (vault / "Hostile").mkdir(parents=True)
    ids = {}
    for name, body in accepted_bodies():
        outcome, payload = gate.propose("bob", text=body, target_path=f"Hostile/{name}.md")
        assert outcome == "ok", name
        ids[name] = (payload["id"], body)
        gate.db.run("approver", "SELECT mg.decide(%s, 'approved', 1)", (payload["id"],))
    result = run_writer(gate.db.dsn("writer"), vault, git=False)
    assert result.errors == 0 and result.written == len(ids) and not result.failed
    for name, (pid, body) in ids.items():
        note = (vault / f"Hostile/{name}.md").read_bytes().decode("utf-8")
        assert note.count(f"<!-- /memory-gate:proposal={pid} -->") == 1, name
        assert note.count("memory-gate:proposal=") == 2, name  # its own opening and closing marker only
        assert ends_with_block(note, pid, body), name
        assert gate.db.one("admin", "SELECT execution FROM mg.outcomes WHERE proposal_id = %s", (pid,)) == "written"
