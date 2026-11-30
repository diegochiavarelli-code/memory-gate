"""The whole loop, end to end: propose -> approve -> written into the vault (a git commit) -> sync -> readable.

Usage: python3 demo/loop.py     (after demo/setup.sh and docker compose up; standard library only)

It calls the server as alice and bob (MCP over HTTP, like try.py) and runs the one-shot tools of the `tools`
profile with `docker compose run --rm`: pending and review (as demo_approver), writer (as demo_writer) and sync.
Then it does the same with a proposal that goes stale: bob proposes with the content_hash of a note, the note
changes before his proposal is written, the approval still succeeds, and the writer refuses it (stale_base).

Secrets stay in demo/.env: nothing here prints a token, a password or a DSN. Every run uses new idempotency keys,
so it can be repeated; each run adds new blocks to the demo vault copy (the `vault` volume, not demo/vault).
"""

from __future__ import annotations

import subprocess
import sys
import time

from mcp_client import HERE, base_url, clients, read_env, wait_for

PLANNER = "Projects/garden-planner.md"
READING = "Projects/reading-list.md"
COMPOSE = ["docker", "compose", "-f", str(HERE / "docker-compose.yml"), "--env-file", str(HERE / ".env")]


def quiet_compose() -> None:
    """Hide the container progress lines when this Compose version knows --progress (v2.20 and later)."""
    probe = subprocess.run(["docker", "compose", "--progress", "quiet", "version"], capture_output=True)
    if probe.returncode == 0:
        COMPOSE[2:2] = ["--progress", "quiet"]


def tool(*args: str) -> tuple[int, list[str]]:
    """Run a one-shot service; returns its exit code and output lines (stdout, then stderr)."""
    proc = subprocess.run(COMPOSE + ["run", "--rm", "-T", *args], capture_output=True, text=True, timeout=600)
    return proc.returncode, (proc.stdout + proc.stderr).splitlines()


def show(lines: list[str]) -> None:
    while lines and not lines[-1].strip():
        lines = lines[:-1]
    for line in lines:
        print(f"      {line}".rstrip())


def short(lines: list[str]) -> list[str]:
    """The summary lines of the writer or of the sync, without the timestamp and logger name."""
    out = []
    for line in lines:
        for key in ("writer finished:", "sync finished:"):
            if key in line:
                out.append(line[line.index(key):])
    return out


def propose(client, **arguments) -> dict:
    ok, payload = client.call("propose", **arguments)
    if not ok:
        sys.exit(f"{client.name}: propose refused: {payload}")
    return payload


def revision(client, pid: int) -> tuple[int, str]:
    ok, payload = client.call("my_proposals", days=1)
    for row in payload["proposals"] if ok else []:
        if row["id"] == pid:
            return row["revision"], f"{row['decision']}/{row['execution']}"
    sys.exit(f"{client.name}: proposal {pid} not found in my_proposals")


def approve(pid: int, rev: int) -> None:
    code, lines = tool("review", "approve", str(pid), "--revision", str(rev))
    print(f"   $ review approve {pid} --revision {rev}   (exit {code})")
    show(lines)
    if code != 0:
        sys.exit("approval failed")


def block_of(content: str, pid: int) -> list[str]:
    opening, closing = f"<!-- memory-gate:proposal={pid} -->", f"<!-- /memory-gate:proposal={pid} -->"
    if opening not in content:
        return []
    start = content.index(opening)
    end = content.index(closing, start) + len(closing)
    return content[start:end].splitlines()


def main() -> None:
    env = read_env()
    base = base_url(env)
    alice, bob = clients(env, base)
    version = wait_for(base)
    quiet_compose()
    run = time.strftime("%Y%m%d%H%M%S")
    print(f"Memory Gate {version} at {base}: the write loop (run {run}).")

    print(f"\n1. alice proposes an addition to {PLANNER}")
    p = propose(alice, text="Weather log: water early in the morning when the forecast says above 28 degrees.",
                target_path=PLANNER, source="demo/loop.py", idempotency_key=f"loop-{run}-alice-planner")
    pid = p["id"]
    print(f"   proposal {pid}: decision={p['decision']} execution={p['execution']} revision={p['revision']}")

    print("\n2. a scheduled job can tell that something waits (exit 10); the approver lists the pending proposals")
    code, lines = tool("pending")
    print(f"   $ pending   (exit {code})")
    show(lines)
    code, lines = tool("review", "list")
    print(f"   $ review list   (exit {code})")
    show(lines)

    print("\n3. an approval with an outdated revision is refused, then the right one succeeds")
    code, lines = tool("review", "approve", str(pid), "--revision", str(p["revision"] - 1))
    print(f"   $ review approve {pid} --revision {p['revision'] - 1}   (exit {code})")
    show(lines)
    approve(pid, p["revision"])

    print("\n4. the writer applies it (one commit in the vault copy), then the sync copies the vault")
    code, lines = tool("writer")
    print(f"   $ writer   (exit {code})")
    show(short(lines))
    code, lines = tool("sync")
    print(f"   $ sync   (exit {code})")
    show(short(lines))

    print(f"\n5. alice fetches {PLANNER}: the approved text is there, marked with its proposal")
    ok, payload = alice.call("fetch", path=PLANNER)
    lines = block_of(payload["note"]["content"], pid) if ok else []
    show(lines or ["(block not found: UNEXPECTED)"])
    print(f"   alice's view of proposal {pid}: {revision(alice, pid)[1]}")

    print(f"\n6. a stale proposal: bob proposes against the current {READING}, then the note changes")
    ok, payload = bob.call("fetch", path=READING)
    if not ok:
        sys.exit(f"bob cannot fetch {READING}: {payload}")
    seen = payload["note"]["content_hash"]
    stale = propose(bob, text="Add: a field guide to garden birds.", target_path=READING, source="demo/loop.py",
                    idempotency_key=f"loop-{run}-bob-reading", base_hash=seen)
    print(f"   bob's proposal {stale['id']} carries base_hash {seen[:12]}... (the note as bob read it)")
    first = propose(alice, text="Add: a book on composting.", target_path=READING, source="demo/loop.py",
                    idempotency_key=f"loop-{run}-alice-reading")
    print(f"   alice's proposal {first['id']} to the same note is approved and written first:")
    approve(first["id"], first["revision"])
    code, lines = tool("writer")
    show(short(lines))
    print("   now bob's proposal is approved too (the approval itself succeeds):")
    approve(stale["id"], stale["revision"])
    code, lines = tool("writer")
    print(f"   $ writer   (exit {code})")
    show(short(lines))
    code, lines = tool("review", "unwritten")
    print(f"   $ review unwritten   (exit {code})")
    show(lines)
    print(f"   bob's view of proposal {stale['id']}: {revision(bob, stale['id'])[1]} "
          "(the reason is for the approver only)")

    code, lines = tool("sync")
    ok, payload = alice.call("fetch", path=READING)
    content = payload["note"]["content"] if ok else ""
    print(f"\n7. {READING} after the sync: alice's block {'is' if block_of(content, first['id']) else 'is NOT'} "
          f"there, bob's block {'is NOT' if not block_of(content, stale['id']) else 'IS (unexpected)'} there.")
    ok_b, found = bob.call("search", query="budget")
    print(f"   bob still finds {len(found['results']) if ok_b else '?'} result(s) for \"budget\" (Finance/ stays "
          "out of his scope).")


if __name__ == "__main__":
    main()
