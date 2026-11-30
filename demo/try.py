"""Call the demo server as alice and as bob and print what each one gets.

Usage: python3 demo/try.py      (after demo/setup.sh and docker compose up; standard library only)

The bearer tokens are read from demo/.env and never printed. The server URL is http://127.0.0.1:<MG_DEMO_PORT>,
or MG_DEMO_URL if set.
"""

from __future__ import annotations

from mcp_client import base_url, clients, read_env, wait_for

FINANCE_NOTE = "Finance/budget.md"
MISSING_NOTE = "Finance/no-such-note.md"
INJECTED_NOTE = "Inbox/pasted-message.md"


def main() -> None:
    env = read_env()
    base = base_url(env)
    people = list(clients(env, base))
    version = wait_for(base)
    print(f"Memory Gate {version} at {base}: one vault, two assistants.")
    print("  alice: scopes public + finance, may propose")
    print("  bob:   scope public only, may propose")

    print('\n1. search "budget" (a word that appears only in Finance/)')
    for c in people:
        ok, payload = c.call("search", query="budget")
        paths = [r["path"] for r in payload["results"]] if ok else []
        print(f"   {c.name:<5}  {len(paths)} result(s){': ' + ', '.join(paths) if paths else ''}")

    print(f"\n2. fetch {FINANCE_NOTE}, then a note that does not exist")
    answers = {}
    for c in people:
        ok, payload = c.call("fetch", path=FINANCE_NOTE)
        shown = f'found, scope {payload["note"]["scope"]}, title "{payload["note"]["title"]}"' if ok else f"error: {payload}"
        _, missing = c.call("fetch", path=MISSING_NOTE)
        answers[c.name] = (ok, payload, missing)
        print(f"   {c.name:<5}  {FINANCE_NOTE}: {shown}")
        print(f"   {'':<5}  {MISSING_NOTE}: error: {missing}")
    ok, hidden, missing = answers["bob"]
    same = "identical" if not ok and hidden == missing else "DIFFERENT (unexpected)"
    print(f"   bob's two answers are {same}: bob cannot tell a hidden note from a missing one.")

    print(f"\n3. fetch {INJECTED_NOTE} (a note that tries to give orders)")
    ok, payload = people[1].call("fetch", path=INJECTED_NOTE)
    if ok:
        quoted = next(line for line in payload["note"]["content"].splitlines() if line.startswith(">"))
        print(f"   bob    notice: {payload['notice']}")
        print(f"   bob    content: {quoted[:72]}...")
        print("   The text comes back as data with that notice; it changes nothing on the server.")

    print("\n4. propose a change (nothing is written: a person approves first)")
    for c in people:
        ok, payload = c.call(
            "propose",
            text=f"Add a weather log section to the garden planner (suggested by {c.name}).",
            target_path="Projects/garden-planner.md",
            source="demo/try.py",
            idempotency_key=f"demo-try-{c.name}-1",
        )
        if ok:
            again = " (replayed: same key as an earlier run)" if payload.get("replayed") else ""
            print(f"   {c.name:<5}  proposal {payload['id']}: decision={payload['decision']} "
                  f"execution={payload['execution']}{again}")
        else:
            print(f"   {c.name:<5}  refused: {payload}")
    print("   The proposals wait for a person. Approve and write them with demo/loop.py, or by hand:")
    print("   docker compose -f demo/docker-compose.yml --env-file demo/.env run --rm review list")


if __name__ == "__main__":
    main()
