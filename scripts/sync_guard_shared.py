"""Copy the shared shell-analysis block from kit/hooks/guard_secrets.py into kit/hooks/guard_vault_writes.py.

The two guards are single files that must work when copied alone, so the shell parser they share is duplicated,
between the lines "# ==== BEGIN shared shell analysis ====" and "# ==== END shared shell analysis ====". Edit the
block in guard_secrets.py, then run this script; tests/kit/test_guard_shared.py fails while the two copies differ.

    python scripts/sync_guard_shared.py [--check]

Exit code 0 when the copies are (now) identical, 1 with --check when they differ, 2 when a marker is missing.
"""

from __future__ import annotations

import sys
from pathlib import Path

HOOKS = Path(__file__).resolve().parent.parent / "kit" / "hooks"
SOURCE = HOOKS / "guard_secrets.py"
TARGET = HOOKS / "guard_vault_writes.py"
BEGIN = "# ==== BEGIN shared shell analysis ====\n"
END = "# ==== END shared shell analysis ====\n"


def block(text: str) -> tuple[int, int]:
    """(start, end) of the shared block in `text`, markers included."""
    if text.count(BEGIN) != 1 or text.count(END) != 1 or text.index(BEGIN) > text.index(END):
        raise ValueError("the shared-block markers are missing or duplicated")
    return text.index(BEGIN), text.index(END) + len(END)


def main(argv: list[str] | None = None) -> int:
    check = "--check" in (sys.argv[1:] if argv is None else argv)
    source, target = SOURCE.read_text(encoding="utf-8"), TARGET.read_text(encoding="utf-8")
    try:
        (a, b), (c, d) = block(source), block(target)
    except ValueError as exc:
        print(f"sync_guard_shared: {exc}", file=sys.stderr)
        return 2
    if source[a:b] == target[c:d]:
        print("the shared block is identical in both guards")
        return 0
    if check:
        print("the shared block differs: run python scripts/sync_guard_shared.py", file=sys.stderr)
        return 1
    TARGET.write_text(target[:c] + source[a:b] + target[d:], encoding="utf-8")
    print(f"copied the shared block ({source[a:b].count(chr(10))} lines) into {TARGET.name}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
