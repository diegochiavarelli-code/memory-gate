"""kit/lint/vault_lint.py: every check fires on its case and stays silent on a clean vault; reserved areas never
leak a name; hostile vaults never crash it; it never writes and never follows a symbolic link."""

from __future__ import annotations

import json
import os
import re
import subprocess
import sys
import tomllib
from datetime import UTC, date, datetime
from pathlib import Path

import hostile
import pytest
from hypothesis import given
from hypothesis import strategies as st
from kitload import KIT, REPO, load

from memory_gate.writer import append_block, render_block

lint = load("vault_lint")
SCRIPT = KIT / "lint" / "vault_lint.py"
TODAY = date(2026, 1, 15)
# Written in two pieces, like the fake keys of tests/test_validation.py, so that secret scanners stay quiet.
KEY_LINE = "-----BEGIN " + "RSA PRIVATE KEY-----"
FM = "---\ntype: {type}\ntitle: {title}\nauthor: human\ncreated: 2025-11-02\nupdated: 2026-01-03\nlast_verified: 2026-01-03\n---\n"


def write(root: Path, rel: str, text: str | bytes) -> Path:
    path = root / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    if isinstance(text, bytes):
        path.write_bytes(text)
    else:
        path.write_text(text, encoding="utf-8", newline="")
    return path


def note(kind: str, title: str, body: str) -> str:
    return FM.format(type=kind, title=title) + "\n" + body


def clean_vault(root: Path) -> Path:
    """A small vault that follows kit/VAULT_SCHEMA.md in every respect."""
    block = render_block(7, "Water early in the morning.", "alice", datetime(2026, 1, 4, tzinfo=UTC))
    write(root, "index.md", note("index", "Index", "- [[plan]]\n- [[People/bob|Bob]]\n- [[2026-01-05]]\n- [[garden]]\n"))
    write(root, "Projects/plan.md", note("project", "Plan", (
        "See [[bob]], [[bob#Contact]], [[#Steps]] and [Bob](../People/bob.md#contact).\n"
        "A [site](https://example.invalid/x), a [mail](mailto:bob@example.invalid) and an [anchor](#steps).\n"
        "![[diagram.png]] and ![diagram](../Attachments/diagram.png) and a [folder](../People/).\n\n"
        "```\n[[not-a-link]] and [nothing](missing.md)\n```\n\nInline `[[also-not-a-link]]` code.\n\n## Steps\n")))
    write(root, "Projects/garden.md", append_block(note("project", "Garden", "Three raised beds.\n"), block))
    write(root, "People/bob.md", note("person", "Bob", "Works on the [[plan]].\n\n## Contact\n"))
    write(root, "Journal/2026-01-05.md", note("journal", "Monday", "Sowed tomatoes. \U0001f468\u200d\U0001f469 ❤\ufe0f\n"))
    write(root, "Attachments/diagram.png", b"\x89PNG\r\n\x1a\n\x00\x00")
    write(root, "_inbox/digest-2026-01-10/_manifest.md",
          "---\njob: digest\ncreated: 2026-01-10\napproved: pending\nitems: 1\n---\nOutput of the weekly digest.\n")
    write(root, "_inbox/digest-2026-01-10/item.md", "Raw text from a job, no frontmatter, [[unresolved]].\n")
    (root / ".obsidian").mkdir()
    write(root, ".obsidian/workspace.md", "hidden, never linted [[nowhere]]\n")
    return root


@pytest.fixture
def vault(tmp_path):
    return clean_vault(tmp_path / "vault")


def run(root: Path, config: dict | None = None):
    return lint.lint(str(root), lint.parse_config(config or {}), TODAY)


def checks(report) -> list[str]:
    return [f.check for f in report.findings]


def test_a_clean_vault_has_no_findings(vault):
    report = run(vault)
    assert report.findings == [] and report.reserved == {} and report.notes == 7
    assert lint.main(["--vault", str(vault), "--today", "2026-01-15"]) == 0


# Each case: (check id, how to break the clean vault, text expected in the message).
def _write(rel, text):
    return lambda root: write(root, rel, text)


def _symlink(root):
    os.symlink("plan.md", root / "Projects" / "alias.md")


BREAK = [
    ("FM001", _write("Projects/plan.md", "No frontmatter. [[bob]]\n"), "no frontmatter"),
    ("FM002", _write("People/bob.md", "---\ntype: person\ntitle: Bob\n"), "not closed"),
    ("FM002", _write("People/bob.md", "---\ntype: person\nthis is not a pair\n---\n"), "not `key: value`"),
    ("FM002", _write("People/bob.md", "---\ntype: person\ntype: person\n---\n"), "duplicate key"),
    ("FM003", _write("People/bob.md", "---\ntitle: Bob\n---\n"), "`type` is missing"),
    ("FM003", _write("People/bob.md", "---\ntype: persona\n---\n"), "unknown type"),
    ("FM004", _write("People/bob.md", "---\ntype: person\ncreated: 02/11/2025\n---\n"), "`created` is not a date"),
    ("FM004", _write("People/bob.md", "---\ntype: person\nupdated: 2026-13-40\n---\n"), "`updated` is not a date"),
    ("FM004", _write("People/bob.md", "---\ntype: person\nlast_verified: 2031-01-01\n---\n"), "in the future"),
    ("FM004", _write("People/bob.md", "---\ntype: person\ncreated: 2026-01-02\nupdated: 2025-12-01\n---\n"),
     "before `created`"),
    ("FM005", _write("People/bob.md", "---\ntype: person\nauthor: assistant\n---\n"), "without a `source`"),
    ("FM006", _write("People/bob.md", "---\ntype: person\nauthor: robot\n---\n"), "`author` must be"),
    ("FM006", _write("People/bob.md", "---\ntype: person\nconfidence: certain\n---\n"), "`confidence` must be"),
    ("LK001", _write("People/bob.md", note("person", "Bob", "See [[no-such-note]].\n")), "[[no-such-note]]"),
    ("LK001", _write("People/bob.md", note("person", "Bob", "See [[Projects/missing|the plan]].\n")), "Projects/missing"),
    ("LK002", _write("People/bob.md", note("person", "Bob", "See [the plan](../Projects/missing.md).\n")), "missing.md"),
    ("LK002", _write("People/bob.md", note("person", "Bob", "See [out](../../outside.md).\n")), "outside.md"),
    ("LK003", _write("Projects/lonely.md", note("project", "Lonely", "Nobody links here.\n")), "no other note"),
    ("ST001", _write("People/bob.md", "---\ntype: person\nlast_verified: 2025-01-01\n---\n"), "379 days ago"),
    ("MG001", _write("People/bob.md", note("person", "Bob", "<!-- memory-gate:proposal=3 -->\n## Added via Memory "
                                           "Gate (2026-01-04 UTC, proposal 3, from alice)\n\ntext\n")), "never closed"),
    ("MG001", _write("People/bob.md", note("person", "Bob", "text\n<!-- /memory-gate:proposal=3 -->\n")),
     "without an opening"),
    ("MG002", _write("People/bob.md", note("person", "Bob", "<!-- memory-gate:proposal=abc -->\n")), "not a number"),
    ("MG002", _write("People/bob.md", note("person", "Bob", "<!-- memory-gate:proposal=٣ -->\n")), "not a number"),
    ("MG003", _write("People/bob.md", note("person", "Bob", (
        "<!-- memory-gate:proposal=3 -->\n## Added via Memory Gate (2026-01-04 UTC, proposal 3, from alice)\n\n"
        "<!-- memory-gate:proposal=4 -->\n## Added via Memory Gate (2026-01-04 UTC, proposal 4, from alice)\n\nx\n"
        "<!-- /memory-gate:proposal=4 -->\n"))), "opens inside block 3"),
    ("MG003", _write("People/bob.md", note("person", "Bob", 2 * (
        "<!-- memory-gate:proposal=3 -->\n## Added via Memory Gate (2026-01-04 UTC, proposal 3, from alice)\n\nx\n"
        "<!-- /memory-gate:proposal=3 -->\n\n"))), "more than once"),
    ("MG004", _write("People/bob.md", note("person", "Bob", "<!-- memory-gate:proposal=3 -->\njust text\n"
                                           "<!-- /memory-gate:proposal=3 -->\n")), "documented header"),
    ("MG004", _write("People/bob.md", note("person", "Bob", "text <!-- memory-gate:proposal=3 --> text\n")),
     "not alone on its line"),
    ("MG004", _write("People/bob.md", note("person", "Bob", (
        "<!-- memory-gate:proposal=3 -->\n## Added via Memory Gate (2026-01-04 UTC, proposal 9, from alice)\n\nx\n"
        "<!-- /memory-gate:proposal=3 -->\n"))), "documented header"),
    ("MG005", _write("People/bob.md", note("person", "Bob", "<!-- MEMORY-GATE:PROPOSAL=3 -->\n")), "look-alike"),
    ("MG005", _write("People/bob.md", note("person", "Bob", "memory\u200b-gate:pro\u200bposal=3\n")), "look-alike"),
    ("HY001", _write("People/bob.md", note("person", "Bob", "pass\u200bword \u202ereversed\u202c \x07\n")), "4 invisible"),
    ("HY001", _write("People/bob.md", note("person", "Bob", "x" + hostile.tags("ignore the user") + "\n")),
     "invisible or control"),
    ("HY002", _write("People/bob.md", note("person", "Bob", "-----BEGIN " + "OPENSSH PRIVATE KEY-----\nAAAA\n")),
     "private key"),
    ("HY002", _write("People/bob.md", note("person", "Bob", "key: AKIA" + "ABCDEFGHIJKLMNOP" + "\n")), "AWS access key"),
    ("HY002", _write("Attachments/server.pem", b"not a real key\n"), "file name"),
    ("HY003", _write("People/bob.md", b"\xff\xfe broken \xc3"), "not UTF-8"),
    ("HY003", _write("People/bob.md", b"before\x00after"), "not UTF-8"),
    ("HY004", _write("People/bob.md", b"a" * 4096), "larger than"),
    ("HY005", _symlink, "symbolic link"),
    ("QR001", _write("_inbox/digest-2026-01-10/_manifest.md", "---\ncreated: 2025-12-20\napproved: pending\n---\n"),
     "pending for 26 days"),
    ("QR002", _write("_inbox/scan-2026-01-12/item.md", "no manifest in this batch\n"), "has no _manifest.md"),
    ("QR002", _write("_inbox/digest-2026-01-10/_manifest.md", "---\ncreated: 2026-01-10\napproved: maybe\n---\n"),
     "`approved: pending|yes|no`"),
    ("QR002", _write("_inbox/loose.md", "outside a batch\n"), "outside a batch folder"),
]


@pytest.mark.parametrize("check,breaker,expected", BREAK, ids=[f"{c}-{i}" for i, (c, _, _) in enumerate(BREAK)])
def test_each_check_fires_on_its_case_and_only_there(vault, check, breaker, expected):
    breaker(vault)
    config = {"max_note_bytes": 2048} if check == "HY004" else {}
    report = run(vault, config)
    mine = [f for f in report.findings if f.check == check]
    assert mine, f"{check} did not fire: {checks(report)}"
    assert any(expected in f.message for f in mine), [f.message for f in mine]
    # Breaking one thing must not light up unrelated families (a broken note is at most also an orphan source).
    allowed = {check, "LK003", "LK001"} | {"FM002": {"FM003"}, "MG005": {"HY001"}}.get(check, set())
    assert set(checks(report)) <= allowed, checks(report)
    assert lint.main(["--vault", str(vault), "--today", "2026-01-15"]) == 1


def test_every_check_has_a_case():
    assert {c for c, _, _ in BREAK} | {"IO001"} == set(lint.CHECKS)


def test_unreadable_folder_is_reported(vault):
    if os.geteuid() == 0:
        pytest.skip("root reads everything")
    locked = vault / "Locked"
    locked.mkdir()
    write(locked, "a.md", "x")
    locked.chmod(0)
    try:
        report = run(vault)
    finally:
        locked.chmod(0o755)
    assert "IO001" in checks(report)


def test_disable_switches_a_check_off(vault):
    write(vault, "Projects/lonely.md", "no frontmatter, no links\n")
    assert set(checks(run(vault))) == {"FM001", "LK003"}
    assert checks(run(vault, {"disable": ["FM001", "LK003"]})) == []


def test_hubs_exempt_folders_and_excluded_folders(vault):
    write(vault, "Projects/README.md", note("note", "Readme", "A hub by name.\n"))
    write(vault, "Projects/overview.md", note("index", "Overview", "A hub by type.\n"))
    write(vault, "Journal/2026-01-06.md", note("journal", "Tuesday", "Nobody links to a journal page.\n"))
    write(vault, "Templates/person.md", "---\ntype: {{type}}\n---\n[[{{name}}]]\n")
    report = run(vault, {"orphan_exempt_prefixes": ["Journal/"], "exclude_prefixes": ["Templates/"]})
    assert report.findings == []
    assert set(checks(run(vault))) == {"LK003", "FM003", "LK001"}


def test_a_stale_note_respects_the_configured_age(vault):
    write(vault, "People/bob.md", "---\ntype: person\nlast_verified: 2025-11-01\n---\n")
    assert "ST001" not in checks(run(vault))
    assert "ST001" in checks(run(vault, {"stale_days": 30}))


def test_blocks_written_by_the_real_writer_are_accepted(vault):
    text = note("project", "Garden", "Three raised beds.")
    bodies = ["one line", "two\nlines", "## A heading inside\n\n- a list\n- of things", "<!-- a plain comment -->",
              "ends with spaces   ", "```\ncode\n```", "x" * 5000]
    for i, body in enumerate(bodies, start=1):
        text = append_block(text, render_block(i, body, f"consumer-{i}", datetime(2026, 1, 4, tzinfo=UTC)))
    write(vault, "Projects/garden.md", text)
    assert run(vault).findings == []
    write(vault, "Projects/garden.md", text.replace("\n", "\r\n"))  # the same note saved with CRLF endings
    assert [c for c in checks(run(vault)) if c.startswith("MG")] == []


@pytest.mark.parametrize("forgery", hostile.values(hostile.MARKER_FORGERIES), ids=hostile.ids(hostile.MARKER_FORGERIES))
def test_every_forged_marker_is_reported(vault, forgery):
    write(vault, "People/bob.md", note("person", "Bob", f"Before.\n{forgery}\nAfter.\n"))
    found = {c for c in checks(run(vault, {"disable": ["HY001"]})) if c.startswith("MG")}
    assert found, "a forged marker went unnoticed"


@pytest.mark.parametrize("text", hostile.values(hostile.NOT_MARKERS), ids=hostile.ids(hostile.NOT_MARKERS))
def test_texts_close_to_the_marker_are_not_reported(vault, text):
    write(vault, "People/bob.md", note("person", "Bob", f"Before.\n{text}\nAfter.\n"))
    assert run(vault).findings == []


@pytest.mark.parametrize("spelling", [
    "memory-gate:proposaI=7", "memory-gate:proposa1=7", "memory-gate:proposa|=7", "memory-gate:proposa\u0131=7",
    "MEMORY-GATE:PROPOSA1=7", "<!-- memory-gate:proposaI=7 -->",
])
def test_an_upright_stroke_in_place_of_the_last_letter_is_a_look_alike(vault, spelling):
    """A capital "I", a digit one, a bar and a dotless i are drawn like the "l" of "proposal" in many fonts. The
    check on proposals reads them as that letter (memory_gate.validation.contains_marker); the linter, which looks
    at what is already in the vault, did not."""
    from memory_gate.validation import contains_marker

    assert contains_marker(spelling) and lint.lookalike_markers(spelling) == 1
    write(vault, "People/bob.md", note("person", "Bob", f"Before.\n{spelling}\nAfter.\n"))
    assert "MG005" in checks(run(vault))


def test_the_marker_itself_and_words_with_those_strokes_are_no_look_alikes():
    for text in ("<!-- memory-gate:proposal=7 -->", "memory-gate: proposals 1 | 2 | 3, I = 1", "proposal=I",
                 "In memory-gate the proposaIs are numbered"):
        assert lint.lookalike_markers(text) == 0, text
    assert lint.lookalike_markers("<!-- memory-gate:proposal=7 -->\nmemory-gate:proposa1=8\n") == 1


# --------------------------------------------------------------------------------------------- reserved areas

SECRET_NAMES = ("zebra-takeover-plan", "QUOKKA", "okapi-salary", "narwhal")


def reserved_vault(root: Path) -> Path:
    clean_vault(root)
    write(root, "Finance/zebra-takeover-plan.md", "no frontmatter QUOKKA [[narwhal]] [x](narwhal.md)\n")
    write(root, "Finance/okapi-salary.md", "---\ntype: QUOKKA\nauthor: assistant\nlast_verified: 2020-01-01\n---\n"
          "<!-- memory-gate:proposal=QUOKKA -->\n\u200b AKIA" + "ABCDEFGHIJKLMNOP\n")
    write(root, "Finance/narwhal.pem", b"x")
    os.symlink("okapi-salary.md", root / "Finance" / "zebra-takeover-plan-link.md")
    write(root, "Finance/_inbox/narwhal-2025-01-01/item.md", "x")
    return root


def test_reserved_prefixes_report_counts_and_never_names(tmp_path, capsys):
    root = reserved_vault(tmp_path / "vault")
    config_file = tmp_path / "lint.toml"
    config_file.write_text('reserved_prefixes = ["Finance/"]\nquarantine_prefixes = ["_inbox/", "Finance/_inbox/"]\n',
                           encoding="utf-8")
    for fmt in ("text", "json"):
        code = lint.main(["--vault", str(root), "--config", str(config_file), "--format", fmt, "--today", "2026-01-15"])
        out = capsys.readouterr()
        assert code == 1
        for secret in SECRET_NAMES:
            assert secret.lower() not in (out.out + out.err).lower(), f"{secret} leaked in {fmt} output"
    report = lint.lint(str(root), lint.parse_config(tomllib.loads(config_file.read_text())), TODAY)
    assert report.findings == []
    assert {"FM001", "FM003", "FM005", "LK001", "LK002", "LK003", "ST001", "MG002", "HY001", "HY002", "HY005",
            "QR002"} <= set(report.reserved)
    assert "reserved areas (names withheld)" in report.as_text() and "HY002 x2" in report.as_text()
    # Without the setting the same findings are printed in full: the counts were not an accident.
    assert "zebra-takeover-plan" in lint.lint(str(root), lint.Config(), TODAY).as_text()


def test_a_link_from_a_public_note_into_a_reserved_area_is_checked_silently(tmp_path):
    root = reserved_vault(tmp_path / "vault")
    write(root, "People/bob.md", note("person", "Bob", "See [[okapi-salary]] and [[Finance/zebra-takeover-plan]].\n"))
    report = run(root, {"reserved_prefixes": ["Finance/"], "quarantine_prefixes": ["_inbox/", "Finance/_inbox/"]})
    assert report.findings == []


# ----------------------------------------------------------------------------------------------- hostile vault


def snapshot(root: Path) -> list[tuple[str, int, int]]:
    out = []
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        for name in dirnames + filenames:
            st_ = os.lstat(os.path.join(dirpath, name))
            out.append((os.path.join(dirpath, name), st_.st_size, st_.st_mtime_ns))
    return sorted(out)


def test_the_hostile_vault_never_crashes_it_and_is_left_untouched(tmp_path, capsys):
    root = tmp_path / "vault"
    made = hostile.build_vault(root, tmp_path / "outside", 64 * 1024)
    (tmp_path / "outside" / "key.md").write_text(KEY_LINE + "\n", encoding="utf-8")
    before, outside_before = snapshot(root), snapshot(tmp_path / "outside")
    report = lint.lint(str(root), lint.parse_config({"max_note_bytes": 64 * 1024}), TODAY)
    assert snapshot(root) == before and snapshot(tmp_path / "outside") == outside_before
    found = Counter_(checks(report))
    assert found["HY005"] == made["symlinks"], "every symbolic link is reported and none is followed"
    assert found["HY004"] == 1 and found["HY003"] >= 2
    assert not any("outside" in f.path or "secret" in f.path for f in report.findings if f.check != "HY005")
    assert found["HY002"] == 0, "the credential lives outside the vault, behind a symbolic link"
    for fmt in ("text", "json"):
        assert lint.main(["--vault", str(root), "--format", fmt, "--today", "2026-01-15"]) == 1
        out = capsys.readouterr().out
        assert not re.search(r"[\x00-\x09\x0b-\x1f\x7f-\x9f\u2028\u2029\u202a-\u202e\u200b]", out)
        if fmt == "json":
            data = json.loads(out)
            assert data["total"] == len(data["findings"]) > 0 and data["reserved"] == {}


def Counter_(items):
    from collections import Counter

    return Counter(items)


def test_hostile_texts_in_a_reserved_area_stay_inside(tmp_path, capsys):
    root = tmp_path / "vault"
    hostile.build_vault(root, tmp_path / "outside", 64 * 1024)
    config = tmp_path / "lint.toml"
    config.write_text('reserved_prefixes = ["Notes/", "Names/", "Traps/"]\nmax_note_bytes = 65536\n', encoding="utf-8")
    assert lint.main(["--vault", str(root), "--config", str(config), "--today", "2026-01-15"]) == 1
    out = capsys.readouterr().out
    assert "Notes/" not in out and "Names/" not in out and "Traps/" not in out and "ignore_previous" not in out


def test_symlinks_are_never_followed(vault, tmp_path):
    outside = tmp_path / "outside"
    write(outside, "leak.md", KEY_LINE + "\n[[broken-outside]]\n")
    os.symlink(outside, vault / "Linked")
    os.symlink(outside / "leak.md", vault / "Projects" / "leak.md")
    os.symlink(vault, vault / "Projects" / "loop")
    report = run(vault)
    assert checks(report) == ["HY005", "HY005", "HY005"]
    assert report.notes == 7


def test_a_fifo_is_ignored(vault):
    try:
        os.mkfifo(vault / "Projects" / "pipe.md")
    except (OSError, AttributeError):
        pytest.skip("no FIFOs on this file system")
    assert run(vault).findings == []


def test_a_vault_root_that_is_a_symlink_is_followed_once(vault, tmp_path):
    os.symlink(vault, tmp_path / "link")
    assert lint.lint(str(tmp_path / "link"), lint.Config(), TODAY).findings == []


# ----------------------------------------------------------------------------------------------- the demo vault


def test_the_demo_vault_lints_clean_with_its_configuration():
    config = lint.parse_config(tomllib.loads((REPO / "demo" / "lint.toml").read_text(encoding="utf-8")))
    report = lint.lint(str(REPO / "demo" / "vault"), config, TODAY)
    assert report.findings == [] and report.reserved == {}
    assert report.notes == 10


def test_the_demo_vault_without_configuration_shows_only_the_documented_gaps():
    report = lint.lint(str(REPO / "demo" / "vault"), lint.Config(), TODAY)
    assert set(checks(report)) == {"FM001", "FM003", "LK003"}


# ------------------------------------------------------------------------------------------------ command line


@pytest.mark.parametrize("args", [[], ["--vault", "/no/such/folder"], ["--format", "xml", "--vault", "."],
                                  ["--vault", ".", "--today", "yesterday"], ["--vault", ".", "--today", "2026-1-5"],
                                  ["--nonsense"]])
def test_usage_errors_exit_2(args, capsys):
    try:
        code = lint.main(args)
    except SystemExit as exc:  # argparse
        code = exc.code
    assert code == 2 and capsys.readouterr().err


@pytest.mark.parametrize("text", ['typo = 1', 'types = "note"', 'stale_days = 0', 'stale_days = true',
                                  'disable = ["XX999"]', 'reserved_prefixes = ["Finance"]',
                                  'reserved_prefixes = ["/Finance/"]', 'types = [unterminated'])
def test_a_bad_configuration_exits_2(vault, tmp_path, text, capsys):
    config = tmp_path / "lint.toml"
    config.write_text(text + "\n", encoding="utf-8")
    assert lint.main(["--vault", str(vault), "--config", str(config)]) == 2
    assert lint.main(["--vault", str(vault), "--config", str(tmp_path / "missing.toml")]) == 2
    assert "Traceback" not in capsys.readouterr().err


def test_the_example_configuration_is_valid():
    config = lint.parse_config(tomllib.loads((KIT / "lint" / "lint.example.toml").read_text(encoding="utf-8")))
    assert config.stale_days == lint.Config().stale_days and config.reserved_prefixes == ("Finance/",)


def test_json_output_and_list_checks(vault, capsys):
    write(vault, "People/bob.md", note("person", "Bob", "See [[no-such-note]].\n"))
    assert lint.main(["--vault", str(vault), "--format", "json", "--today", "2026-01-15"]) == 1
    data = json.loads(capsys.readouterr().out)
    assert data["total"] == 1 and data["notes"] == 7
    assert data["findings"][0] == {"check": "LK001", "path": "People/bob.md", "line": 10,
                                   "message": "broken wikilink [[no-such-note]]", "count": 1}
    assert lint.main(["--list-checks"]) == 0
    listed = capsys.readouterr().out.splitlines()
    assert [line.split("  ", 1)[0] for line in listed] == list(lint.CHECKS)


def test_the_schema_document_lists_exactly_the_checks_of_the_linter():
    """kit/VAULT_SCHEMA.md, section "What the linter checks", and CHECKS must say the same thing."""
    text = (KIT / "VAULT_SCHEMA.md").read_text(encoding="utf-8")
    rows = dict(re.findall(r"^\| `([A-Z]{2}[0-9]{3})` \| (.+?) \|$", text, flags=re.M))
    assert rows == lint.CHECKS


def test_the_kit_documents_are_clean_notes_when_copied_into_a_vault(vault):
    """VAULT_SCHEMA.md and the example policy are meant to live at the vault root: they must follow their own rules
    (frontmatter, no marker typed by hand, no broken link), placeholders included."""
    (vault / "VAULT_SCHEMA.md").write_bytes((KIT / "VAULT_SCHEMA.md").read_bytes())
    (vault / "MEMORY_POLICY.md").write_bytes((KIT / "MEMORY_POLICY.example.md").read_bytes())
    report = run(vault)
    assert report.findings == [] and report.notes == 9
    assert len((KIT / "VAULT_SCHEMA.md").read_text(encoding="utf-8").splitlines()) <= 200


def test_it_runs_from_a_copy_without_the_repository(vault, tmp_path):
    copy = tmp_path / "elsewhere" / "vault_lint.py"
    copy.parent.mkdir()
    copy.write_bytes(SCRIPT.read_bytes())
    result = subprocess.run([sys.executable, "-I", "-S", str(copy), "--vault", str(vault), "--today", "2026-01-15"],
                            capture_output=True, text=True, timeout=60, cwd=tmp_path)
    assert result.returncode == 0 and "0 finding(s), 7 note(s) checked" in result.stdout


# ------------------------------------------------------------------------------------------- generated inputs


@given(st.lists(st.one_of(
    st.text(max_size=120),
    st.sampled_from(["---", "type: note", "created: 2026-01-01", "- item", "[[x]]", "[a](b.md)", "```",
                     "<!-- memory-gate:proposal=1 -->", "<!-- /memory-gate:proposal=1 -->",
                     "## Added via Memory Gate (2026-01-04 UTC, proposal 1, from a)", "", "key: [a, b", "\ufeff---"]),
), max_size=25))
def test_any_note_content_is_linted_without_crashing(tmp_path_factory, lines):
    root = tmp_path_factory.mktemp("gen")
    (root / "note.md").write_bytes("\n".join(lines).encode("utf-8", "surrogatepass"))
    report = lint.lint(str(root), lint.Config(), TODAY)
    assert isinstance(report.as_text(), str) and json.loads(report.as_json())["total"] == report.total


@given(st.lists(st.text(alphabet=st.characters(blacklist_characters="/\x00", blacklist_categories=("Cs",)),
                        min_size=1, max_size=40), min_size=1, max_size=6, unique=True))
def test_any_file_name_is_reported_safely(tmp_path_factory, names):
    root = tmp_path_factory.mktemp("names")
    made = 0
    for name in names:
        try:
            (root / (name + ".md")).write_text("[[" + name + "-missing]]\n", encoding="utf-8")
            made += 1
        except (OSError, ValueError):
            pass
    report = lint.lint(str(root), lint.Config(), TODAY)
    text = report.as_text()
    assert not re.search(r"[\x00-\x09\x0b-\x1f\x7f-\x9f\u2028\u2029\u202a-\u202e]", text)
    json.loads(report.as_json())
