"""The documentation says what the code does: links and anchors resolve, every environment variable, command, error
code and failure reason is documented and none is invented, the commands of the README and of the demo document
exist, the test references point at tests, and the diagrams are plausible Mermaid.

Nothing here needs a database or Docker.
"""

from __future__ import annotations

import ast
import dataclasses
import os
import re
import shlex
import tomllib
from pathlib import Path

import anyio
import pytest

from memory_gate import db as gate_db
from memory_gate import review, sync, verify, writer
from memory_gate.config import Config, Consumer
from memory_gate.server import build_mcp

REPO = Path(__file__).resolve().parents[1]
DOCS = REPO / "docs"
SKIPPED_DIRS = {".git", ".venv", ".pytest_cache", ".hypothesis", ".ruff_cache", "node_modules", "__pycache__"}


def markdown_files() -> list[Path]:
    found = []
    for folder, dirs, files in os.walk(REPO):
        dirs[:] = [d for d in dirs if d not in SKIPPED_DIRS and not d.endswith(".egg-info")]
        found += [Path(folder) / name for name in files if name.endswith(".md")]
    return sorted(found)


MARKDOWN = markdown_files()
# The notes of the demo vault are sample data, not documentation of the project.
DOCUMENTS = [p for p in MARKDOWN if (REPO / "demo" / "vault") not in p.parents]


def read(path: Path) -> str:
    return path.read_text(encoding="utf-8")


def rel(path: Path) -> str:
    return path.relative_to(REPO).as_posix()


def all_docs_text() -> str:
    return "\n".join(read(p) for p in sorted(DOCS.glob("*.md")))


# ------------------------------------------------------------------------------------------- Markdown structure


def split_code(text: str) -> tuple[str, list[tuple[str, str]]]:
    """(the text outside fenced code blocks, [(language, body) of each fenced block])."""
    prose, blocks, fence, lang, body = [], [], None, "", []
    for line in text.split("\n"):
        stripped = line.strip()
        if fence is None:
            m = re.match(r"^(`{3,}|~{3,})\s*([\w-]*)\s*$", stripped)
            if m:
                fence, lang, body = m.group(1), m.group(2), []
            else:
                prose.append(line)
        elif stripped == fence:
            blocks.append((lang, "\n".join(body)))
            fence = None
        else:
            body.append(line)
    assert fence is None, "a fenced code block is not closed"
    return "\n".join(prose), blocks


def fenced(text: str, language: str) -> list[str]:
    return [body for lang, body in split_code(text)[1] if lang == language]


def slug(heading: str) -> str:
    """The anchor GitHub gives a heading: lower case, punctuation dropped, spaces to hyphens."""
    text = re.sub(r"\[([^\]]*)\]\([^)]*\)", r"\1", heading)  # links keep their text
    text = re.sub(r"<[^>]+>", "", text).replace("`", "").strip().lower()
    text = re.sub(r"[^\w\- ]", "", text)
    return text.replace(" ", "-")


def anchors(path: Path) -> set[str]:
    prose, _ = split_code(read(path))
    found: set[str] = set()
    counts: dict[str, int] = {}
    for line in prose.split("\n"):
        m = re.match(r"^#{1,6}\s+(.*?)\s*#*\s*$", line)
        if m:
            base = slug(m.group(1))
            n = counts.get(base, 0)
            counts[base] = n + 1
            found.add(base if n == 0 else f"{base}-{n}")
    found.update(re.findall(r"<a\s+(?:name|id)=\"([^\"]+)\"", prose))
    return found


LINK = re.compile(r"\[(?:[^\]\[]|\[[^\]]*\])*\]\(\s*<?([^)\s>]+)>?(?:\s+\"[^\"]*\")?\s*\)")


def links(path: Path) -> list[str]:
    prose, _ = split_code(read(path))
    prose = "\n".join(line for line in prose.split("\n") if not line.startswith("    "))  # indented samples
    prose = re.sub(r"`[^`\n]*`", lambda m: "`" * len(m.group(0)) if "](" in m.group(0) else m.group(0), prose)
    return LINK.findall(prose)


def test_every_relative_link_and_anchor_resolves():
    problems, checked = [], 0
    for path in DOCUMENTS:
        for target in links(path):
            if re.match(r"^[a-z][a-z0-9+.-]*:", target):  # http, https, mailto
                continue
            checked += 1
            file_part, _, anchor = target.partition("#")
            dest = path if not file_part else (path.parent / file_part).resolve()
            if not dest.exists():
                problems.append(f"{rel(path)}: {target} (no such file)")
            elif REPO not in dest.parents and dest != REPO:
                problems.append(f"{rel(path)}: {target} (outside the repository)")
            elif anchor and dest.suffix == ".md" and anchor not in anchors(dest):
                problems.append(f"{rel(path)}: {target} (no such heading or anchor)")
            elif anchor and dest.suffix != ".md":
                problems.append(f"{rel(path)}: {target} (an anchor on something that is not Markdown)")
    assert problems == []
    assert checked > 100


def test_the_slug_function_follows_the_headings_we_use():
    assert slug("Why database roles and `session_user`") == "why-database-roles-and-session_user"
    assert slug("A token leaked, or a consumer misbehaves") == "a-token-leaked-or-a-consumer-misbehaves"
    assert slug("`my_proposals`") == "my_proposals"
    assert slug("Security model in one page") == "security-model-in-one-page"


# ------------------------------------------------------------------------------------- environment variables

MG_NAME = re.compile(r"MG_[A-Z0-9_]+")
CONSUMER_PATTERNS = {"MG_CONSUMER_<NAME>_TOKEN", "MG_CONSUMER_<NAME>_DSN"}


def constants(paths) -> set[str]:
    """Every string constant of the Python files that is, as a whole, an MG_* name (or PORT)."""
    found: set[str] = set()
    for path in paths:
        for node in ast.walk(ast.parse(read(path))):
            if isinstance(node, ast.Constant) and isinstance(node.value, str):
                if MG_NAME.fullmatch(node.value) or node.value == "PORT":
                    found.add(node.value)
    return found


def expand(names: set[str]) -> set[str]:
    """`MG_CONSUMER_` is the prefix the code builds per-consumer names from."""
    return (names - {"MG_CONSUMER_"}) | (CONSUMER_PATTERNS if "MG_CONSUMER_" in names else set())


def package_variables() -> set[str]:
    return expand(constants(sorted((REPO / "memory_gate").glob("*.py"))))


def kit_variables() -> set[str]:
    names = constants(sorted((REPO / "kit").rglob("*.py")))
    for script in sorted((REPO / "kit").rglob("*.sh")):
        names |= set(MG_NAME.findall(read(script)))
    return names


def demo_variables() -> set[str]:
    names: set[str] = set()
    for path in sorted((REPO / "demo").rglob("*")):
        if path.is_file() and (REPO / "demo" / "vault") not in path.parents and path.suffix in (
                ".py", ".sh", ".yml", ".sql", ".toml"):
            names |= {n for n in MG_NAME.findall(read(path)) if n.startswith("MG_DEMO_") and not n.endswith("_")}
    return names


def suite_variables() -> set[str]:
    names = constants(p for p in sorted((REPO / "tests").rglob("*.py")) if p.name != "test_docs.py")
    return {n for n in names if n.startswith(("MG_TEST_", "MG_HYPOTHESIS_"))}


def test_every_variable_the_code_reads_is_documented():
    docs = all_docs_text()
    package = package_variables()
    assert {"MG_SYNC_DSN", "MG_WRITER_DSN", "MG_APPROVER_DSN", "MG_VERIFY_EXPECTED", "PORT"} <= package
    assert len(package) >= 17
    missing = sorted(name for name in package if f"`{name}`" not in docs)
    assert missing == [], "read by memory_gate/ and not documented in docs/"
    example = read(REPO / ".env.example")
    assert sorted(n for n in package if n.replace("<NAME>", "ALICE") not in example
                  and not n.startswith("MG_VERIFY_")) == [], "not in .env.example"

    kit_docs = "\n".join(read(p) for p in sorted((REPO / "kit").rglob("*.md")))
    kit = kit_variables()
    assert {"MG_GUARD_CONFIG", "MG_GUARD_VAULT_ROOTS"} <= kit
    assert sorted(n for n in kit if f"`{n}`" not in kit_docs) == [], "read by kit/ and not in its documents"

    demo_doc = read(DOCS / "demo.md")
    read_by_scripts = constants(sorted((REPO / "demo").glob("*.py")))
    assert {"MG_DEMO_PORT", "MG_DEMO_URL", "MG_DEMO_ALICE_TOKEN", "MG_DEMO_BOB_TOKEN"} <= read_by_scripts
    assert sorted(n for n in read_by_scripts if f"`{n}`" not in demo_doc) == [], "not in docs/demo.md"

    contributing = read(REPO / "CONTRIBUTING.md")
    tests = suite_variables()
    assert {"MG_TEST_ADMIN_DSN", "MG_TEST_REQUIRE_DB", "MG_TEST_REQUIRE_DOCKER", "MG_HYPOTHESIS_PROFILE"} <= tests
    assert sorted(n for n in tests if f"`{n}`" not in contributing) == [], "not in CONTRIBUTING.md"


def test_every_documented_variable_exists_in_the_code():
    known = package_variables() | kit_variables() | demo_variables() | suite_variables()
    mention = re.compile(r"MG_[A-Z0-9_]*(?:<NAME>[A-Z0-9_]*)?\*?")
    consumer = re.compile(r"MG_CONSUMER_(?:\*|(?:<NAME>|[A-Z0-9]+)_(?:TOKEN|DSN|\*))")
    unknown = set()
    for path in DOCUMENTS + [REPO / ".env.example"]:
        for name in mention.findall(read(path)):
            if name.startswith("MG_CONSUMER_"):
                if not consumer.fullmatch(name):
                    unknown.add(f"{rel(path)}: {name}")
            elif name not in known:
                unknown.add(f"{rel(path)}: {name}")
    assert sorted(unknown) == []


def test_the_documented_defaults_are_the_defaults_of_the_code():
    rows = dict(re.findall(r"^\| `((?:MG_|PORT)[A-Z_]*)` \|[^|]*\| ([^|]*) \|$", read(DOCS / "server.md"), flags=re.M))
    defaults = {f.name: f.default for f in dataclasses.fields(Config)}
    expected = {
        "MG_SERVER_NAME": defaults["server_name"], "MG_MAX_CONCURRENT_DB": defaults["max_concurrent_db"],
        "MG_STATEMENT_TIMEOUT_MS": defaults["statement_timeout_ms"], "MG_LOG_LEVEL": defaults["log_level"],
        "MG_DB_WAIT_SECONDS": int(defaults["db_wait_seconds"]), "MG_HOST": defaults["host"], "PORT": defaults["port"],
    }
    for name, value in expected.items():
        assert rows[name].startswith(f"`{value}`"), name


# --------------------------------------------------------------------------------------------------- commands


def console_scripts() -> set[str]:
    return set(tomllib.loads(read(REPO / "pyproject.toml"))["project"]["scripts"])


def test_every_console_script_is_documented_and_no_other_command_is_named():
    scripts = console_scripts()
    assert scripts == {"memory-gate", "memory-gate-sync", "memory-gate-review", "memory-gate-writer",
                       "memory-gate-verify", "memory-gate-pending", "memory-gate-admin"}
    readme, docs = read(REPO / "README.md"), all_docs_text()
    for script in scripts:
        assert f"`{script}`" in readme, f"{script} is not in the README"
        assert f"`{script}`" in docs or f"`{script} " in docs, f"{script} is not in docs/"
    named = set()
    for path in DOCUMENTS:
        named |= {f"{rel(path)}: {name}" for name in re.findall(r"\bmemory-gate-[a-z]+(?:-[a-z]+)*", read(path))
                  if name not in scripts}
    assert sorted(named) == []


def test_the_documented_tools_are_the_tools_of_the_server():
    config = Config(consumers=(Consumer("alice", "t" * 40, "postgresql://alice@localhost/db"),))
    tools = anyio.run(build_mcp(config, database=None).list_tools)
    doc, readme = read(DOCS / "server.md"), read(REPO / "README.md")
    names = [tool.name for tool in tools]
    assert names == ["search", "fetch", "recent", "propose", "my_proposals"]
    assert re.findall(r"^### `(\w+)`$", doc, flags=re.M) == names
    for tool in tools:
        assert f"`{tool.name}`" in readme
        section = doc.split(f"### `{tool.name}`", 1)[1].split("\n## ", 1)[0].split("\n### ", 1)[0]
        schema = tool.model_dump()
        properties = (schema.get("input_schema") or schema.get("inputSchema"))["properties"]
        documented = re.findall(r"^\| `(\w+)` \|", section, flags=re.M)
        assert documented == list(properties), tool.name


# ------------------------------------------------------------------------------------------- test references


@pytest.mark.parametrize("name", ["threat-tests.md", "threat-model.md"])
def test_every_test_reference_points_to_a_test(name):
    doc = read(DOCS / name)
    current, checked, missing = None, 0, []
    for m in re.finditer(r"`((?:[\w/]+\.py)?)::(\w+)(?:\[[^\]`]*\])?`|`([\w/]+\.py)`", doc):
        if m.group(3):
            current = m.group(3)
            if not (REPO / "tests" / current).is_file() and not (REPO / current).is_file():
                missing.append(current)
            continue
        current = m.group(1) or current
        path = REPO / "tests" / str(current)
        checked += 1
        if not path.is_file() or not re.search(rf"^(?:async )?def {m.group(2)}\b", read(path), flags=re.M):
            missing.append(f"{current}::{m.group(2)}")
    assert missing == []
    if name == "threat-tests.md":
        assert checked > 180


def test_the_rows_of_the_test_map_are_numbered_and_the_threat_model_names_each_one():
    rows = re.findall(r'^\| <a name="t(\d+)"></a>T(\d+) \|', read(DOCS / "threat-tests.md"), flags=re.M)
    assert rows and all(a == b for a, b in rows)
    numbers = [int(a) for a, _ in rows]
    assert numbers == list(range(1, len(numbers) + 1))
    cited = {int(n) for n in re.findall(r"\(threat-tests\.md#t(\d+)\)", read(DOCS / "threat-model.md"))}
    assert cited == set(numbers)


def test_every_known_limitation_is_listed_once_in_the_threat_model():
    doc = read(DOCS / "threat-model.md")
    section = doc.split("## Known limitations", 1)[1].split("\n## ", 1)[0]
    listed = re.findall(r"^- \*\*([A-Z]\d+)\b", section, flags=re.M)
    expected = [f"{letter}{i}" for letter, count in (("S", 10), ("Y", 10), ("W", 12), ("D", 16), ("V", 5), ("K", 5),
                                                     ("H", 10), ("B", 5)) for i in range(1, count + 1)]
    assert sorted(listed) == sorted(expected)
    assert f"{len(expected)} items" in read(REPO / "README.md")
    # The lists that stay with the kit have the same number of items as their summary here.
    hooks = read(REPO / "kit" / "hooks" / "README.md").split("## Known bypasses", 1)[1].split("\nFalse positives", 1)[0]
    assert len(re.findall(r"^- \*\*", hooks, flags=re.M)) == 10
    backup = read(REPO / "kit" / "backup" / "README.md").split("**What it does not prove**", 1)[1].split("\n## ", 1)[0]
    assert len(re.findall(r"^- ", backup, flags=re.M)) == 5
    kit = read(REPO / "kit" / "README.md").split("## What the kit does not do", 1)[1].split("\nNot included", 1)[0]
    assert len(re.findall(r"^- \*\*", kit, flags=re.M)) == 5
    # Each component document points at the list instead of keeping its own.
    for name, ids in (("server.md", "S1 to S10"), ("sync.md", "Y1 to Y10"), ("review-and-writer.md", "W1 to W12"),
                      ("verify.md", "V1 to V5")):
        text = read(DOCS / name)
        assert ids in text and "threat-model.md#" in text, name
    schema = read(REPO / "schema" / "README.md")
    assert "D1 to D16" in schema and "docs/threat-model.md#known-limitations" in schema


# -------------------------------------------------------------------------------------------- codes and reasons


def table_codes(text: str, heading: str) -> list[str]:
    """The first cells, when they are one code span or one number, of the first table after `heading`."""
    section = text.split(heading, 1)[1]
    section = re.split(r"\n#{2,4} ", section, maxsplit=1)[0]
    return re.findall(r"^\| `?([\w:]+)`? \|", section, flags=re.M)


def test_the_failure_reasons_of_the_writer_are_the_documented_ones():
    doc = read(DOCS / "review-and-writer.md")
    documented = table_codes(doc, "### Failure reasons")
    assert documented[0] == "Reason"
    assert sorted(documented[1:]) == sorted(writer._REASONS)
    assert len(set(documented)) == len(documented)


def test_the_exit_codes_are_the_documented_ones():
    doc = read(DOCS / "review-and-writer.md")
    review_part, writer_part = doc.split("## The writer", 1)
    assert table_codes(review_part, "### Exit codes") == [
        str(code) for code in (review.EXIT_OK, review.EXIT_REFUSED, review.EXIT_CONFIG)] == ["0", "1", "2"]
    assert table_codes(writer_part, "### Output and exit codes") == ["0", "1", "2"]
    assert writer.Result().exit_code == 0 and writer.Result(errors=1).exit_code == 1
    assert table_codes(read(DOCS / "verify.md"), "## Configuration\n")[-3:] == [
        str(code) for code in (verify.EXIT_OK, verify.EXIT_FAILED, verify.EXIT_CONFIG)] == ["0", "1", "2"]
    assert table_codes(read(DOCS / "sync.md"), "## Output and exit codes") == ["0", "1", "2"]
    assert sync.Result().exit_code == 0 and sync.Result(failed=True).exit_code == 1


def test_the_sqlstates_of_the_schema_are_the_documented_ones():
    raised = set()
    for file in sorted((REPO / "schema").glob("*.sql")):
        raised |= set(re.findall(r"ERRCODE = '(MG\d{3})'", read(file)))
    documented = table_codes(read(REPO / "schema" / "README.md"), "## Error codes")
    assert documented[0] == "SQLSTATE"
    assert sorted(documented[1:]) == sorted(raised) and len(raised) == 7
    mentioned = set()
    for path in DOCUMENTS:
        mentioned |= set(re.findall(r"\bMG4\d{2}\b", read(path)))  # MG0xx are check ids of the linter
    assert mentioned <= raised
    assert set(gate_db._BY_SQLSTATE) & raised == {"MG403", "MG429"}  # the two a consumer can cause
    assert writer._LOST <= raised


def test_the_error_messages_of_the_server_are_the_documented_ones():
    doc = read(DOCS / "server.md").split("## Errors", 1)[1].split("\n## ", 1)[0]
    classes = [cls for cls in vars(gate_db).values()
               if isinstance(cls, type) and issubclass(cls, gate_db.GateError) and cls is not gate_db.GateError]
    assert len(classes) >= 9
    for cls in classes:
        assert f"| `{cls.public}` | `error:{cls.kind}` |" in doc, cls.__name__
    labels = set(re.findall(r"`error:([a-z_]+)`", doc))
    assert labels == {cls.kind for cls in classes} | {"no_consumer"}
    assert "`not found`" in doc and "`not authenticated`" in doc and "`rejected:validation`" in doc


def test_the_skip_counters_of_the_sync_are_the_documented_ones():
    doc = read(DOCS / "sync.md")
    assert re.findall(r"^\| `skipped_([a-z_]+)` \|", doc, flags=re.M) == list(sync.SKIP_REASONS)
    sample = re.search(r"^    (sync finished: .*)$", doc, flags=re.M).group(1)
    assert re.sub(r"=\d+", "=0", sample) == sync.Result().summary()
    sample = re.search(r"^    (writer finished: .*)$", read(DOCS / "review-and-writer.md"), flags=re.M).group(1)
    assert re.sub(r" written_ids=.*$", "", re.sub(r"=\d+", "=0", sample)) == writer.Result().summary()


# ---------------------------------------------------------------------------------------------- compose, shell


def compose() -> tuple[set[str], set[str]]:
    """(services, profiles) of the demo Compose file, read without a YAML library."""
    text = read(REPO / "demo" / "docker-compose.yml")
    body = text.split("\nservices:\n", 1)[1]
    body = re.split(r"\n(?=[A-Za-z])", body, maxsplit=1)[0]
    services = set(re.findall(r"^  ([a-z][a-z0-9-]*):\s*$", body, flags=re.M))
    profiles = set(re.findall(r'"([a-z]+)"', " ".join(re.findall(r"^\s+profiles: (\[.*\])\s*$", body, flags=re.M))))
    return services, profiles


def logical_lines(block: str) -> list[str]:
    """The commands of a shell block: comment lines dropped, backslash continuations joined."""
    lines, current = [], ""
    for line in block.split("\n"):
        if not current and line.lstrip().startswith("#"):
            continue
        current += line.rstrip("\\") + " " if line.rstrip().endswith("\\") else line
        if not line.rstrip().endswith("\\"):
            if current.strip():
                lines.append(current.strip())
            current = ""
    return lines


def code_spans(path: Path) -> list[str]:
    """Every piece of code in a document: fenced blocks, indented blocks and inline spans, as logical lines."""
    prose, blocks = split_code(read(path))
    spans = [line for _, body in blocks for line in logical_lines(body)]
    spans += [line.strip() for line in prose.split("\n") if line.startswith("    ")]
    spans += re.findall(r"`([^`\n]+)`", prose)
    return spans


TAKES_A_VALUE = {"--user", "-u", "--entrypoint", "-e", "--env", "-v", "--volume", "-w", "--workdir", "--name", "-p",
                 "--publish", "--index"}


def compose_service(command: str) -> tuple[str | None, list[str], list[str]]:
    """(service of a `docker compose ... run|exec` command or None, profiles named, files named)."""
    try:
        words = shlex.split(command, comments=True)
    except ValueError:
        words = command.split()
    if words[:2] != ["docker", "compose"]:
        return None, [], []
    profiles = [words[i + 1] for i, w in enumerate(words[:-1]) if w == "--profile"]
    files = [words[i + 1] for i, w in enumerate(words[:-1]) if w in ("-f", "--env-file")]
    service = None
    for i, word in enumerate(words):
        if word in ("run", "exec"):
            rest = iter(words[i + 1:])
            for arg in rest:
                if arg in TAKES_A_VALUE:
                    next(rest, None)
                elif not arg.startswith("-"):
                    service = arg
                    break
            break
    return service, profiles, files


def test_every_compose_service_named_in_the_documents_exists():
    services, profiles = compose()
    assert {"db", "init", "vault-init", "sync", "server", "review", "writer", "verify", "backup", "pending"} == services
    assert profiles == {"tools"}
    problems, seen = [], set()
    for path in DOCUMENTS:
        for span in code_spans(path):
            for command in re.split(r"\s*(?:&&|;)\s*", span):
                service, named, _ = compose_service(command.strip())
                if service is not None:
                    seen.add(service)
                    if service not in services:
                        problems.append(f"{rel(path)}: service {service}")
                problems += [f"{rel(path)}: profile {p}" for p in named if p not in profiles]
    assert problems == []
    assert {"review", "writer", "sync", "verify", "backup", "db"} <= seen
    demo = read(DOCS / "demo.md")
    assert sorted(s for s in services if not re.search(rf"(?<![\w-]){s}(?![\w-])", demo)) == []


EXTERNAL_PROGRAMS = {"docker", "python3", "curl", "mkdir", "rm"}
MADE_BY_THE_DEMO = ("demo/.env", "demo/backups")


@pytest.mark.parametrize("name", ["README.md", "docs/demo.md"])
def test_the_shell_blocks_name_only_things_that_exist(name):
    path = REPO / name
    commands = [line for block in fenced(read(path), "sh") for line in logical_lines(block)]
    assert len(commands) >= 7
    services, profiles = compose()
    for command in commands:
        words = shlex.split(command)
        program = words[0]
        if "/" in program:
            script = REPO / program
            assert script.is_file() and os.access(script, os.X_OK), f"{name}: {program}"
        else:
            assert program in EXTERNAL_PROGRAMS, f"{name}: {program}"
        if program == "python3":
            assert (REPO / words[1]).is_file(), f"{name}: {words[1]}"
        service, named, files = compose_service(command)
        if program == "docker":
            assert words[1] == "compose" and files[:2] == ["demo/docker-compose.yml", "demo/.env"], command
            assert set(named) <= profiles and (service is None or service in services), command
        # Every path of the repository named in the command exists, except what the demo itself creates.
        for found in re.findall(r"(?<![\w/.-])((?:demo|kit|schema|scripts|docs|tests|memory_gate)/[\w./*-]*)", command):
            if found.rstrip("/").startswith(MADE_BY_THE_DEMO):
                continue
            assert (REPO / found).exists(), f"{name}: {found}"


def test_the_readme_demo_is_a_part_of_the_demo_document():
    """The short demo of the README uses only commands that the full walk-through has, word for word."""
    full = {line for block in fenced(read(DOCS / "demo.md"), "sh") for line in logical_lines(block)}
    short = [line for block in fenced(read(REPO / "README.md"), "sh") for line in logical_lines(block)]
    assert short and sorted(line for line in short if line not in full) == []


# ----------------------------------------------------------------------------------------------------- Mermaid

DIAGRAMS = ("flowchart", "graph", "stateDiagram-v2", "sequenceDiagram")


def mermaid_blocks() -> list[tuple[str, str]]:
    return [(rel(path), body) for path in DOCUMENTS for body in fenced(read(path), "mermaid")]


def test_there_is_one_diagram_in_the_readme_and_the_state_diagram_in_the_architecture():
    assert len(fenced(read(REPO / "README.md"), "mermaid")) == 1
    kinds = [body.split()[0] for body in fenced(read(DOCS / "architecture.md"), "mermaid")]
    assert "stateDiagram-v2" in kinds and "flowchart" in kinds


@pytest.mark.parametrize("where,body", mermaid_blocks())
def test_mermaid_blocks_are_plausible(where, body):
    lines = [line for line in body.split("\n") if line.strip() and not line.strip().startswith("%%")]
    kind = lines[0].split()[0]
    assert kind in DIAGRAMS, where
    for line in lines:
        assert line.count('"') % 2 == 0, f"{where}: unbalanced quotes in {line!r}"
        bare = re.sub(r'"[^"]*"', '""', line).replace("[*]", "")
        for opening, closing in ("()", "[]", "{}"):
            assert bare.count(opening) == bare.count(closing), f"{where}: unbalanced {opening}{closing} in {line!r}"
    if kind in ("flowchart", "graph"):
        assert lines[0].split()[1] in ("LR", "TD", "TB", "RL", "BT")
        nodes, edges = set(), []
        for line in lines[1:]:
            text = re.sub(r'"[^"]*"', '""', line.strip())
            declared = re.fullmatch(r"(\w+)\s*(?:\[\(\"\"\)\]|\[\"\"\]|\(\"\"\)|\{\"\"\})", text)
            edge = re.fullmatch(r"(\w+)\s*(?:-->|-\.->|---|==>)\s*(?:\|\"\"\|\s*|\|[^|\"]*\|\s*)?(\w+)", text)
            assert declared or edge, f"{where}: neither a node nor an edge: {line!r}"
            if declared:
                nodes.add(declared.group(1))
            else:
                edges.append(edge.groups())
        assert edges and all(a in nodes and b in nodes for a, b in edges), where
        assert {n for edge in edges for n in edge} == nodes, f"{where}: a node without an edge"
    if kind == "stateDiagram-v2":
        states, transitions = set(), []
        for line in lines[1:]:
            text = line.strip()
            declared = re.fullmatch(r'state "[^"]+" as (\w+)', text)
            moved = re.fullmatch(r"(\[\*\]|\w+) --> (\[\*\]|\w+)(?:: [\w ,]+)?", text)
            assert declared or moved, f"{where}: neither a state nor a transition: {line!r}"
            if declared:
                states.add(declared.group(1))
            else:
                transitions.append(moved.groups()[:2])
        assert transitions and all(s in states | {"[*]"} for pair in transitions for s in pair), where


def test_the_state_diagram_is_the_state_machine_of_the_schema():
    """Every transition the trigger allows is an arrow of the diagram, and the other way round."""
    diagram = next(b for b in fenced(read(DOCS / "architecture.md"), "mermaid") if b.startswith("stateDiagram"))
    names = {alias: f"{d}/{e}" for d, e, alias in re.findall(r'state "(\w+) / (\w+)" as (\w+)', diagram)}
    drawn = {(names[a], names[b]) for a, b in re.findall(r"^\s*(\w+) --> (\w+)", diagram, flags=re.M)}
    allowed = {
        ("pending/none", "approved/queued"), ("pending/none", "rejected/none"),
        ("approved/queued", "rejected/none"), ("approved/failed", "rejected/none"),
        ("approved/queued", "approved/writing"),
        ("approved/writing", "approved/written"), ("approved/writing", "approved/failed"),
        ("approved/failed", "approved/queued"),
    }
    assert drawn == allowed
    sql = read(REPO / "schema" / "003_outcomes.sql")
    trigger = sql.split("CREATE OR REPLACE FUNCTION mg.outcomes_transition()", 1)[1].split("$$;", 1)[0]
    for state in {s for pair in allowed for s in pair}:
        decision, execution = state.split("/")
        assert f"'{decision}'" in trigger and f"'{execution}'" in trigger


# ------------------------------------------------------------------------------------------------------- words


def test_the_documents_make_no_marketing_claims():
    banned = re.compile(r"\b(secure|securely|robust|powerful|seamless|seamlessly|bulletproof|military-grade|"
                        r"enterprise-grade|unbreakable|blazing)\b", re.IGNORECASE)
    found = [f"{rel(path)}: {m.group(0)}" for path in DOCUMENTS for m in banned.finditer(read(path))]
    assert found == []


def test_the_readme_is_a_front_page():
    readme = read(REPO / "README.md")
    assert readme.split("\n")[2] == "One authoritative vault. Many assistants. Scoped reads. Human-approved writes."
    headings = re.findall(r"^## (.+)$", split_code(readme)[0], flags=re.M)
    assert headings == ["What it is", "The problem", "How it works", "What you get", "Demo in 5 minutes",
                        "Security model in one page", "How it compares", "Status and maintenance", "Documentation",
                        "License"]
    assert 200 <= len(readme.split("\n")) <= 290
    for document in sorted(DOCS.glob("*.md")):
        assert f"(docs/{document.name})" in readme, f"{document.name} is not in the documentation map"
    for other in ("SECURITY.md", "CONTRIBUTING.md", "CHANGELOG.md", "schema/README.md", "kit/README.md", "LICENSE"):
        assert f"({other})" in readme, other
