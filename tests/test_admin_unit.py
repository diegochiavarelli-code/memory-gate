"""memory-gate-admin without a database: names, the written DSN, the environment file, the command line, and the
packaging of the schema files (which must be inside the wheel, not only in a checkout)."""

from __future__ import annotations

import argparse
import os
import re
import shutil
import stat
import subprocess
import tarfile
import zipfile
from pathlib import Path
from types import SimpleNamespace

import pytest
from psycopg2.extensions import parse_dsn

from memory_gate import admin, config, verify

REPO = Path(__file__).resolve().parents[1]
ZERO_WIDTH, RIGHT_TO_LEFT, LINE_SEPARATOR = chr(0x200B), chr(0x202E), chr(0x2028)


# ----------------------------------------------------------------------------------------------------- names


@pytest.mark.parametrize("name", ["alice", "a", "vault_sync", "a1_b2", "x" * 63, "null", "select"])
def test_login_names_that_are_accepted(name):
    assert admin.check_login_name(name) == name


@pytest.mark.parametrize("name", [
    "", "Alice", "9a", "_a", "a-b", "a b", "a.b", "x" * 64, "mg_reader", "mg_x", "pg_read_all_data", "public",
    "user", "current_user", "alice\n", "alice\x00", 'a"b', "a'b", "a;b", "al" + chr(0x131) + "ce",
    RIGHT_TO_LEFT + "alice", "alice" + ZERO_WIDTH, None, 7])
def test_login_names_that_are_refused_without_being_repeated(name):
    with pytest.raises(admin.AdminRefused) as info:
        admin.check_login_name(name)
    message = str(info.value)
    assert message.startswith("invalid role name")
    assert not isinstance(name, str) or len(name) < 4 or name not in message


def test_scopes_always_include_public_unless_asked_not_to():
    assert admin.parse_scopes(None) == ("public",)
    assert admin.parse_scopes("") == ("public",)
    assert admin.parse_scopes("finance") == ("finance", "public")
    assert admin.parse_scopes(" journal , finance,finance ") == ("finance", "journal", "public")
    assert admin.parse_scopes("public") == ("public",)
    assert admin.parse_scopes(None, public=False) == ()
    assert admin.parse_scopes("finance", public=False) == ("finance",)
    for raw in ("a,,b", ",", "a,", "Finance", "a b", "a;b", "x" * 32, "fin\nance", "a'b"):
        with pytest.raises(admin.AdminRefused) as info:
            admin.parse_scopes(raw)
        assert "invalid" in str(info.value) and (len(raw) < 4 or raw not in str(info.value))


def test_policy_prefixes():
    # A folder (it ends with "/") or one note (it ends with ".md", in any letter case).
    for prefix in ("Finance/", "a/", "Journal/assistant-log/", "x" * 499 + "/", "caf" + chr(0xE9) + "/",
                   "a'; DROP x; --/", "Fin" + ZERO_WIDTH + "ance/", "MEMORY_POLICY.md", "Notes/Read me.MD", "x.Md",
                   ".md", "a.md/", ".hidden/"):
        assert admin.check_policy_prefix(prefix) == prefix
        assert admin.check_policy_prefix(prefix, removing=True) == prefix
    for prefix in ("", "/abs/", "x" * 501, "a/../b/", "a..b/", "a\\b/", "a\nb/", "a\x00b/", "a\x1b[0m/",
                   "a" + LINE_SEPARATOR + "/", "a" + chr(0xD800) + "/", None):
        with pytest.raises(admin.AdminRefused) as info:
            admin.check_policy_prefix(prefix)
        assert str(info.value).startswith("invalid prefix")
    # Removing refuses only what no version of the table could ever store: the length and the leading '/' of its
    # first CHECK, and what PostgreSQL text cannot hold (NUL, a lone surrogate).
    for prefix in ("", "/abs/", "x" * 501, "a\x00b/", "a" + chr(0xD800) + "/", None):
        with pytest.raises(admin.AdminRefused) as info:
            admin.check_policy_prefix(prefix, removing=True)
        assert str(info.value).startswith("invalid prefix")
    # ... and accepts what the first version of the table accepted, so that such a rule can be named and removed.
    for prefix in ("a/../b/", "a..b/", "a\\b/", "a\nb/", "a\x1b[0m/", "a" + LINE_SEPARATOR + "/", "..", "\\"):
        assert admin.check_policy_prefix(prefix, removing=True) == prefix


def test_a_policy_prefix_must_be_a_folder_or_a_note_and_the_message_says_how_to_write_it():
    """A rule covers every path that starts with its text: `inbox` would also cover `inbox-private/`."""
    for prefix in ("a", "Finance", "Projects/plans", "x" * 500, "a.txt", "a.mdx", "a.md ", "Finance/" + ZERO_WIDTH,
                   "Journal/" + OWNER.replace("//", "/")):
        with pytest.raises(admin.AdminRefused) as info:
            admin.check_policy_prefix(prefix)
        message = str(info.value)
        assert message.startswith("invalid prefix: end it with '/' for a folder")
        assert "'.md' for one note" in message and "inbox-private/" in message
        assert len(prefix) < 4 or prefix not in message  # as everywhere: the value is not repeated
    for prefix in ("a//", "a//b/", "./a/", "a/./b/", ".//", "Journal/" + OWNER + "/"):
        with pytest.raises(admin.AdminRefused) as info:
            admin.check_policy_prefix(prefix)
        assert str(info.value).startswith("invalid prefix: it has an empty or '.' segment")
        assert len(prefix) < 6 or prefix not in str(info.value)
    # Removing is not held to the shape: a rule stored before the database asked for it must be removable by name.
    for prefix in ("a", "Finance", "Journal/log", "a//", "./a/"):
        assert admin.check_policy_prefix(prefix, removing=True) == prefix


def test_host_and_port():
    assert admin.check_host(None) is None and admin.check_port(None) is None
    assert admin.check_host("db.example.test") == "db.example.test" and admin.check_host("::1") == "::1"
    assert admin.check_port("5432") == 5432
    for host in ("", "a b", "a/b", "a@b", "a?b", "h\n", "x" * 254):
        with pytest.raises(admin.AdminRefused):
            admin.check_host(host)
    for port in ("", "0", "65536", "-1", "5432 ", "1e3", "5432\n", chr(0x664)):  # the last one is a digit, not ASCII
        with pytest.raises(admin.AdminRefused):
            admin.check_port(port)


# ------------------------------------------------------------------------------------------------- the DSN


def fake_conn(host="db.example.test", port=5432, dbname="memorygate"):
    return SimpleNamespace(info=SimpleNamespace(host=host, port=port, dbname=dbname))


OWNER = "postgresql://vault_owner:owner-secret@db.example.test:5432/memorygate"


def test_the_dsn_takes_host_port_and_database_from_the_owner_and_names_the_new_role():
    dsn = admin.login_dsn(fake_conn(), OWNER, "alice", "p-_w0rd")
    assert dsn == "postgresql://alice:p-_w0rd@db.example.test:5432/memorygate"
    assert "vault_owner" not in dsn and "owner-secret" not in dsn
    dsn = admin.login_dsn(fake_conn(), OWNER, "alice", "pw", host="public.example.test", port=6432)
    assert dsn == "postgresql://alice:pw@public.example.test:6432/memorygate"


def test_the_password_and_the_database_name_are_percent_encoded():
    password = "p@ss:w/rd?#[]% &=+~'\"\\$`" + chr(0xE9)
    dsn = admin.login_dsn(fake_conn(dbname="my db/~x"), OWNER, "alice", password)
    assert admin._ENV_VALUE.fullmatch(dsn), "nothing a shell would read as syntax"
    assert "~" not in dsn and " " not in dsn
    parsed = parse_dsn(dsn)
    assert (parsed["user"], parsed["password"], parsed["dbname"]) == ("alice", password, "my db/~x")
    assert (parsed["host"], parsed["port"]) == ("db.example.test", "5432")


def test_the_dsn_keeps_the_sslmode_of_the_owner_and_handles_ipv6_and_sockets():
    dsn = admin.login_dsn(fake_conn(), OWNER + "?sslmode=verify-full&application_name=x", "alice", "pw")
    assert dsn == "postgresql://alice:pw@db.example.test:5432/memorygate?sslmode=verify-full"
    assert parse_dsn(dsn)["sslmode"] == "verify-full"
    assert "sslmode" not in admin.login_dsn(fake_conn(), OWNER + "?sslmode=bogus%20value", "alice", "pw")

    parsed = parse_dsn(admin.login_dsn(fake_conn(host="2001:db8::1"), OWNER, "alice", "pw"))
    assert (parsed["host"], parsed["port"]) == ("2001:db8::1", "5432")

    dsn = admin.login_dsn(fake_conn(host="/var/run/postgresql", port=5433), "dbname=memorygate", "alice", "pw")
    assert admin._ENV_VALUE.fullmatch(dsn)
    parsed = parse_dsn(dsn)
    assert (parsed["host"], parsed["port"], parsed["user"], parsed["dbname"]) == (
        "/var/run/postgresql", "5433", "alice", "memorygate")

    for host in ("", "bad host", "a,b"):
        with pytest.raises(admin.AdminRefused) as info:
            admin.login_dsn(fake_conn(host=host), OWNER, "alice", "pw")
        assert "--host" in str(info.value) and "owner-secret" not in str(info.value)


def test_generated_secrets_are_long_random_and_safe_in_a_file():
    values = {admin.new_secret() for _ in range(50)}
    assert len(values) == 50
    assert all(len(v) >= 43 and re.fullmatch(r"[A-Za-z0-9_-]+", v) for v in values)
    assert all(len(v) >= config.MIN_TOKEN_LENGTH for v in values)


# -------------------------------------------------------------------------------------- the environment file


def test_the_environment_file_is_created_exclusively_with_mode_600(tmp_path):
    path = tmp_path / "alice.env"
    old = os.umask(0)
    try:
        admin.write_env_file(path, {"MG_CONSUMER_ALICE_TOKEN": "t" * 43, "MG_CONSUMER_ALICE_DSN": "postgresql://x"},
                             "Memory Gate consumer alice.")
    finally:
        os.umask(old)
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    lines = path.read_text(encoding="ascii").split("\n")
    assert lines[0] == "# Memory Gate consumer alice." and lines[1].startswith("# This file holds secrets")
    assert lines[2:] == ["MG_CONSUMER_ALICE_TOKEN=" + "t" * 43, "MG_CONSUMER_ALICE_DSN=postgresql://x", ""]

    before = path.read_bytes()
    with pytest.raises(FileExistsError):
        admin.write_env_file(path, {"A": "b"}, "again")
    assert path.read_bytes() == before, "an existing file is left exactly as it was"

    # A symbolic link is not followed, dangling or not: nothing is written where it points.
    target, link = tmp_path / "target", tmp_path / "link.env"
    link.symlink_to(target)
    with pytest.raises(OSError):
        admin.write_env_file(link, {"A": "b"}, "link")
    assert not target.exists()


def test_the_path_is_checked_before_anything_is_changed(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    assert admin.check_env_path(Path("new.env")) == Path(os.path.abspath("new.env"))
    (tmp_path / "old.env").write_text("x\n")
    (tmp_path / "dangling.env").symlink_to(tmp_path / "nowhere")
    locked = tmp_path / "locked"
    locked.mkdir(mode=0o500)
    cases = [(Path("old.env"), "already exists"), (Path("dangling.env"), "already exists"),
             (Path("missing/x.env"), "missing or not writable")]
    if os.geteuid() != 0:  # root may write into a folder of mode 500: nothing to refuse there
        cases.append((locked / "x.env", "missing or not writable"))
    for path, message in cases:
        with pytest.raises(admin.AdminRefused) as info:
            admin.check_env_path(path)
        assert message in str(info.value)
    # A path with an escape sequence in it is shown with the sequence made visible.
    odd = tmp_path / "a\x1b[2Kb.env"
    odd.write_text("x\n")
    with pytest.raises(admin.AdminRefused) as info:
        admin.check_env_path(odd)
    assert "\x1b" not in str(info.value) and "\\x1b[2Kb.env" in str(info.value)


# ------------------------------------------------------------------------------------------ the command line


def leaves(parser: argparse.ArgumentParser, prefix: tuple[str, ...] = ()) -> list[tuple[str, ...]]:
    """Every (area, command) of the parser."""
    found = []
    for action in parser._actions:
        if isinstance(action, argparse._SubParsersAction):
            for name, sub in action.choices.items():
                deeper = leaves(sub, (*prefix, name))
                found += deeper or [(*prefix, name)]
    return found


def test_the_commands_are_the_documented_ones():
    commands = leaves(admin._parser())
    assert sorted(commands) == sorted([
        ("schema", "apply"), ("schema", "status"), ("scope", "add"), ("scope", "list"),
        ("consumer", "add"), ("consumer", "rotate"), ("consumer", "disable"), ("consumer", "list"),
        ("service", "add"), ("service", "rotate"), ("service", "disable"), ("service", "list"),
        ("policy", "set"), ("policy", "unset"), ("policy", "list")])
    operations = (REPO / "docs" / "operations.md").read_text(encoding="utf-8")
    docstring = admin.__doc__
    for area, command in commands:
        assert f"memory-gate-admin {area} {command}" in operations, f"{area} {command} is not in docs/operations.md"
        assert re.search(rf"\b{area} {command}\b", docstring), f"{area} {command} is not in the module docstring"
    assert "`MG_OWNER_DSN`" in operations and "--allow-superuser" in operations


def test_every_help_text_can_be_shown_and_names_no_value(capsys):
    for argv in [(), *{(area,) for area, _ in leaves(admin._parser())}, *leaves(admin._parser())]:
        with pytest.raises(SystemExit) as info:
            admin.main([*argv, "--help"], env={"MG_OWNER_DSN": OWNER})
        out, err = capsys.readouterr()
        assert info.value.code == 0 and out.startswith("usage: memory-gate-admin") and err == ""
        assert "owner-secret" not in out and "postgresql://" not in out


@pytest.mark.parametrize("argv", [
    [OWNER], ["consumer", OWNER], ["consumer", "add"], ["consumer", "add", "alice", "--bogus", OWNER],
    ["consumer", "add", "alice", OWNER], ["consumer", "rotate", "alice", "--e", OWNER], [],
    ["policy", "set", "Finance/"], ["--allow-superuser"]])
def test_usage_errors_exit_2_and_do_not_repeat_what_was_typed(argv, capsys):
    with pytest.raises(SystemExit) as info:
        admin.main(argv, env={})
    out, err = capsys.readouterr()
    assert info.value.code == 2 and out == ""
    assert "usage: memory-gate-admin" in err and "owner-secret" not in err and "postgresql://" not in err


@pytest.mark.parametrize("argv, message", [
    (["consumer", "add", OWNER], "invalid role name"),
    (["consumer", "add", "alice", "--scopes", OWNER], "invalid scope name"),
    (["consumer", "add", "alice", "--host", OWNER], "invalid --host"),
    (["consumer", "add", "alice", "--port", OWNER], "invalid --port"),
    (["consumer", "rotate", OWNER], "invalid role name"),
    (["consumer", "disable", OWNER], "invalid role name"),
    (["service", "add", OWNER, "vault_sync"], "invalid KIND: one of sync, approver, writer"),
    (["service", "add", "sync", OWNER], "invalid role name"),
    (["scope", "add", OWNER], "invalid scope name"),
    (["policy", "set", "/" + OWNER, "forbidden"], "invalid prefix"),
    (["policy", "set", "Finance/", OWNER], "invalid CATEGORY"),
])
def test_arguments_are_refused_before_connecting_and_without_being_repeated(argv, message, capsys, monkeypatch):
    def connect(*args, **kwargs):
        raise AssertionError("the database must not be contacted for an argument that is refused")

    monkeypatch.setattr(admin, "connect", connect)
    assert admin.main(argv, env={"MG_OWNER_DSN": OWNER}) == admin.EXIT_CONFIG
    out, err = capsys.readouterr()
    assert out == "" and err.startswith("memory-gate-admin: refused: " + message)
    assert "owner-secret" not in err and "postgresql://" not in err


def test_without_the_dsn_the_command_stops_and_an_unexpected_error_shows_no_traceback(capsys, monkeypatch):
    assert admin.main(["scope", "list"], env={}) == admin.EXIT_CONFIG
    assert "MG_OWNER_DSN is missing or empty" in capsys.readouterr().err
    assert admin.main(["scope", "list"], env={"MG_OWNER_DSN": "  "}) == admin.EXIT_CONFIG
    capsys.readouterr()

    def connect(dsn, *args, **kwargs):
        raise KeyError(dsn)  # an error whose text is the secret itself

    monkeypatch.setattr(admin, "connect", connect)
    assert admin.main(["scope", "list"], env={"MG_OWNER_DSN": OWNER}) == admin.EXIT_FAILED
    out, err = capsys.readouterr()
    assert out == "" and "unexpected error (class=KeyError)" in err
    assert "owner-secret" not in err and "Traceback" not in err


# ----------------------------------------------------------------------------------------------- consistency


def test_the_service_kinds_are_those_of_the_verifier_and_name_the_variable_each_tool_reads():
    assert {kind: spec.group for kind, spec in admin.SERVICE_KINDS.items()} == verify.SERVICE_GROUPS
    reads = {"sync": "sync.py", "approver": "review.py", "writer": "writer.py"}
    for kind, spec in admin.SERVICE_KINDS.items():
        if kind in reads:
            assert f'"{spec.variable}"' in (REPO / "memory_gate" / reads[kind]).read_text(encoding="utf-8")
    assert (admin.READER, admin.PROPOSER) == ("mg_reader", "mg_proposer")
    assert admin.SCOPE_PREFIX == verify.SCOPE_PREFIX
    assert {admin.READER, admin.PROPOSER} | set(verify.SERVICE_GROUPS.values()) == set(verify.CORE_GROUPS)


def test_the_printed_snippets_are_what_the_verifier_reads_and_the_variables_what_the_server_reads():
    import tomllib

    login = admin.consumer_login("alice", ("finance", "public"), True)
    assert (login.token_variable, login.dsn_variable) == ("MG_CONSUMER_ALICE_TOKEN", "MG_CONSUMER_ALICE_DSN")
    assert login.groups == ("mg_reader", "mg_proposer", "mg_scope_finance", "mg_scope_public")
    assert str(login.default_file) == "mg-consumer-alice.env"
    reader = admin.consumer_login("bob", (), False)
    assert reader.groups == ("mg_reader",)
    sync = admin.service_login("sync", "vault_sync")
    assert (sync.groups, sync.dsn_variable, sync.token_variable) == (("mg_sync",), "MG_SYNC_DSN", None)
    assert str(sync.default_file) == "mg-sync-vault_sync.env"

    text = "\n".join(["[roles]", admin.expected_snippet(sync, (), False)[-1], "",
                      *admin.expected_snippet(login, ("finance", "public"), True)[2:], "",
                      *admin.expected_snippet(reader, (), False)[2:]])
    expected = verify.parse_expected(tomllib.loads(text))
    assert expected.services == {"sync": ("vault_sync",)}
    by_name = {c.name: c for c in expected.consumers}
    assert (by_name["alice"].role, by_name["alice"].scopes, by_name["alice"].propose) == (
        "alice", frozenset({"finance", "public"}), True)
    assert (by_name["bob"].scopes, by_name["bob"].propose) == (frozenset(), False)
    assert by_name["alice"].dsn_variable == login.dsn_variable

    loaded = config.load_config({login.token_variable: admin.new_secret(),
                                 login.dsn_variable: admin.login_dsn(fake_conn(), OWNER, "alice", "pw")})
    assert loaded.consumer_names == ["alice"]


# ------------------------------------------------------------------------------------------------- packaging


def test_the_schema_files_are_found_through_the_package_in_order():
    files = admin.schema_files()
    names = [name for name, _ in files]
    on_disk = sorted(p.name for p in (REPO / "schema").glob("*.sql"))
    assert names == on_disk and names[:3] == ["001_core.sql", "002_proposals.sql", "003_outcomes.sql"]
    assert [int(name[:3]) for name in names] == list(range(1, len(names) + 1)), "numbered 001, 002, ... without gaps"
    for name, text in files:
        assert text == (REPO / "schema" / name).read_text(encoding="utf-8")
        # Plain SQL only: the files are sent as they are, and a psql meta-command would be a syntax error.
        assert not [line for line in text.split("\n") if line.startswith("\\")], name


def test_every_numbered_sql_file_is_applied_and_nothing_else(tmp_path, monkeypatch):
    for name in ("010_last.sql", "001_core.sql", "004_pending.sql", "README.md", "notes.sql", "01_short.sql",
                 "002_Upper.sql", "003_x.sql.bak", "__init__.py", "005_ok.sql\n"):
        (tmp_path / name).write_text(f"-- {name.strip()}\n", encoding="utf-8")
    monkeypatch.setattr(admin.importlib.resources, "files", lambda package: tmp_path)
    assert admin.schema_files() == [("001_core.sql", "-- 001_core.sql\n"), ("004_pending.sql", "-- 004_pending.sql\n"),
                                    ("010_last.sql", "-- 010_last.sql\n")]

    empty = tmp_path / "empty"
    empty.mkdir()
    monkeypatch.setattr(admin.importlib.resources, "files", lambda package: empty)
    with pytest.raises(admin.AdminRefused) as info:
        admin.schema_files()
    assert "schema files are not in this installation" in str(info.value)

    def missing(package):
        raise ModuleNotFoundError(package)

    monkeypatch.setattr(admin.importlib.resources, "files", missing)
    with pytest.raises(admin.AdminRefused):
        admin.schema_files()


def test_the_wheel_and_the_sdist_contain_the_schema_files(tmp_path):
    """`uv build` makes the sdist from the checkout and the wheel from the sdist: both must carry the SQL, or
    `memory-gate-admin schema apply` works from a checkout only."""
    uv = shutil.which("uv")
    if uv is None:
        pytest.skip("uv is not installed: the wheel is not built")
    out = tmp_path / "dist"
    built = subprocess.run([uv, "build", "--quiet", "--out-dir", str(out), str(REPO)], capture_output=True,
                           text=True, timeout=300, cwd=tmp_path)
    assert built.returncode == 0, built.stderr[-2000:]
    (wheel,), (sdist,) = list(out.glob("*.whl")), list(out.glob("*.tar.gz"))
    sql_files = sorted(p.name for p in (REPO / "schema").glob("*.sql"))
    assert len(sql_files) >= 3

    with zipfile.ZipFile(wheel) as archive:
        names = set(archive.namelist())
        for name in sql_files:
            assert f"memory_gate/schema/{name}" in names
            assert archive.read(f"memory_gate/schema/{name}") == (REPO / "schema" / name).read_bytes()
        assert {"memory_gate/admin.py", "memory_gate/schema/__init__.py"} <= names
        entry_points = archive.read(next(n for n in names if n.endswith(".dist-info/entry_points.txt"))).decode()
        assert "memory-gate-admin = memory_gate.admin:cli" in entry_points
        metadata = archive.read(next(n for n in names if n.endswith(".dist-info/METADATA"))).decode()
        headers = metadata.split("\n\n", 1)[0]
        assert "License-Expression: Apache-2.0" in headers and "\nAuthor" not in headers
        assert "Classifier: Development Status :: 3 - Alpha" in headers and "Requires-Python: >=3.12" in headers
        assert "Project-URL: Repository, https://github.com/diegochiavarelli-code/memory-gate" in headers
        # Nothing else rides along: no tests, no demo, no environment file.
        top = {n.split("/")[0] for n in names}
        assert top == {"memory_gate", next(n for n in top if n.endswith(".dist-info"))}
    with tarfile.open(sdist) as archive:
        members = {m.name.split("/", 1)[1] for m in archive.getmembers() if "/" in m.name}
        assert {f"schema/{name}" for name in sql_files} <= members
        assert {"schema/__init__.py", "memory_gate/admin.py", "pyproject.toml"} <= members


def test_the_package_metadata_and_the_mapping_of_the_schema_folder():
    import tomllib

    data = tomllib.loads((REPO / "pyproject.toml").read_text(encoding="utf-8"))
    project = data["project"]
    home = "https://github.com/diegochiavarelli-code/memory-gate"
    assert set(project["urls"]) == {"Homepage", "Repository", "Issues", "Documentation"}
    assert all(url == home or url.startswith(home + "/") for url in project["urls"].values())
    assert "authors" not in project and "maintainers" not in project
    assert project["license"] == "Apache-2.0" and project["requires-python"] == ">=3.12"
    assert project["keywords"] and "Development Status :: 3 - Alpha" in project["classifiers"]
    assert "Programming Language :: Python :: 3.12" in project["classifiers"]
    assert any(c.startswith("Topic :: ") for c in project["classifiers"])
    assert project["scripts"]["memory-gate-admin"] == "memory_gate.admin:cli"
    tool = data["tool"]["setuptools"]
    assert tool["packages"] == ["memory_gate", admin.SCHEMA_PACKAGE]
    assert tool["package-dir"] == {admin.SCHEMA_PACKAGE: "schema"}
    assert tool["package-data"] == {admin.SCHEMA_PACKAGE: ["*.sql"]}
    # Every Python package folder under memory_gate/ is listed (an explicit list does not find new ones by itself).
    nested = sorted(p.parent.relative_to(REPO).as_posix().replace("/", ".")
                    for p in (REPO / "memory_gate").rglob("__init__.py"))
    assert nested == ["memory_gate"]


def test_the_image_is_built_from_the_lock_file_and_keeps_its_shape():
    docker = "\n".join(line for line in (REPO / "Dockerfile").read_text(encoding="utf-8").split("\n")
                       if not line.startswith("#"))
    ignored = (REPO / ".dockerignore").read_text(encoding="utf-8").split("\n")
    assert docker.count("uv sync --locked --no-dev") == 2 and "pip install" not in docker
    assert re.search(r"^COPY --from=ghcr\.io/astral-sh/uv:\d+\.\d+\.\d+ /uv ", docker, re.M), "a pinned uv"
    assert re.findall(r"^FROM (\S+) AS (\w+)$", docker, re.M) == [
        ("python:3.12-slim", "build"), ("python:3.12-slim", "app"), ("app", "tools"), ("app", "server")]
    assert "COPY schema ./schema" in docker and "COPY pyproject.toml uv.lock ./" in docker
    assert docker.count("USER 10001") == 2 and "HEALTHCHECK" in docker and 'CMD ["memory-gate"]' in docker
    assert "uv.lock" not in ignored and "schema" not in ignored
    assert {".git", ".env", ".env.*", "**/.env", "**/.env.*", "tests", "demo"} <= set(ignored)


def test_the_release_workflow_runs_on_tags_only_with_the_permissions_each_job_needs():
    text = (REPO / ".github" / "workflows" / "release.yml").read_text(encoding="utf-8")
    assert '\non:\n  push:\n    tags:\n      - "v*"\n\n' in text
    code = "\n".join(line for line in text.split("\n") if not line.lstrip().startswith("#"))
    for other in ("pull_request", "workflow_dispatch", "workflow_run", "schedule:", "branches"):
        assert other not in code
    assert "\npermissions: {}\n" in text

    jobs = dict(re.findall(r"^  (\w+):\n((?:(?:    .*)?\n)+)", text.split("\njobs:\n", 1)[1], re.M))
    assert list(jobs) == ["build", "test", "pypi", "images"]
    permissions = {name: re.findall(r"      ([\w-]+): (\w+)", re.search(r"    permissions:\n((?:      .*\n)+)",
                                                                           body).group(1))
                   for name, body in jobs.items()}
    assert permissions["build"] == permissions["test"] == [("contents", "read")]
    assert permissions["pypi"] == [("id-token", "write")]
    assert permissions["images"] == [("contents", "read"), ("packages", "write")]
    for name in ("pypi", "images"):
        assert "    needs: [build, test]\n" in jobs[name]
    assert "    environment:\n      name: pypi\n" in jobs["pypi"] and "actions/checkout" not in jobs["pypi"]
    assert re.findall(r"secrets\.(\w+)", text) == ["GITHUB_TOKEN"] and "secrets.GITHUB_TOKEN" in jobs["images"]
    # No expression is pasted into a script: values reach the shell through the environment.
    for body in re.findall(r"run: \|\n((?:(?:          .*)?\n)+)", text):
        assert "${{" not in body

    # Every action, at the version that was checked when this file was written. A change here is a change to
    # what a release runs: check that the new tag or commit exists, then update the list.
    assert sorted(set(re.findall(r"uses: (\S+)", text))) == [
        "actions/checkout@v7",
        "actions/download-artifact@v8",
        "actions/upload-artifact@v7",
        "astral-sh/setup-uv@1db35dd8eee11c5894872e0b383ae6c406cf738d",
        "pypa/gh-action-pypi-publish@release/v1",
    ]

    # The test job is the one of ci.yml: every command CI runs is run before a release.
    ci = (REPO / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
    ci_test = ci.split("\n  test:\n", 1)[1].split("\n  secrets:\n", 1)[0]
    commands = re.findall(r"^      - run: ([^>\n].*)$", ci_test, re.M)
    commands += re.findall(r"^          (shellcheck .*|demo/.*)$", ci_test, re.M)  # the folded `run: >-` step
    assert len(commands) >= 5
    for command in commands:
        assert command in jobs["test"], f"ci.yml runs `{command}` and release.yml does not"
    assert re.findall(r"uses: (\S+)", ci_test) == re.findall(r"uses: (\S+)", jobs["test"])
    assert re.search(r'postgres: \[.*\]', ci_test).group(0) == re.search(r'postgres: \[.*\]', jobs["test"]).group(0)
