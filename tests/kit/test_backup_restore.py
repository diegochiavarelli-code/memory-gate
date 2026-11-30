"""kit/backup: mg_backup.sh writes a backup that mg_restore_test.sh proves by restoring it into a throwaway
container; a corrupted, truncated or altered backup fails; no password shows up anywhere; nothing is left behind.

These tests need a database (MG_TEST_ADMIN_DSN, as tests/db) and Docker. Without Docker they are skipped, unless
MG_TEST_REQUIRE_DOCKER is set: then a missing Docker is a failure. How the client container reaches the test
database: by default as mg_backup.sh works it out (see its header); set MG_TEST_BACKUP_NETWORK (for example
`container:mg-pg-test`) with MG_TEST_BACKUP_PGHOST and MG_TEST_BACKUP_PGPORT to override.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import secrets
import shutil
import signal
import stat
import subprocess
import sys
import threading
import time
from pathlib import Path

import pytest
from kitload import KIT
from psycopg2 import sql

BACKUP = KIT / "backup" / "mg_backup.sh"
RESTORE = KIT / "backup" / "mg_restore_test.sh"
LABEL = "label=memory-gate.restore-test=1"
FAKE = "hunter2" + "placeholder"  # an invented password, in two pieces so that secret scanners stay quiet
STATE_KEYS = ("notes_count", "proposals_count", "outcomes_count", "outcome_history_count", "scopes_count",
              "policy_rules_count", "notes_sha256", "proposals_sha256", "outcomes_sha256", "outcome_history_sha256",
              "views_count", "functions_count", "triggers_count", "triggers_disabled", "catalog_sha256",
              "public_grants")


# ----------------------------------------------------------------------------------------- no Docker needed


def block(path: Path) -> str:
    text = path.read_text(encoding="utf-8")
    return text[text.index("# ==== BEGIN state query ===="):text.index("# ==== END state query ====")]


def test_both_scripts_compute_the_state_with_the_same_query():
    assert block(BACKUP) == block(RESTORE) and "mg.outcome_history" in block(BACKUP)
    assert all(f"'{key}='" in block(BACKUP) for key in STATE_KEYS)


@pytest.mark.parametrize("script", [BACKUP, RESTORE], ids=["backup", "restore_test"])
def test_the_scripts_are_plain_sh(script):
    text = script.read_text(encoding="utf-8")
    assert text.startswith("#!/bin/sh\n") and "\nset -eu\numask 077\n" in text
    assert os.access(script, os.X_OK)
    for shell in ("sh", "bash", "dash"):
        if shutil.which(shell):
            assert subprocess.run([shell, "-n", str(script)], capture_output=True, timeout=30).returncode == 0, shell
    # POSIX sh: none of the bash-only constructs.
    code = "\n".join(line for line in text.splitlines() if not line.lstrip().startswith("#"))
    code = re.sub(r"cat <<'SQL'\n.*?\nSQL\n", "", code, flags=re.S)  # the SQL text is not shell
    for bashism in (r"\[\[ ", r"^\s*local\s", r"^\s*function\s", r"<<<", r"&>", r"^\s*declare\s", r"\$\{!",
                    r"echo -[en]\b", r" == ", r"\bsource\s", r"\$\(\(.*\+\+", r"^\s*select\s"):
        assert not re.search(bashism, code, flags=re.M), bashism


def run(script: Path, *args, env=None, timeout=600) -> subprocess.CompletedProcess:
    base = {"PATH": os.environ.get("PATH", ""), "HOME": os.environ.get("HOME", "/tmp"),
            "TMPDIR": os.environ.get("TMPDIR", "/tmp")}
    if os.environ.get("DOCKER_HOST"):
        base["DOCKER_HOST"] = os.environ["DOCKER_HOST"]
    return subprocess.run(["sh", str(script), *args], capture_output=True, text=True, timeout=timeout,
                          env={**base, **(env or {})})


@pytest.mark.parametrize("script,args", [(BACKUP, []), (BACKUP, ["--nonsense"]), (BACKUP, ["a", "b"]),
                                         (BACKUP, ["out", "--keep", "0"]), (BACKUP, ["out", "--keep", "many"]),
                                         (BACKUP, ["out", "--keep"]), (RESTORE, []), (RESTORE, ["--nonsense"]),
                                         (RESTORE, ["/no/such/backup/folder"]), (RESTORE, ["a", "--timeout", "soon"])])
def test_usage_errors_exit_2(script, args, tmp_path):
    result = run(script, *args, env={"PGDATABASE": "x", "PGUSER": "x"})
    assert result.returncode == 2 and result.stderr
    assert not any(tmp_path.iterdir())


def test_help_prints_the_header():
    for script in (BACKUP, RESTORE):
        result = run(script, "--help")
        assert result.returncode == 0 and "Exit codes:" in result.stdout and "set -eu" not in result.stdout


@pytest.mark.parametrize("env,expected", [
    ({"PGUSER": "u"}, "PGDATABASE is not set"),
    ({"PGDATABASE": "db"}, "PGUSER is not set"),
    ({"PGUSER": "u", "PGDATABASE": f"postgresql://u:{FAKE}@db.example.invalid/x"}, "plain database name"),
    ({"PGUSER": "u", "PGDATABASE": f"dbname=x password={FAKE}"}, "plain database name"),
])
def test_the_backup_refuses_a_bad_connection_setup_without_echoing_it(env, expected, tmp_path):
    result = run(BACKUP, str(tmp_path / "out"), env=env)
    assert result.returncode == 1 and expected in result.stderr
    assert FAKE not in result.stdout + result.stderr
    assert not (tmp_path / "out").exists()


# -------------------------------------------------------------------------------------- database and Docker


def connection_env(cluster, dbname: str, user: str, password: str) -> tuple[dict[str, str], list[str]]:
    """The libpq environment for the test database, and the extra arguments for mg_backup.sh."""
    p = cluster.admin_params
    env = {"PGHOST": str(p.get("host", "127.0.0.1")), "PGPORT": str(p.get("port", "5432")), "PGUSER": user,
           "PGPASSWORD": password, "PGDATABASE": dbname}
    args = ["--docker"]
    if os.environ.get("MG_TEST_BACKUP_NETWORK"):
        args += ["--docker-network", os.environ["MG_TEST_BACKUP_NETWORK"]]
        env["PGHOST"] = os.environ.get("MG_TEST_BACKUP_PGHOST", "127.0.0.1")
        env["PGPORT"] = os.environ.get("MG_TEST_BACKUP_PGPORT", "5432")
    return env, args


class Processes:
    """Samples the process list while something runs, to prove a secret never appears in any argument list."""

    def __init__(self) -> None:
        self.seen: set[str] = set()
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._loop, daemon=True)

    def _loop(self) -> None:
        while not self._stop.is_set():
            out = subprocess.run(["ps", "-A", "-o", "args"], capture_output=True, text=True, timeout=30).stdout
            self.seen.update(out.splitlines())
            self._stop.wait(0.05)

    def __enter__(self) -> Processes:
        self._thread.start()
        return self

    def __exit__(self, *exc) -> None:
        self._stop.set()
        self._thread.join(timeout=10)


@pytest.fixture(scope="module")
def backed_up(cluster, docker, tmp_path_factory):
    """One database with notes, proposals and decisions in every state, backed up once for the whole module."""
    fixtures = sys.modules["mg_db_fixtures"]  # tests/db/conftest.py, loaded by path in tests/kit/conftest.py

    name = f"mg_test_backup_{secrets.token_hex(4)}"
    backup_role, backup_password = f"mgt_backup_{secrets.token_hex(4)}", secrets.token_urlsafe(32)
    server = fixtures._connect(cluster.admin_params)
    with server.cursor() as cur:
        cur.execute(sql.SQL("CREATE DATABASE {}").format(sql.Identifier(name)))
    db = fixtures.Database(cluster=cluster, name=name, admin=fixtures._connect(cluster.admin_params, dbname=name))
    try:
        db.apply_schema()
        for scope in fixtures.EXTRA_SCOPES:
            db.run("admin", "SELECT mg.scope_add(%s, %s)", (scope, f"test scope {scope}"))
        with db.admin.cursor() as cur:
            for who, groups in fixtures.MEMBERSHIPS.items():
                for group in groups:
                    cur.execute(sql.SQL("GRANT {} TO {}").format(sql.Identifier(group), sql.Identifier(cluster.role(who))))
        db.add_note("Projects/plan.md", "Plan: three raised beds.\n", title="Plan")
        db.add_note("Projects/café 日本.md", "Unicode path and text: été.\n")
        db.add_note("Finance/budget.md", "Budget: twelve units for seeds.\n", scope="finance")
        db.add_note("Journal/day-one.md", "Dear journal.\n", scope="journal")
        db.run("admin", "INSERT INTO mg.policy_rules VALUES ('Finance/', 'forbidden'), ('Journal/log/', 'auto_approve')")
        # Four proposals of gate_alice, which reads `finance` too, and under the auto_approve prefix one of gate_bob,
        # which reads nothing but `public`: the only kind of proposer the policy decides for. So the backup holds
        # every state, the one decided by `policy` included (the same proposal from gate_alice would be pending).
        proposals = [("gate_alice", "Projects/plan.md"), ("gate_alice", "Projects/new.md"),
                     ("gate_alice", "Projects/plan.md"), ("gate_alice", "Projects/other.md"),
                     ("gate_bob", "Journal/log/2026-01-10.md")]
        ids = [db.one(who, "SELECT mg.propose(%s, %s)", (f"proposal text {i}\nsecond line", target))
               for i, (who, target) in enumerate(proposals)]
        assert db.one("admin", "SELECT decided_by FROM mg.outcomes WHERE proposal_id = %s", (ids[4],)) == "policy"
        db.one("approver", "SELECT mg.decide(%s, 'approved', 1)", (ids[0],))
        db.one("writer", "SELECT mg.claim(%s, 2)", (ids[0],))
        db.one("writer", "SELECT mg.mark_written(%s, 3, 'sha256:abc')", (ids[0],))
        db.one("approver", "SELECT mg.decide(%s, 'rejected', 1)", (ids[1],))
        db.one("approver", "SELECT mg.decide(%s, 'approved', 1)", (ids[2],))
        db.one("writer", "SELECT mg.claim(%s, 2)", (ids[2],))
        db.one("writer", "SELECT mg.mark_failed(%s, 3, 'stale_base: the note changed')", (ids[2],))
        # The backup runs as a role of its own that may read everything and owns nothing, with a long random
        # password: what the README recommends, and a value that cannot be in any process list by coincidence.
        with server.cursor() as cur:
            cur.execute(sql.SQL("CREATE ROLE {} LOGIN PASSWORD {} IN ROLE pg_read_all_data").format(
                sql.Identifier(backup_role), sql.Literal(backup_password)))
        env, args = connection_env(cluster, name, backup_role, backup_password)
        out = tmp_path_factory.mktemp("backups")
        with Processes() as processes:
            result = run(BACKUP, str(out), *args, env=env)
        folders = sorted(p for p in out.iterdir() if p.name.startswith("mg-backup-"))
        yield {"db": db, "env": env, "args": args, "out": out, "result": result, "processes": processes.seen,
               "folder": folders[0] if folders else None, "password": env["PGPASSWORD"]}
    finally:
        db.close()
        with server.cursor() as cur:
            cur.execute(sql.SQL("DROP DATABASE IF EXISTS {} WITH (FORCE)").format(sql.Identifier(name)))
            cur.execute(sql.SQL("DROP ROLE IF EXISTS {}").format(sql.Identifier(backup_role)))
        server.close()


def containers(docker: str) -> list[str]:
    return subprocess.run([docker, "ps", "-a", "-q", "--filter", LABEL], capture_output=True, text=True,
                          timeout=60).stdout.split()


def copy_of(backed_up, tmp_path) -> Path:
    target = tmp_path / backed_up["folder"].name
    shutil.copytree(backed_up["folder"], target)
    return target


def rewrite_manifest_for(folder: Path, name: str) -> None:
    """Make the manifest agree with a file that was changed on purpose (what a careless repair would do)."""
    data = (folder / name).read_bytes()
    manifest = folder / "manifest.json"
    text = re.sub(rf'"{re.escape(name)}": \{{"bytes": \d+, "sha256": "[0-9a-f]{{64}}"\}}',
                  f'"{name}": {{"bytes": {len(data)}, "sha256": "{hashlib.sha256(data).hexdigest()}"}}',
                  manifest.read_text(encoding="utf-8"))
    manifest.chmod(0o600)
    manifest.write_text(text, encoding="utf-8")


@pytest.mark.docker
def test_the_backup_is_complete_private_and_describes_the_database(backed_up):
    result, folder, db = backed_up["result"], backed_up["folder"], backed_up["db"]
    assert result.returncode == 0, "mg_backup.sh failed (its output is not shown: it could hold a connection detail)"
    assert folder is not None and re.fullmatch(r"mg-backup-\d{8}T\d{6}Z", folder.name)
    assert sorted(p.name for p in folder.iterdir()) == ["db.dump", "manifest.json", "roles.sql"]
    assert stat.S_IMODE(folder.stat().st_mode) == 0o700
    assert all(stat.S_IMODE(p.stat().st_mode) == 0o600 for p in folder.iterdir())
    assert not any(p.name.startswith(".") for p in backed_up["out"].iterdir()), "no partial folder left behind"

    manifest = json.loads((folder / "manifest.json").read_text(encoding="utf-8"))
    assert manifest["format"] == 1 and manifest["database"] == db.name
    assert manifest["server_major"] >= 16 and manifest["pg_dump_major"] >= manifest["server_major"]
    assert re.fullmatch(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z", manifest["created_utc"])
    for name, entry in manifest["files"].items():
        data = (folder / name).read_bytes()
        assert entry == {"bytes": len(data), "sha256": hashlib.sha256(data).hexdigest()}
    assert (folder / "db.dump").read_bytes().startswith(b"PGDMP")
    state = manifest["state"]
    assert tuple(sorted(state)) == tuple(sorted(STATE_KEYS))
    assert (state["notes_count"], state["proposals_count"], state["outcomes_count"], state["scopes_count"],
            state["policy_rules_count"]) == (4, 5, 5, 3, 2)
    assert state["outcome_history_count"] == db.one("admin", "SELECT count(*) FROM mg.outcome_history") >= 11
    assert state["public_grants"] == 0 and state["triggers_disabled"] == 0
    assert state["views_count"] == 5 and state["triggers_count"] == 11 and state["functions_count"] > 15
    # The notes checksum is exactly what its definition says, computed here independently.
    rows = db.run("admin", 'SELECT path, content_hash FROM mg.notes ORDER BY path COLLATE "C"')
    expected = hashlib.sha256("\n".join(f"{p}\t{h}" for p, h in rows).encode()).hexdigest()
    assert state["notes_sha256"] == expected
    assert "wrote " in result.stdout and "state: notes=4 proposals=5 outcomes=5" in result.stdout


@pytest.mark.docker
def test_no_password_appears_in_output_files_or_process_arguments(backed_up):
    password, folder = backed_up["password"], backed_up["folder"]
    assert len(password) >= 32
    assert password not in backed_up["result"].stdout and password not in backed_up["result"].stderr
    assert not any(password in line for line in backed_up["processes"]), "the password was on a command line"
    assert any("pg_dump" in line or "docker" in line for line in backed_up["processes"]), "the sampler saw the run"
    roles = (folder / "roles.sql").read_text(encoding="utf-8")
    assert "CREATE ROLE mg_reader" in roles and "mg_scope_finance" in roles and "GRANT mg_writer TO" in roles
    assert "PASSWORD" not in roles and "SCRAM-SHA-256" not in roles and "md5" not in roles.lower().replace("md5(", "")
    assert password not in roles and password not in (folder / "manifest.json").read_text(encoding="utf-8")


@pytest.mark.docker
def test_the_restore_test_passes_on_a_good_backup_and_leaves_nothing_behind(backed_up, docker):
    env = {"PGHOST": "db.example.invalid", "PGPASSWORD": "not-used", "PGDATABASE": "live"}  # must be ignored
    result = run(RESTORE, str(backed_up["folder"]), env=env)
    lines = result.stdout.splitlines()
    assert result.returncode == 0, [line for line in lines if line.startswith("FAIL")]
    assert lines[-1] == f"restore test: {len(lines) - 1} passed, 0 failed" and len(lines) - 1 == 24
    assert all(line.startswith("PASS ") for line in lines[:-1])
    for expected in ("PASS file db.dump:", "PASS file roles.sql:", "no network", "PASS roles: restored",
                     "PASS restore: pg_restore finished without errors", "PASS notes_count: 4",
                     "PASS proposals_count: 5", "PASS outcome_history_sha256: matches the manifest",
                     "PASS catalog_sha256: matches the manifest",
                     "PASS privileges: nothing in schema mg is granted to PUBLIC",
                     "PASS schema: 5 views,"):
        assert any(expected in line for line in lines), expected
    assert containers(docker) == [], "the throwaway container was not removed"
    assert backed_up["password"] not in result.stdout + result.stderr


@pytest.mark.docker
@pytest.mark.parametrize("name", ["db.dump", "roles.sql"])
def test_a_truncated_file_fails(backed_up, tmp_path, docker, name):
    folder = copy_of(backed_up, tmp_path)
    data = (folder / name).read_bytes()
    (folder / name).chmod(0o600)
    (folder / name).write_bytes(data[: len(data) // 2])
    result = run(RESTORE, str(folder))
    assert result.returncode == 1 and f"FAIL file {name}:" in result.stdout and "truncated" in result.stdout
    assert containers(docker) == []


@pytest.mark.docker
def test_a_corrupted_dump_fails_even_when_the_manifest_was_made_to_agree(backed_up, tmp_path, docker):
    folder = copy_of(backed_up, tmp_path)
    dump = folder / "db.dump"
    data = bytearray(dump.read_bytes())
    for i in range(len(data) // 3, len(data) // 3 + 400):
        data[i] ^= 0xFF
    dump.chmod(0o600)
    dump.write_bytes(bytes(data))
    first = run(RESTORE, str(folder))
    assert first.returncode == 1 and "FAIL file db.dump: the sha256 differs" in first.stdout
    rewrite_manifest_for(folder, "db.dump")
    second = run(RESTORE, str(folder))
    assert second.returncode == 1, "a corrupted dump passed the restore test"
    assert "PASS file db.dump:" in second.stdout and re.search(r"^FAIL (restore|\w+_(count|sha256)|state)", second.stdout,
                                                                 flags=re.M)
    assert "Plan: three raised beds" not in second.stdout + second.stderr
    assert containers(docker) == []


@pytest.mark.docker
def test_a_manifest_with_a_changed_count_fails(backed_up, tmp_path, docker):
    folder = copy_of(backed_up, tmp_path)
    manifest = folder / "manifest.json"
    text = manifest.read_text(encoding="utf-8")
    assert '"proposals_count": 5,' in text
    manifest.chmod(0o600)
    manifest.write_text(text.replace('"proposals_count": 5,', '"proposals_count": 6,'), encoding="utf-8")
    result = run(RESTORE, str(folder))
    assert result.returncode == 1
    assert "FAIL proposals_count: the manifest says 6, the restored database has 5" in result.stdout
    assert result.stdout.splitlines()[-1] == "restore test: 23 passed, 1 failed"
    assert containers(docker) == []


@pytest.mark.docker
def test_a_failed_restore_on_an_older_server_says_to_refresh_the_image(backed_up, tmp_path, docker):
    """Docker reuses a cached image: the throwaway server can be an older minor release than the one backed up."""
    hint = "this server is older than the one that made the backup"
    folder = copy_of(backed_up, tmp_path)
    dump = folder / "db.dump"
    dump.chmod(0o600)
    dump.write_bytes(b"not a PostgreSQL archive\n")
    rewrite_manifest_for(folder, "db.dump")
    same = run(RESTORE, str(folder))
    assert same.returncode == 1 and "FAIL restore: pg_restore failed" in same.stdout and hint not in same.stdout

    manifest = folder / "manifest.json"
    text, changed = re.subn(r'"server_version": "(\d+)\.\d+"', r'"server_version": "\1.999"',
                            manifest.read_text(encoding="utf-8"))
    assert changed == 1
    manifest.write_text(text, encoding="utf-8")
    newer = run(RESTORE, str(folder))
    line = next(line for line in newer.stdout.splitlines() if line.startswith("FAIL restore:"))
    assert newer.returncode == 1 and hint in line and re.search(r"\(\d+\.999\)", line)
    assert "docker pull postgres:" in line and "--image" in line
    assert containers(docker) == []


@pytest.mark.docker
def test_a_folder_that_is_not_a_backup_fails_cleanly(backed_up, tmp_path, docker):
    (tmp_path / "empty").mkdir()
    result = run(RESTORE, str(tmp_path / "empty"))
    assert result.returncode == 1 and "FAIL manifest:" in result.stdout
    folder = copy_of(backed_up, tmp_path)
    (folder / "manifest.json").chmod(0o600)
    (folder / "manifest.json").write_text('{"format": 1}\n', encoding="utf-8")
    result = run(RESTORE, str(folder))
    assert result.returncode == 1 and "FAIL manifest: not a complete manifest" in result.stdout
    assert containers(docker) == []


@pytest.mark.docker
def test_an_interrupted_restore_test_removes_its_container(backed_up, docker):
    process = subprocess.Popen(["sh", str(RESTORE), str(backed_up["folder"])], stdout=subprocess.PIPE,
                               stderr=subprocess.PIPE, text=True, start_new_session=True)
    try:
        deadline = time.monotonic() + 120
        while not containers(docker) and time.monotonic() < deadline and process.poll() is None:
            time.sleep(0.2)
        assert containers(docker), "the restore test never started its container"
        os.killpg(process.pid, signal.SIGTERM)
        process.communicate(timeout=120)
    finally:
        if process.poll() is None:
            process.kill()
    assert process.returncode != 0
    deadline = time.monotonic() + 30
    while containers(docker) and time.monotonic() < deadline:
        time.sleep(0.5)
    assert containers(docker) == [], "the container survived the interruption"


@pytest.mark.docker
def test_a_wrong_password_fails_and_leaves_no_folder(backed_up, tmp_path):
    env = {**backed_up["env"], "PGPASSWORD": "wrong-" + secrets.token_hex(8)}
    result = run(BACKUP, str(tmp_path / "out"), *backed_up["args"], env=env)
    assert result.returncode == 1 and "cannot connect to the database" in result.stderr
    assert env["PGPASSWORD"] not in result.stdout + result.stderr
    assert list((tmp_path / "out").iterdir()) == [] if (tmp_path / "out").exists() else True


@pytest.mark.docker
def test_keep_removes_only_old_backups_of_its_own(backed_up, tmp_path):
    out = tmp_path / "out"
    out.mkdir()
    (out / "notes.txt").write_text("mine\n", encoding="utf-8")
    (out / "mg-backup-not-one").mkdir()
    (out / "mg-backup-20200101T000000Z").mkdir()  # the right name but no manifest: not a backup, never removed
    made = []
    for _ in range(3):
        result = run(BACKUP, str(out), "--keep", "2", "--quiet", *backed_up["args"], env=backed_up["env"])
        assert result.returncode == 0 and result.stdout == ""
        made.append(sorted(p.name for p in out.iterdir() if (p / "manifest.json").is_file())[-1])
        time.sleep(1.1)  # backup folders are named by the second
    remaining = sorted(p.name for p in out.iterdir())
    assert remaining == sorted(["notes.txt", "mg-backup-not-one", "mg-backup-20200101T000000Z", *made[1:]])
    assert len(set(made)) == 3
