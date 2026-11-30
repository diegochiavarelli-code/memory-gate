"""Fixtures for the kit tests that need a database or Docker.

The database fixtures are the ones of tests/db/conftest.py (a disposable PostgreSQL 16+ server named by
MG_TEST_ADMIN_DSN; each test gets a fresh database with the schema applied): that file is loaded by path, because
conftest files are not importable modules, and its fixtures are re-exported here.

Docker: the backup tests run real containers. They are skipped when the `docker` command or its daemon is not
available, and fail instead when MG_TEST_REQUIRE_DOCKER is set (so that a CI job cannot skip them silently).
"""

from __future__ import annotations

import importlib.util
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

_spec = importlib.util.spec_from_file_location("mg_db_fixtures", Path(__file__).resolve().parents[1] / "db" / "conftest.py")
_db = importlib.util.module_from_spec(_spec)
sys.modules[_spec.name] = _db  # dataclasses look their module up while the class body runs
_spec.loader.exec_module(_db)

admin_params = _db.admin_params
cluster = _db.cluster
db = _db.db
raises_pg = _db.raises_pg

REQUIRE_DOCKER_ENV = "MG_TEST_REQUIRE_DOCKER"


@pytest.fixture(scope="session")
def docker() -> str:
    """The docker command, when the daemon answers."""
    exe = shutil.which("docker")
    reason = "the docker command is not installed"
    if exe:
        try:
            ok = subprocess.run([exe, "version", "--format", "{{.Server.Version}}"], capture_output=True, text=True,
                                timeout=30).returncode == 0
        except (OSError, subprocess.TimeoutExpired):
            ok = False
        if ok:
            return exe
        reason = "the docker daemon does not answer"
    if os.environ.get(REQUIRE_DOCKER_ENV):
        pytest.fail(f"{reason} and {REQUIRE_DOCKER_ENV} is set")
    pytest.skip(f"{reason}: Docker tests skipped")
