"""Loads the single-file tools of kit/ for the tests in tests/kit.

The kit files are not a package (each one is copied alone into other environments), so they are imported by path.
"""

from __future__ import annotations

import importlib.util
import sys
from functools import cache
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
KIT = REPO / "kit"

_FILES = {
    "guard_secrets": KIT / "hooks" / "guard_secrets.py",
    "guard_vault_writes": KIT / "hooks" / "guard_vault_writes.py",
    "vault_lint": KIT / "lint" / "vault_lint.py",
}


@cache
def load(name: str):
    """The kit module `name`, imported once from its file."""
    path = _FILES[name]
    spec = importlib.util.spec_from_file_location(f"mg_kit_{name}", path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module  # dataclasses look their module up while the class body runs
    spec.loader.exec_module(module)
    return module
