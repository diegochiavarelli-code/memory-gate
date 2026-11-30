"""The documents of the kit point at things that exist: every test named in docs/threat-tests.md, every file linked
from the kit's READMEs, every piece the main README lists."""

from __future__ import annotations

import re
import tomllib

from kitload import KIT, REPO


def test_every_test_named_in_the_threat_document_exists():
    doc = (REPO / "docs" / "threat-tests.md").read_text(encoding="utf-8")
    current, checked, missing = None, 0, []
    for m in re.finditer(r"`((?:[\w/]+\.py)?)::(\w+)`|`([\w/]+\.py)`", doc):
        if m.group(3):
            current = m.group(3)
            continue
        current = m.group(1) or current
        path = REPO / "tests" / current
        checked += 1
        if not path.is_file() or not re.search(rf"^(?:async )?def {m.group(2)}\b", path.read_text(encoding="utf-8"),
                                               flags=re.M):
            missing.append(f"{current}::{m.group(2)}")
    assert missing == [] and checked > 150
    for name in ("test_guard_secrets", "test_guard_vault_writes", "test_backup_restore", "test_policy_example",
                 "test_vault_lint"):
        assert f"kit/{name}.py" in doc, f"the threat document has no row backed by {name}"


def test_relative_links_in_the_kit_documents_resolve():
    for readme in (KIT / "README.md", KIT / "hooks" / "README.md", KIT / "backup" / "README.md"):
        for target in re.findall(r"\]\(([^)#\s]+)\)", readme.read_text(encoding="utf-8")):
            if "://" not in target:
                assert (readme.parent / target).exists(), f"{readme.name}: {target}"


def test_every_piece_of_the_kit_is_where_the_readmes_say():
    pieces = ["README.md", "VAULT_SCHEMA.md", "MEMORY_POLICY.example.md", "policy_rules.example.sql",
              "expected.example.toml", "hooks/README.md", "hooks/guard_secrets.py", "hooks/guard_vault_writes.py",
              "hooks/guard.example.toml", "lint/vault_lint.py", "lint/lint.example.toml", "backup/README.md",
              "backup/mg_backup.sh", "backup/mg_restore_test.sh"]
    for piece in pieces:
        assert (KIT / piece).is_file(), piece
    main = (REPO / "README.md").read_text(encoding="utf-8")
    assert "(kit/README.md)" in main
    for mention in ("kit/VAULT_SCHEMA.md", "kit/hooks/", "kit/lint/vault_lint.py", "kit/backup/"):
        assert mention in main, mention
    kit_readme = (KIT / "README.md").read_text(encoding="utf-8")
    for not_included in ("health sentinel", "encrypted file backup of the vault", "end-of-session capture hook"):
        assert not_included in kit_readme, not_included


def test_the_demo_compose_file_has_the_backup_service_the_documents_use():
    compose = (REPO / "demo" / "docker-compose.yml").read_text(encoding="utf-8")
    assert "\n  backup:\n" in compose and "/kit/backup/mg_backup.sh" in compose and '"--no-docker"' in compose
    assert "demo/backups/" in (REPO / ".gitignore").read_text(encoding="utf-8")
    tomllib.loads((REPO / "demo" / "lint.toml").read_text(encoding="utf-8"))
    for document in (REPO / "docs" / "demo.md", KIT / "backup" / "README.md"):
        assert 'run --rm --user "$(id -u):$(id -g)" backup' in document.read_text(encoding="utf-8")
