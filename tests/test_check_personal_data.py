import importlib.util
from pathlib import Path

_SPEC = importlib.util.spec_from_file_location(
    "check_personal_data",
    Path(__file__).resolve().parent.parent / "scripts" / "check_personal_data.py",
)
cpd = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(cpd)


def run(root, monkeypatch, denylist=None):
    if denylist is None:
        monkeypatch.delenv("MEMORY_GATE_DENYLIST", raising=False)
    else:
        monkeypatch.setenv("MEMORY_GATE_DENYLIST", str(denylist))
    return cpd.main(["--root", str(root), "--quiet"])


def test_clean_file(tmp_path, monkeypatch):
    (tmp_path / "a.md").write_text("nothing personal here\n")
    assert run(tmp_path, monkeypatch) == 0


def test_real_looking_email_flagged(tmp_path, monkeypatch):
    (tmp_path / "a.md").write_text("contact " + "someone" + "@" + "mail.example.net\n")
    assert run(tmp_path, monkeypatch) == 1


def test_example_email_allowed(tmp_path, monkeypatch):
    (tmp_path / "a.md").write_text("contact user@example.com\n")
    assert run(tmp_path, monkeypatch) == 0


def test_reserved_tld_email_allowed(tmp_path, monkeypatch):
    (tmp_path / "a.md").write_text("author writer@memory-gate.invalid, bot@ci.test\n")
    assert run(tmp_path, monkeypatch) == 0
    (tmp_path / "b.md").write_text("contact " + "someone" + "@" + "invalid.it\n")
    assert run(tmp_path, monkeypatch) == 1


def test_user_path_flagged(tmp_path, monkeypatch):
    (tmp_path / "a.md").write_text("see /" + "Users" + "/someone/x\n")
    assert run(tmp_path, monkeypatch) == 1


def test_external_denylist(tmp_path, monkeypatch):
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "a.md").write_text("the word Zebrafoo appears\n")
    deny = tmp_path / "deny.txt"
    deny.write_text("# comment\n\nzebra[f]oo\n")
    assert run(repo, monkeypatch) == 0
    assert run(repo, monkeypatch, denylist=deny) == 1


def test_license_and_notice_excluded(tmp_path, monkeypatch):
    (tmp_path / "LICENSE").write_text("mario" + "@" + "acme-corp.it\n")
    (tmp_path / "NOTICE").write_text("/" + "Users" + "/someone/x\n")
    assert run(tmp_path, monkeypatch) == 0
