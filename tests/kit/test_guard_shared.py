"""What the two guards have in common: the shared shell-analysis block is the same text in both files, and neither
guard can be made slow. A hook that times out does not block the call it was asked about, so a command line built
to keep the parser busy would be a way around the guard."""

from __future__ import annotations

import ast
import shutil
import subprocess
import sys
import time

import pytest
from kitload import KIT, REPO, load

secrets_guard = load("guard_secrets")
vault_guard = load("guard_vault_writes")
HOME = "/srv/alice"
SECRETS_CONFIG = secrets_guard.Config(home=HOME)
VAULT_CONFIG = vault_guard.Config.from_toml({"vault": {"protected_roots": ["/srv/vault"]}}, {}, HOME)
BEGIN, END = "# ==== BEGIN shared shell analysis ====\n", "# ==== END shared shell analysis ====\n"


def shared(name: str) -> str:
    text = (KIT / "hooks" / name).read_text(encoding="utf-8")
    assert text.count(BEGIN) == 1 and text.count(END) == 1
    return text[text.index(BEGIN):text.index(END)]


def test_the_shared_block_is_the_same_text_in_both_guards():
    assert shared("guard_secrets.py") == shared("guard_vault_writes.py"), "run: python scripts/sync_guard_shared.py"
    assert len(shared("guard_secrets.py").splitlines()) > 500
    check = subprocess.run([sys.executable, str(REPO / "scripts" / "sync_guard_shared.py"), "--check"],
                           capture_output=True, text=True, timeout=30)
    assert check.returncode == 0 and "identical" in check.stdout


def test_the_single_file_tools_need_nothing_but_the_standard_library():
    for path in (KIT / "hooks" / "guard_secrets.py", KIT / "hooks" / "guard_vault_writes.py",
                 KIT / "lint" / "vault_lint.py"):
        tree = ast.parse(path.read_text(encoding="utf-8"))
        imports = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                imports.update(alias.name.split(".")[0] for alias in node.names)
            elif isinstance(node, ast.ImportFrom):
                imports.add((node.module or "").split(".")[0])
        assert imports <= set(sys.stdlib_module_names) | {"__future__"}, imports - set(sys.stdlib_module_names)
        assert "memory_gate" not in imports


N = 100_000
SLOW_CANDIDATES = [
    ("brackets", "[" * N),
    ("brackets_argument", "cat " + "[" * (N - 4)),
    ("braces", "{" * N),
    ("brace_groups", "cat " + "{a,b}" * 19_000),
    ("brace_groups_nested", "cat " + "{a,{b,{c,d}}}" * 7_000),
    ("substitutions_open", "$(" * (N // 2)),
    ("substitutions_nested", "echo " + "$(echo " * 9_000 + ")" * 9_000),
    ("substitutions_many", "echo " + "$(true) " * 12_000),
    ("process_substitutions", "<(" * (N // 2)),
    ("parameter_open", "${" * (N // 2)),
    ("dollars", "$" * N),
    ("backticks", "`" * (N - 1)),
    ("single_quotes", "'" * (N - 1)),
    ("double_quoted_long", 'echo "' + "a" * (N - 7) + '"'),
    ("one_long_word", "a" * N),
    ("one_long_path", "cat " + "/".join(["d"] * 48_000)),
    ("many_words", "cat " + " ".join(f"f{i}.txt" for i in range(11_000))),
    ("many_commands", "; ".join(["true"] * 16_000)),
    ("many_pipes", " | ".join(["cat"] * 16_000)),
    ("many_redirects", "cat " + "> /tmp/x " * 10_000),
    ("stars", "cat " + "*" * 50_000),
    ("question_marks", "cat " + "?" * 50_000),
    ("star_runs", "cat " + "a*" * 30_000),
    ("star_names", "cat " + " ".join(["*a*b*c*d*e*n*v*"] * 6_000)),
    ("backslashes", "\\" * N),
    ("heredoc_markers", "<<" * 30_000 + "\n"),
    ("heredoc_long", "cat <<EOF\n" + "a line with .x words in it\n" * 3_500 + "EOF"),
    ("heredoc_to_shell", "bash <<EOF\n" + "echo one two three\n" * 5_000 + "EOF"),
    ("inline_python", 'python3 -c "' + "x = open('f.txt').read(); y = [1, 2, 3]\n" * 2_400 + '"'),
    ("inline_python_names", "python3 -c '" + " ".join(f'open("d/f{i}.md", "w")' for i in range(4_500)) + "'"),
    ("assignments", " ".join(f"V{i}=x{i}" for i in range(9_000)) + " cat $V1"),
    ("variable_chain", "; ".join(f"V{i}=$V{i - 1}$V{i - 1}" for i in range(1, 40)) + "; cat $V39"),
    ("for_loops", "for a in 1 2 3 4 5 6 7 8; do for b in 1 2 3 4 5 6 7 8; do for c in 1 2 3 4 5 6 7 8; do cat $a$b$c "
                  "$c$b$a $a/$b/$c; done; done; done"),
    ("aliases", "; ".join(f"alias a{i}=a{i + 1}" for i in range(3_000)) + "; a0 x"),
    ("eval_chain", "eval " * 15_000 + "true"),
    ("wrappers", "sudo env nice timeout 5 " * 4_000 + "cat x"),
    ("find_exec", "find " + " ".join(f"d{i}" for i in range(4_000)) + " -name '*.md' -exec cat {} {} {} +"),
    ("zsh_redirects", "cat " + ">>&! /tmp/x " * 8_000),
    ("credential_options", "gh " + "-R auth " * 12_000 + "token"),
    ("credential_names_unparsed", '"' + " ".join(f"git-credential-{i} get{i}" for i in range(5_000))),
    ("links_made", "; ".join(f"ln -s /srv /tmp/l{i}" for i in range(1_500)) + "; cat /tmp/l1/vault/a.md"),
    ("copies_into_a_parent", "; ".join(f"cp -R /tmp/x{i}/* /srv/" for i in range(1_500))),
    ("over_the_limit", "a " * 200_000),
    ("nul_bytes", "cat " + "\x00" * 50_000),
    ("unicode", "cat " + "é\u202e\U0001f600" * 30_000),
]


@pytest.mark.parametrize("command", [c for _, c in SLOW_CANDIDATES], ids=[i for i, _ in SLOW_CANDIDATES])
@pytest.mark.parametrize("guard", ["secrets", "vault"])
def test_no_command_line_keeps_a_guard_busy(guard, command):
    module, config = (secrets_guard, SECRETS_CONFIG) if guard == "secrets" else (vault_guard, VAULT_CONFIG)
    worst = 0.0
    for cwd in ("/work/proj", "/srv/vault"):
        started = time.perf_counter()
        decision = module.decide("Bash", {"command": command}, config, cwd=cwd, env={"HOME": HOME})
        worst = max(worst, time.perf_counter() - started)
        assert isinstance(decision.allow, bool)
    assert worst < 3.0, f"{worst:.1f} s: a hook this slow can be timed out, and a timed-out hook does not block"


def test_long_program_text_is_not_mistaken_for_a_file_name():
    code = "print(" + " + ".join(f"len('{'x' * 40}{i}')" for i in range(300)) + ")"
    assert len(code) > 10_000
    for command in (f'python3 -c "{code}"', f'git commit -m "{"word " * 3000}"', "echo " + "y" * 5000):
        assert secrets_guard.decide("Bash", {"command": command}, SECRETS_CONFIG, cwd="/work/proj").allow
        assert vault_guard.decide("Bash", {"command": command}, VAULT_CONFIG, cwd="/work/proj").allow


def test_shellcheck_when_it_is_installed():
    """CI runs shellcheck as its own step; this runs it wherever the binary happens to be."""
    exe = shutil.which("shellcheck")
    if not exe:
        pytest.skip("shellcheck is not installed")
    scripts = [KIT / "backup" / "mg_backup.sh", KIT / "backup" / "mg_restore_test.sh", REPO / "demo" / "setup.sh",
               REPO / "demo" / "init" / "init.sh", REPO / "demo" / "init" / "vault-init.sh"]
    result = subprocess.run([exe, "-s", "sh", *map(str, scripts)], capture_output=True, text=True, timeout=120)
    assert result.returncode == 0, result.stdout
