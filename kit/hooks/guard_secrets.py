#!/usr/bin/env python3
"""guard_secrets.py: keep a coding agent from reading or printing secret-like files.

A PreToolUse-style guard for agentic coding tools that can read files and run shell commands. It is one file,
standard library only (Python 3.11+), and does not import the memory_gate package: copy it wherever the agent runs.

    decide(tool_name, tool_input, config, *, cwd=None, env=None) -> Decision(allow, reason, rule)

is the pure core; `hook_main` at the bottom is the thin adapter for the hook protocol of Claude Code (one JSON
object on stdin; exit code 2 with the reason on stderr blocks the call). See README.md in this folder for the
configuration, for how to adapt the core to another tool, and for what this guard cannot stop.

What is denied (rule ids in brackets):
  [secret-file]      a file tool (Read, Edit, MultiEdit, NotebookEdit, Grep; Write over an existing file) on a
                     secret-like path; a shell command that names one, unless the command only looks at metadata
                     (ls, stat, test, chmod, rm ...), only writes it (`> .env`, `cp .env.example .env`, `tee`), or
                     hands it to a tool as a credential (`--env-file`, `ssh -i`, `--kubeconfig`, `source`)
  [secret-redirect]  `< .env` and friends
  [secret-indirect]  a command that names a secret-like path and also passes a value the guard cannot see
                     (`cat $(echo .env)`, `echo .env | xargs cat`) to a command that could print it
  [env-dump]         `env`, `printenv`, `export -p`, a bare `set` or `declare -p` (switch: block_env_dump)
  [credential-command] a command that prints a stored credential without naming a file: `gh auth token`,
                     `security find-generic-password -w`, `aws configure get aws_secret_access_key`, `kubectl
                     config view --raw`, `git credential fill` ... (the list is CREDENTIAL_COMMANDS below; more with
                     `extra_credential_commands`, exceptions with `allow_credential_commands`)
  [unparsed]         a command the guard cannot parse that mentions a secret-like name or one of those commands

Secret-like, by default: `.env`, `.env.*` and `*.env` (not `.env.example`, `.env.sample`, `.env.template`,
`.env.dist`, `example.env`, `sample.env`),
`*.pem`, `*.key`, `id_rsa*`, `id_ed25519*`, `id_ecdsa*`, `id_dsa*` (not `*.pub`), `*.p12`, `*.pfx`, `.netrc`,
`.pgpass`, `.git-credentials`, anything under a folder named `secrets` or `.secrets`, `.aws/credentials`,
`.kube/config`, `.docker/config.json`, the gcloud credential files, `/proc/<pid>/environ`; plus `extra_globs`.

This is a heuristic that stops mistakes and casual attempts. It is not a sandbox.
"""

from __future__ import annotations

import glob as _glob
import json
import os
import re
import sys
import time
import tomllib
import unicodedata
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field, replace
from functools import lru_cache
from itertools import islice

# ==== BEGIN shared shell analysis ====
# This block is identical in guard_secrets.py and guard_vault_writes.py (tests/kit/test_guard_shared.py checks it):
# each guard stays a single file that can be copied alone.

DYN = "\x00"  # stands for text the guard cannot know: the output of a substitution, an unknown variable
MAX_COMMAND_CHARS = 100_000
MAX_DEPTH = 6
MAX_VARIANTS = 16
MAX_COMMANDS = 2_000
MAX_NAME = 255  # bytes a file name can have on the usual file systems
MAX_WORD = 8192  # a word that expands to more than this is treated as unknown text
MAX_SECONDS = 2.0  # a hook that times out does not block: past this the command is handled as unparsable
STAR, ANY = 0, 1  # glob tokens; literal characters are (lower-case) strings


class ShellParseError(ValueError):
    """The command is not something this small parser understands (unbalanced quotes, nesting too deep)."""


class ConfigError(ValueError):
    """The configuration file is missing, unreadable or invalid. The message never contains file contents."""


@dataclass(frozen=True)
class Decision:
    allow: bool
    reason: str = ""
    rule: str = ""


ALLOW = Decision(True)


@dataclass(frozen=True)
class Word:
    """One shell word after expansion. `mask` has one character per character of `text`: "u" when the character
    was unquoted (a glob character there is live), "q" when it was quoted or escaped."""

    text: str
    mask: str

    @property
    def dynamic(self) -> bool:
        return DYN in self.text

    @property
    def opaque(self) -> bool:
        """Nothing but text the guard cannot know."""
        return self.text != "" and self.text.strip(DYN) == ""

    @property
    def glob(self) -> bool:
        return any(c in "*?[" and m == "u" for c, m in zip(self.text, self.mask, strict=False))

    def cut(self, start: int, stop: int | None = None) -> Word:
        return Word(self.text[start:stop], self.mask[start:stop])

    def components(self) -> list[Word]:
        out, start = [], 0
        for i, c in enumerate(self.text):
            if c == "/":
                out.append(self.cut(start, i))
                start = i + 1
        out.append(self.cut(start))
        return out

    def tokens(self) -> tuple:
        """Glob tokens of one path component: STAR, ANY, or a lower-case literal character."""
        out: list = []
        i, text, mask = 0, self.text, self.mask
        while i < len(text):
            c, live = text[i], mask[i] == "u"
            if c == DYN or (live and c == "*"):
                if not out or out[-1] != STAR:
                    out.append(STAR)
            elif live and c == "?":
                out.append(ANY)
            elif live and c == "[" and text.find("]", i + 2, i + 66) > 0:
                out.append(ANY)
                i = text.find("]", i + 2, i + 66)
            else:
                out.append(c.lower())
            i += 1
        return tuple(out)


def literal(text: str) -> Word:
    return Word(text, "q" * len(text))


def pattern_tokens(pattern: str) -> tuple:
    return Word(pattern, "u" * len(pattern)).tokens()


@lru_cache(maxsize=4096)
def overlap(a: tuple, b: tuple) -> int:
    """-1 when no string matches both glob token sequences. Otherwise the largest number of literal characters of
    one that can be matched by literal characters of the other: 0 means the two only meet through wildcards (two
    patterns such as `*.md` and `draft*` both match `draft.md`), a high number means one is aimed at the other."""
    la, lb = len(a), len(b)
    if la * lb > 40_000:
        return max(la, lb)
    best = [[-1] * (lb + 1) for _ in range(la + 1)]
    best[la][lb] = 0
    for i in range(la, -1, -1):
        for j in range(lb, -1, -1):
            if i == la and j == lb:
                continue
            found = -1
            if i < la and a[i] == STAR:
                found = max(found, best[i + 1][j], best[i][j + 1] if j < lb else -1)
            if j < lb and b[j] == STAR:
                found = max(found, best[i][j + 1], best[i + 1][j] if i < la else -1)
            if i < la and j < lb and STAR not in (a[i], b[j]):
                nxt = best[i + 1][j + 1]
                if ANY in (a[i], b[j]):
                    found = max(found, nxt)
                elif a[i] == b[j] and nxt >= 0:
                    found = max(found, nxt + 1)
            best[i][j] = found
    return best[0][0]


def aimed(comp: tuple, pattern: tuple) -> bool:
    """True when a path component names, or as a glob is aimed at, what `pattern` protects: some string matches
    both, and the component spells out at least 40% of the pattern's literal characters. A glob that only meets
    the pattern through its wildcards (a bare `*`, `*.md`) is not aimed at it: for those, the guards look at what
    the glob matches on disk."""
    if len(comp) > MAX_NAME:
        return False  # longer than any file name: prose or program text, not a path component
    if all(isinstance(t, str) for t in comp):
        return _pattern_regex(pattern).fullmatch("".join(comp)) is not None
    score = overlap(comp, pattern)
    literals = sum(1 for t in pattern if isinstance(t, str))
    return score >= 0 and (literals == 0 or (score >= 1 and score * 5 >= literals * 2))


@lru_cache(maxsize=1024)
def _pattern_regex(pattern: tuple) -> re.Pattern:
    return re.compile("".join(".*" if t == STAR else "." if t == ANY else re.escape(t) for t in pattern), re.S)


@dataclass
class Command:
    """One simple command found in a command line, at any nesting level."""

    argv: list[Word]
    redirects: list[tuple[str, Word]]
    cwd: str | None  # the directory it would run in; None when the guard lost track (cd "$X")
    stdin_text: str | None = None  # here-document or here-string
    piped: Command | None = None  # the previous command of the same pipeline
    via: tuple[str, ...] = ()  # wrappers it was found under (sudo, env, xargs, find)
    tree: bool = False  # its arguments stand for whole directory trees (find -exec)
    git_dirs: tuple[Word, ...] = ()  # values of GIT_DIR and GIT_WORK_TREE set earlier on the command line

    @property
    def name(self) -> str:
        return os.path.basename(self.argv[0].text).lower() if self.argv else ""

    @property
    def args(self) -> list[Word]:
        return self.argv[1:]


@dataclass
class _State:
    cwd: str | None
    vars: dict[str, list[Word]] = field(default_factory=dict)
    aliases: dict[str, str] = field(default_factory=dict)

    def copy(self) -> _State:
        return _State(self.cwd, dict(self.vars), dict(self.aliases))

    def restore(self, other: _State) -> None:
        self.cwd, self.vars, self.aliases = other.cwd, other.vars, other.aliases


# Output redirections, zsh spellings included: a trailing `|` or `!` writes past NO_CLOBBER (`>!`, `>>|`, `&>!`,
# `>&|` ...) and `>>&` appends both streams. Left out, `>! file` was read as a redirection to a file called `!`
# with `file` as an argument, which is what bash does and not what zsh does.
OUTPUT_REDIRECTS = frozenset(("&>>|", "&>>!", ">>&|", ">>&!", "&>>", ">>&", "&>|", "&>!", ">&|", ">&!", ">>|", ">>!",
                              "&>", ">>", ">&", ">|", ">!", "<>", ">"))
REDIRECTS = OUTPUT_REDIRECTS | frozenset(("<<<", "<<-", "<<", "<&", "<"))
# The lexer takes the first operator that matches: longer ones first.
_OPERATORS = (*sorted(REDIRECTS | frozenset(("&&", "||", ";;", "|&")), key=lambda op: (-len(op), op)),
              ";", "&", "|", "(", ")")
_NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
_ASSIGN = re.compile(r"([A-Za-z_][A-Za-z0-9_]*)\+?=")
_SKIP_WORDS = frozenset(("if", "then", "else", "elif", "while", "until", "do", "{", "!", "time", "coproc"))
_END_WORDS = frozenset(("fi", "done", "esac", "}", "in"))
_SHELLS = frozenset(("sh", "bash", "zsh", "dash", "ksh", "ash", "mksh", "fish"))
_ANSI_C = {"n": "\n", "t": "\t", "r": "\r", "a": "\a", "b": "\b", "e": "\x1b", "E": "\x1b", "f": "\f", "v": "\v"}
# Wrappers: commands that run another command. Value: the short options that take a value.
_WRAPPERS = {
    "sudo": "ugUhpCcDRTtr", "doas": "uC", "env": "uCP", "nice": "n", "timeout": "sk", "stdbuf": "ioe",
    "xargs": "IEnPLsdaJRS", "ionice": "cnp", "exec": "a", "time": "of", "watch": "n", "flock": "wE",
    "caffeinate": "tw", "command": "", "builtin": "", "nohup": "", "setsid": "", "busybox": "", "noglob": "",
    "nocorrect": "", "chronic": "", "unbuffer": "", "arch": "", "chroot": "", "chrt": "", "runuser": "ugGl",
}
_WRAPPER_LONG_VALUES = frozenset((
    "--user", "--group", "--host", "--prompt", "--chdir", "--signal", "--kill-after", "--unset", "--max-args",
    "--max-procs", "--delimiter", "--arg-file", "--max-lines", "--max-chars", "--eof", "--adjustment", "--interval",
))
_WRAPPER_POSITIONALS = {"timeout": 1, "flock": 1, "chroot": 1, "chrt": 1}
_WRAPPER_CHDIR = {"env": "C", "sudo": "D"}  # the short option that names the directory the command runs in
_FIND_VALUE_TESTS = frozenset((
    "-name", "-iname", "-path", "-ipath", "-wholename", "-iwholename", "-lname", "-ilname", "-regex", "-iregex",
    "-newer", "-anewer", "-cnewer", "-samefile", "-type", "-xtype", "-size", "-mtime", "-mmin", "-atime", "-amin",
    "-ctime", "-cmin", "-user", "-group", "-perm", "-maxdepth", "-mindepth", "-links", "-inum", "-uid", "-gid",
    "-fstype", "-printf", "-fprint", "-fprint0", "-fls", "-used", "-context", "-regextype", "-D", "-O", "-flags",
))
CODE_FLAGS = {"python": "c", "perl": "eE", "ruby": "e", "node": "ep", "nodejs": "ep", "php": "r", "lua": "e",
              "osascript": "e", "bun": "e", "deno": "", "pypy": "c"}
AWKS = frozenset(("awk", "gawk", "mawk", "nawk"))


def _match_paren(s: str, i: int) -> int:
    """Index of the parenthesis that closes the one at s[i], skipping quoted text."""
    depth, n = 0, len(s)
    while i < n:
        c = s[i]
        if c == "\\":
            i += 2
            continue
        if c == "'":
            j = s.find("'", i + 1)
            if j < 0:
                break
            i = j + 1
            continue
        if c == '"':
            i += 1
            while i < n and s[i] != '"':
                i += 2 if s[i] == "\\" else 1
            i += 1
            continue
        if c == "(":
            depth += 1
        elif c == ")":
            depth -= 1
            if depth == 0:
                return i
        i += 1
    raise ShellParseError("unbalanced parenthesis")


def _ansi_c(body: str) -> str:
    def rep(m: re.Match) -> str:
        e = m.group(1)
        try:
            if e[0] in "xuU" and len(e) > 1:
                return chr(int(e[1:], 16))
            if e[0] in "01234567":
                return chr(int(e, 8) & 0xFF)
        except (ValueError, OverflowError):
            return DYN
        return _ANSI_C.get(e, e)

    return re.sub(r"\\(x[0-9a-fA-F]{1,2}|u[0-9a-fA-F]{1,4}|U[0-9a-fA-F]{1,8}|[0-7]{1,3}|.)", rep, body, flags=re.S)


class _Lexer:
    """A small POSIX-shell lexer that keeps what shlex throws away: which characters were quoted (so that
    `grep '.*' src/` is not a glob but `cat .e*` is), substitutions, redirections and here-documents.

    Tokens: ("w", segments), ("op", text), ("hd", {"body": str, "quoted": bool}). Segments: ("lit", text, quoted),
    ("var", name, quoted, default), ("sub", script), ("dyn",)."""

    def __init__(self, s: str) -> None:
        self.s = s
        self.n = len(s)
        self.toks: list[tuple] = []
        self.segs: list[tuple] | None = None
        self.pending: list[dict] = []  # here-documents whose body starts after the next newline
        self.want_delim = None  # set after << or <<-: the next word is a here-document delimiter

    def lit(self, text: str, quoted: bool) -> None:
        if self.segs is None:
            self.segs = []
        if self.segs and self.segs[-1][0] == "lit" and self.segs[-1][2] == quoted:
            self.segs[-1][1].append(text)  # pieces are joined in flush(): a long word stays linear to read
        else:
            self.segs.append(["lit", [text], quoted])

    def seg(self, seg: tuple) -> None:
        if self.segs is None:
            self.segs = []
        self.segs.append(seg)

    def flush(self) -> None:
        if self.segs is None:
            return
        segs = [("lit", "".join(s[1]), s[2]) if s[0] == "lit" else s for s in self.segs]
        self.segs = None
        if self.want_delim is not None:
            info = {"body": "", "quoted": any(s[0] != "lit" or s[2] for s in segs),
                    "delim": "".join(s[1] for s in segs if s[0] == "lit"), "strip": self.want_delim}
            self.want_delim = None
            self.pending.append(info)
            self.toks.append(("hd", info))
        else:
            self.toks.append(("w", segs))

    def heredocs(self, i: int) -> int:
        """Read the bodies of the pending here-documents, starting at the line that begins at i."""
        for info in self.pending:
            lines = []
            while i < self.n:
                j = self.s.find("\n", i)
                line, i = (self.s[i:], self.n) if j < 0 else (self.s[i:j], j + 1)
                if (line.lstrip("\t") if info["strip"] else line) == info["delim"]:
                    break
                lines.append(line)
            info["body"] = "\n".join(lines)
        self.pending = []
        return i

    def dollar(self, i: int, quoted: bool) -> int:
        s, n = self.s, self.n
        nxt = s[i + 1] if i + 1 < n else ""
        if nxt == "(":
            j = _match_paren(s, i + 1)
            inner = s[i + 2:j]
            if inner.startswith("(") and inner.endswith(")") and _match_paren(inner, 0) == len(inner) - 1:
                self.seg(("dyn",))  # arithmetic: $(( ... ))
            else:
                self.seg(("sub", inner))
            return j + 1
        if nxt == "{":
            depth, j = 0, i + 1
            while j < n:
                if s[j] == "\\":
                    j += 1
                elif s[j] == "{":
                    depth += 1
                elif s[j] == "}":
                    depth -= 1
                    if depth == 0:
                        break
                j += 1
            if j >= n:
                raise ShellParseError("unterminated ${")
            body = s[i + 2:j]
            m = _NAME.match(body)
            if m and m.end() == len(body):
                self.seg(("var", body, quoted, None))
            elif m and re.match(r":?[-=]", body[m.end():]) and not re.search(r"[$`\\]", body):
                default = re.sub(r"^:?[-=]", "", body[m.end():]).strip("'\"")
                self.seg(("var", m.group(0), quoted, default))
            else:
                self.seg(("dyn",))  # ${x#y}, ${x/y/z}, ${x:1:2}, ${!x}, arrays: derived text the guard does not model
            return j + 1
        if nxt == "'" and not quoted:
            j = i + 2
            while j < n and s[j] != "'":
                j += 2 if s[j] == "\\" else 1
            if j >= n:
                raise ShellParseError("unterminated $'")
            self.lit(_ansi_c(s[i + 2:j]), True)
            return j + 1
        if nxt == '"' and not quoted:
            return self.dquote(i + 2)
        m = _NAME.match(s, i + 1)
        if m:
            self.seg(("var", m.group(0), quoted, None))
            return m.end()
        if nxt and (nxt.isdigit() or nxt in "@*#?$!-"):
            self.seg(("dyn",))
            return i + 2
        self.lit("$", quoted)
        return i + 1

    def backtick(self, i: int) -> int:
        j = i + 1
        while j < self.n and self.s[j] != "`":
            j += 2 if self.s[j] == "\\" else 1
        if j >= self.n:
            raise ShellParseError("unterminated backtick")
        self.seg(("sub", re.sub(r"\\([`\\$])", r"\1", self.s[i + 1:j])))
        return j + 1

    def dquote(self, i: int) -> int:
        s, n = self.s, self.n
        self.lit("", True)
        while i < n:
            c = s[i]
            if c == '"':
                return i + 1
            if c == "\\" and i + 1 < n and s[i + 1] in '$`"\\\n':
                if s[i + 1] != "\n":
                    self.lit(s[i + 1], True)
                i += 2
            elif c == "$":
                i = self.dollar(i, True)
            elif c == "`":
                i = self.backtick(i)
            else:
                self.lit(c, True)
                i += 1
        raise ShellParseError("unterminated double quote")

    def run(self) -> list[tuple]:
        s, n, i = self.s, self.n, 0
        while i < n:
            c = s[i]
            if c == "\\":
                if i + 1 < n and s[i + 1] == "\n":
                    i += 2
                    continue
                self.lit(s[i + 1] if i + 1 < n else "\\", True)
                i += 2
            elif c == "'":
                j = s.find("'", i + 1)
                if j < 0:
                    raise ShellParseError("unterminated single quote")
                self.lit(s[i + 1:j], True)
                i = j + 1
            elif c == '"':
                i = self.dquote(i + 1)
            elif c == "$":
                i = self.dollar(i, False)
            elif c == "`":
                i = self.backtick(i)
            elif c in "<>" and i + 1 < n and s[i + 1] == "(":  # process substitution
                j = _match_paren(s, i + 1)
                self.seg(("sub", s[i + 2:j]))
                i = j + 1
            elif c in " \t\r":
                self.flush()
                i += 1
            elif c == "#" and self.segs is None:
                j = s.find("\n", i)
                i = n if j < 0 else j
            elif c == "\n":
                self.flush()
                self.toks.append(("op", ";"))
                i = self.heredocs(i + 1) if self.pending else i + 1
            else:
                op = next((o for o in _OPERATORS if s.startswith(o, i)), None)
                if op is None:
                    self.lit(c, False)
                    i += 1
                    continue
                if (op[0] in "<>" and self.segs and len(self.segs) == 1 and self.segs[0][0] == "lit"
                        and not self.segs[0][2] and "".join(self.segs[0][1]).isdigit()):
                    self.segs = None  # a file descriptor number in front of a redirection: 2>file
                self.flush()
                self.toks.append(("op", op))
                if op in ("<<", "<<-"):
                    self.want_delim = op == "<<-"
                i += len(op)
        self.flush()
        return self.toks


def _keyword(tok: tuple) -> str | None:
    """The text of a token that is one plain unquoted literal word (a candidate reserved word), else None."""
    if tok[0] == "w" and len(tok[1]) == 1 and tok[1][0][0] == "lit" and not tok[1][0][2]:
        return tok[1][0][1]
    return None


def _braces(text: str, mask: str, budget: list[int]) -> list[tuple[str, str]]:
    """Brace expansion of unquoted {a,b}; {1..9} and anything past the budget becomes unknown text."""
    n, i = len(text), 0
    if n > 4096 or text.count("{") > 64:
        return [(text, mask)]  # not a file name any more: leave it as written
    while i < n:
        if text[i] == "{" and mask[i] == "u":
            depth, commas, j = 0, [], i
            while j < n:
                if mask[j] == "u":
                    if text[j] == "{":
                        depth += 1
                    elif text[j] == "}":
                        depth -= 1
                        if depth == 0:
                            break
                    elif text[j] == "," and depth == 1:
                        commas.append(j)
                j += 1
            if j < n and (commas or ".." in text[i:j]):
                budget[0] -= len(commas)
                if not commas or budget[0] < 0:
                    return _braces(text[:i] + DYN + text[j + 1:], mask[:i] + "u" + mask[j + 1:], budget)
                out = []
                for a, b in zip([i, *commas], [*commas, j], strict=True):
                    out.extend(_braces(text[:i] + text[a + 1:b] + text[j + 1:],
                                       mask[:i] + mask[a + 1:b] + mask[j + 1:], budget))
                return out
        i += 1
    return [(text, mask)]


def resolve(text: str, cwd: str | None, home: str) -> str | None:
    """The absolute, normalised path a word names, or None when it is relative and the directory is unknown."""
    if text == "~" or text.startswith("~/"):
        text = home + text[1:]
    if not text.startswith("/"):
        if cwd is None:
            return None
        text = cwd + "/" + text
    return os.path.normpath(text) if text != "//" else "/"


def find_parts(args: list[Word]) -> tuple[list[Word], list[Word], list[list[Word]], list[tuple[str, Word | None]]]:
    """(start points, -name patterns, -exec command lines, other actions) of a find command."""
    roots: list[Word] = []
    names: list[Word] = []
    execs: list[list[Word]] = []
    actions: list[tuple[str, Word | None]] = []
    i, n = 0, len(args)
    while i < n and args[i].text in ("-H", "-L", "-P"):
        i += 1
    while i < n and not (args[i].text.startswith("-") or args[i].text in ("(", ")", "!")):
        roots.append(args[i])
        i += 1
    while i < n:
        t = args[i].text
        if t in ("-exec", "-execdir", "-ok", "-okdir"):
            j = i + 1
            while j < n and args[j].text not in (";", "+"):
                j += 1
            execs.append(args[i + 1:j])
            i = j
        elif t == "-fprintf" and i + 1 < n:  # two values: the file it writes, then the format
            actions.append((t, args[i + 1]))
            i += 2
        elif t in _FIND_VALUE_TESTS and i + 1 < n:
            if t in ("-name", "-iname", "-lname", "-ilname"):
                names.append(args[i + 1])
            elif t in ("-fprint", "-fprint0", "-fls"):
                actions.append((t, args[i + 1]))
            i += 1
        elif t == "-delete":
            actions.append((t, None))
        i += 1
    return roots or [literal(".")], names, execs, actions


def operands(args: list[Word], short: str = "", long: tuple[str, ...] = ()) -> list[Word]:
    """The non-option words. `short`: option letters that take a value; `long`: long options that take one."""
    out, i, n = [], 0, len(args)
    while i < n:
        t = args[i].text
        if t == "--":
            out.extend(args[i + 1:])
            break
        if t.startswith("--") and len(t) > 2:
            if t in long:
                i += 1
        elif t.startswith("-") and len(t) > 1:
            for k, ch in enumerate(t[1:], 1):
                if ch in short:
                    if k == len(t) - 1:
                        i += 1
                    break
        else:
            out.append(args[i])
        i += 1
    return out


def option_values(args: list[Word], short: str = "", long: tuple[str, ...] = ()) -> list[Word]:
    """The values of the given options: `-o V`, `-oV`, `--long V`, `--long=V`."""
    out, i, n = [], 0, len(args)
    while i < n:
        t = args[i].text
        if t == "--":
            break
        if t.startswith("--"):
            name, eq, _ = t.partition("=")
            if name in long:
                if eq:
                    out.append(args[i].cut(len(name) + 1))
                elif i + 1 < n:
                    out.append(args[i + 1])
                    i += 1
        elif t.startswith("-") and len(t) > 1:
            for k, ch in enumerate(t[1:], 1):
                if ch in short:
                    if k < len(t) - 1:
                        out.append(args[i].cut(k + 1))
                    elif i + 1 < n:
                        out.append(args[i + 1])
                        i += 1
                    break
        i += 1
    return out


def has_flag(args: list[Word], short: str = "", long: tuple[str, ...] = ()) -> bool:
    for a in args:
        t = a.text
        if t == "--":
            return False
        if t.startswith("--"):
            if t.partition("=")[0] in long:
                return True
        elif t.startswith("-") and any(ch in short for ch in t[1:]):
            return True
    return False


def git_parts(args: list[Word]) -> tuple[list[tuple[str, Word]], str | None, list[Word]]:
    """(directory options, subcommand, the words after it) of a git command."""
    dirs: list[tuple[str, Word]] = []
    i, n = 0, len(args)
    while i < n:
        t = args[i].text
        if t in ("-C", "--git-dir", "--work-tree") and i + 1 < n:
            dirs.append((t, args[i + 1]))
            i += 2
        elif t in ("-c", "--namespace", "--exec-path", "--super-prefix", "--config-env") and i + 1 < n:
            i += 2
        elif t.startswith(("--git-dir=", "--work-tree=")):
            dirs.append((t.partition("=")[0], args[i].cut(t.index("=") + 1)))
            i += 1
        elif t.startswith("-"):
            i += 1
        else:
            return dirs, t.lower(), args[i + 1:]
    return dirs, None, []


def inline_code(cmd: Command) -> list[str]:
    """Program text given to an interpreter on the command line or on stdin (python -c, perl -e, awk '...')."""
    name = re.sub(r"[\d.]+$", "", cmd.name)
    args, codes = cmd.args, []
    if name in CODE_FLAGS:
        flags = CODE_FLAGS[name]
        for i, a in enumerate(args[:-1]):
            t = a.text
            if (t.startswith("-") and not t.startswith("--") and len(t) > 1 and t[-1] in flags) \
                    or t in ("--eval", "--print", "--execute"):
                codes.append(args[i + 1].text)
        if name == "deno" and args and args[0].text == "eval":
            codes.extend(a.text for a in args[1:])
        if not codes and cmd.stdin_text is not None:
            codes.append(cmd.stdin_text)
        if not codes and cmd.piped is not None and cmd.piped.name in ("echo", "printf", "cat"):
            codes.append(" ".join(a.text for a in cmd.piped.args) + "\n" + (cmd.piped.stdin_text or ""))
    elif name in AWKS and not has_flag(args, "f", ("--file",)):
        codes.extend(a.text for a in operands(args, "vFfi", ("--assign", "--field-separator", "--include"))[:1])
    return codes


class _Shell:
    def __init__(self, env: Mapping[str, str], home: str) -> None:
        self.env, self.home = env, home
        self.out: list[Command] = []
        self.deadline = time.monotonic() + MAX_SECONDS

    def run(self, script: str, st: _State, depth: int) -> None:
        if depth > MAX_DEPTH:
            raise ShellParseError("nesting too deep")
        if time.monotonic() > self.deadline:
            raise ShellParseError("too complex to analyse in time")
        cur: list[tuple] = []
        saved: list[_State] = []
        piped: Command | None = None
        for tok in [*_Lexer(script).run(), ("op", ";")]:
            if tok[0] != "op" or tok[1] in REDIRECTS:
                cur.append(tok)
                continue
            last = self.simple(cur, st, depth, piped) if cur else None
            cur = []
            piped = last if tok[1] in ("|", "|&") else None
            if tok[1] == "(":
                saved.append(st.copy())
            elif tok[1] == ")" and saved:
                st.restore(saved.pop())

    def expand(self, segs: list[tuple], st: _State, depth: int, split: bool = True) -> list[list[Word]]:
        """Every way the word may expand: a list of alternatives, each a list of fields."""
        alts: list[list[tuple[str, str, bool]]] = [[("", "", False)]]
        for seg in segs:
            if seg[0] == "lit":
                opts = [[(seg[1], ("q" if seg[2] else "u") * len(seg[1]), seg[2])]]
            elif seg[0] == "var":
                opts = self.variable(seg, st, split)
            else:
                if seg[0] == "sub":
                    self.run(seg[1], st.copy(), depth + 1)
                opts = [[(DYN, "u", False)]]
            new = []
            for alt in alts:
                for opt in opts:
                    head, first = alt[-1], opt[0]
                    joined = (head[0] + first[0], head[1] + first[1], head[2] or first[2])
                    if len(joined[0]) > MAX_WORD:  # `V=$V$V` repeated: do not let a word grow without bound
                        joined = (DYN, "u", False)
                    new.append([*alt[:-1], joined, *opt[1:]])
                    if len(new) >= MAX_VARIANTS:
                        break
                if len(new) >= MAX_VARIANTS:
                    break
            alts = new
        out = []
        budget = [MAX_VARIANTS]
        for alt in alts:
            words = []
            for text, mask, quoted in alt:
                if text or quoted:
                    words.extend(Word(t, m) for t, m in _braces(text, mask, budget))
            out.append(words)
        return out

    def variable(self, seg: tuple, st: _State, split: bool) -> list[list[tuple[str, str, bool]]]:
        _, name, quoted, default = seg
        values = st.vars.get(name)
        if values is None and name == "PWD" and st.cwd is not None:
            values = [literal(st.cwd)]
        if values is None and name == "HOME":
            values = [literal(self.home)]
        if values is None and name in self.env:
            values = [literal(self.env[name])]
        opts: list[list[tuple[str, str, bool]]] = []
        if values is None:
            opts.append([(DYN, "u", False)])
            if default is not None:
                opts.append([(default, "u" * len(default), quoted)])
            return opts
        for value in values[:MAX_VARIANTS]:
            text = value.text
            if quoted or not split:
                opts.append([(text, ("q" if quoted else "u") * len(text), quoted)])
                continue
            parts = text.split()
            fields = [(p, "u" * len(p), False) for p in parts]
            if not parts or text[:1].isspace():
                fields.insert(0, ("", "", False))
            if parts and text[-1:].isspace():
                fields.append(("", "", False))
            opts.append(fields)
        return opts

    def simple(self, toks: list[tuple], st: _State, depth: int, piped: Command | None) -> Command | None:
        while toks:
            kw = _keyword(toks[0])
            if kw in _SKIP_WORDS:
                toks = toks[1:]
            elif kw == "function":
                toks = toks[2:]
            else:
                break
        if not toks:
            return None
        kw = _keyword(toks[0])
        if kw in ("for", "select"):
            name = _keyword(toks[1]) if len(toks) > 1 else None
            values: list[Word] = []
            if name and len(toks) > 2 and _keyword(toks[2]) == "in":
                for tok in toks[3:]:
                    if tok[0] == "w":
                        for alt in self.expand(tok[1], st, depth):
                            values.extend(alt)
            if name:
                st.vars[name] = values if 0 < len(values) <= MAX_VARIANTS else [Word(DYN, "u")]
            return None
        if kw in ("case", "esac"):
            return None
        if kw in _END_WORDS:
            toks = toks[1:]
        if kw == "[[":  # inside [[ ]] the characters < and > compare strings
            toks = [t for t in toks if t[0] == "w"]

        words: list[list[tuple]] = []
        redirects: list[tuple[str, Word]] = []
        stdin_text: str | None = None
        i = 0
        while i < len(toks):
            tok = toks[i]
            if tok[0] == "w":
                words.append(tok[1])
            elif tok[0] == "op" and i + 1 < len(toks) and toks[i + 1][0] != "op":
                target = toks[i + 1]
                i += 1
                if target[0] == "hd":
                    stdin_text = target[1]["body"]
                    if not target[1]["quoted"]:
                        for m in re.finditer(r"\$\(|`", stdin_text):
                            self.substitution_in_text(stdin_text, m.start(), st, depth)
                else:
                    fields = [w for alt in self.expand(target[1], st, depth) for w in alt]
                    if tok[1] == "<<<":
                        stdin_text = " ".join(w.text for w in fields)
                    redirects.extend((tok[1], w) for w in fields)
            i += 1

        while words:
            first = words[0][0] if words[0] else None
            m = _ASSIGN.match(first[1]) if first and first[0] == "lit" and not first[2] else None
            if not m:
                break
            value = [("lit", first[1][m.end():], False), *words[0][1:]]
            alts = self.expand(value, st, depth, split=False)
            st.vars[m.group(1)] = [Word(" ".join(w.text for w in alt), "q".join(w.mask for w in alt))
                                   for alt in alts][:MAX_VARIANTS]
            words = words[1:]

        variants: list[list[Word]] = [[]]
        for w in words:
            alts = self.expand(w, st, depth)
            if len(alts) == 1:  # the usual case, kept linear: no copy of the argument list per word
                for variant in variants:
                    variant.extend(alts[0])
            else:
                variants = [v + alt for v in variants for alt in alts][:MAX_VARIANTS]
        last = None
        for argv in variants:
            if argv or redirects:
                git_dirs = tuple(w for key in ("GIT_DIR", "GIT_WORK_TREE") for w in st.vars.get(key, ()))
                last = self.emit(Command(argv, redirects, st.cwd, stdin_text, piped, git_dirs=git_dirs), st, depth, 0)
        return last

    def substitution_in_text(self, text: str, at: int, st: _State, depth: int) -> None:
        """Run the $( ) or backtick substitution that starts at text[at] (inside an unquoted here-document)."""
        try:
            if text[at] == "`":
                end = text.index("`", at + 1)
                self.run(text[at + 1:end], st.copy(), depth + 1)
            else:
                self.run(text[at + 2:_match_paren(text, at + 1)], st.copy(), depth + 1)
        except (ShellParseError, ValueError):
            pass  # text of a here-document is not shell syntax: an unbalanced "$(" there is not an error

    def emit(self, cmd: Command, st: _State, depth: int, hops: int) -> Command:
        if len(self.out) >= MAX_COMMANDS:
            raise ShellParseError("too many commands")
        if time.monotonic() > self.deadline:
            raise ShellParseError("too complex to analyse in time")
        self.out.append(cmd)
        if not cmd.argv or hops > 8:
            return cmd
        name, args = cmd.name, cmd.args
        texts = [a.text for a in args]
        if name in st.aliases and hops == 0:
            head = [w for tok in _Lexer(st.aliases[name]).run() if tok[0] == "w"
                    for w in self.expand(tok[1], st, depth)[0]]
            if head:
                self.emit(replace(cmd, argv=head + args), st, depth, hops + 1)
        elif name in ("cd", "pushd", "chdir"):
            where = [a for a in args if a.text == "-" or not a.text.startswith("-")]
            if not where:
                st.cwd = self.home if name != "pushd" else None
            elif where[0].dynamic or where[0].glob or where[0].text == "-":
                st.cwd = None
            else:
                st.cwd = resolve(where[0].text, st.cwd, self.home)
        elif name == "popd":
            st.cwd = None
        elif name == "alias":
            for a in args:
                if "=" in a.text and not a.dynamic:
                    key, _, value = a.text.partition("=")
                    st.aliases[key.lower()] = value
        elif name in ("export", "declare", "typeset", "local", "readonly"):
            for a in args:
                m = _ASSIGN.match(a.text)
                if m:
                    st.vars[m.group(1)] = [a.cut(m.end())]
        elif name in ("read", "unset", "mapfile", "readarray", "getopts") or (name == "printf" and "-v" in texts):
            for a in args:
                if _NAME.fullmatch(a.text):
                    st.vars[a.text] = [Word(DYN, "u")]
        elif name == "eval":
            self.run(" ".join(texts), st, depth + 1)
        elif name in _SHELLS or (cmd.argv[0].dynamic and "-c" in texts):  # "$SHELL" -c '...' is a shell too
            self.shell(cmd, st, depth)
        elif name in _WRAPPERS:
            inner, where = self.unwrap(name, args, st, depth, cmd.cwd)
            if inner:
                git_dirs = tuple(w for key in ("GIT_DIR", "GIT_WORK_TREE") for w in st.vars.get(key, ()))
                self.emit(Command(inner, [], where, cmd.stdin_text, cmd.piped, (*cmd.via, name), cmd.tree,
                                  git_dirs), st, depth, hops + 1)
        elif name == "find":
            roots, names, execs, _ = find_parts(args)
            kinds = [t for t in texts if t in ("-exec", "-execdir", "-ok", "-okdir")]
            for k, group in enumerate(execs):
                argv: list[Word] = []
                for w in group:
                    if "{}" not in w.text:
                        argv.append(w)
                        continue
                    for root in roots[:32]:
                        base = Word(root.text.rstrip("/") + "/" + DYN, root.mask[:len(root.text.rstrip("/"))] + "qu")
                        argv.extend([Word(base.text + "/" + p.text, base.mask + "q" + "u" * len(p.text))
                                     for p in names] or [base])
                if argv:
                    self.emit(Command(argv, [], cmd.cwd, None, None, (*cmd.via, "find"), True), st, depth, hops + 1)
                    if kinds[k:k + 1] in (["-execdir"], ["-okdir"]):
                        # Run in the folder of each match, which is a start point or below it: looked at once more
                        # as run in each start point, so that `find DIR -execdir touch x \;` is a write into DIR.
                        for where in dict.fromkeys(self.moved(root, cmd.cwd) for root in roots[:32]):
                            if where != cmd.cwd:
                                self.emit(Command(argv, [], where, None, None, (*cmd.via, "find"), True), st, depth,
                                          hops + 1)
        return cmd

    def shell(self, cmd: Command, st: _State, depth: int) -> None:
        args, i, script, has_file = cmd.args, 0, None, False
        while i < len(args):
            t = args[i].text
            if t == "--":
                has_file = i + 1 < len(args)
                break
            if t.startswith("--"):
                i += 2 if t in ("--rcfile", "--init-file") else 1
            elif len(t) > 1 and t[0] in "-+":
                if t[0] == "-" and "c" in t[1:]:
                    script = args[i + 1].text if i + 1 < len(args) else ""
                    break
                i += 2 if t[1:] in ("o", "O") else 1
            else:
                has_file = True
                break
        child = st.copy()
        child.cwd = cmd.cwd  # not always the directory of the line: `env -C dir sh -c '...'`
        if script is not None:
            self.run(script, child, depth + 1)
        elif not has_file and cmd.stdin_text is not None:
            self.run(cmd.stdin_text, child, depth + 1)
        elif not has_file and cmd.piped is not None and cmd.piped.name in ("echo", "printf", "cat"):
            self.run(" ".join(a.text for a in cmd.piped.args) + "\n" + (cmd.piped.stdin_text or ""), child, depth + 1)

    def unwrap(self, name: str, args: list[Word], st: _State, depth: int,
               cwd: str | None) -> tuple[list[Word], str | None]:
        """(the command a wrapper runs, the directory it runs it in: `env -C dir`, `sudo -D dir`, `--chdir=dir`)."""
        value_opts, i, n = _WRAPPERS[name], 0, len(args)
        while i < n:
            t = args[i].text
            if t == "--":
                i += 1
                break
            if name == "env" and _ASSIGN.match(t):
                m = _ASSIGN.match(t)
                st.vars[m.group(1)] = [args[i].cut(m.end())]
            elif name == "env" and t in ("-S", "--split-string") and i + 1 < n:
                child = st.copy()
                child.cwd = cwd
                self.run(args[i + 1].text, child, depth + 1)
                i += 1
            elif t.startswith("--") and len(t) > 2:
                if t.startswith("--chdir="):
                    cwd = self.moved(args[i].cut(len("--chdir=")), cwd)
                elif t == "--chdir":
                    cwd = self.moved(args[i + 1] if i + 1 < n else None, cwd)
                if t in _WRAPPER_LONG_VALUES:
                    i += 1
            elif t.startswith("-") and len(t) > 1:
                for k, ch in enumerate(t[1:], 1):
                    if ch in value_opts:
                        if ch == _WRAPPER_CHDIR.get(name):
                            cwd = self.moved(args[i].cut(k + 1) if k < len(t) - 1 else
                                             args[i + 1] if i + 1 < n else None, cwd)
                        if k == len(t) - 1:
                            i += 1
                        break
            else:
                break
            i += 1
        inner = args[i + _WRAPPER_POSITIONALS.get(name, 0):]
        if name == "xargs" and inner:  # the arguments xargs reads from stdin: unknown text
            marks = [v.text for v in option_values(args[:i], "IJ", ("--replace",)) if v.text] or (
                ["{}"] if has_flag(args[:i], "i", ("--replace",)) else [])
            inner = [_splice(w, marks[0]) for w in inner] if marks else [*inner, Word(DYN, "u")]
        return inner, cwd

    def moved(self, where: Word | None, cwd: str | None) -> str | None:
        """The directory after a change to `where`, or None when the guard cannot tell which one that is."""
        if where is None or where.dynamic or where.glob:
            return None
        return resolve(where.text, cwd, self.home)


def _splice(word: Word, needle: str) -> Word:
    """`word` with every occurrence of `needle` replaced by unknown text."""
    text, mask, i = [], [], 0
    while i < len(word.text):
        if word.text.startswith(needle, i):
            text.append(DYN)
            mask.append("u")
            i += len(needle)
        else:
            text.append(word.text[i])
            mask.append(word.mask[i])
            i += 1
    return Word("".join(text), "".join(mask))


def analyse(command: str, cwd: str | None, env: Mapping[str, str], home: str) -> list[Command]:
    """Every simple command in a command line, nested ones included ($(...), backticks, sh -c, eval, env, sudo,
    xargs, find -exec, here-documents fed to a shell). Raises ShellParseError when the line cannot be parsed."""
    if len(command) > MAX_COMMAND_CHARS:
        raise ShellParseError("command too long")
    shell = _Shell(env, home)
    try:
        shell.run(command, _State(cwd), 0)
    except RecursionError:
        raise ShellParseError("nesting too deep") from None
    return shell.out


def crude_words(command: str) -> list[str]:
    """Fallback for a command that cannot be parsed: split on everything that could separate two names. The whole
    command is read, however long (cutting it would hide whatever comes after the cut); each distinct word is
    returned once, and words longer than any path are left out."""
    words = re.split(r"""[\s;|&()<>'"`$=,:@{}\\\x00]+""", command)
    return list(dict.fromkeys(w for w in words if 0 < len(w) <= 4096))


def show(text: str, limit: int = 120) -> str:
    """A path or word made safe for a one-line message: unknown parts as <?>, control characters escaped."""
    out = []
    for ch in text[:limit]:
        if ch == DYN:
            out.append("<?>")
        elif unicodedata.category(ch) in ("Cc", "Cf", "Cs", "Co", "Cn", "Zl", "Zp"):
            out.append(f"\\u{ord(ch):04x}")
        else:
            out.append(ch)
    return "".join(out) + ("..." if len(text) > limit else "")


def fold(path: str) -> str:
    """Comparison form of a path: NFC and case-folded, because the file systems that hold vaults often ignore
    both differences. On a case-sensitive file system this errs on the side of protecting more."""
    return unicodedata.normalize("NFC", path).casefold()


def load_config_file(argv: list[str], env: Mapping[str, str], script: str) -> tuple[dict | None, str]:
    """(parsed TOML or None when there is no file, where it was looked for). Order: --config PATH, then the
    MG_GUARD_CONFIG variable, then guard.toml next to the script."""
    path, explicit = None, True
    if "--config" in argv:
        k = argv.index("--config")
        if k + 1 >= len(argv):
            raise ConfigError("--config needs a path")
        path = argv[k + 1]
    elif env.get("MG_GUARD_CONFIG"):
        path = env["MG_GUARD_CONFIG"]
    else:
        path, explicit = os.path.join(os.path.dirname(os.path.abspath(script)), "guard.toml"), False
    try:
        with open(path, "rb") as fh:
            return tomllib.load(fh), path
    except FileNotFoundError:
        if explicit:
            raise ConfigError(f"configuration file not found: {show(path)}") from None
        return None, path
    except OSError as exc:
        raise ConfigError(f"configuration file cannot be read ({type(exc).__name__}): {show(path)}") from None
    except tomllib.TOMLDecodeError:
        raise ConfigError(f"configuration file is not valid TOML: {show(path)}") from None


def check_keys(table: object, allowed: dict[str, type], where: str) -> dict:
    if not isinstance(table, dict):
        raise ConfigError(f"{where} must be a table")
    for key, value in table.items():
        if key not in allowed:
            raise ConfigError(f"{where}: unknown key {show(str(key))!r} (expected: {', '.join(sorted(allowed))})")
        kind = allowed[key]
        if not isinstance(value, kind) or (kind is list and not all(isinstance(v, str) and v for v in value)):
            wanted = "list of non-empty strings" if kind is list else kind.__name__
            raise ConfigError(f"{where}: {key} must be a {wanted}")
    return table


def hook_main(guard: str, load: Callable[[list[str], Mapping[str, str]], object], decide_fn: Callable[..., Decision],
              argv: list[str] | None = None, stdin=None, stderr=None, env: Mapping[str, str] | None = None) -> int:
    """Adapter for the PreToolUse hook protocol of Claude Code.

    Input: one JSON object on stdin with (among others) `tool_name`, `tool_input` and `cwd`. Output: exit code 0
    lets the call through; exit code 2 blocks it and the text on stderr is given to the model as the reason.

    Fail closed: any other non-zero exit code is a NON-blocking error for that protocol (the tool call goes ahead),
    and so is a hook that times out. A guard that crashed would therefore protect nothing, silently. So every
    failure in here (input that is not the expected JSON, an invalid configuration, an unexpected exception) ends
    with exit code 2 and one clear line, never with a traceback or another code."""
    argv = sys.argv[1:] if argv is None else argv
    stdin = sys.stdin if stdin is None else stdin
    stderr = sys.stderr if stderr is None else stderr
    env = os.environ if env is None else env

    def block(message: str) -> int:
        print(f"{guard}: {message}", file=stderr)
        return 2

    try:
        try:
            event = json.loads(stdin.read())
            if not isinstance(event, dict) or not isinstance(event.get("tool_name"), str) \
                    or not isinstance(event.get("tool_input"), dict):
                raise ValueError
        except (ValueError, RecursionError, UnicodeError, OSError):
            return block("the hook input is not the expected JSON object (tool_name, tool_input): blocking, because "
                         "a guard that cannot read its input cannot tell a safe call from an unsafe one")
        try:
            config = load(argv, env)
        except ConfigError as exc:
            return block(f"configuration refused, every call is blocked until it is fixed: {exc}")
        cwd = event.get("cwd") if isinstance(event.get("cwd"), str) and event.get("cwd") else None
        decision = decide_fn(event["tool_name"], event["tool_input"], config, cwd=cwd, env=env)
        if decision.allow:
            return 0
        if getattr(config, "mode", "enforce") == "warn":
            print(f"{guard} (warn mode, not blocking) [{decision.rule}]: {decision.reason}", file=stderr)
            return 0
        return block(f"[{decision.rule}] {decision.reason}")
    except Exception as exc:  # noqa: BLE001 - fail closed, see the docstring
        return block(f"internal error ({type(exc).__name__}): blocking, because the call could not be checked")

# ==== END shared shell analysis ====


# ------------------------------------------------------------------------------------------------ configuration

SHELL_TOOLS = ("Bash",)
READ_TOOLS = ("Read", "Edit", "MultiEdit", "NotebookEdit")  # they return file content to the model
PATH_FIELDS = ("file_path", "notebook_path", "path")

# Three pattern forms: `name` (matches the file name), `a/b` (matches the last components of the path), `dir/`
# (the path is that folder or anything below it, wherever the folder is). All ignore case.
DEFAULT_SECRET_GLOBS = (
    ".env", ".env.*", "*.env", "*.pem", "*.key", "id_rsa*", "id_ed25519*", "id_ecdsa*", "id_dsa*", "*.p12", "*.pfx",
    ".netrc", "_netrc", ".pgpass", ".git-credentials", "secrets/", ".secrets/", ".aws/credentials", ".kube/config",
    ".docker/config.json", ".config/gcloud/application_default_credentials.json", ".config/gcloud/credentials.db",
    ".config/gcloud/access_tokens.db", ".config/gcloud/legacy_credentials/", "/proc/*/environ",
)
DEFAULT_ALLOW_GLOBS = (".env.example", ".env.sample", ".env.template", ".env.dist", "example.env", "sample.env",
                       "*.pub")

# Commands that look at a file without showing what is in it, or that only change or remove it.
PASS_COMMANDS = frozenset((
    "ls", "ll", "dir", "tree", "exa", "eza", "lsd", "stat", "test", "[", "[[", "file", "du", "df", "wc", "chmod",
    "chown", "chgrp", "rm", "rmdir", "unlink", "shred", "touch", "mkdir", "mktemp", "echo", "printf", "print", "cd",
    "pushd", "popd", "basename", "dirname", "realpath", "readlink", "true", "false", ":", "which", "type", "whereis",
    "export", "unset", "alias", "source", ".", "ssh-keygen", "ssh-add", "tee", "sponge", "truncate", "find", "eval",
    "exec", "command", "builtin", "exit", "return", "local", "declare", "typeset", "readonly", "trap",
)) | frozenset(_WRAPPERS)
# The first operand of these is a pattern or a program, not a file.
PATTERN_FIRST = frozenset(("grep", "egrep", "fgrep", "rg", "ag", "ack", "sed", "gsed", "jq", "yq", "pgrep", "pkill"))
TRANSFER = frozenset(("cp", "mv", "ln", "install", "rsync", "scp", "ditto", "gcp", "gmv"))
GIT_CONTENT = frozenset((
    "show", "diff", "log", "cat-file", "grep", "blame", "annotate", "archive", "format-patch", "difftool",
    "whatchanged", "range-diff", "stash", "bundle", "fast-export", "diff-tree", "diff-index", "diff-files",
))
# Options whose value is handed to a tool as a credential (it is used, not printed) or is a file to be written.
USE_OPTIONS = frozenset((
    "--env-file", "--kubeconfig", "--cert", "--key", "--cacert", "--capath", "--identity-file", "--identity",
    "--netrc-file", "--passfile", "--password-file", "--private-key", "--ssl-key", "--ssl-cert", "--tls-key",
    "--tlskey", "--tlscert", "--tlscacert", "--certfile", "--keyfile", "--cert-file", "--key-file", "--pgpassfile",
))
OUTPUT_OPTIONS = frozenset(("--output", "--out", "-out", "-keyout", "--outfile", "--output-file"))
# A short output option is only trusted for commands known to have it (for grep, -o is a flag without a value).
SHORT_OUTPUT = {"curl": "-o", "gpg": "-o", "gpg2": "-o", "sort": "-o", "age": "-o", "rage": "-o", "gcc": "-o",
                "cc": "-o", "clang": "-o", "pandoc": "-o", "wget": "-O"}
IDENTITY_COMMANDS = frozenset(("ssh", "scp", "sftp", "ssh-copy-id", "age", "rage", "mosh", "autossh"))
# Commands that print a stored credential without naming any file. One entry: the command, then the words that
# follow it in this order (`*` is a wildcard; global options and their values in between are skipped), then the
# options that must all be present, anywhere (a one-letter option may sit in a cluster: `-ga`). Only commands whose
# output is the credential itself are listed: `gh auth status`, `kubectl config view` and `aws configure list`
# mask it and stay allowed. `extra_credential_commands` and `allow_credential_commands` use the same form.
CREDENTIAL_COMMANDS = (
    "gh auth token", "gh auth status --show-token", "gh auth status -t",
    "glab auth status --show-token", "glab auth status -t",
    "security find-generic-password -w", "security find-generic-password -g",
    "security find-internet-password -w", "security find-internet-password -g", "security dump-keychain -d",
    "aws configure get *secret*", "aws configure get *session_token*", "aws configure export-credentials",
    "gcloud auth print-access-token", "gcloud auth print-identity-token",
    "gcloud auth application-default print-access-token", "az account get-access-token",
    "kubectl config view --raw", "kubectl config view --flatten",
    "git credential fill", "git credential-* get", "git-credential-* get", "docker-credential-* get",
    "heroku auth:token",
)
_ENV_PRINT = re.compile(
    r"print\s*\(\s*(?:dict\s*\()?\s*os\.environ(?!\s*(?:\.get|\[|\.pop|\.setdefault))|os\.environ\.items\s*\("
    r"|console\.log\s*\(\s*process\.env\s*\)"
    r"|JSON\.stringify\s*\(\s*process\.env|print\s+%ENV|puts\s+ENV\b|ENV\.to_h|pp\s+ENV\b|getenv\s*\(\s*\)"
)
_SECRET_NAME = re.compile(r"(?i)secret|token|passw|credential|private|api_?key|auth")
_URL = re.compile(r"[A-Za-z][A-Za-z0-9+.-]*://")
_CODE_TOKEN = re.compile(r"""[^\s'"`()\[\]{},;<>|&=+]+""")


@dataclass(frozen=True)
class Config:
    mode: str = "enforce"
    extra_globs: tuple[str, ...] = ()
    allow_globs: tuple[str, ...] = ()
    allow_commands: tuple[str, ...] = ()
    block_env_dump: bool = True
    extra_credential_commands: tuple[str, ...] = ()
    allow_credential_commands: tuple[str, ...] = ()
    extra_read_tools: tuple[str, ...] = ()
    extra_shell_tools: tuple[str, ...] = ()
    home: str = field(default_factory=lambda: os.path.expanduser("~"))

    @staticmethod
    def from_toml(data: dict | None) -> Config:
        """Build the configuration from the parsed guard.toml. No file at all means the built-in defaults: this
        guard has a useful default list, so a missing file does not leave it protecting nothing."""
        if data is None:
            return Config()
        check_keys(data, {"mode": str, "vault": dict, "secrets": dict}, "guard.toml")
        mode = data.get("mode", "enforce")
        if mode not in ("enforce", "warn"):
            raise ConfigError('mode must be "enforce" or "warn"')
        table = check_keys(data.get("secrets", {}), {
            "extra_globs": list, "allow_globs": list, "allow_commands": list, "block_env_dump": bool,
            "extra_credential_commands": list, "allow_credential_commands": list,
            "extra_read_tools": list, "extra_shell_tools": list}, "[secrets]")
        for key in ("extra_credential_commands", "allow_credential_commands"):
            for entry in table.get(key, ()):
                if not entry.split() or entry.split()[0].startswith("-"):
                    raise ConfigError(f"[secrets]: every entry of {key} must start with the name of a command")
        return Config(
            mode=mode, extra_globs=tuple(table.get("extra_globs", ())), allow_globs=tuple(table.get("allow_globs", ())),
            allow_commands=tuple(c.lower() for c in table.get("allow_commands", ())),
            block_env_dump=table.get("block_env_dump", True),
            extra_credential_commands=tuple(table.get("extra_credential_commands", ())),
            allow_credential_commands=tuple(table.get("allow_credential_commands", ())),
            extra_read_tools=tuple(table.get("extra_read_tools", ())),
            extra_shell_tools=tuple(table.get("extra_shell_tools", ())),
        )


def load_config(argv: list[str], env: Mapping[str, str]) -> Config:
    data, _ = load_config_file(argv, env, __file__)
    return Config.from_toml(data)


# ------------------------------------------------------------------------------------------------- path matching


@lru_cache(maxsize=512)
def _compile(patterns: tuple[str, ...], home: str) -> tuple[tuple[str, tuple[tuple, ...], str], ...]:
    out = []
    for raw in patterns:
        p = home + raw[1:] if raw.startswith("~/") else raw
        form = "dir" if p.endswith("/") and p != "/" else ("anchored" if p.startswith("/") else
                                                         ("suffix" if "/" in p else "name"))
        comps = tuple(pattern_tokens(c) for c in p.strip("/").split("/") if c)
        if comps:
            out.append(("anchored-dir" if form == "dir" and p.startswith("/") else form, comps, raw))
    return tuple(out)


def _match(comps: list[tuple], absolute: bool, patterns: tuple) -> str | None:
    """The first pattern that the path components match or, as globs, are aimed at (see `aimed`), or None."""
    comps = [c for c in comps if c]
    for form, pc, raw in patterns:
        k = len(pc)
        if form == "name":
            hit = bool(comps) and aimed(comps[-1], pc[0])
        elif form == "suffix":
            hit = len(comps) >= k and all(aimed(c, p) for c, p in zip(comps[-k:], pc, strict=True))
        elif form == "dir":
            hit = any(all(aimed(c, p) for c, p in zip(comps[i:i + k], pc, strict=True))
                      for i in range(len(comps) - k + 1))
        else:  # anchored at the root of the file system
            hit = absolute and (len(comps) == k if form == "anchored" else len(comps) >= k) and all(
                aimed(c, p) for c, p in zip(comps[:k], pc, strict=True))
        if hit:
            return raw
    return None


@lru_cache(maxsize=64)
def _literal_regex(compiled: tuple) -> re.Pattern:
    """One regular expression for all patterns, for a path without wildcards (lower-case, normalised). It decides
    the same as `_match` does for literal components, in one search instead of one test per pattern."""
    parts = []
    for form, comps, _ in compiled:
        body = "/".join("".join("[^/]*" if t == STAR else "[^/]" if t == ANY else re.escape(t) for t in comp)
                        for comp in comps)
        parts.append({"name": f"(?:^|/){body}$", "suffix": f"(?:^|/){body}$", "dir": f"(?:^|/){body}(?:/|$)",
                      "anchored": f"^/{body}$", "anchored-dir": f"^/{body}(?:/|$)"}[form])
    return re.compile("|".join(parts) or r"(?!)", re.S)


class Secrets:
    """Decides whether a word names a secret-like file."""

    def __init__(self, config: Config) -> None:
        self.home = config.home
        self.deny = _compile(DEFAULT_SECRET_GLOBS + config.extra_globs, config.home)
        self.allow = _compile(DEFAULT_ALLOW_GLOBS + config.allow_globs, config.home)
        self.deny_re, self.allow_re = _literal_regex(self.deny), _literal_regex(self.allow)
        self._memo: dict[tuple[str, str, str | None], str | None] = {}

    def _lexical(self, word: Word, cwd: str | None) -> str | None:
        text = word.text
        if not word.dynamic and not word.glob:  # a plain path: the usual case, and the fast one
            if text == "~" or text.startswith("~/"):
                text = self.home + text[1:]
            if not text.startswith("/") and cwd is not None:
                text = cwd + "/" + text
            path = os.path.normpath(text).lower()
            return "secret-like" if not self.allow_re.search(path) and self.deny_re.search(path) else None
        if text == "~" or text.startswith("~/"):
            word = Word(self.home + text[1:], "q" * len(self.home) + word.mask[1:])
        absolute = word.text.startswith("/")
        comps = word.components()
        if not absolute and cwd is not None:
            comps = [literal(c) for c in cwd.split("/")] + comps
            absolute = True
        norm: list[Word] = []
        for comp in comps:
            if comp.text in ("", "."):
                continue
            if comp.text == ".." and norm and not norm[-1].dynamic and not norm[-1].glob:
                norm.pop()
            else:
                norm.append(comp)
        toks = [c.tokens() for c in norm]
        is_literal = all(all(isinstance(t, str) for t in c) for c in toks)
        if is_literal and _match(toks, absolute, self.allow):
            return None
        return _match(toks, absolute, self.deny)

    def kind(self, word: Word, cwd: str | None) -> str | None:
        """Not None when a word names (or, as a glob, could name) a secret-like file."""
        key = (word.text, word.mask, cwd)
        if key not in self._memo:
            self._memo[key] = self._kind(word, cwd)
        return self._memo[key]

    def _kind(self, word: Word, cwd: str | None) -> str | None:
        if not word.text or len(word.text) > 4096 or _URL.match(word.text):
            return None  # longer than any path: prose or program text
        hit = self._lexical(word, cwd)
        if hit or word.dynamic:
            return hit
        path = resolve(word.text, cwd, self.home)
        if path is None:
            return None
        try:
            if word.glob:  # an all-wildcard component: decide by what the pattern matches on disk right now
                if "**" in word.text or len(word.text) > 1024 or sum(1 for c in word.components() if c.glob) > 2:
                    return None
                pattern = "".join(c if m == "u" or c not in "*?[" else f"[{c}]"
                                  for c, m in zip(word.text, word.mask, strict=False))
                if pattern.startswith("~/"):
                    pattern = _glob.escape(self.home) + pattern[1:]
                elif not pattern.startswith("/"):
                    pattern = _glob.escape(cwd or "/") + "/" + pattern
                for found in islice(_glob.iglob(pattern), 2000):
                    hit = self._lexical(literal(found), None) or self._real(found)
                    if hit:
                        return hit
                return None
            return self._real(path)
        except (OSError, ValueError, re.error):
            return None

    def _real(self, path: str) -> str | None:
        real = os.path.realpath(path)
        return self._lexical(literal(real), None) if real != path else None

    def candidates(self, word: Word) -> list[Word]:
        """The word, and what follows each `=`, `@`, `:` or `,` in it (--file=.env, -d @.env, HEAD:.env)."""
        if _URL.match(word.text) and not word.text.lower().startswith("file:"):
            return []
        out = [word]
        for i, ch in enumerate(word.text):
            if ch in "=@:," and 0 < i + 1 < len(word.text) and len(out) < 12:
                out.append(word.cut(i + 1))
        return out

    def find(self, word: Word, cwd: str | None) -> str | None:
        for cand in self.candidates(word):
            if self.kind(cand, cwd):
                return show(cand.text)
        return None


# ------------------------------------------------------------------------------------------------------ the core


def _deny(rule: str, reason: str) -> Decision:
    advice = ("Read the one variable you need by name instead." if rule == "env-dump" else
              "Credentials are not for the model to read: ask the person to do this step, or use a command that "
              "works with the credential without showing it." if rule == "credential-command" else
              "Secret-like files are not for the model to read: ask the person to do this step, or work from a "
              "redacted example (for instance .env.example).")
    return Decision(False, f"{reason} {advice}", rule)


def _env_dump(cmd: Command) -> str | None:
    name, texts = cmd.name, [a.text for a in cmd.args]
    plain = [t for t in texts if not t.startswith("-")]
    if name == "env" and not any(not t.startswith("-") and not _ASSIGN.match(t) for t in texts):
        return "env"
    if name == "printenv" and (not plain or any(_SECRET_NAME.search(t) for t in plain)):
        return "printenv"
    if name == "export" and (not texts or texts == ["-p"]):
        return "export -p"
    if name in ("set", "declare", "typeset") and not texts:
        return name
    if name in ("declare", "typeset") and texts and all(t.startswith("-") for t in texts) \
            and any("p" in t or "x" in t for t in texts):
        return f"{name} -p"
    if name in ("declare", "typeset") and has_flag(cmd.args, "p") and any(_SECRET_NAME.search(t) for t in plain):
        return f"{name} -p"
    if name == "ps" and ("-E" in texts or (texts and texts[0].isalpha() and "e" in texts[0])):
        return "ps with the environment"
    return None


@lru_cache(maxsize=64)
def _credential_entries(raw: tuple[str, ...]) -> tuple[tuple[str, tuple[str, ...], tuple[str, ...]], ...]:
    """(command, the words that follow it, the options that must be present) of each entry, see
    CREDENTIAL_COMMANDS. The command and the words ignore case; options do not (`-t` is not `-T`)."""
    out = []
    for entry in raw:
        head, *rest = entry.split()
        out.append((head.lower(), tuple(w.lower() for w in rest if not w.startswith("-")),
                    tuple(w for w in rest if w.startswith("-"))))
    return tuple(out)


def _like(text: str, pattern: str) -> bool:
    if "*" not in pattern:
        return text == pattern
    return _pattern_regex(pattern_tokens(pattern)).fullmatch(text) is not None


def _has_option(texts: list[str], option: str) -> bool:
    for t in texts:
        if t == "--":
            return False
        if len(option) == 2 and option[1] != "-":  # one letter: also inside a cluster such as -ga
            if t.startswith("-") and not t.startswith("--") and option[1] in t[1:]:
                return True
        else:
            name, eq, value = t.partition("=")
            if name == option and not (eq and value.lower() in ("false", "0", "no")):
                return True
    return False


def _credential_command(cmd: Command, entries: tuple) -> str | None:
    """The entry (as text) that a command matches, or None. The words of the entry must be the first words of the
    command, in order; a word that comes right after an option may be that option's value and can be passed over
    (`aws --profile dev configure get ...`), every other word in between means it is another command."""
    if not cmd.argv:
        return None
    name, texts = cmd.name, [a.text for a in cmd.args]
    words: list[tuple[str, bool]] | None = None
    for head, want, options in entries:
        if not _like(name, head):
            continue
        if words is None:
            words = [(t.lower(), k > 0 and texts[k - 1].startswith("-") and "=" not in texts[k - 1])
                     for k, t in enumerate(texts) if not t.startswith("-")]
        reached = {0}  # how many words of the entry have been found, for every reading of the options so far
        for text, maybe_value in words:
            if len(want) in reached:
                break
            reached = {k + 1 for k in reached if _like(text, want[k])} | (reached if maybe_value else set())
            if not reached:
                break
        if len(want) in reached and all(_has_option(texts, option) for option in options):
            return " ".join((head, *want, *options))
    return None


def _credential_mention(command: str, entries: tuple) -> str | None:
    """For a command line that could not be parsed: the entry whose command, words and options are all somewhere
    in the text, in any order."""
    words = [w for w in crude_words(command) if w != "--"]  # no end of options in text that has no structure
    names = {os.path.basename(w).lower() for w in words}
    for head, want, options in entries:
        if all(p in names if "*" not in p else any(_like(n, p) for n in names) for p in (head, *want)) \
                and all(_has_option(words, option) for option in options):
            return " ".join((head, *want, *options))
    return None


def _checked_args(cmd: Command, secrets: Secrets, allow_commands: tuple[str, ...]) -> list[Word]:
    """The arguments of a command that would be read and could be shown, when they name a secret."""
    name, args = cmd.name, cmd.args
    if name == "xargs":  # a wrapper, but `xargs -a FILE echo` prints the words of FILE
        return option_values(args, "a", ("--arg-file",))
    if not cmd.argv or name in PASS_COMMANDS or name in allow_commands:
        return []
    if name == "git":
        dirs, sub, rest = git_parts(args)
        return [w for _, w in dirs] + rest if sub in GIT_CONTENT else []
    skip: set[int] = set()
    for i, a in enumerate(args):
        t = a.text
        opt = t.partition("=")[0]
        if opt in USE_OPTIONS or opt in OUTPUT_OPTIONS or (t == "-i" and name in IDENTITY_COMMANDS) \
                or (t == "-E" and name == "curl") or t == SHORT_OUTPUT.get(name):
            skip.add(i)
            if "=" not in t:
                skip.add(i + 1)
        elif name == "dd" and t.startswith("of="):
            skip.add(i)
    kept = [a for i, a in enumerate(args) if i not in skip]
    if name in PATTERN_FIRST and not has_flag(kept, "ef", ("--regexp", "--file", "--expression")):
        first = operands(kept, "ABCmdDgjtTM", ("--after-context", "--before-context", "--context", "--max-count",
                                              "--glob", "--type", "--arg", "--argjson"))[:1]
        kept = [a for a in kept if not first or a is not first[0]]
    if name in AWKS:
        program = inline_code(cmd)
        kept = [a for a in kept if a.text not in program]
    if name in TRANSFER:
        ops = operands(kept, "tS", ("--target-directory", "--suffix"))
        dest = (option_values(kept, "t", ("--target-directory",)) or ops[-1:])[:1]
        if dest and (secrets.kind(dest[0], cmd.cwd) or len(ops) < 2):
            return []  # the copy keeps a secret-like name, so it stays protected
        kept = [a for a in kept if not dest or a is not dest[0]]
    return kept


def _decide_shell(command: str, config: Config, cwd: str | None, env: Mapping[str, str]) -> Decision:
    secrets = Secrets(config)
    listed = _credential_entries(CREDENTIAL_COMMANDS + config.extra_credential_commands)
    excepted = _credential_entries(config.allow_credential_commands)
    try:
        commands = analyse(command, cwd, env, config.home)
    except ShellParseError as exc:
        for w in crude_words(command):
            if secrets._lexical(literal(w), cwd):  # names only: no look at the file system for each word
                return _deny("unparsed", f"This command could not be analysed ({exc}) and it mentions a secret-like "
                             f"name ({show(w)}).")
        what = _credential_mention(command, listed)
        if what and not _credential_mention(command, excepted):
            return _deny("unparsed", f"This command could not be analysed ({exc}) and it has the words of a command "
                         f"that prints a stored credential (`{show(what)}`).")
        return ALLOW

    mentioned: str | None = None  # a secret-like name anywhere on the line, even where it is harmless
    blind: Command | None = None  # a command that could print a file and gets a name the guard cannot see
    for cmd in commands:
        if config.block_env_dump:
            what = _env_dump(cmd)
            if what:
                return _deny("env-dump", f"`{what}` prints the whole environment, which usually holds credentials.")
        what = _credential_command(cmd, listed)
        if what and not _credential_command(cmd, excepted):
            return _deny("credential-command", f"`{show(what)}` prints a stored credential.")
        for op, target in cmd.redirects:
            if op not in OUTPUT_REDIRECTS and op != "<<<":
                found = secrets.find(target, cmd.cwd)
                if found:
                    return _deny("secret-redirect", f"This command reads the secret-like file {found} through a "
                                 "redirection.")
                if target.opaque:
                    blind = blind or cmd
            mentioned = mentioned or secrets.find(target, cmd.cwd)
        checked = _checked_args(cmd, secrets, config.allow_commands)
        for word in checked:
            found = secrets.find(word, cmd.cwd)
            if found:
                return _deny("secret-file", f"`{show(cmd.name)}` would read or print the secret-like file {found}.")
            if word.opaque:
                blind = blind or cmd
        for code in inline_code(cmd):
            if cmd.name in PASS_COMMANDS or cmd.name in config.allow_commands:
                break
            if config.block_env_dump and _ENV_PRINT.search(code):
                return _deny("env-dump", f"The inline program given to `{show(cmd.name)}` prints the whole "
                             "environment, which usually holds credentials.")
            quoted_only = cmd.name in AWKS
            tokens = re.findall(r'"([^"]*)"', code) if quoted_only else _CODE_TOKEN.findall(code)
            for part in dict.fromkeys(p for token in tokens for p in (token.split() if quoted_only else [token])):
                if len(part) <= 4096 and secrets.kind(literal(part), cmd.cwd):
                    return _deny("secret-file", f"The inline program given to `{show(cmd.name)}` names the "
                                 f"secret-like file {show(part)}.")
        for word in cmd.argv:
            mentioned = mentioned or secrets.find(word, cmd.cwd)
    if blind is not None and not mentioned:  # here-documents and here-strings are looked at only when it matters
        words = dict.fromkeys(w for cmd in commands if cmd.stdin_text for w in crude_words(cmd.stdin_text))
        mentioned = next((show(w) for w in words if len(w) <= 4096 and secrets.kind(literal(w), cwd)), None)
    if mentioned and blind is not None:
        return _deny("secret-indirect", f"This command names the secret-like file {mentioned} and passes a value "
                     f"this guard cannot see to `{show(blind.name) or 'a redirection'}`, which could print it.")
    return ALLOW


def decide(tool_name: str, tool_input: dict, config: Config, *, cwd: str | None = None,
           env: Mapping[str, str] | None = None) -> Decision:
    """Allow or deny one tool call. Pure apart from looking at the file system (symbolic links, what a glob
    matches, whether a file exists); it never opens a file."""
    env = {} if env is None else env
    if cwd is not None:
        cwd = resolve(cwd, None, config.home)
    secrets = Secrets(config)
    if tool_name in SHELL_TOOLS or tool_name in config.extra_shell_tools:
        command = tool_input.get("command")
        if not isinstance(command, str):
            return _deny("unparsed", "The shell tool call has no command text.")
        return _decide_shell(command, config, cwd, env)
    paths = [tool_input[k] for k in PATH_FIELDS if isinstance(tool_input.get(k), str) and tool_input[k]]
    if tool_name in READ_TOOLS or tool_name in config.extra_read_tools:
        for path in paths:
            if secrets.kind(literal(path), cwd):
                return _deny("secret-file", f"{tool_name} would return the content of the secret-like file "
                             f"{show(path)}.")
    elif tool_name == "Write":
        for path in paths:
            full = resolve(path, cwd, config.home)
            if secrets.kind(literal(path), cwd) and full is not None and os.path.lexists(full):
                return _deny("secret-file", f"Write would replace the existing secret-like file {show(path)}, and "
                             "the result of the call may show what was in it.")
    elif tool_name == "Grep":
        for path in paths:
            if secrets.kind(literal(path), cwd):
                return _deny("secret-file", f"Grep would print lines of the secret-like path {show(path)}.")
        pattern = tool_input.get("glob")
        if isinstance(pattern, str) and pattern and secrets.kind(Word(pattern, "u" * len(pattern)), cwd):
            return _deny("secret-file", f"The Grep file filter {show(pattern)} selects secret-like files.")
    return ALLOW


def main(argv: list[str] | None = None, stdin=None, stderr=None, env: Mapping[str, str] | None = None) -> int:
    return hook_main("guard_secrets", load_config, decide, argv, stdin, stderr, env)


if __name__ == "__main__":
    sys.exit(main())
