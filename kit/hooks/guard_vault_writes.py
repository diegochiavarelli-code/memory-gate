#!/usr/bin/env python3
"""guard_vault_writes.py: keep a coding agent from changing the vault directly.

A PreToolUse-style guard for agentic coding tools that work on the machine where the vault lives. With Memory
Gate, assistants never write the vault: they propose, a person approves, one writer applies. An agent with a shell
on the same machine could simply skip all that; this guard stops the ordinary ways of doing so and tells the agent
to "propose through Memory Gate instead". It is one file, standard library only (Python 3.11+), and does not
import the memory_gate package.

    decide(tool_name, tool_input, config, *, cwd=None, env=None) -> Decision(allow, reason, rule)

is the pure core; `hook_main` is the thin adapter for the hook protocol of Claude Code. See README.md in this
folder for the configuration, for how to adapt the core to another tool, and for what this guard cannot stop.

What is denied when the target is inside a protected root (rule ids in brackets):
  [vault-file-tool]     Write, Edit, MultiEdit, NotebookEdit (and `extra_write_tools`)
  [vault-redirect]      `>`, `>>`, `>|`, `&>`, `<>` into the root, and the zsh spellings (`>!`, `>>|`, `&>!`, `>>&`)
  [vault-write-command] tee, cp/mv/install/ln/rsync/scp into the root, mv or rm of something in it (or of a folder
                        that contains it), rmdir, touch, truncate, mkdir, chmod/chown, shred, dd of=, sed -i,
                        perl -i, gawk -i inplace, patch, tar/unzip extracting into it, gzip and friends, curl -o,
                        wget, sort -o, `uniq IN OUT`, find -delete / -fprint / -exec with any of these, an output
                        option (-o, --output); and, aimed at a folder that contains the root: tar/unzip unpacked
                        there, a recursive cp, ditto, scp or rsync that brings an entry called like the folder on
                        the way to the root, rsync --delete of that folder's contents
  [vault-link]          ln, link, cp -l, cp -s making a link to the root or to something in it
  [vault-git]           git commands that are not read-only, run in the root (`git -C <root> commit`, `cd <root> &&
                        git checkout .`), or that rewrite a work tree that contains the root, `git clean` above it
  [vault-inline-code]   python -c, perl -e, ruby -e, node -e, awk programs that write and name a path in the root,
                        or take their file names from arguments one of which is in the root
  [vault-indirect]      a writing command whose target the guard cannot see (`rm "$F"`, `... | xargs rm`), on a
                        command line that refers to the root or runs inside it
  [unparsed]            a command the guard cannot parse that mentions the root

Reads are always allowed: cat, grep, ls, find, git log, cp or rsync out of the vault, tar -c of it, linters. The
one thing that is not a write and is denied all the same is a link to the vault: it is how a later write gets in.

This is a heuristic that stops mistakes and casual attempts. It is not a sandbox: the real boundary is the
permissions of the operating system plus Memory Gate.
"""

from __future__ import annotations

import fnmatch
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
WRITE_TOOLS = ("Write", "Edit", "MultiEdit", "NotebookEdit")
PATH_FIELDS = ("file_path", "notebook_path", "path")
ADVICE = ("Assistants do not change the vault directly: propose through Memory Gate instead (the `propose` tool); "
          "a person approves and the writer applies it.")


@dataclass(frozen=True)
class Config:
    protected_roots: tuple[str, ...]
    mode: str = "enforce"
    allow_write: tuple[str, ...] = ()
    extra_write_tools: tuple[str, ...] = ()
    extra_shell_tools: tuple[str, ...] = ()
    home: str = field(default_factory=lambda: os.path.expanduser("~"))

    @staticmethod
    def from_toml(data: dict | None, env: Mapping[str, str] | None = None, home: str | None = None) -> Config:
        """Build the configuration from the parsed guard.toml, or from MG_GUARD_VAULT_ROOTS when there is no file.

        Fail closed: with no protected root this guard would allow everything while looking installed, so a
        missing or invalid configuration is an error, and the adapter then blocks every call it is asked about."""
        home = os.path.expanduser("~") if home is None else home
        env = {} if env is None else env
        if data is None:
            roots = [r for r in env.get("MG_GUARD_VAULT_ROOTS", "").split(os.pathsep) if r]
            if not roots:
                raise ConfigError("no protected root is configured: create guard.toml next to this script (see "
                                  "guard.example.toml), pass --config PATH, or set MG_GUARD_CONFIG or "
                                  "MG_GUARD_VAULT_ROOTS")
            data = {"vault": {"protected_roots": roots}}
        check_keys(data, {"mode": str, "vault": dict, "secrets": dict}, "guard.toml")
        mode = data.get("mode", "enforce")
        if mode not in ("enforce", "warn"):
            raise ConfigError('mode must be "enforce" or "warn"')
        table = check_keys(data.get("vault", {}), {"protected_roots": list, "allow_write": list,
                                                   "extra_write_tools": list, "extra_shell_tools": list}, "[vault]")
        roots = []
        for raw in table.get("protected_roots", ()):
            path = resolve(raw, None, home)
            if path is None:
                raise ConfigError("[vault]: every protected root must be an absolute path or start with ~/")
            if path in ("/", home):
                raise ConfigError("[vault]: a protected root cannot be / or the home folder itself")
            roots.append(path)
        if not roots:
            raise ConfigError("[vault]: protected_roots is empty: name the vault folder")
        allow = []
        for raw in table.get("allow_write", ()):
            path = home + raw[1:] if raw.startswith("~/") else raw
            if not path.startswith("/"):
                raise ConfigError("[vault]: every allow_write pattern must be absolute or start with ~/")
            allow.append(path)
        return Config(protected_roots=tuple(roots), mode=mode, allow_write=tuple(allow),
                      extra_write_tools=tuple(table.get("extra_write_tools", ())),
                      extra_shell_tools=tuple(table.get("extra_shell_tools", ())), home=home)


def load_config(argv: list[str], env: Mapping[str, str]) -> Config:
    data, _ = load_config_file(argv, env, __file__)
    return Config.from_toml(data, env)


# ---------------------------------------------------------------------------------------------- protected roots


class Roots:
    """Decides whether a path is inside a protected root. Paths are compared in two forms each, as written and
    with symbolic links resolved, both NFC and case-folded (see `fold`)."""

    def __init__(self, config: Config) -> None:
        self.home = config.home
        self.follow_links = True  # off for the word-by-word scan of a command that could not be parsed
        self.links: list[tuple[str, str]] = []  # (link, what it points to) made earlier on the same command line
        self.roots = [(root, self._forms(root)) for root in config.protected_roots]
        self.allow = tuple(fold(p) for p in config.allow_write)
        self._memo: dict[tuple[str, bool], tuple[str, str, list[str]] | None] = {}

    def link(self, link: str, target: str) -> None:
        """Remember a symbolic link that an earlier command of the line makes: it is not on disk when the guard
        looks, so `realpath` cannot follow it for the commands that come after."""
        if len(self.links) < 64:
            self.links.append((fold(link).rstrip("/"), fold(target).rstrip("/")))
            self._memo.clear()

    def _forms(self, path: str) -> tuple[str, ...]:
        forms = [fold(path)]
        for link, target in self.links:
            if forms[0] == link or forms[0].startswith(link + "/"):
                forms.append(target + forms[0][len(link):])
        if self.follow_links:
            try:
                real = fold(os.path.realpath(path))
                if real not in forms:
                    forms.append(real)
            except (OSError, ValueError):
                pass
        return tuple(forms)

    def relation(self, path: str) -> tuple[str, str, list[str]] | None:
        """("inside", root, []) when the path is the root or below it; ("ancestor", root, the folders between the
        path and the root) when the root is below the path; None otherwise."""
        key = (path, self.follow_links)
        if key not in self._memo:
            self._memo[key] = self._relation(path)
        return self._memo[key]

    def _relation(self, path: str) -> tuple[str, str, list[str]] | None:
        forms = self._forms(path)
        for shown, root_forms in self.roots:
            for f in forms:
                for r in root_forms:
                    if f == r or f.startswith(r + "/"):
                        if any(fnmatch.fnmatchcase(x, pattern) for x in forms for pattern in self.allow):
                            return None
                        return "inside", shown, []
        for shown, root_forms in self.roots:
            for f in forms:
                for r in root_forms:
                    if r.startswith(f.rstrip("/") + "/"):
                        return "ancestor", shown, r[len(f.rstrip("/")) + 1:].split("/")
        return None

    def towards(self, path: str) -> frozenset[str]:
        """For a folder that contains protected roots: the names (in comparison form) of its own entries that lead
        to one. Whatever is copied over one of those entries is copied over the vault or a folder around it."""
        bases = [f.rstrip("/") + "/" for f in self._forms(path)]
        return frozenset(r[len(b):].split("/")[0] for _, forms in self.roots for r in forms for b in bases
                         if r.startswith(b))

    def target(self, word: Word, cwd: str | None) -> tuple[str, str, str] | None:
        """Where a word points: ("inside" | "ancestor" | "unknown", root, the word as it can be shown), or None
        when it is certainly outside every root."""
        text = word.text
        if text in ("", "-"):
            return None
        shown = show(text)
        if word.opaque:
            return "unknown", "", shown
        first = next((i for i, (c, m) in enumerate(zip(text, word.mask, strict=False))
                      if c == DYN or (m == "u" and c in "*?[")), None)
        if first is None:
            path = resolve(text, cwd, self.home)
            if path is None:
                return "unknown", "", shown
            rel = self.relation(path)
            return (rel[0], rel[1], shown) if rel else None
        # A glob, or a path with a part the guard cannot know: decide from the folder part that is certain.
        cut = text.rfind("/", 0, first) + 1
        if cut == 0 and text[0] == DYN:
            return "unknown", "", shown
        base = resolve(text[:cut] or ".", cwd, self.home)
        if base is None:
            return "unknown", "", shown
        rel = self.relation(base)
        if rel is None or rel[0] == "inside":
            return (rel[0], rel[1], shown) if rel else None
        comps = [c for c in word.cut(cut).components() if c.text]
        between = rel[2]
        for comp, name in zip(comps, between, strict=False):
            if comp.dynamic:
                return "inside", rel[1], shown
            if len(comp.text) > MAX_NAME or overlap(comp.tokens(), literal(name).tokens()) < 0:
                return None
        return ("inside" if len(comps) >= len(between) else "ancestor"), rel[1], shown

    def mentioned(self, command: str, cwd: str | None) -> bool:
        """True when the raw command text names a root (as written, resolved, or relative to ~), or the hook's
        working directory is inside one."""
        if cwd is not None and (rel := self.relation(cwd)) and rel[0] == "inside":
            return True
        text = fold(command)
        for shown, forms in self.roots:
            names = list(forms)
            if shown.startswith(self.home + "/"):
                names.append(fold("~" + shown[len(self.home):]))
                names.append(fold("$HOME" + shown[len(self.home):]))
            if any(n in text for n in names):
                return True
        return False


# ------------------------------------------------------------------------------------------------------ writers

# Commands whose operands are all files they change: name -> (short options with a value, long ones, recursive
# flags). A recursive one also counts when it is aimed at a folder that contains the root.
_OPERAND_WRITERS: dict[str, tuple[str, tuple[str, ...], str]] = {
    "tee": ("", (), ""), "sponge": ("", (), ""), "unlink": ("", (), ""), "rmdir": ("", (), ""),
    "rm": ("", (), "rR"), "grm": ("", (), "rR"), "srm": ("", (), "rR"), "trash": ("", (), "*"),
    "rmtrash": ("", (), "*"), "shred": ("ns", ("--iterations", "--size"), ""),
    "touch": ("tdr", ("--date", "--reference", "--time"), ""), "truncate": ("sr", ("--size", "--reference"), ""),
    "mkdir": ("m", ("--mode",), ""), "mkfifo": ("m", ("--mode",), ""), "ed": ("p", (), ""), "ex": ("c", (), ""),
    "mv": ("tS", ("--target-directory", "--suffix"), "*"), "gmv": ("tS", ("--target-directory", "--suffix"), "*"),
    "mktemp": ("p", ("--tmpdir", "--suffix"), ""),  # the template operand; -p DIR is added in write_targets
}
_DEST_WRITERS = {"cp": "tS", "gcp": "tS", "install": "mogtSB", "ln": "tS", "gln": "tS", "link": "", "ditto": ""}
_MODE_WRITERS = frozenset(("chmod", "chown", "chgrp", "chflags"))
_COMPRESSORS = frozenset(("gzip", "gunzip", "bzip2", "bunzip2", "xz", "unxz", "zstd", "unzstd", "lz4", "lzma",
                          "compress", "uncompress", "pigz"))
_EDITORS = frozenset(("vi", "vim", "nvim"))
# Commands whose second operand is the file they write (`uniq IN OUT`): name -> short options with a value.
_SECOND_OPERAND_WRITERS = {"uniq": "fsw", "guniq": "fsw", "xxd": "cglnosR"}
# Commands for which -o is not an output file.
_NOT_OUTPUT = frozenset((
    "grep", "egrep", "fgrep", "rg", "ag", "ack", "ssh", "sftp", "scp", "ps", "mount", "umount", "lsof", "ls",
    "kubectl", "docker", "podman", "stat", "date", "od", "getopt", "sysctl", "netstat", "nc", "ping", "dig",
    "journalctl", "git", "find", "cut", "set", "bash", "sh", "zsh", "uniq", "tr", "wc", "head", "tail", "cat",
))
_OUTPUT_LONG = ("--output", "--out", "--outfile", "--output-file", "--output-dir", "--out-dir", "--outdir",
                "--log-file", "--logfile")
_PATH_LIKE = re.compile(r"/|^[~.]|\.[A-Za-z0-9]{1,8}$")
_GIT_READ = frozenset((
    "status", "log", "diff", "show", "blame", "annotate", "grep", "ls-files", "ls-tree", "ls-remote", "cat-file",
    "rev-parse", "rev-list", "describe", "shortlog", "count-objects", "fsck", "check-ignore", "check-attr", "var",
    "version", "help", "whatchanged", "name-rev", "merge-base", "for-each-ref", "show-ref", "show-branch",
    "diff-tree", "diff-index", "diff-files", "range-diff", "cherry", "verify-commit", "verify-tag", "archive",
))
# Read-only when used with one of these first words (or, with None, without any operand).
_GIT_READ_FORMS: dict[str, tuple[str | None, ...]] = {
    "stash": ("list", "show"), "worktree": ("list",), "notes": (None, "list", "show"), "reflog": (None, "show"),
    "submodule": (None, "status", "summary"), "bisect": ("log", "view", "visualize"),
    "remote": (None, "show", "get-url"), "lfs": ("ls-files", "status", "env", "version"),
    "sparse-checkout": ("list",), "config": ("get", "list"),
}
_GIT_REWRITES_TREE = frozenset((
    "checkout", "switch", "restore", "reset", "clean", "stash", "pull", "merge", "rebase", "revert", "cherry-pick",
    "am", "apply", "rm", "mv", "submodule", "worktree", "sparse-checkout", "lfs", "bisect", "read-tree",
    "checkout-index", "filter-branch", "filter-repo", "format-patch", "init", "clone",
))
_WRITE_WORDS = re.compile(
    r"\b(?:write\w*|append\w*|unlink\w*|remove\w*|rmdir\w*|rmtree|rm\w*Sync|rename\w*|os\.replace|makedirs|mkdir\w*"
    r"|truncate\w*|touch|symlink\w*|chmod\w*|chown\w*|copy\w*|move|shutil|subprocess|child_process|system|popen"
    r"|exec\w*|spawn\w*|FileUtils|createWriteStream|delete|syswrite|do\s+shell\s+script|set\s+contents)\b"
    r"""|open\s*\(.*?,\s*(?:mode\s*=\s*)?['"](?=[rbt]*[wax+])[rwaxbt+]{1,4}['"]"""
)
_WRITE_ARROW = re.compile(r"""open\s*\(?[^;]*['"]\s*\+?>|(?:print|printf)\b[^;}\n]*>|\|\s*["']|system\s*\(""")
_ARROW_LANGUAGES = frozenset(("perl", "ruby", "php", "lua")) | AWKS
_CODE_STRING = re.compile(r"""['"]([^'"\n]{1,400})['"]|(?<![\w.])(~?/[^\s'"`()<>|;,]+)""")
# Where an inline program finds the file names it was started with (python, node, php, ruby, awk, lua, deno ...).
_ARGUMENT_NAMES = re.compile(r"(?i:argv|argparse|optparse|getopt|fileinput)|\bARGF\b|\bFILENAME\b|\$\*|\barg\s*\["
                             r"|Deno\.args")
# perl: a bare `shift` takes the next argument, and `$^I` turns on editing in place of the files it was given.
_PERL_ARGUMENTS = re.compile(r"\bshift\b(?!\s*[(@$])|\$\^I")
_LINKERS = frozenset(("ln", "gln", "link"))


@dataclass
class Merge:
    """A recursive copy or sync of `sources` into the folder `dest`."""

    dest: Word
    sources: list[Word]
    deletes: bool = False  # what the folder has and the sources lack is removed (rsync --delete)
    contents: bool = False  # every source stands for what it holds, not for itself (ditto, cp -T)
    remote: bool = False  # `host:path` is on another machine (rsync, scp)


@dataclass
class Targets:
    words: list[tuple[Word, bool]] = field(default_factory=list)  # (target, it stands for a whole tree)
    cwd: bool = False  # the command writes into its working directory
    cwd_tree: bool = False  # ... and anywhere below it: an archive is unpacked there
    merges: list[Merge] = field(default_factory=list)
    what: str = ""

    def add(self, words: list[Word], tree: bool = False) -> None:
        self.words.extend((w, tree) for w in words)


def _sed_in_place(args: list[Word]) -> bool:
    return any(t == "--in-place" or t.startswith("--in-place=") or
               (t.startswith("-") and not t.startswith("--") and "i" in t[1:].split("e")[0].split("f")[0])
               for t in (a.text for a in args))


def _perl_in_place(args: list[Word]) -> bool:
    for a in args:
        t = a.text
        if t.startswith("-") and not t.startswith("--"):
            flags = re.split(r"[MmIeEFdDCx]", t[1:], maxsplit=1)[0]  # letters before the first one with a value
            if "i" in flags:
                return True
    return False


def write_targets(cmd: Command) -> Targets:
    """The files a command would create, change or remove, as far as its name and options tell."""
    name, args, out = cmd.name, cmd.args, Targets(what=cmd.name)
    texts = [a.text for a in args]
    if name in _OPERAND_WRITERS:
        short, long, recursive = _OPERAND_WRITERS[name]
        tree = recursive == "*" or (bool(recursive) and has_flag(args, recursive, ("--recursive",)))
        out.add(operands(args, short, long), tree)
        if name in ("mv", "gmv"):
            out.add(option_values(args, "t", ("--target-directory",)), tree)
        if name == "mktemp":  # `mktemp -p DIR` and `--tmpdir=DIR` create the file inside DIR
            out.add(option_values(args, "p", ("--tmpdir",)))
    elif name in _DEST_WRITERS:
        ops = operands(args, _DEST_WRITERS[name], ("--target-directory", "--suffix", "--mode", "--owner", "--group"))
        chosen = option_values(args, "t", ("--target-directory",))
        if chosen:
            out.add(chosen)
        elif len(ops) >= 2:
            out.add(ops[-1:])
        elif ops and name in ("ln", "gln"):
            out.cwd = True  # `ln -s target` makes the link in the working directory
        dest = chosen[:1] or (ops[-1:] if len(ops) >= 2 else [])
        recursive = name in ("cp", "gcp") and has_flag(args, "Rra", ("--recursive", "--archive"))
        if dest and (recursive or name == "ditto"):  # ditto and `cp -T` copy what the source holds, not the source
            out.merges.append(Merge(dest[0], ops if chosen else ops[:-1], contents=name == "ditto" or has_flag(
                args, "T", ("--no-target-directory",))))
    elif name in ("rsync", "scp"):
        ops = operands(args, "e" if name == "rsync" else "FiloPScJ", ("--rsh", "--exclude", "--include", "--filter",
                                                                      "--files-from", "--exclude-from", "--log-file"))
        out.add(ops if "--remove-source-files" in texts else ops[-1:] if len(ops) >= 2 else [])
        out.words = [(w, t) for w, t in out.words if ":" not in w.text.split("/")[0]]
        out.add(option_values(args, "", ("--log-file", "--backup-dir", "--partial-dir", "--temp-dir")))
        if len(ops) >= 2 and ":" not in ops[-1].text.split("/")[0] and (name == "rsync" or has_flag(args, "r")):
            # With --relative the whole path of a source is rebuilt in the folder, not only its last name, and
            # --files-from takes the names from a file: what lands where is then unknown to the guard.
            rebuilt = name == "rsync" and has_flag(args, "R", ("--relative", "--files-from"))
            out.merges.append(Merge(ops[-1], [Word(DYN, "u")] if rebuilt else ops[:-1], remote=True, deletes=(
                name == "rsync" and any(t.startswith("--del") for t in texts))))
    elif name in _SECOND_OPERAND_WRITERS:
        ops = [o for o in operands(args, _SECOND_OPERAND_WRITERS[name], ("--skip-fields", "--skip-chars",
                                                                         "--check-chars"))
               if not re.fullmatch(r"\+\d+", o.text)]  # `uniq +3` is the old spelling of -s 3
        out.add(ops[1:2])
    elif name in ("split", "gsplit", "csplit", "gcsplit"):
        # `split IN PREFIX` writes PREFIXaa, PREFIXab ...; csplit takes the prefix from -f. Without one the pieces
        # land in the working directory (xaa, xx00 ...).
        if name.endswith("csplit"):
            prefix = option_values(args, "f", ("--prefix",))
        else:
            prefix = operands(args, "ablnCtp", ("--suffix-length", "--bytes", "--lines", "--number", "--line-bytes",
                                                "--separator", "--additional-suffix"))[1:2]
        if prefix:
            out.add(prefix)
        else:
            out.cwd = True
    elif name in _MODE_WRITERS:
        ops = operands(args, "", ("--reference", "--from"))
        mode_as_option = any(re.fullmatch(r"-[rwxXstugo]+", t) for t in texts)
        out.add(ops if mode_as_option else ops[1:], any(re.fullmatch(r"-[A-Za-z]*R[A-Za-z]*", t) for t in texts)
                or "--recursive" in texts)
    elif name == "dd":
        out.add([a.cut(3) for a in args if a.text.startswith("of=")])
    elif name in ("sed", "gsed"):
        ops = [o for o in operands(args, "efl", ("--expression", "--file", "--line-length")) if o.text]
        scripted = has_flag(args, "ef", ("--expression", "--file"))
        if _sed_in_place(args):
            out.add(ops if scripted else ops[1:])
        for script in option_values(args, "e", ("--expression",)) + ([] if scripted else ops[:1]):
            out.add([literal(m) for m in re.findall(r"(?:^|[;{}\s/])w\s+([^\s;}]+)", script.text)])
    elif name in ("perl", "ruby"):
        if _perl_in_place(args):
            out.add(operands(args, "eEMmIF", ()))
    elif name in AWKS:
        if any(t == "inplace" for t in texts) or "--in-place" in texts:
            out.add(operands(args, "fvFi", ("--file", "--assign", "--field-separator", "--include"))[
                0 if has_flag(args, "f", ("--file",)) else 1:])
    elif name in ("patch", "gpatch"):
        chosen = option_values(args, "do", ("--directory", "--output"))
        out.add(chosen + operands(args, "pidDoBbFrVzYg", ("--directory", "--output", "--input", "--strip"))[:1])
        out.cwd = not chosen
    elif name in ("tar", "gtar", "bsdtar"):
        old = texts[0] if texts and not texts[0].startswith("-") else ""
        letters = old + "".join(t[1:] for t in texts if t.startswith("-") and not t.startswith("--"))
        into = option_values(args, "C", ("--directory",))
        if "x" in letters or "--extract" in texts or "--get" in texts:
            out.add(into, True)
            out.cwd = out.cwd_tree = not into  # the archive decides which folders below it are written
        elif any(c in letters for c in "cru") or any(t in texts for t in ("--create", "--append", "--update")):
            out.add(option_values(args, "f", ("--file",)) or (args[1:2] if "f" in old else []))
    elif name == "unzip":
        if not has_flag(args, "lptZzv"):
            into = option_values(args, "d")
            out.add(into, True)
            out.cwd = out.cwd_tree = not into
    elif name in _COMPRESSORS:
        out.add(option_values(args, "o", ("--output",)))
        if not has_flag(args, "ctl", ("--stdout", "--to-stdout", "--test", "--list")):
            out.add(operands(args, "So", ("--suffix", "--output")))
    elif name == "zip":
        out.add(operands(args, "bnti", ())[:1])
    elif name == "curl":
        out.add(option_values(args, "oDc", ("--output", "--dump-header", "--cookie-jar", "--output-dir", "--trace",
                                            "--trace-ascii", "--stderr", "--libcurl", "--etag-save", "--hsts")))
        out.cwd = has_flag(args, "OJ", ("--remote-name", "--remote-name-all")) and "--output-dir" not in texts
    elif name == "wget":
        chosen = option_values(args, "OP", ("--output-document", "--directory-prefix"))
        out.add(chosen + option_values(args, "oa", ("--output-file", "--append-output")))
        out.cwd = not chosen and "--spider" not in texts
    elif name == "sort":
        out.add(option_values(args, "o", ("--output",)))
    elif name in ("rename", "prename"):
        out.add(operands(args, "e", ())[1:])
    elif name in _EDITORS:
        if any(t.startswith(("+", "-c", "-s", "-e", "-E", "-S")) for t in texts):
            out.add(operands(args, "cSsuUiwW", ()))
    elif name == "find":
        roots, _, _, actions = find_parts(args)
        for action, value in actions:
            if action == "-delete":
                out.add([Word(r.text.rstrip("/") + "/" + DYN, r.mask[:len(r.text.rstrip("/"))] + "qu") for r in roots]
                        + roots, True)
            elif value is not None:
                out.add([value])
    if name not in _NOT_OUTPUT and not out.words:
        out.add([v for v in option_values(args, "o", _OUTPUT_LONG) if _PATH_LIKE.search(v.text)])
    return out


def _git_reads(sub: str, rest: list[Word]) -> bool:
    texts = [r.text for r in rest]
    plain = [t for t in texts if not t.startswith("-")]
    if sub in _GIT_READ:
        return True
    if sub == "config" and (plain[:1] not in (["get"], ["list"])):
        # `git config NAME` and `--get`, `--list` read; a second word, or an option that edits, writes.
        edits = any(t.startswith(("--unset", "--add", "--replace", "--edit", "-e", "--remove", "--rename"))
                    for t in texts)
        reads = any(t.startswith(("--get", "--list", "-l", "--show")) for t in texts)
        return not edits and (len(plain) == 1 or (reads and len(plain) <= 1))
    if sub in _GIT_READ_FORMS:
        return (plain[0] if plain else None) in _GIT_READ_FORMS[sub]
    if sub == "branch":
        return not plain and not any(re.match(r"-[dDmMcCuf]|--(delete|move|copy|edit|set-upstream|unset|force)", t)
                                     for t in texts) or "--list" in texts or "-l" in texts
    if sub == "tag":
        return not texts or any(t in ("-l", "--list") or t.startswith(("-n", "--contains", "--points-at", "--sort",
                                                                       "--merged", "--no-merged")) for t in texts)
    return False


def _git_toplevel(path: str) -> str | None:
    """The nearest folder at or above `path` that holds a .git entry (looked up on disk, nothing is opened)."""
    seen = 0
    while seen < 64:
        if os.path.lexists(os.path.join(path, ".git")):
            return path
        parent = os.path.dirname(path)
        if parent == path:
            return None
        path, seen = parent, seen + 1
    return None


class Guard:
    def __init__(self, config: Config) -> None:
        self.config = config
        self.roots = Roots(config)
        self.blind: str | None = None  # a writer whose target the guard could not see

    def deny(self, rule: str, what: str, root: str = "", contains: bool = False) -> Decision:
        where = "" if not root else (f" That folder contains the protected vault {show(root)}." if contains else
                                     f" That is inside the protected vault {show(root)}.")
        return Decision(False, f"{what}{where} {ADVICE}", rule)

    def check(self, word: Word, cwd: str | None, tree: bool, rule: str, what: str) -> Decision | None:
        found = self.roots.target(word, cwd)
        if found is None:
            return None
        kind, root, shown = found
        if kind == "inside" or (kind == "ancestor" and tree):
            shown = "its working directory" if word.text == "." else shown
            return self.deny(rule, f"{what} would change {shown}.", root, kind == "ancestor")
        if kind == "unknown":
            self.blind = self.blind or what
        return None

    def git(self, cmd: Command) -> Decision | None:
        dirs, sub, rest = git_parts(cmd.args)
        if sub is None or _git_reads(sub, rest):
            out = [v for v in option_values(rest, "o", ("--output",)) if _PATH_LIKE.search(v.text)]
            return next((d for v in out if (d := self.check(v, cmd.cwd, False, "vault-write-command", "`git`"))), None)
        where = cmd.cwd
        places: list[str | None] = []
        for option, word in dirs:
            if word.dynamic or word.glob:
                where = None
            elif option == "-C":
                where = resolve(word.text, where, self.config.home)
            else:
                places.append(resolve(word.text, where, self.config.home))
        places.append(where)
        for word in cmd.git_dirs:  # GIT_DIR=... or GIT_WORK_TREE=... set earlier on the line
            places.append(None if word.dynamic or word.glob else resolve(word.text, where, self.config.home))
        what = f"`git {show(sub)}`"
        for place in places:
            if place is None:
                self.blind = self.blind or what
                continue
            rel = self.roots.relation(place)
            if rel and rel[0] == "inside":
                return self.deny("vault-git", f"{what} is not a read-only git command and would run in {show(place)}.",
                                 rel[1])
            if sub in _GIT_REWRITES_TREE:  # run anywhere in a repository whose work tree contains the vault
                top = _git_toplevel(place)
                top_rel = self.roots.relation(top) if top else None
                if top_rel and top_rel[0] == "ancestor" and not os.path.lexists(os.path.join(top_rel[1], ".git")):
                    return self.deny("vault-git", f"{what} rewrites the work tree at {show(top)}, which contains "
                                     "the vault.", top_rel[1])
            if sub == "clean" and rel and rel[0] == "ancestor" and self.clean_reaches(rest, place, rel[1]):
                return self.deny("vault-git", f"{what} removes what git does not track below {show(place)}.",
                                 rel[1], True)
        if sub in _GIT_REWRITES_TREE:
            for word in operands(rest):
                denied = self.check(word, where, False, "vault-git", what)
                if denied:
                    return denied
        return None

    def clean_reaches(self, rest: list[Word], place: str, root: str) -> bool:
        """`git clean` run in `place`, a folder that contains the vault `root`: would it remove files of the vault?
        Not when it only lists (-n), or names paths that all lie elsewhere, or when the vault is a repository of its
        own, which git leaves alone unless the force is given twice."""
        texts = [w.text for w in rest]
        if has_flag(rest, "n", ("--dry-run",)):
            return False
        paths = operands(rest, "e", ("--exclude",))
        if paths and not any(self.roots.target(p, place) for p in paths):
            return False
        force = texts.count("--force") + sum(t.count("f") for t in texts if t.startswith("-") and t[1:2] != "-")
        return force >= 2 or not os.path.lexists(os.path.join(root, ".git"))

    def code(self, cmd: Command) -> Decision | None:
        language = re.sub(r"[\d.]+$", "", cmd.name)
        codes = inline_code(cmd)
        for code in codes:
            if not (_WRITE_WORDS.search(code) or (language in _ARROW_LANGUAGES and _WRITE_ARROW.search(code))
                    or (language == "perl" and "$^I" in code)):
                continue
            for token in dict.fromkeys(m.group(1) or m.group(2) for m in _CODE_STRING.finditer(code)):
                if not _PATH_LIKE.search(token):
                    continue
                found = self.roots.target(literal(token), cmd.cwd)
                if found and found[0] == "inside":
                    return self.deny("vault-inline-code", f"The inline program given to `{show(cmd.name)}` writes "
                                     f"files and names {found[2]}.", found[1])
            if self.roots.mentioned(code, None):
                return self.deny("vault-inline-code", f"The inline program given to `{show(cmd.name)}` writes files "
                                 "and names the vault.")
            # The name is not in the program: it is one of the arguments (`python3 -c '... sys.argv[1] ...' FILE`).
            # A program that never looks at its arguments leaves them alone, and one that only reads is a read.
            # awk also takes names as variables: `awk -v out=FILE '{print > out}'`.
            by_name = _ARGUMENT_NAMES.search(code) or (language == "perl" and _PERL_ARGUMENTS.search(code))
            if by_name or language in AWKS:
                for word in cmd.args:
                    assigned = _ASSIGN.match(word.text) if language in AWKS else None
                    if assigned:  # most are not files (`-v OFS=,`, `n=3`): only what looks like a path counts
                        word = word.cut(assigned.end())
                        word = word if _PATH_LIKE.search(word.text) else literal("")
                    elif not by_name:
                        continue
                    elif word.text.startswith("-"):  # an option is not a file, the value after its `=` may be one
                        word = word.cut(word.text.index("=") + 1) if "=" in word.text else literal("")
                    found = None if word.text in codes else self.roots.target(word, cmd.cwd)
                    if found and found[0] == "inside":
                        return self.deny("vault-inline-code", f"The inline program given to `{show(cmd.name)}` "
                                         f"writes files, takes their names from its arguments and is given "
                                         f"{found[2]}.", found[1])
                    if found and found[0] == "unknown":
                        self.blind = self.blind or f"The inline program given to `{show(cmd.name)}`"
        return None

    def links(self, cmd: Command) -> Decision | None:
        """`ln`, `link` and `cp -l` / `cp -s` are denied when what the new link points to is the vault or something
        in it: the link would be a second way in. A hard link cannot be followed back by any later look at the
        path, and a symbolic one made and used on the same command line is not on disk yet when the guard looks.
        A symbolic link to a folder that contains the vault is allowed and remembered for the rest of the line."""
        name, args = cmd.name, cmd.args
        if name not in _LINKERS and not (name in ("cp", "gcp") and has_flag(args, "ls", ("--link", "--symbolic-link"))):
            return None  # a plain copy: its own files, nothing shared with the vault
        ops = operands(args, "tS", ("--target-directory", "--suffix"))
        places = option_values(args, "t", ("--target-directory",))
        targets = ops if places or len(ops) < 2 else ops[:-1]
        places = places or (ops[-1:] if len(ops) >= 2 else [literal(".")])
        symbolic = name != "link" and has_flag(args, "s", ("--symbolic", "--symbolic-link"))
        made = {p: place.text.endswith(("/", "/.")) or place.text in (".", "..") or os.path.isdir(p)
                for place in places if not place.dynamic and not place.glob
                and (p := resolve(place.text, cmd.cwd, self.config.home))}  # where a link is made: is it a folder?
        # The text of a symbolic link is read from the folder the link is in; that is the place itself when the
        # place is a folder, and the guard cannot always know, so every reading is tried.
        bases = [cmd.cwd, *made, *map(os.path.dirname, made)] if symbolic else [cmd.cwd]
        for target in targets:
            for base in bases if not target.text.startswith(("/", "~")) else bases[:1]:
                found = self.roots.target(target, base)
                if found and found[0] == "inside":
                    return self.deny("vault-link", f"`{show(name)}` would make a link to {found[2]}, a second way "
                                     "to the same files that this guard cannot follow.", found[1])
                if found and found[0] == "unknown":
                    self.blind = self.blind or f"`{show(name)}`"
                if found and found[0] == "ancestor" and not symbolic and name in ("cp", "gcp") \
                        and has_flag(args, "Rra", ("--recursive", "--archive")):
                    return self.deny("vault-link", f"`{show(name)}` would make a hard link to every file below "
                                     f"{found[2]}.", found[1], True)
                if found and found[0] == "ancestor" and symbolic and not target.dynamic and not target.glob:
                    points_to = resolve(target.text, base, self.config.home)
                    for place, folder in made.items():  # in a folder the link gets the name of what it points to
                        self.roots.link(os.path.join(place, os.path.basename(points_to)) if folder else place,
                                        points_to)
        return None

    def merge(self, merge: Merge, cwd: str | None, what: str) -> Decision | None:
        """A recursive copy or sync into a folder that contains the vault. Denied when a source lands on the entry
        of that folder that leads to the vault: the source has that name, or it stands for the contents of a folder
        that holds an entry of that name, as far as the guard can see. Denied as well when the copy removes what
        the source lacks. Anything else is written next to the vault, not into it."""
        found = self.roots.target(merge.dest, cwd)
        if not found or found[0] != "ancestor":
            return None  # inside: denied before, as a write target; anywhere else there is nothing to add
        path = None if merge.dest.dynamic or merge.dest.glob else resolve(merge.dest.text, cwd, self.config.home)
        names = self.roots.towards(path) if path else frozenset()
        for source in merge.sources:
            remote = merge.remote and ":" in source.text.split("/")[0]
            if remote:
                source = source.cut(source.text.index(":") + 1)
            whole = merge.contents or not source.text or source.text.endswith("/") \
                or source.text.rsplit("/", 1)[-1] in (".", "..")
            if merge.deletes and whole:
                return self.deny("vault-write-command", f"{what} would remove from {found[2]} what "
                                 f"{show(source.text) or 'the source'} does not have.", found[1], True)
            if not names or self.carries(source, cwd, names, whole, remote):
                return self.deny("vault-write-command", f"{what} would copy {show(source.text) or 'the source'} over "
                                 f"what is in {found[2]}.", found[1], True)
        return None

    def carries(self, source: Word, cwd: str | None, names: frozenset[str], whole: bool, remote: bool) -> bool:
        """True when copying `source` into a folder can create or replace an entry of it called like one of `names`:
        the source is called so itself, or it stands for the contents of a folder (`src/`, `src/.`, `src/*`) that
        has such an entry. The folder is listed on disk to rule that out; what cannot be listed counts as having it."""
        if source.opaque:
            return True
        last = source.components()[-1] if not whole else source
        folder = source
        if not whole:
            if not last.dynamic and not last.glob:
                return fold(last.text) in names
            if not any(overlap(last.tokens(), literal(n).tokens()) >= 0 for n in names):
                return False
            folder = source.cut(0, len(source.text) - len(last.text))  # `src/*`: what `src` holds
        path = None if remote or folder.dynamic or folder.glob else resolve(folder.text or ".", cwd, self.config.home)
        if path is None:
            return True
        try:
            with os.scandir(path) as entries:
                return any(k >= 50_000 or fold(entry.name) in names for k, entry in enumerate(entries))
        except (OSError, ValueError):
            return True

    def command(self, cmd: Command) -> Decision | None:
        for op, word in cmd.redirects:
            if op in OUTPUT_REDIRECTS and not (op == ">&" and re.fullmatch(r"\d+|-", word.text)):
                denied = self.check(word, cmd.cwd, False, "vault-redirect", f"The redirection `{op}`")
                if not denied and op.endswith("!"):  # for bash `>! file` is `> !`: a file called "!", written here
                    denied = self.check(literal("!"), cmd.cwd, False, "vault-redirect", f"The redirection `{op}`")
                if denied:
                    return denied
        if not cmd.argv:
            return None
        if cmd.name == "git":
            return self.git(cmd)
        denied = self.links(cmd)
        if denied:
            return denied
        targets = write_targets(cmd)
        what = f"`{show(cmd.name)}`"
        for word, tree in targets.words:
            denied = self.check(word, cmd.cwd, tree or cmd.tree, "vault-write-command", what)
            if denied:
                return denied
        if targets.cwd:
            denied = self.check(literal("."), cmd.cwd, targets.cwd_tree, "vault-write-command", what)
            if denied:
                return denied
        for merge in targets.merges:
            denied = self.merge(merge, cmd.cwd, what)
            if denied:
                return denied
        return self.code(cmd)

    def shell(self, command: str, cwd: str | None, env: Mapping[str, str]) -> Decision:
        try:
            commands = analyse(command, cwd, env, self.config.home)
        except ShellParseError as exc:
            words = [literal(w) for w in crude_words(command)]
            mentioned = self.roots.mentioned(command, cwd)
            self.roots.follow_links = False
            if mentioned or any(
                    (t := self.roots.target(w, cwd)) and t[0] == "inside" for w in words):
                return self.deny("unparsed", f"This command could not be analysed ({exc}) and it refers to the "
                                 "protected vault, so it is blocked whether or not it writes.")
            return ALLOW
        refers = self.roots.mentioned(command, cwd)
        for cmd in commands:
            denied = self.command(cmd)
            if denied:
                return denied
            if not refers:
                for word in [*cmd.argv, *(w for _, w in cmd.redirects)]:
                    found = None if word.dynamic or word.glob else self.roots.target(word, cmd.cwd)
                    if found and found[0] == "inside":
                        refers = True
        if self.blind and refers:
            return self.deny("vault-indirect", f"{self.blind} would write to a place this guard cannot see (a "
                             "variable or the output of another command), on a command line that refers to the "
                             "protected vault.")
        return ALLOW


def decide(tool_name: str, tool_input: dict, config: Config, *, cwd: str | None = None,
           env: Mapping[str, str] | None = None) -> Decision:
    """Allow or deny one tool call. Pure apart from looking at the file system (symbolic links, where a .git
    folder is, the names in a folder that is about to be copied next to the vault); it never opens a file."""
    env = {} if env is None else env
    if cwd is not None:
        cwd = resolve(cwd, None, config.home)
    guard = Guard(config)
    if tool_name in SHELL_TOOLS or tool_name in config.extra_shell_tools:
        command = tool_input.get("command")
        if not isinstance(command, str):
            return guard.deny("unparsed", "The shell tool call has no command text.")
        return guard.shell(command, cwd, env)
    if tool_name in WRITE_TOOLS or tool_name in config.extra_write_tools:
        for key in PATH_FIELDS:
            path = tool_input.get(key)
            if not isinstance(path, str) or not path:
                continue
            found = guard.roots.target(literal(path), cwd)
            if found and found[0] == "inside":
                return guard.deny("vault-file-tool", f"{tool_name} would change {found[2]}.", found[1])
            if found and found[0] == "unknown":
                return guard.deny("vault-file-tool", f"{tool_name} was given the relative path {found[2]} and no "
                                  "working directory, so this guard cannot tell whether it is in the vault.")
    return ALLOW


def main(argv: list[str] | None = None, stdin=None, stderr=None, env: Mapping[str, str] | None = None) -> int:
    return hook_main("guard_vault_writes", load_config, decide, argv, stdin, stderr, env)


if __name__ == "__main__":
    sys.exit(main())
