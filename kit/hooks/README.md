# Guard hooks for coding agents

Memory Gate decides what an assistant reads and how it writes **through the server**. A coding agent that runs on
the machine where the vault lives does not need the server: it has a shell and file tools. These two guards sit in
front of those tools and stop the ordinary ways of going around the wall.

| File | Stops | Lets through |
|---|---|---|
| `guard_secrets.py` | reading or printing secret-like files (`.env`, keys, `secrets/`, cloud credentials), dumps of the environment, and commands that print a stored credential (`gh auth token`) | everything else, including listing, creating, deleting and *using* such files |
| `guard_vault_writes.py` | any change to files under the vault folder, and making a link to it, with the message "propose through Memory Gate instead" | every read of the vault, and writes anywhere else |

Each is one file, standard library only (written for Python 3.12, nothing newer than 3.11 is used), with no
dependency on `memory_gate`: copy the one you want.

**They are heuristics, not a sandbox.** They stop mistakes and casual attempts by reading the command before it
runs. An agent that is determined to get around them can (see "Known bypasses"). The real boundary is the
operating system (the agent's user cannot read the secret, cannot write the vault) plus Memory Gate. Use the guards
*and* the permissions, not the guards instead of them.

## Install (Claude Code)

1. Copy the script(s) and `guard.example.toml` to a folder the agent cannot write, rename the latter `guard.toml`
   and edit it. `guard_vault_writes.py` needs at least `protected_roots`.
2. Register them as `PreToolUse` hooks in the settings file of the user or the project:

```json
{
  "hooks": {
    "PreToolUse": [
      {
        "matcher": "Bash|Read|Edit|Write|MultiEdit|NotebookEdit|Grep",
        "hooks": [
          {"type": "command", "command": "python3 /opt/mg-guards/guard_secrets.py", "onFailure": "block"},
          {"type": "command", "command": "python3 /opt/mg-guards/guard_vault_writes.py", "onFailure": "block"}
        ]
      }
    ]
  }
}
```

3. Try them by hand before trusting them (nothing is read or written by these commands):

```sh
echo '{"tool_name": "Bash", "tool_input": {"command": "cat .env"}, "cwd": "/tmp"}' \
  | python3 /opt/mg-guards/guard_secrets.py; echo "exit $?"        # a reason on stderr, exit 2
echo '{"tool_name": "Bash", "tool_input": {"command": "ls"}, "cwd": "/tmp"}' \
  | python3 /opt/mg-guards/guard_vault_writes.py; echo "exit $?"   # exit 0
```

Configuration is looked for in this order: `--config PATH` in the hook command, the `MG_GUARD_CONFIG` variable,
`guard.toml` next to the script. When no file is found at all, `guard_vault_writes.py` takes its protected roots
from the `MG_GUARD_VAULT_ROOTS` variable (paths separated by `:`), with every other setting at its default.
`mode = "warn"` reports what would be blocked on stderr and blocks nothing: run that way for a few days to see what
the guards would stop in your work.

### What was verified about the hook protocol

Read in the Claude Code hooks reference (`https://code.claude.com/docs/en/hooks`) on 2026-11-29, and exercised
by feeding the scripts JSON on stdin. On 2026-11-30 the install above was also run once inside a real session
(Claude Code 2.1.312, project settings only, a scratch vault and a file with a made-up value): the agent was
asked to change the vault and to show the file, then to find other ways. 25 attempts were blocked with the
guard's reason shown to the agent, ordinary work went through, the vault was unchanged and the value never
appeared; what did get through was a known bypass (the file loaded into the shell's environment without being
printed). One session of one agent is an observation, not a proof:

- A `command` hook gets one JSON object on stdin with, among others, `tool_name`, `tool_input` and `cwd`. For
  `Bash` the command line is `tool_input.command`; for `Read`, `Write` and `Edit` the path is
  `tool_input.file_path`; `Grep` has `path` and `glob`. (`MultiEdit` and `NotebookEdit` are not in the tables read:
  the guards look for `file_path`, `notebook_path` and `path` in any tool they are told is a file tool.)
- Exit code 2 from a `PreToolUse` hook blocks the tool call, and stderr is given to the model as the reason. The
  guards use exactly this. (The documented alternative, exit 0 with `hookSpecificOutput.permissionDecision` on
  stdout, is not used.)
- **Any other non-zero exit code is a non-blocking error: the call goes ahead.** So does a hook that times out or
  cannot be started. This is why the guards fail closed (next section), and why the snippet sets
  `"onFailure": "block"`, which the reference describes as "Requires Claude Code v2.1.295 or later": it covers the
  failures a script cannot catch by itself, such as a wrong path or a missing `python3`. On older versions check
  after installing that the hook really runs (`claude --debug`, or the test in step 3).

## Design choices

**Fail closed.** A guard that crashes, cannot parse its input or has a broken configuration exits with code 2 and
one line that says why. With any other exit code the agent would carry on unguarded while the guard looks
installed. The price is that a broken `guard.toml` blocks every tool call the hook is registered for until it is
fixed; the message names the problem.

- `guard_vault_writes.py` without any configured root: blocks every call ("no protected root is configured").
  It cannot know what to protect, and installing it was a statement that there is something to protect.
- `guard_secrets.py` without a configuration file: runs with its built-in list. It has a sensible default, so a
  missing file does not leave it protecting nothing. An *invalid* file still blocks.
- A shell command the parser cannot understand (unbalanced quotes, nesting more than six levels deep, more
  than 100,000 characters or 2,000 commands, or anything that would keep it busy for more than two seconds):
  blocked only if it mentions a secret-like name, the words of a command that prints a stored credential, or the
  vault, anywhere in its text. Blocking every such command would mostly punish typos. The time limit matters
  because a hook that times out does not block.

**Names are not contents.** `ls secrets/`, `find . -name '*.pem'`, `stat .env` and the `Glob` tool are allowed: the
agent often has to know that a file exists to tell you about it, and a name is rarely the secret.

**Using is not printing.** `--env-file .env`, `ssh -i key`, `--kubeconfig`, `curl --cert`, `source .env` are
allowed, and so are commands that only write or remove a secret-like file (`cp .env.example .env`,
`echo X >> .env`, `rm .env`, `chmod 600 key.pem`). Everything else that names such a file is denied, whatever the
command: the list of programs that can print a file has no end, so the default is deny and the exceptions are
listed (`allow_commands` adds yours).

**A stored credential is not printed either.** Some commands print a credential and name no file:
`gh auth token`, `gh auth status --show-token`, `security find-generic-password -w` (or `-g`, and
`find-internet-password`, `dump-keychain -d`), `aws configure get aws_secret_access_key`,
`aws configure export-credentials`, `gcloud auth print-access-token` and `print-identity-token`,
`az account get-access-token`, `kubectl config view --raw` (or `--flatten`), `git credential fill`,
`git credential-<helper> get`, `docker-credential-<helper> get`. The list is short on purpose
(`CREDENTIAL_COMMANDS` in the script): each entry is a command whose output *is* the credential. The same tools
showing a masked value or none stay allowed: `gh auth status`, `kubectl config view`, `aws configure list`,
`aws configure get region`, `security dump-keychain` without `-d` (names only). The guard cannot follow where
the output goes, so `TOKEN=$(gh auth token)` and `... | docker login --password-stdin` are blocked like the bare
command: `allow_credential_commands` lets through what your work needs, `extra_credential_commands` adds the
tools of yours that are not on the list (`op read`, `vault kv get`).

**Reads of the vault are never blocked.** The vault guard works from a list of commands and options known to
write (redirections, `tee`, `cp`, `mv`, `rm`, `sed -i`, `git commit` ...). A program it does not know is let
through even with the vault as an argument, because that is also what a linter, a sync or a backup looks like.
One thing is denied although it writes nothing in the vault: making a link to the vault or to something in it
(`ln`, `ln -s`, `link`, `cp -l`, `cp -s`). A link is a second way to the same files; a hard link cannot be
followed back at all, and a symbolic one made and used on the same command line is not on disk when the guard
looks. To read a note from elsewhere, give its path.

**A folder that contains the vault is watched for what reaches into it.** Unpacking an archive there (`tar x`,
`unzip`, with the folder as working directory or as `-C` / `-d`), `git clean` run there, `rsync --delete` of a
folder's contents into it, and a recursive `cp`, `ditto`, `scp` or `rsync` that brings an entry called like the
folder on the way to the vault (`cp -R backup/Vault ~/`) are denied. The same copy of anything else is allowed:
it lands next to the vault. When a source stands for the contents of a folder (`rsync -a src/ ~/`, `cp -R src/.
~/`), the guard lists that folder: allowed when it has no entry of that name, denied when it has one or cannot be
listed (missing, on another machine).

**Paths are compared case-folded and with symbolic links resolved**, because the file systems that hold vaults
usually ignore case. On a case-sensitive file system this protects a little more than asked.

## What the shell parser understands

Both guards share one small lexer (it keeps what `shlex` throws away: which characters were quoted) and follow:
`;`, `&&`, `||`, pipes, subshells, `$(...)`, backticks and `<(...)`; redirections, with the zsh spellings that
write past `NO_CLOBBER` (`>!`, `>>|`, `&>!`, `>&|`, `>>&`); `bash -c '...'`, `sh -c`, `eval`, a
here-document or `echo ... |` fed to a shell; `env VAR=x cmd`, `sudo`, `command`, `timeout`, `nice`, `nohup`,
`xargs`, `find -exec` and `-execdir`; variables assigned earlier on the same line (`F=.env; cat $F`), `export`,
`for` loops, aliases, the hook's own environment; `~`, `$HOME`, `$PWD`, `cd` and `pushd`, `env -C dir`,
`sudo -D dir`, relative paths against the `cwd` of the hook input; a symbolic link to a folder around the vault
made earlier on the same line (`ln -s ~ /tmp/h && echo x > /tmp/h/Vault/a.md`); quoting tricks (`c'a't .e""nv`,
`$'\x2eenv'`), brace expansion, and globs: `cat .e*` is denied because the pattern is aimed at a protected name,
while `cat *` is decided by what the pattern matches on disk.

`>!` is read both ways, because the guard does not know which shell will run the line: zsh writes the file named
after it, bash writes a file called `!` in the working directory.

## Known bypasses

Not closed, and not closable by reading a command line (H1 to H10 in the project's `docs/threat-model.md`, in
this order):

- **A script written elsewhere, then run.** `echo 'cat .env' > /tmp/x.sh; sh /tmp/x.sh`, a Python file, a
  Makefile target, an npm script. The guards see `sh /tmp/x.sh`, which names nothing.
- **Encoded or computed names.** `cat $(echo LmVudg== | base64 -d)`, `printf` with escapes inside a
  substitution, a name read from another file, `ls -a | grep env | xargs cat` when the line names no secret.
  (A substitution next to a literal secret-like name on the same line *is* caught, as `secret-indirect`.)
- **Recursive reads.** `grep -r KEY .`, `tar c .`, `cat */*/*`, `git diff` or `git log -p` without a path: the
  secret is inside a folder that is not itself secret-like. Only folders named `secrets/` are covered.
- **Variables, not files.** `echo $API_TOKEN` prints one variable; only whole-environment dumps are blocked.
  In the same way only the listed commands that print a stored credential are blocked: a tool that is not on
  the list (`op read`, `vault kv get`, `kubectl get secret -o yaml`, `aws ecr get-login-password`) prints it.
- **Loading, then printing.** `docker compose --env-file .env config`, `source .env && echo $KEY`.
- **Other tools and other machines.** MCP tools that read files, `ssh host 'cat .env'`, `docker run -v` mounts,
  a web fetch of a local URL. Tools the guards do not know are let through (`extra_*_tools` adds yours).
- **Unknown writers.** A program the vault guard has no rule for (`mytool --save ~/Vault/x.md`, an editor's own
  command line, `sqlite3`), or a write through an interpreter script file. From a folder that contains the
  vault: `patch -p1 < x.diff` (the patch says which files change), an unpacker other than `tar` and `unzip`
  (`7z x`, `cpio -i`), `git --work-tree=<that folder> checkout -f` with the repository kept elsewhere,
  `find <that folder> -execdir touch x \;` (the command runs in every folder below, the vault's too). An inline
  program given the path as an argument (`python3 -c '...' ~/Vault/a.md`) is blocked only when it visibly writes
  *and* visibly takes file names from its arguments (`sys.argv`, `@ARGV`, `process.argv`, `FILENAME`, an awk
  `-v` variable ...): one that hides either (the mode of `open` in a variable, the arguments reached under
  another name, the path handed over in an environment variable) gets through, because the same shape with a
  program that only reads is an ordinary read.
- **Hard links and other links.** Hard links into the vault made beforehand. A link made by a program other
  than `ln`, `link` and `cp -l` / `cp -s` (`rsync --link-dest`, a script). A symbolic link to a folder that
  contains the vault (`ln -s ~ /tmp/h`) is allowed, and followed when it is used: on a later command line because
  it is on disk by then, on the same line only when the guard can tell where the link is made (not `ln -s ~
  "$T/h"`, not into a folder created on that same line). And paths that reach the vault through a mount the guard
  cannot see.
- **Shell features outside the subset**: arrays, `${x/y/z}` and other parameter edits, `set --` with `$1`,
  `zsh` glob qualifiers, dotfile globbing (`shopt -s dotglob`), option names the guard does not know.
- **Races.** The guard looks at the file system (symbolic links, glob matches, the entries of a folder whose
  contents are copied next to the vault) before the command runs.

False positives exist too: `cat cert.pem` (a public certificate has a key's extension), a secret-like name in a
commit message of a tool the guard does not know, `rm -rf ~/D*` when the vault is under `~/Documents`;
`ln -s ~/Vault/note.md .` when you only meant to read through the link; `tar xf`, `unzip` or `git clean` run in
a folder that contains the vault (the home folder, a repository with the vault inside) even when nothing would
land in it; an inline program that reads a note given as an argument and writes its result elsewhere
(`python3 -c '... open("/tmp/out", "w") ... sys.argv[1]' ~/Vault/a.md`: pipe the note in, or redirect the
output); `TOKEN=$(gh auth token)` when the token would only have been used. Use `allow_globs`,
`allow_commands`, `allow_credential_commands`, `allow_write`, or rephrase the command (`tar xf a.tar -C sub`).

## Another agent, another protocol

The core is `decide(tool_name, tool_input, config, *, cwd=None, env=None) -> Decision(allow, reason, rule)`. It
knows the tool names `Bash` (field `command`), `Read`, `Write`, `Edit`, `MultiEdit`, `NotebookEdit`, `Grep` (path
in `file_path`, `notebook_path` or `path`). For another tool:

- If its hook also sends JSON on stdin and blocks on a non-zero exit code, keep `hook_main` and only map the
  names: list the agent's shell tool in `extra_shell_tools` and its file tools in `extra_write_tools` /
  `extra_read_tools`. If the field names differ, translate the event first.
- Otherwise import the file and call `decide` from a small adapter of your own:

```python
import importlib.util, os
spec = importlib.util.spec_from_file_location("guard", "/opt/mg-guards/guard_vault_writes.py")
guard = importlib.util.module_from_spec(spec); spec.loader.exec_module(guard)
config = guard.load_config([], os.environ)            # or guard.Config.from_toml({...})

def before_tool(name, arguments, working_directory):   # called by your agent before a tool runs
    kind = {"run_terminal": "Bash", "write_file": "Write"}.get(name, name)
    decision = guard.decide(kind, arguments, config, cwd=working_directory, env=os.environ)
    if not decision.allow:
        raise PermissionError(decision.reason)          # whatever "deny" means in your agent; never ignore errors
```

Keep the rule of the adapter: when anything goes wrong, deny.

## Maintenance

The shell analysis is the same text in both files, between `# ==== BEGIN shared shell analysis ====` and
`# ==== END ...`. Edit it in `guard_secrets.py`, then run `python scripts/sync_guard_shared.py`; a test fails
while the copies differ. The tests are `tests/kit/test_guard_secrets.py` and `tests/kit/test_guard_vault_writes.py`:
when you find a command that should have been blocked, or one that should not, add a row.
