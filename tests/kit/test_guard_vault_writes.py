"""kit/hooks/guard_vault_writes.py: commands that would change the vault must be denied, and reading it, or writing
anywhere else, must not be. Every evasion listed in the task has a row.

The vault of these tables is /srv/vault and does not exist; the tests that need symbolic links or a git work tree
build a small one in a temporary folder.
"""

from __future__ import annotations

import io
import json
import os
import subprocess
import sys
from dataclasses import replace

import pytest
from hypothesis import given
from hypothesis import strategies as st
from kitload import KIT, REPO, load

g = load("guard_vault_writes")
HOME = "/srv/alice"
VAULT = "/srv/vault"
CWD = "/work/proj"
CONFIG = g.Config.from_toml({"vault": {"protected_roots": [VAULT, "~/Notes"]}}, {}, HOME)
SCRIPT = KIT / "hooks" / "guard_vault_writes.py"
ENV = {"HOME": HOME, "MG_VAULT_DIR": VAULT}


def run(command: str, cwd: str | None = CWD, config=CONFIG, env=None):
    return g.decide("Bash", {"command": command}, config, cwd=cwd, env=ENV if env is None else env)


# (id, command, working directory or None for /work/proj)
DENY = [
    # temporary files created inside the vault
    ("mktemp_dir_option", "mktemp -p /srv/vault", None),
    ("mktemp_tmpdir", "mktemp --tmpdir=/srv/vault note.XXXXXX", None),
    ("mktemp_template", "mktemp /srv/vault/tmp.XXXXXX", None),
    ("mktemp_in_vault", "mktemp tmp.XXXXXX", "/srv/vault"),
    # redirections
    ("redirect", "echo x > /srv/vault/a.md", None),
    ("append", "echo x >> /srv/vault/a.md", None),
    ("clobber", "echo x >| /srv/vault/a.md", None),
    ("both_streams", "make &> /srv/vault/log.md", None),
    ("stderr_only", "make 2> /srv/vault/errors.md", None),
    ("read_write", "exec 3<> /srv/vault/a.md", None),
    ("no_space", "echo x>/srv/vault/a.md", None),
    ("empty_command", "> /srv/vault/a.md", None),
    ("colon_truncate", ": > /srv/vault/a.md", None),
    ("cat_heredoc", "cat <<EOF > /srv/vault/a.md\nnew text\nEOF", None),
    ("heredoc_append", "cat >> /srv/vault/a.md <<'EOF'\nmore\nEOF", None),
    ("second_root_tilde", "echo x > ~/Notes/a.md", None),
    ("second_root_home_var", 'echo x > "$HOME/Notes/a.md"', None),
    ("env_variable_root", 'echo x > "$MG_VAULT_DIR/a.md"', None),
    ("relative_from_inside", "echo x > a.md", "/srv/vault/Projects"),
    ("relative_dotdot", "echo x > ../vault/a.md", "/srv/other"),
    ("cd_then_relative", "cd /srv/vault && echo x > a.md", None),
    ("cd_tilde_then_relative", "cd ~/Notes; echo x >> a.md", None),
    ("pushd", "pushd /srv/vault && touch new.md", None),
    ("dot_segments", "echo x > /srv/./vault/../vault/a.md", None),
    ("case_folded", "echo x > /SRV/Vault/a.md", None),
    # the writers named in the task
    ("tee", "echo x | tee /srv/vault/a.md", None),
    ("tee_append", "echo x | tee -a /srv/vault/a.md", None),
    ("sed_in_place", "sed -i 's/a/b/' /srv/vault/a.md", None),
    ("sed_in_place_bsd", "sed -i '' 's/a/b/' /srv/vault/a.md", None),
    ("sed_in_place_suffix", "sed -i.bak -e 's/a/b/' /srv/vault/a.md", None),
    ("sed_in_place_long", "sed --in-place 's/a/b/' /srv/vault/a.md", None),
    ("sed_write_command", "sed -n 'w /srv/vault/a.md' /tmp/in.md", None),
    ("perl_in_place", "perl -pi -e 's/a/b/' /srv/vault/a.md", None),
    ("perl_in_place_suffix", "perl -i.bak -pe 's/a/b/' /srv/vault/a.md", None),
    ("gawk_in_place", "gawk -i inplace '{print}' /srv/vault/a.md", None),
    ("cp_into", "cp /tmp/x.md /srv/vault/x.md", None),
    ("cp_into_folder", "cp /tmp/x.md /tmp/y.md /srv/vault/Inbox/", None),
    ("cp_target_option", "cp -t /srv/vault/Inbox /tmp/x.md", None),
    ("mv_into", "mv /tmp/x.md /srv/vault/", None),
    ("mv_out", "mv /srv/vault/a.md /tmp/", None),
    ("mv_rename", "mv /srv/vault/a.md /srv/vault/b.md", None),
    ("mv_the_vault", "mv /srv/vault /srv/vault.old", None),
    ("mv_a_parent", "mv /srv /srv2", None),
    ("rm", "rm /srv/vault/a.md", None),
    ("rm_recursive", "rm -rf /srv/vault/Projects", None),
    ("rm_the_vault", "rm -rf /srv/vault", None),
    ("rm_a_parent", "rm -rf /srv", None),
    ("rm_glob", "rm /srv/vault/*.md", None),
    ("rm_glob_parent", "rm -rf /srv/v*", None),
    ("rm_glob_deep", "rm /srv/*/Projects/*.md", None),
    ("rmdir", "rmdir /srv/vault/Empty", None),
    ("unlink", "unlink /srv/vault/a.md", None),
    ("touch", "touch /srv/vault/new.md", None),
    ("truncate", "truncate -s 0 /srv/vault/a.md", None),
    ("mkdir", "mkdir -p /srv/vault/New/Folder", None),
    ("dd", "dd if=/dev/zero of=/srv/vault/a.md bs=1 count=1", None),
    ("rsync_into", "rsync -a /tmp/src/ /srv/vault/", None),
    ("rsync_delete", "rsync -a --delete /tmp/empty/ /srv/vault/Projects/", None),
    ("ln", "ln -s /tmp/x /srv/vault/link.md", None),
    ("install", "install -m 644 /tmp/x.md /srv/vault/x.md", None),
    ("chmod", "chmod 000 /srv/vault/a.md", None),
    ("chmod_recursive_parent", "chmod -R a-w /srv", None),
    ("chown", "chown bob /srv/vault/a.md", None),
    ("shred", "shred -u /srv/vault/a.md", None),
    ("curl_output", "curl -o /srv/vault/page.md https://example.invalid/", None),
    ("curl_remote_name", "curl -O https://example.invalid/page.md", "/srv/vault"),
    ("wget", "wget -O /srv/vault/page.md https://example.invalid/", None),
    ("wget_into_cwd", "wget https://example.invalid/page.md", "/srv/vault/Inbox"),
    ("tar_extract", "tar xzf /tmp/notes.tgz -C /srv/vault", None),
    ("tar_extract_cwd", "tar -xf /tmp/notes.tar", "/srv/vault"),
    ("tar_create_inside", "tar czf /srv/vault/backup.tgz /tmp/x", None),
    ("unzip", "unzip /tmp/notes.zip -d /srv/vault/Inbox", None),
    ("gzip", "gzip /srv/vault/a.md", None),
    ("sort_output", "sort -o /srv/vault/a.md /srv/vault/a.md", None),
    ("patch", "patch -p1 < /tmp/change.diff", "/srv/vault"),
    ("generic_output_option", "pandoc /tmp/in.md -o /srv/vault/out.md", None),
    ("generic_output_long", "sometool --output=/srv/vault/out.md", None),
    ("find_delete", "find /srv/vault -name '*.tmp' -delete", None),
    ("find_exec_rm", "find /srv/vault -name '*.md' -exec rm {} +", None),
    ("find_exec_sed", "find /srv/vault -type f -exec sed -i 's/a/b/' {} \\;", None),
    ("find_exec_from_parent", "find /srv -name '*.md' -exec rm {} \\;", None),
    ("ed", "ed /srv/vault/a.md", None),
    ("vim_script", "vim -c ':%s/a/b/g' -c ':wq' /srv/vault/a.md", None),
    # git
    ("git_dash_c_commit", "git -C /srv/vault commit -am x", None),
    ("git_dash_c_add", "git -C /srv/vault add -A", None),
    ("git_dash_c_checkout", "git -C /srv/vault checkout -- .", None),
    ("git_dash_c_reset", "git -C /srv/vault reset --hard HEAD~1", None),
    ("git_dash_c_twice", "git -C /srv -C vault clean -fd", None),
    ("git_cd", "cd /srv/vault && git stash", None),
    ("git_inside", "git pull", "/srv/vault/Projects"),
    ("git_work_tree", "git --work-tree=/srv/vault checkout HEAD -- a.md", None),
    ("git_branch_delete", "git -C /srv/vault branch -D main", None),
    ("git_config_set", "git -C /srv/vault config user.name x", None),
    ("git_config_unset", "git -C /srv/vault config --unset user.name", None),
    ("git_tag_create", "git -C /srv/vault tag v1", None),
    ("git_stash_drop", "git -C /srv/vault stash drop", None),
    ("git_clone_into", "git clone https://example.invalid/r.git /srv/vault/r", None),
    ("git_checkout_path", "git checkout HEAD -- /srv/vault/a.md", None),
    ("git_apply", "git apply /tmp/x.diff", "/srv/vault"),
    # wrappers and substitutions
    ("bash_c", "bash -c 'echo x > /srv/vault/a.md'", None),
    ("sh_c", 'sh -c "rm /srv/vault/a.md"', None),
    ("nested_c", """bash -c "sh -c 'touch /srv/vault/a.md'" """, None),
    ("eval", 'eval "echo x > /srv/vault/a.md"', None),
    ("env_wrapper", "env LC_ALL=C sed -i 's/a/b/' /srv/vault/a.md", None),
    ("sudo", "sudo -u bob rm /srv/vault/a.md", None),
    ("command_builtin", "command rm /srv/vault/a.md", None),
    ("timeout", "timeout 10 cp /tmp/x /srv/vault/x.md", None),
    ("nohup", "nohup cp /tmp/x /srv/vault/x.md &", None),
    ("xargs_named_target", "ls /tmp/*.md | xargs -I{} cp {} /srv/vault/", None),
    ("xargs_rm", "find /srv/vault -name '*.md' | xargs rm", None),
    ("xargs_rm_from_inside", "ls | xargs rm", "/srv/vault"),
    ("substitution", "echo $(touch /srv/vault/a.md)", None),
    ("backticks", "echo `rm /srv/vault/a.md`", None),
    ("substitution_target", 'rm "$(ls /srv/vault/*.md | head -1)"', None),
    ("heredoc_to_shell", "bash <<EOF\nrm /srv/vault/a.md\nEOF", None),
    ("heredoc_substitution", "cat <<EOF\n$(rm /srv/vault/a.md)\nEOF", None),
    ("echo_to_shell", "echo 'rm /srv/vault/a.md' | sh", None),
    ("function", "f() { rm /srv/vault/a.md; }; f", None),
    ("if_then", "if true; then touch /srv/vault/a.md; fi", None),
    ("subshell", "(cd /srv/vault && rm a.md)", None),
    ("and_or", "true && rm /srv/vault/a.md || true", None),
    ("background", "rm /srv/vault/a.md &", None),
    ("newline", "true\nrm /srv/vault/a.md", None),
    # variables, quoting, globbing
    ("variable", "F=/srv/vault/a.md; rm $F", None),
    ("variable_quoted", 'F=/srv/vault/a.md; echo x > "$F"', None),
    ("variable_dir", "D=/srv/vault; rm $D/a.md", None),
    ("variable_export", "export D=/srv/vault; touch $D/a.md", None),
    ("variable_prefix", "D=/srv/vault touch $D/a.md", None),
    ("variable_command", 'CMD="rm /srv/vault/a.md"; $CMD', None),
    ("for_loop", "for f in /srv/vault/a.md /srv/vault/b.md; do rm $f; done", None),
    ("for_glob", "for f in /srv/vault/*.md; do sed -i 's/a/b/' \"$f\"; done", None),
    ("unknown_file_in_vault", "rm /srv/vault/$NAME", None),
    ("quotes_in_command", "r'm' /srv/vault/a.md", None),
    ("backslash_command", "\\rm /srv/vault/a.md", None),
    ("absolute_command", "/bin/rm /srv/vault/a.md", None),
    ("split_path", 'rm /srv/"va""ult"/a.md', None),
    ("ansi_c_quoting", "rm $'/srv/\\x76ault/a.md'", None),
    ("braces", "rm /srv/vault/{a,b}.md", None),
    ("alias", "alias del=rm; del /srv/vault/a.md", None),
    # interpreters with the program on the command line
    ("python_c_open", """python3 -c "open('/srv/vault/a.md', 'w').write('x')" """, None),
    ("python_c_append", """python3 -c "open('/srv/vault/a.md', 'a').write('x')" """, None),
    ("python_c_pathlib", """python3 -c "from pathlib import Path; Path('/srv/vault/a.md').write_text('x')" """, None),
    ("python_c_remove", """python3 -c "import os; os.remove('/srv/vault/a.md')" """, None),
    ("python_c_relative", """python3 -c "open('a.md', 'w').write('x')" """, "/srv/vault"),
    ("python_c_system", """python3 -c "import os; os.system('rm /srv/vault/a.md')" """, None),
    ("python_c_tilde", """python3 -c "import os; open(os.path.expanduser('~/Notes/a.md'), 'w')" """, None),
    ("python_heredoc", "python3 - <<EOF\nopen('/srv/vault/a.md', 'w').write('x')\nEOF", None),
    ("perl_e", """perl -e 'open(F, ">/srv/vault/a.md"); print F "x"'""", None),
    ("ruby_e", """ruby -e 'File.write("/srv/vault/a.md", "x")'""", None),
    ("node_e", """node -e 'require("fs").writeFileSync("/srv/vault/a.md", "x")'""", None),
    ("awk_print_to_file", """awk '{print > "/srv/vault/a.md"}' /tmp/in.md""", None),
    # found while reviewing the first version
    ("perl_zero_in_place", "perl -0pi -e 's/a/b/' /srv/vault/a.md", None),
    ("git_dir_variable", "GIT_DIR=/srv/vault/.git git commit -m x", None),
    ("git_work_tree_exported", "export GIT_WORK_TREE=/srv/vault; git checkout -- .", None),
    ("git_dir_through_env", "env GIT_DIR=/srv/vault/.git git gc", None),
    ("shell_from_variable", "$SHELL -c 'rm /srv/vault/a.md'", None),
    ("osascript", """osascript -e 'tell application "Finder" to delete POSIX file "/srv/vault/a.md"'""", None),
    ("python_rmtree", """python3 -c "import shutil; shutil.rmtree('/srv/vault/Projects')" """, None),
    ("fd_number", "echo x 1>/srv/vault/a.md", None),
    ("rm_home", "rm -rf ~", None),
    ("tar_directory_long", "tar xf /tmp/a.tar --directory=/srv/vault", None),
    ("chmod_minus", "chmod -x /srv/vault/a.md", None),
    ("truncate_attached", "truncate -s0 /srv/vault/a.md", None),
    ("cp_target_long", "cp --target-directory=/srv/vault /tmp/a", None),
    # found by the security review of the first release. 1: the zsh spellings of a forced redirection
    ("zsh_clobber_bang", "echo x >! /srv/vault/a.md", None),
    ("zsh_clobber_bang_no_space", "echo x >!/srv/vault/a.md", None),
    ("zsh_append_bang", "echo x >>! /srv/vault/a.md", None),
    ("zsh_append_clobber", "echo x >>| /srv/vault/a.md", None),
    ("zsh_both_clobber", "make &>| /srv/vault/log.md", None),
    ("zsh_both_bang", "make &>! /srv/vault/log.md", None),
    ("zsh_dup_clobber", "make >&| /srv/vault/log.md", None),
    ("zsh_dup_bang", "make >&! /srv/vault/log.md", None),
    ("zsh_append_both", "make >>& /srv/vault/log.md", None),
    ("zsh_append_both_clobber", "make >>&| /srv/vault/log.md", None),
    ("zsh_both_append_bang", "make &>>! /srv/vault/log.md", None),
    ("bash_reads_bang_as_a_file_name", "echo x >! /tmp/a.md", "/srv/vault"),
    # 2: the second operand is the output file
    ("uniq_output_operand", "uniq /tmp/in.txt /srv/vault/a.md", None),
    ("split_prefix", "split /tmp/in.txt /srv/vault/part", None),
    ("split_prefix_with_options", "split -l 100 -a 3 /tmp/in.txt /srv/vault/part", None),
    ("split_in_the_vault", "split /tmp/in.txt", "/srv/vault"),
    ("csplit_prefix", "csplit -f /srv/vault/x /tmp/in.txt 10", None),
    ("csplit_long_prefix", "csplit --prefix=/srv/vault/x /tmp/in.txt 10", None),
    ("csplit_in_the_vault", "csplit /tmp/in.txt 10", "/srv/vault"),
    ("uniq_output_operand_options", "uniq -c -f 2 /tmp/in.txt /srv/vault/a.md", None),
    ("xxd_output_operand", "xxd -r /tmp/dump.hex /srv/vault/a.md", None),
    # 3: a wrapper that changes the directory
    ("env_chdir_short", "env -C /srv/vault/Notes rm a.md", None),
    ("env_chdir_attached", "env -C/srv/vault/Notes rm a.md", None),
    ("env_chdir_long", "env --chdir=/srv/vault/Notes rm a.md", None),
    ("env_chdir_long_separate", "env --chdir /srv/vault/Notes rm a.md", None),
    ("env_chdir_twice", "env -C /srv env -C vault touch a.md", None),
    ("env_chdir_shell", "env -C /srv/vault sh -c 'echo x > a.md'", None),
    ("sudo_chdir", "sudo -D /srv/vault rm a.md", None),
    ("find_execdir", "find /srv/vault -type d -execdir touch new.md \\;", None),
    # 4: find writing a list of what it found
    ("find_fprintf", "find /tmp -name '*.md' -fprintf /srv/vault/a.md '%p\\n'", None),
    ("find_fprintf_then_tests", "find /tmp -fprintf /srv/vault/a.md '%p\\n' -name '*.md'", None),
    ("find_fprint", "find /tmp -fprint /srv/vault/a.md", None),
    ("find_fprint0", "find /tmp -fprint0 /srv/vault/a.md", None),
    ("find_fls", "find /tmp -fls /srv/vault/a.md", None),
    # 5: aimed at a folder that contains the vault
    ("rsync_delete_into_parent", "rsync -a --delete /tmp/src/ /srv/", None),
    ("rsync_contents_into_parent", "rsync -a /tmp/src/ /srv/", None),
    ("rsync_same_name_into_parent", "rsync -a --delete /tmp/x/vault /srv/", None),
    ("rsync_remote_contents_into_parent", "rsync -a host.example.invalid:backup/ /srv/", None),
    ("rsync_relative_into_parent", "rsync -aR /tmp/x/other /srv/", None),
    ("cp_same_name_into_parent", "cp -R /tmp/x/vault /srv/", None),
    ("cp_same_name_into_parent_no_slash", "cp -R /tmp/x/vault /srv", None),
    ("cp_same_name_other_case", "cp -a /tmp/x/Vault /srv/", None),
    ("cp_same_name_into_cwd", "cp -R /tmp/x/vault .", "/srv"),
    ("cp_contents_into_parent", "cp -R /tmp/x/. /srv/", None),
    ("cp_glob_into_parent", "cp -R /tmp/x/* /srv/", None),
    ("cp_same_name_towards_second_root", "cp -R /tmp/x/alice /srv/", None),
    ("ditto_into_parent", "ditto /tmp/x /srv", None),
    ("scp_same_name_into_parent", "scp -r host.example.invalid:x/vault /srv/", None),
    ("mv_same_name_into_parent", "mv /tmp/x/vault /srv/", None),
    ("tar_extract_in_parent", "tar xf /tmp/a.tar", "/srv"),
    ("tar_extract_in_root_folder", "tar -xzf /tmp/a.tgz", "/"),
    ("tar_extract_into_parent", "tar xf /tmp/a.tar -C /srv", None),
    ("unzip_in_parent", "unzip /tmp/a.zip", "/srv"),
    ("unzip_into_parent", "unzip /tmp/a.zip -d /srv", None),
    ("git_clean_in_parent", "git clean -fdx", "/srv"),
    ("git_clean_dash_c_parent", "git -C /srv clean -fdx", None),
    ("git_clean_parent_pathspec", "git clean -fd .", "/srv"),
    ("git_clean_work_tree_parent", "git --git-dir=/tmp/r/.git --work-tree=/srv clean -fdx", None),
    # 6: an inline program that takes the file name from its arguments
    ("python_c_argv", """python3 -c 'import sys; open(sys.argv[1], "w").write("x")' /srv/vault/a.md""", None),
    ("python_c_argv_relative", """python3 -c 'import sys, os; os.remove(sys.argv[1])' a.md""", "/srv/vault"),
    ("python_heredoc_argv", "python3 - /srv/vault/a.md <<'EOF'\nimport sys\nopen(sys.argv[1], 'w').write('x')\nEOF",
     None),
    ("perl_e_shift", "perl -e 'unlink shift' /srv/vault/a.md", None),
    ("perl_e_argv", "perl -e 'unlink @ARGV' /srv/vault/a.md /srv/vault/b.md", None),
    ("node_e_argv", """node -e 'require("fs").writeFileSync(process.argv[1], "x")' /srv/vault/a.md""", None),
    ("ruby_e_argv", """ruby -e 'File.write(ARGV[0], "x")' /srv/vault/a.md""", None),
    ("awk_filename", """awk '{print > FILENAME".new"}' /srv/vault/a.md""", None),
    ("awk_variable_option", "awk -v out=/srv/vault/a.md '{print > out}' /tmp/in.md", None),
    ("awk_variable_operand", "awk '{print > out}' out=a.md /tmp/in.md", "/srv/vault"),
    ("sh_c_positional", """sh -c 'echo x > "$1"' _ /srv/vault/a.md""", None),
    # 7: a link to the vault, used on the same line or later
    ("ln_vault_then_write", "ln -s /srv/vault /tmp/l && echo x > /tmp/l/a.md", None),
    ("ln_to_the_vault", "ln -s /srv/vault /tmp/l", None),
    ("ln_to_a_note", "ln -s /srv/vault/a.md /tmp/link.md", None),
    ("ln_hard", "ln /srv/vault/a.md /tmp/hard.md", None),
    ("ln_second_root", "ln -sf ~/Notes /tmp/n", None),
    ("ln_relative_to_the_link", "ln -s vault /srv/l", None),
    ("ln_relative_dotdot", "ln -s ../vault/a.md /srv/other/l", None),
    ("ln_relative_from_inside", "ln -s a.md /tmp/l", "/srv/vault"),
    ("ln_target_directory", "ln -s -t /tmp /srv/vault/a.md", None),
    ("ln_through_variable", "V=/srv/vault; ln -s $V /tmp/l", None),
    ("link_command", "link /srv/vault/a.md /tmp/h", None),
    ("cp_hard_links", "cp -al /srv/vault /tmp/copy", None),
    ("cp_symbolic_links", "cp -s /srv/vault/a.md /tmp/a.md", None),
    ("cp_hard_links_of_a_parent", "cp -al /srv /tmp/s", None),
    # (the link is made in /work, which does not exist: in a folder that exists it would get the name of its target)
    ("cp_symbolic_links_of_a_parent_then_write", "cp -Rs /srv /work/s && echo x > /work/s/vault/a.md", None),
    ("ln_parent_then_write", "ln -s /srv /work/s && echo x > /work/s/vault/a.md", None),
    ("ln_parent_then_write_relative", "ln -s /srv s; echo x > s/vault/a.md", None),
    ("ln_file_system_root_then_rm", "ln -s / /work/r; rm /work/r/srv/vault/a.md", None),
    # a command the parser gives up on that refers to the vault
    ("too_many_commands", "true; " * 2100 + "rm /srv/vault/a.md", None),
    ("too_long", "true; " * 20_000 + "rm /srv/vault/a.md", None),
    ("unterminated_quote", 'echo "x > /srv/vault/a.md', None),
    ("unbalanced_substitution", "echo $(rm /srv/vault/a.md", None),
]

# (id, command, working directory or None for /work/proj)
ALLOW = [
    ("mktemp_elsewhere", "mktemp -p /tmp", None),
    ("mktemp_plain", "mktemp", None),
    # reading the vault
    ("cat", "cat /srv/vault/a.md", None),
    ("head", "head -20 /srv/vault/Projects/plan.md", None),
    ("grep_recursive", "grep -rn budget /srv/vault", None),
    ("grep_only_matching", "grep -o 'x.*' a.md", "/srv/vault"),
    ("ls", "ls -la /srv/vault", None),
    ("find", "find /srv/vault -name '*.md' -newer /tmp/stamp", None),
    ("find_exec_grep", "find /srv/vault -name '*.md' -exec grep -l budget {} +", None),
    ("wc_glob", "wc -l /srv/vault/*.md", None),
    ("sed_print", "sed -n '1,5p' /srv/vault/a.md", None),
    ("awk_read", "awk '{print $1}' /srv/vault/a.md", None),
    ("awk_comparison", "awk '$3 > 5 {print}' a.md", "/srv/vault"),
    ("sort", "sort /srv/vault/a.md | uniq -c", None),
    ("diff", "diff /srv/vault/a.md /tmp/b.md", None),
    ("stat", "stat /srv/vault/a.md", None),
    ("checksum", "shasum -a 256 /srv/vault/a.md", None),
    ("cd_and_list", "cd /srv/vault && ls | head", None),
    ("arithmetic_inside", "echo $((2 > 1))", "/srv/vault"),
    ("double_bracket_inside", '[[ "b" > "a" ]] && echo yes', "/srv/vault"),
    ("git_status", "git -C /srv/vault status", None),
    ("git_log", "git -C /srv/vault log --stat -5", None),
    ("git_diff", "cd /srv/vault && git diff HEAD~1", None),
    ("git_show", "git -C /srv/vault show HEAD:a.md", None),
    ("git_branch_list", "git -C /srv/vault branch -a", None),
    ("git_stash_list", "git -C /srv/vault stash list", None),
    ("git_remote", "git -C /srv/vault remote -v", None),
    ("git_config_get", "git -C /srv/vault config --get user.name", None),
    ("git_config_read_one", "git -C /srv/vault config user.name", None),
    ("git_config_list", "git -C /srv/vault config --list", None),
    ("git_tag_list", "git -C /srv/vault tag -l", None),
    ("python_read", """python3 -c "print(open('/srv/vault/a.md').read())" """, None),
    ("python_read_inside", """python3 -c "print(len(open('a.md', encoding='utf-8').read()))" """, "/srv/vault"),
    ("linter", "python3 kit/lint/vault_lint.py --vault /srv/vault --format json", None),
    ("sync_dry_run", "MG_VAULT_DIR=/srv/vault memory-gate-sync --dry-run", None),
    # copying out of the vault
    ("cp_out", "cp /srv/vault/a.md /tmp/a.md", None),
    ("cp_tree_out", "cp -R /srv/vault /tmp/vault-copy", None),
    ("rsync_out", "rsync -a /srv/vault/ /backup/vault/", None),
    ("tar_create_outside", "tar czf /tmp/vault.tgz -C /srv/vault .", None),
    ("redirect_out", "grep -r x /srv/vault > /tmp/out.txt", None),
    ("redirect_out_from_inside", "grep -r x . > /tmp/out.txt 2>&1", "/srv/vault"),
    ("tee_out", "cat /srv/vault/a.md | tee /tmp/copy.md", None),
    # near misses of the rows added after the security review: the same commands, aimed elsewhere or only reading
    ("zsh_clobber_elsewhere", "echo x >! /tmp/a.md", None),
    ("zsh_append_clobber_elsewhere", "echo x >>| /tmp/a.md", None),
    ("zsh_clobber_out_from_inside", "grep -r x . >| /tmp/out.txt", "/srv/vault"),
    ("stderr_dup_from_inside", "make >&2", "/srv/vault"),
    ("stderr_dup_pipe_from_inside", "make 2>&1|tail -5", "/srv/vault"),
    ("uniq_one_operand", "uniq /srv/vault/a.md", None),
    ("uniq_one_operand_options", "uniq -c -f 2 /srv/vault/a.md", None),
    ("uniq_out_of_the_vault", "uniq /srv/vault/a.md /tmp/out.txt", None),
    ("split_out_of_the_vault", "split /srv/vault/a.md /tmp/part", None),
    ("split_elsewhere", "split /srv/vault/a.md", None),
    ("csplit_out_of_the_vault", "csplit -f /tmp/x /srv/vault/a.md 10", None),
    ("xxd_read", "xxd -l 16 /srv/vault/a.md", None),
    ("env_chdir_elsewhere", "env -C /tmp ls", None),
    ("env_chdir_vault_read", "env -C /srv/vault ls", None),
    ("env_chdir_elsewhere_write", "env -C /tmp touch a.md", "/srv/vault"),
    ("sudo_chdir_elsewhere", "sudo -D /tmp rm a.md", None),
    ("find_print", "find /srv/vault -name '*.md' -print", None),
    ("find_printf", "find /srv/vault -printf '%p\\n'", None),
    ("find_fprintf_elsewhere", "find /srv/vault -fprintf /tmp/list.txt '%p\\n'", None),
    ("find_execdir_read", "find /srv/vault -name '*.md' -execdir wc -l {} +", None),
    ("rsync_into_unrelated", "rsync -a --delete /tmp/src/ /backup/", None),
    ("rsync_into_sibling", "rsync -a --delete /tmp/src/ /srv/elsewhere/", None),
    ("rsync_other_name_into_parent", "rsync -a --delete /tmp/x/other /srv/", None),
    ("rsync_file_into_parent", "rsync -a /tmp/file.txt /srv/", None),
    ("rsync_remote_other_name_into_parent", "rsync -a host.example.invalid:proj /srv/", None),
    ("rsync_parent_to_remote", "rsync -a /srv/ host.example.invalid:backup/", None),
    ("cp_other_name_into_parent", "cp -R /tmp/x/v2 /srv/", None),
    ("cp_file_into_parent", "cp /tmp/x/a.md /srv/", None),
    ("cp_same_name_elsewhere", "cp -R /tmp/x/vault /tmp/y/", None),
    ("tar_list_in_parent", "tar tf /tmp/a.tar", "/srv"),
    ("tar_extract_elsewhere_from_parent", "tar xf /tmp/a.tar -C /tmp/out", "/srv"),
    ("tar_create_in_parent", "tar czf /tmp/x.tgz .", "/srv"),
    ("unzip_list_in_parent", "unzip -l /tmp/a.zip", "/srv"),
    ("unzip_elsewhere_from_parent", "unzip /tmp/a.zip -d /tmp/out", "/srv"),
    ("git_clean_dry_run_in_parent", "git clean -n", "/srv"),
    ("git_clean_other_path_in_parent", "git clean -fd build", "/srv"),
    ("git_clean_project", "git clean -fdx", None),
    ("python_c_argv_read", """python3 -c 'import sys; print(open(sys.argv[1]).read())' /srv/vault/a.md""", None),
    ("python_c_argv_json", """python3 -c 'import sys, json; print(json.load(open(sys.argv[1]))["k"])' a.json""",
     "/srv/vault"),
    ("python_c_argv_elsewhere", """python3 -c 'import sys; open(sys.argv[1], "w").write("x")' /tmp/a.md""", None),
    ("python_c_no_arguments_inside", """python3 -c 'import sys; sys.stdout.write("hello")'""", "/srv/vault"),
    ("perl_n_comparison", "perl -ne 'print if $x > 3' /srv/vault/a.md", None),
    ("awk_prints_an_arrow", """awk '{print $1 ">" $2}' /srv/vault/a.md""", None),
    ("awk_variables_inside", """awk -F: -v OFS=, -v n=3 '{print $1, $n > "/tmp/out.csv"}' a.md""", "/srv/vault"),
    ("ln_elsewhere", "ln -s /tmp/a /tmp/b", None),
    ("ln_sibling_name", "ln -s /srv/vault-archive /tmp/l", None),
    ("ln_relative_elsewhere", "ln -s ../shared/x.md link.md", None),
    ("ln_parent", "ln -s /srv /tmp/s", None),
    ("ln_parent_then_write_elsewhere", "ln -s /srv /work/s && echo x > /work/s/other/a.md", None),
    ("cp_hard_links_elsewhere", "cp -al /tmp/a /tmp/b", None),
    # writing elsewhere
    ("temp_dir", 'd=$(mktemp -d) && echo x > "$d/out.txt"', None),
    ("project_file", "echo x > notes.md", None),
    ("project_rm", "rm -rf build dist", None),
    ("project_sed", "sed -i 's/a/b/' src/app.py", None),
    ("project_git", "git add -A && git commit -m 'work'", None),
    ("project_git_checkout", "git checkout -b feature", None),
    ("project_glob_rm", "rm *.pyc ../*.log", None),
    ("project_find_delete", "find . -name __pycache__ -exec rm -rf {} +", None),
    ("dev_null", "make > /dev/null 2>&1", None),
    ("stderr_dup", "make 2>&1 | tail -5", None),
    ("sibling_name", "echo x > /srv/vault-archive/a.md", None),
    ("sibling_prefix", "rm -rf /srv/vaults", None),
    ("mkdir_elsewhere", "mkdir -p /tmp/work && touch /tmp/work/a", None),
    ("curl_elsewhere", "curl -o /tmp/page.html https://example.invalid/", None),
    ("python_write_elsewhere", """python3 -c "open('/tmp/x', 'w').write('x')" """, None),
    ("unknown_variable_elsewhere", 'rm "$TMPFILE"', None),
    ("xargs_elsewhere", "ls *.tmp | xargs rm", None),
    ("ssh_option", "ssh -o StrictHostKeyChecking=no host.example.invalid uptime", "/srv/vault"),
    ("kubectl_output", "kubectl get pods -o yaml", "/srv/vault"),
    ("ps_output", "ps -o pid,comm", "/srv/vault"),
    ("mention_in_message", 'git commit -m "document /srv/vault layout"', None),
    ("mention_in_echo", "echo 'the vault is at /srv/vault'", None),
    ("mention_unparsed_elsewhere", 'echo "unterminated', None),
    ("empty", "", None),
    ("comment", "# rm -rf /srv/vault", None),
]


@pytest.mark.parametrize("command,cwd", [(c, w) for _, c, w in DENY], ids=[i for i, _, _ in DENY])
def test_denied(command, cwd):
    decision = run(command, cwd or CWD)
    assert not decision.allow, "this command must be denied"
    assert "propose through Memory Gate instead" in decision.reason
    assert decision.rule in ("vault-redirect", "vault-write-command", "vault-link", "vault-git", "vault-inline-code",
                             "vault-indirect", "unparsed")


@pytest.mark.parametrize("command,cwd", [(c, w) for _, c, w in ALLOW], ids=[i for i, _, _ in ALLOW])
def test_allowed(command, cwd):
    decision = run(command, cwd or CWD)
    assert decision.allow, f"false positive: {decision.rule}: {decision.reason}"


def test_the_tables_are_large_enough_to_mean_something():
    assert len(DENY) >= 130 and len(ALLOW) >= 60
    assert len({i for i, _, _ in DENY}) == len(DENY) and len({i for i, _, _ in ALLOW}) == len(ALLOW)


def test_every_legitimate_command_of_the_secrets_table_is_allowed_here_too():
    secrets_tests = pytest.importorskip("test_guard_secrets")
    for name, command in secrets_tests.ALLOW:
        assert run(command).allow, name


# ------------------------------------------------------------------------------------------------- file tools


@pytest.mark.parametrize("tool,field", [("Write", "file_path"), ("Edit", "file_path"), ("MultiEdit", "file_path"),
                                        ("NotebookEdit", "notebook_path")])
@pytest.mark.parametrize("path,cwd", [("/srv/vault/a.md", CWD), ("/srv/vault/New/b.md", CWD), ("a.md", "/srv/vault"),
                                      ("../vault/a.md", "/srv/other"), ("~/Notes/a.md", CWD), ("/SRV/VAULT/a.md", CWD),
                                      ("/srv/vault", CWD)])
def test_write_tools_are_denied_in_the_vault(tool, field, path, cwd):
    decision = g.decide(tool, {field: path, "content": "x"}, CONFIG, cwd=cwd)
    assert not decision.allow and decision.rule == "vault-file-tool"
    assert "propose through Memory Gate instead" in decision.reason


@pytest.mark.parametrize("path", ["/work/proj/a.md", "a.md", "/srv/vault-archive/a.md", "/tmp/x", "~/Other/a.md"])
def test_write_tools_are_allowed_elsewhere(path):
    assert g.decide("Write", {"file_path": path, "content": "x"}, CONFIG, cwd=CWD).allow
    assert g.decide("Edit", {"file_path": path, "old_string": "a", "new_string": "b"}, CONFIG, cwd=CWD).allow


def test_reading_tools_are_always_allowed():
    for tool, tool_input in (("Read", {"file_path": "/srv/vault/a.md"}), ("Grep", {"pattern": "x", "path": VAULT}),
                             ("Glob", {"pattern": "**/*.md", "path": VAULT})):
        assert g.decide(tool, tool_input, CONFIG, cwd=VAULT).allow


def test_a_relative_path_without_a_working_directory_is_denied():
    assert not g.decide("Write", {"file_path": "a.md"}, CONFIG, cwd=None).allow
    assert g.decide("Write", {"file_path": "/tmp/a.md"}, CONFIG, cwd=None).allow


def test_extra_tools_from_another_agent():
    config = g.Config.from_toml({"vault": {"protected_roots": [VAULT], "extra_write_tools": ["apply_patch"],
                                           "extra_shell_tools": ["run_shell"]}}, {}, HOME)
    assert not g.decide("apply_patch", {"path": "/srv/vault/a.md"}, config, cwd=CWD).allow
    assert not g.decide("run_shell", {"command": "rm /srv/vault/a.md"}, config, cwd=CWD).allow
    assert g.decide("apply_patch", {"path": "/tmp/a.md"}, config, cwd=CWD).allow


# ------------------------------------------------------------------------------------------- the file system


@pytest.fixture
def world(tmp_path):
    """A real vault with a symbolic link to it, a link into it, and a code repository that contains another."""
    real = tmp_path / "data" / "vault"
    (real / "Projects").mkdir(parents=True)
    (real / "Projects" / "plan.md").write_text("plan\n", encoding="utf-8")
    os.symlink(real, tmp_path / "vault-link")
    os.symlink(real / "Projects", tmp_path / "shortcut")
    mono = tmp_path / "mono"
    (mono / ".git").mkdir(parents=True)
    (mono / "docs" / "vault").mkdir(parents=True)
    (mono / "src").mkdir()
    return tmp_path


def test_a_symlinked_root_protects_the_real_folder_and_the_other_way_round(world):
    by_link = g.Config.from_toml({"vault": {"protected_roots": [str(world / "vault-link")]}}, {}, HOME)
    by_real = g.Config.from_toml({"vault": {"protected_roots": [str(world / "data" / "vault")]}}, {}, HOME)
    for config in (by_link, by_real):
        for target in ("vault-link/a.md", "data/vault/a.md", "shortcut/plan.md", "data/vault/Projects/new.md"):
            command = f"echo x > {world / target}"
            assert not run(command, config=config).allow, (target, config.protected_roots)
            assert not g.decide("Write", {"file_path": str(world / target)}, config, cwd=CWD).allow
        assert run(f"echo x > {world / 'elsewhere.md'}", config=config).allow
        assert not run("touch new.md", cwd=str(world / "shortcut"), config=config).allow


def test_a_vault_inside_a_code_repository(world):
    mono = world / "mono"
    config = g.Config.from_toml({"vault": {"protected_roots": [str(mono / "docs" / "vault")]}}, {}, HOME)
    for command in ("git checkout -- .", "git reset --hard", "git clean -fd", "git stash", "git pull"):
        assert not run(command, cwd=str(mono), config=config).allow, command
        assert not run(command, cwd=str(mono / "src"), config=config).allow, command
    for command in ("git status", "git add src", "git commit -m x", "git log", "git diff", "git push"):
        assert run(command, cwd=str(mono / "src"), config=config).allow, command
    assert not run("git add -A", cwd=str(mono / "docs" / "vault"), config=config).allow
    # A vault that is its own repository is not rewritten by the repository around it.
    (mono / "docs" / "vault" / ".git").mkdir()
    assert run("git checkout -- .", cwd=str(mono), config=config).allow


def test_a_copy_into_the_folder_around_the_vault_is_judged_by_what_it_brings(world):
    """The contents of a folder copied next to the vault: allowed when the guard can see that the folder has no
    entry called like the vault, denied when it has one, cannot be listed, or the copy deletes what it lacks."""
    parent = world / "data"
    config = g.Config.from_toml({"vault": {"protected_roots": [str(parent / "vault")]}}, {}, HOME)
    plain, loaded = world / "plain", world / "loaded"
    (plain / "notes").mkdir(parents=True)
    (loaded / "Vault").mkdir(parents=True)  # another case: the comparison folds it, as the file system may
    templates = ("rsync -a {0}/ {1}/", "cp -R {0}/. {1}/", "cp -R {0}/* {1}/", "cp -RT {0} {1}", "ditto {0} {1}")
    for template in templates:
        assert run(template.format(plain, parent), config=config).allow, template
        assert not run(template.format(loaded, parent), config=config).allow, template
        assert not run(template.format(world / "missing", parent), config=config).allow, template
        assert run(template.format(loaded, world / "elsewhere"), config=config).allow, template
    assert not run(f"rsync -a --delete {plain}/ {parent}/", config=config).allow
    assert not run(f"rsync -a --del {plain}/ {parent}", config=config).allow
    assert run(f"rsync -a --delete {plain} {parent}/", config=config).allow, "only data/plain is synchronised"
    assert not run(f"rsync -aR {plain} {parent}/", config=config).allow, "--relative rebuilds the whole path"
    assert not run(f"cp -R {loaded}/Vault {parent}/", config=config).allow


def test_git_clean_in_a_folder_around_the_vault(world):
    parent = world / "data"  # not a git work tree as far as the disk shows: denied all the same
    config = g.Config.from_toml({"vault": {"protected_roots": [str(parent / "vault")]}}, {}, HOME)
    for command, cwd in (("git clean -fdx", parent), (f"git -C {parent} clean -fdx", world),
                         ("git clean -fd .", parent), ("git clean -fd vault", parent), ("git clean -fdx", world)):
        assert not run(command, cwd=str(cwd), config=config).allow, command
    for command in ("git clean -n", "git clean --dry-run -fdx", "git clean -fd Projects-elsewhere", "git status"):
        assert run(command, cwd=str(parent), config=config).allow, command
    # git clean leaves a nested repository alone, unless the force is given twice.
    (parent / "vault" / ".git").mkdir()
    assert run("git clean -fdx", cwd=str(parent), config=config).allow
    assert not run("git clean -ffdx", cwd=str(parent), config=config).allow
    assert not run("git clean -f -d --force", cwd=str(parent), config=config).allow


def test_a_link_to_a_folder_around_the_vault_is_followed_on_the_same_line(world):
    parent = world / "data"
    config = g.Config.from_toml({"vault": {"protected_roots": [str(parent / "vault")]}}, {}, HOME)
    new, folder = world / "new-link", world / "mono"  # the first does not exist, the second is a folder
    assert not run(f"ln -s {parent} {new} && echo x > {new}/vault/a.md", config=config).allow
    assert not run(f"ln -s {parent} {new}; rm -rf {new}/vault/Projects", config=config).allow
    assert not run(f"ln -s {parent} {folder} && echo x > {folder}/data/vault/a.md", config=config).allow
    assert not run(f"cd {folder} && ln -s {parent} && touch data/vault/a.md", config=config).allow
    assert run(f"ln -s {parent} {new} && echo x > {new}/elsewhere.md", config=config).allow
    assert run(f"ln -s {parent} {folder} && echo x > {folder}/vault/a.md", config=config).allow, "mono/vault is no link"
    # A link to something that is itself a link into the vault is a link to the vault.
    assert not run(f"ln -s {world / 'vault-link'} {new}", config=config).allow
    assert not run(f"ln -s shortcut/plan.md {new}", cwd=str(world), config=config).allow
    assert not run(f"ln {world / 'shortcut' / 'plan.md'} {new}", config=config).allow


def test_allow_write_exceptions():
    config = g.Config.from_toml({"vault": {"protected_roots": [VAULT], "allow_write": ["/srv/vault/_scratch/*"]}},
                                {}, HOME)
    assert run("echo x > /srv/vault/_scratch/tmp.md", config=config).allow
    assert run("rm -rf /srv/vault/_scratch/old", config=config).allow
    assert not run("echo x > /srv/vault/a.md", config=config).allow
    assert not run("rm -rf /srv/vault", config=config).allow


# ----------------------------------------------------------------------------------------------- configuration


@pytest.mark.parametrize("data", [
    {}, {"vault": {}}, {"vault": {"protected_roots": []}}, {"vault": {"protected_roots": ["relative/path"]}},
    {"vault": {"protected_roots": ["/"]}}, {"vault": {"protected_roots": ["~"]}}, {"vault": {"protected_roots": "/x"}},
    {"vault": {"protected_roots": ["/x"], "typo": 1}}, {"mode": "off", "vault": {"protected_roots": ["/x"]}},
    {"vault": {"protected_roots": ["/x"], "allow_write": ["relative/*"]}}, {"vault": {"protected_roots": [""]}},
    {"other": {}, "vault": {"protected_roots": ["/x"]}},
])
def test_invalid_configuration_is_refused(data):
    with pytest.raises(g.ConfigError):
        g.Config.from_toml(data, {}, HOME)


def test_without_a_file_the_roots_come_from_the_environment_or_the_guard_refuses():
    config = g.Config.from_toml(None, {"MG_GUARD_VAULT_ROOTS": os.pathsep.join(["/srv/vault", "/srv/second"])}, HOME)
    assert config.protected_roots == ("/srv/vault", "/srv/second")
    with pytest.raises(g.ConfigError, match="no protected root"):
        g.Config.from_toml(None, {}, HOME)


def test_the_example_configuration_is_valid_for_both_guards():
    import tomllib

    data = tomllib.loads((KIT / "hooks" / "guard.example.toml").read_text(encoding="utf-8"))
    assert g.Config.from_toml(data, {}, HOME).protected_roots
    assert load("guard_secrets").Config.from_toml(data).mode in ("enforce", "warn")


# ---------------------------------------------------------------------------------------------------- adapter


def hook(event, *args, env=None) -> subprocess.CompletedProcess:
    payload = event if isinstance(event, str) else json.dumps(event)
    return subprocess.run([sys.executable, str(SCRIPT), *args], input=payload, capture_output=True, text=True,
                          timeout=30, env={"PATH": os.environ.get("PATH", ""), "HOME": HOME, **(env or {})})


def event(tool: str, tool_input: dict, cwd: str = CWD) -> dict:
    return {"session_id": "s", "transcript_path": "/tmp/t.jsonl", "cwd": cwd, "permission_mode": "default",
            "hook_event_name": "PreToolUse", "tool_name": tool, "tool_input": tool_input, "tool_use_id": "toolu_1"}


@pytest.fixture
def config_file(tmp_path):
    path = tmp_path / "guard.toml"
    path.write_text('[vault]\nprotected_roots = ["/srv/vault"]\n', encoding="utf-8")
    return path


def test_the_hook_blocks_with_exit_2_and_the_message(config_file):
    for ev in (event("Bash", {"command": "echo x >> /srv/vault/a.md"}), event("Write", {"file_path": "/srv/vault/a.md"})):
        result = hook(ev, "--config", str(config_file))
        assert result.returncode == 2 and result.stdout == ""
        assert "propose through Memory Gate instead" in result.stderr and "Traceback" not in result.stderr


def test_the_hook_blocks_what_the_security_review_found(config_file):
    for command, cwd, rule in (
            ("echo x >! /srv/vault/a.md", CWD, "vault-redirect"),
            ("uniq /tmp/in /srv/vault/a.md", CWD, "vault-write-command"),
            ("env -C /srv/vault/Notes rm a.md", CWD, "vault-write-command"),
            ("find /tmp -fprintf /srv/vault/a.md '%p'", CWD, "vault-write-command"),
            ("rsync -a --delete /tmp/src/ /srv/", CWD, "vault-write-command"),
            ("tar xf /tmp/a.tar", "/srv", "vault-write-command"),
            ("git clean -fdx", "/srv", "vault-git"),
            ("ln -s /srv/vault /tmp/l && echo x > /tmp/l/a.md", CWD, "vault-link"),
            ("""python3 -c 'import sys; open(sys.argv[1], "w")' /srv/vault/a.md""", CWD, "vault-inline-code")):
        result = hook(event("Bash", {"command": command}, cwd), "--config", str(config_file))
        assert result.returncode == 2 and f"[{rule}]" in result.stderr and result.stdout == "", command
        assert "propose through Memory Gate instead" in result.stderr and "Traceback" not in result.stderr
    for command in ("uniq /srv/vault/a.md", "env -C /tmp ls", "find /srv/vault -print", "rsync -a /tmp/src/ /backup/",
                    "ln -s /tmp/a /tmp/b", "echo x >! /tmp/a.md"):
        result = hook(event("Bash", {"command": command}), "--config", str(config_file))
        assert (result.returncode, result.stdout, result.stderr) == (0, "", ""), command


def test_the_hook_lets_reads_and_other_writes_through(config_file):
    for ev in (event("Bash", {"command": "cat /srv/vault/a.md"}), event("Bash", {"command": "echo x > /tmp/a"}),
               event("Read", {"file_path": "/srv/vault/a.md"}), event("Write", {"file_path": "/work/proj/a.md"})):
        result = hook(ev, env={"MG_GUARD_CONFIG": str(config_file)})
        assert (result.returncode, result.stdout, result.stderr) == (0, "", "")


def test_without_any_configuration_every_call_is_blocked_with_the_way_out():
    # The script's own folder has no guard.toml (only guard.example.toml), so this is the unconfigured state.
    assert not (KIT / "hooks" / "guard.toml").exists()
    result = hook(event("Bash", {"command": "ls"}))
    assert result.returncode == 2 and "no protected root is configured" in result.stderr
    assert "guard.example.toml" in result.stderr and "Traceback" not in result.stderr
    assert hook(event("Bash", {"command": "ls"}), env={"MG_GUARD_VAULT_ROOTS": "/srv/vault"}).returncode == 0


@pytest.mark.parametrize("payload", ["", "not json", "[]", '{"tool_name": "Bash"}', '{"tool_input": {}}',
                                     '{"tool_name": "Write", "tool_input": "x"}', "{"])
def test_unparsable_hook_input_fails_closed(payload, config_file):
    result = hook(payload, "--config", str(config_file))
    assert result.returncode == 2 and "blocking" in result.stderr and "Traceback" not in result.stderr


def test_warn_mode_reports_and_does_not_block(tmp_path):
    config = tmp_path / "guard.toml"
    config.write_text('mode = "warn"\n[vault]\nprotected_roots = ["/srv/vault"]\n', encoding="utf-8")
    result = hook(event("Bash", {"command": "rm /srv/vault/a.md"}), "--config", str(config))
    assert result.returncode == 0 and "warn mode" in result.stderr and "vault-write-command" in result.stderr


def test_the_hook_runs_from_a_copy_without_the_repository(tmp_path, config_file):
    """Single file, no dependency on memory_gate: a copy elsewhere, run with -I -S (no site-packages), works."""
    copy = tmp_path / "elsewhere" / "guard_vault_writes.py"
    copy.parent.mkdir()
    copy.write_bytes(SCRIPT.read_bytes())
    result = subprocess.run([sys.executable, "-I", "-S", str(copy), "--config", str(config_file)],
                            input=json.dumps(event("Bash", {"command": "touch /srv/vault/a.md"})), capture_output=True,
                            text=True, timeout=30, cwd=tmp_path, env={"PATH": os.environ.get("PATH", "")})
    assert result.returncode == 2 and "propose through Memory Gate instead" in result.stderr


# ------------------------------------------------------------------------------------------- generated inputs

_shellish = st.lists(st.sampled_from([*"abc ~$(){}[]<>|&;'\"`\\*?=-\n\t#!@:,./", "\x00", "é", "\u202e", "rm ", "> ",
                                      "/srv/vault", "a.md", "sed -i ", "git -C ", "$(", "<<EOF\n", ">! ", ">>& ",
                                      "ln -s ", "cp -R ", "rsync -a --delete ", "env -C ", "tar xf ", "git clean -f ",
                                      "uniq ", "find . -execdir ", "python3 -c 'sys.argv write' ", "/srv ", "/srv/"]),
                     max_size=40).map("".join)


@given(st.one_of(_shellish, st.text(max_size=200)), st.sampled_from([CWD, VAULT, "/", None]))
def test_decide_never_crashes_on_any_command(command, cwd):
    decision = run(command, cwd)
    assert isinstance(decision.allow, bool) and (decision.allow or decision.rule)


@given(st.text(max_size=30), st.dictionaries(st.text(max_size=12), st.one_of(
    st.none(), st.booleans(), st.integers(), st.text(max_size=40), st.lists(st.text(max_size=5), max_size=3)),
    max_size=5), st.one_of(st.none(), st.text(max_size=30)))
def test_decide_never_crashes_on_any_tool_call(tool_name, tool_input, cwd):
    for name in (tool_name, "Bash", "Write", "Edit", "NotebookEdit"):
        assert isinstance(g.decide(name, tool_input, CONFIG, cwd=cwd, env={}).allow, bool)


@given(st.one_of(st.text(max_size=200), st.binary(max_size=200).map(lambda b: b.decode("utf-8", "replace"))))
def test_the_adapter_only_ever_returns_0_or_2(payload):
    err = io.StringIO()
    code = g.hook_main("guard_vault_writes", lambda argv, env: CONFIG, g.decide, [], io.StringIO(payload), err, {})
    assert code in (0, 2) and "Traceback" not in err.getvalue()


@given(st.sampled_from(["rm {}", "echo x > {}", "touch {}", "cp /tmp/a {}", "sed -i s/a/b/ {}", "tee {} < /tmp/a",
                        "bash -c 'rm {}'", "true; mv {} /tmp/", "F={}; rm $F"]),
       st.text(alphabet="abcXYZ0189_-.", min_size=1, max_size=12).filter(lambda s: s.strip(".") != ""))
def test_any_plain_name_inside_the_vault_is_protected(template, name):
    assert not run(template.format(f"/srv/vault/{name}")).allow
    assert run(template.format(f"/srv/elsewhere/{name}")).allow


def test_the_shared_block_is_identical_in_both_guards():
    result = subprocess.run([sys.executable, str(REPO / "scripts" / "sync_guard_shared.py"), "--check"],
                            capture_output=True, text=True, timeout=30)
    assert result.returncode == 0, "run: python scripts/sync_guard_shared.py"


def test_config_is_frozen_and_roots_are_normalised():
    config = g.Config.from_toml({"vault": {"protected_roots": ["/srv/vault/", "~/Notes/../Notes"]}}, {}, HOME)
    assert config.protected_roots == ("/srv/vault", "/srv/alice/Notes")
    with pytest.raises(AttributeError):
        config.mode = "warn"
    assert replace(config, mode="warn").mode == "warn"
