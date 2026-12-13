# Helpers for the recorded demo (demo.tape sources this file from the repository root): each one runs the
# demo's own compose service and keeps only the line that matters, so the GIF shows outcomes, not logs.
export PS1='$ '
dc() { docker compose -f demo/docker-compose.yml --env-file demo/.env "$@"; }
review() { dc run --rm -e COLUMNS=110 review "$@" 2>/dev/null; }
writer() { dc run --rm -T writer 2>&1 | grep -o 'writer finished: .*'; }
sync() { dc run --rm -T sync 2>&1 | grep -o 'sync finished: inserted=[0-9]* updated=[0-9]* unchanged=[0-9]*'; }
verify() { dc run --rm -T verify 2>/dev/null | grep -E '^(FAIL|WARN)|^verify:'; }
sql() { dc exec -T db psql -U postgres -d memorygate -q -c "$1" 2>&1; }
