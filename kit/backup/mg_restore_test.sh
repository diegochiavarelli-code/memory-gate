#!/bin/sh
# mg_restore_test.sh: prove that a backup made by mg_backup.sh restores, and restores to what was backed up.
#
#   mg_restore_test.sh BACKUP_DIR [options]
#
#   BACKUP_DIR         one backup folder (OUT_DIR/mg-backup-<UTC time>) with db.dump, roles.sql, manifest.json
#   --image IMAGE      PostgreSQL image to restore into (default: postgres:<major of the pg_dump that made it>-alpine).
#                      Keep it at least as new as the server that made the backup: `docker pull IMAGE`
#   --timeout SECONDS  how long to wait for the throwaway server to start (default 120)
#   --show-errors      also print what psql and pg_restore said when a restore step fails. Off by default,
#                      because those messages can quote the text of a note
#
# What it does: checks the size and sha256 of each file against the manifest; starts a throwaway PostgreSQL
# container with NO network (`--network none`), copies the two files in, restores the roles and the dump, and
# recomputes inside the container the same counts and checksums that mg_backup.sh recorded: rows of notes,
# proposals, outcomes, history, scopes and policy rules; checksums over notes, proposals and decisions; the views,
# functions and triggers of schema mg. It also checks that nothing in schema mg is granted to PUBLIC and that no
# trigger is disabled. One line per check, PASS or FAIL.
#
# It never connects to the live database: it reads no PG* variable (it unsets them), and its only database is
# the container it starts, which cannot reach any network. The container, its volume and the temporary files are
# removed on every way out.
#
# Exit codes: 0 every check passed; 1 at least one failed; 2 usage, or Docker is not available.
set -eu
umask 077
unset PGHOST PGHOSTADDR PGPORT PGUSER PGPASSWORD PGPASSFILE PGDATABASE PGSERVICE PGSERVICEFILE PGOPTIONS PGSSLMODE 2>/dev/null || true

me=mg_restore_test

usage() {
  sed -n '2,/^set -eu$/p' "$0" | sed '$d' | sed 's/^# \{0,1\}//'
}

dir=""
image=""
timeout=120
show_errors=0
while [ $# -gt 0 ]; do
  case "$1" in
    --image) [ $# -ge 2 ] || { usage >&2; exit 2; }; image=$2; shift 2 ;;
    --image=*) image=${1#--image=}; shift ;;
    --timeout) [ $# -ge 2 ] || { usage >&2; exit 2; }; timeout=$2; shift 2 ;;
    --timeout=*) timeout=${1#--timeout=}; shift ;;
    --show-errors) show_errors=1; shift ;;
    -h | --help) usage; exit 0 ;;
    -*) echo "$me: unknown option $1" >&2; usage >&2; exit 2 ;;
    *) [ -z "$dir" ] || { usage >&2; exit 2; }; dir=$1; shift ;;
  esac
done
[ -n "$dir" ] || { usage >&2; exit 2; }
case "$timeout" in
  "" | *[!0-9]*) echo "$me: --timeout needs a number of seconds" >&2; exit 2 ;;
esac
if [ ! -d "$dir" ]; then
  echo "$me: $dir is not a folder" >&2
  exit 2
fi
if ! command -v docker >/dev/null 2>&1 || ! docker version >/dev/null 2>&1; then
  echo "$me: Docker is not available: the test restores into a throwaway container" >&2
  exit 2
fi

passed=0
failed=0
pass() {
  passed=$((passed + 1))
  echo "PASS $*"
}
fail() {
  failed=$((failed + 1))
  echo "FAIL $*"
}
# older_than A B: true when version A is lower than version B, both written as MAJOR.MINOR ("16.13"). Anything
# else (a beta, a missing value) compares as not older.
older_than() {
  case "$1" in *[!0-9.]* | *.*.* | .* | *. | "") return 1 ;; *.*) ;; *) return 1 ;; esac
  case "$2" in *[!0-9.]* | *.*.* | .* | *. | "") return 1 ;; *.*) ;; *) return 1 ;; esac
  [ "${1%%.*}" -lt "${2%%.*}" ] || { [ "${1%%.*}" -eq "${2%%.*}" ] && [ "${1#*.}" -lt "${2#*.}" ]; }
}

have() {
  command -v "$1" >/dev/null 2>&1
}

sha256_of() {
  if have sha256sum; then
    sha256sum <"$1" | cut -d' ' -f1
  elif have shasum; then
    shasum -a 256 <"$1" | cut -d' ' -f1
  elif have openssl; then
    openssl dgst -sha256 -r <"$1" | cut -d' ' -f1
  else
    echo "$me: no sha256 tool found (sha256sum, shasum or openssl)" >&2
    exit 2
  fi
}

# ==== BEGIN state query ====
# The state of a Memory Gate database as lines `key=value`, in a fixed order. This function is identical in
# mg_backup.sh and mg_restore_test.sh (tests/kit/test_backup_restore.py checks it): the restore test recomputes
# exactly what the backup recorded.
state_query() {
  cat <<'SQL'
SELECT line FROM (
  SELECT 1 AS n, 'notes_count=' || (SELECT count(*) FROM mg.notes) AS line
  UNION ALL SELECT 2, 'proposals_count=' || (SELECT count(*) FROM mg.proposals)
  UNION ALL SELECT 3, 'outcomes_count=' || (SELECT count(*) FROM mg.outcomes)
  UNION ALL SELECT 4, 'outcome_history_count=' || (SELECT count(*) FROM mg.outcome_history)
  UNION ALL SELECT 5, 'scopes_count=' || (SELECT count(*) FROM mg.scopes)
  UNION ALL SELECT 6, 'policy_rules_count=' || (SELECT count(*) FROM mg.policy_rules)
  UNION ALL SELECT 7, 'notes_sha256=' || (
    SELECT encode(sha256(convert_to(coalesce(string_agg(
             path || chr(9) || content_hash, chr(10) ORDER BY path COLLATE "C"), ''), 'UTF8')), 'hex')
      FROM mg.notes)
  UNION ALL SELECT 8, 'proposals_sha256=' || (
    SELECT encode(sha256(convert_to(coalesce(string_agg(
             id::text || chr(9) || encode(sha256(convert_to(body, 'UTF8')), 'hex')
                      || chr(9) || encode(sha256(convert_to(target_path, 'UTF8')), 'hex')
                      || chr(9) || consumer, chr(10) ORDER BY id), ''), 'UTF8')), 'hex')
      FROM mg.proposals)
  UNION ALL SELECT 9, 'outcomes_sha256=' || (
    SELECT encode(sha256(convert_to(coalesce(string_agg(
             proposal_id::text || chr(9) || revision::text || chr(9) || decision || chr(9) || execution
                      || chr(9) || coalesce(written_ref, ''), chr(10) ORDER BY proposal_id), ''), 'UTF8')), 'hex')
      FROM mg.outcomes)
  UNION ALL SELECT 10, 'outcome_history_sha256=' || (
    SELECT encode(sha256(convert_to(coalesce(string_agg(
             id::text || chr(9) || proposal_id::text || chr(9) || revision::text || chr(9) || decision
                      || chr(9) || execution || chr(9) || actor, chr(10) ORDER BY id), ''), 'UTF8')), 'hex')
      FROM mg.outcome_history)
  UNION ALL SELECT 11, 'views_count=' || (
    SELECT count(*) FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
     WHERE n.nspname = 'mg' AND c.relkind = 'v')
  UNION ALL SELECT 12, 'functions_count=' || (
    SELECT count(*) FROM pg_catalog.pg_proc p JOIN pg_catalog.pg_namespace n ON n.oid = p.pronamespace
     WHERE n.nspname = 'mg')
  UNION ALL SELECT 13, 'triggers_count=' || (
    SELECT count(*) FROM pg_catalog.pg_trigger t JOIN pg_catalog.pg_class c ON c.oid = t.tgrelid
      JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
     WHERE n.nspname = 'mg' AND NOT t.tgisinternal)
  UNION ALL SELECT 14, 'triggers_disabled=' || (
    SELECT count(*) FROM pg_catalog.pg_trigger t JOIN pg_catalog.pg_class c ON c.oid = t.tgrelid
      JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
     WHERE n.nspname = 'mg' AND NOT t.tgisinternal AND t.tgenabled <> 'O')
  UNION ALL SELECT 15, 'catalog_sha256=' || (
    SELECT encode(sha256(convert_to(coalesce(string_agg(item, chr(10) ORDER BY item COLLATE "C"), ''), 'UTF8')), 'hex')
      FROM (
        SELECT 'view ' || c.relname AS item
          FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
         WHERE n.nspname = 'mg' AND c.relkind = 'v'
        UNION ALL
        SELECT 'function ' || p.proname || '(' || pg_catalog.pg_get_function_identity_arguments(p.oid) || ')'
               || CASE WHEN p.prosecdef THEN ' definer' ELSE ' invoker' END
          FROM pg_catalog.pg_proc p JOIN pg_catalog.pg_namespace n ON n.oid = p.pronamespace
         WHERE n.nspname = 'mg'
        UNION ALL
        SELECT 'trigger ' || c.relname || '.' || t.tgname || ' ' || t.tgenabled::text || ' ' || t.tgtype::text
          FROM pg_catalog.pg_trigger t JOIN pg_catalog.pg_class c ON c.oid = t.tgrelid
          JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
         WHERE n.nspname = 'mg' AND NOT t.tgisinternal
      ) items)
  UNION ALL SELECT 16, 'public_grants=' || (
    SELECT count(*) FROM (
      SELECT 1 FROM pg_catalog.pg_namespace n,
             LATERAL aclexplode(coalesce(n.nspacl, acldefault('n', n.nspowner))) a
       WHERE n.nspname = 'mg' AND a.grantee = 0
      UNION ALL
      SELECT 1 FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace,
             LATERAL aclexplode(coalesce(c.relacl, acldefault(
               CASE WHEN c.relkind = 'S' THEN 'S'::"char" ELSE 'r'::"char" END, c.relowner))) a
       WHERE n.nspname = 'mg' AND c.relkind IN ('r', 'v', 'm', 'S', 'p', 'f') AND a.grantee = 0
      UNION ALL
      SELECT 1 FROM pg_catalog.pg_attribute att JOIN pg_catalog.pg_class c ON c.oid = att.attrelid
             JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace, LATERAL aclexplode(att.attacl) a
       WHERE n.nspname = 'mg' AND att.attacl IS NOT NULL AND a.grantee = 0
      UNION ALL
      SELECT 1 FROM pg_catalog.pg_proc p JOIN pg_catalog.pg_namespace n ON n.oid = p.pronamespace,
             LATERAL aclexplode(coalesce(p.proacl, acldefault('f', p.proowner))) a
       WHERE n.nspname = 'mg' AND a.grantee = 0
    ) g)
) s ORDER BY n;
SQL
}
# ==== END state query ====

tmp=$(mktemp -d "${TMPDIR:-/tmp}/mg-restore-test.XXXXXX")
name=""
# shellcheck disable=SC2317,SC2329  # called by the EXIT trap (SC2317 is what older shellcheck versions say)
cleanup() {
  if [ -n "$name" ]; then
    docker rm -f -v "$name" >/dev/null 2>&1 || true
  fi
  rm -rf "$tmp"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM HUP

finish() {
  echo "restore test: $passed passed, $failed failed"
  if [ "$failed" -eq 0 ]; then exit 0; else exit 1; fi
}

# ---- 1. the manifest ------------------------------------------------------------------------------------------
manifest=$dir/manifest.json
if [ ! -f "$manifest" ]; then
  fail "manifest: $dir has no manifest.json (not a backup folder of mg_backup.sh, or an incomplete one)"
  finish
fi
# The manifest is written one key per line by mg_backup.sh; these read it back without a JSON parser.
number() {
  sed -n "s/^ *\"$1\": *\\([0-9][0-9]*\\),\\{0,1\\}\$/\\1/p" "$manifest" | head -n 1
}
text() {
  sed -n "s/^ *\"$1\": *\"\\([^\"]*\\)\",\\{0,1\\}\$/\\1/p" "$manifest" | head -n 1 | tr -cd 'A-Za-z0-9_.:-'
}
format=$(number format)
dump_major=$(number pg_dump_major)
sed -n 's/^ *"\([a-z0-9_]*\)": *"\{0,1\}\([0-9a-f]*\)"\{0,1\},\{0,1\}$/\1=\2/p' "$manifest" \
  | grep -E '^[a-z_]+_(count|sha256)=|^(triggers_disabled|public_grants)=' >"$tmp/expected" || true
if [ "$format" != 1 ] || [ -z "$dump_major" ] || [ "$(wc -l <"$tmp/expected" | tr -d ' ')" -ne 16 ]; then
  fail "manifest: not a complete manifest of format 1 (format, pg_dump_major and 16 state values are needed)"
  finish
fi
pass "manifest: format 1, PostgreSQL $(text server_version), database $(text database), made $(text created_utc)"

# ---- 2. the files ---------------------------------------------------------------------------------------------
files_ok=1
for file in db.dump roles.sql; do
  line=$(sed -n "s/^ *\"$file\": {\"bytes\": \\([0-9][0-9]*\\), \"sha256\": \"\\([0-9a-f]\\{64\\}\\)\"},\\{0,1\\}\$/\\1 \\2/p" "$manifest")
  want_bytes=${line%% *}
  want_sha=${line##* }
  if [ -z "$line" ]; then
    fail "file $file: not listed in the manifest"
    files_ok=0
  elif [ ! -f "$dir/$file" ] || [ -L "$dir/$file" ]; then
    fail "file $file: missing"
    files_ok=0
  else
    got_bytes=$(wc -c <"$dir/$file" | tr -d ' ')
    if [ "$got_bytes" != "$want_bytes" ]; then
      fail "file $file: $got_bytes bytes, the manifest says $want_bytes (truncated or replaced)"
      files_ok=0
    elif [ "$(sha256_of "$dir/$file")" != "$want_sha" ]; then
      fail "file $file: the sha256 differs from the manifest (corrupted or replaced)"
      files_ok=0
    else
      pass "file $file: $got_bytes bytes, sha256 as in the manifest"
    fi
  fi
done
if [ "$files_ok" -ne 1 ]; then
  finish
fi

# ---- 3. a throwaway server without a network ------------------------------------------------------------------
[ -n "$image" ] || image=postgres:$dump_major-alpine
name=mg-restore-test-$$-$(od -An -N4 -tx1 /dev/urandom | tr -d ' \n')
# No password is needed or set: the server accepts local connections only (trust), and the container has no
# network at all, so nothing outside it can connect.
if ! docker run -d --name "$name" --network none --label memory-gate.restore-test=1 \
  -e POSTGRES_HOST_AUTH_METHOD=trust "$image" >/dev/null 2>"$tmp/run.err"; then
  fail "server: cannot start a container from $image"
  [ "$show_errors" -eq 0 ] || sed 's/^/  | /' "$tmp/run.err"
  finish
fi
waited=0
# Over TCP on the loopback: while the image initialises, its first server listens on the socket only, so this
# turns true once the real server is up.
until docker exec "$name" pg_isready -q -h 127.0.0.1 -U postgres >/dev/null 2>&1; do
  if [ "$waited" -ge "$timeout" ] || [ "$(docker inspect -f '{{.State.Running}}' "$name" 2>/dev/null)" != true ]; then
    fail "server: the throwaway PostgreSQL did not start within $timeout seconds"
    finish
  fi
  sleep 1
  waited=$((waited + 1))
done
in_container() {
  docker exec -i -u postgres "$name" "$@"
}
server=$(in_container psql -X -At -U postgres -d postgres -c 'SHOW server_version' | sed 's/ .*//')
pass "server: throwaway PostgreSQL $server from $image, no network"
# Docker starts an image it already has without looking for a newer one, and a dump can hold something that only
# a later minor release understands (seen: column options written by a 16.16 server, refused by 16.13). The
# restore is tried anyway; when it fails on an older server, the failure says so.
made_by=$(text server_version)
behind=""
if older_than "$server" "$made_by"; then
  behind="; this server is older than the one that made the backup ($made_by): refresh the image with 'docker pull $image' or pass --image, then run again"
fi

docker exec "$name" mkdir -p /tmp/mg
docker cp "$dir/roles.sql" "$name:/tmp/mg/roles.sql" >/dev/null
docker cp "$dir/db.dump" "$name:/tmp/mg/db.dump" >/dev/null
docker exec "$name" chmod -R a+rX /tmp/mg

# ---- 4. restore -----------------------------------------------------------------------------------------------
# Roles first: the dump refers to them as owners and grantees. The role the server was created with already
# exists, so that one "already exists" is expected; any other error is not.
in_container psql -X -q -U postgres -d postgres -f /tmp/mg/roles.sql >/dev/null 2>"$tmp/roles.err" || true
role_errors=$(grep -c 'ERROR' "$tmp/roles.err" || true)
role_known=$(grep 'ERROR' "$tmp/roles.err" | grep -c 'already exists' || true)
groups=$(in_container psql -X -At -U postgres -d postgres -c "SELECT count(*) FROM pg_catalog.pg_roles WHERE rolname LIKE 'mg\\_%'")
if [ "$role_errors" -ne "$role_known" ] || [ "$groups" -lt 5 ]; then
  fail "roles: roles.sql did not restore cleanly ($((role_errors - role_known)) error(s), $groups mg_* role(s))"
  [ "$show_errors" -eq 0 ] || sed 's/^/  | /' "$tmp/roles.err"
  finish
fi
pass "roles: restored, $groups mg_* group and scope role(s), no passwords"

in_container createdb -U postgres mg_restore_test
if ! in_container pg_restore -U postgres --no-password --exit-on-error -d mg_restore_test /tmp/mg/db.dump \
  >/dev/null 2>"$tmp/restore.err"; then
  fail "restore: pg_restore failed (run again with --show-errors to see why; the messages may quote note text)$behind"
  [ "$show_errors" -eq 0 ] || sed 's/^/  | /' "$tmp/restore.err"
  finish
fi
pass "restore: pg_restore finished without errors"

# ---- 5. the same state as when it was backed up ---------------------------------------------------------------
if ! state_query | in_container psql -X -At -q -U postgres -d mg_restore_test -v ON_ERROR_STOP=1 \
  >"$tmp/actual" 2>"$tmp/state.err"; then
  fail "state: the restored database cannot be read (is schema mg complete?)"
  [ "$show_errors" -eq 0 ] || sed 's/^/  | /' "$tmp/state.err"
  finish
fi
while IFS='=' read -r key want; do
  got=$(sed -n "s/^$key=//p" "$tmp/actual")
  case "$key" in
    *_sha256)
      if [ -n "$got" ] && [ "$got" = "$want" ]; then
        pass "$key: matches the manifest"
      else
        fail "$key: differs from the manifest (the restored content is not what was backed up)"
      fi ;;
    *)
      if [ -n "$got" ] && [ "$got" = "$want" ]; then
        pass "$key: $got"
      else
        fail "$key: the manifest says $want, the restored database has ${got:-nothing}"
      fi ;;
  esac
done <"$tmp/expected"

# ---- 6. the wall came back with the data ----------------------------------------------------------------------
actual() {
  sed -n "s/^$1=//p" "$tmp/actual"
}
if [ "$(actual public_grants)" = 0 ]; then
  pass "privileges: nothing in schema mg is granted to PUBLIC"
else
  fail "privileges: $(actual public_grants) privilege(s) in schema mg are granted to PUBLIC"
fi
if [ "$(actual views_count)" -gt 0 ] && [ "$(actual functions_count)" -gt 0 ] && [ "$(actual triggers_count)" -gt 0 ] \
  && [ "$(actual triggers_disabled)" = 0 ]; then
  pass "schema: $(actual views_count) views, $(actual functions_count) functions, $(actual triggers_count) triggers, all enabled"
else
  fail "schema: views, functions or triggers of schema mg are missing, or a trigger is disabled"
fi
finish
