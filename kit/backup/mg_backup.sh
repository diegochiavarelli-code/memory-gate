#!/bin/sh
# mg_backup.sh: back up a Memory Gate database into a timestamped folder, with a manifest that
# mg_restore_test.sh can later prove against a real restore.
#
#   PGHOST=... PGPORT=... PGUSER=... PGDATABASE=... PGPASSFILE=~/.pgpass  mg_backup.sh OUT_DIR [options]
#
#   OUT_DIR                 where the backup folders live (created with mode 700 if missing)
#   --keep N                after a successful backup keep only the newest N backup folders in OUT_DIR
#   --docker                run psql, pg_dump and pg_dumpall from a postgres Docker image
#   --no-docker             use the client tools on this machine, fail if they are missing or too old
#                           (default: local tools when they are at least as new as the server, else Docker)
#   --docker-network NAME   network for the client container, passed to `docker run --network` as it is: a
#                           network name, `host`, or `container:NAME` to share the database container's network
#   --image IMAGE           client image (default: postgres:<server major>-alpine)
#   --quiet                 print errors only
#
# The connection comes from the standard libpq environment and nothing else: PGHOST, PGPORT, PGUSER, PGDATABASE,
# and PGPASSWORD or PGPASSFILE (or ~/.pgpass). There is no option for a password, so none can end up in the
# process list, and this script never prints one. Connect as the owner of schema mg (or a role that can read
# every table of it).
#
# What is written, in OUT_DIR/mg-backup-<UTC time>/ (folder 700, files 600):
#   db.dump        pg_dump --format=custom of the whole database
#   roles.sql      pg_dumpall --roles-only --no-role-passwords: roles and memberships, WITHOUT passwords
#   manifest.json  time, versions, size and sha256 of the two files, and the state of the database at the time of
#                  the dump: row counts, checksums over notes, proposals and decisions, the objects of schema mg
#
# THE DUMP HOLDS EVERY NOTE OF EVERY SCOPE IN CLEAR TEXT, and every proposal. Store OUT_DIR like the vault itself
# (same disk encryption, same access), and encrypt it before it leaves the machine.
#
# Exit codes: 0 a complete backup was written; 1 it failed (nothing is left behind); 2 usage.
set -eu
umask 077

me=mg_backup
version=0.1

die() {
  echo "$me: error: $*" >&2
  exit 1
}

usage() {
  sed -n '2,/^set -eu$/p' "$0" | sed '$d' | sed 's/^# \{0,1\}//'
}

say() {
  [ "$quiet" -eq 1 ] || echo "$me: $*"
}

out=""
keep=""
mode=auto
docker_network=""
image=""
quiet=0
while [ $# -gt 0 ]; do
  case "$1" in
    --keep) [ $# -ge 2 ] || { usage >&2; exit 2; }; keep=$2; shift 2 ;;
    --keep=*) keep=${1#--keep=}; shift ;;
    --docker) mode=docker; shift ;;
    --no-docker) mode=local; shift ;;
    --docker-network) [ $# -ge 2 ] || { usage >&2; exit 2; }; docker_network=$2; shift 2 ;;
    --docker-network=*) docker_network=${1#--docker-network=}; shift ;;
    --image) [ $# -ge 2 ] || { usage >&2; exit 2; }; image=$2; shift 2 ;;
    --image=*) image=${1#--image=}; shift ;;
    --quiet) quiet=1; shift ;;
    -h | --help) usage; exit 0 ;;
    -*) echo "$me: unknown option $1" >&2; usage >&2; exit 2 ;;
    *) [ -z "$out" ] || { usage >&2; exit 2; }; out=$1; shift ;;
  esac
done
[ -n "$out" ] || { usage >&2; exit 2; }
case "$keep" in
  "") ;;
  *[!0-9]* | 0*) echo "$me: --keep needs a whole number, 1 or more" >&2; exit 2 ;;
esac

# ---- the connection: environment only -------------------------------------------------------------------------
[ -n "${PGDATABASE:-}" ] || die "PGDATABASE is not set (the name of the Memory Gate database)"
case "$PGDATABASE" in
  *[!A-Za-z0-9_.-]*)
    die "PGDATABASE must be a plain database name (letters, digits, _ . -), not a connection string: put the password in PGPASSWORD or PGPASSFILE" ;;
esac
[ -n "${PGUSER:-}" ] || die "PGUSER is not set (the owner of schema mg)"
export PGCONNECT_TIMEOUT="${PGCONNECT_TIMEOUT:-10}"
export PGAPPNAME=mg_backup

have() {
  command -v "$1" >/dev/null 2>&1
}

# ---- the client tools: local or from a Docker image -----------------------------------------------------------
client_host=${PGHOST:-}
add_host=0
passfile=""

docker_setup() {
  have docker || die "docker is not installed, and the local PostgreSQL client tools are missing or older than the server"
  [ -n "${PGHOST:-}" ] || die "PGHOST is not set (with Docker the client runs in a container and needs a host name)"
  case "$PGHOST" in
    /*) die "PGHOST is a socket folder: a client in a container cannot use it. Use --no-docker, or a host name" ;;
  esac
  if [ -z "$docker_network" ]; then
    case "$PGHOST" in
      localhost | 127.0.0.1 | ::1)
        if [ "$(uname -s)" = Linux ]; then
          docker_network=host  # the container shares the host's network: localhost means the same thing
        else
          client_host=host.docker.internal  # Docker Desktop: the name of the machine as seen from a container
          add_host=1
        fi ;;
    esac
  fi
  if [ -z "${PGPASSWORD:-}" ]; then
    passfile=${PGPASSFILE:-$HOME/.pgpass}
    [ -f "$passfile" ] || passfile=""
  fi
}

# client TOOL ARGS...: run a PostgreSQL client tool, here or in the container. The password travels in the
# environment (`-e NAME` copies a variable into the container without putting its value on a command line).
client() {
  if [ "$mode" = local ]; then
    "$@"
    return
  fi
  set -- "$image" "$@"
  if [ -n "$passfile" ]; then
    set -- -e PGPASSFILE=/run/mg-pgpass -v "$passfile:/run/mg-pgpass:ro" "$@"
  fi
  if [ -n "$docker_network" ]; then
    set -- --network "$docker_network" "$@"
  fi
  if [ "$add_host" -eq 1 ]; then
    set -- --add-host host.docker.internal:host-gateway "$@"
  fi
  PGHOST=$client_host docker run --rm -i --user "$(id -u):$(id -g)" -e HOME=/tmp \
    -e PGHOST -e PGPORT -e PGUSER -e PGPASSWORD -e PGDATABASE -e PGSSLMODE -e PGSSLROOTCERT \
    -e PGCONNECT_TIMEOUT -e PGAPPNAME "$@"
}

sql() {
  client psql -X -At -q --no-password -v ON_ERROR_STOP=1 "$@"
}

local_major() {
  pg_dump --version 2>/dev/null | sed -n 's/^.*) \([0-9][0-9]*\).*$/\1/p'
}

if [ "$mode" = auto ]; then
  if have psql && have pg_dump && have pg_dumpall; then mode=local; else mode=docker; fi
  chosen=auto
else
  chosen=$mode
fi
given_image=$image
if [ "$mode" = docker ]; then
  docker_setup
  [ -n "$image" ] || image=postgres:17-alpine  # any version of psql can ask the server which version it is
elif ! { have psql && have pg_dump && have pg_dumpall; }; then
  die "psql, pg_dump and pg_dumpall are not all installed (use --docker)"
fi

server_num=$(sql -c 'SHOW server_version_num') || die "cannot connect to the database (check PGHOST, PGPORT, PGUSER, PGDATABASE and the password in PGPASSWORD or PGPASSFILE)"
case "$server_num" in
  "" | *[!0-9]*) die "the server did not answer with a version number" ;;
esac
server_major=$((server_num / 10000))
[ "$server_major" -ge 16 ] || die "Memory Gate needs PostgreSQL 16 or later (the server is $server_major)"

if [ "$mode" = local ] && [ "$(local_major)" -lt "$server_major" ] 2>/dev/null; then
  [ "$chosen" = auto ] || die "the local pg_dump ($(local_major)) is older than the server ($server_major): install a newer client or use --docker"
  mode=docker
  docker_setup
fi
if [ "$mode" = docker ] && [ -z "$given_image" ]; then
  image=postgres:$server_major-alpine
fi

server_version=$(sql -c 'SHOW server_version' | sed 's/ .*//')
case "$server_version" in
  *[!0-9A-Za-z.]*) server_version=$server_major ;;
esac
dump_version=$(client pg_dump --version | sed -n 's/^.*) \([0-9][0-9.]*\).*$/\1/p')
dump_major=${dump_version%%.*}
case "$dump_major" in
  "" | *[!0-9]*) die "cannot tell the version of pg_dump" ;;
esac
[ "$dump_major" -ge "$server_major" ] || die "pg_dump $dump_major is older than the server ($server_major)"
if ! sql -c "SELECT 1 FROM pg_catalog.pg_namespace WHERE nspname = 'mg'" | grep -q 1; then
  die "database $PGDATABASE has no schema mg: this is not a Memory Gate database"
fi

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

sha256_of() {
  if have sha256sum; then
    sha256sum <"$1" | cut -d' ' -f1
  elif have shasum; then
    shasum -a 256 <"$1" | cut -d' ' -f1
  elif have openssl; then
    openssl dgst -sha256 -r <"$1" | cut -d' ' -f1
  else
    die "no sha256 tool found (sha256sum, shasum or openssl)"
  fi
}

bytes_of() {
  wc -c <"$1" | tr -d ' '
}

# ---- the backup -----------------------------------------------------------------------------------------------
mkdir -p "$out"
if [ ! -d "$out" ] || [ ! -w "$out" ]; then
  die "cannot write to $out"
fi
stamp=$(date -u +%Y%m%dT%H%M%SZ)
final=$out/mg-backup-$stamp
work=$out/.mg-backup-$stamp.partial.$$
[ ! -e "$final" ] || die "$final already exists (two backups in the same second?)"

# shellcheck disable=SC2317,SC2329  # called by the EXIT trap (SC2317 is what older shellcheck versions say)
cleanup() {
  rm -rf "$work"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM HUP
mkdir -m 700 "$work"

# The dump has its own snapshot, so the state is read before and after it: when the two agree, the dump is of
# that state too (or the restore test will say otherwise). A database changed in between is dumped again.
attempt=1
while :; do
  state_query | sql >"$work/state.before" || die "cannot read the state of the database"
  client pg_dump --format=custom --no-password >"$work/db.dump" || die "pg_dump failed"
  state_query | sql >"$work/state" || die "cannot read the state of the database"
  if cmp -s "$work/state.before" "$work/state"; then
    break
  fi
  [ "$attempt" -lt 3 ] || die "the database kept changing during the dump (3 attempts): try again when the sync and the writer are idle"
  attempt=$((attempt + 1))
done
rm -f "$work/state.before"
if [ "$(grep -c '^[a-z0-9_]*=[0-9a-f]*$' "$work/state")" -ne 16 ] || [ "$(wc -l <"$work/state" | tr -d ' ')" -ne 16 ]; then
  die "the state of the database could not be read completely"
fi
client pg_dumpall --roles-only --no-role-passwords --no-password --database="$PGDATABASE" >"$work/roles.sql" \
  || die "pg_dumpall failed"
if [ ! -s "$work/db.dump" ] || [ ! -s "$work/roles.sql" ]; then
  die "a dump came out empty"
fi

{
  echo '{'
  echo '  "format": 1,'
  echo "  \"tool\": \"memory-gate kit mg_backup.sh $version\","
  echo "  \"created_utc\": \"$(date -u +%Y-%m-%dT%H:%M:%SZ)\","
  echo "  \"database\": \"$PGDATABASE\","
  echo "  \"server_version\": \"$server_version\","
  echo "  \"server_major\": $server_major,"
  echo "  \"pg_dump_major\": $dump_major,"
  echo '  "files": {'
  echo "    \"db.dump\": {\"bytes\": $(bytes_of "$work/db.dump"), \"sha256\": \"$(sha256_of "$work/db.dump")\"},"
  echo "    \"roles.sql\": {\"bytes\": $(bytes_of "$work/roles.sql"), \"sha256\": \"$(sha256_of "$work/roles.sql")\"}"
  echo '  },'
  echo '  "state": {'
  sed -e 's/^\([a-z0-9_]*_sha256\)=\([0-9a-f]*\)$/    "\1": "\2"/' \
    -e 's/^\([a-z0-9_]*\)=\([0-9][0-9]*\)$/    "\1": \2/' -e '$!s/$/,/' "$work/state"
  echo '  }'
  echo '}'
} >"$work/manifest.json"

value() {
  sed -n "s/^$1=//p" "$work/state"
}
summary="notes=$(value notes_count) proposals=$(value proposals_count) outcomes=$(value outcomes_count) history=$(value outcome_history_count) scopes=$(value scopes_count) policy_rules=$(value policy_rules_count)"
public=$(value public_grants)
rm -f "$work/state"
chmod 600 "$work/db.dump" "$work/roles.sql" "$work/manifest.json"
chmod 700 "$work"
mv "$work" "$final"
trap - EXIT

if [ "$mode" = docker ]; then tools="docker image $image"; else tools="local tools"; fi
say "PostgreSQL $server_version, database $PGDATABASE, pg_dump $dump_version ($tools)"
say "state: $summary"
say "wrote $final"
if [ "$public" != 0 ]; then
  echo "$me: warning: $public privilege(s) in schema mg are granted to PUBLIC in the live database: run memory-gate-verify" >&2
fi

# ---- retention ------------------------------------------------------------------------------------------------
if [ -n "$keep" ]; then
  total=0
  for dir in "$out"/mg-backup-????????T??????Z; do
    if [ -d "$dir" ] && [ ! -L "$dir" ] && [ -f "$dir/manifest.json" ]; then
      total=$((total + 1))
    fi
  done
  removed=0
  for dir in "$out"/mg-backup-????????T??????Z; do  # the shell lists them oldest first
    if [ $((total - removed)) -le "$keep" ]; then
      break
    fi
    if [ -d "$dir" ] && [ ! -L "$dir" ] && [ -f "$dir/manifest.json" ]; then
      rm -rf "$dir"
      removed=$((removed + 1))
    fi
  done
  say "kept the newest $((total - removed)) backup(s), removed $removed"
fi
