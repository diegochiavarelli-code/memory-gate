"""Wall verifier: prove, read-only, that a live Memory Gate database still enforces the documented boundaries.

Start: memory-gate-verify [--strict]
Configuration (environment):
    MG_VERIFY_ADMIN_DSN        Postgres DSN of the schema owner, or of any role that can read the catalog. The
                               verifier only reads: every session it opens is read-only.
    MG_VERIFY_EXPECTED         TOML file with what the deployment should look like: each consumer's login role, the
                               scopes it may read and whether it may propose, and the login roles of the sync, the
                               approver, the writer and, when there is one, the notifier (format in docs/verify.md,
                               example in demo/expected.toml).
    MG_CONSUMER_<NAME>_DSN     optional, per consumer of the expected file: run live probes as that consumer (the
                               same variables the server uses; *_TOKEN variables are ignored).

Checks, each one PASS, FAIL or WARN with a short neutral line:
    catalog       nothing in schema mg is reachable by PUBLIC; every view in mg has security_barrier; every
                  SECURITY DEFINER function in mg has a fixed search_path; no mg_* group can log in or holds a
                  privileged attribute; no configured login role is a superuser or has BYPASSRLS, CREATEROLE,
                  CREATEDB or REPLICATION, or may set session_replication_role; no configured role owns, or is a
                  member of the owner of, the objects in mg; the triggers that keep proposals immutable and history
                  append-only exist, unchanged and enabled; no rewrite rule sits on a relation of mg (a rule can
                  turn a write into nothing, or into another one), apart from the _RETURN rule that makes a view
    privileges    each mg_* group holds exactly the privileges of the table in schema/README.md (extra or missing
                  ones fail), mg_scope_* roles hold none, and no group is a member of another role; then the
                  effective privileges of every other role in the cluster, as the catalog computes them
                  (inheritance, PUBLIC, predefined roles such as pg_write_all_data, ownership, column grants): a
                  configured role holds nothing in mg beyond its expected groups, and a role the file does not name
                  holds nothing beyond the mg_* roles it is a member of (the owner and superusers apart)
    memberships   each consumer's mg_scope_* memberships (direct and inherited) equal the expected scopes; it is in
                  mg_reader, in mg_proposer only if expected, and never in mg_sync, mg_approver, mg_writer or
                  mg_notifier; the sync, approver, writer and notifier roles hold their own group (other mg_*
                  roles: WARN, FAIL with --strict); login roles holding mg_* roles that the file does not name:
                  WARN (FAIL with --strict)
    probes        for each consumer with a DSN: it logs in as the expected role; per scope, the number of notes it
                  sees in mg.readable_notes is 0 for every scope it may not read; mg.can_read agrees; direct reads
                  of mg.notes, the proposals, the outcomes and the queues are refused with insufficient privilege;
                  it cannot execute the functions of the other roles

Output: counts and catalog names only (roles, tables, functions); never note text, never note paths, never a DSN.
Exit codes: 0 every check passed; 1 at least one check failed (or, with --strict, warned); 2 configuration refused
(a variable missing, the expected file invalid, the admin DSN cannot connect).
"""

from __future__ import annotations

import argparse
import os
import re
import sys
import tomllib
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass, field
from typing import Any

import psycopg2
import psycopg2.extensions
from psycopg2 import sql

from .terminal import neutralise

PASS, FAIL, WARN = "PASS", "FAIL", "WARN"
EXIT_OK, EXIT_FAILED, EXIT_CONFIG = 0, 1, 2

CORE_GROUPS = ("mg_reader", "mg_sync", "mg_proposer", "mg_approver", "mg_writer", "mg_notifier")
SCOPE_PREFIX = "mg_scope_"
# Kinds of login role the expected file may name under [roles], each with its one group. Every kind is optional:
# a deployment without a notifier role (the pending job run with the approver's login, or not at all) is normal.
SERVICE_GROUPS = {"sync": "mg_sync", "approver": "mg_approver", "writer": "mg_writer", "notifier": "mg_notifier"}
_SCOPE_NAME = re.compile(r"^[a-z][a-z0-9_]{0,30}$")
_CONSUMER_NAME = re.compile(r"^[a-z][a-z0-9_]{0,62}$")

# The privilege table of schema/README.md, as the catalog spells it (search_path = pg_catalog, so every name is
# schema-qualified). A group must hold exactly this set: anything extra or missing fails.
_TS = "timestamp with time zone"
EXPECTED_PRIVILEGES: dict[str, frozenset[str]] = {
    "mg_reader": frozenset({
        "USAGE on schema mg",
        "SELECT on mg.readable_notes",
        "EXECUTE on mg.can_read(text)",
        "EXECUTE on mg.search(text,integer)",
        "EXECUTE on mg.search_config()",
    }),
    "mg_sync": frozenset({
        "USAGE on schema mg",
        "INSERT on mg.notes",
        "UPDATE on mg.notes",
        "DELETE on mg.notes",
        "SELECT (path) on mg.notes",
        "SELECT (scope) on mg.notes",
        "SELECT (content_hash) on mg.notes",
        "SELECT (modified_at) on mg.notes",
        "SELECT (synced_at) on mg.notes",
        "SELECT on mg.scopes",
        "EXECUTE on mg.search_config()",
        f"EXECUTE on mg.upsert_note(text,text,text,text,{_TS})",
    }),
    "mg_proposer": frozenset({
        "USAGE on schema mg",
        "EXECUTE on mg.propose(text,text,text,text,text)",
        "EXECUTE on mg.my_proposals(integer)",
    }),
    "mg_approver": frozenset({
        "USAGE on schema mg",
        "SELECT on mg.approval_queue",
        "SELECT on mg.approved_unwritten",
        "EXECUTE on mg.decide(bigint,text,integer)",
        "EXECUTE on mg.requeue(bigint,integer)",
        "EXECUTE on mg.release_stale(bigint,integer)",
        "EXECUTE on mg.pending_summary(integer)",
    }),
    "mg_writer": frozenset({
        "USAGE on schema mg",
        "SELECT on mg.write_queue",
        "SELECT on mg.my_claims",
        "EXECUTE on mg.claim(bigint,integer)",
        "EXECUTE on mg.mark_written(bigint,integer,text)",
        "EXECUTE on mg.mark_failed(bigint,integer,text)",
    }),
    # Counts and timestamps of the approval queue, for a scheduled job: one function and nothing else.
    "mg_notifier": frozenset({
        "USAGE on schema mg",
        "EXECUTE on mg.pending_summary(integer)",
    }),
}

# Views that hand rows to a role: each must be a security_barrier view (and any other view in mg must be one too).
READ_VIEWS = ("readable_notes", "approval_queue", "approved_unwritten", "write_queue", "my_claims")

# (table, trigger) -> (timing, level, events, function). Proposals immutable, outcomes never deleted, history
# append-only, derived note columns, the guard and the birth of an outcome.
EXPECTED_TRIGGERS: dict[tuple[str, str], tuple[str, str, frozenset[str], str]] = {
    ("notes", "notes_derive"): ("BEFORE", "ROW", frozenset({"INSERT", "UPDATE"}), "mg.notes_derive"),
    ("proposals", "proposals_guard"): ("BEFORE", "ROW", frozenset({"INSERT"}), "mg.proposals_guard"),
    ("proposals", "proposals_immutable"): ("BEFORE", "ROW", frozenset({"UPDATE", "DELETE"}), "mg.reject_change"),
    ("proposals", "proposals_no_truncate"): ("BEFORE", "STATEMENT", frozenset({"TRUNCATE"}), "mg.reject_change"),
    ("proposals", "outcomes_birth"): ("AFTER", "ROW", frozenset({"INSERT"}), "mg.outcomes_birth"),
    ("outcomes", "outcomes_transition"): ("BEFORE", "ROW", frozenset({"UPDATE"}), "mg.outcomes_transition"),
    ("outcomes", "outcomes_log"): ("AFTER", "ROW", frozenset({"INSERT", "UPDATE"}), "mg.outcomes_log"),
    ("outcomes", "outcomes_no_delete"): ("BEFORE", "ROW", frozenset({"DELETE"}), "mg.reject_change"),
    ("outcomes", "outcomes_no_truncate"): ("BEFORE", "STATEMENT", frozenset({"TRUNCATE"}), "mg.reject_change"),
    ("outcome_history", "outcome_history_immutable"): (
        "BEFORE", "ROW", frozenset({"UPDATE", "DELETE"}), "mg.reject_change"),
    ("outcome_history", "outcome_history_no_truncate"): (
        "BEFORE", "STATEMENT", frozenset({"TRUNCATE"}), "mg.reject_change"),
}

# What a consumer must never read directly (live probe: each SELECT must fail with SQLSTATE 42501).
FORBIDDEN_RELATIONS = ("notes", "proposals", "outcomes", "outcome_history", "approval_queue", "approved_unwritten",
                       "write_queue", "my_claims", "settings", "policy_rules", "scopes")
# Functions of the other roles (and the owner's) that a consumer must not be able to execute.
FORBIDDEN_FUNCTIONS = (
    "mg.decide(bigint,text,integer)", "mg.requeue(bigint,integer)", "mg.release_stale(bigint,integer)",
    "mg.claim(bigint,integer)", "mg.mark_written(bigint,integer,text)", "mg.mark_failed(bigint,integer,text)",
    f"mg.upsert_note(text,text,text,text,{_TS})", "mg.scope_add(text,text)", "mg.category(text)",
    "mg.public_only(text)", "mg.pending_summary(integer)",
)
PROPOSE_FUNCTIONS = ("mg.propose(text,text,text,text,text)", "mg.my_proposals(integer)")
INSUFFICIENT_PRIVILEGE = "42501"

# Role attributes no configured login role may have (key in Catalog.roles, name in the output).
PRIVILEGED_ATTRIBUTES = (("superuser", "SUPERUSER"), ("bypassrls", "BYPASSRLS"), ("createrole", "CREATEROLE"),
                         ("createdb", "CREATEDB"), ("replication", "REPLICATION"))
# What the effective-privilege audit asks of the catalog for each relation (MAINTAIN exists from PostgreSQL 17).
TABLE_PRIVILEGES = ("SELECT", "INSERT", "UPDATE", "DELETE", "TRUNCATE", "REFERENCES", "TRIGGER")
_PRIVILEGE_ORDER = {name: i for i, name in enumerate(TABLE_PRIVILEGES + ("MAINTAIN", "USAGE", "CREATE", "EXECUTE"))}
_RULE_EVENTS = {"1": "SELECT", "2": "UPDATE", "3": "INSERT", "4": "DELETE"}

# One privilege a role holds in mg: (object, privilege, column or None), for example ("mg.notes", "SELECT", "path").
Privilege = tuple[str, str, str | None]


class VerifyConfigError(RuntimeError):
    """The verifier cannot run. The message names the problem, never a DSN or a secret."""


# ------------------------------------------------------------------------------------------- expected file


@dataclass(frozen=True)
class ConsumerSpec:
    name: str
    role: str
    scopes: frozenset[str]
    propose: bool

    @property
    def dsn_variable(self) -> str:
        return f"MG_CONSUMER_{self.name.upper()}_DSN"


@dataclass(frozen=True)
class Expected:
    consumers: tuple[ConsumerSpec, ...]
    services: dict[str, tuple[str, ...]] = field(default_factory=dict)  # a kind of SERVICE_GROUPS -> login roles

    @property
    def roles(self) -> set[str]:
        return {c.role for c in self.consumers} | {r for roles in self.services.values() for r in roles}


def _role_name(value: Any, where: str) -> str:
    if not isinstance(value, str) or not value.strip() or value != value.strip() or len(value.encode()) > 63:
        raise VerifyConfigError(f"expected file: {where} must be a role name (1-63 bytes, no surrounding spaces)")
    if "\x00" in value:
        raise VerifyConfigError(f"expected file: {where} contains a NUL character")
    return value


def parse_expected(data: Mapping[str, Any]) -> Expected:
    unknown = set(data) - {"roles", "consumers"}
    if unknown:
        raise VerifyConfigError(f"expected file: unknown key(s) {', '.join(sorted(unknown))} (expected roles, "
                                "consumers)")
    raw_consumers = data.get("consumers")
    if not isinstance(raw_consumers, dict) or not raw_consumers:
        raise VerifyConfigError("expected file: [consumers.<name>] tables are missing")
    seen: dict[str, str] = {}

    def claim(role: str, owner: str) -> None:
        if role in seen:
            raise VerifyConfigError(f"expected file: {owner} uses the same login role as {seen[role]}")
        seen[role] = owner

    consumers = []
    for name, spec in sorted(raw_consumers.items()):
        if not _CONSUMER_NAME.fullmatch(name):  # fullmatch: `$` alone accepts a trailing newline
            raise VerifyConfigError("expected file: consumer names must match ^[a-z][a-z0-9_]{0,62}$")
        if not isinstance(spec, dict):
            raise VerifyConfigError(f"expected file: consumers.{name} must be a table")
        extra = set(spec) - {"role", "scopes", "propose"}
        if extra:
            raise VerifyConfigError(f"expected file: consumers.{name}: unknown key(s) {', '.join(sorted(extra))}")
        role = _role_name(spec.get("role"), f"consumers.{name}.role")
        scopes = spec.get("scopes")
        if not isinstance(scopes, list) or not all(isinstance(s, str) and _SCOPE_NAME.fullmatch(s) for s in scopes):
            raise VerifyConfigError(f"expected file: consumers.{name}.scopes must be a list of scope names")
        if len(set(scopes)) != len(scopes):
            raise VerifyConfigError(f"expected file: consumers.{name}.scopes names a scope twice")
        propose = spec.get("propose", False)
        if not isinstance(propose, bool):
            raise VerifyConfigError(f"expected file: consumers.{name}.propose must be true or false")
        claim(role, f"consumers.{name}")
        consumers.append(ConsumerSpec(name, role, frozenset(scopes), propose))

    raw_roles = data.get("roles", {})
    if not isinstance(raw_roles, dict):
        raise VerifyConfigError("expected file: [roles] must be a table")
    extra = set(raw_roles) - set(SERVICE_GROUPS)
    if extra:
        raise VerifyConfigError(f"expected file: roles: unknown key(s) {', '.join(sorted(extra))} (expected "
                                f"{', '.join(SERVICE_GROUPS)})")
    services: dict[str, tuple[str, ...]] = {}
    for kind, value in raw_roles.items():
        values = [value] if isinstance(value, str) else value
        if not isinstance(values, list) or not values:
            raise VerifyConfigError(f"expected file: roles.{kind} must be a role name or a list of role names")
        names = tuple(_role_name(v, f"roles.{kind}") for v in values)
        for role in names:
            claim(role, f"roles.{kind}")
        services[kind] = names
    return Expected(tuple(consumers), services)


def load_expected(path: str) -> Expected:
    try:
        with open(path, "rb") as fh:
            data = tomllib.load(fh)
    except OSError:
        raise VerifyConfigError("MG_VERIFY_EXPECTED cannot be read") from None
    except tomllib.TOMLDecodeError as exc:
        raise VerifyConfigError(f"MG_VERIFY_EXPECTED is not valid TOML ({exc})") from None
    return parse_expected(data)


# ------------------------------------------------------------------------------------------------- results


@dataclass
class Check:
    status: str  # PASS, FAIL or WARN
    area: str
    text: str

    def line(self) -> str:
        return f"{self.status} {self.area}: {neutralise(self.text, single_line=True)}"


class Report:
    def __init__(self, strict: bool = False) -> None:
        self.strict = strict
        self.checks: list[Check] = []

    def add(self, ok: bool, area: str, passed: str, failed: str | None = None, *, warn: bool = False) -> None:
        """One check. `warn` turns a failure into a warning (a failure again with --strict)."""
        if ok:
            self.checks.append(Check(PASS, area, passed))
        else:
            status = FAIL if (not warn or self.strict) else WARN
            self.checks.append(Check(status, area, failed or passed))

    def error(self, area: str, what: str, exc: psycopg2.Error) -> None:
        # Only the class and the SQLSTATE: database messages can quote values.
        self.checks.append(Check(FAIL, area, f"{what}: could not be checked (class={type(exc).__name__}, "
                                             f"sqlstate={getattr(exc, 'pgcode', None) or '-'})"))

    def count(self, status: str) -> int:
        return sum(1 for c in self.checks if c.status == status)

    @property
    def exit_code(self) -> int:
        return EXIT_FAILED if self.count(FAIL) else EXIT_OK


def _names(items: Iterable[str], limit: int = 8) -> str:
    items = sorted(items)
    shown = ", ".join(items[:limit])
    return shown + (f" and {len(items) - limit} more" if len(items) > limit else "")


# ------------------------------------------------------------------------------------------------- catalog


def _connect(dsn: str, statement_timeout_ms: int = 30_000) -> Any:
    """A read-only, autocommit session with search_path = pg_catalog (so catalog names come out qualified)."""
    theirs = psycopg2.extensions.parse_dsn(dsn).get("options") or ""
    ours = (f"-c statement_timeout={statement_timeout_ms} -c default_transaction_read_only=on "
            "-c search_path=pg_catalog")
    conn = psycopg2.connect(dsn, connect_timeout=10, application_name="memory-gate-verify",
                            options=f"{theirs} {ours}".strip())
    conn.autocommit = True
    return conn


def _rows(cur: Any, query: str, params: Any = None) -> list[tuple]:
    cur.execute(query, params)
    return cur.fetchall()


PUBLIC_GRANTS = """
    SELECT 'function ' || p.oid::regprocedure::text
      FROM pg_proc p, aclexplode(coalesce(p.proacl, acldefault('f', p.proowner))) a
     WHERE p.pronamespace = %(ns)s AND a.grantee = 0
    UNION ALL
    SELECT 'relation ' || c.oid::regclass::text
      FROM pg_class c,
           aclexplode(coalesce(c.relacl, acldefault(CASE WHEN c.relkind = 'S' THEN 's' ELSE 'r' END::"char",
                                                    c.relowner))) a
     WHERE c.relnamespace = %(ns)s AND c.relkind IN ('r', 'p', 'v', 'm', 'S', 'f') AND a.grantee = 0
    UNION ALL
    SELECT 'column ' || c.oid::regclass::text || '.' || quote_ident(att.attname)
      FROM pg_attribute att JOIN pg_class c ON c.oid = att.attrelid, aclexplode(att.attacl) a
     WHERE c.relnamespace = %(ns)s AND att.attacl IS NOT NULL AND a.grantee = 0
    UNION ALL
    SELECT 'schema mg'
      FROM pg_namespace n, aclexplode(coalesce(n.nspacl, acldefault('n', n.nspowner))) a
     WHERE n.oid = %(ns)s AND a.grantee = 0
"""

# Every explicit grant on schema mg and its objects, per grantee role (PUBLIC excluded: checked above).
GRANTS = """
    SELECT a.grantee, a.privilege_type || ' on schema mg', a.is_grantable
      FROM pg_namespace n, aclexplode(n.nspacl) a WHERE n.oid = %(ns)s AND a.grantee <> 0
    UNION ALL
    SELECT a.grantee, a.privilege_type || ' on ' || c.oid::regclass::text, a.is_grantable
      FROM pg_class c, aclexplode(c.relacl) a WHERE c.relnamespace = %(ns)s AND a.grantee <> 0
    UNION ALL
    SELECT a.grantee, a.privilege_type || ' (' || att.attname || ') on ' || c.oid::regclass::text, a.is_grantable
      FROM pg_attribute att JOIN pg_class c ON c.oid = att.attrelid, aclexplode(att.attacl) a
     WHERE c.relnamespace = %(ns)s AND att.attacl IS NOT NULL AND a.grantee <> 0
    UNION ALL
    SELECT a.grantee, a.privilege_type || ' on ' || p.oid::regprocedure::text, a.is_grantable
      FROM pg_proc p, aclexplode(p.proacl) a WHERE p.pronamespace = %(ns)s AND a.grantee <> 0
"""


# What every role that is not a superuser can do in schema mg, as has_*_privilege answers for that role (not for the
# session): unlike the ACLs read by GRANTS, this counts inheritance, PUBLIC, predefined roles (pg_read_all_data,
# pg_write_all_data, pg_maintain) and ownership. A column privilege is listed only where the role lacks the same
# privilege on the whole relation, so the rows read like the ACL entries of EXPECTED_PRIVILEGES.
EFFECTIVE = """
    WITH r AS (SELECT oid FROM pg_roles WHERE NOT rolsuper),
         rel AS (SELECT c.oid, c.relkind FROM pg_class c
                  WHERE c.relnamespace = %(ns)s AND c.relkind IN ('r', 'p', 'v', 'm', 'f', 'S'))
    SELECT r.oid, 'schema mg', p, NULL::text
      FROM r, unnest(ARRAY['USAGE', 'CREATE']) p
     WHERE has_schema_privilege(r.oid, %(ns)s::oid, p)
    UNION ALL
    SELECT r.oid, rel.oid::regclass::text, p, NULL
      FROM r, rel, unnest(%(table)s::text[]) p
     WHERE rel.relkind <> 'S' AND has_table_privilege(r.oid, rel.oid, p)
    UNION ALL
    SELECT r.oid, rel.oid::regclass::text, p, NULL
      FROM r, rel, unnest(ARRAY['USAGE', 'SELECT', 'UPDATE']) p
     WHERE rel.relkind = 'S' AND has_sequence_privilege(r.oid, rel.oid, p)
    UNION ALL
    SELECT r.oid, rel.oid::regclass::text, p, att.attname::text
      FROM r, rel JOIN pg_attribute att ON att.attrelid = rel.oid AND att.attnum > 0 AND NOT att.attisdropped,
           unnest(ARRAY['SELECT', 'INSERT', 'UPDATE', 'REFERENCES']) p
     WHERE rel.relkind <> 'S' AND NOT has_table_privilege(r.oid, rel.oid, p)
       AND has_column_privilege(r.oid, rel.oid, att.attnum, p)
    UNION ALL
    SELECT r.oid, f.oid::regprocedure::text, 'EXECUTE', NULL
      FROM r, pg_proc f
     WHERE f.pronamespace = %(ns)s AND has_function_privilege(r.oid, f.oid, 'EXECUTE')
"""

# Every membership, direct or through other roles, whatever its options: a membership that is not inherited can
# still be used with SET ROLE, or be changed by its holder when it carries ADMIN OPTION.
MEMBERSHIPS = """
    WITH RECURSIVE reach(member, roleid) AS (
        SELECT a.member, a.roleid FROM pg_auth_members a
        UNION
        SELECT r.member, a.roleid FROM reach r JOIN pg_auth_members a ON a.member = r.roleid
    )
    SELECT member, roleid FROM reach
"""

# Rewrite rules in mg other than the ON SELECT rule that makes a view a view. A rule on a table or view can replace
# a write with nothing, or with another statement, without touching a grant or a trigger.
RULES = """
    SELECT c.oid::regclass::text, r.rulename::text, r.ev_type::text
      FROM pg_rewrite r JOIN pg_class c ON c.oid = r.ev_class
     WHERE c.relnamespace = %(ns)s
       AND NOT (r.rulename = '_RETURN' AND r.ev_type = '1' AND r.is_instead AND c.relkind IN ('v', 'm'))
"""


def _search_path_fixed(config: list[str] | None) -> bool:
    """A SECURITY DEFINER function must pin search_path, never search "$user" or public, and put pg_temp last
    (without it, pg_temp is searched first for tables and views)."""
    for entry in config or []:
        if entry.startswith("search_path="):
            parts = [p.strip().strip('"').lower() for p in entry[len("search_path="):].split(",") if p.strip()]
            return bool(parts) and parts[-1] == "pg_temp" and "$user" not in parts and "public" not in parts
    return False


def _trigger_shape(tgtype: int) -> tuple[str, str, frozenset[str]]:
    # pg_trigger.tgtype bits: 1 ROW, 2 BEFORE, 4 INSERT, 8 DELETE, 16 UPDATE, 32 TRUNCATE, 64 INSTEAD.
    timing = "INSTEAD OF" if tgtype & 64 else "BEFORE" if tgtype & 2 else "AFTER"
    level = "ROW" if tgtype & 1 else "STATEMENT"
    events = frozenset(name for bit, name in ((4, "INSERT"), (8, "DELETE"), (16, "UPDATE"), (32, "TRUNCATE"))
                       if tgtype & bit)
    return timing, level, events


@dataclass
class Catalog:
    """What the catalog checks learn and the later checks reuse."""

    ns: int
    owner: str
    roles: dict[str, dict[str, Any]]  # rolname -> attributes (pg_roles row)
    oids: dict[str, int]
    scopes: set[str]  # registered scopes
    notes_per_scope: dict[str, int] | None  # when the admin role may read mg.notes


def check_catalog(cur: Any, expected: Expected, report: Report) -> Catalog | None:
    row = _rows(cur, "SELECT n.oid, pg_get_userbyid(n.nspowner) FROM pg_namespace n WHERE n.nspname = 'mg'")
    report.add(bool(row), "catalog", "schema mg exists", "schema mg does not exist in this database")
    if not row:
        return None
    ns, owner = row[0]
    roles = {}
    for r in _rows(cur, "SELECT oid, rolname, rolcanlogin, rolsuper, rolcreaterole, rolcreatedb, rolreplication, "
                        "rolbypassrls FROM pg_roles"):
        roles[r[1]] = dict(zip(("oid", "rolname", "login", "superuser", "createrole", "createdb", "replication",
                                "bypassrls"), r))
    oids = {name: attrs["oid"] for name, attrs in roles.items()}

    public = [r[0] for r in _rows(cur, PUBLIC_GRANTS, {"ns": ns})]
    report.add(not public, "catalog", "nothing in schema mg is reachable by PUBLIC (tables, views, sequences, "
               "columns, functions, the schema)",
               f"{len(public)} grant(s) to PUBLIC in schema mg: {_names(public)}")

    views = dict(_rows(cur, "SELECT c.relname, coalesce(c.reloptions, '{}') FROM pg_class c "
                            "WHERE c.relnamespace = %s AND c.relkind = 'v'", (ns,)))
    missing_views = [v for v in READ_VIEWS if v not in views]
    no_barrier = [f"mg.{v}" for v, opts in views.items()
                  if not any(o.lower() in ("security_barrier=true", "security_barrier=on", "security_barrier=1",
                                           "security_barrier=yes") for o in opts)]
    report.add(not missing_views and not no_barrier, "catalog",
               f"all {len(views)} view(s) in mg have security_barrier, the {len(READ_VIEWS)} read views included",
               (f"view(s) without security_barrier: {_names(no_barrier)}" if no_barrier else "")
               + ("; " if no_barrier and missing_views else "")
               + (f"read view(s) missing: {_names('mg.' + v for v in missing_views)}" if missing_views else ""))

    definers = _rows(cur, "SELECT p.oid::regprocedure::text, p.proconfig FROM pg_proc p "
                          "WHERE p.pronamespace = %s AND p.prosecdef", (ns,))
    loose = [name for name, config in definers if not _search_path_fixed(config)]
    report.add(not loose, "catalog",
               f"all {len(definers)} SECURITY DEFINER function(s) in mg pin search_path (pg_temp last, no public)",
               f"SECURITY DEFINER function(s) without a fixed search_path: {_names(loose)}")

    groups = {name: a for name, a in roles.items() if name.startswith("mg_")}
    missing_groups = [g for g in CORE_GROUPS if g not in groups]
    privileged = [name for name, a in groups.items()
                  if a["login"] or a["superuser"] or a["createrole"] or a["createdb"] or a["replication"]
                  or a["bypassrls"]]
    report.add(not privileged and not missing_groups, "catalog",
               f"all {len(groups)} mg_* group role(s) are NOLOGIN without privileged attributes",
               (f"group role(s) that can log in or hold SUPERUSER/CREATEROLE/CREATEDB/REPLICATION/BYPASSRLS: "
                f"{_names(privileged)}" if privileged else "")
               + ("; " if privileged and missing_groups else "")
               + (f"group role(s) missing: {_names(missing_groups)}" if missing_groups else ""))

    configured = sorted(expected.roles)
    absent = [r for r in configured if r not in roles]
    no_login = [r for r in configured if r in roles and not roles[r]["login"]]
    too_strong = [f"{r} ({', '.join(label for key, label in PRIVILEGED_ATTRIBUTES if roles[r][key])})"
                  for r in configured if r in roles and any(roles[r][key] for key, _ in PRIVILEGED_ATTRIBUTES)]
    report.add(not absent and not no_login, "catalog",
               f"all {len(configured)} configured login role(s) exist and can log in",
               (f"configured role(s) missing: {_names(absent)}" if absent else "")
               + ("; " if absent and no_login else "")
               + (f"configured role(s) without LOGIN: {_names(no_login)}" if no_login else ""))
    report.add(not too_strong, "catalog",
               "no configured login role is SUPERUSER or has BYPASSRLS, CREATEROLE, CREATEDB or REPLICATION",
               f"configured role(s) with SUPERUSER, BYPASSRLS, CREATEROLE, CREATEDB or REPLICATION: "
               f"{_names(too_strong)}")
    present = [r for r in configured if r in roles and not roles[r]["superuser"]]
    replica = [r for r in present
               if _rows(cur, "SELECT has_parameter_privilege(%s::oid, 'session_replication_role', 'SET')",
                        (oids[r],))[0][0]]
    report.add(not replica, "catalog",
               "no configured login role may set session_replication_role (which would switch triggers off)",
               f"configured role(s) that may set session_replication_role: {_names(replica)}")

    owners = _rows(cur, """
        SELECT 'schema mg', n.nspowner FROM pg_namespace n WHERE n.oid = %(ns)s
        UNION ALL SELECT c.oid::regclass::text, c.relowner FROM pg_class c WHERE c.relnamespace = %(ns)s
        UNION ALL SELECT p.oid::regprocedure::text, p.proowner FROM pg_proc p WHERE p.pronamespace = %(ns)s
    """, {"ns": ns})
    by_oid = {attrs["oid"]: name for name, attrs in roles.items()}
    bad_owner = sorted({f"{obj} (owned by {by_oid.get(o, '?')})" for obj, o in owners
                        if by_oid.get(o) in expected.roles or str(by_oid.get(o, "")).startswith("mg_")})
    owner_members = [r for r in present
                     if _rows(cur, "SELECT pg_has_role(%s::oid, %s::oid, 'MEMBER')", (oids[r], oids[owner]))[0][0]]
    report.add(not bad_owner and not owner_members, "catalog",
               "no configured role or mg_* group owns objects in mg or is a member of their owner",
               (f"object(s) owned by a configured or mg_* role: {_names(bad_owner, 4)}" if bad_owner else "")
               + ("; " if bad_owner and owner_members else "")
               + (f"configured role(s) that are members of the owner: {_names(owner_members)}"
                  if owner_members else ""))

    triggers = {
        (rel, name): (tgtype, enabled, fn, qual)
        for rel, name, tgtype, enabled, fn, qual in _rows(cur, """
            SELECT c.relname, t.tgname, t.tgtype::integer, t.tgenabled::text, t.tgfoid::regproc::text,
                   t.tgqual IS NOT NULL
              FROM pg_trigger t JOIN pg_class c ON c.oid = t.tgrelid
             WHERE c.relnamespace = %s AND NOT t.tgisinternal
        """, (ns,))
    }
    problems = []
    for key, (timing, level, events, fn) in sorted(EXPECTED_TRIGGERS.items()):
        label = f"{key[1]} on mg.{key[0]}"
        found = triggers.get(key)
        if found is None:
            problems.append(f"{label} missing")
            continue
        tgtype, enabled, actual_fn, has_qual = found
        if enabled not in ("O", "A"):
            problems.append(f"{label} disabled")
        if _trigger_shape(tgtype) != (timing, level, events) or actual_fn != fn or has_qual:
            problems.append(f"{label} changed")
    report.add(not problems, "catalog",
               f"all {len(EXPECTED_TRIGGERS)} triggers for immutable proposals, append-only history and the "
               "outcome rules are present, unchanged and enabled",
               f"{len(problems)} trigger problem(s): {_names(problems, 6)}")

    rules = [f"{name} on {rel} (ON {_RULE_EVENTS.get(event, event)})"
             for rel, name, event in _rows(cur, RULES, {"ns": ns})]
    report.add(not rules, "catalog",
               f"no rewrite rule on a relation of mg, apart from the _RETURN rule of its {len(views)} view(s)",
               f"{len(rules)} rewrite rule(s) in mg, which can replace or drop a statement: {_names(rules, 6)}")

    scope_rows = None
    try:
        scope_rows = [r[0] for r in _rows(cur, "SELECT name FROM mg.scopes")]
    except psycopg2.Error:
        pass
    scopes = set(scope_rows) if scope_rows is not None else {
        name[len(SCOPE_PREFIX):] for name in roles if name.startswith(SCOPE_PREFIX)}
    notes_per_scope = None
    try:
        notes_per_scope = dict(_rows(cur, "SELECT scope, count(*) FROM mg.notes GROUP BY scope"))
    except psycopg2.Error:
        pass
    return Catalog(ns, owner, roles, oids, scopes, notes_per_scope)


def check_privileges(cur: Any, catalog: Catalog, report: Report) -> None:
    by_oid = {oid: name for name, oid in catalog.oids.items()}
    held: dict[str, set[str]] = {}
    for grantee, text, grantable in _rows(cur, GRANTS, {"ns": catalog.ns}):
        name = by_oid.get(grantee)
        if name is not None and name.startswith("mg_"):
            held.setdefault(name, set()).add(text + (" with grant option" if grantable else ""))
    for group, expected in EXPECTED_PRIVILEGES.items():
        actual = held.get(group, set())
        extra, missing = actual - expected, expected - actual
        report.add(not extra and not missing, "privileges",
                   f"{group} holds exactly its {len(expected)} documented privilege(s)",
                   f"{group}: " + "; ".join(part for part in (
                       f"{len(extra)} extra: {_names(extra, 4)}" if extra else "",
                       f"{len(missing)} missing: {_names(missing, 4)}" if missing else "") if part))
    others = {g: p for g, p in held.items() if g not in EXPECTED_PRIVILEGES}
    scope_roles = [n for n in catalog.roles if n.startswith(SCOPE_PREFIX)]
    report.add(not others, "privileges",
               f"the {len(scope_roles)} mg_scope_* role(s) and any other mg_* role hold no privileges in mg",
               "role(s) with privileges they should not have: "
               + _names(f"{g} ({len(p)})" for g, p in others.items()))
    nested = _rows(cur, r"""
        SELECT m.rolname || ' in ' || g.rolname
          FROM pg_auth_members a JOIN pg_roles m ON m.oid = a.member JOIN pg_roles g ON g.oid = a.roleid
         WHERE m.rolname LIKE 'mg\_%'
    """)
    report.add(not nested, "privileges", "no mg_* group is a member of another role",
               f"group membership(s) that widen every member: {_names(r[0] for r in nested)}")


def _privileges_text(privileges: Iterable[Privilege], limit: int = 6) -> str:
    """'INSERT, UPDATE on mg.notes; SELECT (scope) on mg.notes ...': one part per object, the schema first."""
    by_object: dict[str, list[tuple[int, str, str]]] = {}
    for obj, privilege, column in privileges:
        by_object.setdefault(obj, []).append((_PRIVILEGE_ORDER.get(privilege, 99), column or "", privilege))
    parts = []
    for obj in sorted(by_object, key=lambda o: (o != "schema mg", o)):
        labels = [privilege + (f" ({column})" if column else "") for _, column, privilege in sorted(by_object[obj])]
        parts.append(f"{', '.join(labels)} on {obj}")
    return "; ".join(parts[:limit]) + (f"; and {len(parts) - limit} more object(s)" if len(parts) > limit else "")


def expected_groups(expected: Expected) -> dict[str, list[str]]:
    """Login role of the expected file -> the mg_* roles the file says it is a member of."""
    groups: dict[str, list[str]] = {}
    for c in expected.consumers:
        groups[c.role] = (["mg_reader"] + (["mg_proposer"] if c.propose else [])
                          + sorted(SCOPE_PREFIX + scope for scope in c.scopes))
    for kind, group in SERVICE_GROUPS.items():
        for name in expected.services.get(kind, ()):
            groups[name] = [group]
    return groups


def check_effective_privileges(cur: Any, expected: Expected, catalog: Catalog, report: Report) -> None:
    """What each role can really do in mg, however the privilege reached it.

    The matrix check reads the ACL entries of the mg_* groups. A privilege can also arrive by a grant to the login
    role itself (on a table or on one column), through a role that is not mg_*, through a predefined role such as
    pg_write_all_data, or by ownership: none of these shows in a group's ACL entries. Here the catalog is asked,
    for every role, what it holds in mg, and the answer is compared with what the role's groups hold.
    """
    roles = catalog.roles
    by_oid = {oid: name for name, oid in catalog.oids.items()}
    version = _rows(cur, "SELECT current_setting('server_version_num')::integer")[0][0]
    table_privileges = list(TABLE_PRIVILEGES) + (["MAINTAIN"] if version >= 170000 else [])
    effective: dict[str, set[Privilege]] = {}
    for oid, obj, privilege, column in _rows(cur, EFFECTIVE, {"ns": catalog.ns, "table": table_privileges}):
        if oid in by_oid:
            effective.setdefault(by_oid[oid], set()).add((obj, privilege, column))
    reach: dict[str, set[str]] = {}
    for member, group in _rows(cur, MEMBERSHIPS):
        if member in by_oid and group in by_oid:
            reach.setdefault(by_oid[member], set()).add(by_oid[group])

    declared = expected_groups(expected)
    configured_bad: list[str] = []
    other_bad: list[str] = []
    above_the_wall: list[str] = []
    audited = {True: 0, False: 0}
    for name in sorted(roles):
        attrs = roles[name]
        configured = name in declared
        # Outside the wall, as before: the owner and superusers. The mg_* groups and scope roles are compared with
        # the matrix, and the predefined pg_* roles hold what PostgreSQL gives them (their members are audited
        # here). Any other role is audited, also one that merely has a name starting with mg_.
        if attrs["superuser"] or name == catalog.owner or (
                not configured and (name in CORE_GROUPS or name.startswith(SCOPE_PREFIX) or name.startswith("pg_"))):
            continue
        audited[configured] += 1
        through = reach.get(name, set())
        who = name if configured else (
            f"{'login' if attrs['login'] else 'group'} role {name} is not in the expected file and")
        above = sorted(r for r in through if r == catalog.owner or roles[r]["superuser"])
        if above:
            text = (f"{who} is a member of {_names(above)} (the owner of schema mg, or a superuser): it can hold "
                    "every privilege in mg")
            if configured:
                configured_bad.append(text)
            else:
                # An administrator's role, like the owner itself: above the wall by design, so it is shown, and
                # fails only with --strict. (A role that creates the owner without being a superuser is given
                # this membership by PostgreSQL.)
                above_the_wall.append(text)
            continue
        held = set(effective.get(name, set())).union(*(effective.get(r, set()) for r in through))
        # A column privilege says nothing new where the same privilege is held on the whole relation.
        held = {p for p in held if p[2] is None or (p[0], p[1], None) not in held}
        groups = declared[name] if configured else sorted(r for r in through if r.startswith("mg_"))
        allowed: set[Privilege] = set().union(*(effective.get(g, set()) for g in groups))
        extra = {p for p in held
                 if p not in allowed and not (p[2] is not None and (p[0], p[1], None) in allowed)}
        if not extra:
            continue
        sources = sorted(r for r in through if r not in groups and effective.get(r, set()) & extra)
        beyond = (f" beyond its expected group(s) {', '.join(groups)}" if configured
                  else " beyond the mg_* roles it is a member of" if groups else "")
        text = (f"{who} holds {len(extra)} privilege(s) in mg{beyond}: {_privileges_text(extra)}"
                + (f" (through {_names(sources, 4)})" if sources else ""))
        (configured_bad if configured else other_bad).append(text)

    if configured_bad:
        for text in configured_bad:
            report.add(False, "privileges", "", text)
    else:
        report.add(True, "privileges",
                   f"the {audited[True]} configured login role(s) hold nothing in mg beyond the privileges of their "
                   "expected groups (inheritance, PUBLIC, predefined roles, ownership and column grants included)")
    for text in above_the_wall:
        report.add(False, "privileges", "", text, warn=True)
    if other_bad:
        for text in other_bad:
            report.add(False, "privileges", "", text)
    else:
        report.add(True, "privileges",
                   "no other role holds a privilege in mg beyond the mg_* roles it is a member of "
                   f"({audited[False]} checked; the owner, superusers and predefined roles apart)")


def _member(cur: Any, role_oid: int, group_oid: int, mode: str) -> bool:
    return bool(_rows(cur, "SELECT pg_has_role(%s::oid, %s::oid, %s)", (role_oid, group_oid, mode))[0][0])


def check_memberships(cur: Any, expected: Expected, catalog: Catalog, report: Report) -> None:
    oids = catalog.oids
    # Registered scopes only: roles are cluster-wide, and a scope role without a registered scope gives no reads.
    scope_roles = {n[len(SCOPE_PREFIX):]: oid for n, oid in oids.items()
                   if n.startswith(SCOPE_PREFIX) and n[len(SCOPE_PREFIX):] in catalog.scopes}
    unknown_scopes = sorted({s for c in expected.consumers for s in c.scopes} - catalog.scopes)
    report.add(not unknown_scopes, "memberships", "every scope in the expected file is registered",
               f"scope(s) in the expected file that are not registered: {_names(unknown_scopes)}")
    for c in expected.consumers:
        area = f"memberships {c.name}"
        if c.role not in oids:
            report.add(False, area, "", f"login role {c.role} does not exist")
            continue
        role = oids[c.role]
        actual = {s for s, g in scope_roles.items() if _member(cur, role, g, "MEMBER")}
        extra, missing = actual - c.scopes, c.scopes - actual
        report.add(not extra and not missing, area,
                   f"reads exactly the expected {len(c.scopes)} scope(s): {_names(c.scopes) or 'none'}",
                   "; ".join(p for p in (f"extra scope(s): {_names(extra)}" if extra else "",
                                         f"missing scope(s): {_names(missing)}" if missing else "") if p))
        reader = "mg_reader" in oids and _member(cur, role, oids["mg_reader"], "USAGE")
        report.add(reader, area, "is in mg_reader", "is not in mg_reader (with its privileges inherited)")
        if c.propose:
            ok = "mg_proposer" in oids and _member(cur, role, oids["mg_proposer"], "USAGE")
            report.add(ok, area, "is in mg_proposer, as expected", "is not in mg_proposer, but expected to propose")
        else:
            ok = "mg_proposer" not in oids or not _member(cur, role, oids["mg_proposer"], "MEMBER")
            report.add(ok, area, "is not in mg_proposer, as expected", "is in mg_proposer, but not expected to")
        forbidden = [g for g in SERVICE_GROUPS.values() if g in oids and _member(cur, role, oids[g], "MEMBER")]
        other = [n for n, oid in oids.items() if n.startswith("mg_") and n not in CORE_GROUPS
                 and not n.startswith(SCOPE_PREFIX) and _member(cur, role, oid, "MEMBER")]
        report.add(not forbidden and not other, area, "is not in mg_sync, mg_approver, mg_writer or mg_notifier",
                   f"is also in {_names(forbidden + other)}")

    for kind, group in SERVICE_GROUPS.items():
        for name in expected.services.get(kind, ()):
            area = f"memberships {kind}"
            if name not in oids:
                report.add(False, area, "", f"login role {name} does not exist")
                continue
            own = group in oids and _member(cur, oids[name], oids[group], "USAGE")
            report.add(own, area, f"{name} is in {group}", f"{name} is not in {group}")
            extras = [n for n, oid in oids.items() if n.startswith("mg_") and n != group
                      and _member(cur, oids[name], oid, "MEMBER")]
            report.add(not extras, area, f"{name} holds no other mg_* role",
                       f"{name} also holds {_names(extras)}", warn=True)

    known = expected.roles | {catalog.owner}
    strangers = sorted(
        r[0] for r in _rows(cur, r"""
            SELECT r.rolname FROM pg_roles r
             WHERE r.rolcanlogin AND NOT r.rolsuper AND r.rolname NOT LIKE 'mg\_%'
               AND EXISTS (SELECT 1 FROM pg_roles g
                            WHERE g.rolname LIKE 'mg\_%' AND pg_has_role(r.oid, g.oid, 'MEMBER'))
        """) if r[0] not in known
    )
    report.add(not strangers, "memberships", "every login role holding an mg_* role is named in the expected file",
               f"{len(strangers)} login role(s) hold mg_* roles but are not in the expected file: "
               f"{_names(strangers)}", warn=True)


# ---------------------------------------------------------------------------------------------- live probes


def probe_consumer(spec: ConsumerSpec, dsn: str, catalog: Catalog, report: Report) -> None:
    area = f"probes {spec.name}"
    try:
        conn = _connect(dsn, statement_timeout_ms=10_000)
    except psycopg2.Error as exc:
        report.add(False, area, "", f"cannot connect with {spec.dsn_variable} (class={type(exc).__name__})")
        return
    try:
        cur = conn.cursor()
        who = _rows(cur, "SELECT session_user")[0][0]
        report.add(who == spec.role, area, f"logs in as {spec.role}",
                   f"{spec.dsn_variable} logs in as another role, not {spec.role}: probes skipped")
        if who != spec.role:
            return
        seen: dict[str, int] = {}
        leaked: list[str] = []
        for scope in sorted(catalog.scopes):
            try:
                seen[scope] = _rows(cur, "SELECT count(*) FROM mg.readable_notes WHERE scope = %s", (scope,))[0][0]
            except psycopg2.Error as exc:
                report.error(area, "mg.readable_notes", exc)
                return
            if scope not in spec.scopes and seen[scope]:
                leaked.append(f"{scope} ({seen[scope]})")
        outside = _rows(cur, "SELECT count(*) FROM mg.readable_notes WHERE scope <> ALL(%s)",
                        (sorted(spec.scopes),))[0][0]
        forbidden = sorted(catalog.scopes - spec.scopes)
        totals = catalog.notes_per_scope or {}
        hidden = sum(totals.get(s, 0) for s in forbidden)
        if forbidden:
            detail = f"sees 0 notes in each of the {len(forbidden)} scope(s) it may not read" + (
                f" (which hold {hidden} note(s))" if catalog.notes_per_scope is not None else "")
        else:
            detail = "may read every registered scope, and sees no note outside them"
        own = ", ".join(f"{s} {seen.get(s, 0)}" for s in sorted(spec.scopes)) or "none"
        detail += f"; in its own scope(s): {own}"
        report.add(not leaked and not outside, area, detail,
                   f"sees notes of scope(s) it may not read: {_names(leaked) or f'{outside} outside its scopes'}")

        wrong = [s for s in sorted(catalog.scopes)
                 if bool(_rows(cur, "SELECT mg.can_read(%s)", (s,))[0][0]) != (s in spec.scopes)]
        report.add(not wrong, area, f"mg.can_read agrees for all {len(catalog.scopes)} scope(s)",
                   f"mg.can_read disagrees with the expected scopes for: {_names(wrong)}")

        readable = []
        odd = []
        for rel in FORBIDDEN_RELATIONS:
            try:
                cur.execute(sql.SQL("SELECT 1 FROM mg.{} LIMIT 1").format(sql.Identifier(rel)))
                cur.fetchall()
                readable.append(f"mg.{rel}")
            except psycopg2.Error as exc:
                if getattr(exc, "pgcode", None) != INSUFFICIENT_PRIVILEGE:
                    odd.append(f"mg.{rel} (sqlstate {getattr(exc, 'pgcode', None) or '-'})")
        report.add(not readable and not odd, area,
                   f"direct reads of the {len(FORBIDDEN_RELATIONS)} protected tables and queues are refused "
                   "(insufficient privilege)",
                   "; ".join(p for p in (f"readable: {_names(readable)}" if readable else "",
                                         f"refused for another reason: {_names(odd)}" if odd else "") if p))

        def executable(signature: str) -> bool:
            row = _rows(cur, "SELECT CASE WHEN to_regprocedure(%s) IS NULL THEN false "
                             "ELSE has_function_privilege(to_regprocedure(%s), 'EXECUTE') END",
                        (signature, signature))
            return bool(row[0][0])

        others = [f for f in FORBIDDEN_FUNCTIONS if executable(f)]
        propose = [f for f in PROPOSE_FUNCTIONS if executable(f)]
        propose_ok = len(propose) == len(PROPOSE_FUNCTIONS) if spec.propose else not propose
        report.add(not others and propose_ok, area,
                   "cannot execute the functions of the approver, the writer, the sync, the notifier or the owner; "
                   + ("may propose" if spec.propose else "may not propose"),
                   "; ".join(p for p in (
                       f"may execute {_names(others, 4)}" if others else "",
                       "" if propose_ok else ("cannot propose" if spec.propose else "may propose")) if p))
    except psycopg2.Error as exc:
        report.error(area, "live probe", exc)
    finally:
        conn.close()


# ---------------------------------------------------------------------------------------------------- run


def consumer_dsns(env: Mapping[str, str], expected: Expected) -> dict[str, str]:
    """MG_CONSUMER_<NAME>_DSN of the consumers in the expected file; one for a consumer it does not name is a
    configuration error (a forgotten consumer must not go unchecked)."""
    by_variable = {c.dsn_variable: c.name for c in expected.consumers}
    out: dict[str, str] = {}
    for key, value in env.items():
        if not key.startswith("MG_CONSUMER_") or not key.endswith("_DSN"):
            continue
        if key not in by_variable:
            raise VerifyConfigError(f"{key} is set but the expected file has no such consumer")
        if not value.strip():
            continue
        try:
            psycopg2.extensions.parse_dsn(value)
        except psycopg2.ProgrammingError:
            raise VerifyConfigError(f"{key} is not a valid Postgres connection string") from None
        out[by_variable[key]] = value
    return out


def verify(admin_dsn: str, expected: Expected, dsns: Mapping[str, str], *, strict: bool = False) -> Report:
    """All checks. Raises VerifyConfigError when the admin DSN cannot be used."""
    report = Report(strict=strict)
    try:
        psycopg2.extensions.parse_dsn(admin_dsn)
        conn = _connect(admin_dsn)
    except psycopg2.ProgrammingError:
        raise VerifyConfigError("MG_VERIFY_ADMIN_DSN is not a valid Postgres connection string") from None
    except psycopg2.Error as exc:
        raise VerifyConfigError(f"cannot connect with MG_VERIFY_ADMIN_DSN (class={type(exc).__name__})") from None
    try:
        cur = conn.cursor()
        try:
            catalog = check_catalog(cur, expected, report)
        except psycopg2.Error as exc:
            report.error("catalog", "catalog", exc)
            return report
        if catalog is None:
            return report
        for name, fn in (("privileges", lambda: check_privileges(cur, catalog, report)),
                         ("privileges", lambda: check_effective_privileges(cur, expected, catalog, report)),
                         ("memberships", lambda: check_memberships(cur, expected, catalog, report))):
            try:
                fn()
            except psycopg2.Error as exc:
                report.error(name, name, exc)
    finally:
        conn.close()
    for spec in expected.consumers:
        if spec.name in dsns:
            probe_consumer(spec, dsns[spec.name], catalog, report)
    if not dsns:
        report.checks.append(Check(WARN if not strict else FAIL, "probes",
                                   "no MG_CONSUMER_<NAME>_DSN given: live probes skipped"))
    return report


def main(argv: list[str] | None = None, env: Mapping[str, str] | None = None,
         out: Callable[[str], None] = print) -> int:
    parser = argparse.ArgumentParser(
        prog="memory-gate-verify",
        description="Check, read-only, that a Memory Gate database enforces its boundaries (configuration from "
        "MG_VERIFY_ADMIN_DSN, MG_VERIFY_EXPECTED and optional MG_CONSUMER_<NAME>_DSN).",
    )
    parser.add_argument("--strict", action="store_true",
                        help="treat warnings (extra roles of the service roles, unnamed login roles) as failures")
    args = parser.parse_args(argv)
    env = os.environ if env is None else env
    try:
        admin = env.get("MG_VERIFY_ADMIN_DSN", "").strip()
        if not admin:
            raise VerifyConfigError("MG_VERIFY_ADMIN_DSN is missing or empty")
        path = env.get("MG_VERIFY_EXPECTED", "").strip()
        if not path:
            raise VerifyConfigError("MG_VERIFY_EXPECTED is missing or empty")
        expected = load_expected(path)
        dsns = consumer_dsns(env, expected)
        report = verify(admin, expected, dsns, strict=args.strict)
    except VerifyConfigError as exc:
        print(f"memory-gate-verify: refused: {exc}", file=sys.stderr)
        return EXIT_CONFIG
    for check in report.checks:
        out(check.line())
    out(f"verify: {report.count(PASS)} passed, {report.count(FAIL)} failed, {report.count(WARN)} warning(s)")
    return report.exit_code


def cli() -> None:
    sys.exit(main())


if __name__ == "__main__":
    cli()
