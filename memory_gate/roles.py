"""Connections and role vetting for the command-line tools (review, writer, pending).

Each tool logs in with its own LOGIN role, which must be a member of exactly one Memory Gate group: mg_approver for
the review tool, mg_writer for the writer, mg_notifier (or mg_approver) for the pending job. "No role combines
reading notes, deciding and writing" is held here, by each tool about its own role: vet_role refuses a role that
cannot use the group of the tool, the group itself when somebody gave it LOGIN, and a role that is, or is a member
of, anything more than that group (an attribute such as SUPERUSER or CREATEDB, another mg_* role, a predefined
pg_* role, the owner of schema mg, a role that holds a membership WITH ADMIN OPTION, a role that was granted in
schema mg something the group was not, or that owns a relation or a function there, a role that may SET
session_replication_role). It also refuses a session in which session_replication_role is not 'origin': there the
triggers of the schema do not fire. It is a refusal, not a warning: a tool that runs with two groups in its hands
has already joined what the design keeps apart. The sync asks the same of its own role through this function
(sync.vet_role).

Errors never contain a DSN, a password, a database error message or a role name read from the catalog: only the
variable name, the group the tool asked for, a count, the exception class and the SQLSTATE.
"""

from __future__ import annotations

import logging
from typing import Any

import psycopg2
import psycopg2.extensions

log = logging.getLogger("memory_gate.roles")


class RoleRefused(RuntimeError):
    """The tool must not run with this role or this DSN. The message is safe to print."""


def db_error(logger: logging.Logger, exc: psycopg2.Error, what: str) -> None:
    # Only the class and SQLSTATE: error messages can quote values, DSN parts or note text.
    logger.error("%s failed: class=%s sqlstate=%s", what, type(exc).__name__, getattr(exc, "pgcode", None) or "-")


def connect(dsn: str, env_name: str, application_name: str, *, statement_timeout_ms: int = 30_000) -> Any:
    """Autocommit connection: every call to an mg.* function is its own transaction, committed at once."""
    try:
        theirs = psycopg2.extensions.parse_dsn(dsn).get("options") or ""
    except psycopg2.ProgrammingError:
        raise RoleRefused(f"{env_name} is not a valid Postgres connection string") from None
    # search_path is the tool's, not the role's: every query names its schema, and the question vet_role asks uses
    # functions of pg_catalog without naming it (see Database._options in db.py for what a role's own path could do).
    ours = f"-c statement_timeout={statement_timeout_ms} -c lock_timeout=10000 -c search_path=pg_catalog"
    try:
        conn = psycopg2.connect(
            dsn, connect_timeout=10, application_name=application_name, options=f"{theirs} {ours}".strip()
        )
    except psycopg2.Error as exc:
        db_error(log, exc, "connecting to the database")
        raise RoleRefused(f"cannot connect with {env_name} (see the error class above)") from None
    conn.autocommit = True
    return conn


class NotAMember(RoleRefused):
    """The role cannot use the group the tool needs. Its own class because one tool (pending) answers it with
    another exit code than the other refusals."""


# One row about the login role. X is every role it is a member of as pg_has_role(..., 'MEMBER') says it: itself,
# what it reaches through other roles, and what was granted WITH INHERIT FALSE or SET FALSE (the count this
# replaces asked with 'USAGE' and did not see those: they give nothing until SET ROLE, and then everything).
# Whether the role can use the group of the tool is the one question asked with 'USAGE': the tool needs the
# privileges themselves. Roles are matched by oid, so a group that does not exist is simply not found. The two
# counts leave the login itself out: a login that somebody named mg_something is one role, not two.
#
# The last two columns are about schema mg itself. `more`: some role in X holds, on a table, a view, a sequence or
# a function of the schema, or as CREATE on the schema, a privilege that the group of the tool does not hold. Both
# sides are asked with the has_*_privilege functions, object by object, and for the privileges that can be granted
# on single columns (SELECT, INSERT, UPDATE, REFERENCES) column by column: the group of the sync holds SELECT on
# five columns of mg.notes, and "on some column" would have called a login that reads the whole table equal to
# it. The privileges are those of the server's own question (_VET in db.py), MAINTAIN only from PostgreSQL 17,
# where it exists. `owns`: some role in X owns a table, a view, a sequence or a function of the schema.
#
# The four columns after them: the login IS the group of the tool (somebody gave the group LOGIN); some role in X
# holds a membership WITH ADMIN OPTION, whatever the role it is held in (pg_auth_members is readable by everybody);
# some role in X may SET session_replication_role (GRANT SET ON PARAMETER; a superuser may too, and is refused
# before); and the value of that setting in this very session, which a role cannot change without that privilege
# but which ALTER ROLE ... SET or ALTER DATABASE ... SET hands to it at login.
_VET = r"""
    WITH me AS (
        SELECT r.oid FROM pg_catalog.pg_roles r WHERE r.rolname = session_user
    ), x AS (
        SELECT m.oid, m.oid = me.oid AS self, m.rolname::text AS name, m.rolsuper, m.rolbypassrls, m.rolcreaterole,
               m.rolreplication, m.rolcreatedb
          FROM me, pg_catalog.pg_roles m
         WHERE pg_catalog.pg_has_role(me.oid, m.oid, 'MEMBER')
    ), ns AS (
        SELECT n.oid FROM pg_catalog.pg_namespace n WHERE n.nspname = 'mg'
    ), tool AS (
        SELECT g.oid FROM pg_catalog.pg_roles g WHERE g.rolname = %(group)s
    ), privilege (name, asked) AS (
        VALUES ('SELECT', 'column'), ('INSERT', 'column'), ('UPDATE', 'column'), ('REFERENCES', 'column'),
               ('DELETE', 'table'), ('TRUNCATE', 'table'), ('TRIGGER', 'table'),
               ('USAGE', 'sequence'), ('SELECT', 'sequence'), ('UPDATE', 'sequence')
        UNION ALL
        SELECT 'MAINTAIN', 'table' WHERE pg_catalog.current_setting('server_version_num')::integer >= 170000
    ), more AS MATERIALIZED (
        SELECT EXISTS (
                   SELECT 1
                     FROM ns, tool, x, pg_catalog.pg_class c, privilege p
                    WHERE c.relnamespace = ns.oid AND c.relkind IN ('r', 'p', 'v', 'm', 'f') AND p.asked = 'table'
                      AND pg_catalog.has_table_privilege(x.oid, c.oid, p.name)
                      AND NOT pg_catalog.has_table_privilege(tool.oid, c.oid, p.name))
               OR EXISTS (
                   SELECT 1
                     FROM ns, tool, x, pg_catalog.pg_class c, pg_catalog.pg_attribute t, privilege p
                    WHERE c.relnamespace = ns.oid AND c.relkind IN ('r', 'p', 'v', 'm', 'f') AND p.asked = 'column'
                      AND t.attrelid = c.oid AND t.attnum > 0 AND NOT t.attisdropped
                      AND pg_catalog.has_column_privilege(x.oid, c.oid, t.attnum, p.name)
                      AND NOT pg_catalog.has_column_privilege(tool.oid, c.oid, t.attnum, p.name))
               OR EXISTS (
                   SELECT 1
                     FROM ns, tool, x, pg_catalog.pg_class c, privilege p
                    WHERE c.relnamespace = ns.oid AND c.relkind = 'S' AND p.asked = 'sequence'
                      AND pg_catalog.has_sequence_privilege(x.oid, c.oid, p.name)
                      AND NOT pg_catalog.has_sequence_privilege(tool.oid, c.oid, p.name))
               OR EXISTS (
                   SELECT 1
                     FROM ns, tool, x, pg_catalog.pg_proc f
                    WHERE f.pronamespace = ns.oid
                      AND pg_catalog.has_function_privilege(x.oid, f.oid, 'EXECUTE')
                      AND NOT pg_catalog.has_function_privilege(tool.oid, f.oid, 'EXECUTE'))
               OR EXISTS (
                   SELECT 1
                     FROM ns, tool, x
                    WHERE pg_catalog.has_schema_privilege(x.oid, ns.oid, 'CREATE')
                      AND NOT pg_catalog.has_schema_privilege(tool.oid, ns.oid, 'CREATE')) AS held
    ), owns AS MATERIALIZED (
        SELECT EXISTS (SELECT 1 FROM ns, x, pg_catalog.pg_class c WHERE c.relnamespace = ns.oid AND c.relowner = x.oid)
               OR EXISTS (SELECT 1 FROM ns, x, pg_catalog.pg_proc f
                           WHERE f.pronamespace = ns.oid AND f.proowner = x.oid) AS held
    )
    SELECT (SELECT bool_or(x.rolsuper AND x.self) FROM x),
           (SELECT bool_or(x.rolsuper) FROM x),
           (SELECT bool_or(x.rolbypassrls) FROM x),
           (SELECT bool_or(x.rolcreaterole) FROM x),
           (SELECT bool_or(x.rolreplication) FROM x),
           (SELECT bool_or(x.rolcreatedb) FROM x),
           coalesce((SELECT pg_catalog.pg_has_role(me.oid, g.oid, 'USAGE')
                       FROM pg_catalog.pg_roles g WHERE g.rolname = %(group)s), false),
           (SELECT count(*) FROM x WHERE NOT x.self AND x.name LIKE 'mg\_%%' AND x.name <> %(group)s),
           (SELECT count(*) FROM x WHERE NOT x.self AND x.name LIKE 'pg\_%%'),
           EXISTS (SELECT 1 FROM x JOIN pg_catalog.pg_namespace n ON n.nspowner = x.oid WHERE n.nspname = 'mg'),
           (SELECT more.held FROM more),
           (SELECT owns.held FROM owns),
           EXISTS (SELECT 1 FROM tool WHERE tool.oid = me.oid),
           EXISTS (SELECT 1 FROM x JOIN pg_catalog.pg_auth_members a ON a.member = x.oid WHERE a.admin_option),
           (SELECT bool_or(pg_catalog.has_parameter_privilege(x.oid, 'session_replication_role', 'SET')) FROM x),
           pg_catalog.current_setting('session_replication_role') <> 'origin'
      FROM me
"""


def vet_role(cur: Any, group: str, env_name: str) -> None:
    """Refuse a role that is more than a member of `group`, or less. In this order:

    (a) the role is a superuser, or it has BYPASSRLS, CREATEROLE, REPLICATION or CREATEDB, or it is a member of a
        role that is or has one of these;
    (b) it IS `group`: the group was given LOGIN and somebody logs in with it. A group is what the grants of the
        schema are made to, and every other check here measures a login against it;
    (c) it cannot use `group` (NotAMember): not a member, or a member WITH INHERIT FALSE;
    (d) it is a member of the owner of schema mg, of any other role named mg_* (the group of another tool,
        mg_reader, mg_proposer, a scope), or of a predefined role (pg_*);
    (e) it holds, or a role it is a member of holds, a membership WITH ADMIN OPTION, in whatever role: it can make
        any role a member of that one. On its own group that is the power to make another writer or approver;
    (f) it owns, or a role it is a member of owns, a table, a view, a sequence or a function of schema mg;
    (g) it holds, or a role it is a member of holds, a privilege in schema mg that `group` does not hold: on a
        table, a view or one of their columns, on a sequence, on a function, or CREATE on the schema. This is
        the login with `GRANT SELECT ON mg.notes` of its own, and the member of a plain role `team` that has it
        (also WITH INHERIT FALSE: one SET ROLE away);
    (h) it may SET session_replication_role, or a role it is a member of may: set to `replica`, it switches off
        every trigger of the session, the ones that keep the history and the state of an outcome included;
    (i) session_replication_role is not `origin` in this session, however it came to be so (ALTER ROLE ... SET and
        ALTER DATABASE ... SET give a session the value without giving the role the privilege of (h)).

    "A role it is a member of" is asked as pg_has_role(..., 'MEMBER') says it everywhere but in (c): a membership
    WITH INHERIT FALSE or SET FALSE counts.

    What (g) does not see, said plainly: its yardstick is the group as it is granted today, read from the catalog
    at this moment. A grant made to the group itself is held by the group, and a grant made to PUBLIC is held by
    everybody, the group included: neither is "more than the group", and neither is found here. Whether the
    groups hold what the documentation says, and nothing else, is the verifier's question (memory-gate-verify
    compares them with the documented matrix). For a consumer the server does not use this yardstick: it has the
    list written out (db._VET), because there a widened group lets its members read notes.
    What (i) does not see: it is asked once, when the tool starts. A role that passes (h) cannot change the value
    afterwards.

    The message names the variable and the kind of excess, with a count where there is one: never a role name or
    an object name read from the catalog, which whoever may create them chooses freely."""
    only = f"use a LOGIN role that is a member of {group} only"
    cur.execute(_VET, {"group": group})
    row = cur.fetchone()
    if row is None:  # the login is not in the catalog: a role dropped in this instant
        raise RoleRefused(f"{env_name}: the login role cannot be read from the catalog")
    (is_superuser, superuser, bypassrls, createrole, replication, createdb, uses, other, predefined, owner, more,
     owns, is_group, admin_option, may_set, not_origin) = row
    if is_superuser:
        raise RoleRefused(f"{env_name} logs in as a superuser: {only}")
    if superuser:
        raise RoleRefused(f"{env_name} logs in as a member of a superuser role: {only}")
    for held, attribute in ((bypassrls, "BYPASSRLS"), (createrole, "CREATEROLE"), (replication, "REPLICATION"),
                            (createdb, "CREATEDB")):
        if held:
            raise RoleRefused(f"{env_name} logs in as a role that has {attribute}, or is a member of a role that "
                              f"has it: {only}")
    if is_group:
        raise RoleRefused(f"{env_name} logs in as {group} itself, a group role that was given LOGIN: {only}")
    if not uses:
        raise NotAMember(f"{env_name} logs in as a role that is not a member of {group}")
    if owner:
        raise RoleRefused(f"{env_name} logs in as the owner of schema mg, or as a member of it: {only}")
    if other:
        raise RoleRefused(f"{env_name} logs in as a role that is also a member of {other} other Memory Gate role(s) "
                          f"(mg_*, counting memberships that are not inherited): no role combines reading notes, "
                          f"deciding and writing; {only}")
    if predefined:
        raise RoleRefused(f"{env_name} logs in as a role that is a member of {predefined} predefined PostgreSQL "
                          f"role(s) (pg_*; the owner of the database is one of pg_database_owner): {only}")
    if admin_option:
        raise RoleRefused(f"{env_name} logs in as a role that holds, itself or through a role it is a member of, a "
                          f"membership WITH ADMIN OPTION (it can make other roles members of that role): {only}")
    if owns:
        raise RoleRefused(f"{env_name} logs in as a role that owns, itself or through a role it is a member of, a "
                          f"table, a view, a sequence or a function of schema mg: {only}")
    if more:
        raise RoleRefused(f"{env_name} logs in as a role that holds, itself or through a role it is a member of "
                          f"(counting memberships that are not inherited), privileges in schema mg that {group} "
                          f"does not have (a grant on a table, a column, a sequence or a function, or CREATE on "
                          f"the schema): {only}")
    if may_set is not False:  # NULL is a role that went away between two lines of the question: not a pass
        raise RoleRefused(f"{env_name} logs in as a role that may SET session_replication_role, itself or through a "
                          f"role it is a member of (that setting switches off every trigger of a session): {only}")
    if not_origin is not False:
        raise RoleRefused(f"{env_name} logs in as a role whose session has session_replication_role set to something "
                          f"other than origin (ALTER ROLE ... SET, ALTER DATABASE ... SET or the connection "
                          f"string): with replica the triggers of schema mg do not fire. Remove the setting, then "
                          f"{only}")
