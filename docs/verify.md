# Verifying the wall

`memory-gate-verify` checks, read-only, that a live Memory Gate database still enforces the boundaries described in
[`schema/README.md`](../schema/README.md). Run it after applying the schema, after every change to roles or grants,
and from monitoring. It never writes: every session it opens is read-only, and it calls no function that changes
state.

## Configuration

| Variable | Meaning |
|---|---|
| `MG_VERIFY_ADMIN_DSN` | DSN of the schema owner, or of any role that can read the catalog. With the owner, the probes also say how many notes each forbidden scope holds. A role that cannot read `mg.scopes`, `mg.notes`, `mg.policy_rules` or `mg.settings` gets a warning for what could not be checked (a failure with `--strict`) |
| `MG_VERIFY_EXPECTED` | the expected-state file (below) |
| `MG_CONSUMER_<NAME>_DSN` | optional, one per consumer of the expected file: run the live probes as that consumer. The same variables the server uses; `*_TOKEN` variables are ignored. A DSN for a consumer the file does not name is refused. It must reach the database of `MG_VERIFY_ADMIN_DSN` |

```sh
memory-gate-verify [--strict]
```

`--strict` turns warnings into failures. Every consumer of the expected file without a DSN gets a warning of its
own (`WARN probes <name>: MG_CONSUMER_<NAME>_DSN is not set`): nothing was tried as that consumer, and the run
says so once per consumer rather than once for all.

| Exit code | Meaning |
|---|---|
| 0 | every check passed (warnings allowed, unless `--strict`) |
| 1 | at least one check failed |
| 2 | configuration refused: a variable missing, the expected file invalid, the admin DSN cannot connect |

## The expected file

TOML. One table per consumer under `consumers`, named like its `MG_CONSUMER_<NAME>_*` variables in lower case;
the login roles of the other tools under `roles`: `sync`, `approver`, `writer` and `notifier` (a name or a list of
names; each key is optional); and, at the top of the file, `auto_approve`: the path prefixes that the policy is
meant to approve without a person (optional; without it, none). Unknown keys are errors, and a login role may
appear only once in the file.

```toml
# Before the first [table], as TOML wants for a key of the file itself.
auto_approve = ["Journal/assistant-log/"]   # every auto_approve rule the owner means to have; [] or absent: none

[roles]
sync = "demo_sync"
approver = "demo_approver"
writer = ["writer_a", "writer_b"]
notifier = "vault_notifier"     # only when memory-gate-pending has a login role of its own

[consumers.alice]
role = "alice"                  # the consumer's own LOGIN role
scopes = ["public", "finance"]  # exactly the scopes it may read ([] for none)
propose = true                  # whether it is in mg_proposer (default false)

[consumers.bob]
role = "bob"
scopes = ["public"]
propose = true
```

`demo/expected.toml` is the file of the demo; `kit/expected.example.toml` is a template. Neither names a notifier:
a deployment without one is normal (the pending check then runs with the approver's login, or not at all).

`auto_approve` is compared with the rows of `mg.policy_rules` whose category is `auto_approve`, prefix by prefix,
in NFC and lower case. The database does the folding, with the expression it matches a path against a rule
with, so where its `lower()` folds ASCII letters only (a C locale) a rule is listed only by a prefix that
database takes for the same. The file itself may not name one prefix twice, and that check folds letters as
Python does: two rules such a database keeps apart (`Café/` and `CAFÉ/`) cannot both be listed, and the file is
refused (exit 2). Name the folders of policy rules with ASCII letters (D9). A rule in the database that the file does
not list is a failure: one `INSERT` by the owner's login is all it takes to have text written to the vault that
nobody read, and no grant changes when it happens. A prefix in the file without a rule is a warning. The demo sets
no such rule and its file has no `auto_approve` key; the kit's example policy has one rule, and
`kit/expected.example.toml` lists it.

## What is checked

| Area | Check | Fails when |
|---|---|---|
| catalog | PUBLIC | any table, view, sequence, column, function of schema `mg`, or the schema itself, is granted to PUBLIC |
| catalog | views | a view in `mg` lacks `security_barrier`, or one of the five read views is missing |
| catalog | definer functions | a `SECURITY DEFINER` function in `mg` has no `search_path`, or one that is not exactly `pg_catalog, mg, pg_temp`, in this order (what every function of the schema files has) |
| catalog | group roles | an `mg_*` role can log in or is SUPERUSER, CREATEROLE, CREATEDB, REPLICATION or BYPASSRLS; one of the six core groups (`mg_reader`, `mg_sync`, `mg_proposer`, `mg_approver`, `mg_writer`, `mg_notifier`) is missing |
| catalog | login roles | a configured role is missing or cannot log in |
| catalog | login roles, attributes | a configured role, consumer or tool, is SUPERUSER or has BYPASSRLS, CREATEROLE, CREATEDB or REPLICATION, or is a member of a role that is or has one (the line names the role, the attribute and the role it comes through). "Member" is asked as `pg_has_role(..., 'MEMBER')` here and in the next three rows: a membership `WITH INHERIT FALSE` or `SET FALSE` counts |
| catalog | login roles, predefined | a configured role is a member of a predefined role (`pg_*`), directly or through another role |
| catalog | login roles, triggers | a configured role, or a role it is a member of, may set `session_replication_role` (which switches ordinary triggers off) |
| catalog | login roles, admin option | a configured role, or a role it is a member of, holds a membership `WITH ADMIN OPTION` in any role: it can make other roles members of it |
| catalog | stored settings | a value of `session_replication_role` is stored (`ALTER ROLE ... SET`, `ALTER DATABASE ... SET`, `ALTER ROLE ALL SET`) for a configured role, for this database or for all roles: a session gets it at login, whether or not its role may set it |
| catalog | ownership | a table, view, sequence or function of `mg` belongs to a role other than the owner of the schema (an index always belongs to the owner of its table); the schema belongs to a configured role or to an `mg_*` group; a configured role is a member of the owner |
| catalog | triggers | one of the eleven triggers (immutable proposals, append-only history, outcome rules, derived note columns, the proposal guard) is missing, disabled, replica-only, has a `WHEN` condition or a column list (`UPDATE OF ...`), fires on other events or calls another function; or a relation of `mg` has a trigger that is not one of the eleven (the line names the table and the trigger) |
| catalog | rules | a rewrite rule (`CREATE RULE`) sits on a table or view of `mg`, apart from the `_RETURN` rule that makes a view: a rule can replace a write with nothing, or with another statement, without touching a grant or a trigger |
| catalog | row level security | a table of `mg` has row level security enabled or forced. The schema uses none: a policy would decide which rows its own functions see |
| catalog | what was read | warning (failure with `--strict`): the admin role cannot read `mg.scopes` (the scopes checked are then the `mg_scope_*` roles of the cluster, which may belong to other databases) or `mg.notes` (the probes cannot say how many notes a scope holds) |
| privileges | matrix | an `mg_*` group holds a privilege in `mg` not in the table of `schema/README.md`, lacks one, or holds one WITH GRANT OPTION; an `mg_scope_*` role holds any privilege |
| privileges | nesting | an `mg_*` group is a member of another role (every member would inherit it) |
| privileges | grant option | any role other than the owner of the schema holds a privilege in `mg` (on the schema, a table, a view, a sequence, a column or a function) `WITH GRANT OPTION` |
| privileges | effective, configured roles | a login role of the file can do more in `mg` than the `mg_*` groups and scope roles the file gives it, however the privilege reached it: a grant to the role itself (on a table, a view, a sequence, a function, the schema, or one column), a role outside `mg_*`, a predefined role such as `pg_write_all_data` or `pg_read_all_data`, ownership, membership of the owner or of a superuser. One line per role, with the privileges and objects |
| privileges | effective, other roles | any other role, LOGIN or not, holds a privilege in `mg` that does not come from an `mg_*` role it is a member of. The owner, superusers and the predefined `pg_*` roles are not reported. A role outside the expected file that is a member of the owner or of a superuser (an administrator) is a warning, and a failure with `--strict` |
| memberships | consumers | a consumer's `mg_scope_*` memberships, direct or inherited through any role, differ from `scopes`; it is not in `mg_reader`; it is in `mg_proposer` without `propose = true` or the other way round; it is in `mg_sync`, `mg_approver`, `mg_writer`, `mg_notifier` or another `mg_*` role |
| memberships | tools | the sync, approver, writer or notifier role is not in its group. Other `mg_*` roles: warning (failure with `--strict`); when such a role carries privileges, the effective check above fails as well. The tools themselves refuse to run with a role that holds another `mg_*` role |
| memberships | strangers | a login role that is not in the file (nor the owner, nor a superuser) holds an `mg_*` role: warning (failure with `--strict`). What it holds beyond those roles is a failure (effective, other roles) |
| policy | auto_approve | `mg.policy_rules` has an `auto_approve` rule whose prefix is not listed under `auto_approve` in the expected file. A listed prefix without a rule: warning. The admin role cannot read `mg.policy_rules`: warning. The lines carry counts, not prefixes |
| policy | claim timeout | warning: `claim_timeout_minutes` in `mg.settings` is `0`, so a claim can be released the moment it is taken, while its writer is still writing. The admin role cannot read `mg.settings`: warning |
| probes | not probed | warning (failure with `--strict`), one per consumer of the file that has no `MG_CONSUMER_<NAME>_DSN` |
| probes | identity | the DSN reaches another database or another server than `MG_VERIFY_ADMIN_DSN` (the name of the database, the oid of schema `mg` and the start time of the server must be the same), or logs in as another role than the one in the file. In both cases nothing else is probed as that consumer |
| probes | scopes | the consumer sees any note of a scope it may not read in `mg.readable_notes` (counted per scope) |
| probes | `mg.can_read` | it disagrees with the file for any registered scope |
| probes | direct reads | a `SELECT` on `mg.notes`, `mg.proposals`, `mg.outcomes`, `mg.outcome_history`, the four queues, `mg.settings`, `mg.policy_rules` or `mg.scopes` is not refused with insufficient privilege |
| probes | functions | the consumer may execute a function of the approver, the writer, the sync, the notifier or the owner, or its `propose` right differs from the file |

The privilege matrix is encoded in `memory_gate/verify.py` (`EXPECTED_PRIVILEGES`); a change to the schema's grants
must change it too, and `tests/db/security/test_verify.py` fails until it does.

`mg_notifier` is in the matrix whether or not a login role uses it: it must exist and hold exactly `USAGE` on the
schema and `EXECUTE` on `mg.pending_summary()`. A database that got the new code without
`schema/004_pending.sql` fails here, with the missing grants named.

### Effective privileges

The matrix reads the grants written on the objects of `mg` for the `mg_*` groups. A privilege can reach a role
without such a grant, so the two "effective" checks ask the catalog what every role in the cluster can do in `mg`,
with the functions PostgreSQL itself uses to decide (`has_schema_privilege`, `has_table_privilege`,
`has_column_privilege`, `has_sequence_privilege`, `has_function_privilege`, evaluated for that role). These count
inherited memberships, PUBLIC, the predefined roles and ownership. Roles reachable only with `SET ROLE` (a
membership that is not inherited) are added.

- A role of the expected file is compared with the groups the file gives it: `mg_reader`, `mg_proposer` when
  `propose = true` and its `mg_scope_*` roles for a consumer; `mg_sync`, `mg_approver`, `mg_writer` or
  `mg_notifier` for a tool. Whatever it holds beyond what those groups hold is a failure: a notifier with
  `SELECT` on `mg.approval_queue`, for example, could send the text of proposals wherever its job sends its line.
- A role the file does not name is compared with the `mg_*` roles it is a member of. A login role that is in an
  `mg_*` role without being in the file is the warning "strangers"; a privilege that comes from anywhere else is a
  failure, for a role that cannot log in too (a login role could be made a member of it later).

The checks are read-only: nothing is attempted, the catalog is asked. Privileges looked at: `USAGE` and `CREATE` on
the schema; `SELECT`, `INSERT`, `UPDATE`, `DELETE`, `TRUNCATE`, `REFERENCES`, `TRIGGER` (and `MAINTAIN` from
PostgreSQL 17) on tables and views; `SELECT`, `INSERT`, `UPDATE`, `REFERENCES` on each column; `USAGE`, `SELECT`,
`UPDATE` on sequences; `EXECUTE` on functions. Not looked at: types, default privileges for objects not created
yet, and anything outside schema `mg`.

    FAIL privileges: bob holds 3 privilege(s) in mg beyond its expected group(s) mg_reader, mg_proposer, mg_scope_public: INSERT, UPDATE, DELETE on mg.notes
    FAIL privileges: login role metrics is not in the expected file and holds 2 privilege(s) in mg: USAGE on schema mg; SELECT on mg.notes
    FAIL catalog: 1 rewrite rule(s) in mg, which can replace or drop a statement: quiet on mg.outcome_history (ON INSERT)

## Output

One line per check, `PASS`, `FAIL` or `WARN`, then a summary. Lines carry counts and catalog names (roles, tables,
functions), never note text, never note paths, never a DSN. The demo, abridged:

    PASS catalog: nothing in schema mg is reachable by PUBLIC (tables, views, sequences, columns, functions, the schema)
    PASS privileges: mg_reader holds exactly its 5 documented privilege(s)
    PASS privileges: the 5 configured login role(s) hold nothing in mg beyond the privileges of their expected groups (inheritance, PUBLIC, predefined roles, ownership and column grants included)
    PASS memberships bob: reads exactly the expected 1 scope(s): public
    PASS probes bob: sees 0 notes in each of the 1 scope(s) it may not read (which hold 3 note(s)); in its own scope(s): public 7
    PASS probes bob: direct reads of the 11 protected tables and queues are refused (insufficient privilege)
    verify: 55 passed, 0 failed, 0 warning(s)

## What it does not prove

V1 to V5 in the [threat model](threat-model.md#known-limitations): a probe of an empty scope proves little, the
server's own configuration (which token maps to which DSN) is not checked, the owner and superusers are outside
the wall, the result holds for the moment of the run only, and the text of functions, views and triggers is not
compared with the shipped schema.

What is and is not compared with the schema files, exactly:

| Compared | Not compared |
|---|---|
| the grants of the six groups, object by object and column by column | the body of any function, view or trigger function: one replaced under the same name and arguments passes |
| who owns each relation and function | the constraints of the tables (a dropped `CHECK`, a dropped foreign key) |
| the eleven triggers: table, name, timing, row or statement, events, function called, `WHEN`, column list, enabled | the indexes, the unique ones included (the key that makes an idempotency key unique, for example), and the columns of tables and views |
| that no other trigger and no rewrite rule exists, and no row level security | types, default privileges for objects not created yet, comments |
| `search_path` of the `SECURITY DEFINER` functions, `security_barrier` of the views | `search_path` of the other functions; the values in `mg.settings` other than `claim_timeout_minutes` |
| the `auto_approve` rules against the file | the `forbidden` and `needs_approval` rules, and the scope map of the sync |

To put the text of the schema back, apply the schema files again (`memory-gate-admin schema apply`): the
functions, the views, the eleven triggers and the grants of the groups are re-created from the files, so a change
made by hand to one of them does not survive. It does not restore everything: a constraint that the files
declare only inside `CREATE TABLE` (a primary key, some of the `CHECK`s) is not put back when it was dropped, an
index that exists under the right name with another definition is left as it is, and nothing the files do not
name (another trigger, another function, a grant to another role) is removed. That last group is what the checks
above report.
