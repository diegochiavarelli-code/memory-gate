# Verifying the wall

`memory-gate-verify` checks, read-only, that a live Memory Gate database still enforces the boundaries described in
[`schema/README.md`](../schema/README.md). Run it after applying the schema, after every change to roles or grants,
and from monitoring. It never writes: every session it opens is read-only, and it calls no function that changes
state.

## Configuration

| Variable | Meaning |
|---|---|
| `MG_VERIFY_ADMIN_DSN` | DSN of the schema owner, or of any role that can read the catalog. With the owner, the probes also say how many notes each forbidden scope holds |
| `MG_VERIFY_EXPECTED` | the expected-state file (below) |
| `MG_CONSUMER_<NAME>_DSN` | optional, one per consumer of the expected file: run the live probes as that consumer. The same variables the server uses; `*_TOKEN` variables are ignored. A DSN for a consumer the file does not name is refused |

```sh
memory-gate-verify [--strict]
```

`--strict` turns warnings into failures. Without any consumer DSN the probes are skipped with a warning.

| Exit code | Meaning |
|---|---|
| 0 | every check passed (warnings allowed, unless `--strict`) |
| 1 | at least one check failed |
| 2 | configuration refused: a variable missing, the expected file invalid, the admin DSN cannot connect |

## The expected file

TOML. One table per consumer under `consumers`, named like its `MG_CONSUMER_<NAME>_*` variables in lower case;
the login roles of the other tools under `roles`: `sync`, `approver`, `writer` and `notifier` (a name or a list of
names; each key is optional). Unknown keys are errors, and a login role may appear only once in the file.

```toml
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

## What is checked

| Area | Check | Fails when |
|---|---|---|
| catalog | PUBLIC | any table, view, sequence, column, function of schema `mg`, or the schema itself, is granted to PUBLIC |
| catalog | views | a view in `mg` lacks `security_barrier`, or one of the five read views is missing |
| catalog | definer functions | a `SECURITY DEFINER` function in `mg` has no `search_path`, or one that names `public` or `"$user"`, or does not end with `pg_temp` |
| catalog | group roles | an `mg_*` role can log in or is SUPERUSER, CREATEROLE, CREATEDB, REPLICATION or BYPASSRLS; one of the six core groups (`mg_reader`, `mg_sync`, `mg_proposer`, `mg_approver`, `mg_writer`, `mg_notifier`) is missing |
| catalog | login roles | a configured role is missing, cannot log in, is SUPERUSER, or has BYPASSRLS, CREATEROLE, CREATEDB or REPLICATION (the line names the role and the attribute); or it may set `session_replication_role` (which switches ordinary triggers off) |
| catalog | ownership | a configured role or an `mg_*` group owns an object in `mg`, or a configured role is a member of the owner |
| catalog | triggers | one of the eleven triggers (immutable proposals, append-only history, outcome rules, derived note columns, the proposal guard) is missing, disabled, replica-only, has a `WHEN` condition, fires on other events or calls another function |
| catalog | rules | a rewrite rule (`CREATE RULE`) sits on a table or view of `mg`, apart from the `_RETURN` rule that makes a view: a rule can replace a write with nothing, or with another statement, without touching a grant or a trigger |
| privileges | matrix | an `mg_*` group holds a privilege in `mg` not in the table of `schema/README.md`, lacks one, or holds one WITH GRANT OPTION; an `mg_scope_*` role holds any privilege |
| privileges | nesting | an `mg_*` group is a member of another role (every member would inherit it) |
| privileges | effective, configured roles | a login role of the file can do more in `mg` than the `mg_*` groups and scope roles the file gives it, however the privilege reached it: a grant to the role itself (on a table, a view, a sequence, a function, the schema, or one column), a role outside `mg_*`, a predefined role such as `pg_write_all_data` or `pg_read_all_data`, ownership, membership of the owner or of a superuser. One line per role, with the privileges and objects |
| privileges | effective, other roles | any other role, LOGIN or not, holds a privilege in `mg` that does not come from an `mg_*` role it is a member of. The owner, superusers and the predefined `pg_*` roles are not reported. A role outside the expected file that is a member of the owner or of a superuser (an administrator) is a warning, and a failure with `--strict` |
| memberships | consumers | a consumer's `mg_scope_*` memberships, direct or inherited through any role, differ from `scopes`; it is not in `mg_reader`; it is in `mg_proposer` without `propose = true` or the other way round; it is in `mg_sync`, `mg_approver`, `mg_writer`, `mg_notifier` or another `mg_*` role |
| memberships | tools | the sync, approver, writer or notifier role is not in its group. Other `mg_*` roles: warning (failure with `--strict`); when such a role carries privileges, the effective check above fails as well. The tools themselves refuse to run with a role that holds another `mg_*` role |
| memberships | strangers | a login role that is not in the file (nor the owner, nor a superuser) holds an `mg_*` role: warning (failure with `--strict`). What it holds beyond those roles is a failure (effective, other roles) |
| probes | identity | the DSN logs in as another role than the one in the file (the other probes are skipped) |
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
    verify: 47 passed, 0 failed, 0 warning(s)

## What it does not prove

V1 to V5 in the [threat model](threat-model.md#known-limitations): a probe of an empty scope proves little, the
server's own configuration (which token maps to which DSN) is not checked, the owner and superusers are outside
the wall, the result holds for the moment of the run only, and the text of functions, views and triggers is not
compared with the shipped schema.
