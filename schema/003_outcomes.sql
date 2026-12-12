-- 003_outcomes.sql -- Memory Gate: outcome of every proposal, append-only history, approval and write
-- queues. Apply after 002_proposals.sql.
--
-- State of a proposal = (decision, execution) plus a revision number:
--
--                    decide(approved)            claim                  mark_written
--     pending/none ------------------> approved/queued ------> approved/writing ------------> approved/written
--          |                             |        ^                 |       |                     (final)
--          |                             |        | requeue         |       | mark_failed, or
--          |                             |        |                 |       | release_stale (claim older than
--          |                             |   approved/failed <------+-------+  settings.claim_timeout_minutes)
--          |                             |        |
--          | decide(rejected)            |        | decide(rejected)
--          v                             v        v
--     rejected/none <--------------------+--------+     (final; never from approved/writing)
--
-- A claimed write (approved/writing) cannot be rejected: the writer may already be changing the vault. Only the
-- writer that claimed it can mark it written or failed; if that writer dies, the approver releases the stale
-- claim to approved/failed and then requeues or rejects it. Nothing ever returns to pending. Every change bumps
-- the revision by exactly one and writes a history row.
-- A proposal is born approved/queued, decided by 'policy', only when its target is under an auto_approve prefix
-- AND its proposer can read nothing but the scope 'public' and is no more than a consumer (mg.public_only) AND the
-- folder of the target holds no note of another scope (mg.folder_reserved, asked by mg.outcomes_birth); every
-- other proposal is born pending/none and waits for a person. The folder is asked again when the writer claims
-- such an item (mg.claim): if a reserved note has appeared in it since, the item goes to approved/failed with the
-- reason 'policy_recheck' instead of being handed to the writer, and waits for the approver.
-- Roles (all through SECURITY DEFINER functions with compare-and-swap on the revision; no direct UPDATE):
--   mg_approver : mg.decide, mg.requeue, mg.release_stale; reads mg.approval_queue and mg.approved_unwritten.
--   mg_writer   : mg.claim, mg.mark_written, mg.mark_failed; reads mg.write_queue and mg.my_claims.
--   mg_proposer : mg.my_proposals (own proposals only).
-- Error codes: MG404 unknown proposal, MG409 revision conflict, MG422 transition not allowed, MG423 claimed by
-- another writer, MG405 change to an append-only table.

BEGIN;

INSERT INTO mg.settings (key, value) VALUES ('claim_timeout_minutes', '15') ON CONFLICT (key) DO NOTHING;

CREATE TABLE IF NOT EXISTS mg.outcomes (
    proposal_id    bigint PRIMARY KEY REFERENCES mg.proposals (id),
    revision       integer NOT NULL DEFAULT 1 CHECK (revision >= 1),
    decision       text NOT NULL DEFAULT 'pending',
    execution      text NOT NULL DEFAULT 'none',
    decided_by     text,
    decided_at     timestamptz,
    claimed_by     text,
    claimed_at     timestamptz,
    written_ref    text CHECK (written_ref IS NULL OR char_length(written_ref) BETWEEN 1 AND 500),
    failure_reason text CHECK (failure_reason IS NULL OR char_length(failure_reason) BETWEEN 1 AND 2000),
    updated_at     timestamptz NOT NULL DEFAULT now()
);

-- Value and consistency constraints, re-applied on every run (ADD CONSTRAINT validates existing rows too).
ALTER TABLE mg.outcomes DROP CONSTRAINT IF EXISTS outcomes_decision_check;
ALTER TABLE mg.outcomes ADD CONSTRAINT outcomes_decision_check
  CHECK (decision IN ('pending', 'approved', 'rejected'));
ALTER TABLE mg.outcomes DROP CONSTRAINT IF EXISTS outcomes_execution_check;
ALTER TABLE mg.outcomes ADD CONSTRAINT outcomes_execution_check
  CHECK (execution IN ('none', 'queued', 'writing', 'written', 'failed'));
ALTER TABLE mg.outcomes DROP CONSTRAINT IF EXISTS outcomes_state_consistent;
ALTER TABLE mg.outcomes ADD CONSTRAINT outcomes_state_consistent CHECK (
       (decision = 'pending'  AND execution = 'none')
    OR (decision = 'rejected' AND execution = 'none')
    OR (decision = 'approved' AND execution IN ('queued', 'writing', 'written', 'failed'))
);
ALTER TABLE mg.outcomes DROP CONSTRAINT IF EXISTS outcomes_claim_consistent;
ALTER TABLE mg.outcomes ADD CONSTRAINT outcomes_claim_consistent CHECK (
    execution <> 'writing' OR (claimed_by IS NOT NULL AND claimed_at IS NOT NULL)
);

CREATE INDEX IF NOT EXISTS outcomes_state_idx ON mg.outcomes (decision, execution);

CREATE TABLE IF NOT EXISTS mg.outcome_history (
    id             bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    proposal_id    bigint NOT NULL,
    revision       integer NOT NULL,
    decision       text NOT NULL,
    execution      text NOT NULL,
    claimed_by     text,
    written_ref    text,
    failure_reason text,
    actor          text NOT NULL DEFAULT session_user,
    at             timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS outcome_history_proposal_idx ON mg.outcome_history (proposal_id, id);

COMMENT ON TABLE mg.outcomes IS
  'Current outcome of each proposal. Changed only through mg.decide/requeue/release_stale/claim/mark_written/'
  'mark_failed.';
COMMENT ON TABLE mg.outcome_history IS
  'Append-only log: one row when an outcome is created and one per change, with the login role that made it.';

-- Can this login role read nothing but the scope 'public', and is it nothing more than a consumer? Asked at the
-- birth of an outcome: only such a proposer may be approved by the policy alone. A role that reads a reserved
-- scope can carry its text (by confusion, or on an instruction it read in a note) into a proposal, and under an
-- auto_approve prefix nobody would stand between that text and a note everybody reads. So can a role that reads
-- the notes, or other consumers' proposals, by another road. A role that reads only 'public' has nothing to carry.
--
-- True only when every answer below is certain; in doubt the answer is false and the proposal waits for a person:
--   * the role exists (a name that is unknown, dropped or NULL: false);
--   * the scope 'public' is registered and its marker role exists (after a rename of either, nobody can say
--     which scope is the one everybody reads: false for every role);
--   * the role is a member of no other registered scope. Membership is asked as mg.can_read asks it
--     (pg_has_role ... 'MEMBER'), so a membership that is indirect, or granted WITH INHERIT FALSE, counts: both
--     let the role read the scope. A superuser is a member of every role;
--   * mg_reader and mg_proposer both exist (without them this is not the schema the list below was written for);
--   * no role in X is more than a consumer, where X is every role the role is a member of, asked with 'MEMBER'
--     again: itself, what it reaches through other roles, and what was granted WITH INHERIT FALSE or SET FALSE
--     (such a membership gives no privilege until the role says SET ROLE, or until the grant is altered, and then
--     it gives them all). More than a consumer is a role that
--       1. is a superuser, or has BYPASSRLS, CREATEROLE, REPLICATION or CREATEDB;
--       2. is a predefined role of PostgreSQL, whichever it is (their names start with pg_, a prefix reserved for
--          them): some read every table, some read the files of the server;
--       3. is the group of a tool: mg_sync, mg_approver, mg_writer (the last two read other consumers' proposals
--          in the queues) or mg_notifier;
--       4. owns schema mg;
--       5. holds a membership WITH ADMIN OPTION, in whatever role (pg_auth_members.admin_option): it can make
--          any role a member of that one, itself included when it only administers it. On a scope's marker role
--          that is the power to decide who reads the scope; on mg_reader or mg_proposer, who is a consumer. A
--          consumer is a member, never the one who hands memberships out;
--       6. holds in schema mg anything that is not in the list written out in the function, in `allowed`:
--              SELECT   on the view readable_notes
--              EXECUTE  on can_read(text), search(text, integer), search_config(),
--                       propose(text, text, text, text, text), my_proposals(integer)
--          and USAGE on the schema: all that these files grant to mg_reader and mg_proposer. Beyond a consumer's
--          is: any other privilege on any table, view or sequence of the schema, or on a column of one (SELECT on
--          mg.notes or on one of its columns, which was the whole of this test once, is one case of it); EXECUTE
--          on any other function; CREATE on the schema; a privilege of the list, or USAGE on the schema, held
--          WITH GRANT OPTION; and owning a table, a view, a sequence or a function of the schema (the owner of a
--          function replaces its body, and every consumer executes it). What the role holds is asked with the
--          has_*_privilege functions: a grant to PUBLIC, the owner's rights and what is inherited all count.
--          The list is written out, and NOT read from the catalog as "whatever the two groups were granted",
--          as it was at first: a yardstick read from the catalog moves with the mistake it should catch. After
--          `GRANT SELECT ON mg.notes TO mg_reader` every consumer held what its group held, passed, and had its
--          proposals approved by the policy while it read every note. A change of the grants at the end of
--          these files must be made in this list and in the server's as well; a test compares the three.
--          An object is recognised by its name inside the schema's oid and, for a function, by its argument
--          types as oidvectortypes prints them under this function's own search_path.
-- The server asks the same six of its own login on every connection (_VET in memory_gate/db.py): the two texts
-- are one rule, and tests/db/test_more_than_a_consumer.py puts every case to both and compares both lists with
-- the grants of a freshly applied schema. One thing only the server can ask, because it is about a session and
-- not about a role: whether session_replication_role is 'origin' in the session it has just opened.
-- What it does NOT know: it is a photograph of the grants at the moment of the proposal, so a role that held a
-- reserved scope until a minute ago and lost it passes, with whatever it read while it held it.
-- Roles and objects are handed over as oids, because the functions raise for a name that does not exist; given an
-- oid that is no longer there they answer NULL, which counts as held (IS NOT FALSE). MAINTAIN exists from
-- PostgreSQL 17 and naming it on 16 is an error: it joins the list only where the server knows it. STABLE,
-- SECURITY INVOKER, owner only: called by the trigger below, which runs as the owner.
CREATE OR REPLACE FUNCTION mg.public_only(p_role text)
RETURNS boolean
LANGUAGE plpgsql STABLE SECURITY INVOKER
SET search_path = pg_catalog, mg, pg_temp
AS $$
DECLARE
  v_role  oid;
  v_ns    oid;
  v_owner oid;
  v_base  oid[];
BEGIN
  SELECT r.oid INTO v_role FROM pg_catalog.pg_roles r WHERE r.rolname = p_role;
  IF v_role IS NULL THEN
    RETURN false;
  END IF;
  IF NOT EXISTS (SELECT 1
                   FROM mg.scopes s
                   JOIN pg_catalog.pg_roles g ON g.rolname = 'mg_scope_' || s.name
                  WHERE s.name = 'public') THEN
    RETURN false;
  END IF;
  IF EXISTS (SELECT 1
               FROM mg.scopes s
               JOIN pg_catalog.pg_roles g ON g.rolname = 'mg_scope_' || s.name
              WHERE s.name <> 'public'
                AND pg_has_role(v_role, g.oid, 'MEMBER') IS NOT FALSE) THEN
    RETURN false;
  END IF;
  SELECT n.oid, n.nspowner INTO v_ns, v_owner FROM pg_catalog.pg_namespace n WHERE n.nspname = 'mg';
  SELECT array_agg(b.oid) INTO v_base FROM pg_catalog.pg_roles b WHERE b.rolname IN ('mg_reader', 'mg_proposer');
  IF v_ns IS NULL OR v_owner IS NULL OR v_base IS NULL OR cardinality(v_base) <> 2 THEN
    RETURN false;
  END IF;
  RETURN NOT EXISTS (
    WITH x AS (
      SELECT m.oid, m.rolname::text AS name, m.rolsuper, m.rolbypassrls, m.rolcreaterole, m.rolreplication,
             m.rolcreatedb
        FROM pg_catalog.pg_roles m
       WHERE pg_has_role(v_role, m.oid, 'MEMBER') IS NOT FALSE
    ), privilege (name, asked) AS (
      VALUES ('SELECT', 'column'), ('INSERT', 'column'), ('UPDATE', 'column'), ('REFERENCES', 'column'),
             ('DELETE', 'table'), ('TRUNCATE', 'table'), ('TRIGGER', 'table'),
             ('USAGE', 'sequence'), ('SELECT', 'sequence'), ('UPDATE', 'sequence')
      UNION ALL
      SELECT 'MAINTAIN', 'table' WHERE current_setting('server_version_num')::integer >= 170000
    ), allowed (kind, name, arguments, privilege) AS (
      VALUES ('view', 'readable_notes', '', 'SELECT'),
             ('function', 'can_read', 'text', 'EXECUTE'),
             ('function', 'search', 'text, integer', 'EXECUTE'),
             ('function', 'search_config', '', 'EXECUTE'),
             ('function', 'propose', 'text, text, text, text, text', 'EXECUTE'),
             ('function', 'my_proposals', 'integer', 'EXECUTE')
    )
    SELECT 1
      FROM x
     WHERE x.rolsuper OR x.rolbypassrls OR x.rolcreaterole OR x.rolreplication OR x.rolcreatedb
        -- not a privilege of schema mg, and worth all of them: it switches off every trigger of a session
        OR has_parameter_privilege(x.oid, 'session_replication_role', 'SET') IS NOT FALSE
        OR starts_with(x.name, 'pg_')
        OR x.name IN ('mg_sync', 'mg_approver', 'mg_writer', 'mg_notifier')
        OR x.oid = v_owner
        OR EXISTS (SELECT 1 FROM pg_catalog.pg_auth_members a WHERE a.member = x.oid AND a.admin_option)
    UNION ALL
    SELECT 1
      -- A privilege of the list is asked WITH GRANT OPTION: holding it is a consumer's, passing it on is not.
      FROM pg_catalog.pg_class c
      JOIN privilege p ON (p.asked = 'sequence') = (c.relkind = 'S')
     CROSS JOIN LATERAL (
           SELECT p.name || CASE WHEN EXISTS (SELECT 1 FROM allowed a
                                               WHERE a.kind = 'view' AND c.relkind = 'v'
                                                 AND a.name = c.relname AND a.privilege = p.name)
                                 THEN ' WITH GRANT OPTION' ELSE '' END) AS beyond_it (privilege)
     WHERE c.relnamespace = v_ns
       AND c.relkind IN ('r', 'p', 'v', 'm', 'f', 'S')
       AND EXISTS (SELECT 1 FROM x
                    WHERE CASE p.asked
                          WHEN 'column' THEN has_any_column_privilege(x.oid, c.oid, beyond_it.privilege)
                          WHEN 'table' THEN has_table_privilege(x.oid, c.oid, beyond_it.privilege)
                          ELSE has_sequence_privilege(x.oid, c.oid, beyond_it.privilege) END IS NOT FALSE)
    UNION ALL
    SELECT 1
      FROM pg_catalog.pg_proc f
     CROSS JOIN LATERAL (
           SELECT CASE WHEN EXISTS (SELECT 1 FROM allowed a
                                     WHERE a.kind = 'function' AND a.name = f.proname
                                       AND a.arguments = oidvectortypes(f.proargtypes))
                       THEN 'EXECUTE WITH GRANT OPTION' ELSE 'EXECUTE' END) AS beyond_it (privilege)
     WHERE f.pronamespace = v_ns
       AND EXISTS (SELECT 1 FROM x WHERE has_function_privilege(x.oid, f.oid, beyond_it.privilege) IS NOT FALSE)
    UNION ALL
    SELECT 1
      FROM x
     WHERE has_schema_privilege(x.oid, v_ns, 'CREATE, USAGE WITH GRANT OPTION') IS NOT FALSE
    UNION ALL
    SELECT 1
      FROM x, pg_catalog.pg_class c
     WHERE c.relnamespace = v_ns AND c.relowner = x.oid
    UNION ALL
    SELECT 1
      FROM x, pg_catalog.pg_proc f
     WHERE f.pronamespace = v_ns AND f.proowner = x.oid);
END
$$;

-- Does the folder this text lands in hold a note that is not public? The one question automatic approval asks
-- about the target, at the birth of an outcome and again when the writer claims it. The folder is compared by
-- mg.folder_key (001_core.sql): everything before the last '/', in NFC and lower case, so another letter case or
-- another Unicode form of the same folder is the same folder, and so is the same file name spelled differently.
-- It replaces a question about the note alone (a row of mg.notes with exactly the target's path), which two
-- targets escaped: the path of a reserved note in another letter case, which on a file system that folds case IS
-- that note, and a new note in a folder of reserved notes, whose scope the scope map decides by the folder and
-- which nobody had read before it was written there.
-- A note with no scope does not exist (the column is NOT NULL); IS DISTINCT FROM is there so that a doubt counts
-- as reserved. What it does NOT know: it reads mg.notes, the copy the sync made. A reserved note that the sync
-- has not copied yet, a folder that is reserved in the scope map but still empty, and a folder reached under
-- another name through the file system are not seen. And only the folder itself is asked, not the folders above
-- or below it: 'Projects/' with reserved notes says nothing about 'Projects/open/'.
-- STABLE, SECURITY INVOKER, owner only: called by mg.outcomes_birth and mg.claim, which both run as the owner.
CREATE OR REPLACE FUNCTION mg.folder_reserved(p_target_path text)
RETURNS boolean
LANGUAGE sql STABLE SECURITY INVOKER
SET search_path = pg_catalog, mg, pg_temp
AS $$
  SELECT EXISTS (SELECT 1
                   FROM mg.notes n
                  WHERE mg.folder_key(n.path) = mg.folder_key(p_target_path)
                    AND n.scope IS DISTINCT FROM 'public')
$$;

-- Birth of an outcome, right after the proposal row. A proposal goes straight to the write queue, decided by
-- 'policy', only when all three of these hold:
--   * its target is under an auto_approve prefix;
--   * its proposer reads nothing but 'public' and is nothing more than a consumer (mg.public_only above);
--   * the text does not land among reserved notes: the folder of the target holds no note with a scope other than
--     'public' (mg.folder_reserved above). Without this, text that no person read was appended to an existing
--     note of a reserved scope, or written as a new note beside reserved ones, whenever the owner had put that
--     path under auto_approve.
-- Every other proposal is born pending, exactly as under needs_approval. What the database cannot judge stays as
-- it was: a folder with no row in mg.notes is a folder that does not exist yet, or one the sync has not copied,
-- and nothing here says which scope its notes will have. mg.claim asks the third question again, because the
-- answer is a photograph and the item may wait in the queue.
-- The role asked about is the consumer recorded on the proposal: mg.propose stores session_user there, and it is
-- the name the approver sees. The proposer learns little that is new: it already reads decision and execution of
-- its own proposals, and a proposal that waits under an auto_approve prefix tells it only that a person will look.
-- Runs as the inserting role: the owner, through mg.propose, which is SECURITY DEFINER. Nobody else holds INSERT
-- on mg.proposals; a role that was given it by mistake can run neither mg.category nor mg.public_only, cannot
-- read mg.notes and cannot insert into mg.outcomes, so its insert fails here and no outcome is born at all.
CREATE OR REPLACE FUNCTION mg.outcomes_birth()
RETURNS trigger
LANGUAGE plpgsql SECURITY INVOKER
SET search_path = pg_catalog, mg, pg_temp
AS $$
DECLARE
  v_by_policy boolean := false;
BEGIN
  IF mg.category(NEW.target_path) = 'auto_approve' AND mg.public_only(NEW.consumer) THEN
    v_by_policy := NOT mg.folder_reserved(NEW.target_path);
  END IF;
  IF v_by_policy IS TRUE THEN
    INSERT INTO mg.outcomes (proposal_id, decision, execution, decided_by, decided_at)
    VALUES (NEW.id, 'approved', 'queued', 'policy', now());
  ELSE
    INSERT INTO mg.outcomes (proposal_id) VALUES (NEW.id);
  END IF;
  RETURN NEW;
END
$$;
DROP TRIGGER IF EXISTS outcomes_birth ON mg.proposals;
CREATE TRIGGER outcomes_birth AFTER INSERT ON mg.proposals
  FOR EACH ROW EXECUTE FUNCTION mg.outcomes_birth();

-- Transition rules, enforced for every UPDATE (functions and owner alike).
CREATE OR REPLACE FUNCTION mg.outcomes_transition()
RETURNS trigger
LANGUAGE plpgsql SECURITY INVOKER
SET search_path = pg_catalog, mg, pg_temp
AS $$
BEGIN
  IF NEW.proposal_id <> OLD.proposal_id THEN
    RAISE EXCEPTION 'proposal_id is immutable' USING ERRCODE = 'MG422';
  END IF;
  IF NEW.revision <> OLD.revision + 1 THEN
    RAISE EXCEPTION 'revision must advance by exactly one (current %, got %)', OLD.revision, NEW.revision
      USING ERRCODE = 'MG409';
  END IF;
  IF NOT (
       (OLD.decision = 'pending'  AND OLD.execution = 'none'
          AND ((NEW.decision = 'approved' AND NEW.execution = 'queued')
            OR (NEW.decision = 'rejected' AND NEW.execution = 'none')))
    OR (OLD.decision = 'approved' AND OLD.execution IN ('queued', 'failed')
          AND NEW.decision = 'rejected' AND NEW.execution = 'none')
    OR (OLD.decision = 'approved' AND OLD.execution = 'queued'
          AND NEW.decision = 'approved' AND NEW.execution = 'writing')
    OR (OLD.decision = 'approved' AND OLD.execution = 'writing'
          AND NEW.decision = 'approved' AND NEW.execution IN ('written', 'failed'))
    OR (OLD.decision = 'approved' AND OLD.execution = 'failed'
          AND NEW.decision = 'approved' AND NEW.execution = 'queued')
  ) THEN
    RAISE EXCEPTION 'transition not allowed: %/% -> %/%', OLD.decision, OLD.execution, NEW.decision, NEW.execution
      USING ERRCODE = 'MG422';
  END IF;
  NEW.updated_at := now();
  RETURN NEW;
END
$$;
DROP TRIGGER IF EXISTS outcomes_transition ON mg.outcomes;
CREATE TRIGGER outcomes_transition BEFORE UPDATE ON mg.outcomes
  FOR EACH ROW EXECUTE FUNCTION mg.outcomes_transition();

CREATE OR REPLACE FUNCTION mg.outcomes_log()
RETURNS trigger
LANGUAGE plpgsql SECURITY INVOKER
SET search_path = pg_catalog, mg, pg_temp
AS $$
BEGIN
  INSERT INTO mg.outcome_history (proposal_id, revision, decision, execution, claimed_by, written_ref,
                                  failure_reason)
  VALUES (NEW.proposal_id, NEW.revision, NEW.decision, NEW.execution, NEW.claimed_by, NEW.written_ref,
          NEW.failure_reason);
  RETURN NEW;
END
$$;
DROP TRIGGER IF EXISTS outcomes_log ON mg.outcomes;
CREATE TRIGGER outcomes_log AFTER INSERT OR UPDATE ON mg.outcomes
  FOR EACH ROW EXECUTE FUNCTION mg.outcomes_log();

-- Outcomes are never deleted; history is never changed, deleted or truncated (owner included).
DROP TRIGGER IF EXISTS outcomes_no_delete ON mg.outcomes;
CREATE TRIGGER outcomes_no_delete BEFORE DELETE ON mg.outcomes
  FOR EACH ROW EXECUTE FUNCTION mg.reject_change();
DROP TRIGGER IF EXISTS outcomes_no_truncate ON mg.outcomes;
CREATE TRIGGER outcomes_no_truncate BEFORE TRUNCATE ON mg.outcomes
  FOR EACH STATEMENT EXECUTE FUNCTION mg.reject_change();
DROP TRIGGER IF EXISTS outcome_history_immutable ON mg.outcome_history;
CREATE TRIGGER outcome_history_immutable BEFORE UPDATE OR DELETE ON mg.outcome_history
  FOR EACH ROW EXECUTE FUNCTION mg.reject_change();
DROP TRIGGER IF EXISTS outcome_history_no_truncate ON mg.outcome_history;
CREATE TRIGGER outcome_history_no_truncate BEFORE TRUNCATE ON mg.outcome_history
  FOR EACH STATEMENT EXECUTE FUNCTION mg.reject_change();

-- Locks the outcome row and checks the expected revision. Internal helper (owner only).
CREATE OR REPLACE FUNCTION mg.outcome_lock(p_proposal_id bigint, p_expected_revision integer)
RETURNS mg.outcomes
LANGUAGE plpgsql SECURITY INVOKER
SET search_path = pg_catalog, mg, pg_temp
AS $$
DECLARE
  v_row mg.outcomes;
BEGIN
  SELECT o.* INTO v_row FROM mg.outcomes o WHERE o.proposal_id = p_proposal_id FOR UPDATE;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'proposal % not found', p_proposal_id USING ERRCODE = 'MG404';
  END IF;
  IF p_expected_revision IS NULL OR v_row.revision <> p_expected_revision THEN
    RAISE EXCEPTION 'revision conflict on proposal %: expected %, current %',
      p_proposal_id, p_expected_revision, v_row.revision
      USING ERRCODE = 'MG409', HINT = 'Re-read the queue and retry with the current revision.';
  END IF;
  RETURN v_row;
END
$$;

-- Approver: approve or reject.
CREATE OR REPLACE FUNCTION mg.decide(p_proposal_id bigint, p_decision text, p_expected_revision integer)
RETURNS integer
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, mg, pg_temp
AS $$
DECLARE
  v_row mg.outcomes;
BEGIN
  IF p_decision IS NULL OR p_decision NOT IN ('approved', 'rejected') THEN
    RAISE EXCEPTION 'decision must be approved or rejected' USING ERRCODE = 'MG422';
  END IF;
  v_row := mg.outcome_lock(p_proposal_id, p_expected_revision);
  IF p_decision = 'rejected' AND v_row.decision = 'approved' AND v_row.execution = 'writing' THEN
    RAISE EXCEPTION 'cannot reject proposal %: the write is in progress (claimed by % at %)',
      p_proposal_id, v_row.claimed_by, v_row.claimed_at
      USING ERRCODE = 'MG422',
            HINT = 'Wait for mark_written or mark_failed, or use release_stale once the claim has timed out.';
  END IF;
  IF p_decision = 'approved' AND NOT (v_row.decision = 'pending') THEN
    RAISE EXCEPTION 'transition not allowed: %/% -> approved', v_row.decision, v_row.execution
      USING ERRCODE = 'MG422';
  END IF;
  IF p_decision = 'rejected'
     AND NOT (v_row.decision = 'pending'
              OR (v_row.decision = 'approved' AND v_row.execution IN ('queued', 'failed'))) THEN
    RAISE EXCEPTION 'transition not allowed: %/% -> rejected', v_row.decision, v_row.execution
      USING ERRCODE = 'MG422';
  END IF;
  UPDATE mg.outcomes o
     SET revision   = o.revision + 1,
         decision   = p_decision,
         execution  = CASE WHEN p_decision = 'approved' THEN 'queued' ELSE 'none' END,
         decided_by = session_user,
         decided_at = now()
   WHERE o.proposal_id = p_proposal_id
  RETURNING o.revision INTO v_row.revision;
  RETURN v_row.revision;
END
$$;

-- Approver: send a failed write back to the queue. The previous claim is cleared (it stays in the history).
CREATE OR REPLACE FUNCTION mg.requeue(p_proposal_id bigint, p_expected_revision integer)
RETURNS integer
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, mg, pg_temp
AS $$
DECLARE
  v_row mg.outcomes;
BEGIN
  v_row := mg.outcome_lock(p_proposal_id, p_expected_revision);
  IF NOT (v_row.decision = 'approved' AND v_row.execution = 'failed') THEN
    RAISE EXCEPTION 'transition not allowed: %/% -> approved/queued', v_row.decision, v_row.execution
      USING ERRCODE = 'MG422';
  END IF;
  UPDATE mg.outcomes o
     SET revision = o.revision + 1, execution = 'queued', failure_reason = NULL,
         claimed_by = NULL, claimed_at = NULL
   WHERE o.proposal_id = p_proposal_id
  RETURNING o.revision INTO v_row.revision;
  RETURN v_row.revision;
END
$$;

-- Approver: a writer claimed the item and never finished. Allowed only once the claim is older than
-- settings.claim_timeout_minutes; the item becomes approved/failed with reason 'stale claim'.
CREATE OR REPLACE FUNCTION mg.release_stale(p_proposal_id bigint, p_expected_revision integer)
RETURNS integer
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, mg, pg_temp
AS $$
DECLARE
  v_row     mg.outcomes;
  v_minutes integer;
BEGIN
  v_row := mg.outcome_lock(p_proposal_id, p_expected_revision);
  IF NOT (v_row.decision = 'approved' AND v_row.execution = 'writing') THEN
    RAISE EXCEPTION 'transition not allowed: %/% -> approved/failed (release_stale needs approved/writing)',
      v_row.decision, v_row.execution
      USING ERRCODE = 'MG422';
  END IF;
  -- A missing or non-numeric setting falls back to the default instead of raising a cast error.
  SELECT CASE WHEN s.value ~ '^[0-9]{1,6}$' THEN s.value::integer END INTO v_minutes
    FROM mg.settings s WHERE s.key = 'claim_timeout_minutes';
  v_minutes := greatest(coalesce(v_minutes, 15), 0);
  IF v_row.claimed_at > now() - make_interval(mins => v_minutes) THEN
    RAISE EXCEPTION 'claim on proposal % is not stale yet (claimed at %, timeout % minutes)',
      p_proposal_id, v_row.claimed_at, v_minutes
      USING ERRCODE = 'MG422';
  END IF;
  UPDATE mg.outcomes o
     SET revision = o.revision + 1, execution = 'failed', failure_reason = 'stale claim'
   WHERE o.proposal_id = p_proposal_id
  RETURNING o.revision INTO v_row.revision;
  RETURN v_row.revision;
END
$$;

-- Writer: take a queued item before touching the vault. Of two concurrent claims only one wins; the other gets
-- MG409 because the revision has moved.
-- An item that the policy approved and that nobody has touched since is asked the folder question of its birth
-- once more (mg.folder_reserved): between the birth and the claim the sync may have copied a reserved note into
-- the folder, and no person ever looked at this text. Such an item is not handed over: in this same call it goes
-- queued -> writing -> failed, with the reason 'policy_recheck', and the function returns NULL instead of a
-- revision. Two steps, because the rules of mg.outcomes_transition know no road from queued to failed and this is
-- not the place to open one; the history shows both, with the writer's login. It is returned and not raised: an
-- exception would undo the change it reports. A writer that holds NULL holds no claim: mg.my_claims has no row
-- for it, and mg.mark_written and mg.mark_failed refuse it (MG409 for NULL, MG422 for any number).
-- The item then waits in mg.approved_unwritten like every failed write. The approver who requeues it has seen the
-- text and the column target_folder_reserved, so the question is not asked again: "untouched since birth" is
-- revision 1 (every change bumps it; a requeued item is at 4 or more), and decided_by stays 'policy' for the
-- record. Nothing returns to pending. An item a person approved is never asked: that person saw where it lands.
-- Only the folder is asked again, not mg.public_only: what the proposer could read when it wrote the text is a
-- fact of that moment, and a later grant does not change what the text can contain.
CREATE OR REPLACE FUNCTION mg.claim(p_proposal_id bigint, p_expected_revision integer)
RETURNS integer
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, mg, pg_temp
AS $$
DECLARE
  v_row    mg.outcomes;
  v_target text;
BEGIN
  v_row := mg.outcome_lock(p_proposal_id, p_expected_revision);
  IF NOT (v_row.decision = 'approved' AND v_row.execution = 'queued') THEN
    RAISE EXCEPTION 'transition not allowed: %/% -> approved/writing', v_row.decision, v_row.execution
      USING ERRCODE = 'MG422';
  END IF;
  IF v_row.decided_by = 'policy' AND v_row.revision = 1 THEN
    SELECT p.target_path INTO v_target FROM mg.proposals p WHERE p.id = p_proposal_id;
    IF mg.folder_reserved(v_target) IS NOT FALSE THEN
      UPDATE mg.outcomes o
         SET revision = o.revision + 1, execution = 'writing', claimed_by = session_user, claimed_at = now()
       WHERE o.proposal_id = p_proposal_id;
      UPDATE mg.outcomes o
         SET revision = o.revision + 1, execution = 'failed', failure_reason = 'policy_recheck'
       WHERE o.proposal_id = p_proposal_id;
      RETURN NULL;
    END IF;
  END IF;
  UPDATE mg.outcomes o
     SET revision = o.revision + 1, execution = 'writing', claimed_by = session_user, claimed_at = now()
   WHERE o.proposal_id = p_proposal_id
  RETURNING o.revision INTO v_row.revision;
  RETURN v_row.revision;
END
$$;

-- Common checks for the end of a write: approved/writing and claimed by the calling writer.
CREATE OR REPLACE FUNCTION mg.claimed_for_finish(p_proposal_id bigint, p_expected_revision integer, p_target text)
RETURNS mg.outcomes
LANGUAGE plpgsql SECURITY INVOKER
SET search_path = pg_catalog, mg, pg_temp
AS $$
DECLARE
  v_row mg.outcomes;
BEGIN
  v_row := mg.outcome_lock(p_proposal_id, p_expected_revision);
  IF NOT (v_row.decision = 'approved' AND v_row.execution = 'writing') THEN
    RAISE EXCEPTION 'transition not allowed: %/% -> approved/% (claim the item first)',
      v_row.decision, v_row.execution, p_target
      USING ERRCODE = 'MG422';
  END IF;
  IF v_row.claimed_by IS DISTINCT FROM session_user THEN
    RAISE EXCEPTION 'proposal % is claimed by another writer', p_proposal_id USING ERRCODE = 'MG423';
  END IF;
  RETURN v_row;
END
$$;

-- Writer: the approved text has been applied to the vault.
CREATE OR REPLACE FUNCTION mg.mark_written(p_proposal_id bigint, p_expected_revision integer, p_written_ref text)
RETURNS integer
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, mg, pg_temp
AS $$
DECLARE
  v_row mg.outcomes;
BEGIN
  v_row := mg.claimed_for_finish(p_proposal_id, p_expected_revision, 'written');
  UPDATE mg.outcomes o
     SET revision = o.revision + 1, execution = 'written', written_ref = p_written_ref
   WHERE o.proposal_id = p_proposal_id
  RETURNING o.revision INTO v_row.revision;
  RETURN v_row.revision;
END
$$;

-- Writer: the write could not be applied (for example base_hash no longer matches the note).
CREATE OR REPLACE FUNCTION mg.mark_failed(p_proposal_id bigint, p_expected_revision integer, p_reason text)
RETURNS integer
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, mg, pg_temp
AS $$
DECLARE
  v_row mg.outcomes;
BEGIN
  v_row := mg.claimed_for_finish(p_proposal_id, p_expected_revision, 'failed');
  UPDATE mg.outcomes o
     SET revision = o.revision + 1, execution = 'failed',
         failure_reason = coalesce(nullif(left(p_reason, 2000), ''), 'unspecified')
   WHERE o.proposal_id = p_proposal_id
  RETURNING o.revision INTO v_row.revision;
  RETURN v_row.revision;
END
$$;

-- Proposer: own proposals only (consumer = session_user), with their state. No body, no failure reason (the
-- reason is written by the writer and may describe notes the proposer cannot read).
CREATE OR REPLACE FUNCTION mg.my_proposals(p_days integer DEFAULT 7)
RETURNS TABLE (id bigint, created_at timestamptz, target_path text, source text, idempotency_key text,
               revision integer, decision text, execution text, decided_at timestamptz, updated_at timestamptz)
LANGUAGE sql STABLE SECURITY DEFINER
SET search_path = pg_catalog, mg, pg_temp
AS $$
  SELECT p.id, p.created_at, p.target_path, p.source, p.idempotency_key,
         o.revision, o.decision, o.execution, o.decided_at, o.updated_at
    FROM mg.proposals p
    LEFT JOIN mg.outcomes o ON o.proposal_id = p.id
   WHERE p.consumer = session_user
     AND p.created_at > now() - make_interval(days => least(greatest(coalesce(p_days, 7), 1), 366))
   ORDER BY p.id DESC
$$;

-- Queues. Plain views owned by the owner; access is by GRANT only. No view is ever dropped: CREATE OR REPLACE VIEW
-- cannot remove, rename or reorder columns, so a column is only ever added, and at the end.
--
-- The two views of the approver say where a proposal lands and whether its author can read that place. Approving
-- a proposal for a note its author cannot read tells the author, through written or failed in its own list, that
-- the note exists and, when it sent a base_hash, whether it guessed the content.
--   target_scope           : scope of the note at target_path in mg.notes; NULL when there is none (a new note,
--                            or one the sync has not copied yet).
--   consumer_reads_target  : is the proposing role a member of that scope's marker role, asked as mg.can_read
--                            asks it; NULL when target_scope is NULL or the role no longer exists; false when the
--                            scope's marker role is missing (then nobody reads the scope).
--   target_folder_reserved : does the folder of the target hold a note with a scope other than 'public'; never
--                            NULL. The question of mg.folder_reserved, which automatic approval asks: true is why
--                            a proposal under an auto_approve prefix waits here, or failed with 'policy_recheck'.
-- The note is found by its exact path. Paths in mg.notes are NFC and the writer writes to the NFC form of a
-- target, so the target is compared in NFC. A target that differs from a note's path in letter case only matches
-- nothing here and shows NULL in the first two columns, like a new note: whether it is the same file depends on
-- the vault's file system, and the writer refuses it (other_spelling) when the path exists there only under the
-- other spelling. The third column is the one that sees it: it compares folders, in NFC and lower case.
-- Both roles are found with a join on pg_roles and handed to pg_has_role as oids. Given a name, pg_has_role raises
-- for a role that does not exist (a consumer dropped after it proposed), and a guard in WHERE or in a join
-- condition is no promise about what is evaluated first. Given oids it has nothing to raise about: it is strict, so
-- a role that is not there gives NULL, whatever the planner does. The views run with the owner's privileges, so
-- the approver needs nothing on mg.notes.
-- The folder key is written out in the views, and is NOT a call to mg.folder_key: a function inside a view is
-- executed with the privileges of whoever reads the view, and the approver holds EXECUTE on nothing but its three
-- actions. The expression must stay the body of mg.folder_key, letter for letter; a test puts the same paths to
-- the function and to the views.
CREATE OR REPLACE VIEW mg.approval_queue WITH (security_barrier = true) AS
SELECT p.id AS proposal_id, o.revision, p.created_at, p.consumer, p.target_path, p.body, p.source, p.base_hash,
       n.scope AS target_scope,  -- from here on added at the end: CREATE OR REPLACE VIEW allows nothing else
       CASE WHEN n.scope IS NOT NULL AND c.oid IS NOT NULL
            THEN coalesce(pg_has_role(c.oid, g.oid, 'MEMBER'), false) END AS consumer_reads_target,
       r.key IS NOT NULL AS target_folder_reserved
  FROM mg.proposals p
  JOIN mg.outcomes o ON o.proposal_id = p.id
  LEFT JOIN mg.notes n ON n.path = normalize(p.target_path, NFC)
  LEFT JOIN pg_catalog.pg_roles c ON c.rolname = p.consumer
  LEFT JOIN pg_catalog.pg_roles g ON g.rolname = 'mg_scope_' || n.scope
  LEFT JOIN (SELECT DISTINCT lower(normalize(coalesce(substring(f.path from '^(.*)/'), ''), NFC)) AS key
               FROM mg.notes f
              WHERE f.scope IS DISTINCT FROM 'public') r
         ON r.key = lower(normalize(coalesce(substring(p.target_path from '^(.*)/'), ''), NFC))
 WHERE o.decision = 'pending';

-- Approved but not yet written: lets the approver reject a queued or failed write, requeue a failed one and
-- release a stale claim. target_scope and consumer_reads_target are those of mg.approval_queue, computed the same
-- way; so is the last column. base_hash, source and created_at were added with it: an approver who decides about
-- a failed write (one failed with 'policy_recheck' above all) needs what the approval queue shows.
CREATE OR REPLACE VIEW mg.approved_unwritten WITH (security_barrier = true) AS
SELECT p.id AS proposal_id, o.revision, o.execution, o.decided_by, o.decided_at, o.claimed_by, o.claimed_at,
       o.failure_reason, p.consumer, p.target_path, p.body,
       n.scope AS target_scope,
       CASE WHEN n.scope IS NOT NULL AND c.oid IS NOT NULL
            THEN coalesce(pg_has_role(c.oid, g.oid, 'MEMBER'), false) END AS consumer_reads_target,
       p.base_hash, p.source, p.created_at,  -- from here on added at the end, like the two above them
       r.key IS NOT NULL AS target_folder_reserved
  FROM mg.proposals p
  JOIN mg.outcomes o ON o.proposal_id = p.id
  LEFT JOIN mg.notes n ON n.path = normalize(p.target_path, NFC)
  LEFT JOIN pg_catalog.pg_roles c ON c.rolname = p.consumer
  LEFT JOIN pg_catalog.pg_roles g ON g.rolname = 'mg_scope_' || n.scope
  LEFT JOIN (SELECT DISTINCT lower(normalize(coalesce(substring(f.path from '^(.*)/'), ''), NFC)) AS key
               FROM mg.notes f
              WHERE f.scope IS DISTINCT FROM 'public') r
         ON r.key = lower(normalize(coalesce(substring(p.target_path from '^(.*)/'), ''), NFC))
 WHERE o.decision = 'approved' AND o.execution IN ('queued', 'writing', 'failed');

CREATE OR REPLACE VIEW mg.write_queue WITH (security_barrier = true) AS
SELECT p.id AS proposal_id, o.revision, p.target_path, p.body, p.base_hash, p.consumer, o.decided_by, o.decided_at
  FROM mg.proposals p
  JOIN mg.outcomes o ON o.proposal_id = p.id
 WHERE o.decision = 'approved' AND o.execution = 'queued';

-- Items the connecting writer has claimed and not finished (session_user is the caller, also inside a view).
CREATE OR REPLACE VIEW mg.my_claims WITH (security_barrier = true) AS
SELECT p.id AS proposal_id, o.revision, p.target_path, p.body, p.base_hash, o.claimed_at,
       p.consumer  -- last: CREATE OR REPLACE VIEW can only add columns at the end
  FROM mg.proposals p
  JOIN mg.outcomes o ON o.proposal_id = p.id
 WHERE o.decision = 'approved' AND o.execution = 'writing' AND o.claimed_by = session_user;

REVOKE ALL ON mg.outcomes, mg.outcome_history, mg.approval_queue, mg.approved_unwritten, mg.write_queue,
  mg.my_claims
  FROM PUBLIC, mg_reader, mg_sync, mg_proposer, mg_approver, mg_writer;
REVOKE ALL ON SEQUENCE mg.outcome_history_id_seq
  FROM PUBLIC, mg_reader, mg_sync, mg_proposer, mg_approver, mg_writer;
REVOKE ALL ON FUNCTION mg.public_only(text), mg.folder_reserved(text), mg.outcomes_birth(),
  mg.outcomes_transition(), mg.outcomes_log(),
  mg.outcome_lock(bigint, integer), mg.decide(bigint, text, integer), mg.requeue(bigint, integer),
  mg.release_stale(bigint, integer), mg.claim(bigint, integer), mg.claimed_for_finish(bigint, integer, text),
  mg.mark_written(bigint, integer, text), mg.mark_failed(bigint, integer, text), mg.my_proposals(integer)
  FROM PUBLIC, mg_reader, mg_sync, mg_proposer, mg_approver, mg_writer;

GRANT SELECT ON mg.approval_queue, mg.approved_unwritten TO mg_approver;
GRANT EXECUTE ON FUNCTION mg.decide(bigint, text, integer), mg.requeue(bigint, integer),
  mg.release_stale(bigint, integer) TO mg_approver;

GRANT SELECT ON mg.write_queue, mg.my_claims TO mg_writer;
GRANT EXECUTE ON FUNCTION mg.claim(bigint, integer), mg.mark_written(bigint, integer, text),
  mg.mark_failed(bigint, integer, text) TO mg_writer;

GRANT EXECUTE ON FUNCTION mg.my_proposals(integer) TO mg_proposer;

COMMIT;
