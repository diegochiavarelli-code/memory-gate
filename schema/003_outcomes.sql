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

-- Birth of an outcome, right after the proposal row. auto_approve goes straight to the write queue, decided by
-- 'policy'. Runs as the inserting role (the owner, through mg.propose).
CREATE OR REPLACE FUNCTION mg.outcomes_birth()
RETURNS trigger
LANGUAGE plpgsql SECURITY INVOKER
SET search_path = pg_catalog, mg, pg_temp
AS $$
BEGIN
  IF mg.category(NEW.target_path) = 'auto_approve' THEN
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
CREATE OR REPLACE FUNCTION mg.claim(p_proposal_id bigint, p_expected_revision integer)
RETURNS integer
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, mg, pg_temp
AS $$
DECLARE
  v_row mg.outcomes;
BEGIN
  v_row := mg.outcome_lock(p_proposal_id, p_expected_revision);
  IF NOT (v_row.decision = 'approved' AND v_row.execution = 'queued') THEN
    RAISE EXCEPTION 'transition not allowed: %/% -> approved/writing', v_row.decision, v_row.execution
      USING ERRCODE = 'MG422';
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

-- Queues. Plain views owned by the owner; access is by GRANT only. Views whose column list changed are dropped
-- first, because CREATE OR REPLACE VIEW cannot remove or reorder columns.
CREATE OR REPLACE VIEW mg.approval_queue WITH (security_barrier = true) AS
SELECT p.id AS proposal_id, o.revision, p.created_at, p.consumer, p.target_path, p.body, p.source, p.base_hash
  FROM mg.proposals p
  JOIN mg.outcomes o ON o.proposal_id = p.id
 WHERE o.decision = 'pending';

-- Approved but not yet written: lets the approver reject a queued or failed write, requeue a failed one and
-- release a stale claim.
CREATE OR REPLACE VIEW mg.approved_unwritten WITH (security_barrier = true) AS
SELECT p.id AS proposal_id, o.revision, o.execution, o.decided_by, o.decided_at, o.claimed_by, o.claimed_at,
       o.failure_reason, p.consumer, p.target_path, p.body
  FROM mg.proposals p
  JOIN mg.outcomes o ON o.proposal_id = p.id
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
REVOKE ALL ON FUNCTION mg.outcomes_birth(), mg.outcomes_transition(), mg.outcomes_log(),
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
