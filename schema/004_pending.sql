-- 004_pending.sql -- Memory Gate: a summary of the approval queue for a scheduled job. Apply after
-- 003_outcomes.sql.
--
-- Nothing announces a new proposal: the approver has to look. This file lets a job look instead, with the least
-- it needs. The job logs in as a role that is a member of mg_notifier and calls mg.pending_summary(): how many
-- proposals wait for a person, per consumer, and since when. Telling the person (mail, chat, a desktop
-- notification) is left to the operator's own tools.
--
-- Trust boundary enforced here:
--   * mg_notifier : may call mg.pending_summary and nothing else. It learns which consumers have pending
--                   proposals, how many, and the time of the oldest one; never a proposal's text, target path,
--                   source or id, and nothing about notes, decisions or writes.
--   * mg_approver : may call it too (it already reads mg.approval_queue), so that a deployment without a
--                   notifier role can run the same job with the approver's login.

BEGIN;

-- The group role, created and re-asserted like the five of 001_core.sql.
DO $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'mg_notifier') THEN
    CREATE ROLE mg_notifier NOLOGIN;
  END IF;
  -- Only when an attribute differs: on PostgreSQL 16+ only a superuser may name SUPERUSER, REPLICATION or
  -- BYPASSRLS in ALTER ROLE, and a dedicated CREATEROLE owner must be able to re-apply the schema.
  IF EXISTS (SELECT 1 FROM pg_catalog.pg_roles
              WHERE rolname = 'mg_notifier'
                AND (rolcanlogin OR rolsuper OR rolcreatedb OR rolcreaterole OR rolreplication OR rolbypassrls)) THEN
    ALTER ROLE mg_notifier NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
  END IF;
END
$$;

-- One row per consumer with pending proposals: its login role, how many of its proposals wait, and the
-- created_at of the oldest of them. With p_older_than_minutes only proposals created at least that long ago are
-- counted, so that a job can ignore what was filed a moment ago (NULL, 0 or a negative number: all of them). A
-- proposal is pending from the moment it is made until a person decides, and nothing ever returns to pending, so
-- its age in the queue is its age. Counts and timestamps only, by construction: the query names no other column.
-- Rows come in the byte order of the role names (COLLATE "C"): the same order on every server, whatever its locale.
CREATE OR REPLACE FUNCTION mg.pending_summary(p_older_than_minutes integer DEFAULT 0)
RETURNS TABLE (consumer text, pending bigint, oldest timestamptz)
LANGUAGE sql STABLE SECURITY DEFINER
SET search_path = pg_catalog, mg, pg_temp
AS $$
  SELECT p.consumer, count(*), min(p.created_at)
    FROM mg.proposals p
    JOIN mg.outcomes o ON o.proposal_id = p.id
   WHERE o.decision = 'pending'
     AND (coalesce(p_older_than_minutes, 0) <= 0
          OR p.created_at <= now() - make_interval(mins => p_older_than_minutes))
   GROUP BY p.consumer
   ORDER BY p.consumer COLLATE "C"
$$;

COMMENT ON FUNCTION mg.pending_summary(integer) IS
  'Pending proposals per consumer: count and oldest created_at. No text, path, source or id.';

-- Privileges. mg_notifier is not known to the earlier files, so everything it may hold in mg is taken away here
-- (this file is applied last): a grant added to it by hand does not survive re-applying the schema.
REVOKE ALL ON ALL TABLES IN SCHEMA mg FROM mg_notifier;
REVOKE ALL ON ALL SEQUENCES IN SCHEMA mg FROM mg_notifier;
REVOKE ALL ON ALL ROUTINES IN SCHEMA mg FROM mg_notifier;
REVOKE ALL ON SCHEMA mg FROM mg_notifier;
REVOKE ALL ON FUNCTION mg.pending_summary(integer)
  FROM PUBLIC, mg_reader, mg_sync, mg_proposer, mg_approver, mg_writer, mg_notifier;

GRANT USAGE ON SCHEMA mg TO mg_notifier;
GRANT EXECUTE ON FUNCTION mg.pending_summary(integer) TO mg_notifier, mg_approver;

COMMIT;
