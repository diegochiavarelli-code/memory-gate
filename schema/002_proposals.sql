-- 002_proposals.sql -- Memory Gate: write proposals and path policy. Apply after 001_core.sql.
--
-- Consumers never write notes. A login role that is a member of mg_proposer may call mg.propose(); nothing else.
-- It cannot read notes, other proposals, the policy rules or the queues. The consumer recorded on a proposal is
-- always session_user (the authenticated login role), never a parameter.
-- Guards enforced by the database:
--   * target_path shape (CHECK constraints) and forbidden prefixes (trigger, also for direct owner inserts);
--   * at most settings.daily_proposal_cap proposals per consumer in the last 24 hours (trigger, serialized per
--     consumer with an advisory lock so concurrent calls cannot overshoot);
--   * idempotency: the same (consumer, idempotency_key) always returns the first proposal's id;
--   * proposals are immutable: no UPDATE, DELETE or TRUNCATE, not even by the owner.

BEGIN;

INSERT INTO mg.settings (key, value) VALUES ('daily_proposal_cap', '30') ON CONFLICT (key) DO NOTHING;

CREATE TABLE IF NOT EXISTS mg.proposals (
    id              bigserial PRIMARY KEY,
    created_at      timestamptz NOT NULL DEFAULT now(),
    consumer        text NOT NULL DEFAULT session_user,
    body            text NOT NULL CHECK (char_length(body) BETWEEN 1 AND 20000),
    target_path     text NOT NULL,
    source          text CHECK (source IS NULL OR char_length(source) <= 1000),
    idempotency_key text CHECK (idempotency_key IS NULL OR char_length(idempotency_key) BETWEEN 1 AND 200),
    base_hash       text CHECK (base_hash IS NULL OR base_hash ~ '^[0-9a-f]{64}$'),
    UNIQUE (consumer, idempotency_key)
);

-- Path shape, re-applied on every run (ADD CONSTRAINT validates existing rows too).
--   length 1..500; relative (no leading '/'); no '..' anywhere; no control characters (C0, DEL, C1, U+2028/9);
--   no backslash; no empty or '.' segments (so 'a//b' and './Finance/x' cannot dodge a prefix rule).
ALTER TABLE mg.proposals DROP CONSTRAINT IF EXISTS proposals_target_path_shape;
ALTER TABLE mg.proposals ADD CONSTRAINT proposals_target_path_shape CHECK (
    char_length(target_path) BETWEEN 1 AND 500
    AND left(target_path, 1) <> '/'
    AND position('..' IN target_path) = 0
    AND target_path !~ '[\x01-\x1f\x7f-\x9f\u2028\u2029]'  -- regex escapes, no literal characters
    AND position(E'\\' IN target_path) = 0
    AND target_path !~ '(^|/)\.?(/|$)'
);

CREATE INDEX IF NOT EXISTS proposals_consumer_created_idx ON mg.proposals (consumer, created_at);

COMMENT ON TABLE mg.proposals IS
  'Write proposals from consumers. Insert only through mg.propose(); rows are immutable.';

-- Path policy. The longest matching prefix wins; no match means needs_approval.
CREATE TABLE IF NOT EXISTS mg.policy_rules (
    path_prefix text PRIMARY KEY CHECK (char_length(path_prefix) BETWEEN 1 AND 500 AND left(path_prefix, 1) <> '/'),
    category    text NOT NULL CHECK (category IN ('needs_approval', 'auto_approve', 'forbidden'))
);
COMMENT ON TABLE mg.policy_rules IS
  'Path prefix rules for proposals: needs_approval (default), auto_approve, forbidden. Longest prefix wins. '
  'Matching ignores Unicode normalization form, and letter case as far as lower() of this database goes.';

-- Category of a target path. Comparison is on lower-cased NFC text on both sides, so 'finance/x.md' or a
-- decomposed accent cannot dodge a rule written as 'Finance/'. lower() follows the database's locale: with the C
-- locale it folds ASCII letters only, and no locale folds everything a file system may fold (U+017F, the long s,
-- opens a folder spelled with "s" on APFS). So this is not the wall against such spellings: the writer is, which
-- refuses a path that exists in the vault only under another spelling (other_spelling). Owner only; called by
-- triggers and mg.propose.
CREATE OR REPLACE FUNCTION mg.category(p_target_path text)
RETURNS text
LANGUAGE sql STABLE SECURITY INVOKER
SET search_path = pg_catalog, mg, pg_temp
AS $$
  SELECT coalesce(
    (SELECT r.category
       FROM mg.policy_rules r
      WHERE starts_with(normalize(lower(p_target_path), NFC), normalize(lower(r.path_prefix), NFC))
      ORDER BY char_length(r.path_prefix) DESC, r.path_prefix
      LIMIT 1),
    'needs_approval')
$$;

-- Before insert: forbidden prefixes and the per-consumer daily cap. Runs as the inserting role, which is the
-- owner (mg.propose is SECURITY DEFINER; nobody else has INSERT).
CREATE OR REPLACE FUNCTION mg.proposals_guard()
RETURNS trigger
LANGUAGE plpgsql SECURITY INVOKER
SET search_path = pg_catalog, mg, pg_temp
AS $$
DECLARE
  v_cap   integer;
  v_count integer;
BEGIN
  IF mg.category(NEW.target_path) = 'forbidden' THEN
    RAISE EXCEPTION 'target_path is under a forbidden prefix'
      USING ERRCODE = 'MG403';
  END IF;

  -- A missing or non-numeric setting falls back to the default instead of raising a cast error.
  SELECT CASE WHEN s.value ~ '^[0-9]{1,6}$' THEN s.value::integer END INTO v_cap
    FROM mg.settings s WHERE s.key = 'daily_proposal_cap';
  v_cap := coalesce(v_cap, 30);
  -- Serialize inserts of the same consumer so that concurrent calls cannot all pass the count below.
  PERFORM pg_advisory_xact_lock(hashtextextended('mg.proposals:' || NEW.consumer, 0));
  SELECT count(*) INTO v_count
    FROM mg.proposals p
   WHERE p.consumer = NEW.consumer AND p.created_at > now() - interval '24 hours';
  IF v_count >= v_cap THEN
    RAISE EXCEPTION 'daily proposal cap reached (% in the last 24 hours)', v_cap
      USING ERRCODE = 'MG429';
  END IF;
  RETURN NEW;
END
$$;
DROP TRIGGER IF EXISTS proposals_guard ON mg.proposals;
CREATE TRIGGER proposals_guard BEFORE INSERT ON mg.proposals
  FOR EACH ROW EXECUTE FUNCTION mg.proposals_guard();

-- Shared trigger function for append-only tables: rejects UPDATE, DELETE and TRUNCATE for everyone, owner
-- included. It protects against mistakes and compromised application roles, not against a superuser or the
-- owner dropping or disabling the trigger.
CREATE OR REPLACE FUNCTION mg.reject_change()
RETURNS trigger
LANGUAGE plpgsql SECURITY INVOKER
SET search_path = pg_catalog, mg, pg_temp
AS $$
BEGIN
  RAISE EXCEPTION '% on mg.% is not allowed: this table is append-only', TG_OP, TG_TABLE_NAME
    USING ERRCODE = 'MG405';
END
$$;
DROP TRIGGER IF EXISTS proposals_immutable ON mg.proposals;
CREATE TRIGGER proposals_immutable BEFORE UPDATE OR DELETE ON mg.proposals
  FOR EACH ROW EXECUTE FUNCTION mg.reject_change();
DROP TRIGGER IF EXISTS proposals_no_truncate ON mg.proposals;
CREATE TRIGGER proposals_no_truncate BEFORE TRUNCATE ON mg.proposals
  FOR EACH STATEMENT EXECUTE FUNCTION mg.reject_change();

-- The only way in. Records session_user as the consumer; replays with a known idempotency key return the
-- existing id without inserting (and without counting against the cap).
CREATE OR REPLACE FUNCTION mg.propose(
    p_body            text,
    p_target_path     text,
    p_source          text DEFAULT NULL,
    p_idempotency_key text DEFAULT NULL,
    p_base_hash       text DEFAULT NULL)
RETURNS bigint
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, mg, pg_temp
AS $$
DECLARE
  v_consumer text := session_user;
  v_id       bigint;
BEGIN
  IF p_idempotency_key IS NOT NULL THEN
    -- The lock of the guard trigger, taken before the lookup: a retry that runs while the first call is still
    -- inserting waits here and then finds its row. Without it the retry went on to the insert, and when the first
    -- call had filled the daily cap the trigger answered "cap reached" for a proposal that was in fact stored.
    PERFORM pg_advisory_xact_lock(hashtextextended('mg.proposals:' || v_consumer, 0));
    SELECT p.id INTO v_id FROM mg.proposals p
     WHERE p.consumer = v_consumer AND p.idempotency_key = p_idempotency_key;
    IF v_id IS NOT NULL THEN
      RETURN v_id;
    END IF;
  END IF;

  INSERT INTO mg.proposals (consumer, body, target_path, source, idempotency_key, base_hash)
  VALUES (v_consumer, p_body, p_target_path, p_source, p_idempotency_key, p_base_hash)
  ON CONFLICT (consumer, idempotency_key) DO NOTHING
  RETURNING id INTO v_id;

  IF v_id IS NULL THEN
    -- A concurrent call with the same key committed first.
    SELECT p.id INTO v_id FROM mg.proposals p
     WHERE p.consumer = v_consumer AND p.idempotency_key = p_idempotency_key;
  END IF;
  RETURN v_id;
END
$$;

REVOKE ALL ON mg.proposals, mg.policy_rules, mg.proposals_id_seq
  FROM PUBLIC, mg_reader, mg_sync, mg_proposer, mg_approver, mg_writer;
REVOKE ALL ON FUNCTION mg.category(text), mg.proposals_guard(), mg.reject_change(),
  mg.propose(text, text, text, text, text)
  FROM PUBLIC, mg_reader, mg_sync, mg_proposer, mg_approver, mg_writer;

GRANT EXECUTE ON FUNCTION mg.propose(text, text, text, text, text) TO mg_proposer;

COMMIT;
