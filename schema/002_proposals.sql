-- 002_proposals.sql -- Memory Gate: write proposals and path policy. Apply after 001_core.sql.
--
-- Consumers never write notes. A login role that is a member of mg_proposer may call mg.propose(); nothing else.
-- It cannot read notes, other proposals, the policy rules or the queues. The consumer recorded on a proposal is
-- always session_user (the authenticated login role), never a parameter.
-- Guards enforced by the database:
--   * target_path shape (CHECK constraints) and forbidden prefixes (trigger, also for direct owner inserts);
--   * a policy rule names a folder ('Name/') or one note ('Name.md'), never a raw string (CHECK constraint);
--   * at most settings.daily_proposal_cap proposals per consumer in the last 24 hours (trigger, serialized per
--     consumer with an advisory lock so concurrent calls cannot overshoot; only in a read committed transaction,
--     the one level at which the count is taken after the lock: any other is refused, 0A000);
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
  'A prefix is a folder (it ends with /) or one note (it ends with .md). '
  'Matching ignores Unicode normalization form, and letter case as far as lower() of this database goes.';

-- Prefix shape, re-applied on every run. A rule written as a raw string covers every path that begins with its
-- text: as 'inbox' it also covered 'inbox-private/x.md', and as an auto_approve rule it let writes to a sibling
-- folder skip the person. A rule therefore names
--   * a folder, ending with '/': the folder and everything below it (a prefix match in mg.category); or
--   * one note, ending with '.md' in any letter case: that path and no other (an exact match in mg.category, so
--     'Log.md' covers neither 'Log.md.old.md' nor a folder 'Log.md/');
-- and has the shape of the start of a target path: relative (a leading '/' is an empty first segment), no '..'
-- anywhere, no control characters (the class of proposals_target_path_shape), no backslash, no empty or '.'
-- segment. No target path can contain any of these, so such a rule could only mislead who reads the table.
-- Added NOT VALID and validated below, after the rows already in the table have been looked at.
ALTER TABLE mg.policy_rules DROP CONSTRAINT IF EXISTS policy_rules_path_prefix_shape;
ALTER TABLE mg.policy_rules ADD CONSTRAINT policy_rules_path_prefix_shape CHECK (
    position('..' IN path_prefix) = 0
    AND path_prefix !~ '[\x01-\x1f\x7f-\x9f\u2028\u2029]'  -- regex escapes, no literal characters
    AND position(E'\\' IN path_prefix) = 0
    AND path_prefix !~ '(^|/)\.?/'       -- no empty or '.' segment, which also means no leading '/'
    AND path_prefix ~ '(/|\.[mM][dD])$'  -- a folder, or one note
) NOT VALID;

-- Rules that are already in the table are checked, never rewritten. Turning 'inbox' into 'inbox/' would be a
-- guess: the owner may have meant the note 'inbox.md', or have relied on the rule covering 'inbox-private/' too.
-- A guess would change what is forbidden, and what is written without a person, behind the owner's back. So a
-- rule of another shape stops this file, which rolls back whole, with a message that names the rules; the owner
-- removes each one, adds it again in the form that was meant, and applies the schema again.
DO $$
DECLARE
  v_check text;
  v_count bigint;
  v_shown text;
BEGIN
  -- The expression of the constraint, read back from the catalog: one definition, not a copy that could drift.
  SELECT pg_get_expr(c.conbin, c.conrelid) INTO STRICT v_check
    FROM pg_catalog.pg_constraint c
   WHERE c.conrelid = 'mg.policy_rules'::regclass AND c.conname = 'policy_rules_path_prefix_shape';
  -- At most ten rules, 60 characters each, and '?' for every character outside printable ASCII: a stored prefix
  -- may hold anything, and this text is printed on the owner's terminal.
  EXECUTE format(
    $q$SELECT count(*),
              string_agg(quote_literal(regexp_replace(left(b.path_prefix, 60), '[^ -~]', '?', 'g')) || ' ('
                         || b.category || ')', ', ' ORDER BY b.path_prefix) FILTER (WHERE b.n <= 10)
         FROM (SELECT r.path_prefix, r.category, row_number() OVER (ORDER BY r.path_prefix) AS n
                 FROM mg.policy_rules r
                WHERE (%s) IS NOT TRUE) b$q$, v_check)
    INTO v_count, v_shown;
  IF v_count > 0 THEN
    RAISE EXCEPTION 'mg.policy_rules: % rule(s) name neither a folder nor a note: %',
      v_count, v_shown || CASE WHEN v_count > 10 THEN ', ...' ELSE '' END
      USING ERRCODE = 'check_violation',
            TABLE = 'policy_rules',
            CONSTRAINT = 'policy_rules_path_prefix_shape',
            DETAIL = 'A rule names a folder or one note: its prefix must end with ''/'' (the folder and '
                     'everything below it) or with ''.md'' (that note only), and hold no empty, ''.'' or '
                     '''..'' segment, no backslash and no control character. Above, ''?'' stands for a character '
                     'outside printable ASCII.',
            HINT = 'Nothing was changed, and no rule is rewritten for you: its meaning is yours to decide. Remove '
                   'each rule named above and add it again in the form you mean (for a folder, ''inbox'' becomes '
                   '''inbox/''), with DELETE and INSERT on mg.policy_rules or with memory-gate-admin policy unset '
                   'and policy set; then apply the schema again.';
  END IF;
END
$$;
ALTER TABLE mg.policy_rules VALIDATE CONSTRAINT policy_rules_path_prefix_shape;

-- One rule per folder or note, whatever its spelling. 'Inbox/' and 'inbox/', or one name in two Unicode forms, are
-- the same folder to mg.category: two such rules gave it two answers, and which one won followed the collation of
-- the database. The key below is the text mg.category compares. Rules already in the table are checked, never
-- merged: which category was meant is the owner's to say. The message follows the rules of the one above.
DO $$
DECLARE
  v_count bigint;
  v_shown text;
BEGIN
  SELECT count(*),
         string_agg(quote_literal(regexp_replace(left(b.path_prefix, 60), '[^ -~]', '?', 'g')) || ' ('
                    || b.category || ')', ', ' ORDER BY b.path_prefix) FILTER (WHERE b.n <= 10)
    INTO v_count, v_shown
    FROM (SELECT r.path_prefix, r.category, row_number() OVER (ORDER BY r.path_prefix) AS n
            FROM mg.policy_rules r
           WHERE EXISTS (SELECT 1
                           FROM mg.policy_rules o
                          WHERE o.path_prefix <> r.path_prefix
                            AND lower(normalize(o.path_prefix, NFC)) = lower(normalize(r.path_prefix, NFC)))) b;
  IF v_count > 0 THEN
    RAISE EXCEPTION 'mg.policy_rules: % rule(s) name a folder or a note that another rule names in another spelling: %',
      v_count, v_shown || CASE WHEN v_count > 10 THEN ', ...' ELSE '' END
      USING ERRCODE = 'unique_violation',
            TABLE = 'policy_rules',
            CONSTRAINT = 'policy_rules_folded_key',
            DETAIL = 'Two rules that differ only in letter case or in Unicode form cover the same paths. Above, '
                     '''?'' stands for a character outside printable ASCII.',
            HINT = 'Nothing was changed, and no rule is chosen for you. Keep one rule of each pair and remove the '
                   'other, with DELETE on mg.policy_rules or with memory-gate-admin policy unset; then apply the '
                   'schema again.';
  END IF;
END
$$;
CREATE UNIQUE INDEX IF NOT EXISTS policy_rules_folded_key ON mg.policy_rules (lower(normalize(path_prefix, NFC)));

-- Category of a target path: the longest rule that covers it. A rule that ends with '/' covers every path below
-- that folder; any other rule (one note, 'Name.md') covers that path only. Both sides are brought to NFC first
-- and lower-cased after, so 'finance/x.md' or a decomposed accent cannot dodge a rule written as 'Finance/'. The
-- order matters: where lower() folds ASCII letters only, lower-casing first turned a decomposed capital (E plus a
-- combining accent) into the small letter, and a precomposed one stayed a capital, so the two forms of one name
-- stopped matching. The longest rule is the longest in that same folded form. lower() follows the database's
-- locale: with the C locale it folds ASCII letters only, and no locale folds everything a file system may fold (U+017F, the long s,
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
      WHERE CASE WHEN right(r.path_prefix, 1) = '/'
                 THEN starts_with(lower(normalize(p_target_path, NFC)), lower(normalize(r.path_prefix, NFC)))
                 ELSE lower(normalize(p_target_path, NFC)) = lower(normalize(r.path_prefix, NFC)) END
      ORDER BY char_length(lower(normalize(r.path_prefix, NFC))) DESC, r.path_prefix
      LIMIT 1),
    'needs_approval')
$$;

-- Before insert: forbidden prefixes and the per-consumer daily cap. Runs as the inserting role, which is the
-- owner (mg.propose is SECURITY DEFINER; nobody else has INSERT).
-- The cap is a lock and then a count, and the count is right only if it sees what was committed before the lock
-- was granted. In read committed every statement of this function takes a new snapshot, so it does. In a
-- repeatable read or serializable transaction the snapshot is the one of the transaction's first statement: a
-- session that looked at anything before other sessions of the same consumer filled the cap went on counting
-- the rows of that moment, and inserted past the cap. Such a transaction is refused here (feature_not_supported,
-- 0A000), where the counting is, so that an insert by the owner that does not come through mg.propose meets the
-- same refusal; mg.propose says it first, before anything else. 'read uncommitted' is read committed in
-- PostgreSQL and is served.
-- The count is also right only if "the last 24 hours" end now. They end at now(), which is the moment the
-- transaction started, and that is also what created_at records for the new row. A SQL client that opened read
-- committed transactions on earlier days and kept them open counted from those days and dated its rows there:
-- outside the window of every other session, and of every other such transaction, so each of them had a whole
-- cap to itself. So a transaction that has been open for more than one minute is refused, with the same SQLSTATE
-- as the wrong isolation level (feature_not_supported): a proposal is made in a transaction of its own. It is
-- asked twice here: at the start, and again when the consumer's lock has been granted, because the wait for that
-- lock is where a transaction that started young grows old (another session of the same consumer holds it for
-- as long as it likes). After the second check created_at is at most a minute behind the clock, which is the
-- error of the window. mg.propose asks first, before anything else, like the isolation level. created_at itself
-- is not changed: it stays the start of the transaction, as now() is everywhere else in these files.
CREATE OR REPLACE FUNCTION mg.proposals_guard()
RETURNS trigger
LANGUAGE plpgsql SECURITY INVOKER
SET search_path = pg_catalog, mg, pg_temp
AS $$
DECLARE
  v_cap   integer;
  v_count integer;
  v_level text := current_setting('transaction_isolation');
BEGIN
  IF v_level NOT IN ('read committed', 'read uncommitted') THEN
    RAISE EXCEPTION 'a proposal can only be made in a read committed transaction (this one is %)', v_level
      USING ERRCODE = 'feature_not_supported',
            HINT = 'Call it in a transaction of its own, or one started with ISOLATION LEVEL READ COMMITTED.';
  END IF;
  IF clock_timestamp() - now() > interval '1 minute' THEN
    RAISE EXCEPTION 'a proposal is made in a transaction of its own: this one has been open for more than one minute'
      USING ERRCODE = 'feature_not_supported',
            HINT = 'Commit or roll back, and call it again in a new transaction.';
  END IF;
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
  -- Asked again: the wait for the lock may have been long, and the count below starts at now().
  IF clock_timestamp() - now() > interval '1 minute' THEN
    RAISE EXCEPTION 'a proposal is made in a transaction of its own: this one has been open for more than one minute'
      USING ERRCODE = 'feature_not_supported',
            HINT = 'Commit or roll back, and call it again in a new transaction.';
  END IF;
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
-- existing id without inserting (and without counting against the cap). Before anything else it refuses a
-- transaction that is not read committed (see mg.proposals_guard: the daily cap cannot hold in one), with the
-- same message and SQLSTATE as the guard, so that the answer does not depend on which rows the caller's snapshot
-- happens to hold: without it the replay of a key the snapshot does not see would fail in some other way.
-- Then it refuses a transaction that has been open for more than one minute (see mg.proposals_guard: the cap is
-- counted from the start of the transaction, and the row is dated there), again with the guard's message and
-- SQLSTATE, and again for a replay too: one answer for an old transaction, whatever it asks.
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
  v_level    text := current_setting('transaction_isolation');
BEGIN
  IF v_level NOT IN ('read committed', 'read uncommitted') THEN
    RAISE EXCEPTION 'a proposal can only be made in a read committed transaction (this one is %)', v_level
      USING ERRCODE = 'feature_not_supported',
            HINT = 'Call it in a transaction of its own, or one started with ISOLATION LEVEL READ COMMITTED.';
  END IF;
  IF clock_timestamp() - now() > interval '1 minute' THEN
    RAISE EXCEPTION 'a proposal is made in a transaction of its own: this one has been open for more than one minute'
      USING ERRCODE = 'feature_not_supported',
            HINT = 'Commit or roll back, and call it again in a new transaction.';
  END IF;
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
