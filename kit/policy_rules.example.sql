-- policy_rules.example.sql: the path policy of MEMORY_POLICY.example.md, section 2 and 3, as the database needs it.
--
-- Run as the owner of schema mg (plain SQL, no psql commands):
--     psql "$OWNER_DSN" -v ON_ERROR_STOP=1 -f policy_rules.sql
-- To see what it would change without changing anything:
--     psql "$OWNER_DSN" -v ON_ERROR_STOP=1 -c 'BEGIN' -f policy_rules.sql -c 'ROLLBACK'
--
-- The first statement makes mg.policy_rules EQUAL to the rows below: rules that are not listed are removed, missing
-- ones are added, changed ones are set back. It answers with the number of rows it removed and the number it
-- added or changed. Zero and zero means the database already matched this file; anything else means the table
-- had drifted from the written policy (and has now been repaired: find out who changed it and why).
--
-- Rules apply to proposals made after they are set: the category of a proposal is fixed when it is made.
-- Keep the rows identical to the table in MEMORY_POLICY.md; the prefixes are relative to the vault root.

WITH wanted (path_prefix, category) AS (
    VALUES ('Finance/',               'forbidden'),
           ('_inbox/',                'forbidden'),
           ('VAULT_SCHEMA.md',        'forbidden'),
           ('MEMORY_POLICY.md',       'forbidden'),
           ('Journal/assistant-log/', 'auto_approve')
), removed AS (
    DELETE FROM mg.policy_rules r
     WHERE NOT EXISTS (SELECT 1 FROM wanted w WHERE w.path_prefix = r.path_prefix)
    RETURNING 1
), written AS (
    INSERT INTO mg.policy_rules AS r (path_prefix, category)
    SELECT w.path_prefix, w.category FROM wanted w
    ON CONFLICT (path_prefix) DO UPDATE SET category = EXCLUDED.category
     WHERE r.category <> EXCLUDED.category
    RETURNING 1
)
SELECT (SELECT count(*) FROM removed) AS rules_removed,
       (SELECT count(*) FROM written) AS rules_added_or_changed;

-- The daily cap of proposals per consumer (section 3). Answers with one row when the value had to be changed.
INSERT INTO mg.settings AS s (key, value) VALUES ('daily_proposal_cap', '30')
ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value
 WHERE s.value IS DISTINCT FROM EXCLUDED.value
RETURNING s.key AS setting_changed, s.value;

-- The policy as the database now has it.
SELECT path_prefix, category FROM mg.policy_rules ORDER BY path_prefix;
