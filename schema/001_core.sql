-- 001_core.sql -- Memory Gate: schema, roles, settings, scopes, notes and the scoped read path.
--
-- Apply as the role that will own every Memory Gate object (a dedicated owner with CREATEROLE is recommended;
-- a superuser also works). Apply 001, 002, 003, 004 in this order. Every file can be re-applied: objects are created
-- with IF NOT EXISTS / CREATE OR REPLACE, roles in DO blocks, seed rows with ON CONFLICT DO NOTHING, and the
-- privileges of the project roles are revoked and granted again on every run.
--
-- Trust boundaries enforced here (by the database, not by the application):
--   * mg_reader  : may SELECT only mg.readable_notes and call mg.search; sees a note only if the connecting
--                  login role is a member of mg_scope_<scope of the note>.
--   * mg_sync    : may INSERT/UPDATE/DELETE mg.notes (plus mg.upsert_note), read mg.scopes and the key
--                  columns of mg.notes (never title, content or tsv).
--   * mg_scope_* : marker roles, no privileges of their own; membership grants visibility of one scope.
-- Nobody but the owner has direct SELECT on mg.notes.

BEGIN;

CREATE SCHEMA IF NOT EXISTS mg;
REVOKE ALL ON SCHEMA mg FROM PUBLIC;

-- Every function created in mg gets EXECUTE for PUBLIC by default, and ALTER DEFAULT PRIVILEGES ... IN SCHEMA
-- cannot revoke that (per-schema defaults only add to the global ones). Each file therefore revokes PUBLIC
-- explicitly on every object it creates; tests/db fail if any object in mg is left reachable by PUBLIC.

-- Project roles. They are group roles: never LOGIN, never privileged. Re-asserted on every run so that a manual
-- change (for example ALTER ROLE mg_reader LOGIN) is undone by re-applying the schema.
DO $$
DECLARE
  r text;
BEGIN
  FOREACH r IN ARRAY ARRAY['mg_reader', 'mg_sync', 'mg_proposer', 'mg_approver', 'mg_writer'] LOOP
    IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = r) THEN
      EXECUTE format('CREATE ROLE %I NOLOGIN', r);
    END IF;
    -- Only when an attribute differs: on PostgreSQL 16+ only a superuser may name SUPERUSER, REPLICATION or
    -- BYPASSRLS in ALTER ROLE, and a dedicated CREATEROLE owner must be able to re-apply the schema.
    IF EXISTS (SELECT 1 FROM pg_catalog.pg_roles
                WHERE rolname = r
                  AND (rolcanlogin OR rolsuper OR rolcreatedb OR rolcreaterole OR rolreplication OR rolbypassrls)) THEN
      EXECUTE format('ALTER ROLE %I NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS', r);
    END IF;
  END LOOP;
END
$$;

-- Key/value settings read by triggers and helper functions. Seed values never overwrite an existing row.
CREATE TABLE IF NOT EXISTS mg.settings (
    key   text PRIMARY KEY,
    value text
);
INSERT INTO mg.settings (key, value) VALUES ('search_config', 'simple') ON CONFLICT (key) DO NOTHING;
COMMENT ON TABLE mg.settings IS 'Memory Gate settings (search_config, daily_proposal_cap). Owner only.';

-- Scopes. A scope is a named slice of the vault; reading it requires membership of role mg_scope_<name>.
CREATE TABLE IF NOT EXISTS mg.scopes (
    name        text PRIMARY KEY CHECK (name ~ '^[a-z][a-z0-9_]{0,30}$'),
    description text
);
COMMENT ON TABLE mg.scopes IS 'Registered scopes. Each one has a NOLOGIN marker role mg_scope_<name>.';

-- Registers a scope and creates its marker role if missing. Owner only (EXECUTE revoked from PUBLIC, never
-- granted). SECURITY INVOKER on purpose: whoever is ever granted EXECUTE must also hold CREATEROLE.
-- A role of that name that is already there is taken as the marker only if it is a plain one. Membership of it is
-- the key to the scope, and this function did not make it: a role that can log in is somebody's login that would
-- read the scope as itself, and a role with an attribute would hand that attribute to whoever may SET ROLE to it.
-- Such a role is refused (invalid_role_specification, 0P000) and nothing is registered; unlike the five groups
-- above it is not altered for you, because a role that logs in belongs to somebody. This file registers `public`
-- on every run, so an ordinary marker role, created here or by hand, keeps passing.
CREATE OR REPLACE FUNCTION mg.scope_add(p_name text, p_description text DEFAULT NULL)
RETURNS void
LANGUAGE plpgsql SECURITY INVOKER
SET search_path = pg_catalog, mg, pg_temp
AS $$
DECLARE
  v_role text;
BEGIN
  IF p_name IS NULL OR p_name !~ '^[a-z][a-z0-9_]{0,30}$' THEN
    RAISE EXCEPTION 'invalid scope name: must match ^[a-z][a-z0-9_]{0,30}$'
      USING ERRCODE = '22023';
  END IF;
  v_role := 'mg_scope_' || p_name;
  IF EXISTS (SELECT 1 FROM pg_catalog.pg_roles r
              WHERE r.rolname = v_role
                AND (r.rolcanlogin OR r.rolsuper OR r.rolcreatedb OR r.rolcreaterole OR r.rolreplication
                     OR r.rolbypassrls)) THEN
    -- The name is safe to print: p_name passed the pattern above.
    RAISE EXCEPTION 'role % exists and is not a plain marker role: it can log in or has an attribute', v_role
      USING ERRCODE = 'invalid_role_specification',
            DETAIL = 'The marker role of a scope is NOLOGIN and has none of SUPERUSER, CREATEDB, CREATEROLE, '
                     'REPLICATION, BYPASSRLS. Nothing was registered.',
            HINT = format('If the role is meant to be the marker of this scope: ALTER ROLE %I NOLOGIN NOSUPERUSER '
                          'NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS (as a superuser, when it has '
                          'SUPERUSER, REPLICATION or BYPASSRLS), then add the scope again. If it is somebody''s '
                          'role, choose another scope name.', v_role);
  END IF;
  INSERT INTO mg.scopes (name, description) VALUES (p_name, p_description)
  ON CONFLICT (name) DO UPDATE
    SET description = coalesce(EXCLUDED.description, mg.scopes.description);
  IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = v_role) THEN
    EXECUTE format('CREATE ROLE %I NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS',
                   v_role);
  END IF;
END
$$;

SELECT mg.scope_add('public', 'Notes every consumer may read.');

-- Search configuration used for both indexing and querying. SECURITY DEFINER so that readers and the sync role
-- can use it without reading mg.settings; it exposes nothing but the configuration name.
CREATE OR REPLACE FUNCTION mg.search_config()
RETURNS regconfig
LANGUAGE sql STABLE SECURITY DEFINER
SET search_path = pg_catalog, mg, pg_temp
AS $$
  SELECT coalesce((SELECT s.value FROM mg.settings s WHERE s.key = 'search_config'), 'simple')::regconfig
$$;

-- Notes: a copy of the vault. Written by the sync role, read by consumers only through mg.readable_notes.
CREATE TABLE IF NOT EXISTS mg.notes (
    path         text PRIMARY KEY CHECK (path <> ''),
    scope        text NOT NULL DEFAULT 'public' REFERENCES mg.scopes (name),
    title        text,
    content      text NOT NULL,
    content_hash text NOT NULL,
    tsv          tsvector,
    modified_at  timestamptz,
    synced_at    timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS notes_tsv_idx ON mg.notes USING gin (tsv);
CREATE INDEX IF NOT EXISTS notes_scope_idx ON mg.notes (scope);
COMMENT ON TABLE mg.notes IS
  'Copy of the vault. No direct access for consumers: read through mg.readable_notes. '
  'tsv and content_hash are always recomputed by trigger notes_derive.';

-- Derived columns, recomputed on every insert and update: the caller cannot supply a wrong hash or index.
-- After changing settings.search_config, rebuild the index with: UPDATE mg.notes SET content = content;
CREATE OR REPLACE FUNCTION mg.notes_derive()
RETURNS trigger
LANGUAGE plpgsql SECURITY INVOKER
SET search_path = pg_catalog, mg, pg_temp
AS $$
DECLARE
  v_cfg regconfig := mg.search_config();
BEGIN
  NEW.content_hash := encode(sha256(convert_to(NEW.content, 'UTF8')), 'hex');
  NEW.tsv := setweight(to_tsvector(v_cfg, coalesce(NEW.title, '')), 'A')
          || setweight(to_tsvector(v_cfg, NEW.content), 'B');
  RETURN NEW;
END
$$;
DROP TRIGGER IF EXISTS notes_derive ON mg.notes;
CREATE TRIGGER notes_derive BEFORE INSERT OR UPDATE ON mg.notes
  FOR EACH ROW EXECUTE FUNCTION mg.notes_derive();

-- Atomic upsert for the sync role. INSERT ... ON CONFLICT DO UPDATE SET content = EXCLUDED.content would need
-- SELECT on content, which mg_sync deliberately lacks. Returns 'inserted', 'updated' or 'unchanged' (same hash,
-- scope, title and modified_at: the row is not touched).
CREATE OR REPLACE FUNCTION mg.upsert_note(
    p_path        text,
    p_scope       text,
    p_title       text,
    p_content     text,
    p_modified_at timestamptz DEFAULT NULL)
RETURNS text
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, mg, pg_temp
AS $$
DECLARE
  v_old mg.notes;
BEGIN
  SELECT n.* INTO v_old FROM mg.notes n WHERE n.path = p_path FOR UPDATE;
  IF NOT FOUND THEN
    INSERT INTO mg.notes (path, scope, title, content, modified_at)
    VALUES (p_path, coalesce(p_scope, 'public'), p_title, p_content, p_modified_at)
    ON CONFLICT (path) DO NOTHING;
    IF FOUND THEN
      RETURN 'inserted';
    END IF;
    -- A concurrent upsert inserted the row first: fall through and update it.
    SELECT n.* INTO v_old FROM mg.notes n WHERE n.path = p_path FOR UPDATE;
  END IF;
  IF v_old.content_hash = encode(sha256(convert_to(p_content, 'UTF8')), 'hex')
     AND v_old.scope = coalesce(p_scope, 'public')
     AND v_old.title IS NOT DISTINCT FROM p_title
     AND v_old.modified_at IS NOT DISTINCT FROM p_modified_at THEN
    RETURN 'unchanged';
  END IF;
  UPDATE mg.notes n
     SET scope = coalesce(p_scope, 'public'), title = p_title, content = p_content,
         modified_at = p_modified_at, synced_at = now()
   WHERE n.path = p_path;
  RETURN 'updated';
END
$$;

-- can_read: is the CONNECTING login role a member of mg_scope_<scope>?
--
-- Why session_user and not current_user:
--   * A view without security_invoker checks table privileges as the view owner, but it does not change
--     current_user: in mg.readable_notes both functions would see the caller. They diverge elsewhere.
--   * Inside any SECURITY DEFINER function current_user is the function owner (normally a member of every
--     scope, or a superuser). If such a function ever reads mg.readable_notes, current_user would show it the
--     whole vault; session_user keeps the filter bound to whoever authenticated.
--   * SET ROLE can only switch to a role the login role is a member of, so it can never widen what
--     session_user grants; with session_user it cannot narrow it either.
-- Consequence: a connection pooler that logs in as one shared role and then SET ROLEs to each consumer is NOT
-- supported; every consumer must authenticate as its own login role. Superusers are members of every role.
-- STABLE: memberships do not change within a statement. Returns false (never raises) for unknown scopes.
CREATE OR REPLACE FUNCTION mg.can_read(p_scope text)
RETURNS boolean
LANGUAGE plpgsql STABLE SECURITY INVOKER
SET search_path = pg_catalog, mg, pg_temp
AS $$
DECLARE
  v_role oid;
BEGIN
  IF p_scope IS NULL THEN
    RETURN false;
  END IF;
  SELECT r.oid INTO v_role FROM pg_catalog.pg_roles r WHERE r.rolname = 'mg_scope_' || p_scope;
  IF v_role IS NULL THEN
    RETURN false;
  END IF;
  RETURN pg_catalog.pg_has_role(session_user, v_role, 'MEMBER');
END
$$;

-- Scoped read path. security_barrier keeps caller-supplied (possibly leaky) predicates from being evaluated
-- before mg.can_read on rows the caller may not see.
CREATE OR REPLACE VIEW mg.readable_notes WITH (security_barrier = true) AS
SELECT n.path, n.scope, n.title, n.content, n.content_hash, n.tsv, n.modified_at, n.synced_at
  FROM mg.notes n
 WHERE mg.can_read(n.scope);
COMMENT ON VIEW mg.readable_notes IS 'Notes whose scope the connecting login role may read (see mg.can_read).';

-- Full-text search over the scoped view. SECURITY INVOKER: it can only return what the caller can already read.
CREATE OR REPLACE FUNCTION mg.search(p_query text, p_max_results integer DEFAULT 10)
RETURNS TABLE (path text, scope text, title text, snippet text, rank real)
LANGUAGE sql STABLE SECURITY INVOKER
SET search_path = pg_catalog, mg, pg_temp
AS $$
  WITH q AS (
    SELECT websearch_to_tsquery(mg.search_config(), coalesce(p_query, '')) AS tsq
  )
  SELECT r.path,
         r.scope,
         r.title,
         ts_headline(mg.search_config(), r.content, q.tsq, 'MaxFragments=2, MaxWords=30, MinWords=10'),
         ts_rank(r.tsv, q.tsq)
    FROM mg.readable_notes r, q
   WHERE r.tsv @@ q.tsq
   ORDER BY 5 DESC, 1
   LIMIT least(greatest(coalesce(p_max_results, 10), 1), 100)
$$;

-- Privileges: start from nothing for PUBLIC and for every project role, then grant the minimum.
REVOKE ALL ON mg.settings, mg.scopes, mg.notes, mg.readable_notes
  FROM PUBLIC, mg_reader, mg_sync, mg_proposer, mg_approver, mg_writer;
REVOKE ALL ON FUNCTION mg.scope_add(text, text), mg.search_config(), mg.notes_derive(),
  mg.upsert_note(text, text, text, text, timestamptz), mg.can_read(text), mg.search(text, integer)
  FROM PUBLIC, mg_reader, mg_sync, mg_proposer, mg_approver, mg_writer;
REVOKE ALL ON SCHEMA mg FROM mg_reader, mg_sync, mg_proposer, mg_approver, mg_writer;

GRANT USAGE ON SCHEMA mg TO mg_reader, mg_sync, mg_proposer, mg_approver, mg_writer;

GRANT SELECT ON mg.readable_notes TO mg_reader;
GRANT EXECUTE ON FUNCTION mg.can_read(text), mg.search(text, integer), mg.search_config() TO mg_reader;

-- The sync role writes notes. Column SELECT on the key columns is needed for UPDATE/DELETE ... WHERE path = ...
-- and lets it skip unchanged notes by hash; it never reads title, content or tsv. For upserts it uses
-- mg.upsert_note (ON CONFLICT DO UPDATE with EXCLUDED.content would need SELECT on content).
GRANT INSERT, UPDATE, DELETE ON mg.notes TO mg_sync;
GRANT SELECT (path, scope, content_hash, modified_at, synced_at) ON mg.notes TO mg_sync;
GRANT SELECT ON mg.scopes TO mg_sync;
GRANT EXECUTE ON FUNCTION mg.search_config(), mg.upsert_note(text, text, text, text, timestamptz) TO mg_sync;

COMMIT;
