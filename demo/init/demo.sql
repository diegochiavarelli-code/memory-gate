-- Run by init.sh after schema/001-003. Registers the `finance` scope and creates the five LOGIN roles of the
-- demo. Passwords come from the environment through \getenv and are never echoed.
\set QUIET on
\getenv sync_password MG_DEMO_SYNC_PASSWORD
\getenv alice_password MG_DEMO_ALICE_PASSWORD
\getenv bob_password MG_DEMO_BOB_PASSWORD
\getenv approver_password MG_DEMO_APPROVER_PASSWORD
\getenv writer_password MG_DEMO_WRITER_PASSWORD

SELECT mg.scope_add('finance', 'Money notes: the reserved area of the demo vault.');

SELECT format('CREATE ROLE %I LOGIN', r)
  FROM unnest(ARRAY['demo_sync', 'alice', 'bob', 'demo_approver', 'demo_writer']) AS r
 WHERE NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = r) \gexec

ALTER ROLE demo_sync PASSWORD :'sync_password';
ALTER ROLE alice PASSWORD :'alice_password';
ALTER ROLE bob PASSWORD :'bob_password';
ALTER ROLE demo_approver PASSWORD :'approver_password';
ALTER ROLE demo_writer PASSWORD :'writer_password';

-- The sync writes notes and nothing else.
GRANT mg_sync TO demo_sync;
-- alice reads public and finance; bob reads public only. Both may only propose.
GRANT mg_reader, mg_proposer, mg_scope_public, mg_scope_finance TO alice;
GRANT mg_reader, mg_proposer, mg_scope_public TO bob;
-- The person who approves, and the one writer that applies approved proposals to the vault.
GRANT mg_approver TO demo_approver;
GRANT mg_writer TO demo_writer;

-- Only these roles (and the admin) may connect to the demo database.
REVOKE ALL ON DATABASE memorygate FROM PUBLIC;
GRANT CONNECT ON DATABASE memorygate TO demo_sync, alice, bob, demo_approver, demo_writer;
