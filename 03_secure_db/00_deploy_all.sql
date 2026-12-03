-- =============================================================================
-- SecureBank Lab — Phase 3: Clean-Room Deployment & CI Verification Runner
-- =============================================================================
-- Target Database : securebank (PostgreSQL 15+)
-- Execution Command:
--   psql -h localhost -U postgres -d securebank -v ON_ERROR_STOP=1 -f 03_secure_db/00_deploy_all.sql
--
-- Compliance & Operational Warning:
--   - Executes the complete Phase 3 database hardening pipeline (`01`–`07`)
--     followed immediately by the 30-test automated security suite (`08`).
--   - IMPORTANT: Do NOT run `02_rbac.sql` standalone against an already-deployed
--     database without immediately re-applying `05_encryption.sql`,
--     `06_views_masked.sql`, and `07_hash_chain.sql`, because `02_rbac.sql`
--     performs an idempotent `REVOKE ALL ON ALL TABLES/FUNCTIONS` reset across
--     `banking`, `iam`, and `audit` before re-granting base privileges.
-- =============================================================================

\set ON_ERROR_STOP on

\ir 01_schema.sql
\ir 02_rbac.sql
\ir 03_rls.sql
\ir 04_triggers_audit.sql
\ir 05_encryption.sql
\ir 06_views_masked.sql
\ir 07_hash_chain.sql
\ir 08_security_tests.sql
