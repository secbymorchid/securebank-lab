-- =============================================================================
-- SecureBank Lab — Clean-Room Deployment & Security Verification Runner
-- =============================================================================
-- Target Database : securebank (PostgreSQL 15+)
-- Usage:
--   psql -h localhost -U postgres -d securebank -v ON_ERROR_STOP=1 -f 03_database_core/00_deploy_all.sql
--
-- Heads-up:
--   - Runs the full database hardening stack (01–07) followed by the 30-test
--     rollback-safe verification suite (08_security_test_suite.sql).
--   - Do NOT run 02_roles_rbac.sql standalone on a live DB without re-applying
--     05_pgcrypto_vault.sql, 06_masked_views.sql, and 07_hmac_audit_chain.sql
--     right after: 02_roles_rbac.sql resets privileges across banking/iam/audit
--     via REVOKE ALL before re-granting least-privilege access.
-- =============================================================================

\set ON_ERROR_STOP on

\ir 01_core_tables.sql
\ir 02_roles_rbac.sql
\ir 03_rls_isolation.sql
\ir 04_worm_audit_triggers.sql
\ir 05_pgcrypto_vault.sql
\ir 06_masked_views.sql
\ir 07_hmac_audit_chain.sql
\ir 08_security_test_suite.sql
