-- 00_deploy_all.sql - full db setup + 30-test check (PG 15+)
-- usage: psql -h localhost -U postgres -d securebank -v ON_ERROR_STOP=1 -f 03_database_core/00_deploy_all.sql
-- WARNING: don't run 02_roles_rbac.sql by itself on a live db without re-running 05/06/07 right after,
--          since 02 resets all grants across banking/iam/audit first.

\set ON_ERROR_STOP on

\ir 01_core_tables.sql
\ir 02_roles_rbac.sql
\ir 03_rls_isolation.sql
\ir 04_worm_audit_triggers.sql
\ir 05_pgcrypto_vault.sql
\ir 06_masked_views.sql
\ir 07_hmac_audit_chain.sql
\ir 08_security_test_suite.sql
