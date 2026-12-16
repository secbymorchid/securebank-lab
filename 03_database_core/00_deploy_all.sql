-- Deploy only to an isolated lab cluster. The suite requires an empty audit log.
-- Keep 05 through 07 after 02 because the role reset removes their grants.

\set ON_ERROR_STOP on

\ir 01_core_tables.sql
\ir 02_roles_rbac.sql
\ir 03_rls_isolation.sql
\ir 04_worm_audit_triggers.sql
\ir 05_pgcrypto_vault.sql
\ir 06_masked_views.sql
\ir 07_hmac_audit_chain.sql
\ir 08_security_test_suite.sql
