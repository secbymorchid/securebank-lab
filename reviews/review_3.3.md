# Review 3.3 — 03_secure_db/03_rls.sql
- Verdict: PASS (Correctness 9 | Security 8 | Governance 10 | Repro 9 | Polish 9)
- Verified: Two-run idempotent execution (exit code 0); ENABLE + FORCE RLS across 7 banking and 3 iam tables; 17 fail-closed policies using current_setting(..., true) and SET LOCAL GUC design; live psql tests confirmed 0-row/blocked writes when GUCs are unset and cross-tenant/cross-agency isolation under svc_api, svc_branch, and svc_iam.
- Fixes: Guard ::BIGINT casts against non-digit strings (e.g., regex check before ::BIGINT); tighten rls_employee_app_api_select directory_lookup condition; keep SET LOCAL enforcement tested in 08_security_tests.sql.
