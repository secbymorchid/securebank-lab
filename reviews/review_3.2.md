# Review 3.2 — 03_secure_db/02_rbac.sql
- Verdict: PASS (Correctness 9 | Security 9 | Governance 10 | Repro 8 | Polish 9)
- Verified: Explicit PUBLIC revokes across database, schemas, tables, sequences, functions, and ALTER DEFAULT PRIVILEGES; 5 NOLOGIN group roles + 5 LOGIN service roles with NOBYPASSRLS/NOSUPERUSER, connection limits, and pinned search_path; strict domain isolation across banking, iam, and audit; zero hardcoded passwords.
- Pending runtime proof: Attach live psql (\du+, \dp, and negative SET ROLE tests) from securebank.
- Fixes: Enforce role membership reset on re-run; explicitly revoke TRUNCATE on audit.*; attach psql verification output.
