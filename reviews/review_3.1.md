# Review 3.1 — 03_secure_db/01_schema.sql
- Verdict: PASS (Correctness 9 | Security 9 | Governance 10 | Repro 10 | Polish 9)
- Verified: PostgreSQL 15.20 + pgcrypto 1.3; two-pass idempotent execution (exit code 0); 17 tables segmented across banking (9), iam (6), audit (2) with zero tables in public; BYTEA slots for pgcrypto encryption; PCI-DSS v4.0 Req. 3.3.1 deviation (enc_cvv_hash dropped); ck_app_user_single_principal active; pseudonymized actor_id UUIDs ready for WORM audit ledger.
- Optional hardening notes: Enforce MFA secret presence when mfa_enabled = TRUE; add UNIQUE constraints on audit_log.previous_hash / enc_log_hash; switch iam.session FK to ON DELETE RESTRICT.
