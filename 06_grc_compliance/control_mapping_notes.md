# Control Mapping Notes — ISO/IEC 27001:2022, PCI-DSS v4.0, GDPR & Moroccan Law 09-08

**Author:** Moad Morchid (MGSI, ENSAO)  
**Scope:** Working engineering notebook mapping regulatory clauses to exact PostgreSQL 15+ objects (`03_database_core/`), Ubuntu Server 22.04/24.04 hardening scripts (`04_host_hardening/`), operational automation (`05_ops_automation/`), and app service helpers (`07_app_services/`).  
**Law 09-08 Audit Positioning:** Technically aligned (Security-by-Design) with Law 09-08 Articles 23 & 24, with documented governance mappings for Art. 3, 4–5, 7–9, 12, and 43–44.  
**Hygiene Rule:** Zero hardcoded passwords, DEKs, HMAC keys, or production host IPs appear anywhere in these notes or referenced code.

---

## 1. Control Mapping & Attacker-Perspective Rationale

### SB-01 — Schema Segmentation, Data Classification & Sensitive Auth Data Omission
- **Frameworks:** **ISO/IEC 27001:2022** `A.5.12` | **PCI-DSS v4.0** Req. `3.3.1` | **GDPR** Art. `25`, `32`
- **Implementation:** [`03_database_core/01_core_tables.sql`](../03_database_core/01_core_tables.sql) — Segmented schemas (`banking`, `iam`, `audit`; zero app tables in `public`), `enc_*` `BYTEA` / salted hash columns, intentional omission of CVV/CVC2 (`enc_cvv_hash` excluded), and `ON DELETE RESTRICT` on `iam.session.user_id` (`fk_session_app_user`).
- **Verification:** `08_security_test_suite.sql` (`T01`, `T02`); two-pass `00_deploy_all.sql` idempotency in CI `live-db-runtime`.
- **Engineering Rationale & Verification Note:** If an attacker dumps `banking.card` via SQLi or a misconfigured backup, storing CVV/CVC2 (even hashed) violates PCI-DSS Req. 3.3.1 and turns a data breach into immediate card-not-present fraud. `T01` and `T02` also verify at the constraint level (`23514`) that negative balances, invalid ISO-4217 currencies, and MFA-enabled accounts missing `enc_mfa_secret` are rejected before hitting disk.

### SB-02 — Least-Privilege Database RBAC & Service Role Isolation
- **Frameworks:** **ISO/IEC 27001:2022** `A.5.15`, `A.5.18`, `A.8.2` | **PCI-DSS v4.0** Req. `7.2`, `7.3` | **GDPR** Art. `32` | **Moroccan Law 09-08** Art. `23`
- **Implementation:** [`03_database_core/02_roles_rbac.sql`](../03_database_core/02_roles_rbac.sql) — Deny-by-default `REVOKE ALL` from `PUBLIC`; 5 `NOLOGIN` group roles (`role_app_api`, `role_iam_auth`, `role_branch_staff`, `role_soc_readonly`, `role_audit_writer`) bound 1:1 to `svc_api`, `svc_iam`, `svc_branch`, `svc_soc`, `svc_audit`; connection caps (`50/30/25/10/15`), pinned `search_path`, column-level `SELECT` excluding `enc_salary` and `enc_iban`, and explicit `TRUNCATE` revocations.
- **Verification:** `08_security_test_suite.sql` (`T03`–`T06`, `T27`); `05_ops_automation/verify_tcp_roles.py` live TCP SCRAM + `pg_roles` check.
- **Engineering Rationale & Verification Note:** In a typical monolithic setup, one app role owns everything: if the FastAPI container gets popped via SSRF or RCE, the attacker immediately reads `iam.app_user` password hashes, MFA seeds, and `audit.audit_log`. Splitting `svc_api`, `svc_iam`, `svc_branch`, `svc_soc`, and `svc_audit` means a compromised API container hits `42501 permission denied` on `iam.*` and `audit.*` (`T04`), and `svc_soc` cannot forge or delete audit rows (`T06`).

### SB-03 — Fail-Closed Row-Level Security (RLS) Across Tenants & Agencies
- **Frameworks:** **ISO/IEC 27001:2022** `A.8.3`, `A.5.15` | **PCI-DSS v4.0** Req. `7.2` | **GDPR** Art. `25`, `32` | **Moroccan Law 09-08** Art. `23`
- **Implementation:** [`03_database_core/03_rls_isolation.sql`](../03_database_core/03_rls_isolation.sql) — `ENABLE` + `FORCE ROW LEVEL SECURITY` on 10 tables; regex-guarded `::BIGINT` / `::UUID` casts on `SET LOCAL` GUCs (`app.current_client_id`, `app.current_agency_id`, `app.current_user_id`, `app.current_actor_id`, `app.auth_lookup`); read-only `rls_app_user_iam_auth_lookup` (`FOR SELECT`); `directory_lookup` numeric scope guard.
- **Verification:** `08_security_test_suite.sql` (`T07`–`T09`, `T26`, `T30`) asserting `0` rows on unset/malformed GUCs and `42501` on cross-tenant writes.
- **Engineering Rationale & Verification Note:** Broken Object Level Authorization (IDOR) is one of the easiest API bugs to ship. With `FORCE ROW LEVEL SECURITY`, even if an endpoint forgets `WHERE client_id = $1` or a pooled connection resets its transaction state, PostgreSQL returns `0` rows (`T07`, `T09`) instead of leaking another customer's account. Regex-guarding the casts (`T26`) prevents malformed inputs like `?client_id=abc` from triggering `22P02` cast exceptions.

### SB-04 — WORM Audit Ledger & Automatic PII/Ciphertext Scrubbing
- **Frameworks:** **ISO/IEC 27001:2022** `A.8.15`, `A.5.28` | **PCI-DSS v4.0** Req. `10.2`, `10.3` | **GDPR** Art. `17` vs. `6(1)(c)`, `32` | **Moroccan Law 09-08** Art. `23`
- **Implementation:** [`03_database_core/04_worm_audit_triggers.sql`](../03_database_core/04_worm_audit_triggers.sql) — WORM `audit.fn_prevent_audit_mutation()` (`ERRCODE = '42501'`) on `BEFORE UPDATE OR DELETE` and `BEFORE TRUNCATE`; `SECURITY DEFINER` `audit.fn_log_dml_change()` across 12 `banking.*`/`iam.*` tables; `audit.fn_scrub_audit_jsonb()` redacting PII, `username`, `account_number`, `user_agent`, `ip_address`, and all `enc_*` keys to `'[REDACTED]'`.
- **Verification:** `08_security_test_suite.sql` (`T10`–`T12`, `T29`, `T31`) proving unprivileged `svc_api` `UPDATE` scrubbing and `42501` WORM rejection.
- **Engineering Rationale & Verification Note:** Two subtle traps here: (1) If DML triggers dump raw `to_jsonb(NEW)` into an immutable WORM ledger, you either leak PII/ciphertext to SOC analysts or violate GDPR Art. 17 erasure later; scrubbing to `'[REDACTED]'` + logging only pseudonymized `actor_id` UUIDs reconciles both (`T10`, `T29`). (2) `TRUNCATE` bypasses row-level `BEFORE DELETE` triggers in PostgreSQL unless you also attach a statement-level `BEFORE TRUNCATE` trigger (`T11`, `T12`).

### SB-05 — Domain-Separated `pgcrypto` Column Encryption & Key Rotation
- **Frameworks:** **ISO/IEC 27001:2022** `A.8.24` | **PCI-DSS v4.0** Req. `3.5`, `3.6` | **GDPR** Art. `32` | **Moroccan Law 09-08** Art. `23`
- **Implementation:** [`03_database_core/05_pgcrypto_vault.sql`](../03_database_core/05_pgcrypto_vault.sql) — Domain-separated AES-256 `pgcrypto` helpers (`banking.fn_*`, `iam.fn_*_mfa_secret`) enforcing `cipher-algo=aes256, compress-algo=0, s2k-digest-algo=sha256`, `char_length(btrim(...)) >= 32` (`22023`), `ck_app_user_mfa_secret_required`, and role-separated `EXECUTE` grants.
- **Verification:** `08_security_test_suite.sql` (`T01`, `T13`–`T17`, `T28`) testing fail-closed `22023`, wrong-DEK `39000`, `v1 -> v2` rotation, and `42501` cross-domain denials.
- **Engineering Rationale & Verification Note:** Disabling compression (`compress-algo=0`) avoids compression length-oracle leaks over encrypted values, while separating `app.banking_dek` (`role_app_api`) from `app.iam_dek` (`role_iam_auth`) ensures an API compromise cannot decrypt TOTP seeds in `iam.app_user` (`T17`), and whitespace-padded 32-char keys fail closed (`T28`).

### SB-06 — `security_invoker` Masked Views & Data Minimization
- **Frameworks:** **ISO/IEC 27001:2022** `A.8.11`, `A.8.3` | **PCI-DSS v4.0** Req. `3.4` | **GDPR** Art. `5(1)(c)`, `25` | **Moroccan Law 09-08** Art. `3`, `23`
- **Implementation:** [`03_database_core/06_masked_views.sql`](../03_database_core/06_masked_views.sql) — Masking helpers (`fn_mask_email`, `fn_mask_phone`, `fn_mask_account_number`, `fn_mask_card_last4`); 5 `WITH (security_invoker = true, security_barrier = true)` views (`banking.v_branch_*_masked`, `audit.v_soc_audit_feed`, `audit.v_soc_incidents_masked`) + `rls_card_branch_select`; owner-projected `security_barrier = true` view `audit.v_soc_iam_security_posture`.
- **Verification:** `08_security_test_suite.sql` (`T18`–`T20`) checking `pg_class.reloptions`, `INTO STRICT` masked outputs, and `42501` column/schema blocks.
- **Engineering Rationale & Verification Note:** Without `security_invoker = true`, PostgreSQL evaluates view queries as the owner (`postgres`) and silently defeats RLS; without `security_barrier = true`, a caller could inject a leaky UDF inside a `WHERE` clause to infer unprojected rows via error side-channels. Both options are checked against `pg_class.reloptions` in `T18`.

### SB-07 — Keyed HMAC-SHA256 Audit Chain & External Checkpoint Anchoring
- **Frameworks:** **ISO/IEC 27001:2022** `A.5.28`, `A.8.15` | **PCI-DSS v4.0** Req. `10.3.4` | **GDPR** Art. `32` | **Moroccan Law 09-08** Art. `23`
- **Implementation:** [`03_database_core/07_hmac_audit_chain.sql`](../03_database_core/07_hmac_audit_chain.sql) — `pg_advisory_xact_lock` + post-lock `chain_seq`, `UNIQUE` anti-forking constraints (`uq_audit_log_chain_seq`, `uq_audit_log_previous_hash`, `uq_audit_log_enc_log_hash`), UTC-canonicalized keyed HMAC-SHA256, WORM `audit.audit_checkpoint`, `fn_verify_audit_chain()`, `fn_create_audit_checkpoint()`.
- **Verification:** `08_security_test_suite.sql` (`T12`, `T21`–`T25`); `05_ops_automation/audit_chain_runner.py`.
- **Engineering Rationale & Verification Note:** Unkeyed `SHA256(prev || row)` is weak against a rogue DBA who disables triggers (`ALTER TABLE ... DISABLE TRIGGER`), edits an old row, and recomputes the chain. Keying the chain with `app.audit_hmac_key` (held outside the DB in Vault) plus external `audit_checkpoint` anchors catches simulated rogue-DBA tampering immediately in `T24`.

### SB-08 — Linux Account Separation, Password Quality & `NOEXEC` Sudoers
- **Frameworks:** **ISO/IEC 27001:2022** `A.5.15`, `A.8.2`, `A.8.5` | **PCI-DSS v4.0** Req. `7.2`, `8.2`, `8.3` | **GDPR** Art. `32` | **Moroccan Law 09-08** Art. `23`
- **Implementation:** [`04_host_hardening/01_users_and_sudo.sh`](../04_host_hardening/01_users_and_sudo.sh) — Groups (`sb_ssh_users`, `sb_admins`, `sb_dbas`, `sb_soc`), locked `root`/initial passwords, `UMASK 027`, password aging (`90/1/14`, inactive `30d`), `pwquality` (`minlen=14`), `visudo -cf` validated `/etc/sudoers.d/99-securebank` (`use_pty`, `log_input`, `log_output`, `NOEXEC` on `psql`/SOC tools).
- **Verification:** `run_ci_checks.sh`, `shellcheck`, CI `live-ubuntu-hardening` (`visudo -cf` + `07_audit_host_hardening.sh` `C01`–`C03`).
- **Engineering Rationale & Verification Note:** Classic Linux CTF privilege escalation: `sudo -u postgres /usr/bin/psql` without `NOEXEC:` lets any DBA run `\! /bin/bash` and drop straight into a `postgres` shell. Adding `NOEXEC:` on `/usr/bin/psql` and SOC inspection tools blocks `execve()` shell escapes while preserving admin workflows.

### SB-09 — Pubkey-Only OpenSSH, Default-Deny UFW & Kernel `sysctl`
- **Frameworks:** **ISO/IEC 27001:2022** `A.8.20`, `A.8.22`, `A.8.24` | **PCI-DSS v4.0** Req. `1.2`, `1.3`, `2.2`, `8.3` | **GDPR** Art. `32` | **Moroccan Law 09-08** Art. `23`
- **Implementation:** [`04_host_hardening/02_harden_ssh.sh`](../04_host_hardening/02_harden_ssh.sh) & [`03_ufw_netfilter.sh`](../04_host_hardening/03_ufw_netfilter.sh) — Pubkey-only SSH (`PermitRootLogin no`, `AllowGroups sb_ssh_users`, lockout pre-flight guard), UFW `default deny incoming` & `outgoing` (bastion/app/Vault/SIEM/DNS/NTP only), `sysctl` (`ip_forward=0`, `rp_filter=1`, `tcp_syncookies=1`).
- **Verification:** `run_ci_checks.sh`, `shellcheck`, CI `live-ubuntu-hardening` (`sshd -t` + `07_audit_host_hardening.sh` `C04`–`C06`).
- **Engineering Rationale & Verification Note:** Default-deny outbound UFW rules aren't just hygiene—if an attacker gains a foothold via an application or DB bug, blocking arbitrary egress stops reverse shells and unapproved C2/exfiltration while allowing only Vault (`8200`), SIEM (`6514`), DNS, and NTP.

### SB-10 — Fail2Ban Intrusion Prevention, `auditd` Watches & TLS SIEM Spooling
- **Frameworks:** **ISO/IEC 27001:2022** `A.8.15`, `A.8.16`, `A.5.28` | **PCI-DSS v4.0** Req. `8.3.4`, `10.2`, `10.3`, `11.5` | **GDPR** Art. `32` | **Moroccan Law 09-08** Art. `23`
- **Implementation:** [`04_host_hardening/04_fail2ban_jails.sh`](../04_host_hardening/04_fail2ban_jails.sh) & [`05_auditd_rsyslog.sh`](../04_host_hardening/05_auditd_rsyslog.sh) — `postgresql-auth` filter + `sshd`/`postgresql-auth` UFW jails; `auditd` watches on identity/sudoers/SSH/PG/TLS keys (`keep_logs`); `rsyslog` TLS (`6514`) forwarding with `sb_siem_spool` disk queue.
- **Verification:** `run_ci_checks.sh`, `shellcheck`, CI `live-ubuntu-hardening` (`fail2ban-client -t`, `augenrules --check`, `rsyslogd -N1`, `C07`–`C08`).
- **Engineering Rationale & Verification Note:** Local logs alone are the first thing an attacker truncates after getting root. Offloading auth/sudo/PostgreSQL logs over TLS (`6514`) with `sb_siem_spool` disk-assisted queuing ensures forensic traces survive both SIEM outages and local host tampering.

### SB-11 — Host Permissions, Cron Lockdown & PostgreSQL TLS / Safe Logging
- **Frameworks:** **ISO/IEC 27001:2022** `A.8.9`, `A.8.24` | **PCI-DSS v4.0** Req. `2.2`, `3.5`, `4.2` | **GDPR** Art. `32` | **Moroccan Law 09-08** Art. `23`
- **Implementation:** [`04_host_hardening/06_perms_cron_pg.sh`](../04_host_hardening/06_perms_cron_pg.sh) — `0600` on `/etc/shadow`, `/etc/gshadow`, `sshd_config.d/*.conf`; `/etc/cron.allow` (`root`, `sb_admin`); PostgreSQL `99-securebank.conf` (`ssl = on`, `TLSv1.3`, `scram-sha-256`, `log_statement = 'ddl'`) and `hostssl` + `scram-sha-256` `pg_hba.conf`.
- **Verification:** `run_ci_checks.sh`, `shellcheck`, CI `live-ubuntu-hardening` (`C09`–`C10`).
- **Engineering Rationale & Verification Note:** Enabling `log_statement = 'all'` in PostgreSQL would immediately dump every `SELECT set_config('app.banking_dek', ...)` key in plaintext to `/var/log/postgresql`. Pinning `log_statement = 'ddl'` while still logging connections/disconnections and errors protects runtime DEKs from log-based exfiltration.

### SB-12 — Continuous Security Testing, Backup Drills & Evidence Collection
- **Frameworks:** **ISO/IEC 27001:2022** `A.8.13`, `A.8.25`, `A.8.29`, Clauses `6`/`8`/`9`/`10` | **PCI-DSS v4.0** Req. `6.3`, `11`, `12.9`, `12.10` | **GDPR** Art. `30`, `32(1)(d)`, `33` | **Moroccan Law 09-08** Art. `5`, `10`, `23`
- **Implementation:** [`05_ops_automation/`](../05_ops_automation/), [`.github/workflows/securebank-ci.yml`](../.github/workflows/securebank-ci.yml), [`06_grc_compliance/`](../06_grc_compliance/), [`07_app_services/`](../07_app_services/).
- **Verification:** `run_ci_checks.sh`, `verify_integration.sh`, `collect_audit_evidence.sh --dry-run`, and 3-job GitHub Actions CI (`static-and-dryrun`, `live-db-runtime`, `live-ubuntu-hardening`).
- **Engineering Rationale & Verification Note:** Untested backups are just optimism. `backup_restore_drill.sh` verifies archive TOC integrity (`pg_restore --list`), restores into an isolated scratch DB, and executes `08_security_test_suite.sql` (`31/31` assertions) so both recoverability and security posture are continuously proven.

---

## 2. Moroccan Law n° 09-08 (Dahir n° 1-09-15 / CNDP) & GDPR Governance Takeaways

- **Audit Positioning:** This lab is **technically aligned (Security-by-Design) with Law 09-08 Articles 23 & 24, with documented governance mappings for Art. 3, 4–5, 7–9, 12, and 43–44.**
- **CNDP *Autorisation Préalable* (Art. 12-1(e) & (f)):** Under Law 09-08 Art. 12-1(e) & (f), Moroccan banking KYC processing that stores the National Identity Card number (**CIN**, `banking.client.enc_cin`) or interconnects files (core banking + fraud/IAM) requires a full CNDP **Autorisation Préalable**, NOT merely a *déclaration préalable*.
- **Proportionality, Retention & Erasure vs. WORM Ledger (Art. 3, 7–9 / GDPR Art. 5(1)(c), 17, 6(1)(c)):** Branch workflows query `06_masked_views.sql` (`masked_email`, `masked_phone`, `masked_account_number`, `masked_pan`), while `audit.audit_log` stores **only non-identifying surrogate UUIDs** (`actor_id` — never raw names, CINs, or emails, scrubbed via `fn_scrub_audit_jsonb()`). Operational PII can therefore be anonymized upon retention expiry (Art. 3) or an Article 8 erasure request without breaking the immutable HMAC-SHA256 hash chain—demonstrated via [`07_app_services/dsar_privacy_ops.py`](../07_app_services/dsar_privacy_ops.py) (`--mode export-dsar`, `--mode lock-or-anonymize`, `--mode retention-audit`).
- **Cross-Border Transfers & Sub-Processors (Law 09-08 Art. 24, 43 & 44):** Off-site backups (`backup_restore_drill.sh`), managed databases, or remote TLS `rsyslog`/SIEM endpoints hosted outside Morocco require either in-Morocco hosting or prior **CNDP transfer authorization** (Art. 43 & 44), backed by written **Article 24** confidentiality/security clauses with every sub-processor.
- **Breach Readiness (GDPR Art. 33 / Law 09-08 Art. 23):** Tamper detection (`audit.fn_verify_audit_chain()`), `audit.incident` tracking, TLS-spooled SIEM forwarding (`05_auditd_rsyslog.sh`), Runbook 3 (`ir_and_key_rotation_runbook.md`), and [`ropa_law0908_gdpr.md`](./ropa_law0908_gdpr.md) support deterministic detection and escalation (**GDPR Art. 33: 72h; CNDP/BAM: notify as good practice (no mandatory deadline under Law 09-08)**).
- **PCI-DSS CDE Scope Note (Lab vs. Production):** Storing `pgcrypto`-encrypted PANs (`enc_card_number`) in `banking.card` is a lab demonstration of column encryption and masking; in production, raw PAN storage must be offloaded to a dedicated PCI Payment Vault / Tokenization Service so the core database remains out of CDE scope (see [`risk_register_iso27005.md`](./risk_register_iso27005.md#21-pci-dss-cde-scope-bankingcardenc_card_number)).

---

## 3. Related Governance & IT Audit Artifacts

- [`iso27001_soa_and_itgc_raci.md`](./iso27001_soa_and_itgc_raci.md) — ISO/IEC 27001:2022 Statement of Applicability (SoA), ITGC / SoD control gates, and RACI matrix
- [`risk_register_iso27005.md`](./risk_register_iso27005.md) — ISO/IEC 27005 risk register and Auditor Reality Check (CDE scope & HSM/KMS boundary)
- [`ropa_law0908_gdpr.md`](./ropa_law0908_gdpr.md) — Record of Processing Activities (ROPA), CNDP / BAM governance, and 72h breach notification workflow
- [`sample_audit_evidence_pack.md`](./sample_audit_evidence_pack.md) — Simulated ToE audit evidence (Quarterly UAR, Exception Tracker, BCP RTO/RPO & CI snapshot)
