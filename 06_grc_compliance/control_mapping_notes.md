# Control Mapping Notes — ISO/IEC 27001:2022, PCI-DSS v4.0, GDPR & Moroccan Law 09-08

**Author:** Moad Morchid (MGSI, ENSAO)  
These notes connect the lab controls to the SQL tests and Ubuntu checks. The framework references are study notes. A test result only covers the behaviour described beside it.

---

## 1. Control evidence

### SB-01 — Schema Segmentation, Data Classification & Sensitive Auth Data Omission
- **Frameworks:** **ISO/IEC 27001:2022** `A.5.12` | **PCI-DSS v4.0** Req. `3.3.1` | **GDPR** Art. `25`, `32`
- **Implementation:** [`03_database_core/01_core_tables.sql`](../03_database_core/01_core_tables.sql) — Segmented schemas (`banking`, `iam`, `audit`; zero app tables in `public`), `enc_*` `BYTEA` / salted hash columns, intentional omission of CVV/CVC2 (`enc_cvv_hash` excluded), and `ON DELETE RESTRICT` on `iam.session.user_id` (`fk_session_app_user`).
- **Verification:** `08_security_test_suite.sql` (`T01`, `T02`); two-pass `00_deploy_all.sql` idempotency in CI `live-db-runtime`.
- T01 and T02 exercise the MFA and account constraints. The card schema omits CVV. The data dictionary identifies fields that need a separate handling review.

### SB-02 — Least-Privilege Database RBAC & Service Role Isolation
- **Frameworks:** **ISO/IEC 27001:2022** `A.5.15`, `A.5.18`, `A.8.2` | **PCI-DSS v4.0** Req. `7.2`, `7.3` | **GDPR** Art. `32` | **Moroccan Law 09-08** Art. `23`
- **Implementation:** [`03_database_core/02_roles_rbac.sql`](../03_database_core/02_roles_rbac.sql) — Deny-by-default `REVOKE ALL` from `PUBLIC`; 5 `NOLOGIN` group roles (`role_app_api`, `role_iam_auth`, `role_branch_staff`, `role_soc_readonly`, `role_audit_writer`) bound 1:1 to `svc_api`, `svc_iam`, `svc_branch`, `svc_soc`, `svc_audit`; connection caps (`50/30/25/10/15`), pinned `search_path`, column-level `SELECT` excluding `enc_salary` and `enc_iban`, and explicit `TRUNCATE` revocations.
- **Verification:** `08_security_test_suite.sql` (`T03`–`T06`, `T27`); `05_ops_automation/verify_tcp_roles.py` live TCP SCRAM + `pg_roles` check.
- T03 through T06 check the privileges of PUBLIC and the service roles. T27 checks two sensitive columns independently of the table grants.

### SB-03 — Fail-Closed Row-Level Security (RLS) Across Tenants & Agencies
- **Frameworks:** **ISO/IEC 27001:2022** `A.8.3`, `A.5.15` | **PCI-DSS v4.0** Req. `7.2` | **GDPR** Art. `25`, `32` | **Moroccan Law 09-08** Art. `23`
- **Implementation:** [`03_database_core/03_rls_isolation.sql`](../03_database_core/03_rls_isolation.sql) — `ENABLE` + `FORCE ROW LEVEL SECURITY` on 10 tables; regex-guarded `::BIGINT` / `::UUID` casts on `SET LOCAL` GUCs (`app.current_client_id`, `app.current_agency_id`, `app.current_user_id`, `app.current_actor_id`, `app.auth_lookup`); read-only `rls_app_user_iam_auth_lookup` (`FOR SELECT`); `directory_lookup` numeric scope guard.
- **Verification:** `08_security_test_suite.sql` (`T07`–`T09`, `T26`, `T30`) asserting `0` rows on unset/malformed GUCs and `42501` on cross-tenant writes.
- T09 pairs an empty branch ID with a permitted read. T26 covers malformed identifiers. A valid but outdated branch assignment still requires a staff access review.

### SB-04 — WORM Audit Ledger & Automatic PII/Ciphertext Scrubbing
- **Frameworks:** **ISO/IEC 27001:2022** `A.8.15`, `A.5.28` | **PCI-DSS v4.0** Req. `10.2`, `10.3` | **GDPR** Art. `17` vs. `6(1)(c)`, `32` | **Moroccan Law 09-08** Art. `23`
- **Implementation:** [`03_database_core/04_worm_audit_triggers.sql`](../03_database_core/04_worm_audit_triggers.sql) — WORM `audit.fn_prevent_audit_mutation()` (`ERRCODE = '42501'`) on `BEFORE UPDATE OR DELETE` and `BEFORE TRUNCATE`; `SECURITY DEFINER` `audit.fn_log_dml_change()` across 12 `banking.*`/`iam.*` tables; `audit.fn_scrub_audit_jsonb()` redacting PII, `username`, `account_number`, `user_agent`, `ip_address`, and all `enc_*` keys to `'[REDACTED]'`.
- **Verification:** `08_security_test_suite.sql` (`T10`–`T12`, `T29`, `T31`) proving unprivileged `svc_api` `UPDATE` scrubbing and `42501` WORM rejection.
- T10 checks the recorded update, T11 and T12 check mutation guards, and T31 checks the beneficiary name. The test cases cover selected payloads.

### SB-05 — Domain-Separated `pgcrypto` Column Encryption & Key Rotation
- **Frameworks:** **ISO/IEC 27001:2022** `A.8.24` | **PCI-DSS v4.0** Req. `3.5`, `3.6` | **GDPR** Art. `32` | **Moroccan Law 09-08** Art. `23`
- **Implementation:** [`03_database_core/05_pgcrypto_vault.sql`](../03_database_core/05_pgcrypto_vault.sql) — Domain-separated AES-256 `pgcrypto` helpers (`banking.fn_*`, `iam.fn_*_mfa_secret`) enforcing `cipher-algo=aes256, compress-algo=0, s2k-digest-algo=sha256`, `char_length(btrim(...)) >= 32` (`22023`), `ck_app_user_mfa_secret_required`, and role-separated `EXECUTE` grants.
- **Verification:** `08_security_test_suite.sql` (`T01`, `T13`–`T17`, `T28`) testing fail-closed `22023`, wrong-DEK `39000`, `v1 -> v2` rotation, and `42501` cross-domain denials.
- T16 re-encrypts two fields and tries both key versions. T17 checks whether a role can call a helper from the other domain. Key custody is outside these checks.

### SB-06 — `security_invoker` Masked Views & Data Minimization
- **Frameworks:** **ISO/IEC 27001:2022** `A.8.11`, `A.8.3` | **PCI-DSS v4.0** Req. `3.4` | **GDPR** Art. `5(1)(c)`, `25` | **Moroccan Law 09-08** Art. `3`, `23`
- **Implementation:** [`03_database_core/06_masked_views.sql`](../03_database_core/06_masked_views.sql) — Masking helpers (`fn_mask_email`, `fn_mask_phone`, `fn_mask_account_number`, `fn_mask_card_last4`); 5 `WITH (security_invoker = true, security_barrier = true)` views (`banking.v_branch_*_masked`, `audit.v_soc_audit_feed`, `audit.v_soc_incidents_masked`) + `rls_card_branch_select`; owner-projected `security_barrier = true` view `audit.v_soc_iam_security_posture`.
- **Verification:** `08_security_test_suite.sql` (`T18`–`T20`) checking `pg_class.reloptions`, `INTO STRICT` masked outputs, and `42501` column/schema blocks.
- T18 checks the view options. T19 verifies the branch output. The SOC posture view deliberately uses owner permissions so the SOC role needs no direct IAM table grant.

### SB-07 — Keyed HMAC-SHA256 Audit Chain & Checkpoint References
- **Frameworks:** **ISO/IEC 27001:2022** `A.5.28`, `A.8.15` | **PCI-DSS v4.0** Req. `10.3.4` | **GDPR** Art. `32` | **Moroccan Law 09-08** Art. `23`
- **Implementation:** [`03_database_core/07_hmac_audit_chain.sql`](../03_database_core/07_hmac_audit_chain.sql) — `pg_advisory_xact_lock` + post-lock `chain_seq`, `UNIQUE` anti-forking constraints (`uq_audit_log_chain_seq`, `uq_audit_log_previous_hash`, `uq_audit_log_enc_log_hash`), UTC-canonicalized keyed HMAC-SHA256, WORM `audit.audit_checkpoint`, `fn_verify_audit_chain()`, `fn_create_audit_checkpoint()`.
- **Verification:** `08_security_test_suite.sql` (`T12`, `T21`–`T25`); `05_ops_automation/audit_chain_runner.py`.
- T24 reports the changed row and rejects an incorrect key. T23 uses a test reference. The operator still needs to reconcile the chain with an independently retained checkpoint.

### SB-08 — Linux Account Separation, Password Quality & `NOEXEC` Sudoers
- **Frameworks:** **ISO/IEC 27001:2022** `A.5.15`, `A.8.2`, `A.8.5` | **PCI-DSS v4.0** Req. `7.2`, `8.2`, `8.3` | **GDPR** Art. `32` | **Moroccan Law 09-08** Art. `23`
- **Implementation:** [`04_host_hardening/01_users_and_sudo.sh`](../04_host_hardening/01_users_and_sudo.sh) — Groups (`sb_ssh_users`, `sb_admins`, `sb_dbas`, `sb_soc`), locked `root`/initial passwords, `UMASK 027`, password aging (`90/1/14`, inactive `30d`), `pwquality` (`minlen=14`), `visudo -cf` validated `/etc/sudoers.d/99-securebank` (`use_pty`, `log_input`, `log_output`, `NOEXEC` on `psql`/SOC tools).
- **Verification:** `run_ci_checks.sh`, `shellcheck`, CI `live-ubuntu-hardening` (`visudo -cf` + `07_audit_host_hardening.sh` `C01`–`C03`).
- C01 through C03 cover the root account, default file permissions and sudoers syntax. Reviewing who actually received privileges requires a separate account inventory.

### SB-09 — Pubkey-Only OpenSSH, Default-Deny UFW & Kernel `sysctl`
- **Frameworks:** **ISO/IEC 27001:2022** `A.8.20`, `A.8.22`, `A.8.24` | **PCI-DSS v4.0** Req. `1.2`, `1.3`, `2.2`, `8.3` | **GDPR** Art. `32` | **Moroccan Law 09-08** Art. `23`
- **Implementation:** [`04_host_hardening/02_harden_ssh.sh`](../04_host_hardening/02_harden_ssh.sh) & [`03_ufw_netfilter.sh`](../04_host_hardening/03_ufw_netfilter.sh) — Pubkey-only SSH (`PermitRootLogin no`, `AllowGroups sb_ssh_users`, lockout pre-flight guard), UFW `default deny incoming` & `outgoing` (bastion/app/Vault/SIEM/DNS/NTP only), `sysctl` (`ip_forward=0`, `rp_filter=1`, `tcp_syncookies=1`).
- **Verification:** `run_ci_checks.sh`, `shellcheck`, CI `live-ubuntu-hardening` (`sshd -t` + `07_audit_host_hardening.sh` `C04`–`C06`).
- C04 checks the SSH configuration. For C05 and C06, note whether the container checked live state or the configured policy files.

### SB-10 — Fail2Ban Intrusion Prevention, `auditd` Watches & TLS SIEM Spooling
- **Frameworks:** **ISO/IEC 27001:2022** `A.8.15`, `A.8.16`, `A.5.28` | **PCI-DSS v4.0** Req. `8.3.4`, `10.2`, `10.3`, `11.5` | **GDPR** Art. `32` | **Moroccan Law 09-08** Art. `23`
- **Implementation:** [`04_host_hardening/04_fail2ban_jails.sh`](../04_host_hardening/04_fail2ban_jails.sh) & [`05_auditd_rsyslog.sh`](../04_host_hardening/05_auditd_rsyslog.sh) — `postgresql-auth` filter + `sshd`/`postgresql-auth` UFW jails; `auditd` watches on identity/sudoers/SSH/PG/TLS keys (`keep_logs`); `rsyslog` TLS (`6514`) forwarding with `sb_siem_spool` disk queue.
- **Verification:** `run_ci_checks.sh`, `shellcheck`, CI `live-ubuntu-hardening` (`fail2ban-client -t`, `augenrules --check`, `rsyslogd -N1`, `C07`–`C08`).
- C07 and C08 check Fail2Ban, audit rules and forwarding configuration. Confirming delivery would require a matching event at the receiver.

### SB-11 — Host Permissions, Cron Lockdown & PostgreSQL TLS / Safe Logging
- **Frameworks:** **ISO/IEC 27001:2022** `A.8.9`, `A.8.24` | **PCI-DSS v4.0** Req. `2.2`, `3.5`, `4.2` | **GDPR** Art. `32` | **Moroccan Law 09-08** Art. `23`
- **Implementation:** [`04_host_hardening/06_perms_cron_pg.sh`](../04_host_hardening/06_perms_cron_pg.sh) — `0600` on `/etc/shadow`, `/etc/gshadow`, `sshd_config.d/*.conf`; `/etc/cron.allow` (`root`, `sb_admin`); PostgreSQL `99-securebank.conf` (`ssl = on`, `TLSv1.3`, `scram-sha-256`, `log_statement = 'ddl'`) and `hostssl` + `scram-sha-256` `pg_hba.conf`.
- **Verification:** `run_ci_checks.sh`, `shellcheck`, CI `live-ubuntu-hardening` (`C09`–`C10`).
- C09 checks local permissions. C10 checks PostgreSQL settings. Review statement, error and client logging separately when handling key material.

### SB-12 — Continuous Security Testing, Backup Drills & Evidence Collection
- **Frameworks:** **ISO/IEC 27001:2022** `A.8.13`, `A.8.25`, `A.8.29`, Clauses `6`/`8`/`9`/`10` | **PCI-DSS v4.0** Req. `6.3`, `11`, `12.9`, `12.10` | **GDPR** Art. `30`, `32(1)(d)`, `33` | **Moroccan Law 09-08** Art. `5`, `10`, `23`
- **Implementation:** [`05_ops_automation/`](../05_ops_automation/), [`.github/workflows/securebank-ci.yml`](../.github/workflows/securebank-ci.yml), [`06_grc_compliance/`](../06_grc_compliance/), [`07_app_services/`](../07_app_services/).
- **Verification:** `run_ci_checks.sh`, `verify_integration.sh`, `collect_audit_evidence.sh --dry-run`, and 3-job GitHub Actions CI (`static-and-dryrun`, `live-db-runtime`, `live-ubuntu-hardening`).
- The restore drill loads a temporary database and then drops it. The 31 tests run on the source database. Verifying the restored grants is still open.

---

## 2. Privacy questions for design review

- **Identity checks.** The client table contains an encrypted national identity number. Document why the service needs it, which systems can link it to a login and which CNDP formalities apply before using real data.
- **Audit records.** The trigger redacts known fields. A reviewer could still link an actor UUID, a record ID and a timestamp to an individual. T31 covers a beneficiary name that an earlier version missed. Review the trigger whenever a new field is added.
- **Retention.** The [privacy client](../07_app_services/dsar_privacy_ops.py) lists up to 100 examples each for clients, KYC documents and sessions. It also counts older audit entries. Run a separate count before using the result to estimate the full workload.
- **Recipients.** Identify the location and operator of each backup and log destination. The forwarding configuration alone cannot show where the data ends up.
- **Incident response.** Record when the issue was discovered and who assessed it. Use the [exercise timeline](./ropa_law0908_gdpr.md#3-72-hour-breach-notification-workflow-t0-to-t72h) to practise escalation. Confirm applicable duties for the specific incident.
- **Card numbers.** The lab encrypts test numbers in PostgreSQL. The [card data design note](./risk_register_iso27005.md#payment-card-data) lists the remaining scope questions.

---

## 3. Related Governance & IT Audit Artifacts

- [`iso27001_soa_and_itgc_raci.md`](./iso27001_soa_and_itgc_raci.md) — ISO/IEC 27001:2022 Statement of Applicability (SoA), ITGC / SoD control gates, and RACI matrix
- [`risk_register_iso27005.md`](./risk_register_iso27005.md) — ISO/IEC 27005 risk register and design limits (CDE scope & HSM/KMS boundary)
- [`ropa_law0908_gdpr.md`](./ropa_law0908_gdpr.md) — Record of Processing Activities (ROPA), CNDP / BAM governance, and 72h breach notification workflow
- [`sample_audit_evidence_pack.md`](./sample_audit_evidence_pack.md) — Simulated ToE audit evidence (Quarterly UAR, Exception Tracker, BCP RTO/RPO & CI snapshot)
