# SecureBank Lab — Phase 6: STRIDE Threat Model & Risk Register (Task 6.2)

**Scope:** PostgreSQL 15+ data tier (`03_secure_db/`), Ubuntu 22.04/24.04 LTS host controls (`04_linux_hardening/`), and operational automation (`05_automation/`).

> **Phase Cross-Reference:** This document captures the **Phase 6 post-implementation STRIDE analysis & Residual Risk Register** mapped to implemented controls. For the **Phase 2 design-stage architectural STRIDE model** (DFD & `X1`–`X19` flows), see [02_architecture/threat_model_stride.md](../02_architecture/threat_model_stride.md).

---

## 1. Architecture & Trust Boundaries

```text
  [TB-1: External / Bastion & App Clients]
          |  (SSH Pubkey from BASTION_CIDR; TLSv1.3 + SCRAM-SHA-256 from APP/SOC/SIEM CIDRs)
          v
  [TB-2: Ubuntu Host Perimeter & OS Layer]  <--->  [TB-4: Out-of-Band Vault (8200) & SIEM TLS (6514)]
          |  (UFW default-deny, Fail2Ban, auditd, rsyslog TLS spool, sudoers NOEXEC)
          v
  [TB-3: PostgreSQL 15 Engine & Schema Tiers]
          |-- banking.* (svc_api, svc_branch)  <-- SET LOCAL app.banking_dek / app.current_*
          |-- iam.*     (svc_iam)              <-- SET LOCAL app.iam_dek / app.auth_lookup
          '-- audit.*   (svc_audit, svc_soc)   <-- SET LOCAL app.audit_hmac_key + WORM triggers
```

1. **TB-1 — Client / API & Bastion Boundary:** Untrusted network ingress restricted by UFW (`03_ufw_firewall.sh`) and `pg_hba.conf` `hostssl` (`06_perms_cron_pghost.sh`).
2. **TB-2 — Application / IAM / Branch Service Tier:** Each service connects over TLS with a dedicated `LOGIN` role (`svc_api`, `svc_iam`, `svc_branch`, `svc_soc`, `svc_audit`) bound 1:1 to its `NOLOGIN` group (`02_rbac.sql`) and binds per-request context via `SET LOCAL`.
3. **TB-3 — PostgreSQL 15 Engine & Storage:** Enforces `ENABLE` + `FORCE ROW LEVEL SECURITY` (`03_rls.sql`), domain-separated `SECURITY DEFINER` `pgcrypto` functions (`05_encryption.sql`), `security_invoker`/`security_barrier` views (`06_views_masked.sql`), WORM triggers (`04_triggers_audit.sql`), and serialized HMAC-SHA256 hash chaining (`07_hash_chain.sql`).
4. **TB-4 — HashiCorp Vault / KMS & SIEM TLS Collector:** External root of trust for short-lived DB credentials, DEKs, HMAC keys, and out-of-band `audit_checkpoint` anchor receipts; egress restricted to explicit Vault (`8200`) and SIEM (`6514`) CIDRs.
5. **TB-5 — Linux OS & Human Operators (`sb_admin`, `sb_dba`, `sb_soc`):** Pubkey-only SSH for `sb_ssh_users`, locked `root` password, PTY-logged `sudo`, and `/etc/cron.allow` restriction.

---

## 2. Comprehensive STRIDE Threat Table

| ID | Category | Threat Scenario | Existing SecureBank Mitigations | Verification / Evidence |
|---|---|---|---|---|
| **T-S1** | **Spoofing** | Attacker attempts password brute-force or `root` login over SSH or PostgreSQL (`trust`/`md5`). | `02_ssh_hardening.sh` (`PermitRootLogin no`, `PasswordAuthentication no`, `AllowGroups sb_ssh_users`); `04_fail2ban.sh` (`sshd` & `postgresql-auth` jails); `06_perms_cron_pghost.sh` (`hostssl` + `scram-sha-256`, zero `trust`/`md5`). | `07_verify_hardening.sh` (`C04`, `C07`, `C10`); `verify_tcp_roles.py`. |
| **T-S2** | **Spoofing** | Malformed or forged `app.current_*` GUC values cause SQL cast crashes (`22P02`) or cross-tenant impersonation across pooled connections. | `03_rls.sql` & `06_views_masked.sql` use regex-guarded `CASE WHEN` `::BIGINT` / `::UUID` casts and fail closed to `0` rows; services bind identity via `SET LOCAL` per transaction. | `08_security_tests.sql` (`T07`–`T09`, `T26`). |
| **T-T1** | **Tampering** | Rogue DBA or compromised session alters, deletes, or truncates `audit.audit_log` or `audit.audit_checkpoint` (or forks the hash chain). | `04_triggers_audit.sql` & `07_hash_chain.sql`: `fn_prevent_audit_mutation()` (`42501`) on `UPDATE`/`DELETE`/`TRUNCATE`, explicit `REVOKE`s, `pg_advisory_xact_lock` + `chain_seq`, `UNIQUE` constraints on `chain_seq`/`previous_hash`/`enc_log_hash`, UTC-canonicalized keyed HMAC-SHA256, and `audit_checkpoint` cross-checks. | `08_security_tests.sql` (`T11`, `T12`, `T22`–`T24`); `audit_chain_runner.py`. |
| **T-T2** | **Tampering** | Compromise of OS identity/SSH/PostgreSQL configs or local audit logs goes unnoticed. | `05_auditd_logging.sh` watches `/etc/passwd`, `/etc/shadow`, `/etc/sudoers*`, `/etc/ssh/sshd_config*`, `/etc/postgresql`, `/etc/ssl/private`, sets `keep_logs`, and forwards to TLS SIEM with disk spooling (`sb_siem_spool`). | `07_verify_hardening.sh` (`C08`). |
| **T-R1** | **Repudiation** | Privileged `svc_api`/`svc_iam` DML or human `sudo` administrative actions lack attribution. | `04_triggers_audit.sql` logs pseudonymized `actor_id`, `ip_address`, `target_entity`, `target_id` across 12 `banking.*`/`iam.*` tables; `01_users_sudo.sh` enforces `use_pty`, `log_input`, `log_output`, `/var/log/sudo.log`. | `08_security_tests.sql` (`T10`, `T29`); `07_verify_hardening.sh` (`C03`). |
| **T-I1** | **Information Disclosure** | `SET LOCAL app.banking_dek`, `app.iam_dek`, or `app.audit_hmac_key` secrets leak into PostgreSQL logs, `audit.audit_log`, or cross-domain roles. | `06_perms_cron_pghost.sh` enforces `log_statement = 'ddl'` (preventing `SET LOCAL` logging); `05_encryption.sql` isolates `app.banking_dek` (`role_app_api`) from `app.iam_dek` (`role_iam_auth`) with `compress-algo=0`; `fn_scrub_audit_jsonb()` redacts PII, `username`, `account_number`, `user_agent`, `ip_address`, and `enc_*` to `'[REDACTED]'`. | `08_security_tests.sql` (`T10`, `T13`–`T17`, `T28`, `T29`); `07_verify_hardening.sh` (`C10`). |
| **T-I2** | **Information Disclosure** | Branch staff or SOC analysts read raw PANs, IBANs, salaries, MFA secrets, or PII via base tables or views. | `02_rbac.sql` excludes `enc_salary` (`role_app_api`) and `enc_iban`/`enc_card_number` (`role_branch_staff`); `06_views_masked.sql` uses `security_invoker = true, security_barrier = true` on branch/SOC views and owner-projected `security_barrier = true` on `v_soc_iam_security_posture`. | `08_security_tests.sql` (`T18`–`T20`, `T27`). |
| **T-D1** | **Denial of Service** | Connection exhaustion, SYN floods, or unauthenticated log-flooding/storage exhaustion. | `02_rbac.sql` caps per-role connections (`svc_api=50`, `svc_iam=30`, `svc_branch=25`, `svc_soc=10`, `svc_audit=15`); `03_ufw_firewall.sh` enables `tcp_syncookies=1` and `rp_filter=1`; `04_fail2ban.sh` bans repeat auth failures; `05_auditd_logging.sh` sets `maxDiskSpace="1g"` spooling. | `verify_tcp_roles.py`; `07_verify_hardening.sh` (`C06`, `C07`). |
| **T-E1** | **Elevation of Privilege** | Abuse of `app.auth_lookup = 'true'`, `SECURITY DEFINER` search-path hijacking, or `sudo` shell escapes (`psql \!`). | `03_rls.sql` restricts `app.auth_lookup` to `FOR SELECT` only (`rls_app_user_iam_auth_lookup`); all `SECURITY DEFINER` functions pin `SET search_path` and revoke `PUBLIC` `EXECUTE`; `01_users_sudo.sh` applies `NOEXEC` for SOC tools and restricts `/etc/cron.allow` (`06_perms_cron_pghost.sh`). | `08_security_tests.sql` (`T04`–`T06`, `T25`, `T30`); `07_verify_hardening.sh` (`C03`, `C09`). |

---

## 3. Residual Risk Register

| Risk ID | Open / Residual Risk | Severity | Compensating Controls & Target Closure |
|---|---|---|---|
| **RR-01** | **Host hardening (`04_linux_hardening/*.sh`) live execution outside a dedicated bare-metal/VM kernel (CI runs inside a `--privileged` `ubuntu:24.04` container).** | Closed (Container CI) / Low | **Closed in v1.1:** `.github/workflows/securebank-ci.yml` adds `live-ubuntu-hardening` (`ubuntu:24.04` `--privileged` container running `01`–`06`, `visudo -cf`, `sshd -t`, `fail2ban-client -t`, `augenrules --check`, `rsyslogd -N1`, and `07_verify_hardening.sh`) and `live-db-runtime` (PostgreSQL 15 TCP roles, `audit_chain_runner.py`, `backup_restore_drill.sh`, and live `psycopg` Phase 7 smoke tests); re-verify systemd service units on target production VM via `orchestrate.sh --stage host`. |
| **RR-02** | **Session-GUC `app.audit_hmac_key` visibility:** Application roles that trigger audited DML require `app.audit_hmac_key` in their transaction context (`SET LOCAL`), meaning a compromised app process could forge HMACs for newly inserted rows up to the last external checkpoint. | Medium | `audit.audit_checkpoint` pins historical ledger tips out-of-band (`external_anchor_ref` to Vault Transit / SIEM); `06_perms_cron_pghost.sh` sets `log_statement = 'ddl'`. Future upgrade: move HMAC signing to an out-of-band Vault Transit worker. |
| **RR-03** | **Concurrent multi-session stress testing of `pg_advisory_xact_lock` + `chain_seq`:** Single-session `08_security_tests.sql` verifies `chain_seq` ordering, but high-concurrency throughput/lock contention is untested. | Low | Advisory lock (`772819401234567890`) ensures strict serialization; benchmark multi-worker concurrency during load testing (`verify_tcp_roles.py` / Locust/pgbench). |
| **RR-04** | **`%sb_dbas` `psql` rule & `passwd -l` re-run behavior in `01_users_sudo.sh` (`review_4.1.md`):** Re-running `01_users_sudo.sh` calls `passwd -l` unconditionally and `%sb_dbas` `psql` entry lacks `NOEXEC`. | Low | Tracked in `reviews/review_4.1.md` for next maintenance window on Ubuntu target deployment; `log_input`/`log_output`/`use_pty` still capture all DBA `sudo` I/O. |
