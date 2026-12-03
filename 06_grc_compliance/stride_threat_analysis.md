# Post-Implementation STRIDE Threat Analysis & Residual Risk Register

**Author:** Moad Morchid (MGSI, ENSAO)  
**Scope:** PostgreSQL 15+ data tier (`03_database_core/`), Ubuntu 22.04/24.04 LTS host controls (`04_host_hardening/`), operational tooling (`05_ops_automation/`), and app service wrappers (`07_app_services/`).

> **Cross-Reference:** For the design-stage Data Flow Diagram (`X1`–`X19`) and architectural boundaries, see [`02_architecture/threat_model_stride.md`](../02_architecture/threat_model_stride.md).

---

## 1. Trust Boundaries (As Built)

```text
  [TB-1: Untrusted Edge / Bastion & App Clients]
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

- **TB-1 (Network / Bastion Ingress):** Restricted by UFW (`03_ufw_netfilter.sh`) and `pg_hba.conf` `hostssl` (`06_perms_cron_pg.sh`).
- **TB-2 (App / IAM / Branch Service Tier):** Each tier connects with its own `LOGIN` role (`svc_api`, `svc_iam`, `svc_branch`, `svc_soc`, `svc_audit`) bound 1:1 to a `NOLOGIN` group (`02_roles_rbac.sql`) and passes per-request identity via `SET LOCAL`.
- **TB-3 (PostgreSQL 15 Engine):** Enforces `FORCE ROW LEVEL SECURITY` (`03_rls_isolation.sql`), domain-separated `SECURITY DEFINER` `pgcrypto` helpers (`05_pgcrypto_vault.sql`), `security_invoker`/`security_barrier` views (`06_masked_views.sql`), WORM triggers (`04_worm_audit_triggers.sql`), and serialized HMAC-SHA256 chaining (`07_hmac_audit_chain.sql`).
- **TB-4 (Out-of-Band Vault & SIEM):** Holds dynamic DB credentials, DEKs, HMAC keys, and external `audit_checkpoint` receipts; UFW restricts egress solely to Vault (`8200`) and SIEM (`6514`).
- **TB-5 (Human Operators — `sb_admin`, `sb_dba`, `sb_soc`):** Pubkey-only SSH (`sb_ssh_users`), locked `root` password, PTY-logged `sudo` with `NOEXEC` on `psql`/SOC tools, and `/etc/cron.allow`.

---

## 2. Concrete Attack Scenarios & Implemented Defenses (STRIDE)

| ID | Category | Attack Scenario | Implemented Defense in Codebase | Verification Evidence |
|---|---|---|---|---|
| **T-S1** | **Spoofing** | Attacker brute-forces SSH or tries password/`trust`/`md5` logins against PostgreSQL. | `02_harden_ssh.sh` (`PermitRootLogin no`, `PasswordAuthentication no`, `AllowGroups sb_ssh_users`); `04_fail2ban_jails.sh` (`sshd` & `postgresql-auth` UFW jails); `06_perms_cron_pg.sh` (`hostssl` + `scram-sha-256`, catch-all `reject`). | `07_audit_host_hardening.sh` (`C04`, `C07`, `C10`); `verify_tcp_roles.py`. |
| **T-S2** | **Spoofing / IDOR** | Compromised API container or pooled connection sends forged/empty/malformed `app.current_*` GUCs to read another client's or branch's data. | `03_rls_isolation.sql` & `06_masked_views.sql` enforce `FORCE RLS` + `security_invoker = true` and regex-guard every `::BIGINT` / `::UUID` cast so unset or malformed GUCs fail closed to `0` rows without `22P02` crashes. | `08_security_test_suite.sql` (`T07`–`T09`, `T19`, `T26`). |
| **T-T1** | **Tampering** | Attacker or rogue DBA tries `UPDATE`, `DELETE`, or `TRUNCATE` on `audit.audit_log`, or tries to fork `chain_seq` during concurrent inserts. | `04_worm_audit_triggers.sql` & `07_hmac_audit_chain.sql`: `fn_prevent_audit_mutation()` (`42501`) on `UPDATE`/`DELETE`/`TRUNCATE`, `pg_advisory_xact_lock`, `UNIQUE` constraints on `chain_seq`/`previous_hash`/`enc_log_hash`, keyed HMAC-SHA256, and `audit_checkpoint` cross-checks. | `08_security_test_suite.sql` (`T11`, `T12`, `T22`–`T24`); `audit_chain_runner.py`. |
| **T-T2** | **Tampering** | Intruder modifies `/etc/passwd`, `/etc/sudoers.d/`, `sshd_config`, PostgreSQL configs, or local logs to hide persistence. | `05_auditd_rsyslog.sh` watches identity/sudoers/SSH/PG/TLS key paths, sets `keep_logs`, and ships logs over TLS (`6514`) with `sb_siem_spool` disk-assisted queuing. | `07_audit_host_hardening.sh` (`C08`). |
| **T-R1** | **Repudiation** | Privileged `svc_api`/`svc_iam` writes or human `sudo` actions cannot be attributed during IR. | `04_worm_audit_triggers.sql` logs pseudonymized `actor_id`, `ip_address`, `target_entity`, and `target_id` across 12 tables; `01_users_and_sudo.sh` enforces `use_pty`, `log_input`, `log_output`, `/var/log/sudo.log`. | `08_security_test_suite.sql` (`T10`, `T29`); `07_audit_host_hardening.sh` (`C03`). |
| **T-I1** | **Info Disclosure** | DEKs/HMAC keys leak into PostgreSQL logs, `audit.audit_log` `JSONB` snapshots, or cross-domain roles. | `06_perms_cron_pg.sh` pins `log_statement = 'ddl'`; `05_pgcrypto_vault.sql` separates `app.banking_dek` (`role_app_api`) from `app.iam_dek` (`role_iam_auth`) with `compress-algo=0`; `fn_scrub_audit_jsonb()` redacts PII, `username`, `account_number`, `user_agent`, `ip_address`, and `enc_*` to `'[REDACTED]'`. | `08_security_test_suite.sql` (`T10`, `T13`–`T17`, `T28`, `T29`); `C10`. |
| **T-I2** | **Info Disclosure** | Rogue branch agent or SOC analyst queries raw PANs, IBANs, salaries, or MFA seeds from base tables. | `02_roles_rbac.sql` excludes `enc_salary` (`role_app_api`) and `enc_iban`/`enc_card_number` (`role_branch_staff`); `06_masked_views.sql` masks PII/PANs via `security_invoker` views and projects only pseudonymized `actor_id` posture to `svc_soc`. | `08_security_test_suite.sql` (`T18`–`T20`, `T27`). |
| **T-D1** | **Denial of Service** | Connection pool exhaustion, SYN floods, or log-volume disk exhaustion. | `02_roles_rbac.sql` caps role connections (`50/30/25/10/15`); `03_ufw_netfilter.sh` enables `tcp_syncookies=1` and `rp_filter=1`; `04_fail2ban_jails.sh` bans repeat failures; `05_auditd_rsyslog.sh` caps spool disk at `1g`. | `verify_tcp_roles.py`; `07_audit_host_hardening.sh` (`C06`, `C07`). |
| **T-E1** | **Elevation of Privilege** | Abuse of `app.auth_lookup = 'true'`, `SECURITY DEFINER` `search_path` hijacking, or DBA `sudo psql \! /bin/bash` escape. | `03_rls_isolation.sql` restricts `app.auth_lookup` to `FOR SELECT` only; all `SECURITY DEFINER` functions pin `SET search_path` and revoke `PUBLIC` `EXECUTE`; `01_users_and_sudo.sh` applies `NOEXEC:` on `/usr/bin/psql` and SOC tools; `06_perms_cron_pg.sh` enforces `/etc/cron.allow`. | `08_security_test_suite.sql` (`T04`–`T06`, `T25`, `T30`); `07_audit_host_hardening.sh` (`C03`, `C09`). |

---

## 3. Candid Residual Risk Register

| Risk ID | Open / Residual Risk | Severity | Practical Assessment & Future Hardening |
|---|---|---|---|
| **RR-01** | **Container vs. Bare-Metal / VM Kernel Coverage:** CI verifies `04_host_hardening/` inside a `--privileged` `ubuntu:24.04` container without live `systemd` or full kernel `netfilter`/`auditd` loading. | Low | Container config linters (`visudo -cf`, `sshd -t`, `fail2ban-client -t`, `augenrules --check`, `rsyslogd -N1`) and `07_audit_host_hardening.sh` pass in CI; still validate live `systemd` units and UFW packet filtering on a real Ubuntu VM via `orchestrate.sh --stage host`. |
| **RR-02** | **Session-GUC `app.audit_hmac_key` Exposure on Compromised App Host:** Roles that trigger audited DML need `app.audit_hmac_key` via `SET LOCAL` inside their transaction, so an attacker with full memory access on an app server could forge valid HMACs for *new* rows written after compromise (up to the last external checkpoint). | Medium | `audit.audit_checkpoint` anchors historical tips out-of-band to Vault Transit / SIEM, preventing retroactive rewrites. Production upgrade: move HMAC signing out of DML triggers into a dedicated Vault Transit / `svc_audit` signing worker. |
| **RR-03** | **High-Concurrency Throughput on `pg_advisory_xact_lock`:** Single-session and small-concurrency tests confirm linear `chain_seq`, but heavy multi-worker write throughput (hundreds of TPS) hasn't been load-tested yet. | Low | Advisory lock (`772819401234567890`) guarantees correctness over throughput; benchmark under `pgbench` / Locust before high-volume deployment and consider batched async ledger sealing if lock wait times spike. |
| **RR-04** | **Idempotent `passwd -l` on Existing User Accounts:** Re-running `01_users_and_sudo.sh` only runs `passwd -l` during initial `useradd`, whereas `passwd -l root` runs on every pass; additionally, `v_soc_iam_security_posture` relies on `postgres` ownership to project across `iam.app_user` (`FORCE RLS`). | Low | Documented in [`06_masked_views.sql`](../03_database_core/06_masked_views.sql): if production transfers view ownership away from `postgres`, add an explicit owner `SELECT` RLS policy on `iam.app_user`. |
| **RR-05** | **PCI-DSS CDE Scope & HSM/KMS Memory Boundary:** Encrypting PANs in `banking.card` pulls the core DB into PCI CDE scope in production, and `SET LOCAL` DEKs exist in backend RAM during active transactions. | Medium | Lab demo only; production offloads PANs to a dedicated PCI Tokenization Vault and wraps DEKs inside a FIPS 140-3 Level 3 HSM (see [`risk_register_iso27005.md`](./risk_register_iso27005.md#2-auditor-reality-check-lab-simulation-vs-tier-1-production)). |

---

## 4. Governance & Audit Companion Artifacts

- [`iso27001_soa_and_itgc_raci.md`](./iso27001_soa_and_itgc_raci.md) — ISO/IEC 27001:2022 SoA, Change/Access/Key-Custody SoD gates, and RACI
- [`risk_register_iso27005.md`](./risk_register_iso27005.md) — ISO/IEC 27005 quantitative/qualitative risk register and Auditor Reality Check
- [`ropa_law0908_gdpr.md`](./ropa_law0908_gdpr.md) — Law n° 09-08 / GDPR ROPA, CNDP / BAM governance notes, Art. 24/43–44 transfers, and 72h breach workflow
- [`sample_audit_evidence_pack.md`](./sample_audit_evidence_pack.md) — ToD vs. ToE framing, Quarterly UAR, Exception Tracker, and BCP RTO/RPO snapshot
