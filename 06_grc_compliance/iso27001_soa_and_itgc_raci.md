# ISO/IEC 27001:2022 Statement of Applicability (SoA), ITGC & RACI Matrix

**Author:** Moad Morchid (MGSI, ENSAO — ISO/IEC 27001:2022 Associate)  
**Scope:** SecureBank Lab — PostgreSQL 15+ data tier (`03_database_core/`), Ubuntu Server 22.04/24.04 LTS host hardening (`04_host_hardening/`), operational & CI automation (`05_ops_automation/`, `.github/workflows/securebank-ci.yml`), and application service wrappers (`07_app_services/`).  
**Boundary Note:** This SoA reflects an engineering security lab built to production patterns. Organizational/physical controls that depend on a physical office, HR onboarding system, or dedicated hardware facility are explicitly marked **Excluded** with rationale rather than fabricated.

---

## 1. ISO/IEC 27001:2022 Statement of Applicability (SoA)

| Control ID | Control Title | Status | Justification / Exclusion Rationale | Implementation State | Exact Repo / CI Evidence |
|---|---|---|---|---|---|
| **A.5.12** | Classification of information | **Included** | Core data dictionary enforces sensitivity tiers (`Public`, `Internal`, `Confidential`, `Secret`) and `enc_*` naming markers. | Implemented & Tested | [`01_data_modeling/classification.md`](../01_data_modeling/classification.md), [`01_core_tables.sql`](../03_database_core/01_core_tables.sql) |
| **A.5.15** | Access control | **Included** | Deny-by-default DB RBAC (`PUBLIC` revoked), 5 isolated `svc_*` roles, and Linux group separation (`sb_admins`, `sb_dbas`, `sb_soc`). | Implemented & Tested | [`02_roles_rbac.sql`](../03_database_core/02_roles_rbac.sql), [`01_users_and_sudo.sh`](../04_host_hardening/01_users_and_sudo.sh), `T03`–`T06` |
| **A.5.18** | Access rights | **Included** | Role provisioning, 1:1 `NOLOGIN`/`LOGIN` binding, and quarterly UAR simulation to catch terminated/transferred accounts. | Implemented (ToD) / Simulated (ToE) | [`02_roles_rbac.sql`](../03_database_core/02_roles_rbac.sql), [`verify_tcp_roles.py`](../05_ops_automation/verify_tcp_roles.py), [`sample_audit_evidence_pack.md`](./sample_audit_evidence_pack.md) |
| **A.5.24** | Information security incident management planning | **Included** | Defined playbooks for HMAC tamper detection, DEK rotation, and credential containment. | Implemented | [`ir_and_key_rotation_runbook.md`](./ir_and_key_rotation_runbook.md), [`ropa_law0908_gdpr.md`](./ropa_law0908_gdpr.md) |
| **A.5.28** | Collection of evidence | **Included** | WORM hash-chained audit ledger, external `audit_checkpoint` anchoring, and non-secret SHA-256 evidence bundle collector. | Implemented & Tested | [`07_hmac_audit_chain.sql`](../03_database_core/07_hmac_audit_chain.sql), [`collect_audit_evidence.sh`](./collect_audit_evidence.sh), [`audit_chain_runner.py`](../05_ops_automation/audit_chain_runner.py) |
| **A.5.34** | Privacy and protection of PII | **Included** | Pseudonymized `actor_id` UUIDs in `audit.audit_log`, JSONB PII scrubbing, masked views, and GDPR/Law 09-08 ROPA mapping. | Implemented & Tested | [`04_worm_audit_triggers.sql`](../03_database_core/04_worm_audit_triggers.sql), [`06_masked_views.sql`](../03_database_core/06_masked_views.sql), [`ropa_law0908_gdpr.md`](./ropa_law0908_gdpr.md) |
| **A.5.36** | Compliance with policies, rules and standards | **Included** | Automated compliance gates (`08_security_test_suite.sql` 31/31 + `07_audit_host_hardening.sh` `C01`–`C10`) enforced in CI. | Implemented & Tested | [`.github/workflows/securebank-ci.yml`](../.github/workflows/securebank-ci.yml), [`control_mapping_notes.md`](./control_mapping_notes.md) |
| **A.6.1** | Screening | **Excluded** | HR pre-employment background screening is outside the technical scope of a solo-authored software/infrastructure lab. | Out-of-Scope (Lab) | N/A — governed by corporate HR in production |
| **A.6.3** | Information security awareness, education and training | **Excluded** | No human workforce/onboarding LMS exists inside this repository; technical controls compensate for operator error (`NOEXEC`, `visudo -cf`, `FORCE RLS`). | Out-of-Scope (Lab) | N/A — procedural control in production |
| **A.7.1 – A.7.4** | Physical security perimeters, entry, offices & monitoring | **Excluded** | Lab runs on local virtualization and ephemeral GitHub Actions Ubuntu containers with no physical branch or datacenter cage. | Out-of-Scope (Lab) | Inherited from cloud/colocation Tier-III provider in production |
| **A.8.2** | Privileged access rights | **Included** | Locked `root`, PTY-logged `sudo` with `NOEXEC` on `psql` and SOC tools, zero `NOPASSWD: ALL`, and `postgres` isolated from app roles. | Implemented & Tested | [`01_users_and_sudo.sh`](../04_host_hardening/01_users_and_sudo.sh), `C01`, `C03` in [`07_audit_host_hardening.sh`](../04_host_hardening/07_audit_host_hardening.sh) |
| **A.8.3** | Information access restriction | **Included** | Fail-closed `FORCE ROW LEVEL SECURITY` across 10 tables using regex-guarded `SET LOCAL` GUCs; column-level `SELECT` restrictions. | Implemented & Tested | [`03_rls_isolation.sql`](../03_database_core/03_rls_isolation.sql), `T07`–`T09`, `T26`, `T30` |
| **A.8.5** | Secure authentication | **Included** | Pubkey-only OpenSSH (`sb_ssh_users`), `scram-sha-256` + `hostssl` in `pg_hba.conf`, `pwquality` (`minlen=14`), and `enc_mfa_secret` enforcement. | Implemented & Tested | [`02_harden_ssh.sh`](../04_host_hardening/02_harden_ssh.sh), [`06_perms_cron_pg.sh`](../04_host_hardening/06_perms_cron_pg.sh), [`verify_tcp_roles.py`](../05_ops_automation/verify_tcp_roles.py) |
| **A.8.9** | Configuration management | **Included** | Idempotent shell/SQL scripts with `sysctl`, `sshd`, `pg_hba.conf`, and `99-securebank.conf` validated by config linters in CI. | Implemented & Tested | [`orchestrate.sh`](../05_ops_automation/orchestrate.sh), `live-ubuntu-hardening` job |
| **A.8.11** | Data masking | **Included** | 5 `security_invoker = true, security_barrier = true` views + 1 owner-projected `security_barrier` SOC posture view masking email/phone/account/PAN. | Implemented & Tested | [`06_masked_views.sql`](../03_database_core/06_masked_views.sql), [`banking_service.py`](../07_app_services/banking_service.py), `T18`–`T20` |
| **A.8.13** | Information backup | **Included** | Custom-format `pg_dump -Fc`, `pg_restore --list` TOC check, scratch-DB restore, `31/31` security suite verification, and `KEEP_LAST=7` pruning. | Implemented & Tested | [`backup_restore_drill.sh`](../05_ops_automation/backup_restore_drill.sh), `live-db-runtime` job |
| **A.8.15** | Logging | **Included** | Automatic DML triggers on 12 tables, WORM `42501` guards, `auditd` config watches, and `log_statement = 'ddl'` (excluding DEKs from PG logs). | Implemented & Tested | [`04_worm_audit_triggers.sql`](../03_database_core/04_worm_audit_triggers.sql), [`05_auditd_rsyslog.sh`](../04_host_hardening/05_auditd_rsyslog.sh), `T10`–`T12` |
| **A.8.16** | Monitoring activities | **Included** | Fail2Ban (`sshd` & `postgresql-auth` UFW jails), TLS-spooled SIEM forwarding (`6514`), and HMAC chain verification CLI. | Implemented & Tested | [`04_fail2ban_jails.sh`](../04_host_hardening/04_fail2ban_jails.sh), [`audit_chain_runner.py`](../05_ops_automation/audit_chain_runner.py), [`iam_soc_service.py`](../07_app_services/iam_soc_service.py) |
| **A.8.20 / A.8.22** | Networks security & segregation of networks | **Included** | UFW `default deny incoming` & `default deny outgoing` with parameterized CIDRs (`BASTION_CIDR`, `APP_SUBNET_CIDR`, `VAULT_CIDR`, `SIEM_CIDR`) + `sysctl`. | Implemented & Tested | [`03_ufw_netfilter.sh`](../04_host_hardening/03_ufw_netfilter.sh), [`02_architecture/README.md`](../02_architecture/README.md), `C05`–`C06` |
| **A.8.24** | Use of cryptography | **Included** | Domain-separated AES-256 `pgcrypto` (`compress-algo=0`), keyed HMAC-SHA256 audit chain, TLS 1.3 (`ssl = on`), and modern SSH KEX/ciphers. | Implemented & Tested | [`05_pgcrypto_vault.sql`](../03_database_core/05_pgcrypto_vault.sql), [`vault_session_helper.py`](../07_app_services/vault_session_helper.py), `T13`–`T17`, `T28` |
| **A.8.25 / A.8.29** | Secure SDLC & security testing in dev/acceptance | **Included** | Automated `shellcheck`, `py_compile`, `--dry-run` checks, two-pass idempotent SQL deployment, `31`-assertion test suite, and disposable Ubuntu CI. | Implemented & Tested | [`run_ci_checks.sh`](../05_ops_automation/run_ci_checks.sh), [`verify_integration.sh`](../07_app_services/verify_integration.sh), [`.github/workflows/securebank-ci.yml`](../.github/workflows/securebank-ci.yml) |
| **A.8.32** | Change management | **Included** | Git-tracked IaC/SQL changes gated by 3-job CI workflow; SoD gates defined below for multi-person production environments. | Implemented (CI) / Defined (SoD) | [`.github/workflows/securebank-ci.yml`](../.github/workflows/securebank-ci.yml), Section 2 below |

---

## 2. ITGC & Segregation of Duties (SoD) Control Gates

### 2.1 Change Management Gate (Production Target vs. Lab CI)
1. **No Direct Commits to `main`:** Every schema, hardening, or workflow modification must enter via a Pull Request with a linked Change / Jira ticket ID.
2. **Mandatory Automated Gate:** All 3 jobs in [`.github/workflows/securebank-ci.yml`](../.github/workflows/securebank-ci.yml) (`static-and-dryrun`, `live-db-runtime`, `live-ubuntu-hardening`) must pass before merge—proving two-pass idempotency on `03_database_core/00_deploy_all.sql` (`31/31` tests) and clean `visudo -cf` / `sshd -t` / `fail2ban-client -t` / `rsyslogd -N1` validation.
3. **Independent Approval (SoD):** Author ≠ Reviewer ≠ Production Deployer. A DBA cannot self-approve DDL or RBAC changes (`02_roles_rbac.sql`, `03_rls_isolation.sql`).

### 2.2 Access Management & Break-Glass Gate
1. **Three-Way Provisioning Split:**
   - *Requester:* Line Manager / Service Owner requests access for a specific business role (`svc_branch`, `sb_dba`, `sb_soc`).
   - *Approver:* Data Owner / CISO Delegate approves least-privilege scope (verified quarterly in [`sample_audit_evidence_pack.md`](./sample_audit_evidence_pack.md)).
   - *Implementer:* Platform Admin (`sb_admin`) provisions the OS account (`01_users_and_sudo.sh`) or Vault policy; never approves their own privilege escalation.
2. **Break-Glass Emergency Elevation (`sb_admin` / `postgres`):**
   - `root` password is locked (`passwd -l root`), SSH `PermitRootLogin no` is enforced, and zero `NOPASSWD: ALL` rules exist in `/etc/sudoers.d/99-securebank`.
   - Emergency elevation uses a time-bound `sb_admin` session tied to a P1/P2 incident record (`audit.incident`), capturing full PTY I/O (`use_pty`, `log_input`, `log_output` → `/var/log/sudo.log`), `auditd` watches (`05_auditd_rsyslog.sh`), and off-host TLS syslog spooling (`6514`).
   - **Mandatory Post-Review:** Within 24 hours of closure, `SOC / IT Audit` (`sb_soc`) inspects `/var/log/sudo.log`, `ausearch -k privilege_esc`, and runs `audit_chain_runner.py` to confirm no unapproved ledger mutations occurred.

### 2.3 Key Custody Separation
- **DBA (`sb_dba` / `postgres`):** Executes atomic transaction rotation (`fn_reencrypt_text`, `fn_reencrypt_mfa_secret` in [`ir_and_key_rotation_runbook.md`](./ir_and_key_rotation_runbook.md)), but has zero access to Vault root/unseal shares and never persists DEKs on disk.
- **DevSecOps / Vault Operator:** Manages HashiCorp Vault (`8200/tcp`) key versions (`SB_BANKING_DEK`, `SB_IAM_DEK`, `SB_AUDIT_HMAC_KEY`) and dynamic DB credential leases, with zero `SELECT` privileges on `banking.*` or `iam.*`.
- **SOC / IT Audit (`svc_soc` / `sb_soc`):** Holds read-only access to `audit.v_soc_audit_feed`, `audit.audit_checkpoint`, and `audit.fn_verify_audit_chain()`, and cross-checks DB checkpoints against external Vault Transit / SIEM receipts—unable to forge new HMAC rows or decrypt banking PII (`T17`, `T25`).

---

## 3. RACI Matrix

| Key Governance / Operational Activity | CISO / Risk Owner | DevSecOps | DBA | SOC / IT Audit | DPO |
|---|---|---|---|---|---|
| Database schema, RBAC & RLS changes (`03_database_core/`) | **A** | **C** | **R** | **I** | **C** (if PII impact) |
| Host hardening & firewall/SSH baseline (`04_host_hardening/`) | **A** | **R** | **C** | **I** | — |
| Quarterly User Access Review (UAR) & privilege recertification | **A** | **C** | **C** | **R** | **I** |
| Break-glass access approval & 24h post-session audit review | **A** | **I** | **I** | **R** (Review) | — |
| DEK & HMAC key rotation (`ir_and_key_rotation_runbook.md`) | **A** | **R** (Vault/Env) | **R** (DB Re-encrypt) | **C** (Chain Verify) | — |
| Backup & scratch-restore drills (`backup_restore_drill.sh`) | **I** | **R** (CI/Infra) | **A / R** | **C** (Audit Evidence) | — |
| Personal data breach assessment & notice (GDPR Art. 33: 72h; CNDP/BAM: notify as good practice — no mandatory deadline under Law 09-08) | **A / R** | **C** | **C** | **R** (Forensics) | **R** (Regulatory Filing) |

*(**R** = Responsible, **A** = Accountable, **C** = Consulted, **I** = Informed)*
