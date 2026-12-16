# Sample IT Audit Evidence Pack (ToD vs. ToE — Lab Simulation)

**Author:** Moad Morchid (MGSI, ENSAO)  
**Lab simulation.** The accounts, findings, dates, tickets and sign-offs below are fictional. The SQL test definitions and CI workflow are available for inspection. They cannot establish that an organization carried out these reviews.

---

## 1. Test of Design (ToD) vs. Test of Operating Effectiveness (ToE)

| Audit Phase | What It Proves | How It Is Evidenced in `securebank-lab` |
|---|---|---|
| **Test of Design (ToD)** | A specific test input produces the expected result in the lab. | Automated and reproducible via the 3-job GitHub Actions pipeline ([`.github/workflows/securebank-ci.yml`](../.github/workflows/securebank-ci.yml)): `static-and-dryrun` (`run_ci_checks.sh`, `verify_integration.sh`, `shellcheck`), `live-db-runtime` (`00_deploy_all.sql` `31/31` assertions, `verify_tcp_roles.py`, `backup_restore_drill.sh`, `audit_chain_runner.py`), and `live-ubuntu-hardening` (`07_audit_host_hardening.sh` `C01`–`C10`). |
| **Test of Operating Effectiveness (ToE)** | Controls operate consistently over an audit period (quarterly access reviews, exception remediation, change approvals, and periodic restore drills). | Requires human governance artifacts over time: Quarterly User Access Reviews (Sample 1), Audit Exception Remediation Logs (Sample 2), and dated Backup/BCP & CI Execution Snapshots (Sample 3) bundled via [`collect_audit_evidence.sh`](./collect_audit_evidence.sh). |

---

## 2. Sample 1 — Quarterly User Access Review (UAR) `[SIMULATED LAB EVIDENCE]`

**Review Period:** Q2 2024 (`2024-04-01` – `2024-06-30`)  
**Scope:** PostgreSQL 15 service roles (`02_roles_rbac.sql`), Ubuntu privileged accounts (`01_users_and_sudo.sh`), and mock branch operational users.

| Account / Role | Principal / Tier | Current Entitlement / Group | HR / Directory Status | Access Appropriateness | Action Taken & Ticket |
|---|---|---|---|---|---|
| `svc_api` | Core Banking FastAPI | `role_app_api` (`banking.*` R/W, `connlimit=50`, no `DELETE`) | Active Service | **Appropriate** | Retained (`UAR-2024Q2-01`) |
| `svc_iam` | Auth / MFA Service | `role_iam_auth` (`iam.*` R/W, `connlimit=30`, `app.iam_dek` only) | Active Service | **Appropriate** | Retained (`UAR-2024Q2-02`) |
| `svc_branch` | Branch Portal Service | `role_branch_staff` (masked views + contact/KYC `UPDATE`, `connlimit=25`) | Active Service | **Appropriate** | Retained (`UAR-2024Q2-03`) |
| `svc_soc` | SOC Telemetry Client | `role_soc_readonly` (`audit.v_soc_*` & `fn_verify_audit_chain()`, `connlimit=10`) | Active Service | **Appropriate** | Retained (`UAR-2024Q2-04`) |
| `sb_admin` | Platform Admin (OS) | `sb_admins`, `sb_ssh_users` (pubkey-only, full PTY-logged `sudo`) | Active Staff (M. Morchid) | **Appropriate** | Retained (`UAR-2024Q2-05`) |
| `sb_dba` | Database Admin (OS) | `sb_dbas`, `sb_ssh_users` (`NOEXEC: /usr/bin/psql`, `systemctl postgresql`) | Active Staff | **Appropriate** | Retained (`UAR-2024Q2-06`) |
| `agent_casa_01` | Branch Teller (Casablanca) | Branch Portal Role + `agency_id=1` claim | **Terminated (`2024-05-19`)** | **FLAGGED — Orphan Access** | **Revoked:** `iam.app_user.is_locked = TRUE`, active `iam.session` rows set `is_revoked = TRUE`, VPN cert revoked (`INC-UAR-041`). |
| `advisor_rabat_02` | Client Advisor (Rabat → Tangier) | Branch Portal Role + `agency_id=1` & `agency_id=2` | **Transferred (`2024-06-01`)** | **FLAGGED — Excessive Privilege** | **Re-scoped:** Removed stale `agency_id=1` binding; restricted strictly to `agency_id=2` (`CHG-UAR-042`). |

**Simulated Sign-Off Block (`[LAB SIMULATION]`):**
- **Reviewer (Branch Manager — Operations):** *K. Benali (Simulated)* — Date: `2024-06-28` — Status: *Approved after remediation of `agent_casa_01` & `advisor_rabat_02`*
- **Independent Verifier (SOC / IT Audit):** *IT Audit Lead (Simulated)* — Date: `2024-06-30` — Status: *Verified `is_locked`/`is_revoked` state and sudoers roster*

---

## 3. Sample 2 — IT Audit Exception & Remediation Tracker `[SIMULATED LAB EVIDENCE]`

| Finding ID | Finding Description | Severity | Root Cause | Remediation Plan | Owner | Due Date | Closure Status |
|---|---|---|---|---|---|---|---|
| **EXP-2024-01** | Stale SSH public key found in `/home/sb_soc/.ssh/authorized_keys` 14 days after analyst workstation replacement. | **Medium** | Manual SSH key cleanup omitted during analyst laptop swap. | Remove stale key; enforce automated `authorized_keys` sync from central IAM/bastion directory and alert on file changes via `auditd` watch. | DevSecOps (`sb_admin`) | `2024-06-15` | **Closed (`2024-06-12`)** — Verified clean `~/.ssh/authorized_keys` & `C04` SSH check. |
| **EXP-2024-02** | `app.banking_dek` cryptoperiod exceeded 90-day target by 11 days (`101` days since last rotation). | **High** | Scheduled Vault rotation cron job paused during PostgreSQL 15 upgrade testing without alert escalation. | Execute atomic rotation via `ir_and_key_rotation_runbook.md` (Runbook 1: `fn_reencrypt_text`), verify `39000` on retired DEK, and add SIEM alert for Vault key age `> 85d`. | DBA & DevSecOps | `2024-06-10` | **Closed (`2024-06-08`)** — Rotated `v1 -> v2`; `audit_chain_runner.py` confirmed chain intact. |
| **EXP-2024-03** | Emergency `APP_SUBNET_CIDR` update to `pg_hba.conf` applied on lab host prior to Change Ticket linkage. | **Medium** | Operator ran `06_perms_cron_pg.sh` hotfix during connectivity incident without opening `CHG-*` ticket first. | Enforce PR-only config management (`A.8.32`), link retroactive change ticket `CHG-2024-089`, and verify `auditd` `pg_cfg` alert fired to SIEM. | Platform Admin / CISO | `2024-06-20` | **Closed (`2024-06-18`)** — Retroactive `CHG-2024-089` approved by CISO; `C10` re-verified. |

---

## 4. Sample 3 — BCP Recovery & CI Verification Snapshot

### 4.1 Backup & Recovery Targets (RTO / RPO) vs. Lab Verification
| Metric | Example objective | What the drill records |
| --- | --- | --- |
| Recovery time (RTO) | 30 minutes | The script checks that a restore completes. It does not time service recovery. |
| Recovery point (RPO) | 15 minutes | The drill uses a snapshot. It does not measure the age of the last recoverable transaction. |

The [drill](../05_ops_automation/backup_restore_drill.sh) restores a scratch database without ownership or grants, drops it and runs the SQL suite on the source. To assess the recovered environment, a separate exercise would need to check permissions on the restored copy and record recovery times.

### 4.2 Automated CI Control Evidence (`.github/workflows/securebank-ci.yml`)
| CI Job Name | Controls Covered | Checks in the workflow |
|---|---|---|
| `static-and-dryrun` | Hygiene, Shell/Python SDLC (`A.8.25`, `A.8.29`) | `05_ops_automation/run_ci_checks.sh`, `07_app_services/verify_integration.sh`, `shellcheck` across `04_host_hardening/`, `05_ops_automation/`, `06_grc_compliance/`, `07_app_services/`. |
| `live-db-runtime` | DB RBAC, RLS, Crypto, WORM, HMAC Chain, Backup Drill (`SB-01`–`SB-07`, `SB-12`) | `postgres:15` + `postgresql-client-15`: two-pass `03_database_core/00_deploy_all.sql` (`31/31` tests), `verify_tcp_roles.py` across all 5 `svc_*` roles, `backup_restore_drill.sh`, live `psycopg` smoke tests (`07_app_services/*.py`), and `audit_chain_runner.py` + `audit.fn_create_audit_checkpoint('ci-v1.1')`. |
| `live-ubuntu-hardening` | Linux Host, SSH, UFW, Fail2Ban, Auditd, PG Host Config (`SB-08`–`SB-11`) | `--privileged` `ubuntu:24.04` container running `01_users_and_sudo.sh`–`06_perms_cron_pg.sh`, `visudo -cf`, `sshd -t`, `fail2ban-client -t`, `augenrules --check`, `rsyslogd -N1`, and `07_audit_host_hardening.sh` (`C01`–`C10`). |
