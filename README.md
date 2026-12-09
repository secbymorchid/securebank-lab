# securebank-lab

[![CI: SecureBank CI](https://github.com/secbymorchid/securebank-lab/actions/workflows/securebank-ci.yml/badge.svg)](https://github.com/secbymorchid/securebank-lab/actions/workflows/securebank-ci.yml)
[![Database: PostgreSQL 15](https://img.shields.io/badge/PostgreSQL%2015-RBAC%20%2B%20RLS%20%2B%20pgcrypto-336791?style=flat-square)](./03_database_core/00_deploy_all.sql)
[![Host OS: Ubuntu 22.04 / 24.04 LTS](https://img.shields.io/badge/Ubuntu-22.04%20%2F%2024.04%20LTS-E95420?style=flat-square)](./04_host_hardening/07_audit_host_hardening.sh)

I'm **Moad Morchid**, a 3rd-year MGSI (*Management et Gouvernance des Systèmes d'Information*) engineering student at ENSAO. After earning my **ISO/IEC 27001:2022 Associate** certification and spending time on offensive CTFs, I noticed how often security projects split into two disconnected worlds: compliance spreadsheets with no real enforcement, or hardened configs with zero governance context. I built **SecureBank Lab** to bridge both.

The core idea behind this lab is **Zero-Trust** paired with practical **Defense-in-Depth**: never trusting the network perimeter or the application layer blindly—instead verifying role boundaries, branch/client context, and cryptographic integrity inside the database and host OS on every single request, with **zero hardcoded secrets**.

---

## Defense-in-Depth & Zero-Trust Stack

1. **Host & Network Perimeter (`04_host_hardening/`):** Role-separated Linux accounts (`sb_admin`, `sb_dba`, `sb_soc`), `NOEXEC` sudoers (`visudo -cf` gated), pubkey-only OpenSSH (`sb_ssh_users`), default-deny UFW inbound/outbound + `sysctl` network hardening, Fail2Ban (`sshd` & `postgresql-auth`), `auditd` watches + disk-spooled TLS `rsyslog`, and strict `0600`/`0644` permissions + `/etc/cron.allow`.
2. **PostgreSQL Transport & Auth (`06_perms_cron_pg.sh`):** Mandatory `ssl = on` (`TLSv1.3`), `scram-sha-256` via `hostssl` in `pg_hba.conf`, and `log_statement = 'ddl'` so transaction-scoped `SET LOCAL` DEK/HMAC assignments never touch `/var/log/postgresql`.
3. **Least-Privilege RBAC (`02_roles_rbac.sql`):** `REVOKE ALL` from `PUBLIC`, schema segmentation (`banking`, `iam`, `audit`; zero app tables in `public`), and 5 `NOLOGIN` group roles bound 1:1 to 5 `LOGIN` service roles (`svc_api`, `svc_iam`, `svc_branch`, `svc_soc`, `svc_audit`) with tight connection limits and pinned `search_path`.
4. **Fail-Closed Row-Level Security (`03_rls_isolation.sql`):** `ENABLE` + `FORCE ROW LEVEL SECURITY` on 10 tables, reading `SET LOCAL` session GUCs (`app.current_client_id`, `app.current_agency_id`, `app.current_user_id`, `app.current_actor_id`, `app.auth_lookup`) through regex-guarded casts that return `0` rows on unset or malformed inputs.
5. **`security_invoker` Masked Views (`06_masked_views.sql`):** Branch and SOC views (`WITH (security_invoker = true, security_barrier = true)`) evaluate caller privileges and RLS directly, masking emails, phones, account numbers, and PANs (`****-****-****-0366`) while revoking raw `enc_*` columns from branch staff.
6. **Domain-Separated `pgcrypto` Vault (`05_pgcrypto_vault.sql`):** AES-256 (`compress-algo=0`, `s2k-digest-algo=sha256`) with separate DEKs for `banking.*` (`app.banking_dek`) and `iam.app_user.enc_mfa_secret` (`app.iam_dek`), cross-domain `EXECUTE` isolation, and atomic key rotation helpers (`fn_reencrypt_*`).
7. **WORM + HMAC-SHA256 Audit Ledger (`04_worm_audit_triggers.sql`, `07_hmac_audit_chain.sql`):** Append-only `audit.audit_log` & `audit.audit_checkpoint` (`42501` WORM triggers on `UPDATE`/`DELETE`/`TRUNCATE`), JSONB PII scrubbing across 12 tables, `pg_advisory_xact_lock` serialized `chain_seq` + keyed HMAC-SHA256 chaining, and external checkpoint anchoring.

---

## Repository Layout

| Area | Directory / File | What Lives Here |
|---|---|---|
| **Data Modeling** | [`01_data_modeling/`](./01_data_modeling/) | PowerDesigner CDM (`SecureBank_CDM.cdm`), MCD diagram, naming conventions, data classification, and 15-entity dictionary |
| **Architecture** | [`02_architecture/`](./02_architecture/README.md) | Level-1 DFD (`X1`–`X19`), design-stage STRIDE model, C4 Context/Container, auth/crypto sequence, Ubuntu/UFW network segmentation & SOC IR diagrams |
| **Database Core** | [`03_database_core/`](./03_database_core/) | `00_deploy_all.sql` runner + `01_core_tables.sql` through `08_security_test_suite.sql` (`31` automated assertions) |
| **Host Hardening** | [`04_host_hardening/`](./04_host_hardening/) | `01_users_and_sudo.sh` through `07_audit_host_hardening.sh` (`C01`–`C10` read-only compliance auditor) |
| **Ops & CI Automation** | [`05_ops_automation/`](./05_ops_automation/) | `orchestrate.sh`, `verify_tcp_roles.py`, `audit_chain_runner.py`, `backup_restore_drill.sh`, `run_ci_checks.sh` |
| **GRC & Threat Analysis** | [`06_grc_compliance/`](./06_grc_compliance/) | `control_mapping_notes.md`, `stride_threat_analysis.md`, `ir_and_key_rotation_runbook.md`, `collect_audit_evidence.sh` |
| **App Services** | [`07_app_services/`](./07_app_services/) | `vault_session_helper.py`, `banking_service.py`, `iam_soc_service.py`, `dsar_privacy_ops.py`, `verify_integration.sh` |
| **Engineering Scratchpad** | [`scratchpad/`](./scratchpad/) | Real debugging notes: RLS policy iterations, concurrent `chain_seq` race trace, and CI `pg_dump` v17 vs PG 15 fix |
| **CI Pipeline** | [`.github/workflows/securebank-ci.yml`](./.github/workflows/securebank-ci.yml) | 3-job CI workflow (`static-and-dryrun`, `live-db-runtime`, `live-ubuntu-hardening`) |

---

## Struggles & Lessons Learned

Building this end-to-end surfaced several subtle bugs that only show up when you test controls against live PostgreSQL and container runtimes:

1. **The HMAC-SHA256 hash chain breaking under concurrent inserts:**  
   During multi-session testing, overlapping audited `INSERT`s from `svc_api` and `svc_iam` read the same `MAX(chain_seq)` and tip `enc_log_hash` under `READ COMMITTED`, which took ~2 days of debugging before isolating the race condition on `chain_seq`. Adding `UNIQUE` constraints on `chain_seq` / `previous_hash` turned silent chain forks into explicit `23505` errors, and adding `pg_advisory_xact_lock(772819401234567890)` in `audit.fn_chain_audit_log()` serialized tip computation cleanly without blocking SOC reads (notes in [`scratchpad/hmac_chain_race_notes.txt`](./scratchpad/hmac_chain_race_notes.txt)).

2. **`security_invoker` views vs. silent RLS bypasses:**  
   In PostgreSQL, standard views run as the view owner by default (`security_invoker = false`). When `postgres` owned `v_branch_*_masked`, querying the views as `svc_branch` silently bypassed `FORCE ROW LEVEL SECURITY` on the underlying tables. Explicitly creating branch and SOC views `WITH (security_invoker = true, security_barrier = true)` forced PostgreSQL 15+ to enforce base-table RLS and column grants as the caller—while intentionally keeping `audit.v_soc_iam_security_posture` owner-projected with `security_barrier = true` so `svc_soc` never needs `USAGE` on `iam`.

3. **WORM trigger over-blocking & CI `pg_dump` version drift:**  
   An early draft of the mutation guard blocked valid operational updates before I scoped the WORM trigger (`audit.fn_prevent_audit_mutation()`) strictly to `audit.audit_log` and `audit.audit_checkpoint`. Separately, when wiring `backup_restore_drill.sh` into GitHub Actions, `ubuntu-latest`'s newer `pg_dump` emitted `SET transaction_timeout = 0;`, which broke `pg_restore` against the `postgres:15` container—resolved by pinning `postgresql-client-15` in [`securebank-ci.yml`](./.github/workflows/securebank-ci.yml) (see [`scratchpad/pg15_ci_restore_notes.txt`](./scratchpad/pg15_ci_restore_notes.txt)).

---

## Quick Start

### 1. Deploy & Verify PostgreSQL 15 Security Controls
```bash
psql -h localhost -U postgres -d securebank -v ON_ERROR_STOP=1 -f 03_database_core/00_deploy_all.sql
```

### 2. Run Static, Syntax & Dry-Run Checks
```bash
bash 05_ops_automation/run_ci_checks.sh
bash 07_app_services/verify_integration.sh
bash 06_grc_compliance/collect_audit_evidence.sh --dry-run
```

### 3. Dry-Run Full Stack Orchestration (Safe Without Root or Live DB)
```bash
bash 05_ops_automation/orchestrate.sh --stage all --dry-run
```

---

## Verification Scope & CI Coverage

- **Local Verification:**
  - LF line endings (`CR_BYTES=0`), `bash -n` across `04_host_hardening/`, `05_ops_automation/`, `06_grc_compliance/`, and `07_app_services/`, `python3 -m py_compile` across all Python tools, plus `--help` / `--dry-run` smoke checks via `run_ci_checks.sh` and `verify_integration.sh`.
- **GitHub Actions CI (`.github/workflows/securebank-ci.yml`):**
  - `static-and-dryrun`: runs `05_ops_automation/run_ci_checks.sh`, `07_app_services/verify_integration.sh`, and `shellcheck` across all shell scripts.
  - `live-db-runtime`: spins up `postgres:15` + `postgresql-client-15` + `psycopg[binary]` to run two-pass `03_database_core/00_deploy_all.sql` (`31/31` assertions `T01`–`T31` inside `BEGIN; ... ROLLBACK;`), `verify_tcp_roles.py` SCRAM checks across all 5 `svc_*` roles, `backup_restore_drill.sh` (`pg_dump -Fc` + scratch restore + `08_security_test_suite.sql`), live `psycopg` smoke queries for `07_app_services/*.py`, and `audit_chain_runner.py` verification + checkpoint anchoring.
  - `live-ubuntu-hardening`: runs `04_host_hardening/01_users_and_sudo.sh` through `07_audit_host_hardening.sh` inside a `--privileged` `ubuntu:24.04` container, validating `visudo -cf`, `sshd -t`, `fail2ban-client -t`, `augenrules --check`, `rsyslogd -N1`, PostgreSQL host config, and `C01`–`C10`.

---

## Limitations

- **A compromised app can bypass RLS:** Because `svc_api`, `svc_iam`, and `svc_branch` supply `app.current_client_id`, `app.current_agency_id`, and `app.audit_hmac_key` via `SET LOCAL`, an attacker with RCE in the application tier can set arbitrary GUC values for their own role and read/write any row that role is permitted to access, or forge HMACs on newly inserted audit rows.
- **Superusers can bypass everything:** The PostgreSQL `postgres` superuser (and OS `root`) bypasses `FORCE ROW LEVEL SECURITY`, can disable WORM triggers (`ALTER TABLE ... DISABLE TRIGGER`), and can read active `SET LOCAL` DEKs out of backend memory.
- **Deleting the latest audit rows can go unnoticed:** `audit.fn_verify_audit_chain()` checks prefix continuity up to the rows currently present; if a superuser disables triggers and deletes trailing rows written *after* the most recent `audit.audit_checkpoint`, the shortened chain still verifies cleanly until compared against an external checkpoint.
- **Vault, FastAPI, WAF, and SIEM are design only:** Those components appear in the `02_architecture/` diagrams and `07_app_services/` Python DB helpers/runbooks, but no live FastAPI server, WAF/reverse proxy, HashiCorp Vault server, or SIEM stack is deployed in this repository.

---

## Architecture & Governance Links

- [Phase 2 Architecture Overview & Diagram Index](./02_architecture/README.md)
- [Design-Stage STRIDE Model & `X1`–`X19` Flows](./02_architecture/threat_model_stride.md)
- [Post-Implementation STRIDE Analysis & Risk Register](./06_grc_compliance/stride_threat_analysis.md)
- [GRC Control Mapping Notes (ISO 27001 / PCI-DSS / GDPR / Law 09-08)](./06_grc_compliance/control_mapping_notes.md)
- [Key Rotation & Incident Response Runbooks](./06_grc_compliance/ir_and_key_rotation_runbook.md)

---

## GRC, ITGC & Audit Readiness

| Artifact | Audit / Governance Scope | Key Contents |
|---|---|---|
| [`iso27001_soa_and_itgc_raci.md`](./06_grc_compliance/iso27001_soa_and_itgc_raci.md) | **ISO/IEC 27001:2022 SoA, ITGC & RACI** | Included/Excluded Annex A controls (`A.5`–`A.8`), Change/Access/Key-Custody Segregation of Duties gates, break-glass review, and RACI matrix |
| [`risk_register_iso27005.md`](./06_grc_compliance/risk_register_iso27005.md) | **ISO/IEC 27005 Risk Register & Reality Check** | Inherent vs. residual banking risk scoring (`RSK-01`–`RSK-09`) plus candid production gap notes (PCI-DSS CDE tokenization boundary & FIPS 140-3 HSM/KMS) |
| [`ropa_law0908_gdpr.md`](./06_grc_compliance/ropa_law0908_gdpr.md) | **Moroccan Law n° 09-08 & GDPR ROPA** | Technically aligned (Security-by-Design) with Law 09-08 Art. 23 & 24, with documented mappings for Art. 3, 4–5, 7–9, 12 (`Autorisation Préalable` for CIN/interconnection under Art. 12-1(e)–(f)), and 43–44 (cross-border transfers), plus BAM alignment & `T+0`–`T+72h` breach workflow |
| [`sample_audit_evidence_pack.md`](./06_grc_compliance/sample_audit_evidence_pack.md) | **IT Audit Evidence Pack (ToD vs. ToE)** | Simulated Quarterly UAR (`agent_casa_01` / `advisor_rabat_02`), Exception Remediation Tracker, and BCP RTO/RPO vs. live 3-job CI evidence |
