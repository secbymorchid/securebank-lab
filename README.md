# securebank-lab

[![CI: SecureBank CI](https://github.com/secbymorchid/securebank-lab/actions/workflows/securebank-ci.yml/badge.svg)](https://github.com/secbymorchid/securebank-lab/actions/workflows/securebank-ci.yml)
[![Database: PostgreSQL 15](https://img.shields.io/badge/PostgreSQL%2015-RBAC%20%2B%20RLS%20%2B%20pgcrypto-336791?style=flat-square)](./03_secure_db/00_deploy_all.sql)
[![Host OS: Ubuntu 22.04 / 24.04 LTS](https://img.shields.io/badge/Ubuntu-22.04%20%2F%2024.04%20LTS-E95420?style=flat-square)](./04_linux_hardening/07_verify_hardening.sh)

Defense-in-depth retail banking security engineering lab covering data modeling, threat modeling, hardened PostgreSQL 15+ internals, Ubuntu Server 22.04/24.04 LTS host hardening, operational & CI automation, GRC governance, and least-privilege service integration — built with **zero hardcoded secrets**.

---

## Architecture & Repository Layout

| Phase | Directory / File | Scope & Key Deliverables |
|---|---|---|
| **Phase 1** | [`01_data_modeling/`](./01_data_modeling/) | Conceptual & Physical Data Models (CDM/PDM), naming conventions, data classification & dictionary |
| **Phase 2** | [`02_architecture/`](./02_architecture/README.md) | Level-1 DFD (`X1`–`X19`), architectural STRIDE model, C4 Context/Container, Auth/Vault & SOC IR diagrams |
| **Phase 3** | [`03_secure_db/`](./03_secure_db/) | `00_deploy_all.sql` + `01_schema.sql`–`08_security_tests.sql`: segmented schemas (`banking`, `iam`, `audit`), 1:1 least-privilege RBAC (`role_*` / `svc_*`), fail-closed `FORCE RLS` with regex-guarded `SET LOCAL` GUCs, WORM triggers (`42501`) + JSONB PII scrubbing across 12 tables, domain-separated AES-256 `pgcrypto` encryption & key rotation, `security_invoker`/`security_barrier` masked views, post-lock `chain_seq` HMAC-SHA256 hash chaining + `audit_checkpoint` anchoring, and `30`-test automated SQL suite |
| **Phase 4** | [`04_linux_hardening/`](./04_linux_hardening/) | `01_users_sudo.sh`–`07_verify_hardening.sh`: Ubuntu Server 22.04/24.04 role-separated accounts & `visudo`-gated sudoers, pubkey-only OpenSSH (`sb_ssh_users`), default-deny UFW + `sysctl`, Fail2Ban (`sshd` & `postgresql-auth`), `auditd` + disk-spooled TLS `rsyslog`, file permissions & `/etc/cron.allow`, PostgreSQL host config (`ssl=on`, `TLSv1.3`, `scram-sha-256`, `log_statement='ddl'`), and read-only compliance auditor |
| **Phase 5** | [`05_automation/`](./05_automation/) & [`.github/workflows/securebank-ci.yml`](./.github/workflows/securebank-ci.yml) | `orchestrate.sh` (`--stage db\|host\|all`), `verify_tcp_roles.py`, `audit_chain_runner.py`, `backup_restore_drill.sh` (`pg_dump -Fc` + scratch restore + `08_security_tests.sql`), `run_ci_checks.sh`, and v1.1 3-job GitHub Actions CI (`static-and-dryrun`, `live-db-runtime`, `live-ubuntu-hardening`) |
| **Phase 6** | [`06_compliance_grc/`](./06_compliance_grc/) | `01_compliance_matrix.md`, `02_stride_threat_model.md` (with Residual Risk Register), `03_incident_and_rotation_runbooks.md` (DEK/HMAC rotation, tamper IR, backup/credential containment), and `04_collect_evidence.sh` |
| **Phase 7** | [`07_service_integration/`](./07_service_integration/) | `vault_session_helper.py` (runtime `SB_BANKING_DEK` / `SB_IAM_DEK` / `SB_AUDIT_HMAC_KEY` validation & `set_config` preview), `banking_service.py`, `iam_soc_service.py`, and `verify_integration.sh` |
| **Phase 8** | [`README.md`](./README.md) & [`.gitignore`](./.gitignore) | Repository documentation, secret/runtime artifact exclusions, and pre-push verification |

---

## Regulatory & GRC Compliance Mapping

| Framework | Controls Covered | Primary Artifacts |
|---|---|---|
| **ISO/IEC 27001:2022** | `A.5.12`, `A.5.15`, `A.5.18`, `A.5.28`, `A.8.2`, `A.8.3`, `A.8.5`, `A.8.9`, `A.8.11`, `A.8.13`, `A.8.15`, `A.8.16`, `A.8.20`, `A.8.22`, `A.8.24`, `A.8.25`, `A.8.29`, Clauses `6`/`8`/`9`/`10` | `03_secure_db/*`, `04_linux_hardening/*`, `05_automation/*`, `06_compliance_grc/*`, `07_service_integration/*` |
| **PCI-DSS v4.0** | Reqs. `1.2`, `1.3`, `2.2`, `3.3.1`, `3.4`, `3.5`, `3.6`, `4.2`, `6.3`, `7.2`, `7.3`, `8.2`, `8.3`, `10.2`, `10.3`, `10.3.4`, `11`, `11.5`, `12.9`, `12.10` | `01_schema.sql`–`08_security_tests.sql`, `01_users_sudo.sh`–`07_verify_hardening.sh`, `backup_restore_drill.sh` |
| **RGPD (EU 2016/679)** | Art. `5(1)(c)`, `6(1)(c)`, `17`, `25`, `30`, `32`, `32(1)(d)`, `33` | `04_triggers_audit.sql`, `05_encryption.sql`, `06_views_masked.sql`, `08_security_tests.sql`, `06_compliance_grc/*` |
| **Moroccan Law 09-08** | Art. `3`, `5`, `10`, `23` (proportionality, CNDP processing governance, security & confidentiality) | `01_compliance_matrix.md`, `03_secure_db/*`, `04_linux_hardening/*`, `06_views_masked.sql` |

---

## Quick Start

### 1. Deploy & Verify PostgreSQL 15 Security Controls
```bash
psql -h localhost -U postgres -d securebank -v ON_ERROR_STOP=1 -f 03_secure_db/00_deploy_all.sql
```

### 2. Run Static, Syntax & Dry-Run CI Checks
```bash
bash 05_automation/run_ci_checks.sh
bash 07_service_integration/verify_integration.sh
bash 06_compliance_grc/04_collect_evidence.sh --dry-run
```

### 3. Dry-Run Full Stack Orchestration (Safe Without Root or Live DB)
```bash
bash 05_automation/orchestrate.sh --stage all --dry-run
```

---

## Verification Status (Local & v1.1 Live Runtime CI)

- **Verified Locally on PostgreSQL 15.20 & Git Bash:**
  - `03_secure_db/00_deploy_all.sql` executed twice back-to-back on local PostgreSQL 15.20 (`EXIT_CODE 0/0`), passing **30/30** assertions (`T01`–`T30`) in `08_security_tests.sql` inside `BEGIN; ... ROLLBACK;` with `0` leftover rows across all checked tables.
  - LF line endings (`CR_BYTES=0`), `bash -n`, `python -m py_compile`, `--help`, and `--dry-run` verified locally across `04_linux_hardening/`, `05_automation/`, `06_compliance_grc/04_collect_evidence.sh`, and `07_service_integration/`.
- **v1.1 Live Runtime GitHub Actions CI (`.github/workflows/securebank-ci.yml`):**
  - `static-and-dryrun`: executes `05_automation/run_ci_checks.sh`, `07_service_integration/verify_integration.sh`, and `shellcheck` across all Phase 4–7 shell scripts.
  - `live-db-runtime`: provisions ephemeral `postgres:15` + `psycopg[binary]` + `postgresql-client-15` to run two-pass `00_deploy_all.sql` (`30/30` tests), live `verify_tcp_roles.py` SCRAM checks across all 5 service roles (`SB_PW_SVC_*`), live `backup_restore_drill.sh` (`pg_dump -Fc`, `pg_restore --list`, scratch restore, and `08_security_tests.sql`), live `psycopg` smoke queries for `vault_session_helper.py`, `banking_service.py`, and `iam_soc_service.py`, and live `audit_chain_runner.py` verification + checkpoint anchoring (`ci-v1.1`) using ephemeral CI secrets.
  - `live-ubuntu-hardening`: executes `04_linux_hardening/01_users_sudo.sh` through `07_verify_hardening.sh` inside a disposable `--privileged` `ubuntu:24.04` container with clean non-systemd container fallbacks, validating `visudo -cf`, `sshd -t`, `fail2ban-client -t`, `augenrules --check`, `rsyslogd -N1`, PostgreSQL host config, and `07_verify_hardening.sh` (`C01`–`C10`, closing Residual Risk `RR-01`).

---

## Phase 1–2 Architecture Quick Links

- [Phase 2 Architecture Overview & Artifact Index](./02_architecture/README.md)
- [Phase 2 Architectural STRIDE Threat Model & `X1`–`X19` Flow Inventory](./02_architecture/threat_model_stride.md)
- [Data Flow Diagram (`dfd.png`)](./02_architecture/dfd.png) · [C4 System Context (`c4_context.png`)](./02_architecture/c4_context.png) · [C4 Container (`c4_container.png`)](./02_architecture/c4_container.png)
- [Auth, Session & `pgcrypto`/Vault Sequence (`sequence_auth_crypto.png`)](./02_architecture/sequence_auth_crypto.png) · [Deployment & Network (`deployment_network.png`)](./02_architecture/deployment_network.png) · [SOC Telemetry & Audit IR Flow (`soc_audit_flow.png`)](./02_architecture/soc_audit_flow.png)
