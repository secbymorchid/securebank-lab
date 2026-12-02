# securebank-lab

[![Phase 2 — Architecture: Complete](https://img.shields.io/badge/Phase%202%20%E2%80%94%20Architecture-Complete-2ea44f?style=flat-square)](./02_architecture/README.md)
[![OS: Fedora 44](https://img.shields.io/badge/OS-Fedora%2044%20(SELinux%20Enforcing)-51A2DA?style=flat-square)](./02_architecture/deployment_network.png)
[![Database: PostgreSQL 15](https://img.shields.io/badge/PostgreSQL%2015-pgcrypto%20%2B%20RLS-336791?style=flat-square)](./02_architecture/c4_container.png)

Secure retail banking information system built from scratch: PowerDesigner CDM/PDM → Threat Modeling & C4/Deployment/SOC Architecture → PostgreSQL 15 RLS & `pgcrypto` → Fedora 44 Hardening → Bash Automation → Python SIEM & Detection → ISO 27001 / PCI-DSS / RGPD / Law 09-08 Governance.

---

## Project Phases

| Phase | Directory | Deliverable Scope | Status |
|---|---|---|---|
| **Phase 1** | [`01_data_modeling/`](./01_data_modeling/) | Conceptual & Physical Data Models (CDM/PDM), banking schema & data dictionary | **Complete** |
| **Phase 2** | [`02_architecture/README.md`](./02_architecture/README.md) | Level-1 DFD (`X1`–`X19`), STRIDE threat model, C4 Context & Container, Auth/Vault Sequence, Fedora 44 Network Segmentation, WORM Hash-Chained SOC Audit & IR Flow | **Complete** |
| **Phase 3** | [`03_secure_db/`](./03_secure_db/) | PostgreSQL 15 schema, `pgcrypto` column encryption, Row-Level Security (RLS) & audit triggers | Scaffolded |
| **Phase 4** | [`04_linux_hardening/`](./04_linux_hardening/) | Fedora 44 host hardening, SELinux enforcing policies, `firewalld` zoning & `auditd` rules | Scaffolded |
| **Phase 5** | [`05_bash_automation/`](./05_bash_automation/) | Backup verification, log shipper/integrity cron jobs & operational hardening scripts | Scaffolded |
| **Phase 6** | [`06_python_detection/`](./06_python_detection/) | Python SIEM correlation engine, hash-chain integrity verifier & SOC alerting | Scaffolded |
| **Phase 7** | [`07_governance/`](./07_governance/) | ISO 27001:2022, PCI-DSS v4.0, RGPD DPIA, Moroccan Law 09-08 & RACI mapping | Scaffolded |
| **Phase 8** | [`08_publication/`](./08_publication/) | ADRs, technical glossary & final engineering report | Scaffolded |

---

## Phase 2 Quick Links

- [Phase 2 Architecture Overview & Artifact Index](./02_architecture/README.md)
- [STRIDE Threat Model & `X1`–`X19` Flow Inventory](./02_architecture/threat_model_stride.md)
- [Data Flow Diagram (`dfd.png`)](./02_architecture/dfd.png) · [C4 System Context (`c4_context.png`)](./02_architecture/c4_context.png) · [C4 Container (`c4_container.png`)](./02_architecture/c4_container.png)
- [Auth, Session & `pgcrypto`/Vault Sequence (`sequence_auth_crypto.png`)](./02_architecture/sequence_auth_crypto.png) · [Fedora 44 Deployment & Network (`deployment_network.png`)](./02_architecture/deployment_network.png) · [SOC Telemetry & Audit IR Flow (`soc_audit_flow.png`)](./02_architecture/soc_audit_flow.png)
