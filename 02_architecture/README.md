# Phase 2: SecureBank Architecture & Trust Boundaries

## Overview & Phase 2 Scope

This directory contains the **Phase 2 security architecture and threat-modeling deliverables** for **SecureBank Lab**, a defense-in-depth retail banking reference platform deployed on **Ubuntu 22.04 / 24.04 LTS** with **UFW (`default deny incoming/outgoing`)**, **`sysctl` kernel hardening**, **TLS 1.3 / mTLS** transport security, **PostgreSQL 15 (`pgcrypto` + Row-Level Security)**, **HashiCorp Vault / KMS**, and an **immutable WORM hash-chained audit ledger + SIEM pipeline**. *(Note: DMZ/WAF, VPN, FastAPI, Vault, and SIEM are Phase 2 design components; the implemented runnable stack in `03_database_core/`, `04_host_hardening/`, and `07_app_services/` covers PostgreSQL 15, Ubuntu host hardening, and Python DB integration helpers.)*

**In-Scope User Roles:**
- **Retail Clients:** Access via browser (`React 18 SPA`) over untrusted public networks (`HTTPS / TLS 1.3`).
- **Branch Employees:** Access via corporate network (`IPSec / WireGuard VPN`) and internal `HTTPS / mTLS`.
- **SOC Analysts:** Dedicated monitoring via `HTTPS + MFA` with strictly read-only access to the immutable WORM audit ledger (cannot alter or delete logs), while triggering containment actions through RBAC-gated SOAR / IR playbooks.

**Explicit Scope Exclusions:** Core banking mainframe/COBOL bridges, external card networks (Visa/Mastercard/payment processors), physical branch infrastructure, and native mobile application codebases (mobile access is modeled strictly as a browser SPA client).

---

## Master Artifact Index

| Artifact | Scope | Key Security Controls | GRC Mapping |
|---|---|---|---|
| [`dfd.png`](./dfd.png) | Level-1 Data Flow Diagram (`X1`–`X19`) across 7 trust boundaries | Perimeter WAF/LB, VPN termination, API/IAM separation, no direct client-to-DB/Vault paths, centralized `Syslog/JSON over TLS` | ISO 27001:2022 (`A.8.20`, `A.8.22`, `A.8.24`); PCI-DSS v4.0 (`Req. 1.2`, `1.3`, `4.2`); RGPD Art. 32 / Law 09-08 Art. 23 |
| [`threat_model_stride.md`](./threat_model_stride.md) | Trust-boundary legend, Mermaid DFD source, and `X1`–`X19` flow inventory | Protocol/port pinning (`TLS 1.3/443`, `mTLS 8200`, `SQL/TLS 5432`), explicit boundary crossings for all 19 data flows | ISO 27001:2022 (`A.5.7`, `A.8.20`); PCI-DSS v4.0 (`Req. 1.2.5`, `6.3`); RGPD Art. 32, 35 / Law 09-08 Art. 23 |
| [`c4_context.png`](./c4_context.png) | Level-1 C4 System Context & scope exclusions | Strict external actor isolation (`Retail Client`, `Branch Employee`, `SOC Analyst`), encrypted ingress (`TLS 1.3`, `VPN + mTLS`, `HTTPS + MFA`) | ISO 27001:2022 (`A.5.15`, `A.8.22`); PCI-DSS v4.0 (`Req. 1.1`, `8.4`); RGPD Art. 25, 32 / Law 09-08 Art. 23 |
| [`c4_container.png`](./c4_container.png) | Level-2 C4 Container Architecture (8 containers inside system boundary) | Stateless `React 18 SPA`, edge WAF/LB & VPN Gateway, `FastAPI` + `IAM` microservice split, `PostgreSQL 15 (pgcrypto + RLS)`, `Vault/KMS (mTLS 8200)`, append-only `SIEM` | ISO 27001:2022 (`A.8.22`, `A.8.24`, `A.8.25`); PCI-DSS v4.0 (`Req. 1.3`, `3.5`, `7.2`); RGPD Art. 25, 32 / Law 09-08 Art. 23 |
| [`sequence_auth_crypto.png`](./sequence_auth_crypto.png) | UML 2.5 auth, MFA, session, and `Vault` / `pgcrypto` runtime sequence | Login + MFA `alt` branch (`HTTP 401/423` lockout vs. short-lived JWT + RBAC), ephemeral DEK fetch (`mTLS 8200`), parameterized SQL + RLS (`TLS 5432`), masked API output | ISO 27001:2022 (`A.8.2`, `A.8.5`, `A.8.24`); PCI-DSS v4.0 (`Req. 3.5`, `3.6`, `8.3`, `8.4`); RGPD Art. 32 / Law 09-08 Art. 23 |
| [`04_host_hardening/03_ufw_netfilter.sh`](../04_host_hardening/03_ufw_netfilter.sh) | Ubuntu 22.04/24.04 host deployment & UFW / `sysctl` network segmentation (Section 5 Mermaid diagram below) | UFW `default deny incoming` & `default deny outgoing` (`BASTION_CIDR`, `APP_SUBNET_CIDR`, `VAULT_CIDR`, `SIEM_CIDR`), `sysctl` hardening, zero External/DMZ routes to DB or Vault | ISO 27001:2022 (`A.8.20`, `A.8.21`, `A.8.22`); PCI-DSS v4.0 (`Req. 1.3`, `1.4`, `2.2`); RGPD Art. 32 / Law 09-08 Art. 23 |
| [`soc_audit_flow.png`](./soc_audit_flow.png) | 4-stage SOC telemetry, SHA-256 hash-chained WORM ledger & IR workflow | PII-masked `Syslog/JSON over TLS (6514)` (`UTC NTP`), WORM store (`NO UPDATE, NO DELETE`, `12 mo (3 mo hot)`), `SHA-256` hash-chain verifier (`P1 Tamper Alert`), SOC IR containment loops | ISO 27001:2022 (`A.5.24`–`A.5.28`, `A.8.15`, `A.8.16`); PCI-DSS v4.0 (`Req. 10.2`, `10.3`, `10.5.1`, `10.6`); RGPD Art. 33 (72h) / Law 09-08 Art. 23 |

---

## Embedded Architecture Diagrams

### 1. Data Flow Diagram (`dfd.png`)

![SecureBank Lab - Data Flow Diagram (DFD)](./dfd.png)

Maps 19 numbered flows (`X1`–`X19`) across 7 dashed trust boundaries separating untrusted public internet and corporate ingress from DMZ (`WAF`, `Load Balancer`, `VPN Gateway`), internal application (`FastAPI`, `IAM`), private data (`PostgreSQL 15`), isolated secrets (`HashiCorp Vault / KMS`), and SOC monitoring (`SIEM`). Enforces `HTTPS (TLS 1.3 / 443)`, internal `HTTPS / mTLS`, `SQL over TLS (5432)`, `mTLS (8200)`, and `Syslog/JSON over TLS` log forwarding (`X14`–`X18`) to an append-only audit store queried by SOC analysts via `HTTPS + MFA` (`X19`).

### 2. System Context Diagram — C4 Level 1 (`c4_context.png`)

![SecureBank Lab - System Context Diagram (C4)](./c4_context.png)

Defines the top-level `SecureBank Retail Banking System` boundary and its three `[Person]` actors: `Retail Client` (`React 18 SPA` via `HTTPS / TLS 1.3`), `Branch Employee` (corporate operations/KYC via `VPN + HTTPS / mTLS`), and `SOC Analyst` (`HTTPS + MFA` for alert investigation and log queries). Explicitly fences off excluded integrations (core banking COBOL/mainframe bridges, card processor networks, branch physical hardware, and native mobile code).

### 3. Container Diagram — C4 Level 2 (`c4_container.png`)

![SecureBank Lab - Container Diagram (C4)](./c4_container.png)

Decomposes the platform into 8 logical containers (`Web SPA`, `WAF / Reverse Proxy & LB`, `VPN Gateway`, `API Service`, `IAM Service`, `PostgreSQL 15`, `HashiCorp Vault / KMS`, and `SIEM / Audit Store`) with protocol-labeled links (`TLS 1.3`, `HTTPS / mTLS`, `SQL over TLS 5432`, `mTLS 8200`, `Syslog/JSON over TLS`). Guarantees that neither the browser SPA nor edge DMZ containers hold credentials or communicate directly with `PostgreSQL 15` or `HashiCorp Vault / KMS`.

### 4. Authentication, Session & Crypto Sequence (`sequence_auth_crypto.png`)

![SecureBank Lab - Auth, Session & pgcrypto/Vault Key-Fetch Sequence](./sequence_auth_crypto.png)

Illustrates UML 2.5 interaction flows across 7 lifelines for login/MFA (`Flow 1`) and protected data access (`Flow 2`), including an `alt` branch separating `[Valid MFA]` short-lived JWT + RBAC issuance from `[Invalid MFA / Lockout]` HTTP `401`/`423` rejection and lockout alerting. Protected API calls verify JWT claims via `IAM`, retrieve an ephemeral `pgcrypto` DEK from `Vault` over `mTLS (8200)`, run parameterized `SQL over TLS (5432)` under PostgreSQL RLS policies, and emit audit records before returning masked payloads.

### 5. Deployment & Network Segmentation — Ubuntu 22.04 / 24.04 LTS

```mermaid
flowchart LR
    subgraph EXT["External & Bastion"]
        RC["Retail Client (Browser)"]
        BE["Branch Staff (VPN)"]
        OPS["Admin / DBA / SOC (BASTION_CIDR)"]
    end

    subgraph DMZ["DMZ / Edge (Design Only)"]
        WAF["WAF / Reverse Proxy (443)"]
        VPN["VPN Gateway"]
    end

    subgraph APP["App Subnet (APP_SUBNET_CIDR - Design Only)"]
        API["FastAPI Service"]
        IAM["IAM Service"]
    end

    subgraph DBHOST["Ubuntu 22.04 / 24.04 DB Host (UFW Default-Deny)"]
        PG["PostgreSQL 15 (TLS 1.3 / 5432, SCRAM-SHA-256)"]
        HOST["SSH Pubkey + NOEXEC Sudo + Fail2Ban + auditd"]
    end

    subgraph SEC["Secrets & Monitoring (Design Only)"]
        VAULT["HashiCorp Vault (VAULT_CIDR:8200)"]
        SIEM["SIEM Sink (SIEM_CIDR:6514)"]
    end

    RC -->|"TLS 1.3 (443)"| WAF
    BE -->|"VPN"| VPN
    WAF -->|"HTTPS / mTLS"| API
    VPN -->|"HTTPS / mTLS"| API
    OPS -->|"SSH Pubkey (22)"| HOST
    API -->|"SQL/TLS (5432)"| PG
    IAM -->|"SQL/TLS (5432)"| PG
    API -->|"mTLS (8200)"| VAULT
    IAM -->|"mTLS (8200)"| VAULT
    PG -->|"UFW Allow Out: 8200"| VAULT
    HOST -->|"rsyslog TLS (6514)"| SIEM
```

Models host-level segmentation matching [`04_host_hardening/03_ufw_netfilter.sh`](../04_host_hardening/03_ufw_netfilter.sh) on **Ubuntu 22.04 / 24.04 LTS** with **UFW (`default deny incoming` and `default deny outgoing`)**, kernel `sysctl` hardening, **Fail2Ban**, and **`auditd` + TLS `rsyslog`**. Only `APP_SUBNET_CIDR` reaches PostgreSQL (`5432`), SSH is restricted to `BASTION_CIDR` (`AllowGroups sb_ssh_users`), and outbound traffic from the DB host is limited to `VAULT_CIDR` (`8200`), `SIEM_CIDR` (`6514`), DNS, and NTP.

### 6. SOC Telemetry, Hash-Chained Audit & IR Flow (`soc_audit_flow.png`)

![SecureBank Lab - SOC Telemetry, Hash-Chained Audit & IR Flow](./soc_audit_flow.png)

Details the 4-stage telemetry-to-containment loop: WAF/VPN, API/IAM, PostgreSQL/Vault audit device, and Ubuntu host logs (`auditd`, `auth.log`, UFW/Fail2Ban) ship `UTC NTP`-synced, PII-masked `Syslog/JSON over TLS (6514)` events into dual sinks — an `Append-Only Audit Store` (`WORM / NO UPDATE, NO DELETE`, `12 mo (3 mo hot)` retention per `PCI-DSS 10.5.1`) protected by `H(n) = SHA256(H(n-1) || timestamp || actor || payload)` and a scheduled `Integrity Verifier` (`P1 Tamper Alert` on mismatch), alongside the `SIEM Correlation Engine`. Read-only `SOC Analyst` (`HTTPS + MFA`) triage drives three containment return loops (IAM JWT revocation/lockout, WAF/UFW IP blocking, Vault lease/DEK rotation) and hash-verified forensic exports from the WORM ledger to `RGPD 72h`, `ISO 27001 A.5.24–A.5.28`, and `PCI-DSS Req. 10` compliance archives.

---

## Architecture-to-Implementation Hardening Backlog (Phases 3–5)

1. **Keyed HMAC / Vault Transit External Anchor:** Anchor the audit store hash chain using a keyed HMAC or `HashiCorp Vault` Transit external root digest so a host-level compromise of the WORM node cannot silently recompute and replay the entire chain.
2. **Pseudonymized `actor_id` UUIDs in WORM Ledger:** Store non-identifying `actor_id` UUIDs inside append-only audit logs and isolate identity-mapping tables separately to reconcile RGPD Art. 17 right-to-erasure requests with legal Art. 6(1)(c) audit retention mandates.
3. **Encrypted MFA Secret Storage & Runtime Handling:** Encrypt TOTP/MFA seeds at rest via `Vault` / `pgcrypto` envelope keys and restrict in-memory lifetimes, eliminating plaintext MFA secrets in `PostgreSQL 15` or application memory.
4. **Disk-Backed Log Shipper Spooling, HA & Source-Side PII Masking:** Enforce local disk-backed spooling and high-availability failover on the `Log Shipper / Normalizer`, coupled with strict source-side PII/IBAN/PAN masking prior to `Syslog/JSON over TLS (6514)` transmission.
