# SecureBank: STRIDE Threat Model

> **Phase Scope:** This document captures the **Phase 2 design-stage architectural STRIDE model** (DFD & `X1`–`X19` flows). For the **Phase 6 post-implementation STRIDE threat table, implemented control verification, and Residual Risk Register**, see [06_compliance_grc/02_stride_threat_model.md](../06_compliance_grc/02_stride_threat_model.md).

## 1. DFD Legend & Scope
- **Process:** Rounded rectangle `(...)` (handles logic / routing)
- **Data Store:** Cylinder `[(...)]` (stores data / secrets / logs)
- **External Entity:** Square `[...]` (users / external actors)
- **Trust Boundary:** Dashed subgraph (`stroke-dasharray: 5 5`, where trust levels change)
- **Data Flow:** Arrow (data in transit)

## 2. Data Flow Diagram (DFD)
```mermaid
flowchart TD
    %% External Entities (3)
    Customer[Customer - Browser / React 18 SPA]
    Employee[Branch Employee]
    Analyst[SOC Analyst]

    %% Trust Boundaries (7)
    subgraph Internet [Untrusted: Public Internet]
        Customer
    end

    subgraph CorpNet [Corporate Network]
        Employee
    end

    subgraph DMZ [Edge: DMZ]
        WAF(WAF / Reverse Proxy)
        VPN(VPN Gateway)
        LB(Load Balancer)
    end

    subgraph AppZone [Internal: Application Subnet]
        API(API Service - FastAPI)
        IAM(IAM Service - JWT / MFA)
    end

    subgraph DataZone [Internal: Private Data Subnet]
        DB[(PostgreSQL 15 - pgcrypto + RLS)]
    end

    subgraph SecretsZone [Internal: Secrets / KMS Zone]
        Vault[(HashiCorp Vault / KMS)]
    end

    subgraph SOC [SOC: Secure Terminal Zone]
        SIEM[(SIEM - Append-Only Audit Store)]
        Analyst
    end

    %% Data Flows (X1-X19)
    Customer -->|X1: HTTPS TLS 1.3/443 - Login, Balances, Transfers| WAF
    Employee -->|X2: IPSec/WireGuard VPN - Corporate Session| VPN
    VPN -->|X3: HTTPS/mTLS - Authenticated Staff Requests| LB
    WAF -->|X4: HTTPS/mTLS - Sanitized Client Requests| LB
    LB -->|X5: HTTPS/mTLS - Routed API Requests| API

    API -->|X6: HTTPS/mTLS - Auth & Permission Check| IAM
    IAM -->|X7: HTTPS/mTLS - Short-lived JWT & RBAC Claims| API

    API -->|X8: SQL over TLS 5432 - Parameterized Queries| DB
    DB -->|X9: SQL over TLS 5432 - Encrypted / Masked Result Set| API
    IAM <-->|X10: SQL over TLS 5432 - Password Hash, MFA & Session Check| DB

    API <-->|X11: mTLS 8200 - App Secrets Fetch| Vault
    IAM <-->|X12: mTLS 8200 - JWT Signing Key Fetch| Vault
    DB <-->|X13: mTLS 8200 - pgcrypto DEK Fetch| Vault

    WAF -->|X14: Syslog/JSON over TLS - WAF & Traffic Logs| SIEM
    VPN -->|X15: Syslog/JSON over TLS - VPN Auth Logs| SIEM
    API -->|X16: Syslog/JSON over TLS - App & Transaction Telemetry| SIEM
    IAM -->|X17: Syslog/JSON over TLS - Login, MFA & Lockout Logs| SIEM
    DB -->|X18: Syslog/JSON over TLS - PG Audit & Hash-Chain Logs| SIEM
    SIEM -->|X19: HTTPS + MFA - Security Alerts & Investigation| Analyst

    %% Trust Boundary Dashed Styles
    style Internet stroke-dasharray: 5 5
    style CorpNet stroke-dasharray: 5 5
    style DMZ stroke-dasharray: 5 5
    style AppZone stroke-dasharray: 5 5
    style DataZone stroke-dasharray: 5 5
    style SecretsZone stroke-dasharray: 5 5
    style SOC stroke-dasharray: 5 5
```

[![SecureBank DFD](./dfd.png)](./dfd.png)
*(Click image for full-resolution view)*

## 3. Data Flow Inventory (X1–X19)

| Flow ID | Source | Destination | Trust Boundary Crossing | Protocol / Port | Data & Purpose |
|---|---|---|---|---|---|
| `X1` | `Customer` | `WAF` | Public Internet → DMZ | `HTTPS` (`TLS 1.3 / 443`) | Login, Balances, Transfers |
| `X2` | `Employee` | `VPN` | Corporate Network → DMZ | `IPSec / WireGuard VPN` | Corporate Session |
| `X3` | `VPN` | `LB` | Inside DMZ | `HTTPS / mTLS` | Authenticated Staff Requests |
| `X4` | `WAF` | `LB` | Inside DMZ | `HTTPS / mTLS` | Sanitized Client Requests |
| `X5` | `LB` | `API` | DMZ → Application Subnet | `HTTPS / mTLS` | Routed API Requests |
| `X6` | `API` | `IAM` | Inside Application Subnet | `HTTPS / mTLS` | Auth & Permission Check |
| `X7` | `IAM` | `API` | Inside Application Subnet | `HTTPS / mTLS` | Short-lived JWT & RBAC Claims |
| `X8` | `API` | `DB` | Application Subnet → Private Data Subnet | `SQL over TLS` (`5432`) | Parameterized Queries |
| `X9` | `DB` | `API` | Private Data Subnet → Application Subnet | `SQL over TLS` (`5432`) | Encrypted / Masked Result Set |
| `X10` | `IAM` | `DB` | Application Subnet ↔ Private Data Subnet | `SQL over TLS` (`5432`) | Password Hash, MFA & Session Check |
| `X11` | `API` | `Vault` | Application Subnet ↔ Secrets / KMS Zone | `mTLS` (`8200`) | App Secrets Fetch |
| `X12` | `IAM` | `Vault` | Application Subnet ↔ Secrets / KMS Zone | `mTLS` (`8200`) | JWT Signing Key Fetch |
| `X13` | `DB` | `Vault` | Private Data Subnet ↔ Secrets / KMS Zone | `mTLS` (`8200`) | `pgcrypto` DEK Fetch |
| `X14` | `WAF` | `SIEM` | DMZ → SOC Zone | `Syslog / JSON over TLS` | WAF & Traffic Logs |
| `X15` | `VPN` | `SIEM` | DMZ → SOC Zone | `Syslog / JSON over TLS` | VPN Auth Logs |
| `X16` | `API` | `SIEM` | Application Subnet → SOC Zone | `Syslog / JSON over TLS` | App & Transaction Telemetry |
| `X17` | `IAM` | `SIEM` | Application Subnet → SOC Zone | `Syslog / JSON over TLS` | Login, MFA & Lockout Logs |
| `X18` | `DB` | `SIEM` | Private Data Subnet → SOC Zone | `Syslog / JSON over TLS` | PG Audit & Hash-Chain Logs |
| `X19` | `SIEM` | `Analyst` | Inside SOC Zone | `HTTPS + MFA` | Security Alerts & Investigation |
