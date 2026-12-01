# SecureBank: STRIDE Threat Model

## 1. DFD Legend & Scope
- **Process:** Rounded rectangle `(...)` (handles logic / routing)
- **Data Store:** Cylinder `[(...)]` (stores data / secrets / logs)
- **External Entity:** Square `[...]` (users / external actors)
- **Trust Boundary:** Dashed subgraph (`stroke-dasharray: 5 5`, where trust levels change)
- **Data Flow:** Arrow (data in transit)

## 2. Data Flow Diagram (DFD)
```mermaid
flowchart TD
    %% External Entities
    Customer[Customer]
    Employee[Branch Employee]
    Analyst[SOC Analyst]

    %% Trust Boundaries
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
        IAM(IAM Service)
        API(API Service)
    end

    subgraph DataZone [Internal: Private Data Subnet]
        DB[(PostgreSQL DB)]
        Vault[(HashiCorp Vault / KMS)]
    end

    subgraph SOC [SOC: Secure Terminal Zone]
        SIEM[(SIEM / Audit Log Store)]
        Analyst
    end

    %% Flows (with Trust Crossing IDs)
    Customer -->|X1: HTTPS Login/Request| WAF
    Employee -->|X2: Corporate VPN Tunnel| VPN
    VPN -->|X2b: HTTPS / mTLS| LB

    WAF -->|X4: Sanitized HTTPS / mTLS| LB
    LB -->|X5: Routed HTTPS / mTLS| API

    API -->|X6: Auth Query| IAM
    IAM -->|X7: JWT Token| API

    API -->|X8: SQL over TLS| DB
    DB -->|X9: Result Set over TLS| API

    API -->|X10: Telemetry/Logs - Syslog/JSON over TLS| SIEM
    WAF -->|X11: Traffic Logs - Syslog/JSON over TLS| SIEM
    SIEM -->|X12: Alerts| Analyst
    DB -->|X13: Audit/PG Logs - Syslog/JSON over TLS| SIEM

    API <-->|X14a: mTLS Key Fetch| Vault
    DB <-->|X14b: mTLS Key Fetch| Vault

    %% Trust Boundary Dashed Styles
    style Internet stroke-dasharray: 5 5
    style CorpNet stroke-dasharray: 5 5
    style DMZ stroke-dasharray: 5 5
    style AppZone stroke-dasharray: 5 5
    style DataZone stroke-dasharray: 5 5
    style SOC stroke-dasharray: 5 5
```
