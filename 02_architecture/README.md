# Architecture and trust boundaries

These diagrams describe the proposed banking system. The runnable parts are the [PostgreSQL scripts](../03_database_core/), [Ubuntu configuration](../04_host_hardening/) and [Python clients](../07_app_services/). The diagram labels for the web app, FastAPI, Vault, VPN, WAF and SIEM describe where those services would fit.

## System context

![Retail client, branch employee and security analyst in the proposed system](c4_context.png)

The [container diagram](c4_container.png) separates the public web application from the staff network. Both rely on an identity service to assign the correct client or branch. The tests supply that context directly.

## Data flow

![Data flows X1 to X19 and their trust boundaries](dfd.png)

Use the [STRIDE model](threat_model_stride.md) to look up each numbered flow. The [risk analysis](../06_grc_compliance/stride_threat_analysis.md) covers the implemented controls and remaining risks.

## Authentication and key handling

![Proposed sign-in, MFA and transaction sequence](sequence_auth_crypto.png)

In the model, Vault supplies keys to a service. In the lab, the [key helper](../07_app_services/vault_session_helper.py) checks environment variables. The database receives values for one transaction. Key custody and logging need separate review.

## Ubuntu network configuration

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

The [network script](../04_host_hardening/03_ufw_netfilter.sh) sets UFW rules and kernel parameters. The [host checks](../04_host_hardening/07_audit_host_hardening.sh) can inspect configuration files when a container cannot report live firewall or kernel state.

## Audit and incident response

![Early design for log collection, verification and incident handling](soc_audit_flow.png)

This early drawing uses Fedora, firewalld and a plain SHA-256 chain. The implementation uses Ubuntu, UFW and [HMAC-SHA256](../03_database_core/07_hmac_audit_chain.sql). The [audit client](../05_ops_automation/audit_chain_runner.py) can record a checkpoint reference. The lab does not operate an independent log archive or a SIEM.
