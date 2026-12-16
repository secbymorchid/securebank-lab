# Record of Processing Activities (ROPA) — Moroccan Law n° 09-08 & GDPR

**Author:** Moad Morchid (MGSI, ENSAO)  
**Regulatory Scope:** **Moroccan Law n° 09-08 (Dahir n° 1-09-15 / CNDP)**, **Bank Al-Maghrib (BAM)** operational/cyber resilience expectations, and **GDPR (EU 2016/679)** Art. 30 / Art. 32 / Art. 33.  
This sample register describes a proposed service. The retention periods are planning assumptions. The lab uses synthetic records and does not run a scheduled purge.

---

## 1. Record of Processing Activities (ROPA)

| ID | Processing Activity | Purpose | Legal Basis & CNDP Formality | Data Categories | Retention Schedule | Technical & Org Controls (Repo Refs) | Recipients |
|---|---|---|---|---|---|---|---|
| **ROPA-01** | **Retail Client KYC & Onboarding** | Customer identity verification, AML/KYC due diligence, and profile management. | **GDPR** Art. 6(1)(c) (Legal obligation — banking AML/KYC) & Art. 6(1)(b) (Contract)<br>**Law 09-08** Art. 4 & **Art. 12-1(e)–(f)** (**CNDP Autorisation Préalable** required — stores CIN & interconnects KYC/IAM) | Identity (`first_name`, `last_name`), encrypted **CIN**/passport/DOB (`enc_cin`, `enc_passport`, `enc_birth_date`), contact (`email`, `phone`), KYC docs (`enc_file_path`), pseudonym `actor_id`. | Active relationship + **10 years** post-closure (Moroccan commercial/banking retention mandate; Art. 3 limit thereafter). | AES-256 `pgcrypto` (`05_pgcrypto_vault.sql`); `FORCE RLS` (`03_rls_isolation.sql`); masked branch views (`06_masked_views.sql`); [`banking_service.py`](../07_app_services/banking_service.py); [`dsar_privacy_ops.py`](../07_app_services/dsar_privacy_ops.py). | Internal Onboarding API (`svc_api`), Branch KYC Staff (`svc_branch` — masked only), CNDP/BAM/Judicial authorities if lawfully requisitioned. |
| **ROPA-02** | **Account & Transaction Ledger** | Deposit account maintenance, domestic/wire transfers, and beneficiary management. | **GDPR** Art. 6(1)(b) (Contract) & Art. 6(1)(c) (Accounting/AML)<br>**Law 09-08** Art. 4 & **Art. 12-1(f)** (**Autorisation Préalable** when interconnected with fraud/IAM) | Account numbers, encrypted IBANs (`enc_iban`), balances, currency, transfer amounts, beneficiary names/IBANs (`banking.account`, `banking.beneficiary`, `banking.transaction`). | **10 years** from transaction / account closure per banking accounting law. | `DELETE` revoked from `svc_api` & `svc_branch` (`02_roles_rbac.sql`); `enc_iban` blocked from `svc_branch` (`T27`); `ck_account_balance_non_negative` (`01_core_tables.sql`); tested backups (`backup_restore_drill.sh`). | Core Banking API (`svc_api`), Branch Operations (`svc_branch` — masked account number), Statutory Auditors / BAM. |
| **ROPA-03** | **Payment Card Lifecycle (Lab Demo)** | Card issuance tracking and masked card support display. | **GDPR** Art. 6(1)(b) (Contract)<br>**PCI-DSS v4.0** Req. 3 | `card_type`, `expiry_date`, `card_last4`, encrypted PAN (`enc_card_number`). **Zero CVV/CVC2 stored** (omitted per PCI-DSS Req. 3.3.1). | Active card validity + statutory dispute window (max **5–10 years**; prod offloads PAN to PCI Vault). | `enc_card_number` column denied to `svc_branch` (`T19`); `fn_mask_card_last4` (`06_masked_views.sql`); AES-256 `pgcrypto` (`05_pgcrypto_vault.sql`). *(Prod: tokenize outside core DB.)* | Core API (`svc_api`), Branch Support (`svc_branch` via `v_branch_card_masked`), External Card Processor (out-of-scope in lab). |
| **ROPA-04** | **IAM, MFA & Session Security** | User authentication, TOTP MFA verification, brute-force lockout, and RBAC enforcement. | **GDPR** Art. 6(1)(c) & Art. 6(1)(f) (Legitimate interest — security)<br>**Law 09-08** Art. 23 & **Art. 12-1(f)** (Interconnected with `banking.client` / `banking.employee`) | `username`, `email`, Argon2id `enc_password_hash`, AES-256 `enc_mfa_secret`, `ip_address`, `user_agent`, `enc_token_hash`, `actor_id` (`iam.app_user`, `iam.session`). | Active account lifecycle; review expired/revoked sessions after **90 days** (`dsar_privacy_ops.py --mode retention-audit`); lockout telemetry **12 months**. | `svc_iam` isolated to `iam.*` (`02_roles_rbac.sql`); `app.auth_lookup` restricted to `FOR SELECT` (`T30`); `ck_app_user_mfa_secret_required` (`05_pgcrypto_vault.sql`); [`iam_soc_service.py`](../07_app_services/iam_soc_service.py). | IAM Service (`svc_iam`), SOC Posture View (`v_soc_iam_security_posture` — `actor_id` pseudonym only). |
| **ROPA-05** | **Immutable Security Audit & SOC Triage** | Tamper-evident DML logging, intrusion detection, and incident response. | **GDPR** Art. 6(1)(c) & Art. 32 (Security of processing)<br>**Law 09-08** Art. 23<br>**PCI-DSS** Req. 10.5.1 | Pseudonymous `actor_id` UUID, `action_type`, `target_entity`, `target_id`, scrubbed `JSONB` snapshots (`'[REDACTED]'` for PII/`enc_*`), `ip_address`, HMAC hashes (`audit.audit_log`, `audit.incident`). | **12 months** minimum (`3 months` hot + `9 months` archive per PCI-DSS 10.5.1), WORM immutable. | The trigger redacts selected fields before insertion. Assess whether the retained identifiers and timestamps still allow a person to be identified. | SOC Analysts (`svc_soc` read-only), External SIEM (`6514/tcp` TLS via `05_auditd_rsyslog.sh`; Art. 24/43–44 governed if off-shore), CISO / IT Audit. |

---

## 2. Moroccan Law 09-08 (CNDP) & Bank Al-Maghrib (BAM) Governance Notes

### 2.1 CNDP: *Déclaration Préalable* vs. *Autorisation Préalable* (Art. 12-1(e) & (f))
Under Moroccan Law n° 09-08 (Dahir n° 1-09-15, enforced by the **CNDP — Commission Nationale de contrôle de la protection des données à caractère personnel**), prior formalities depend strictly on data identifiers and architecture:
- **Déclaration Préalable (Prior Declaration — Art. 12):** Applies only to basic processing operations that do not involve national identity numbers, sensitive data, interconnection, or non-adequate cross-border transfers (e.g., an isolated internal staff directory).
- **Autorisation Préalable (Prior Authorization — Art. 12-1(e) & (f)):** **Mandatory before go-live for SecureBank's core retail banking workflows.** Specifically:
  1. **Art. 12-1(e) (National Identity Number / CIN):** Moroccan banking KYC processing that collects and stores the National Identity Card number (**CIN**, `banking.client.enc_cin`) requires a full CNDP **Autorisation Préalable**—NOT merely a *déclaration préalable*.
  2. **Art. 12-1(f) (Interconnection of Files):** Interconnecting files serving distinct purposes (e.g., core `banking.*` client/transaction records linked with `iam.*` authentication/risk telemetry or fraud/AML screening) independently triggers **Autorisation Préalable**.

### 2.2 Retention and access to audit records

The [audit trigger](../03_database_core/04_worm_audit_triggers.sql) replaces selected fields with `[REDACTED]` before writing a snapshot. The log still contains an actor UUID, a timestamp and, for some changes, a record ID. A reviewer with access to the relevant tables may be able to identify the person.

The [privacy client](../07_app_services/dsar_privacy_ops.py) can change operational records without rewriting earlier audit entries. Check which identifiers remain in the log, exports and backups when assessing a request. The HMAC verification result covers the integrity of the retained entries. It says nothing about whether a person can still be identified.

### 2.3 Cross-Border Data Transfers & Sub-Processor Clauses (Art. 24, 43 & 44)
- **Cross-Border Transfers (Art. 43 & 44):** Off-site backups (`backup_restore_drill.sh`), managed PostgreSQL replicas, cloud KMS/Vault nodes, or remote TLS `rsyslog`/SIEM endpoints (`05_auditd_rsyslog.sh`) hosted outside Morocco cannot be used freely. Production deployments must either enforce **in-Morocco hosting** or obtain explicit **CNDP transfer authorization** under **Articles 43 & 44** (verifying adequate protection in the destination jurisdiction or statutory derogations).
- **Sub-Processor Obligations (Art. 24):** Any third-party hosting, SIEM, or managed database sub-processor acting on behalf of the bank must execute written **Article 24** confidentiality and security clauses ensuring they act solely on the controller's instructions and apply equivalent technical safeguards (`TLS 1.3`, `AES-256`, strict RBAC).

### 2.4 Bank Al-Maghrib (BAM) Cyber Resilience Alignment
Moroccan credit institutions regulated by **Bank Al-Maghrib** (e.g., BAM Directive 1/W/2018 on IT governance, operational resilience, and cyber risk) expect verifiable controls across five areas implemented in this lab:
- **Segregation of Duties & Least Privilege:** Enforced at both DB (`02_roles_rbac.sql`, `03_rls_isolation.sql`) and OS (`01_users_and_sudo.sh` `NOEXEC`) layers.
- **Cryptographic Protection:** TLS 1.3 + `scram-sha-256` in transit (`06_perms_cron_pg.sh`) and domain-separated AES-256 at rest (`05_pgcrypto_vault.sql`).
- **Tamper-Evident Auditability:** WORM + keyed HMAC-SHA256 ledger (`07_hmac_audit_chain.sql`) + TLS SIEM spooling (`05_auditd_rsyslog.sh`).
- **Recovery exercise.** The drill checks a scratch restore, then runs the security suite against the source (`05_ops_automation/backup_restore_drill.sh`).
- **Deterministic Incident Escalation:** Structured triage and regulator notification within statutory windows (Section 3 below).

---

## 3. 72-Hour Breach Notification Workflow (`T+0` to `T+72h`)

```text
[T+0..1h: SOC Triage] --> [T+1..4h: Containment] --> [T+4..24h: CISO/DPO Impact] --> [T+24..48h: Dossier] --> [<=T+72h: GDPR Art. 33 / CNDP & BAM (Good Practice)]
```

| Window | Owner | Mandatory Actions & Repo Tooling | Exit Artifact |
|---|---|---|---|
| **T+0 to T+1h** | **SOC Analyst (`sb_soc`)** | Detect anomaly via SIEM alerts (`6514`), Fail2Ban/auditd (`ausearch -k privilege_esc`, `ausearch -k pg_cfg`), or `audit_chain_runner.py` non-zero exit (`is_valid=false`). Log `CRITICAL` ticket in `audit.incident` without modifying `audit.*`. | Open `audit.incident` ID + `first_broken_log_id` |
| **T+1h to T+4h** | **DevSecOps & DBA** | Execute containment per [`ir_and_key_rotation_runbook.md`](./ir_and_key_rotation_runbook.md) (Runbook 3 & 4): lock compromised OS accounts (`passwd -l`), restrict UFW ingress, terminate active `svc_*` sessions (`pg_terminate_backend`), revoke compromised tokens in `iam.session`, and capture SHA-256 snapshot via [`collect_audit_evidence.sh`](./collect_audit_evidence.sh). | Containment timestamp + immutable `sha256_inventory.txt` |
| **T+4h to T+24h** | **CISO & DPO** | Assess confidentiality/integrity scope: verify whether plaintext DEKs (`SB_BANKING_DEK` / `SB_IAM_DEK`) were exposed or whether compromised records remained AES-256 encrypted/masked. Determine notification threshold under **GDPR Art. 33/34** and **Law 09-08**. | Signed Severity & Data-Subject Impact Memo |
| **T+24h to T+48h** | **DPO & SOC / IT Audit** | Compile regulatory dossier: affected processing activities (`ROPA-01`–`ROPA-05`), approximate count of affected clients/records, `audit_chain_runner.py --output-json` verification report, and DEK/credential rotation confirmation (Runbook 1 & 2). | Draft CNDP / Supervisory Authority & BAM Dossier |
| **<= T+72h** | **DPO & CISO** | GDPR Art. 33: 72h; CNDP/BAM: notify as good practice (no mandatory deadline under Law 09-08). Submit formal notice to the competent **GDPR Supervisory Authority** within 72 hours of becoming aware (or file initial notice with phased follow-up), inform **CNDP** and **Bank Al-Maghrib (BAM)** cyber incident channels as good practice, and notify affected individuals without undue delay (**GDPR Art. 34**) if high risk exists (e.g., plaintext PII or DEK exposure). | Filed Notification Receipt & Remediation Tracking ID |
