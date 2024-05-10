# SecureBank Lab — Enterprise Data Classification & GRC Control Matrix

**Document Reference:** `SB-POL-DC-001`  
**Version:** `1.0`  
**Scope:** Conceptual Data Model (`SecureBank_CDM`), Logical Data Model (`SecureBank_LDM`), Physical Data Model (`SecureBank_PDM`)  
**Regulatory Frameworks:** ISO/IEC 27001:2022, RGPD (EU 2016/679), PCI-DSS v4.0  

---

## 1. Purpose and Architectural Scope

This document establishes the formal data classification standard for the SecureBank database architecture. It serves as the foundational governance rulebook required prior to authoring the Data Dictionary or executing Physical Data Model (PDM) generation in SAP PowerDesigner. Every entity attribute defined in the Conceptual Data Model (CDM) is assigned a sensitivity tier that dictates its access control, audit logging, and physical storage requirements in PostgreSQL.

---

## 2. The Four Data Classification Tiers

All data assets within the SecureBank domain are categorized into one of four sensitivity levels based on the operational, financial, and regulatory impact of unauthorized disclosure, alteration, or destruction.

### 2.1 Level 1 — Public (`PUBLIC`)
* **Definition:** Information explicitly approved for public distribution. Unauthorized disclosure results in zero operational, financial, or legal harm to the institution or its clients.
* **Domain Examples:** Commercial banking product names (`Product.product_name`), published interest rates (`Product.interest_rate`), and physical branch locations (`Agency.city`, `Agency.country`).
* **Handling Mandate:** No encryption at rest required beyond standard disk-level baselines; integrity controls must prevent unauthorized modification.

### 2.2 Level 2 — Internal (`INTERNAL`)
* **Definition:** Operational and structural metadata intended solely for authenticated internal personnel and system processes. Unauthorized disclosure poses low-to-moderate operational risk and does not directly expose personally identifiable information (PII).
* **Domain Examples:** Surrogate primary keys (`client_id`, `account_id`, `transaction_id`), record creation timestamps (`created_at`), and internal organizational codes (`Employee.employee_code`, `Employee.role_title`).
* **Handling Mandate:** Protected by standard Role-Based Access Control (RBAC) and authenticated network transport (TLS 1.3).

### 2.3 Level 3 — Confidential (`CONFIDENTIAL`)
* **Definition:** Sensitive business, financial, and personal data whose unauthorized disclosure would violate client privacy expectations, breach contractual obligations, or cause significant financial and reputational harm.
* **Domain Examples:** Direct client identifiers (`Client.first_name`, `Client.last_name`, `Client.email`, `Client.phone`), financial balances (`Account.balance`), ledger movements (`Transaction.amount`, `Transaction.status`), and third-party beneficiary names (`Beneficiary.name`).
* **Handling Mandate:** Strict least-privilege access enforcement, dynamic data masking in non-production environments, and comprehensive query audit logging.

### 2.4 Level 4 — Secret (`SECRET`)
* **Definition:** Highly restricted cryptographic, financial, identity, and human-resources data. Unauthorized disclosure triggers severe regulatory penalties under RGPD, PCI-DSS non-compliance, identity theft, or direct fraudulent fund extraction.
* **Domain Examples:** National identity numbers (`Client.enc_cin`), passport numbers (`Client.enc_passport`), dates of birth (`Client.enc_birth_date`), International Bank Account Numbers (`Account.enc_iban`, `Beneficiary.enc_iban`), payment card Primary Account Numbers (`Card.enc_card_number`), card verification hashes (`Card.enc_cvv_hash`), KYC storage paths (`KycDocument.enc_file_path`), and employee compensation (`Employee.enc_salary`).
* **Handling Mandate:** Mandatory application-level or column-level cryptographic protection prior to database persistence, hardware security module (HSM) or KMS key management, and zero plaintext exposure in logs or database dumps.

---

## 3. Deterministic Naming Governance (`enc_` Prefix Rule)

To enforce Security-by-Design directly within SAP PowerDesigner and automate downstream compliance checks, SecureBank enforces a strict deterministic naming convention across all modeling layers (CDM, LDM, and PDM):

* **Rule ID `SB-ENC-01` (Automatic Secret Classification):** Any attribute whose code or name begins with the prefix `enc_` is automatically and irrevocably classified as **Secret (`SECRET`)**.
* **Physical Data Model (PDM) Implication:** During forward engineering from the CDM/LDM to PostgreSQL, all `enc_` attributes must be mapped to expanded variable-length character types (e.g., `VARCHAR(255)` or `TEXT` for Base64/Hex-encoded AES-256-GCM ciphertext and initialization vectors) or `BYTEA`, regardless of the length of the underlying plaintext value.
* **Cryptographic Standard:** Attributes prefixed with `enc_` require authenticated encryption (AES-256-GCM) or irreversible salted cryptographic hashing (Argon2id / SHA-256 for `enc_cvv_hash`) before insertion into the database engine.

---

## 4. GRC Compliance Mapping (ISO/IEC 27001:2022 & RGPD)

Each classification tier maps to mandatory technical and organizational controls under ISO/IEC 27001:2022 Annex A and the European General Data Protection Regulation (RGPD / GDPR).

| Classification Level | ISO/IEC 27001:2022 Controls | RGPD / GDPR Articles | Required Technical Enforcement |
| :--- | :--- | :--- | :--- |
| **Public** | **A.5.12** (Classification of information)<br>**A.5.13** (Labelling of information) | **Art. 5(1)(a)** (Lawfulness, fairness, and transparency) | Integrity validation; read-only public access; administrative write restrictions. |
| **Internal** | **A.5.15** (Access control)<br>**A.8.3** (Information access restriction) | **Art. 30** (Records of processing activities)<br>**Art. 5(1)(f)** (Integrity and confidentiality) | Authenticated internal access only; network-level segmentation; standard system logging. |
| **Confidential** | **A.8.11** (Data masking)<br>**A.8.12** (Data leakage prevention)<br>**A.8.15** (Logging) | **Art. 5(1)(c)** (Data minimization)<br>**Art. 25** (Data protection by design and by default) | Role-Based Access Control (RBAC); TLS 1.3 in transit; disk-level encryption at rest; data masking in staging/dev. |
| **Secret** (`enc_*`) | **A.8.24** (Use of cryptography)<br>**A.5.33** (Protection of records)<br>**A.8.16** (Monitoring activities) | **Art. 32** (Security of processing — pseudonymisation and encryption)<br>**Art. 33/34** (Breach notification exemptions via encryption) | Mandatory column/application-level encryption (AES-256-GCM) or cryptographic hashing; strict key rotation; SIEM alert on bulk access. |

---

## 5. Complete Attribute Classification Matrix (Banking Domain — Task 1.2)

The table below provides the exhaustive classification and regulatory mapping for all 53 attributes across the 9 core banking entities modeled in `SecureBank_CDM`[cite: 22].

### 5.1 Entity: `Client`
| Attribute Code | Key / Mandatory | Classification | ISO 27001:2022 Control | RGPD Requirement | Security & Storage Rationale |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `client_id` | PK, M | **Internal** | A.5.15, A.8.3 | Art. 30 | Internal surrogate identifier[cite: 23]. |
| `enc_cin` | M | **Secret** | A.8.24, A.5.33 | Art. 32(1)(a) | National ID; `enc_` rule enforced; AES-256-GCM encrypted[cite: 23]. |
| `enc_passport` | Optional | **Secret** | A.8.24, A.5.33 | Art. 32(1)(a) | Passport number; `enc_` rule enforced; AES-256-GCM encrypted[cite: 23]. |
| `first_name` | M | **Confidential** | A.8.11, A.8.12 | Art. 5(1)(c), Art. 25 | Direct personal identifier (PII)[cite: 23]. |
| `last_name` | M | **Confidential** | A.8.11, A.8.12 | Art. 5(1)(c), Art. 25 | Direct personal identifier (PII)[cite: 23]. |
| `enc_birth_date` | Optional | **Secret** | A.8.24, A.5.33 | Art. 32(1)(a) | Identity verification factor; `enc_` rule enforced[cite: 23]. |
| `email` | Optional | **Confidential** | A.8.11, A.8.12 | Art. 5(1)(c), Art. 25 | Client contact PII; subject to masking in non-prod[cite: 23]. |
| `phone` | Optional | **Confidential** | A.8.11, A.8.12 | Art. 5(1)(c), Art. 25 | Client contact PII and MFA routing number[cite: 23]. |
| `is_active` | Optional | **Internal** | A.5.15 | Art. 5(1)(d) | Operational lifecycle state flag[cite: 23]. |
| `created_at` | Optional | **Internal** | A.8.15 | Art. 30 | Audit trail timestamp[cite: 23]. |

### 5.2 Entity: `Account`
| Attribute Code | Key / Mandatory | Classification | ISO 27001:2022 Control | RGPD Requirement | Security & Storage Rationale |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `account_id` | PK, M | **Internal** | A.5.15, A.8.3 | Art. 30 | Internal surrogate primary key[cite: 25]. |
| `account_number` | M | **Confidential** | A.8.11, A.8.12 | Art. 25, Art. 32 | Internal banking ledger identifier[cite: 25]. |
| `enc_iban` | M | **Secret** | A.8.24, A.5.33 | Art. 32(1)(a) | International routing identifier; `enc_` rule enforced[cite: 25]. |
| `balance` | Optional | **Confidential** | A.8.3, A.8.15 | Art. 5(1)(f), Art. 25 | Sensitive financial standing of the client[cite: 25]. |
| `currency` | M | **Internal** | A.5.12 | Art. 30 | ISO 4217 currency code[cite: 25]. |
| `account_type` | M | **Internal** | A.5.12 | Art. 30 | Operational account categorization[cite: 25]. |
| `created_at` | Optional | **Internal** | A.8.15 | Art. 30 | Account opening audit timestamp[cite: 25]. |

### 5.3 Entity: `Transaction`
| Attribute Code | Key / Mandatory | Classification | ISO 27001:2022 Control | RGPD Requirement | Security & Storage Rationale |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `transaction_id` | PK, M | **Internal** | A.5.15, A.8.3 | Art. 30 | Internal ledger movement identifier[cite: 24]. |
| `amount` | M | **Confidential** | A.8.3, A.8.15 | Art. 5(1)(f), Art. 25 | Financial transaction value[cite: 24]. |
| `currency` | M | **Internal** | A.5.12 | Art. 30 | Transaction currency code[cite: 24]. |
| `transaction_type` | M | **Internal** | A.5.12 | Art. 30 | Movement category (Credit, Debit, Transfer)[cite: 24]. |
| `status` | M | **Internal** | A.8.15 | Art. 5(1)(d) | Settlement state (Pending, Completed, Failed)[cite: 24]. |
| `created_at` | Optional | **Internal** | A.8.15 | Art. 30 | Immutable transaction execution timestamp[cite: 24]. |

### 5.4 Entity: `Card`
| Attribute Code | Key / Mandatory | Classification | ISO 27001:2022 Control | RGPD Requirement | Security & Storage Rationale |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `card_id` | PK, M | **Internal** | A.5.15, A.8.3 | Art. 30 | Internal card record identifier[cite: 26]. |
| `enc_card_number` | M | **Secret** | A.8.24, A.5.33 | Art. 32(1)(a) | Payment card PAN (PCI-DSS Req. 3); `enc_` rule enforced[cite: 26]. |
| `card_type` | M | **Internal** | A.5.12 | Art. 30 | Card network/tier classification[cite: 26]. |
| `expiry_date` | M | **Confidential** | A.8.11, A.8.12 | Art. 25, Art. 32 | Card validity timestamp; sensitive when paired with PAN[cite: 26]. |
| `enc_cvv_hash` | M | **Secret** | A.8.24, A.5.33 | Art. 32(1)(a) | Cryptographic verification hash; `enc_` rule enforced[cite: 26]. |
| `is_active` | Optional | **Internal** | A.5.15 | Art. 5(1)(d) | Operational card status flag[cite: 26]. |

### 5.5 Entity: `Agency`
| Attribute Code | Key / Mandatory | Classification | ISO 27001:2022 Control | RGPD Requirement | Security & Storage Rationale |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `agency_id` | PK, M | **Internal** | A.5.15 | Art. 30 | Internal branch identifier[cite: 27]. |
| `agency_name` | M | **Public** | A.5.12 | Art. 5(1)(a) | Publicly listed commercial branch name[cite: 27]. |
| `address` | Optional | **Public** | A.5.12 | Art. 5(1)(a) | Publicly listed street address[cite: 27]. |
| `city` | Optional | **Public** | A.5.12 | Art. 5(1)(a) | Publicly listed municipality[cite: 27]. |
| `country` | Optional | **Public** | A.5.12 | Art. 5(1)(a) | Publicly listed country[cite: 27]. |

### 5.6 Entity: `Employee`
| Attribute Code | Key / Mandatory | Classification | ISO 27001:2022 Control | RGPD Requirement | Security & Storage Rationale |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `employee_id` | PK, M | **Internal** | A.5.15, A.8.3 | Art. 30 | Internal HR surrogate key[cite: 28]. |
| `employee_code` | M | **Internal** | A.5.15, A.8.3 | Art. 30 | Corporate matricule / badge identifier[cite: 28]. |
| `first_name` | M | **Confidential** | A.8.11, A.8.12 | Art. 5(1)(c), Art. 25 | Employee PII[cite: 28]. |
| `last_name` | M | **Confidential** | A.8.11, A.8.12 | Art. 5(1)(c), Art. 25 | Employee PII[cite: 28]. |
| `role_title` | Optional | **Internal** | A.5.15 | Art. 30 | Organizational job function[cite: 28]. |
| `enc_salary` | Optional | **Secret** | A.8.24, A.5.33 | Art. 32(1)(a) | Restricted payroll data; `enc_` rule enforced[cite: 28]. |

### 5.7 Entity: `KycDocument`
| Attribute Code | Key / Mandatory | Classification | ISO 27001:2022 Control | RGPD Requirement | Security & Storage Rationale |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `kyc_id` | PK, M | **Internal** | A.5.15, A.8.3 | Art. 30 | Internal KYC record identifier[cite: 29]. |
| `document_type` | M | **Internal** | A.5.12 | Art. 30 | Document category (CIN, Passport, Proof of Address)[cite: 29]. |
| `enc_file_path` | M | **Secret** | A.8.24, A.5.33 | Art. 32(1)(a) | Object-storage URI to identity scan; `enc_` rule enforced[cite: 29]. |
| `verified_at` | Optional | **Internal** | A.8.15 | Art. 5(1)(d), Art. 30 | Compliance verification timestamp[cite: 29]. |
| `expires_at` | Optional | **Internal** | A.8.15 | Art. 5(1)(e) | Storage limitation and retention expiry timestamp[cite: 29]. |

### 5.8 Entity: `Product`
| Attribute Code | Key / Mandatory | Classification | ISO 27001:2022 Control | RGPD Requirement | Security & Storage Rationale |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `product_id` | PK, M | **Internal** | A.5.15 | Art. 30 | Internal catalog identifier[cite: 30]. |
| `product_name` | M | **Public** | A.5.12 | Art. 5(1)(a) | Commercial banking product title[cite: 30]. |
| `product_type` | M | **Public** | A.5.12 | Art. 5(1)(a) | Product category (Savings, Checking, Loan)[cite: 30]. |
| `interest_rate` | Optional | **Public** | A.5.12 | Art. 5(1)(a) | Published nominal interest rate[cite: 30]. |

### 5.9 Entity: `Beneficiary`
| Attribute Code | Key / Mandatory | Classification | ISO 27001:2022 Control | RGPD Requirement | Security & Storage Rationale |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `beneficiary_id` | PK, M | **Internal** | A.5.15, A.8.3 | Art. 30 | Internal beneficiary record identifier[cite: 31]. |
| `enc_iban` | M | **Secret** | A.8.24, A.5.33 | Art. 32(1)(a) | External routing IBAN; `enc_` rule enforced[cite: 31]. |
| `name` | M | **Confidential** | A.8.11, A.8.12 | Art. 5(1)(c), Art. 25 | Third-party recipient full name (PII)[cite: 31]. |
| `bank_name` | Optional | **Internal** | A.5.12 | Art. 30 | Counterparty financial institution name[cite: 31]. |
