# SecureBank Lab — Enterprise Data Dictionary

**Document Reference:** `SB-DOC-DD-001`  
**Version:** `1.0`  
**Scope:** Conceptual Data Model (`SecureBank_CDM`) — 15 Core Entities (9 Banking Domain + 6 Security & SOC Domain)  
**Companion Policy:** `classification.md` (`SB-POL-DC-001`)  

---

## Part 1: Banking Domain Entities

### Entity: Client
**Description:** Represents a retail banking customer holding one or more accounts[cite: 22].  
**Data Owner:** Head of Retail Banking  
**Classification Level:** Mixed (See attribute table)  

| Attribute | Type | Mandatory | Description | Classification | ISO 27001 Control |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `client_id` | Integer | Yes | Unique surrogate primary key[cite: 23] | Internal | A.5.15 |
| `enc_cin` | String(20) | Yes | Encrypted National Identity Number[cite: 23] | Secret | A.8.24 |
| `enc_passport` | String(20) | No | Encrypted international passport number[cite: 23] | Secret | A.8.24 |
| `first_name` | String(50) | Yes | Client legal first name[cite: 23] | Confidential | A.8.11 |
| `last_name` | String(50) | Yes | Client legal last name / surname[cite: 23] | Confidential | A.8.11 |
| `enc_birth_date` | Date & Time | No | Encrypted client date of birth[cite: 23] | Secret | A.8.24 |
| `email` | String(100) | No | Client primary contact email address[cite: 23] | Confidential | A.8.11 |
| `phone` | String(20) | No | Client contact and MFA telephone number[cite: 23] | Confidential | A.8.11 |
| `is_active` | Boolean | No | Operational status flag indicating active client profile[cite: 23] | Internal | A.5.15 |
| `created_at` | Date & Time | No | Timestamp of client onboarding record creation[cite: 23] | Internal | A.8.15 |

---

### Entity: Account
**Description:** Represents a financial deposit, checking, or savings account owned by a client and managed by a branch agency[cite: 22].  
**Data Owner:** Head of Core Banking Operations  
**Classification Level:** Mixed (See attribute table)  

| Attribute | Type | Mandatory | Description | Classification | ISO 27001 Control |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `account_id` | Integer | Yes | Unique surrogate primary key[cite: 25] | Internal | A.5.15 |
| `account_number` | String(34) | Yes | Internal bank account ledger identifier[cite: 25] | Confidential | A.8.11 |
| `enc_iban` | String(34) | Yes | Encrypted International Bank Account Number[cite: 25] | Secret | A.8.24 |
| `balance` | Decimal(15,2) | No | Current available monetary balance[cite: 25] | Confidential | A.8.3 |
| `currency` | String(3) | Yes | ISO 4217 three-letter currency code (e.g., MAD, EUR, USD)[cite: 25] | Internal | A.5.12 |
| `account_type` | String(20) | Yes | Operational account category (Checking, Savings, Business)[cite: 25] | Internal | A.5.12 |
| `created_at` | Date & Time | No | Timestamp of account opening[cite: 25] | Internal | A.8.15 |

---

### Entity: Transaction
**Description:** Records an immutable financial movement (credit, debit, or transfer) generated against a bank account[cite: 22].  
**Data Owner:** Head of Payment Systems & Ledger Operations  
**Classification Level:** Mixed (See attribute table)  

| Attribute | Type | Mandatory | Description | Classification | ISO 27001 Control |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `transaction_id` | Integer | Yes | Unique surrogate primary key[cite: 24] | Internal | A.5.15 |
| `amount` | Decimal(15,2) | Yes | Monetary value of the financial movement[cite: 24] | Confidential | A.8.3 |
| `currency` | String(3) | Yes | ISO 4217 currency code of the transaction[cite: 24] | Internal | A.5.12 |
| `transaction_type` | String(20) | Yes | Direction or channel of movement (Debit, Credit, Wire)[cite: 24] | Internal | A.5.12 |
| `status` | String(20) | Yes | Settlement lifecycle state (Pending, Completed, Failed)[cite: 24] | Internal | A.8.15 |
| `created_at` | Date & Time | No | Execution timestamp of the transaction[cite: 24] | Internal | A.8.15 |

---

### Entity: Card
**Description:** Represents a physical or virtual payment card linked to a client bank account[cite: 22].  
**Data Owner:** Head of Card Issuing & Electronic Payments  
**Classification Level:** Mixed (See attribute table)  

| Attribute | Type | Mandatory | Description | Classification | ISO 27001 Control |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `card_id` | Integer | Yes | Unique surrogate primary key[cite: 26] | Internal | A.5.15 |
| `enc_card_number` | String(16) | Yes | Encrypted Primary Account Number (PAN)[cite: 26] | Secret | A.8.24 |
| `card_type` | String(20) | Yes | Card network and tier (Visa, Mastercard, Debit, Gold)[cite: 26] | Internal | A.5.12 |
| `expiry_date` | Date & Time | Yes | Card expiration timestamp[cite: 6] | Confidential | A.8.11 |
| `enc_cvv_hash` | String(64) | Yes | Irreversible cryptographic hash of the CVV security code[cite: 26] | Secret | A.8.24 |
| `is_active` | Boolean | No | Operational flag indicating whether the card is active or blocked[cite: 26] | Internal | A.5.15 |

---

### Entity: Agency
**Description:** Represents a physical bank branch that manages client accounts and employs bank staff[cite: 22].  
**Data Owner:** Director of Branch Network Operations  
**Classification Level:** Mixed (See attribute table)  

| Attribute | Type | Mandatory | Description | Classification | ISO 27001 Control |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `agency_id` | Integer | Yes | Unique surrogate primary key[cite: 27] | Internal | A.5.15 |
| `agency_name` | String(100) | Yes | Official commercial name of the bank branch[cite: 27] | Public | A.5.12 |
| `address` | String(255) | No | Physical street address of the agency[cite: 27] | Public | A.5.12 |
| `city` | String(50) | No | Municipality in which the branch operates[cite: 27] | Public | A.5.12 |
| `country` | String(50) | No | Country in which the branch is located[cite: 27] | Public | A.5.12 |

---

### Entity: Employee
**Description:** Represents an internal bank staff member assigned to an agency[cite: 22].  
**Data Owner:** Director of Human Resources  
**Classification Level:** Mixed (See attribute table)  

| Attribute | Type | Mandatory | Description | Classification | ISO 27001 Control |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `employee_id` | Integer | Yes | Unique surrogate primary key[cite: 28] | Internal | A.5.15 |
| `employee_code` | String(20) | Yes | Internal corporate matricule / staff badge identifier[cite: 28] | Internal | A.5.15 |
| `first_name` | String(50) | Yes | Employee legal first name[cite: 28] | Confidential | A.8.11 |
| `last_name` | String(50) | Yes | Employee legal last name[cite: 28] | Confidential | A.8.11 |
| `role_title` | String(50) | No | Official job title or organizational function[cite: 28] | Internal | A.5.15 |
| `enc_salary` | Decimal(12,2) | No | Encrypted gross compensation figure[cite: 28] | Secret | A.8.24 |

---

### Entity: KycDocument
**Description:** Stores regulatory Know Your Customer (KYC) identity verification metadata and encrypted document storage paths provided by a client[cite: 22].  
**Data Owner:** Chief Compliance & AML Officer  
**Classification Level:** Mixed (See attribute table)  

| Attribute | Type | Mandatory | Description | Classification | ISO 27001 Control |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `kyc_id` | Integer | Yes | Unique surrogate primary key[cite: 29] | Internal | A.5.15 |
| `document_type` | String(50) | Yes | Type of legal proof submitted (CIN, Passport, Utility Bill)[cite: 29] | Internal | A.5.12 |
| `enc_file_path` | String(255) | Yes | Encrypted URI pointing to the isolated document vault object[cite: 29] | Secret | A.8.24 |
| `verified_at` | Date & Time | No | Timestamp when compliance validated the document[cite: 29] | Internal | A.8.15 |
| `expires_at` | Date & Time | No | Timestamp when the identity document legally expires[cite: 29] | Internal | A.8.15 |

---

### Entity: Product
**Description:** Defines a standardized commercial banking product or account package offered by the institution[cite: 22].  
**Data Owner:** Head of Retail Product Management  
**Classification Level:** Mixed (See attribute table)  

| Attribute | Type | Mandatory | Description | Classification | ISO 27001 Control |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `product_id` | Integer | Yes | Unique surrogate primary key[cite: 30] | Internal | A.5.15 |
| `product_name` | String(100) | Yes | Commercial title of the banking product[cite: 30] | Public | A.5.12 |
| `product_type` | String(50) | Yes | Product line classification (Savings, Term Deposit, Credit)[cite: 30] | Public | A.5.12 |
| `interest_rate` | Decimal(5,2) | No | Published annual percentage rate or yield[cite: 30] | Public | A.5.12 |

---

### Entity: Beneficiary
**Description:** Represents an external or internal payee declared by a client as a trusted transfer recipient[cite: 22].  
**Data Owner:** Head of Payment Systems & Fraud Prevention  
**Classification Level:** Mixed (See attribute table)  

| Attribute | Type | Mandatory | Description | Classification | ISO 27001 Control |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `beneficiary_id` | Integer | Yes | Unique surrogate primary key[cite: 31] | Internal | A.5.15 |
| `enc_iban` | String(34) | Yes | Encrypted destination International Bank Account Number[cite: 31] | Secret | A.8.24 |
| `name` | String(100) | Yes | Full legal name of the beneficiary recipient[cite: 31] | Confidential | A.8.11 |
| `bank_name` | String(100) | No | Name of the receiving financial institution[cite: 31] | Internal | A.5.12 |

---

## Part 2: Security & SOC Governance Domain Entities

### Entity: User
**Description:** Represents a digital authentication identity used by a client or employee to access SecureBank systems.  
**Data Owner:** Chief Information Security Officer (CISO) / IAM Lead  
**Classification Level:** Mixed (See attribute table)  

| Attribute | Type | Mandatory | Description | Classification | ISO 27001 Control |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `user_id` | Integer | Yes | Unique surrogate primary key | Internal | A.5.15 |
| `username` | String(50) | Yes | Unique login identifier | Confidential | A.8.11 |
| `enc_password_hash` | String(255) | Yes | Salted Argon2id/bcrypt password hash (`enc_` rule enforced) | Secret | A.8.24 |
| `mfa_enabled` | Boolean | Yes | Indicates whether Multi-Factor Authentication is enforced | Internal | A.8.5 |
| `enc_mfa_secret` | String(255) | No | Encrypted TOTP seed secret for second-factor generation | Secret | A.8.24 |
| `failed_attempts` | Integer | No | Consecutive failed authentication counter for brute-force lockout | Internal | A.8.16 |
| `is_locked` | Boolean | No | Administrative or automated account lockout status flag | Internal | A.5.15 |
| `last_login` | Date & Time | No | Timestamp of the most recent successful authentication | Internal | A.8.15 |
| `created_at` | Date & Time | No | Timestamp of digital identity provisioning | Internal | A.8.15 |

---

### Entity: Role
**Description:** Defines a named Role-Based Access Control (RBAC) profile grouping operational permissions according to least privilege.  
**Data Owner:** Identity & Access Management (IAM) Architect  
**Classification Level:** Internal  

| Attribute | Type | Mandatory | Description | Classification | ISO 27001 Control |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `role_id` | Integer | Yes | Unique surrogate primary key | Internal | A.5.15 |
| `role_name` | String(50) | Yes | Unique functional role identifier (e.g., `ROLE_SOC_ANALYST`, `ROLE_CLIENT`) | Internal | A.5.15 |
| `description` | String(255) | No | Business scope and privilege summary of the role | Internal | A.5.12 |
| `created_at` | Date & Time | No | Timestamp of role definition | Internal | A.8.15 |

---

### Entity: Permission
**Description:** Represents a granular atomic system privilege granted to one or more RBAC roles.  
**Data Owner:** Identity & Access Management (IAM) Architect  
**Classification Level:** Internal  

| Attribute | Type | Mandatory | Description | Classification | ISO 27001 Control |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `permission_id` | Integer | Yes | Unique surrogate primary key | Internal | A.5.15 |
| `permission_name` | String(100) | Yes | Technical privilege code (e.g., `TRANSACTION_APPROVE`, `AUDIT_READ`) | Internal | A.5.15 |
| `resource` | String(100) | Yes | Target domain object or API endpoint protected by the permission | Internal | A.8.3 |
| `action` | String(20) | Yes | Permitted operation (`READ`, `WRITE`, `DELETE`, `EXECUTE`) | Internal | A.8.3 |

---

### Entity: Session
**Description:** Tracks an active or historical authenticated user session for token lifecycle management and anomaly detection.  
**Data Owner:** Security Operations Center (SOC) Lead  
**Classification Level:** Mixed (See attribute table)  

| Attribute | Type | Mandatory | Description | Classification | ISO 27001 Control |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `session_id` | Integer | Yes | Unique surrogate primary key | Internal | A.5.15 |
| `enc_token_hash` | String(255) | Yes | Cryptographic hash of the active session/JWT bearer token | Secret | A.8.24 |
| `ip_address` | String(45) | Yes | Client IPv4 or IPv6 source network address | Confidential | A.8.15 |
| `user_agent` | String(255) | No | Browser or device telemetry string | Internal | A.8.15 |
| `created_at` | Date & Time | Yes | Session establishment timestamp | Internal | A.8.15 |
| `expires_at` | Date & Time | Yes | Mandatory session timeout / token expiration timestamp | Internal | A.8.5 |
| `is_revoked` | Boolean | No | Flag indicating explicit logout or SOC forced session termination | Internal | A.5.15 |

---

### Entity: AuditLog
**Description:** Immutable, tamper-evident security and operational event log utilizing cryptographic hash chaining to guarantee forensic integrity.  
**Data Owner:** Security Operations Center (SOC) & Internal Audit  
**Classification Level:** Mixed (See attribute table)  

| Attribute | Type | Mandatory | Description | Classification | ISO 27001 Control |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `log_id` | Integer | Yes | Unique sequential primary key | Internal | A.8.15 |
| `action_type` | String(50) | Yes | Categorized event verb (e.g., `AUTH_FAIL`, `IBAN_DECRYPT`, `WIRE_INIT`) | Internal | A.8.15 |
| `target_entity` | String(50) | No | Name of the database entity or resource affected | Internal | A.8.15 |
| `target_id` | Integer | No | Identifier of the specific record accessed or modified | Internal | A.8.15 |
| `ip_address` | String(45) | No | Originating IPv4/IPv6 address of the actor | Confidential | A.8.15 |
| `previous_hash` | String(64) | Yes | SHA-256 hash of the preceding log entry (tamper-evident chain link) | Confidential | A.8.15 |
| `enc_log_hash` | String(64) | Yes | Cryptographic HMAC/SHA-256 integrity signature of the current log row | Secret | A.8.24 |
| `created_at` | Date & Time | Yes | Immutable UTC event generation timestamp | Internal | A.8.15 |

---

### Entity: Incident
**Description:** Represents a security alert, policy violation, or suspected breach escalated for SOC triage and incident response.  
**Data Owner:** Security Operations Center (SOC) Manager  
**Classification Level:** Mixed (See attribute table)  

| Attribute | Type | Mandatory | Description | Classification | ISO 27001 Control |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `incident_id` | Integer | Yes | Unique surrogate primary key | Internal | A.5.24 |
| `title` | String(150) | Yes | Concise operational summary of the security incident | Confidential | A.5.24 |
| `severity` | String(20) | Yes | Risk criticality classification (`LOW`, `MEDIUM`, `HIGH`, `CRITICAL`) | Internal | A.5.25 |
| `status` | String(30) | Yes | Triage lifecycle state (`OPEN`, `INVESTIGATING`, `CONTAINED`, `CLOSED`) | Internal | A.5.26 |
| `description` | String(500) | No | Detailed forensic findings, IOCs, and remediation notes | Confidential | A.8.16 |
| `detected_at` | Date & Time | Yes | Timestamp when the anomaly or alert was triggered | Internal | A.8.16 |
| `resolved_at` | Date & Time | No | Timestamp when containment and eradication were completed | Internal | A.5.26 |