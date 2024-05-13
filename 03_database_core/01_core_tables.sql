-- =============================================================================
-- SecureBank Lab — Phase 3: Physical PostgreSQL 15 Schema (Task 3.1)
-- =============================================================================
-- Target Database : securebank (PostgreSQL 15+)
-- Source Models   : 01_data_modeling/SecureBank_CDM.cdm (15 entities, 14 rels)
--                   01_data_modeling/00_naming_conventions.md
--                   01_data_modeling/classification.md
--                   01_data_modeling/data_dictionary.md
--
-- Compliance & GRC Mapping:
--   - ISO/IEC 27001:2022 : A.5.12 (Classification of information)
--                          A.8.24 (Use of cryptography)
--   - PCI-DSS v4.0       : Req. 3 (Protect stored account data — PAN/IBAN;
--                          Req. 3.3.1 forbids storing CVV/CVC2 post-authorization)
--   - RGPD (EU 2016/679) : Art. 25 (Data protection by design and by default)
--                          Art. 32 (Security of processing — encryption/pseudonymization)
--   - Moroccan Law 09-08 : Art. 23 (Security & confidentiality of personal data)
--
-- Schema Segmentation (Separation of Duties):
--   - banking : Core retail banking operational tables (9 tables)
--   - iam     : Authentication, MFA, sessions & RBAC catalog (6 tables)
--   - audit   : Immutable WORM hash-chained audit ledger & SOC incidents (2 tables)
--   No application tables are placed in the default `public` schema.
--
-- Design & Hardening Notes:
--   1. Naming convention exception: CDM entity `User` is realized as `iam.app_user`
--      because `user` is a reserved SQL keyword in PostgreSQL.
--   2. Cryptographic readiness (`SB-ENC-01`): Sensitive `enc_*` attributes use
--      `BYTEA` (ciphertext encrypted via `pgcrypto` in Task 3.5) or `TEXT` for
--      salted hashes (`enc_password_hash`, `enc_token_hash`). Zero plaintext
--      TOTP/MFA secret columns exist, and `enc_cvv_hash` is intentionally omitted
--      per PCI-DSS v4.0 Req. 3.3.1 (never persist CVV/CVC2 post-authorization).
--   3. RGPD Art. 17 vs. Art. 6(1)(c) alignment: `iam.app_user.actor_id` and
--      `banking.client.actor_id` store pseudonymized UUIDs so `audit.audit_log`
--      records never persist raw PII and remain immutable without blocking erasure.
--   4. Idempotent execution: Safe to re-run cleanly (`IF NOT EXISTS`).
-- =============================================================================

CREATE EXTENSION IF NOT EXISTS pgcrypto;

-- -----------------------------------------------------------------------------
-- Dedicated Schemas
-- -----------------------------------------------------------------------------
CREATE SCHEMA IF NOT EXISTS banking;
CREATE SCHEMA IF NOT EXISTS iam;
CREATE SCHEMA IF NOT EXISTS audit;

-- =============================================================================
-- SCHEMA 1: banking (9 Core Banking Domain Tables)
-- =============================================================================

-- 1. Agency (Physical bank branches)
CREATE TABLE IF NOT EXISTS banking.agency (
    agency_id    BIGINT GENERATED ALWAYS AS IDENTITY,
    agency_name  VARCHAR(100) NOT NULL,
    address      VARCHAR(255),
    city         VARCHAR(50),
    country      VARCHAR(50),
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now(),

    CONSTRAINT pk_agency PRIMARY KEY (agency_id),
    CONSTRAINT uq_agency_name UNIQUE (agency_name)
);

-- 2. Employee (Internal branch / corporate staff assigned to an agency)
CREATE TABLE IF NOT EXISTS banking.employee (
    employee_id    BIGINT GENERATED ALWAYS AS IDENTITY,
    agency_id      BIGINT NOT NULL,
    employee_code  VARCHAR(20) NOT NULL,
    first_name     VARCHAR(50) NOT NULL,
    last_name      VARCHAR(50) NOT NULL,
    role_title     VARCHAR(50),
    enc_salary     BYTEA,
    created_at     TIMESTAMPTZ NOT NULL DEFAULT now(),

    CONSTRAINT pk_employee PRIMARY KEY (employee_id),
    CONSTRAINT uq_employee_code UNIQUE (employee_code),
    CONSTRAINT fk_employee_agency
        FOREIGN KEY (agency_id) REFERENCES banking.agency (agency_id)
        ON DELETE RESTRICT
);

-- 3. Product (Standardized retail banking product catalog)
CREATE TABLE IF NOT EXISTS banking.product (
    product_id     BIGINT GENERATED ALWAYS AS IDENTITY,
    product_name   VARCHAR(100) NOT NULL,
    product_type   VARCHAR(50) NOT NULL,
    interest_rate  NUMERIC(5,2) NOT NULL DEFAULT 0.00,
    created_at     TIMESTAMPTZ NOT NULL DEFAULT now(),

    CONSTRAINT pk_product PRIMARY KEY (product_id),
    CONSTRAINT uq_product_name UNIQUE (product_name),
    CONSTRAINT ck_product_type
        CHECK (product_type IN ('SAVINGS', 'CHECKING', 'TERM_DEPOSIT', 'CREDIT', 'LOAN')),
    CONSTRAINT ck_product_interest_rate
        CHECK (interest_rate >= 0.00 AND interest_rate <= 100.00)
);

-- 4. Client (Retail banking customers; sensitive PII encrypted in `enc_*` BYTEA)
CREATE TABLE IF NOT EXISTS banking.client (
    client_id       BIGINT GENERATED ALWAYS AS IDENTITY,
    actor_id        UUID NOT NULL DEFAULT gen_random_uuid(),
    enc_cin         BYTEA NOT NULL,
    enc_passport    BYTEA,
    first_name      VARCHAR(50) NOT NULL,
    last_name       VARCHAR(50) NOT NULL,
    enc_birth_date  BYTEA,
    email           VARCHAR(100),
    phone           VARCHAR(20),
    is_active       BOOLEAN NOT NULL DEFAULT TRUE,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),

    CONSTRAINT pk_client PRIMARY KEY (client_id),
    CONSTRAINT uq_client_actor_id UNIQUE (actor_id),
    CONSTRAINT uq_client_email UNIQUE (email)
);

-- 5. Account (Customer deposit, checking, or savings accounts)
CREATE TABLE IF NOT EXISTS banking.account (
    account_id      BIGINT GENERATED ALWAYS AS IDENTITY,
    client_id       BIGINT NOT NULL,
    agency_id       BIGINT NOT NULL,
    product_id      BIGINT NOT NULL,
    account_number  VARCHAR(34) NOT NULL,
    enc_iban        BYTEA NOT NULL,
    balance         NUMERIC(18,2) NOT NULL DEFAULT 0.00,
    currency        CHAR(3) NOT NULL DEFAULT 'MAD',
    account_type    VARCHAR(20) NOT NULL,
    status          VARCHAR(20) NOT NULL DEFAULT 'ACTIVE',
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),

    CONSTRAINT pk_account PRIMARY KEY (account_id),
    CONSTRAINT uq_account_number UNIQUE (account_number),
    CONSTRAINT fk_account_client
        FOREIGN KEY (client_id) REFERENCES banking.client (client_id)
        ON DELETE RESTRICT,
    CONSTRAINT fk_account_agency
        FOREIGN KEY (agency_id) REFERENCES banking.agency (agency_id)
        ON DELETE RESTRICT,
    CONSTRAINT fk_account_product
        FOREIGN KEY (product_id) REFERENCES banking.product (product_id)
        ON DELETE RESTRICT,
    CONSTRAINT ck_account_balance_non_negative CHECK (balance >= 0.00),
    CONSTRAINT ck_account_currency_iso4217 CHECK (currency ~ '^[A-Z]{3}$'),
    CONSTRAINT ck_account_type CHECK (account_type IN ('CHECKING', 'SAVINGS', 'BUSINESS')),
    CONSTRAINT ck_account_status CHECK (status IN ('ACTIVE', 'FROZEN', 'CLOSED'))
);

-- 6. Beneficiary (External/internal transfer recipients declared by a client)
CREATE TABLE IF NOT EXISTS banking.beneficiary (
    beneficiary_id  BIGINT GENERATED ALWAYS AS IDENTITY,
    client_id       BIGINT NOT NULL,
    enc_iban        BYTEA NOT NULL,
    name            VARCHAR(100) NOT NULL,
    bank_name       VARCHAR(100),
    is_active       BOOLEAN NOT NULL DEFAULT TRUE,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),

    CONSTRAINT pk_beneficiary PRIMARY KEY (beneficiary_id),
    CONSTRAINT fk_beneficiary_client
        FOREIGN KEY (client_id) REFERENCES banking.client (client_id)
        ON DELETE RESTRICT
);

-- 7. Transaction (Financial ledger movements and transfers)
CREATE TABLE IF NOT EXISTS banking.transaction (
    transaction_id    BIGINT GENERATED ALWAYS AS IDENTITY,
    account_id        BIGINT NOT NULL,
    beneficiary_id    BIGINT,
    amount            NUMERIC(18,2) NOT NULL,
    currency          CHAR(3) NOT NULL DEFAULT 'MAD',
    transaction_type  VARCHAR(20) NOT NULL,
    status            VARCHAR(20) NOT NULL DEFAULT 'PENDING',
    created_at        TIMESTAMPTZ NOT NULL DEFAULT now(),

    CONSTRAINT pk_transaction PRIMARY KEY (transaction_id),
    CONSTRAINT fk_transaction_account
        FOREIGN KEY (account_id) REFERENCES banking.account (account_id)
        ON DELETE RESTRICT,
    CONSTRAINT fk_transaction_beneficiary
        FOREIGN KEY (beneficiary_id) REFERENCES banking.beneficiary (beneficiary_id)
        ON DELETE RESTRICT,
    CONSTRAINT ck_transaction_amount_positive CHECK (amount > 0.00),
    CONSTRAINT ck_transaction_currency_iso4217 CHECK (currency ~ '^[A-Z]{3}$'),
    CONSTRAINT ck_transaction_type
        CHECK (transaction_type IN ('DEBIT', 'CREDIT', 'WIRE', 'TRANSFER')),
    CONSTRAINT ck_transaction_status
        CHECK (status IN ('PENDING', 'COMPLETED', 'FAILED', 'REVERSED'))
);

-- 8. Card (Payment cards linked to client accounts; PCI-DSS Req. 3 encrypted PAN)
--    Intentional Hardening Deviation from Phase 1 CDM (`Card.enc_cvv_hash`):
--    `enc_cvv_hash` is intentionally omitted per PCI-DSS v4.0 Req. 3.3.1
--    (SAD/CVV/CVC2 must NEVER be stored post-authorization, even hashed).
CREATE TABLE IF NOT EXISTS banking.card (
    card_id          BIGINT GENERATED ALWAYS AS IDENTITY,
    account_id       BIGINT NOT NULL,
    enc_card_number  BYTEA NOT NULL,
    card_last4       CHAR(4),
    card_type        VARCHAR(20) NOT NULL,
    expiry_date      DATE NOT NULL,
    is_active        BOOLEAN NOT NULL DEFAULT TRUE,
    created_at       TIMESTAMPTZ NOT NULL DEFAULT now(),

    CONSTRAINT pk_card PRIMARY KEY (card_id),
    CONSTRAINT fk_card_account
        FOREIGN KEY (account_id) REFERENCES banking.account (account_id)
        ON DELETE RESTRICT,
    CONSTRAINT ck_card_last4
        CHECK (card_last4 IS NULL OR card_last4 ~ '^[0-9]{4}$'),
    CONSTRAINT ck_card_type
        CHECK (card_type IN ('VISA', 'MASTERCARD', 'DEBIT', 'GOLD', 'PLATINUM'))
);

-- 9. KycDocument (KYC identity document metadata & encrypted vault paths)
CREATE TABLE IF NOT EXISTS banking.kyc_document (
    kyc_id               BIGINT GENERATED ALWAYS AS IDENTITY,
    client_id            BIGINT NOT NULL,
    document_type        VARCHAR(50) NOT NULL,
    enc_file_path        BYTEA NOT NULL,
    verification_status  VARCHAR(20) NOT NULL DEFAULT 'PENDING',
    verified_at          TIMESTAMPTZ,
    expires_at           TIMESTAMPTZ,
    created_at           TIMESTAMPTZ NOT NULL DEFAULT now(),

    CONSTRAINT pk_kyc_document PRIMARY KEY (kyc_id),
    CONSTRAINT fk_kyc_document_client
        FOREIGN KEY (client_id) REFERENCES banking.client (client_id)
        ON DELETE RESTRICT,
    CONSTRAINT ck_kyc_document_type
        CHECK (document_type IN ('CIN', 'PASSPORT', 'UTILITY_BILL', 'PROOF_OF_ADDRESS', 'INCOME_PROOF')),
    CONSTRAINT ck_kyc_verification_status
        CHECK (verification_status IN ('PENDING', 'VERIFIED', 'REJECTED', 'EXPIRED')),
    CONSTRAINT ck_kyc_expiry_window
        CHECK (expires_at IS NULL OR verified_at IS NULL OR expires_at > verified_at)
);

-- =============================================================================
-- SCHEMA 2: iam (Authentication, MFA, Sessions & RBAC Catalog — 6 Tables)
-- =============================================================================

-- 10. AppUser (CDM `User`; zero plaintext password or MFA secret columns)
CREATE TABLE IF NOT EXISTS iam.app_user (
    user_id            BIGINT GENERATED ALWAYS AS IDENTITY,
    actor_id           UUID NOT NULL DEFAULT gen_random_uuid(),
    client_id          BIGINT,
    employee_id        BIGINT,
    username           VARCHAR(50) NOT NULL,
    email              VARCHAR(100),
    enc_password_hash  TEXT NOT NULL,
    mfa_enabled        BOOLEAN NOT NULL DEFAULT TRUE,
    enc_mfa_secret     BYTEA,
    failed_attempts    INTEGER NOT NULL DEFAULT 0,
    is_locked          BOOLEAN NOT NULL DEFAULT FALSE,
    locked_until       TIMESTAMPTZ,
    last_login_at      TIMESTAMPTZ,
    created_at         TIMESTAMPTZ NOT NULL DEFAULT now(),

    CONSTRAINT pk_app_user PRIMARY KEY (user_id),
    CONSTRAINT uq_app_user_actor_id UNIQUE (actor_id),
    CONSTRAINT uq_app_user_username UNIQUE (username),
    CONSTRAINT uq_app_user_email UNIQUE (email),
    CONSTRAINT uq_app_user_client_id UNIQUE (client_id),
    CONSTRAINT uq_app_user_employee_id UNIQUE (employee_id),
    CONSTRAINT fk_app_user_client
        FOREIGN KEY (client_id) REFERENCES banking.client (client_id)
        ON DELETE RESTRICT,
    CONSTRAINT fk_app_user_employee
        FOREIGN KEY (employee_id) REFERENCES banking.employee (employee_id)
        ON DELETE RESTRICT,
    CONSTRAINT ck_app_user_single_principal
        CHECK (NOT (client_id IS NOT NULL AND employee_id IS NOT NULL)),
    CONSTRAINT ck_app_user_failed_attempts_non_negative
        CHECK (failed_attempts >= 0)
);

-- 11. Role (Named RBAC roles)
CREATE TABLE IF NOT EXISTS iam.role (
    role_id      BIGINT GENERATED ALWAYS AS IDENTITY,
    role_name    VARCHAR(50) NOT NULL,
    description  VARCHAR(255),
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now(),

    CONSTRAINT pk_role PRIMARY KEY (role_id),
    CONSTRAINT uq_role_name UNIQUE (role_name)
);

-- 12. Permission (Granular application RBAC privileges)
CREATE TABLE IF NOT EXISTS iam.permission (
    permission_id    BIGINT GENERATED ALWAYS AS IDENTITY,
    permission_name  VARCHAR(100) NOT NULL,
    resource         VARCHAR(100) NOT NULL,
    action           VARCHAR(20) NOT NULL,
    description      VARCHAR(255),

    CONSTRAINT pk_permission PRIMARY KEY (permission_id),
    CONSTRAINT uq_permission_name UNIQUE (permission_name),
    CONSTRAINT ck_permission_action
        CHECK (action IN ('READ', 'WRITE', 'DELETE', 'EXECUTE'))
);

-- 13. RoleUser (Associative M:N mapping Role <-> AppUser, alphabetical per Rule 10)
CREATE TABLE IF NOT EXISTS iam.role_user (
    role_id      BIGINT NOT NULL,
    user_id      BIGINT NOT NULL,
    assigned_at  TIMESTAMPTZ NOT NULL DEFAULT now(),

    CONSTRAINT pk_role_user PRIMARY KEY (role_id, user_id),
    CONSTRAINT fk_role_user_role
        FOREIGN KEY (role_id) REFERENCES iam.role (role_id)
        ON DELETE CASCADE,
    CONSTRAINT fk_role_user_app_user
        FOREIGN KEY (user_id) REFERENCES iam.app_user (user_id)
        ON DELETE CASCADE
);

-- 14. PermissionRole (Associative M:N mapping Permission <-> Role, alphabetical per Rule 10)
CREATE TABLE IF NOT EXISTS iam.permission_role (
    permission_id  BIGINT NOT NULL,
    role_id        BIGINT NOT NULL,
    granted_at     TIMESTAMPTZ NOT NULL DEFAULT now(),

    CONSTRAINT pk_permission_role PRIMARY KEY (permission_id, role_id),
    CONSTRAINT fk_permission_role_permission
        FOREIGN KEY (permission_id) REFERENCES iam.permission (permission_id)
        ON DELETE CASCADE,
    CONSTRAINT fk_permission_role_role
        FOREIGN KEY (role_id) REFERENCES iam.role (role_id)
        ON DELETE CASCADE
);

-- 15. Session (JWT / refresh token lifecycle and revocation tracking)
CREATE TABLE IF NOT EXISTS iam.session (
    session_id      BIGINT GENERATED ALWAYS AS IDENTITY,
    user_id         BIGINT NOT NULL,
    enc_token_hash  TEXT NOT NULL,
    ip_address      INET NOT NULL,
    user_agent      VARCHAR(255),
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    expires_at      TIMESTAMPTZ NOT NULL,
    is_revoked      BOOLEAN NOT NULL DEFAULT FALSE,

    CONSTRAINT pk_session PRIMARY KEY (session_id),
    CONSTRAINT uq_session_enc_token_hash UNIQUE (enc_token_hash),
    CONSTRAINT fk_session_app_user
        FOREIGN KEY (user_id) REFERENCES iam.app_user (user_id)
        ON DELETE RESTRICT,
    CONSTRAINT ck_session_expiry_after_creation CHECK (expires_at > created_at)
);

-- Idempotent migration guard for existing databases created with ON DELETE CASCADE
DO $$
BEGIN
    IF EXISTS (
        SELECT 1
        FROM pg_catalog.pg_constraint
        WHERE conname = 'fk_session_app_user'
          AND conrelid = 'iam.session'::regclass
          AND confdeltype <> 'r'
    ) THEN
        ALTER TABLE iam.session DROP CONSTRAINT fk_session_app_user;
        ALTER TABLE iam.session
            ADD CONSTRAINT fk_session_app_user
            FOREIGN KEY (user_id) REFERENCES iam.app_user (user_id)
            ON DELETE RESTRICT;
    END IF;
END $$;

-- =============================================================================
-- SCHEMA 3: audit (Immutable WORM Audit Ledger & SOC Incidents — 2 Tables)
-- =============================================================================

-- 16. AuditLog (Append-only hash-chained event ledger; pseudonymized `actor_id` only)
CREATE TABLE IF NOT EXISTS audit.audit_log (
    log_id         BIGINT GENERATED ALWAYS AS IDENTITY,
    actor_id       UUID NOT NULL,
    action_type    VARCHAR(50) NOT NULL,
    target_entity  VARCHAR(50),
    target_id      BIGINT,
    old_value      JSONB,
    new_value      JSONB,
    ip_address     INET,
    previous_hash  CHAR(64) NOT NULL,
    enc_log_hash   CHAR(64) NOT NULL,
    created_at     TIMESTAMPTZ NOT NULL DEFAULT now(),

    CONSTRAINT pk_audit_log PRIMARY KEY (log_id),
    CONSTRAINT ck_audit_log_previous_hash_hex
        CHECK (previous_hash ~ '^[0-9a-f]{64}$'),
    CONSTRAINT ck_audit_log_enc_log_hash_hex
        CHECK (enc_log_hash ~ '^[0-9a-f]{64}$')
);

-- 17. Incident (SOC security alerts & incident response lifecycle)
CREATE TABLE IF NOT EXISTS audit.incident (
    incident_id  BIGINT GENERATED ALWAYS AS IDENTITY,
    employee_id  BIGINT,
    actor_id     UUID,
    title        VARCHAR(150) NOT NULL,
    severity     VARCHAR(20) NOT NULL,
    status       VARCHAR(30) NOT NULL DEFAULT 'OPEN',
    description  TEXT NOT NULL,
    detected_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    resolved_at  TIMESTAMPTZ,

    CONSTRAINT pk_incident PRIMARY KEY (incident_id),
    CONSTRAINT fk_incident_employee
        FOREIGN KEY (employee_id) REFERENCES banking.employee (employee_id)
        ON DELETE RESTRICT,
    CONSTRAINT ck_incident_severity
        CHECK (severity IN ('LOW', 'MEDIUM', 'HIGH', 'CRITICAL')),
    CONSTRAINT ck_incident_status
        CHECK (status IN ('OPEN', 'INVESTIGATING', 'CONTAINED', 'CLOSED')),
    CONSTRAINT ck_incident_resolution_window
        CHECK (resolved_at IS NULL OR resolved_at >= detected_at)
);

-- =============================================================================
-- Performance & Security Query Indexes (Named per Naming Convention Rule 11)
-- =============================================================================
CREATE INDEX IF NOT EXISTS idx_account_client_id
    ON banking.account (client_id);
CREATE INDEX IF NOT EXISTS idx_account_agency_id
    ON banking.account (agency_id);
CREATE INDEX IF NOT EXISTS idx_transaction_account_created
    ON banking.transaction (account_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_transaction_beneficiary_id
    ON banking.transaction (beneficiary_id);
CREATE INDEX IF NOT EXISTS idx_card_account_id
    ON banking.card (account_id);
CREATE INDEX IF NOT EXISTS idx_kyc_document_client_id
    ON banking.kyc_document (client_id);
CREATE INDEX IF NOT EXISTS idx_beneficiary_client_id
    ON banking.beneficiary (client_id);
CREATE INDEX IF NOT EXISTS idx_employee_agency_id
    ON banking.employee (agency_id);

CREATE INDEX IF NOT EXISTS idx_session_user_id_active
    ON iam.session (user_id, expires_at) WHERE is_revoked = FALSE;
CREATE INDEX IF NOT EXISTS idx_app_user_locked
    ON iam.app_user (is_locked, locked_until) WHERE is_locked = TRUE;

CREATE INDEX IF NOT EXISTS idx_audit_log_created_at
    ON audit.audit_log (created_at DESC);
CREATE INDEX IF NOT EXISTS idx_audit_log_actor_id
    ON audit.audit_log (actor_id);
CREATE INDEX IF NOT EXISTS idx_incident_status_severity
    ON audit.incident (status, severity);
