-- =============================================================================
-- SecureBank Lab — Least-Privilege RBAC & Separation of Duties
-- =============================================================================
-- Target Database : securebank (PostgreSQL 15+)
-- Prerequisites   : 03_database_core/01_core_tables.sql executed as schema owner (`postgres`)
--
-- Compliance & GRC Mapping:
--   - ISO/IEC 27001:2022 : A.5.15 (Access control)
--                          A.5.18 (Access rights)
--                          A.8.2  (Privileged access rights)
--   - PCI-DSS v4.0       : Req. 7.2 (Access to system components/data restricted
--                                    to least privilege & job classification)
--                          Req. 7.3 (Access control system set to deny all)
--   - RGPD (EU 2016/679) : Art. 32 (Security of processing — access control)
--   - Moroccan Law 09-08 : Art. 23 (Security & confidentiality of personal data)
--
-- Credential Provisioning (Zero Hardcoded Secrets):
--   - NO plaintext passwords appear anywhere in this script.
--   - Lab / CI bootstrap example via `psql -v` variables (never committed):
--       psql -h localhost -U postgres -d securebank \
--            -v pw_api="..." -c "ALTER ROLE svc_api WITH PASSWORD :'pw_api';"
--   - Production / Phase 4+ deployment uses HashiCorp Vault PostgreSQL secrets
--     engine (dynamic short-lived credentials rotated over mTLS port 8200).
--
-- Role Architecture:
--   - NOLOGIN Group Roles (Holders of privileges):
--       * role_app_api      : Core banking FastAPI operational tier
--       * role_iam_auth     : Dedicated IAM / JWT / MFA / Session service tier
--       * role_branch_staff : Agency employee KYC & client-support operations
--       * role_soc_readonly : SOC Analyst read-only audit/incident inspection
--       * role_audit_writer : WORM append-only log & incident writer
--   - LOGIN Service Roles (Members of exactly one group role):
--       * svc_api, svc_iam, svc_branch, svc_soc, svc_audit
-- =============================================================================

-- =============================================================================
-- 1. Idempotent Creation & Attribute Hardening of Group (NOLOGIN) & Service Roles
-- =============================================================================
DO $$
DECLARE
    v_role TEXT;
    v_group_roles TEXT[] := ARRAY[
        'role_app_api',
        'role_iam_auth',
        'role_branch_staff',
        'role_soc_readonly',
        'role_audit_writer'
    ];
    v_svc_roles TEXT[] := ARRAY[
        'svc_api',
        'svc_iam',
        'svc_branch',
        'svc_soc',
        'svc_audit'
    ];
BEGIN
    FOREACH v_role IN ARRAY v_group_roles LOOP
        IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = v_role) THEN
            EXECUTE format(
                'CREATE ROLE %I NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS CONNECTION LIMIT -1',
                v_role
            );
        END IF;
        EXECUTE format(
            'ALTER ROLE %I NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE INHERIT NOREPLICATION NOBYPASSRLS CONNECTION LIMIT -1',
            v_role
        );
    END LOOP;

    FOREACH v_role IN ARRAY v_svc_roles LOOP
        IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = v_role) THEN
            EXECUTE format(
                'CREATE ROLE %I LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE INHERIT NOREPLICATION NOBYPASSRLS CONNECTION LIMIT 20',
                v_role
            );
        END IF;
        EXECUTE format(
            'ALTER ROLE %I LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE INHERIT NOREPLICATION NOBYPASSRLS',
            v_role
        );
    END LOOP;
END $$;

-- Tight per-service connection caps (DoS / connection exhaustion defense)
ALTER ROLE svc_api    CONNECTION LIMIT 50;
ALTER ROLE svc_iam    CONNECTION LIMIT 30;
ALTER ROLE svc_branch CONNECTION LIMIT 25;
ALTER ROLE svc_soc    CONNECTION LIMIT 10;
ALTER ROLE svc_audit  CONNECTION LIMIT 15;

-- Explicit search_path pinning on all service roles (prevents search_path hijacking)
ALTER ROLE svc_api    SET search_path = banking, pg_temp;
ALTER ROLE svc_iam    SET search_path = iam, pg_temp;
ALTER ROLE svc_branch SET search_path = banking, pg_temp;
ALTER ROLE svc_soc    SET search_path = audit, pg_temp;
ALTER ROLE svc_audit  SET search_path = audit, pg_temp;

-- Enforce strict 1-to-1 group membership on re-runs
REVOKE role_app_api, role_iam_auth, role_branch_staff, role_soc_readonly, role_audit_writer
    FROM svc_api, svc_iam, svc_branch, svc_soc, svc_audit;

-- Bind each LOGIN service role to its single corresponding NOLOGIN group role
GRANT role_app_api      TO svc_api;
GRANT role_iam_auth     TO svc_iam;
GRANT role_branch_staff TO svc_branch;
GRANT role_soc_readonly TO svc_soc;
GRANT role_audit_writer TO svc_audit;

-- =============================================================================
-- 2. Explicit `PUBLIC` Lockdown & Idempotent Privilege Reset (Deny-by-Default)
-- =============================================================================
REVOKE ALL ON DATABASE securebank FROM PUBLIC;
REVOKE ALL ON SCHEMA public       FROM PUBLIC;
REVOKE ALL ON SCHEMA banking      FROM PUBLIC;
REVOKE ALL ON SCHEMA iam          FROM PUBLIC;
REVOKE ALL ON SCHEMA audit        FROM PUBLIC;

REVOKE ALL ON ALL TABLES    IN SCHEMA public, banking, iam, audit FROM PUBLIC;
REVOKE ALL ON ALL SEQUENCES IN SCHEMA public, banking, iam, audit FROM PUBLIC;
REVOKE ALL ON ALL FUNCTIONS IN SCHEMA public, banking, iam, audit FROM PUBLIC;

-- Reset grants on our managed roles before re-applying exact least-privilege grants
REVOKE ALL ON DATABASE securebank FROM role_app_api, role_iam_auth, role_branch_staff, role_soc_readonly, role_audit_writer, svc_api, svc_iam, svc_branch, svc_soc, svc_audit;
REVOKE ALL ON SCHEMA banking, iam, audit FROM role_app_api, role_iam_auth, role_branch_staff, role_soc_readonly, role_audit_writer, svc_api, svc_iam, svc_branch, svc_soc, svc_audit;
REVOKE ALL ON ALL TABLES IN SCHEMA banking, iam, audit FROM role_app_api, role_iam_auth, role_branch_staff, role_soc_readonly, role_audit_writer, svc_api, svc_iam, svc_branch, svc_soc, svc_audit;
REVOKE ALL ON ALL SEQUENCES IN SCHEMA banking, iam, audit FROM role_app_api, role_iam_auth, role_branch_staff, role_soc_readonly, role_audit_writer, svc_api, svc_iam, svc_branch, svc_soc, svc_audit;
REVOKE ALL ON ALL FUNCTIONS IN SCHEMA banking, iam, audit FROM role_app_api, role_iam_auth, role_branch_staff, role_soc_readonly, role_audit_writer, svc_api, svc_iam, svc_branch, svc_soc, svc_audit;

-- =============================================================================
-- 3. Default Privileges Hardening (Prevent Future Schema Leaks to `PUBLIC`)
-- =============================================================================
ALTER DEFAULT PRIVILEGES FOR ROLE postgres IN SCHEMA banking REVOKE ALL ON TABLES    FROM PUBLIC;
ALTER DEFAULT PRIVILEGES FOR ROLE postgres IN SCHEMA banking REVOKE ALL ON SEQUENCES FROM PUBLIC;
ALTER DEFAULT PRIVILEGES FOR ROLE postgres IN SCHEMA banking REVOKE ALL ON FUNCTIONS FROM PUBLIC;

ALTER DEFAULT PRIVILEGES FOR ROLE postgres IN SCHEMA iam REVOKE ALL ON TABLES    FROM PUBLIC;
ALTER DEFAULT PRIVILEGES FOR ROLE postgres IN SCHEMA iam REVOKE ALL ON SEQUENCES FROM PUBLIC;
ALTER DEFAULT PRIVILEGES FOR ROLE postgres IN SCHEMA iam REVOKE ALL ON FUNCTIONS FROM PUBLIC;

ALTER DEFAULT PRIVILEGES FOR ROLE postgres IN SCHEMA audit REVOKE ALL ON TABLES    FROM PUBLIC;
ALTER DEFAULT PRIVILEGES FOR ROLE postgres IN SCHEMA audit REVOKE ALL ON SEQUENCES FROM PUBLIC;
ALTER DEFAULT PRIVILEGES FOR ROLE postgres IN SCHEMA audit REVOKE ALL ON FUNCTIONS FROM PUBLIC;

-- =============================================================================
-- 4. Least-Privilege Grants Mapped to `01_core_tables.sql`
-- =============================================================================

-- -----------------------------------------------------------------------------
-- 4.1 role_app_api (svc_api): Core Banking API Operational Tier
--     - NO DELETE on any financial or KYC table
--     - ZERO access to `iam.*` (passwords/MFA/sessions) or `audit.*`
-- -----------------------------------------------------------------------------
GRANT CONNECT ON DATABASE securebank TO role_app_api;
GRANT USAGE ON SCHEMA banking TO role_app_api;

GRANT SELECT, INSERT, UPDATE ON
    banking.client,
    banking.account,
    banking.beneficiary,
    banking.transaction,
    banking.card,
    banking.kyc_document
TO role_app_api;

GRANT SELECT ON
    banking.agency,
    banking.product
TO role_app_api;

GRANT SELECT (
    employee_id,
    agency_id,
    employee_code,
    first_name,
    last_name,
    role_title,
    created_at
) ON banking.employee TO role_app_api;

GRANT USAGE, SELECT ON SEQUENCE
    banking.client_client_id_seq,
    banking.account_account_id_seq,
    banking.beneficiary_beneficiary_id_seq,
    banking.transaction_transaction_id_seq,
    banking.card_card_id_seq,
    banking.kyc_document_kyc_id_seq
TO role_app_api;

-- -----------------------------------------------------------------------------
-- 4.2 role_iam_auth (svc_iam): Dedicated IAM, MFA & Session Tier
--     - Scoped strictly to `iam.*` identity/session/RBAC tables
--     - ZERO access to `banking.*` (balances, PANs, IBANs) or `audit.*`
-- -----------------------------------------------------------------------------
GRANT CONNECT ON DATABASE securebank TO role_iam_auth;
GRANT USAGE ON SCHEMA iam TO role_iam_auth;

GRANT SELECT, INSERT, UPDATE ON
    iam.app_user,
    iam.session,
    iam.role_user
TO role_iam_auth;

GRANT SELECT ON
    iam.role,
    iam.permission,
    iam.permission_role
TO role_iam_auth;

GRANT USAGE, SELECT ON SEQUENCE
    iam.app_user_user_id_seq,
    iam.session_session_id_seq
TO role_iam_auth;

-- -----------------------------------------------------------------------------
-- 4.3 role_branch_staff (svc_branch): Agency Staff & KYC Operations
--     - Scoped SELECT on operational banking tables (excluding `banking.card`,
--       `banking.employee.enc_salary`, and client raw encrypted identity docs)
--     - Scoped column-level UPDATE strictly on client contact & KYC verification
--     - ZERO access to `enc_card_number`, `enc_mfa_secret`, `iam.*`, `audit.*`,
--       and ZERO DELETE anywhere
-- -----------------------------------------------------------------------------
GRANT CONNECT ON DATABASE securebank TO role_branch_staff;
GRANT USAGE ON SCHEMA banking TO role_branch_staff;

GRANT SELECT ON
    banking.agency,
    banking.product,
    banking.transaction
TO role_branch_staff;

GRANT SELECT (
    account_id,
    client_id,
    agency_id,
    product_id,
    account_number,
    balance,
    currency,
    account_type,
    status,
    created_at
) ON banking.account TO role_branch_staff;

GRANT SELECT (
    beneficiary_id,
    client_id,
    name,
    bank_name,
    is_active,
    created_at
) ON banking.beneficiary TO role_branch_staff;

GRANT SELECT (
    client_id,
    actor_id,
    first_name,
    last_name,
    email,
    phone,
    is_active,
    created_at
) ON banking.client TO role_branch_staff;

GRANT UPDATE (
    email,
    phone,
    is_active
) ON banking.client TO role_branch_staff;

GRANT SELECT (
    kyc_id,
    client_id,
    document_type,
    verification_status,
    verified_at,
    expires_at,
    created_at
) ON banking.kyc_document TO role_branch_staff;

GRANT UPDATE (
    verification_status,
    verified_at,
    expires_at
) ON banking.kyc_document TO role_branch_staff;

-- -----------------------------------------------------------------------------
-- 4.4 role_soc_readonly (svc_soc): SOC Analyst Read-Only Audit Investigation
--     - Strictly SELECT on `audit.audit_log` and `audit.incident`
--     - Conditional grant block guards future views created in `06_masked_views.sql`
--     - ZERO INSERT/UPDATE/DELETE anywhere; ZERO SELECT on `banking.*` or `iam.*`
-- -----------------------------------------------------------------------------
GRANT CONNECT ON DATABASE securebank TO role_soc_readonly;
GRANT USAGE ON SCHEMA audit TO role_soc_readonly;

DO $$
BEGIN
    IF to_regclass('audit.audit_log') IS NOT NULL THEN
        EXECUTE 'GRANT SELECT ON audit.audit_log TO role_soc_readonly';
    END IF;
    IF to_regclass('audit.incident') IS NOT NULL THEN
        EXECUTE 'GRANT SELECT ON audit.incident TO role_soc_readonly';
    END IF;
END $$;

-- -----------------------------------------------------------------------------
-- 4.5 role_audit_writer (svc_audit): WORM Append-Only Audit & Incident Sink
--     - Strictly INSERT + sequence USAGE on `audit.audit_log` and `audit.incident`
--     - ZERO UPDATE, DELETE, or TRUNCATE on `audit.*`
--     - ZERO access to `banking.*` or `iam.*`
-- -----------------------------------------------------------------------------
GRANT CONNECT ON DATABASE securebank TO role_audit_writer;
GRANT USAGE ON SCHEMA audit TO role_audit_writer;

DO $$
BEGIN
    IF to_regclass('audit.audit_log') IS NOT NULL THEN
        EXECUTE 'GRANT INSERT ON audit.audit_log TO role_audit_writer';
        EXECUTE 'GRANT USAGE ON SEQUENCE audit.audit_log_log_id_seq TO role_audit_writer';
    END IF;
    IF to_regclass('audit.incident') IS NOT NULL THEN
        EXECUTE 'GRANT INSERT ON audit.incident TO role_audit_writer';
        EXECUTE 'GRANT USAGE ON SEQUENCE audit.incident_incident_id_seq TO role_audit_writer';
    END IF;
END $$;

-- Explicit TRUNCATE lockdown on WORM audit tables across all 10 managed roles
DO $$
BEGIN
    IF to_regclass('audit.audit_log') IS NOT NULL THEN
        EXECUTE 'REVOKE TRUNCATE ON audit.audit_log FROM PUBLIC, role_app_api, role_iam_auth, role_branch_staff, role_soc_readonly, role_audit_writer, svc_api, svc_iam, svc_branch, svc_soc, svc_audit';
    END IF;
    IF to_regclass('audit.incident') IS NOT NULL THEN
        EXECUTE 'REVOKE TRUNCATE ON audit.incident FROM PUBLIC, role_app_api, role_iam_auth, role_branch_staff, role_soc_readonly, role_audit_writer, svc_api, svc_iam, svc_branch, svc_soc, svc_audit';
    END IF;
END $$;
