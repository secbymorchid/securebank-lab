-- Rebuild the service grants in the securebank lab database.
-- Reapply scripts 05 through 07 after this reset for their function and view grants.
-- CI supplies login passwords separately.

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
            -- Apply the same final attributes to new and existing groups below.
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

-- Budget separate connection limits for each service.
ALTER ROLE svc_api    CONNECTION LIMIT 50;
ALTER ROLE svc_iam    CONNECTION LIMIT 30;
ALTER ROLE svc_branch CONNECTION LIMIT 25;
ALTER ROLE svc_soc    CONNECTION LIMIT 10;
ALTER ROLE svc_audit  CONNECTION LIMIT 15;

ALTER ROLE svc_api    SET search_path = banking, pg_temp;
ALTER ROLE svc_iam    SET search_path = iam, pg_temp;
ALTER ROLE svc_branch SET search_path = banking, pg_temp;
ALTER ROLE svc_soc    SET search_path = audit, pg_temp;
ALTER ROLE svc_audit  SET search_path = audit, pg_temp;

-- Reapplying this script must also remove obsolete service memberships.
REVOKE role_app_api, role_iam_auth, role_branch_staff, role_soc_readonly, role_audit_writer
    FROM svc_api, svc_iam, svc_branch, svc_soc, svc_audit;

GRANT role_app_api      TO svc_api;
GRANT role_iam_auth     TO svc_iam;
GRANT role_branch_staff TO svc_branch;
GRANT role_soc_readonly TO svc_soc;
GRANT role_audit_writer TO svc_audit;

-- Start from explicit grants for each service.
REVOKE ALL ON DATABASE securebank FROM PUBLIC;
REVOKE ALL ON SCHEMA public  FROM PUBLIC;
REVOKE ALL ON SCHEMA banking FROM PUBLIC;
REVOKE ALL ON SCHEMA iam     FROM PUBLIC;
REVOKE ALL ON SCHEMA audit   FROM PUBLIC;

REVOKE ALL ON ALL TABLES    IN SCHEMA public, banking, iam, audit FROM PUBLIC;
REVOKE ALL ON ALL SEQUENCES IN SCHEMA public, banking, iam, audit FROM PUBLIC;
REVOKE ALL ON ALL FUNCTIONS IN SCHEMA public, banking, iam, audit FROM PUBLIC;

-- Reset previous grants before rebuilding the role permissions.
REVOKE ALL ON DATABASE securebank FROM role_app_api, role_iam_auth, role_branch_staff, role_soc_readonly, role_audit_writer, svc_api, svc_iam, svc_branch, svc_soc, svc_audit;
REVOKE ALL ON SCHEMA banking, iam, audit FROM role_app_api, role_iam_auth, role_branch_staff, role_soc_readonly, role_audit_writer, svc_api, svc_iam, svc_branch, svc_soc, svc_audit;
REVOKE ALL ON ALL TABLES IN SCHEMA banking, iam, audit FROM role_app_api, role_iam_auth, role_branch_staff, role_soc_readonly, role_audit_writer, svc_api, svc_iam, svc_branch, svc_soc, svc_audit;
REVOKE ALL ON ALL SEQUENCES IN SCHEMA banking, iam, audit FROM role_app_api, role_iam_auth, role_branch_staff, role_soc_readonly, role_audit_writer, svc_api, svc_iam, svc_branch, svc_soc, svc_audit;
REVOKE ALL ON ALL FUNCTIONS IN SCHEMA banking, iam, audit FROM role_app_api, role_iam_auth, role_branch_staff, role_soc_readonly, role_audit_writer, svc_api, svc_iam, svc_branch, svc_soc, svc_audit;

-- Default privileges apply only to objects created by the named owner.
ALTER DEFAULT PRIVILEGES FOR ROLE postgres IN SCHEMA banking REVOKE ALL ON TABLES FROM PUBLIC;
ALTER DEFAULT PRIVILEGES FOR ROLE postgres IN SCHEMA banking REVOKE ALL ON SEQUENCES FROM PUBLIC;
ALTER DEFAULT PRIVILEGES FOR ROLE postgres IN SCHEMA banking REVOKE ALL ON FUNCTIONS FROM PUBLIC;

ALTER DEFAULT PRIVILEGES FOR ROLE postgres IN SCHEMA iam REVOKE ALL ON TABLES FROM PUBLIC;
ALTER DEFAULT PRIVILEGES FOR ROLE postgres IN SCHEMA iam REVOKE ALL ON SEQUENCES FROM PUBLIC;
ALTER DEFAULT PRIVILEGES FOR ROLE postgres IN SCHEMA iam REVOKE ALL ON FUNCTIONS FROM PUBLIC;

ALTER DEFAULT PRIVILEGES FOR ROLE postgres IN SCHEMA audit REVOKE ALL ON TABLES FROM PUBLIC;
ALTER DEFAULT PRIVILEGES FOR ROLE postgres IN SCHEMA audit REVOKE ALL ON SEQUENCES FROM PUBLIC;
ALTER DEFAULT PRIVILEGES FOR ROLE postgres IN SCHEMA audit REVOKE ALL ON FUNCTIONS FROM PUBLIC;


-- The API can change selected banking records without a DELETE grant.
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

GRANT SELECT ON banking.agency, banking.product TO role_app_api;

-- List the permitted employee fields so salary stays out of scope.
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


-- The login service checks credentials without reading banking records.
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

GRANT USAGE, SELECT ON SEQUENCE iam.app_user_user_id_seq, iam.session_session_id_seq TO role_iam_auth;


-- Script 06 adds the card columns needed by the masked branch view.
GRANT CONNECT ON DATABASE securebank TO role_branch_staff;
GRANT USAGE ON SCHEMA banking TO role_branch_staff;

GRANT SELECT ON banking.agency, banking.product, banking.transaction TO role_branch_staff;

GRANT SELECT (
    account_id, client_id, agency_id, product_id, account_number,
    balance, currency, account_type, status, created_at
) ON banking.account TO role_branch_staff;

GRANT SELECT (beneficiary_id, client_id, name, bank_name, is_active, created_at)
    ON banking.beneficiary TO role_branch_staff;

GRANT SELECT (client_id, actor_id, first_name, last_name, email, phone, is_active, created_at)
    ON banking.client TO role_branch_staff;
GRANT UPDATE (email, phone, is_active) ON banking.client TO role_branch_staff;

-- Staff can update the verification result without reading enc_file_path.
GRANT SELECT (
    kyc_id,
    client_id,
    document_type,
    verification_status,
    verified_at,
    expires_at,
    created_at
) ON banking.kyc_document TO role_branch_staff;
GRANT UPDATE (verification_status, verified_at, expires_at) ON banking.kyc_document TO role_branch_staff;


-- Script 06 grants access to the SOC views.
GRANT CONNECT ON DATABASE securebank TO role_soc_readonly;
GRANT USAGE ON SCHEMA audit TO role_soc_readonly;

-- Skip tables that have yet to be installed.
DO $$
BEGIN
    IF to_regclass('audit.audit_log') IS NOT NULL THEN
        EXECUTE 'GRANT SELECT ON audit.audit_log TO role_soc_readonly';
    END IF;
    IF to_regclass('audit.incident') IS NOT NULL THEN
        EXECUTE 'GRANT SELECT ON audit.incident TO role_soc_readonly';
    END IF;
END $$;


-- The writer can append entries. A separate role reads them.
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

-- Revoke TRUNCATE separately from row-level write privileges.
DO $$
BEGIN
    IF to_regclass('audit.audit_log') IS NOT NULL THEN
        EXECUTE 'REVOKE TRUNCATE ON audit.audit_log FROM PUBLIC, role_app_api, role_iam_auth, role_branch_staff, role_soc_readonly, role_audit_writer, svc_api, svc_iam, svc_branch, svc_soc, svc_audit';
    END IF;
    IF to_regclass('audit.incident') IS NOT NULL THEN
        EXECUTE 'REVOKE TRUNCATE ON audit.incident FROM PUBLIC, role_app_api, role_iam_auth, role_branch_staff, role_soc_readonly, role_audit_writer, svc_api, svc_iam, svc_branch, svc_soc, svc_audit';
    END IF;
END $$;
