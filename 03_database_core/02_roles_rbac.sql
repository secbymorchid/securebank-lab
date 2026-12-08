-- 02_roles_rbac.sql - roles and grants for securebank (PG 15+)
-- run as postgres after 01_core_tables.sql
-- NOTE: re-running this wipes function/view grants from 05, 06, 07 -- re-apply those right after
-- v1.4 2024-11-xx [TICKET-104]

-- passwords are set outside git (vault in prod, psql -v in CI)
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
            -- hmm, CREATE sets NOINHERIT then ALTER flips it to INHERIT; ask @sam before changing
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

-- cap pools per service so one noisy app doesn't exhaust max_connections
ALTER ROLE svc_api    CONNECTION LIMIT 50;
ALTER ROLE svc_iam    CONNECTION LIMIT 30;
ALTER ROLE svc_branch CONNECTION LIMIT 25;
ALTER ROLE svc_soc    CONNECTION LIMIT 10;
ALTER ROLE svc_audit  CONNECTION LIMIT 15;

alter role svc_api    set search_path = banking, pg_temp;
alter role svc_iam    set search_path = iam, pg_temp;
alter role svc_branch set search_path = banking, pg_temp;
alter role svc_soc    set search_path = audit, pg_temp;
alter role svc_audit  set search_path = audit, pg_temp;

-- clear any stray memberships before re-binding 1:1
REVOKE role_app_api, role_iam_auth, role_branch_staff, role_soc_readonly, role_audit_writer
    FROM svc_api, svc_iam, svc_branch, svc_soc, svc_audit;

grant role_app_api      to svc_api;
grant role_iam_auth     to svc_iam;
grant role_branch_staff to svc_branch;
grant role_soc_readonly to svc_soc;
grant role_audit_writer to svc_audit;

-- revoke default grants; PG leaves too much open to PUBLIC
REVOKE ALL ON DATABASE securebank FROM PUBLIC;
REVOKE ALL ON SCHEMA public  FROM PUBLIC;
REVOKE ALL ON SCHEMA banking FROM PUBLIC;
REVOKE ALL ON SCHEMA iam     FROM PUBLIC;
REVOKE ALL ON SCHEMA audit   FROM PUBLIC;

revoke all on all tables    in schema public, banking, iam, audit from PUBLIC;
revoke all on all sequences in schema public, banking, iam, audit from PUBLIC;
revoke all on all functions in schema public, banking, iam, audit from PUBLIC;

-- wipe and rebuild role grants on re-runs (see #218)
REVOKE ALL ON DATABASE securebank FROM role_app_api, role_iam_auth, role_branch_staff, role_soc_readonly, role_audit_writer, svc_api, svc_iam, svc_branch, svc_soc, svc_audit;
REVOKE ALL ON SCHEMA banking, iam, audit FROM role_app_api, role_iam_auth, role_branch_staff, role_soc_readonly, role_audit_writer, svc_api, svc_iam, svc_branch, svc_soc, svc_audit;
REVOKE ALL ON ALL TABLES IN SCHEMA banking, iam, audit FROM role_app_api, role_iam_auth, role_branch_staff, role_soc_readonly, role_audit_writer, svc_api, svc_iam, svc_branch, svc_soc, svc_audit;
REVOKE ALL ON ALL SEQUENCES IN SCHEMA banking, iam, audit FROM role_app_api, role_iam_auth, role_branch_staff, role_soc_readonly, role_audit_writer, svc_api, svc_iam, svc_branch, svc_soc, svc_audit;
REVOKE ALL ON ALL FUNCTIONS IN SCHEMA banking, iam, audit FROM role_app_api, role_iam_auth, role_branch_staff, role_soc_readonly, role_audit_writer, svc_api, svc_iam, svc_branch, svc_soc, svc_audit;

-- lock down anything postgres creates later in these schemas
ALTER DEFAULT PRIVILEGES FOR ROLE postgres IN SCHEMA banking REVOKE ALL ON TABLES FROM PUBLIC;
ALTER DEFAULT PRIVILEGES FOR ROLE postgres IN SCHEMA banking REVOKE ALL ON SEQUENCES FROM PUBLIC;
ALTER DEFAULT PRIVILEGES FOR ROLE postgres IN SCHEMA banking REVOKE ALL ON FUNCTIONS FROM PUBLIC;

ALTER DEFAULT PRIVILEGES FOR ROLE postgres IN SCHEMA iam REVOKE ALL ON TABLES FROM PUBLIC;
ALTER DEFAULT PRIVILEGES FOR ROLE postgres IN SCHEMA iam REVOKE ALL ON SEQUENCES FROM PUBLIC;
ALTER DEFAULT PRIVILEGES FOR ROLE postgres IN SCHEMA iam REVOKE ALL ON FUNCTIONS FROM PUBLIC;

ALTER DEFAULT PRIVILEGES FOR ROLE postgres IN SCHEMA audit REVOKE ALL ON TABLES FROM PUBLIC;
ALTER DEFAULT PRIVILEGES FOR ROLE postgres IN SCHEMA audit REVOKE ALL ON SEQUENCES FROM PUBLIC;
ALTER DEFAULT PRIVILEGES FOR ROLE postgres IN SCHEMA audit REVOKE ALL ON FUNCTIONS FROM PUBLIC;


-- api user can't touch iam or audit, and no DELETE on anything
grant connect on database securebank to role_app_api;
grant usage on schema banking to role_app_api;

GRANT SELECT, INSERT, UPDATE ON
    banking.client,
    banking.account,
    banking.beneficiary,
    banking.transaction,
    banking.card,
    banking.kyc_document
TO role_app_api;

GRANT SELECT ON banking.agency, banking.product TO role_app_api;

-- skips enc_salary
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


-- iam service stays in iam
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


-- branch staff: no card table, no enc_* columns, only contact + KYC updates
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

-- needed for the KYC screen [TICKET-142]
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


-- soc analysts: read-only on audit; 06_masked_views.sql adds the masked views later
GRANT CONNECT ON DATABASE securebank TO role_soc_readonly;
GRANT USAGE ON SCHEMA audit TO role_soc_readonly;

-- copied from the old bootstrap script; keeps this runnable if audit tables aren't up yet
DO $$
BEGIN
    IF to_regclass('audit.audit_log') IS NOT NULL THEN
        EXECUTE 'GRANT SELECT ON audit.audit_log TO role_soc_readonly';
    END IF;
    IF to_regclass('audit.incident') IS NOT NULL THEN
        EXECUTE 'GRANT SELECT ON audit.incident TO role_soc_readonly';
    END IF;
END $$;


-- audit log is insert-only; TODO: split when we partition audit_log
grant connect on database securebank to role_audit_writer;
grant usage on schema audit to role_audit_writer;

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

-- extra check against TRUNCATE even if someone messes with table grants later
DO $$
BEGIN
    IF to_regclass('audit.audit_log') IS NOT NULL THEN
        EXECUTE 'REVOKE TRUNCATE ON audit.audit_log FROM PUBLIC, role_app_api, role_iam_auth, role_branch_staff, role_soc_readonly, role_audit_writer, svc_api, svc_iam, svc_branch, svc_soc, svc_audit';
    END IF;
    IF to_regclass('audit.incident') IS NOT NULL THEN
        EXECUTE 'REVOKE TRUNCATE ON audit.incident FROM PUBLIC, role_app_api, role_iam_auth, role_branch_staff, role_soc_readonly, role_audit_writer, svc_api, svc_iam, svc_branch, svc_soc, svc_audit';
    END IF;
END $$;
