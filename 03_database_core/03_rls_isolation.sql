-- =============================================================================
-- SecureBank Lab — Fail-Closed Row-Level Security (RLS)
-- =============================================================================
-- Target Database : securebank (PostgreSQL 15+)
-- Prerequisites   : 03_database_core/01_core_tables.sql and 03_database_core/02_roles_rbac.sql
--
-- Compliance & GRC Mapping:
--   - ISO/IEC 27001:2022 : A.8.3  (Information access restriction)
--                          A.5.15 (Access control)
--   - PCI-DSS v4.0       : Req. 7.2 (Access restricted to least privilege & job need)
--   - RGPD (EU 2016/679) : Art. 25 (Data protection by design and by default)
--                          Art. 32 (Security of processing — tenant isolation)
--   - Moroccan Law 09-08 : Art. 23 (Security & confidentiality of personal data)
--
-- Session Context GUCs & Connection-Pool Safety (`SET LOCAL` Requirement):
--   FastAPI / IAM services MUST bind request identity strictly per transaction
--   using `SET LOCAL` (never session-wide `SET`), so PgBouncer / connection pools
--   cannot leak tenant or agency state across requests after `COMMIT`/`ROLLBACK`:
--     - app.current_client_id : BIGINT client_id of authenticated retail owner
--     - app.current_user_id   : BIGINT user_id of active IAM principal
--     - app.current_actor_id  : UUID pseudonymized actor_id of active principal
--     - app.current_agency_id : BIGINT branch agency_id for staff operations
--     - app.access_scope      : Optional scoped mode ('branch_kyc', 'directory_lookup')
--     - app.auth_lookup       : 'true' only during pre-session IAM credential lookup
--
-- Fail-Closed GUC Casting Rule:
--   All policies read GUCs via `current_setting('<guc>', true)` guarded with
--   a regex check (`~ '^[0-9]+$'` / UUID regex) before `::BIGINT` or `::UUID`
--   so unset, empty (''), or malformed GUCs evaluate safely to NULL (zero rows /
--   write rejected) without blowing up with SQLSTATE 22P02.
--   (See scratchpad/debug_rls_policy.sql for the earlier failed iterations.)
-- =============================================================================

-- =============================================================================
-- 1. Enable & Force Row-Level Security on Sensitive Tables
-- =============================================================================
ALTER TABLE banking.client       ENABLE ROW LEVEL SECURITY;
ALTER TABLE banking.client       FORCE  ROW LEVEL SECURITY;

ALTER TABLE banking.account      ENABLE ROW LEVEL SECURITY;
ALTER TABLE banking.account      FORCE  ROW LEVEL SECURITY;

ALTER TABLE banking.beneficiary  ENABLE ROW LEVEL SECURITY;
ALTER TABLE banking.beneficiary  FORCE  ROW LEVEL SECURITY;

ALTER TABLE banking.transaction  ENABLE ROW LEVEL SECURITY;
ALTER TABLE banking.transaction  FORCE  ROW LEVEL SECURITY;

ALTER TABLE banking.card         ENABLE ROW LEVEL SECURITY;
ALTER TABLE banking.card         FORCE  ROW LEVEL SECURITY;

ALTER TABLE banking.kyc_document ENABLE ROW LEVEL SECURITY;
ALTER TABLE banking.kyc_document FORCE  ROW LEVEL SECURITY;

ALTER TABLE banking.employee     ENABLE ROW LEVEL SECURITY;
ALTER TABLE banking.employee     FORCE  ROW LEVEL SECURITY;

ALTER TABLE iam.app_user         ENABLE ROW LEVEL SECURITY;
ALTER TABLE iam.app_user         FORCE  ROW LEVEL SECURITY;

ALTER TABLE iam.session          ENABLE ROW LEVEL SECURITY;
ALTER TABLE iam.session          FORCE  ROW LEVEL SECURITY;

ALTER TABLE iam.role_user        ENABLE ROW LEVEL SECURITY;
ALTER TABLE iam.role_user        FORCE  ROW LEVEL SECURITY;

-- =============================================================================
-- 2. Banking Schema Policies (`role_app_api` & `role_branch_staff`)
-- =============================================================================

-- -----------------------------------------------------------------------------
-- 2.1 banking.client
-- -----------------------------------------------------------------------------
DROP POLICY IF EXISTS rls_client_app_api ON banking.client;
CREATE POLICY rls_client_app_api
    ON banking.client
    AS PERMISSIVE
    FOR ALL
    TO role_app_api
    USING (
        client_id = CASE WHEN btrim(COALESCE(current_setting('app.current_client_id', true), '')) ~ '^[0-9]+$' THEN btrim(current_setting('app.current_client_id', true))::BIGINT END
    )
    WITH CHECK (
        client_id = CASE WHEN btrim(COALESCE(current_setting('app.current_client_id', true), '')) ~ '^[0-9]+$' THEN btrim(current_setting('app.current_client_id', true))::BIGINT END
    );

DROP POLICY IF EXISTS rls_client_branch_select ON banking.client;
CREATE POLICY rls_client_branch_select
    ON banking.client
    AS PERMISSIVE
    FOR SELECT
    TO role_branch_staff
    USING (
        EXISTS (
            SELECT 1
            FROM banking.account a
            WHERE a.client_id = banking.client.client_id
              AND a.agency_id = CASE WHEN btrim(COALESCE(current_setting('app.current_agency_id', true), '')) ~ '^[0-9]+$' THEN btrim(current_setting('app.current_agency_id', true))::BIGINT END
        )
        OR (
            NULLIF(current_setting('app.access_scope', true), '') = 'branch_kyc'
            AND banking.client.client_id = CASE WHEN btrim(COALESCE(current_setting('app.current_client_id', true), '')) ~ '^[0-9]+$' THEN btrim(current_setting('app.current_client_id', true))::BIGINT END
        )
    );

DROP POLICY IF EXISTS rls_client_branch_update ON banking.client;
CREATE POLICY rls_client_branch_update
    ON banking.client
    AS PERMISSIVE
    FOR UPDATE
    TO role_branch_staff
    USING (
        EXISTS (
            SELECT 1
            FROM banking.account a
            WHERE a.client_id = banking.client.client_id
              AND a.agency_id = CASE WHEN btrim(COALESCE(current_setting('app.current_agency_id', true), '')) ~ '^[0-9]+$' THEN btrim(current_setting('app.current_agency_id', true))::BIGINT END
        )
        OR (
            NULLIF(current_setting('app.access_scope', true), '') = 'branch_kyc'
            AND banking.client.client_id = CASE WHEN btrim(COALESCE(current_setting('app.current_client_id', true), '')) ~ '^[0-9]+$' THEN btrim(current_setting('app.current_client_id', true))::BIGINT END
        )
    )
    WITH CHECK (
        EXISTS (
            SELECT 1
            FROM banking.account a
            WHERE a.client_id = banking.client.client_id
              AND a.agency_id = CASE WHEN btrim(COALESCE(current_setting('app.current_agency_id', true), '')) ~ '^[0-9]+$' THEN btrim(current_setting('app.current_agency_id', true))::BIGINT END
        )
        OR (
            NULLIF(current_setting('app.access_scope', true), '') = 'branch_kyc'
            AND banking.client.client_id = CASE WHEN btrim(COALESCE(current_setting('app.current_client_id', true), '')) ~ '^[0-9]+$' THEN btrim(current_setting('app.current_client_id', true))::BIGINT END
        )
    );

-- -----------------------------------------------------------------------------
-- 2.2 banking.account
-- -----------------------------------------------------------------------------
DROP POLICY IF EXISTS rls_account_app_api ON banking.account;
CREATE POLICY rls_account_app_api
    ON banking.account
    AS PERMISSIVE
    FOR ALL
    TO role_app_api
    USING (
        client_id = CASE WHEN btrim(COALESCE(current_setting('app.current_client_id', true), '')) ~ '^[0-9]+$' THEN btrim(current_setting('app.current_client_id', true))::BIGINT END
    )
    WITH CHECK (
        client_id = CASE WHEN btrim(COALESCE(current_setting('app.current_client_id', true), '')) ~ '^[0-9]+$' THEN btrim(current_setting('app.current_client_id', true))::BIGINT END
    );

DROP POLICY IF EXISTS rls_account_branch_select ON banking.account;
CREATE POLICY rls_account_branch_select
    ON banking.account
    AS PERMISSIVE
    FOR SELECT
    TO role_branch_staff
    USING (
        agency_id = CASE WHEN btrim(COALESCE(current_setting('app.current_agency_id', true), '')) ~ '^[0-9]+$' THEN btrim(current_setting('app.current_agency_id', true))::BIGINT END
        OR (
            NULLIF(current_setting('app.access_scope', true), '') = 'branch_kyc'
            AND client_id = CASE WHEN btrim(COALESCE(current_setting('app.current_client_id', true), '')) ~ '^[0-9]+$' THEN btrim(current_setting('app.current_client_id', true))::BIGINT END
        )
    );

-- -----------------------------------------------------------------------------
-- 2.3 banking.beneficiary
-- -----------------------------------------------------------------------------
DROP POLICY IF EXISTS rls_beneficiary_app_api ON banking.beneficiary;
CREATE POLICY rls_beneficiary_app_api
    ON banking.beneficiary
    AS PERMISSIVE
    FOR ALL
    TO role_app_api
    USING (
        client_id = CASE WHEN btrim(COALESCE(current_setting('app.current_client_id', true), '')) ~ '^[0-9]+$' THEN btrim(current_setting('app.current_client_id', true))::BIGINT END
    )
    WITH CHECK (
        client_id = CASE WHEN btrim(COALESCE(current_setting('app.current_client_id', true), '')) ~ '^[0-9]+$' THEN btrim(current_setting('app.current_client_id', true))::BIGINT END
    );

DROP POLICY IF EXISTS rls_beneficiary_branch_select ON banking.beneficiary;
CREATE POLICY rls_beneficiary_branch_select
    ON banking.beneficiary
    AS PERMISSIVE
    FOR SELECT
    TO role_branch_staff
    USING (
        EXISTS (
            SELECT 1
            FROM banking.account a
            WHERE a.client_id = banking.beneficiary.client_id
              AND a.agency_id = CASE WHEN btrim(COALESCE(current_setting('app.current_agency_id', true), '')) ~ '^[0-9]+$' THEN btrim(current_setting('app.current_agency_id', true))::BIGINT END
        )
        OR (
            NULLIF(current_setting('app.access_scope', true), '') = 'branch_kyc'
            AND banking.beneficiary.client_id = CASE WHEN btrim(COALESCE(current_setting('app.current_client_id', true), '')) ~ '^[0-9]+$' THEN btrim(current_setting('app.current_client_id', true))::BIGINT END
        )
    );

-- -----------------------------------------------------------------------------
-- 2.4 banking.transaction
-- -----------------------------------------------------------------------------
DROP POLICY IF EXISTS rls_transaction_app_api ON banking.transaction;
CREATE POLICY rls_transaction_app_api
    ON banking.transaction
    AS PERMISSIVE
    FOR ALL
    TO role_app_api
    USING (
        EXISTS (
            SELECT 1
            FROM banking.account a
            WHERE a.account_id = banking.transaction.account_id
              AND a.client_id = CASE WHEN btrim(COALESCE(current_setting('app.current_client_id', true), '')) ~ '^[0-9]+$' THEN btrim(current_setting('app.current_client_id', true))::BIGINT END
        )
    )
    WITH CHECK (
        EXISTS (
            SELECT 1
            FROM banking.account a
            WHERE a.account_id = banking.transaction.account_id
              AND a.client_id = CASE WHEN btrim(COALESCE(current_setting('app.current_client_id', true), '')) ~ '^[0-9]+$' THEN btrim(current_setting('app.current_client_id', true))::BIGINT END
        )
        AND (
            banking.transaction.beneficiary_id IS NULL
            OR EXISTS (
                SELECT 1
                FROM banking.beneficiary b
                WHERE b.beneficiary_id = banking.transaction.beneficiary_id
                  AND b.client_id = CASE WHEN btrim(COALESCE(current_setting('app.current_client_id', true), '')) ~ '^[0-9]+$' THEN btrim(current_setting('app.current_client_id', true))::BIGINT END
            )
        )
    );

DROP POLICY IF EXISTS rls_transaction_branch_select ON banking.transaction;
CREATE POLICY rls_transaction_branch_select
    ON banking.transaction
    AS PERMISSIVE
    FOR SELECT
    TO role_branch_staff
    USING (
        EXISTS (
            SELECT 1
            FROM banking.account a
            WHERE a.account_id = banking.transaction.account_id
              AND (
                  a.agency_id = CASE WHEN btrim(COALESCE(current_setting('app.current_agency_id', true), '')) ~ '^[0-9]+$' THEN btrim(current_setting('app.current_agency_id', true))::BIGINT END
                  OR (
                      NULLIF(current_setting('app.access_scope', true), '') = 'branch_kyc'
                      AND a.client_id = CASE WHEN btrim(COALESCE(current_setting('app.current_client_id', true), '')) ~ '^[0-9]+$' THEN btrim(current_setting('app.current_client_id', true))::BIGINT END
                  )
              )
        )
    );

-- -----------------------------------------------------------------------------
-- 2.5 banking.card (Scoped strictly to `role_app_api` via owned account)
-- -----------------------------------------------------------------------------
DROP POLICY IF EXISTS rls_card_app_api ON banking.card;
CREATE POLICY rls_card_app_api
    ON banking.card
    AS PERMISSIVE
    FOR ALL
    TO role_app_api
    USING (
        EXISTS (
            SELECT 1
            FROM banking.account a
            WHERE a.account_id = banking.card.account_id
              AND a.client_id = CASE WHEN btrim(COALESCE(current_setting('app.current_client_id', true), '')) ~ '^[0-9]+$' THEN btrim(current_setting('app.current_client_id', true))::BIGINT END
        )
    )
    WITH CHECK (
        EXISTS (
            SELECT 1
            FROM banking.account a
            WHERE a.account_id = banking.card.account_id
              AND a.client_id = CASE WHEN btrim(COALESCE(current_setting('app.current_client_id', true), '')) ~ '^[0-9]+$' THEN btrim(current_setting('app.current_client_id', true))::BIGINT END
        )
    );

-- -----------------------------------------------------------------------------
-- 2.6 banking.kyc_document
-- -----------------------------------------------------------------------------
DROP POLICY IF EXISTS rls_kyc_document_app_api ON banking.kyc_document;
CREATE POLICY rls_kyc_document_app_api
    ON banking.kyc_document
    AS PERMISSIVE
    FOR ALL
    TO role_app_api
    USING (
        client_id = CASE WHEN btrim(COALESCE(current_setting('app.current_client_id', true), '')) ~ '^[0-9]+$' THEN btrim(current_setting('app.current_client_id', true))::BIGINT END
    )
    WITH CHECK (
        client_id = CASE WHEN btrim(COALESCE(current_setting('app.current_client_id', true), '')) ~ '^[0-9]+$' THEN btrim(current_setting('app.current_client_id', true))::BIGINT END
    );

DROP POLICY IF EXISTS rls_kyc_document_branch_select ON banking.kyc_document;
CREATE POLICY rls_kyc_document_branch_select
    ON banking.kyc_document
    AS PERMISSIVE
    FOR SELECT
    TO role_branch_staff
    USING (
        EXISTS (
            SELECT 1
            FROM banking.account a
            WHERE a.client_id = banking.kyc_document.client_id
              AND a.agency_id = CASE WHEN btrim(COALESCE(current_setting('app.current_agency_id', true), '')) ~ '^[0-9]+$' THEN btrim(current_setting('app.current_agency_id', true))::BIGINT END
        )
        OR (
            NULLIF(current_setting('app.access_scope', true), '') = 'branch_kyc'
            AND banking.kyc_document.client_id = CASE WHEN btrim(COALESCE(current_setting('app.current_client_id', true), '')) ~ '^[0-9]+$' THEN btrim(current_setting('app.current_client_id', true))::BIGINT END
        )
    );

DROP POLICY IF EXISTS rls_kyc_document_branch_update ON banking.kyc_document;
CREATE POLICY rls_kyc_document_branch_update
    ON banking.kyc_document
    AS PERMISSIVE
    FOR UPDATE
    TO role_branch_staff
    USING (
        EXISTS (
            SELECT 1
            FROM banking.account a
            WHERE a.client_id = banking.kyc_document.client_id
              AND a.agency_id = CASE WHEN btrim(COALESCE(current_setting('app.current_agency_id', true), '')) ~ '^[0-9]+$' THEN btrim(current_setting('app.current_agency_id', true))::BIGINT END
        )
        OR (
            NULLIF(current_setting('app.access_scope', true), '') = 'branch_kyc'
            AND banking.kyc_document.client_id = CASE WHEN btrim(COALESCE(current_setting('app.current_client_id', true), '')) ~ '^[0-9]+$' THEN btrim(current_setting('app.current_client_id', true))::BIGINT END
        )
    )
    WITH CHECK (
        EXISTS (
            SELECT 1
            FROM banking.account a
            WHERE a.client_id = banking.kyc_document.client_id
              AND a.agency_id = CASE WHEN btrim(COALESCE(current_setting('app.current_agency_id', true), '')) ~ '^[0-9]+$' THEN btrim(current_setting('app.current_agency_id', true))::BIGINT END
        )
        OR (
            NULLIF(current_setting('app.access_scope', true), '') = 'branch_kyc'
            AND banking.kyc_document.client_id = CASE WHEN btrim(COALESCE(current_setting('app.current_client_id', true), '')) ~ '^[0-9]+$' THEN btrim(current_setting('app.current_client_id', true))::BIGINT END
        )
    );

-- -----------------------------------------------------------------------------
-- 2.7 banking.employee (Scoped to matching agency or explicit directory lookup)
-- -----------------------------------------------------------------------------
DROP POLICY IF EXISTS rls_employee_app_api_select ON banking.employee;
CREATE POLICY rls_employee_app_api_select
    ON banking.employee
    AS PERMISSIVE
    FOR SELECT
    TO role_app_api
    USING (
        agency_id = CASE WHEN btrim(COALESCE(current_setting('app.current_agency_id', true), '')) ~ '^[0-9]+$' THEN btrim(current_setting('app.current_agency_id', true))::BIGINT END
        OR (
            NULLIF(current_setting('app.access_scope', true), '') = 'directory_lookup'
            AND (
                btrim(COALESCE(current_setting('app.current_client_id', true), '')) ~ '^[0-9]+$'
                OR btrim(COALESCE(current_setting('app.current_agency_id', true), '')) ~ '^[0-9]+$'
            )
        )
    );

-- =============================================================================
-- 3. IAM Schema Policies (`role_iam_auth`)
-- =============================================================================

-- -----------------------------------------------------------------------------
-- 3.1 iam.app_user
-- -----------------------------------------------------------------------------
DROP POLICY IF EXISTS rls_app_user_iam_auth ON iam.app_user;
CREATE POLICY rls_app_user_iam_auth
    ON iam.app_user
    AS PERMISSIVE
    FOR ALL
    TO role_iam_auth
    USING (
        user_id = CASE WHEN btrim(COALESCE(current_setting('app.current_user_id', true), '')) ~ '^[0-9]+$' THEN btrim(current_setting('app.current_user_id', true))::BIGINT END
        OR actor_id = CASE WHEN btrim(COALESCE(current_setting('app.current_actor_id', true), '')) ~* '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$' THEN btrim(current_setting('app.current_actor_id', true))::UUID END
    )
    WITH CHECK (
        user_id = CASE WHEN btrim(COALESCE(current_setting('app.current_user_id', true), '')) ~ '^[0-9]+$' THEN btrim(current_setting('app.current_user_id', true))::BIGINT END
        OR actor_id = CASE WHEN btrim(COALESCE(current_setting('app.current_actor_id', true), '')) ~* '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$' THEN btrim(current_setting('app.current_actor_id', true))::UUID END
    );

DROP POLICY IF EXISTS rls_app_user_iam_auth_lookup ON iam.app_user;
CREATE POLICY rls_app_user_iam_auth_lookup
    ON iam.app_user
    AS PERMISSIVE
    FOR SELECT
    TO role_iam_auth
    USING (
        NULLIF(current_setting('app.auth_lookup', true), '') = 'true'
    );

-- -----------------------------------------------------------------------------
-- 3.2 iam.session
-- -----------------------------------------------------------------------------
DROP POLICY IF EXISTS rls_session_iam_auth ON iam.session;
CREATE POLICY rls_session_iam_auth
    ON iam.session
    AS PERMISSIVE
    FOR ALL
    TO role_iam_auth
    USING (
        user_id = CASE WHEN btrim(COALESCE(current_setting('app.current_user_id', true), '')) ~ '^[0-9]+$' THEN btrim(current_setting('app.current_user_id', true))::BIGINT END
        OR EXISTS (
            SELECT 1
            FROM iam.app_user u
            WHERE u.user_id = iam.session.user_id
              AND u.actor_id = CASE WHEN btrim(COALESCE(current_setting('app.current_actor_id', true), '')) ~* '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$' THEN btrim(current_setting('app.current_actor_id', true))::UUID END
        )
    )
    WITH CHECK (
        user_id = CASE WHEN btrim(COALESCE(current_setting('app.current_user_id', true), '')) ~ '^[0-9]+$' THEN btrim(current_setting('app.current_user_id', true))::BIGINT END
        OR EXISTS (
            SELECT 1
            FROM iam.app_user u
            WHERE u.user_id = iam.session.user_id
              AND u.actor_id = CASE WHEN btrim(COALESCE(current_setting('app.current_actor_id', true), '')) ~* '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$' THEN btrim(current_setting('app.current_actor_id', true))::UUID END
        )
    );

-- -----------------------------------------------------------------------------
-- 3.3 iam.role_user
-- -----------------------------------------------------------------------------
DROP POLICY IF EXISTS rls_role_user_iam_auth ON iam.role_user;
CREATE POLICY rls_role_user_iam_auth
    ON iam.role_user
    AS PERMISSIVE
    FOR ALL
    TO role_iam_auth
    USING (
        user_id = CASE WHEN btrim(COALESCE(current_setting('app.current_user_id', true), '')) ~ '^[0-9]+$' THEN btrim(current_setting('app.current_user_id', true))::BIGINT END
        OR EXISTS (
            SELECT 1
            FROM iam.app_user u
            WHERE u.user_id = iam.role_user.user_id
              AND u.actor_id = CASE WHEN btrim(COALESCE(current_setting('app.current_actor_id', true), '')) ~* '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$' THEN btrim(current_setting('app.current_actor_id', true))::UUID END
        )
    )
    WITH CHECK (
        user_id = CASE WHEN btrim(COALESCE(current_setting('app.current_user_id', true), '')) ~ '^[0-9]+$' THEN btrim(current_setting('app.current_user_id', true))::BIGINT END
        OR EXISTS (
            SELECT 1
            FROM iam.app_user u
            WHERE u.user_id = iam.role_user.user_id
              AND u.actor_id = CASE WHEN btrim(COALESCE(current_setting('app.current_actor_id', true), '')) ~* '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$' THEN btrim(current_setting('app.current_actor_id', true))::UUID END
        )
    );
