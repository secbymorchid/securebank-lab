-- 03_rls_isolation.sql - row-level security for banking.* and iam.*
-- app/iam pools MUST use SET LOCAL (never SET) so pgbouncer doesn't leak tenant state across txns
-- note: regex guards on current_setting() look ugly, see scratchpad/debug_rls_policy.sql for why (empty/bad GUCs threw 22P02)
-- [TICKET-119]

ALTER TABLE banking.client       ENABLE ROW LEVEL SECURITY;
ALTER TABLE banking.client       FORCE  ROW LEVEL SECURITY;
ALTER TABLE banking.account      ENABLE ROW LEVEL SECURITY;
ALTER TABLE banking.account      FORCE  ROW LEVEL SECURITY;
ALTER TABLE banking.beneficiary  ENABLE ROW LEVEL SECURITY;
ALTER TABLE banking.beneficiary  FORCE  ROW LEVEL SECURITY;
ALTER TABLE banking.transaction  ENABLE ROW LEVEL SECURITY;
ALTER TABLE banking.transaction  FORCE  ROW LEVEL SECURITY;
alter table banking.card         enable row level security;
alter table banking.card         force  row level security;
alter table banking.kyc_document enable row level security;
alter table banking.kyc_document force  row level security;
ALTER TABLE banking.employee     ENABLE ROW LEVEL SECURITY;
ALTER TABLE banking.employee     FORCE  ROW LEVEL SECURITY;

ALTER TABLE iam.app_user         ENABLE ROW LEVEL SECURITY;
ALTER TABLE iam.app_user         FORCE  ROW LEVEL SECURITY;
ALTER TABLE iam.session          ENABLE ROW LEVEL SECURITY;
ALTER TABLE iam.session          FORCE  ROW LEVEL SECURITY;
ALTER TABLE iam.role_user        ENABLE ROW LEVEL SECURITY;
ALTER TABLE iam.role_user        FORCE  ROW LEVEL SECURITY;


drop policy if exists rls_client_app_api on banking.client;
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


drop policy if exists rls_beneficiary_app_api on banking.beneficiary;
create policy rls_beneficiary_app_api
    on banking.beneficiary
    as permissive
    for all
    to role_app_api
    using (
        client_id = CASE WHEN btrim(COALESCE(current_setting('app.current_client_id', true), '')) ~ '^[0-9]+$' THEN btrim(current_setting('app.current_client_id', true))::BIGINT END
    )
    with check (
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


-- WITH CHECK also checks that any referenced beneficiary belongs to the same client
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


-- branch staff card read policy is added in 06_masked_views.sql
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


-- TODO: revisit directory_lookup scope once org chart service moves out
drop policy if exists rls_employee_app_api_select on banking.employee;
create policy rls_employee_app_api_select
    on banking.employee
    as permissive
    for select
    to role_app_api
    using (
        agency_id = CASE WHEN btrim(COALESCE(current_setting('app.current_agency_id', true), '')) ~ '^[0-9]+$' THEN btrim(current_setting('app.current_agency_id', true))::BIGINT END
        OR (
            NULLIF(current_setting('app.access_scope', true), '') = 'directory_lookup'
            AND (
                btrim(COALESCE(current_setting('app.current_client_id', true), '')) ~ '^[0-9]+$'
                OR btrim(COALESCE(current_setting('app.current_agency_id', true), '')) ~ '^[0-9]+$'
            )
        )
    );


-- iam policies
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

-- needed during login before we know user_id; read-only
DROP POLICY IF EXISTS rls_app_user_iam_auth_lookup ON iam.app_user;
CREATE POLICY rls_app_user_iam_auth_lookup
    ON iam.app_user
    AS PERMISSIVE
    FOR SELECT
    TO role_iam_auth
    USING (
        NULLIF(current_setting('app.auth_lookup', true), '') = 'true'
    );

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
