-- Scratch notes while debugging branch-agent RLS isolation on banking.client / banking.account
-- Left here as reference so we don't repeat the same pooled-connection traps.

-- ---------------------------------------------------------------------------
-- ATTEMPT 1 (FAILED): Direct ::BIGINT cast on current_setting()
-- Problem: After `SET LOCAL` or `RESET`, an unset/empty GUC returns '' instead
-- of NULL, blowing up queries with:
--   ERROR:  22P02: invalid input syntax for type bigint: ""
-- Also initially named the GUC `app.current_branch_id` before aligning with
-- `banking.agency(agency_id)` -> `app.current_agency_id`.
-- ---------------------------------------------------------------------------
/*
ALTER TABLE banking.account ENABLE ROW LEVEL SECURITY;

CREATE POLICY rls_account_branch_bad1
    ON banking.account
    FOR SELECT
    TO role_branch_staff
    USING (
        agency_id = current_setting('app.current_branch_id', true)::BIGINT
    );
*/

-- ---------------------------------------------------------------------------
-- ATTEMPT 2 (FAILED): NULLIF(..., '') without regex guard + missing FORCE RLS
-- Problem 1: Without `FORCE ROW LEVEL SECURITY`, any table owner / privileged
--            test role silently bypassed the policy during early psql tests.
-- Problem 2: NULLIF fixed empty strings '', but passing a malformed string
--            like 'abc' in tests still crashed with SQLSTATE 22P02 instead of
--            failing closed to 0 rows.
-- Problem 3: Using `FOR ALL` on banking.client leaked INSERT/DELETE permissions
--            in intention (even though RBAC blocked DELETE) and missed the
--            `branch_kyc` onboarding edge case before a client has an account.
-- ---------------------------------------------------------------------------
/*
CREATE POLICY rls_client_branch_bad2
    ON banking.client
    FOR ALL
    TO role_branch_staff
    USING (
        EXISTS (
            SELECT 1 FROM banking.account a
            WHERE a.client_id = banking.client.client_id
              AND a.agency_id = NULLIF(current_setting('app.current_agency_id', true), '')::BIGINT
        )
    );
*/

-- ---------------------------------------------------------------------------
-- ATTEMPT 3 (PARTIAL): Separate SELECT/UPDATE without WITH CHECK on UPDATE
-- Problem: Branch staff could theoretically trigger an UPDATE whose post-image
-- didn't re-verify agency ownership if columns changed. Added explicit
-- WITH CHECK mirroring USING on `rls_client_branch_update`.
-- ---------------------------------------------------------------------------

-- WORKING FIX (see 03_database_core/03_rls_isolation.sql):
-- 1. Enable AND `FORCE ROW LEVEL SECURITY` on all 10 tenant/IAM tables.
-- 2. Standardize on `app.current_agency_id` (matching `banking.agency`).
-- 3. Guard every cast with regex `~ '^[0-9]+$'` (and UUID regex for actor_id):
--      CASE WHEN btrim(COALESCE(current_setting('app.current_agency_id', true), '')) ~ '^[0-9]+$'
--           THEN btrim(current_setting('app.current_agency_id', true))::BIGINT
--      END
--    Unset, empty, or garbage values evaluate to NULL -> SQL `= NULL` -> 0 rows (fail closed).
-- 4. Split branch access into explicit `FOR SELECT` and `FOR UPDATE` policies
--    (plus `app.access_scope = 'branch_kyc'` for pre-account KYC onboarding).
