-- =============================================================================
-- SecureBank Lab — Masked Views & Data Minimization
-- =============================================================================
-- Target Database : securebank (PostgreSQL 15+)
-- Prerequisites   : 03_database_core/01_core_tables.sql
--                   03_database_core/02_roles_rbac.sql
--                   03_database_core/03_rls_isolation.sql
--
-- Compliance & GRC Mapping:
--   - ISO/IEC 27001:2022 : A.8.11 (Data masking — partial redaction of PII/PAN)
--                          A.8.3  (Information access restriction)
--   - PCI-DSS v4.0       : Req. 3.4 (PAN masked when displayed — last 4 digits)
--   - RGPD (EU 2016/679) : Art. 5(1)(c) (Data minimization)
--                          Art. 25      (Data protection by design & by default)
--   - Moroccan Law 09-08 : Art. 3  (Proportionality & minimization of PII)
--                          Art. 23 (Security & confidentiality of personal data)
--
-- View Security Architecture (PostgreSQL 15+):
--   1. `banking.*` masked views (`v_branch_client_masked`,
--      `v_branch_account_masked`, `v_branch_card_masked`) and SOC ledger views
--      (`audit.v_soc_audit_feed`, `audit.v_soc_incidents_masked`) are created
--      `WITH (security_invoker = true, security_barrier = true)`.
--        * `security_invoker = true` ensures base-table RLS policies and
--          column-level SELECT grants are evaluated as the calling role (never
--          bypassed as the view owner `postgres`).
--        * `security_barrier = true` prevents untrusted/leaky caller predicates
--          from being pushed below the view projection.
--        * Application-layer routing note: `security_invoker = true` assumes
--          applications query these masked views for branch workflows while
--          raw `enc_iban` / `enc_card_number` columns remain DB-revoked from
--          `role_branch_staff` (if hard DB-level masking on non-encrypted
--          columns is required, switch to owner-defined `security_barrier` views).
--   2. `audit.v_soc_iam_security_posture` is intentionally created
--      `WITH (security_barrier = true)` using owner-defined projection
--      (default `security_invoker = false`) over `iam.app_user` so that
--      `role_soc_readonly` can monitor MFA/lockout posture using ONLY
--      pseudonymized `actor_id` without ever receiving `USAGE` on schema `iam`
--      or `SELECT` on `iam.app_user` (zero access to `username`, `email`,
--      `enc_password_hash`, or `enc_mfa_secret`).
--        * Non-superuser owner caveat: `audit.v_soc_iam_security_posture`
--          relies on `postgres` superuser ownership to read `iam.app_user`
--          under `FORCE ROW LEVEL SECURITY`; if production transfers view
--          ownership to a non-superuser role, add an explicit owner SELECT
--          RLS policy on `iam.app_user`.
-- =============================================================================

-- =============================================================================
-- 1. Masking Helper Functions (`banking` Schema, IMMUTABLE, NULL-Safe)
-- =============================================================================

-- 1.1 Mask email: keep first character + `***@` + domain (or `'***'` if malformed/short)
CREATE OR REPLACE FUNCTION banking.fn_mask_email(p_email TEXT)
RETURNS TEXT
LANGUAGE plpgsql
IMMUTABLE
SET search_path = banking, pg_temp
AS $$
DECLARE
    v_trimmed TEXT;
    v_at_pos  INTEGER;
    v_domain  TEXT;
BEGIN
    IF p_email IS NULL THEN
        RETURN NULL;
    END IF;

    v_trimmed := btrim(p_email);
    v_at_pos := position('@' IN v_trimmed);
    IF v_at_pos < 2 THEN
        RETURN '***';
    END IF;

    v_domain := substring(v_trimmed FROM v_at_pos + 1);
    IF v_domain = '' OR position('.' IN v_domain) < 2 OR position('@' IN v_domain) > 0 THEN
        RETURN '***';
    END IF;

    RETURN left(v_trimmed, 1) || '***@' || v_domain;
END;
$$;

-- 1.2 Mask phone: mask all leading characters with `*`, preserving only last 4 chars
CREATE OR REPLACE FUNCTION banking.fn_mask_phone(p_phone TEXT)
RETURNS TEXT
LANGUAGE plpgsql
IMMUTABLE
SET search_path = banking, pg_temp
AS $$
DECLARE
    v_trimmed TEXT;
BEGIN
    IF p_phone IS NULL THEN
        RETURN NULL;
    END IF;

    v_trimmed := btrim(p_phone);
    IF char_length(v_trimmed) <= 4 THEN
        RETURN '****';
    END IF;

    RETURN repeat('*', char_length(v_trimmed) - 4) || right(v_trimmed, 4);
END;
$$;

-- 1.3 Mask account number: `'****' || right(btrim(p_acct), 4)` (or `'****'` if <= 4 chars)
CREATE OR REPLACE FUNCTION banking.fn_mask_account_number(p_acct TEXT)
RETURNS TEXT
LANGUAGE plpgsql
IMMUTABLE
SET search_path = banking, pg_temp
AS $$
DECLARE
    v_trimmed TEXT;
BEGIN
    IF p_acct IS NULL THEN
        RETURN NULL;
    END IF;

    v_trimmed := btrim(p_acct);
    IF char_length(v_trimmed) <= 4 THEN
        RETURN '****';
    END IF;

    RETURN '****' || right(v_trimmed, 4);
END;
$$;

-- 1.4 Mask card PAN from `card_last4`: `'****-****-****-' || right(..., 4)`
CREATE OR REPLACE FUNCTION banking.fn_mask_card_last4(p_last4 TEXT)
RETURNS TEXT
LANGUAGE plpgsql
IMMUTABLE
SET search_path = banking, pg_temp
AS $$
DECLARE
    v_trimmed TEXT;
BEGIN
    IF p_last4 IS NULL OR btrim(p_last4) = '' THEN
        RETURN '****-****-****-XXXX';
    END IF;

    v_trimmed := btrim(p_last4);
    RETURN '****-****-****-' || right(v_trimmed, 4);
END;
$$;

-- Strict function privileges: revoke from PUBLIC + all 10 managed roles,
-- then grant EXECUTE ONLY to `role_branch_staff` and `role_app_api`
REVOKE ALL ON FUNCTION banking.fn_mask_email(TEXT) FROM
    PUBLIC,
    role_app_api, role_iam_auth, role_branch_staff, role_soc_readonly, role_audit_writer,
    svc_api, svc_iam, svc_branch, svc_soc, svc_audit;

REVOKE ALL ON FUNCTION banking.fn_mask_phone(TEXT) FROM
    PUBLIC,
    role_app_api, role_iam_auth, role_branch_staff, role_soc_readonly, role_audit_writer,
    svc_api, svc_iam, svc_branch, svc_soc, svc_audit;

REVOKE ALL ON FUNCTION banking.fn_mask_account_number(TEXT) FROM
    PUBLIC,
    role_app_api, role_iam_auth, role_branch_staff, role_soc_readonly, role_audit_writer,
    svc_api, svc_iam, svc_branch, svc_soc, svc_audit;

REVOKE ALL ON FUNCTION banking.fn_mask_card_last4(TEXT) FROM
    PUBLIC,
    role_app_api, role_iam_auth, role_branch_staff, role_soc_readonly, role_audit_writer,
    svc_api, svc_iam, svc_branch, svc_soc, svc_audit;

GRANT EXECUTE ON FUNCTION banking.fn_mask_email(TEXT)          TO role_branch_staff, role_app_api;
GRANT EXECUTE ON FUNCTION banking.fn_mask_phone(TEXT)          TO role_branch_staff, role_app_api;
GRANT EXECUTE ON FUNCTION banking.fn_mask_account_number(TEXT) TO role_branch_staff, role_app_api;
GRANT EXECUTE ON FUNCTION banking.fn_mask_card_last4(TEXT)     TO role_branch_staff, role_app_api;

-- =============================================================================
-- 2. Branch Card Column Grant & Agency-Scoped RLS Policy (for `security_invoker`)
-- =============================================================================
-- Allows `role_branch_staff` to query `banking.v_branch_card_masked` under
-- `security_invoker = true` without ever accessing `enc_card_number`.
GRANT SELECT (
    card_id,
    account_id,
    card_last4,
    card_type,
    expiry_date,
    is_active,
    created_at
) ON banking.card TO role_branch_staff;

DROP POLICY IF EXISTS rls_card_branch_select ON banking.card;
CREATE POLICY rls_card_branch_select
    ON banking.card
    AS PERMISSIVE
    FOR SELECT
    TO role_branch_staff
    USING (
        EXISTS (
            SELECT 1
            FROM banking.account a
            WHERE a.account_id = banking.card.account_id
              AND (
                  a.agency_id = CASE WHEN btrim(COALESCE(current_setting('app.current_agency_id', true), '')) ~ '^[0-9]+$' THEN btrim(current_setting('app.current_agency_id', true))::BIGINT END
                  OR (
                      NULLIF(current_setting('app.access_scope', true), '') = 'branch_kyc'
                      AND a.client_id = CASE WHEN btrim(COALESCE(current_setting('app.current_client_id', true), '')) ~ '^[0-9]+$' THEN btrim(current_setting('app.current_client_id', true))::BIGINT END
                  )
              )
        )
    );

-- =============================================================================
-- 3. Masked Views in `banking` (`security_invoker = true, security_barrier = true`)
-- =============================================================================

-- 3.1 Masked retail client profile (zero `enc_cin`, `enc_passport`, `enc_birth_date`)
-- Note: PostgreSQL views default to security_invoker=false (view owner context),
-- which silently bypasses base-table RLS. Setting security_invoker=true here
-- forces PG15+ to evaluate RLS and column grants as the caller (svc_branch/svc_api).
CREATE OR REPLACE VIEW banking.v_branch_client_masked
WITH (security_invoker = true, security_barrier = true)
AS
SELECT
    c.client_id,
    c.actor_id,
    c.first_name,
    c.last_name,
    banking.fn_mask_email(c.email) AS masked_email,
    banking.fn_mask_phone(c.phone) AS masked_phone,
    c.is_active,
    c.created_at
FROM banking.client c;

-- 3.2 Masked account summary (zero `enc_iban`, zero full `account_number`)
CREATE OR REPLACE VIEW banking.v_branch_account_masked
WITH (security_invoker = true, security_barrier = true)
AS
SELECT
    a.account_id,
    a.client_id,
    a.agency_id,
    a.product_id,
    banking.fn_mask_account_number(a.account_number) AS masked_account_number,
    a.balance,
    a.currency,
    a.account_type,
    a.status,
    a.created_at
FROM banking.account a;

-- 3.3 Masked payment card summary (PCI-DSS Req. 3.4; zero `enc_card_number`)
CREATE OR REPLACE VIEW banking.v_branch_card_masked
WITH (security_invoker = true, security_barrier = true)
AS
SELECT
    cd.card_id,
    cd.account_id,
    banking.fn_mask_card_last4(cd.card_last4) AS masked_pan,
    cd.card_type,
    cd.expiry_date,
    cd.is_active,
    cd.created_at
FROM banking.card cd;

-- =============================================================================
-- 4. Masked / Pseudonymized SOC Views in `audit`
-- =============================================================================

-- 4.1 SOC immutable audit feed (12-char hash prefixes; caller-invoked)
CREATE OR REPLACE VIEW audit.v_soc_audit_feed
WITH (security_invoker = true, security_barrier = true)
AS
SELECT
    al.log_id,
    al.actor_id,
    al.action_type,
    al.target_entity,
    al.target_id,
    al.old_value,
    al.new_value,
    al.ip_address,
    left(al.previous_hash, 12) AS previous_hash_prefix,
    left(al.enc_log_hash, 12)  AS log_hash_prefix,
    al.created_at
FROM audit.audit_log al;

-- 4.2 SOC incident feed (pseudonymized `actor_id`; omits raw `employee_id`)
CREATE OR REPLACE VIEW audit.v_soc_incidents_masked
WITH (security_invoker = true, security_barrier = true)
AS
SELECT
    inc.incident_id,
    inc.actor_id,
    inc.title,
    inc.severity,
    inc.status,
    inc.description,
    inc.detected_at,
    inc.resolved_at
FROM audit.incident inc;

-- 4.3 SOC IAM security posture (owner-defined `security_barrier = true`
--     projection; `role_soc_readonly` never gains `USAGE` on `iam` or direct
--     `SELECT` on `iam.app_user`)
CREATE OR REPLACE VIEW audit.v_soc_iam_security_posture
WITH (security_barrier = true)
AS
SELECT
    u.actor_id,
    u.mfa_enabled,
    u.failed_attempts,
    u.is_locked,
    u.locked_until,
    u.last_login_at,
    u.created_at
FROM iam.app_user u;

-- =============================================================================
-- 5. Least-Privilege View Grants (Idempotent)
-- =============================================================================

REVOKE ALL ON banking.v_branch_client_masked FROM
    PUBLIC,
    role_app_api, role_iam_auth, role_branch_staff, role_soc_readonly, role_audit_writer,
    svc_api, svc_iam, svc_branch, svc_soc, svc_audit;

REVOKE ALL ON banking.v_branch_account_masked FROM
    PUBLIC,
    role_app_api, role_iam_auth, role_branch_staff, role_soc_readonly, role_audit_writer,
    svc_api, svc_iam, svc_branch, svc_soc, svc_audit;

REVOKE ALL ON banking.v_branch_card_masked FROM
    PUBLIC,
    role_app_api, role_iam_auth, role_branch_staff, role_soc_readonly, role_audit_writer,
    svc_api, svc_iam, svc_branch, svc_soc, svc_audit;

REVOKE ALL ON audit.v_soc_audit_feed FROM
    PUBLIC,
    role_app_api, role_iam_auth, role_branch_staff, role_soc_readonly, role_audit_writer,
    svc_api, svc_iam, svc_branch, svc_soc, svc_audit;

REVOKE ALL ON audit.v_soc_incidents_masked FROM
    PUBLIC,
    role_app_api, role_iam_auth, role_branch_staff, role_soc_readonly, role_audit_writer,
    svc_api, svc_iam, svc_branch, svc_soc, svc_audit;

REVOKE ALL ON audit.v_soc_iam_security_posture FROM
    PUBLIC,
    role_app_api, role_iam_auth, role_branch_staff, role_soc_readonly, role_audit_writer,
    svc_api, svc_iam, svc_branch, svc_soc, svc_audit;

GRANT SELECT ON
    banking.v_branch_client_masked,
    banking.v_branch_account_masked,
    banking.v_branch_card_masked
TO role_branch_staff, role_app_api;

GRANT SELECT ON
    audit.v_soc_audit_feed,
    audit.v_soc_incidents_masked,
    audit.v_soc_iam_security_posture
TO role_soc_readonly;
