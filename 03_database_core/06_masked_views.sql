-- 06_masked_views.sql - masking helpers + branch/soc views (PG 15+)
-- banking views + audit feeds use security_invoker=true so caller RLS still applies.
-- v_soc_iam_security_posture intentionally omits security_invoker so svc_soc can read
-- posture metrics without touching iam.app_user directly (relies on postgres view owner; see #165)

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

revoke all on function banking.fn_mask_email(TEXT) from
    PUBLIC,
    role_app_api, role_iam_auth, role_branch_staff, role_soc_readonly, role_audit_writer,
    svc_api, svc_iam, svc_branch, svc_soc, svc_audit;

revoke all on function banking.fn_mask_phone(TEXT) from
    PUBLIC,
    role_app_api, role_iam_auth, role_branch_staff, role_soc_readonly, role_audit_writer,
    svc_api, svc_iam, svc_branch, svc_soc, svc_audit;

revoke all on function banking.fn_mask_account_number(TEXT) from
    PUBLIC,
    role_app_api, role_iam_auth, role_branch_staff, role_soc_readonly, role_audit_writer,
    svc_api, svc_iam, svc_branch, svc_soc, svc_audit;

revoke all on function banking.fn_mask_card_last4(TEXT) from
    PUBLIC,
    role_app_api, role_iam_auth, role_branch_staff, role_soc_readonly, role_audit_writer,
    svc_api, svc_iam, svc_branch, svc_soc, svc_audit;

GRANT EXECUTE ON FUNCTION banking.fn_mask_email(TEXT)          TO role_branch_staff, role_app_api;
GRANT EXECUTE ON FUNCTION banking.fn_mask_phone(TEXT)          TO role_branch_staff, role_app_api;
GRANT EXECUTE ON FUNCTION banking.fn_mask_account_number(TEXT) TO role_branch_staff, role_app_api;
GRANT EXECUTE ON FUNCTION banking.fn_mask_card_last4(TEXT)     TO role_branch_staff, role_app_api;


-- branch view needs column SELECT on banking.card (skips enc_card_number)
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


-- branch views (PG15+ security_invoker=true so base RLS still runs as caller)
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


-- soc views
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

-- NOTE: if we ever change this view's owner away from postgres, add an owner SELECT policy on iam.app_user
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

grant select on
    banking.v_branch_client_masked,
    banking.v_branch_account_masked,
    banking.v_branch_card_masked
to role_branch_staff, role_app_api;

grant select on
    audit.v_soc_audit_feed,
    audit.v_soc_incidents_masked,
    audit.v_soc_iam_security_posture
to role_soc_readonly;
