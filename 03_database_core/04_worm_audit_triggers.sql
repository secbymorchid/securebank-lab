-- =============================================================================
-- SecureBank Lab — WORM Audit Guard & DML Audit Triggers
-- =============================================================================
-- Target Database : securebank (PostgreSQL 15+)
-- Prerequisites   : 03_database_core/01_core_tables.sql
--                   03_database_core/02_roles_rbac.sql
--                   03_database_core/03_rls_isolation.sql
--
-- Compliance & GRC Mapping:
--   - ISO/IEC 27001:2022 : A.8.15 (Logging — event capture for critical tables)
--                          A.5.28 (Collection of evidence — tamper-evident WORM)
--   - PCI-DSS v4.0       : Req. 10.2 (Audit logs record all key system/data events)
--                          Req. 10.3 (Audit logs protected from destruction and
--                                     unauthorized modification)
--   - RGPD (EU 2016/679) : Art. 17 vs. Art. 6(1)(c) (Right to erasure vs. legal
--                                     retention obligation — reconciled via
--                                     pseudonymized `actor_id` and PII scrubbing)
--                          Art. 32 (Security of processing — integrity & audit)
--   - Moroccan Law 09-08 : Art. 23 (Security & confidentiality of personal data)
--
-- Cryptographic Chaining Placeholder Note:
--   `previous_hash` and `enc_log_hash` are populated with 64-character hex
--   placeholders (`repeat('0', 64)`) to satisfy `ck_audit_log_*_hex` here.
--   `07_hmac_audit_chain.sql` upgrades these placeholders to keyed HMAC-SHA256
--   chaining over the append-only ledger.
-- =============================================================================

-- =============================================================================
-- 1. WORM Guard on `audit.audit_log` (Append-Only Immutability Enforcement)
-- =============================================================================
-- Fixed: early version blocked legitimate internal status transitions before we scoped WORM strictly to audit_log

-- Reject any attempt to UPDATE, DELETE, or TRUNCATE `audit.audit_log`
CREATE OR REPLACE FUNCTION audit.fn_prevent_audit_mutation()
RETURNS TRIGGER
LANGUAGE plpgsql
SET search_path = audit, pg_temp
AS $$
BEGIN
    RAISE EXCEPTION
        'WORM violation: % operations are strictly prohibited on %.%.',
        TG_OP,
        TG_TABLE_SCHEMA,
        TG_TABLE_NAME
        USING ERRCODE = '42501',
              HINT = TG_TABLE_SCHEMA || '.' || TG_TABLE_NAME || ' is an immutable append-only WORM ledger.';
    RETURN NULL;
END;
$$;

DROP TRIGGER IF EXISTS trg_audit_log_prevent_row_mutation ON audit.audit_log;
CREATE TRIGGER trg_audit_log_prevent_row_mutation
    BEFORE UPDATE OR DELETE ON audit.audit_log
    FOR EACH ROW
    EXECUTE FUNCTION audit.fn_prevent_audit_mutation();

DROP TRIGGER IF EXISTS trg_audit_log_prevent_truncate ON audit.audit_log;
CREATE TRIGGER trg_audit_log_prevent_truncate
    BEFORE TRUNCATE ON audit.audit_log
    FOR EACH STATEMENT
    EXECUTE FUNCTION audit.fn_prevent_audit_mutation();

-- Defense-in-depth privilege lock: revoke mutation rights from PUBLIC and all
-- 5 NOLOGIN group roles + 5 LOGIN service roles
REVOKE UPDATE, DELETE, TRUNCATE ON audit.audit_log FROM
    PUBLIC,
    role_app_api,
    role_iam_auth,
    role_branch_staff,
    role_soc_readonly,
    role_audit_writer,
    svc_api,
    svc_iam,
    svc_branch,
    svc_soc,
    svc_audit;

-- =============================================================================
-- 2. PII & Ciphertext Scrubbing Helper for Audit JSONB Payloads
-- =============================================================================

CREATE OR REPLACE FUNCTION audit.fn_scrub_audit_jsonb(p_row JSONB)
RETURNS JSONB
LANGUAGE plpgsql
IMMUTABLE
SET search_path = audit, pg_temp
AS $$
DECLARE
    v_scrubbed JSONB;
BEGIN
    IF p_row IS NULL THEN
        RETURN NULL;
    END IF;

    SELECT COALESCE(
        jsonb_object_agg(
            kv.key,
            CASE
                WHEN kv.key IN (
                    'first_name', 'last_name', 'email', 'phone', 'address',
                    'username', 'account_number', 'user_agent', 'ip_address'
                )
                  OR left(kv.key, 4) = 'enc_'
                THEN to_jsonb('[REDACTED]'::TEXT)
                ELSE kv.value
            END
        ),
        '{}'::JSONB
    )
    INTO v_scrubbed
    FROM jsonb_each(p_row) AS kv(key, value);

    RETURN v_scrubbed;
END;
$$;

-- =============================================================================
-- 3. Automatic DML Audit Trigger (`SECURITY DEFINER`, Search-Path Hardened)
-- =============================================================================

CREATE OR REPLACE FUNCTION audit.fn_log_dml_change()
RETURNS TRIGGER
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = audit, pg_temp
AS $$
DECLARE
    v_old_raw        JSONB;
    v_new_raw        JSONB;
    v_target_row     JSONB;
    v_old_scrubbed   JSONB;
    v_new_scrubbed   JSONB;
    v_actor_raw      TEXT;
    v_actor_id       UUID;
    v_ip_raw         TEXT;
    v_ip_address     INET;
    v_pk_col         TEXT;
    v_target_id_raw  TEXT;
    v_target_id      BIGINT;
BEGIN
    IF TG_OP = 'INSERT' THEN
        v_old_raw := NULL;
        v_new_raw := to_jsonb(NEW);
    ELSIF TG_OP = 'UPDATE' THEN
        v_old_raw := to_jsonb(OLD);
        v_new_raw := to_jsonb(NEW);
    ELSIF TG_OP = 'DELETE' THEN
        v_old_raw := to_jsonb(OLD);
        v_new_raw := NULL;
    ELSE
        RETURN NULL;
    END IF;

    v_target_row := COALESCE(v_new_raw, v_old_raw);

    -- Scrub PII and all `enc_*` keys before writing to the immutable ledger
    v_old_scrubbed := audit.fn_scrub_audit_jsonb(v_old_raw);
    v_new_scrubbed := audit.fn_scrub_audit_jsonb(v_new_raw);

    -- Resolve actor_id safely: app.current_actor_id GUC -> row actor_id -> nil UUID
    v_actor_id := NULL;
    v_actor_raw := NULLIF(btrim(current_setting('app.current_actor_id', true)), '');
    IF v_actor_raw IS NOT NULL THEN
        BEGIN
            v_actor_id := v_actor_raw::UUID;
        EXCEPTION
            WHEN invalid_text_representation THEN
                v_actor_id := NULL;
        END;
    END IF;

    IF v_actor_id IS NULL THEN
        v_actor_raw := NULLIF(btrim(v_target_row ->> 'actor_id'), '');
        IF v_actor_raw IS NOT NULL THEN
            BEGIN
                v_actor_id := v_actor_raw::UUID;
            EXCEPTION
                WHEN invalid_text_representation THEN
                    v_actor_id := NULL;
            END;
        END IF;
    END IF;

    v_actor_id := COALESCE(v_actor_id, '00000000-0000-0000-0000-000000000000'::UUID);

    -- Resolve client IP safely from app.client_ip GUC (else NULL)
    v_ip_raw := NULLIF(btrim(current_setting('app.client_ip', true)), '');
    IF v_ip_raw IS NOT NULL THEN
        BEGIN
            v_ip_address := v_ip_raw::INET;
        EXCEPTION
            WHEN invalid_text_representation THEN
                v_ip_address := NULL;
        END;
    ELSE
        v_ip_address := NULL;
    END IF;

    -- Resolve target_id from trigger argument PK column (NULL when omitted for composite PKs)
    v_target_id := NULL;
    IF TG_NARGS >= 1 AND NULLIF(btrim(TG_ARGV[0]), '') IS NOT NULL THEN
        v_pk_col := btrim(TG_ARGV[0]);
        v_target_id_raw := NULLIF(btrim(v_target_row ->> v_pk_col), '');
        IF v_target_id_raw IS NOT NULL THEN
            BEGIN
                v_target_id := v_target_id_raw::BIGINT;
            EXCEPTION
                WHEN invalid_text_representation OR numeric_value_out_of_range THEN
                    v_target_id := NULL;
            END;
        END IF;
    END IF;

    INSERT INTO audit.audit_log (
        actor_id,
        action_type,
        target_entity,
        target_id,
        old_value,
        new_value,
        ip_address,
        previous_hash,
        enc_log_hash
    ) VALUES (
        v_actor_id,
        TG_OP,
        TG_TABLE_SCHEMA || '.' || TG_TABLE_NAME,
        v_target_id,
        v_old_scrubbed,
        v_new_scrubbed,
        v_ip_address,
        repeat('0', 64),  -- Placeholder upgraded to HMAC-SHA256 chain in 07_hmac_audit_chain.sql
        repeat('0', 64)   -- Placeholder upgraded to HMAC-SHA256 chain in 07_hmac_audit_chain.sql
    );

    RETURN NULL;
END;
$$;

-- Restrict direct invocation of audit functions from unprivileged roles
REVOKE ALL ON FUNCTION audit.fn_prevent_audit_mutation() FROM PUBLIC;
REVOKE ALL ON FUNCTION audit.fn_scrub_audit_jsonb(JSONB) FROM PUBLIC;
REVOKE ALL ON FUNCTION audit.fn_log_dml_change() FROM PUBLIC;

-- =============================================================================
-- 4. Idempotent DML Audit Triggers on Critical `banking.*` & `iam.*` Tables
-- =============================================================================

-- 4.1 banking.account
DROP TRIGGER IF EXISTS trg_audit_account_dml ON banking.account;
CREATE TRIGGER trg_audit_account_dml
    AFTER INSERT OR UPDATE OR DELETE ON banking.account
    FOR EACH ROW
    EXECUTE FUNCTION audit.fn_log_dml_change('account_id');

-- 4.2 banking.transaction
DROP TRIGGER IF EXISTS trg_audit_transaction_dml ON banking.transaction;
CREATE TRIGGER trg_audit_transaction_dml
    AFTER INSERT OR UPDATE OR DELETE ON banking.transaction
    FOR EACH ROW
    EXECUTE FUNCTION audit.fn_log_dml_change('transaction_id');

-- 4.3 banking.card
DROP TRIGGER IF EXISTS trg_audit_card_dml ON banking.card;
CREATE TRIGGER trg_audit_card_dml
    AFTER INSERT OR UPDATE OR DELETE ON banking.card
    FOR EACH ROW
    EXECUTE FUNCTION audit.fn_log_dml_change('card_id');

-- 4.4 banking.client
DROP TRIGGER IF EXISTS trg_audit_client_dml ON banking.client;
CREATE TRIGGER trg_audit_client_dml
    AFTER INSERT OR UPDATE OR DELETE ON banking.client
    FOR EACH ROW
    EXECUTE FUNCTION audit.fn_log_dml_change('client_id');

-- 4.5 banking.kyc_document
DROP TRIGGER IF EXISTS trg_audit_kyc_document_dml ON banking.kyc_document;
CREATE TRIGGER trg_audit_kyc_document_dml
    AFTER INSERT OR UPDATE OR DELETE ON banking.kyc_document
    FOR EACH ROW
    EXECUTE FUNCTION audit.fn_log_dml_change('kyc_id');

-- 4.6 banking.beneficiary
DROP TRIGGER IF EXISTS trg_audit_beneficiary_dml ON banking.beneficiary;
CREATE TRIGGER trg_audit_beneficiary_dml
    AFTER INSERT OR UPDATE OR DELETE ON banking.beneficiary
    FOR EACH ROW
    EXECUTE FUNCTION audit.fn_log_dml_change('beneficiary_id');

-- 4.7 iam.app_user
DROP TRIGGER IF EXISTS trg_audit_app_user_dml ON iam.app_user;
CREATE TRIGGER trg_audit_app_user_dml
    AFTER INSERT OR UPDATE OR DELETE ON iam.app_user
    FOR EACH ROW
    EXECUTE FUNCTION audit.fn_log_dml_change('user_id');

-- 4.8 iam.session
DROP TRIGGER IF EXISTS trg_audit_session_dml ON iam.session;
CREATE TRIGGER trg_audit_session_dml
    AFTER INSERT OR UPDATE OR DELETE ON iam.session
    FOR EACH ROW
    EXECUTE FUNCTION audit.fn_log_dml_change('session_id');

-- 4.9 iam.role_user (composite PK -> target_id logs as NULL)
DROP TRIGGER IF EXISTS trg_audit_role_user_dml ON iam.role_user;
CREATE TRIGGER trg_audit_role_user_dml
    AFTER INSERT OR UPDATE OR DELETE ON iam.role_user
    FOR EACH ROW
    EXECUTE FUNCTION audit.fn_log_dml_change();

-- 4.10 iam.role
DROP TRIGGER IF EXISTS trg_audit_role_dml ON iam.role;
CREATE TRIGGER trg_audit_role_dml
    AFTER INSERT OR UPDATE OR DELETE ON iam.role
    FOR EACH ROW
    EXECUTE FUNCTION audit.fn_log_dml_change('role_id');

-- 4.11 iam.permission
DROP TRIGGER IF EXISTS trg_audit_permission_dml ON iam.permission;
CREATE TRIGGER trg_audit_permission_dml
    AFTER INSERT OR UPDATE OR DELETE ON iam.permission
    FOR EACH ROW
    EXECUTE FUNCTION audit.fn_log_dml_change('permission_id');

-- 4.12 iam.permission_role (composite PK -> target_id logs as NULL)
DROP TRIGGER IF EXISTS trg_audit_permission_role_dml ON iam.permission_role;
CREATE TRIGGER trg_audit_permission_role_dml
    AFTER INSERT OR UPDATE OR DELETE ON iam.permission_role
    FOR EACH ROW
    EXECUTE FUNCTION audit.fn_log_dml_change();
