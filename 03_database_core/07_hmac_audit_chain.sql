-- =============================================================================
-- SecureBank Lab — Keyed HMAC-SHA256 Audit Hash Chain
-- =============================================================================
-- Target Database : securebank (PostgreSQL 15+)
-- Prerequisites   : 03_database_core/01_core_tables.sql
--                   03_database_core/02_roles_rbac.sql
--                   03_database_core/04_worm_audit_triggers.sql
--
-- Compliance & GRC Mapping:
--   - ISO/IEC 27001:2022 : A.5.28 (Collection of evidence — cryptographic chain
--                                   & external checkpoint anchoring)
--                          A.8.15 (Logging — tamper-evident event ledger)
--   - PCI-DSS v4.0       : Req. 10.3.4 (File integrity / cryptographic tamper
--                                       detection on audit logs)
--   - RGPD (EU 2016/679) : Art. 32 (Security of processing — log integrity)
--   - Moroccan Law 09-08 : Art. 23 (Security & confidentiality of personal data)
--
-- Cryptographic & Anti-Forking Architecture:
--   - Zero Hardcoded Keys: At runtime, services inject the keyed HMAC secret
--     fetched from HashiCorp Vault (mTLS port 8200) per transaction via
--     `SET LOCAL app.audit_hmac_key = '...'`. Missing, blank, or short
--     (< 32 chars) keys fail closed with SQLSTATE `22023`.
--   - Linear Serialization: `pg_advisory_xact_lock(772819401234567890)`
--     serializes concurrent inserts into `audit.audit_log` so `previous_hash`
--     reads the true latest tip without race conditions.
--   - UTC Canonicalization: `created_at` is normalized to UTC ISO-8601
--     microsecond precision (`YYYY-MM-DD"T"HH24:MI:SS.US"Z"`) before HMAC
--     computation, ensuring deterministic verification regardless of session
--     `TimeZone`.
--   - Fork Resistance & External Anchoring: Unique constraints on
--     `previous_hash` and `enc_log_hash` block chain branching at the B-tree
--     level, while WORM-protected `audit.audit_checkpoint` stores periodic
--     out-of-band Vault Transit / SIEM anchor receipts (closing the Phase 2
--     hash-chain critique and Task 3.1 fork-resistance critique).
-- =============================================================================

-- =============================================================================
-- 1. Anti-Forking Constraints & WORM Checkpoint Table (`audit` Schema)
-- =============================================================================

-- 1.1 Idempotently add post-lock `chain_seq` and enforce linear uniqueness
ALTER TABLE audit.audit_log ADD COLUMN IF NOT EXISTS chain_seq BIGINT;

DO $$
BEGIN
    IF NOT EXISTS (
        SELECT 1
        FROM pg_catalog.pg_constraint
        WHERE conname = 'uq_audit_log_chain_seq'
          AND conrelid = 'audit.audit_log'::regclass
    ) THEN
        ALTER TABLE audit.audit_log
            ADD CONSTRAINT uq_audit_log_chain_seq UNIQUE (chain_seq);
    END IF;

    IF NOT EXISTS (
        SELECT 1
        FROM pg_catalog.pg_constraint
        WHERE conname = 'uq_audit_log_previous_hash'
          AND conrelid = 'audit.audit_log'::regclass
    ) THEN
        ALTER TABLE audit.audit_log
            ADD CONSTRAINT uq_audit_log_previous_hash UNIQUE (previous_hash);
    END IF;

    IF NOT EXISTS (
        SELECT 1
        FROM pg_catalog.pg_constraint
        WHERE conname = 'uq_audit_log_enc_log_hash'
          AND conrelid = 'audit.audit_log'::regclass
    ) THEN
        ALTER TABLE audit.audit_log
            ADD CONSTRAINT uq_audit_log_enc_log_hash UNIQUE (enc_log_hash);
    END IF;
END $$;

-- 1.2 External checkpoint anchor table (Vault Transit / SIEM receipt store)
CREATE TABLE IF NOT EXISTS audit.audit_checkpoint (
    checkpoint_id        BIGINT GENERATED ALWAYS AS IDENTITY,
    anchor_log_id        BIGINT NOT NULL,
    anchor_log_hash      CHAR(64) NOT NULL,
    row_count            BIGINT NOT NULL,
    external_anchor_ref  VARCHAR(255) NOT NULL,
    created_at           TIMESTAMPTZ NOT NULL DEFAULT now(),

    CONSTRAINT pk_audit_checkpoint PRIMARY KEY (checkpoint_id),
    CONSTRAINT fk_audit_checkpoint_log
        FOREIGN KEY (anchor_log_id) REFERENCES audit.audit_log (log_id)
        ON DELETE RESTRICT,
    CONSTRAINT ck_audit_checkpoint_hash_hex
        CHECK (anchor_log_hash ~ '^[0-9a-f]{64}$'),
    CONSTRAINT ck_audit_checkpoint_row_count_positive
        CHECK (row_count > 0)
);

-- 1.3 Protect `audit.audit_checkpoint` with WORM immutability triggers
DROP TRIGGER IF EXISTS trg_audit_checkpoint_prevent_row_mutation ON audit.audit_checkpoint;
CREATE TRIGGER trg_audit_checkpoint_prevent_row_mutation
    BEFORE UPDATE OR DELETE ON audit.audit_checkpoint
    FOR EACH ROW
    EXECUTE FUNCTION audit.fn_prevent_audit_mutation();

DROP TRIGGER IF EXISTS trg_audit_checkpoint_prevent_truncate ON audit.audit_checkpoint;
CREATE TRIGGER trg_audit_checkpoint_prevent_truncate
    BEFORE TRUNCATE ON audit.audit_checkpoint
    FOR EACH STATEMENT
    EXECUTE FUNCTION audit.fn_prevent_audit_mutation();

-- =============================================================================
-- 2. Canonical HMAC-SHA256 Helper & Serialized BEFORE INSERT Chain Trigger
-- =============================================================================

-- 2.1 Deterministic canonical HMAC-SHA256 calculation over immutable log fields
DROP FUNCTION IF EXISTS audit.fn_compute_row_hmac(
    BIGINT, UUID, TEXT, TEXT, BIGINT, JSONB, JSONB, INET, TIMESTAMPTZ, TEXT, TEXT
);
DROP FUNCTION IF EXISTS audit.fn_compute_row_hmac(
    BIGINT, BIGINT, UUID, TEXT, TEXT, BIGINT, JSONB, JSONB, INET, TIMESTAMPTZ, TEXT, TEXT
);

CREATE OR REPLACE FUNCTION audit.fn_compute_row_hmac(
    p_log_id         BIGINT,
    p_chain_seq      BIGINT,
    p_actor_id       UUID,
    p_action_type    TEXT,
    p_target_entity  TEXT,
    p_target_id      BIGINT,
    p_old_value      JSONB,
    p_new_value      JSONB,
    p_ip_address     INET,
    p_created_at     TIMESTAMPTZ,
    p_previous_hash  TEXT,
    p_hmac_key       TEXT
)
RETURNS CHAR(64)
LANGUAGE plpgsql
IMMUTABLE
SET search_path = audit, pg_catalog, public, pg_temp
AS $$
DECLARE
    v_utc_ts   TEXT;
    v_payload  TEXT;
BEGIN
    v_utc_ts := to_char(p_created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"');

    v_payload := jsonb_build_array(
        p_log_id,
        p_chain_seq,
        p_actor_id::TEXT,
        p_action_type,
        p_target_entity,
        p_target_id,
        p_old_value,
        p_new_value,
        p_ip_address::TEXT,
        v_utc_ts,
        p_previous_hash
    )::TEXT;

    RETURN encode(
        public.hmac(
            convert_to(v_payload, 'UTF8'),
            convert_to(p_hmac_key, 'UTF8'),
            'sha256'
        ),
        'hex'
    )::CHAR(64);
END;
$$;

-- 2.2 Serialized BEFORE INSERT trigger chaining each row to the previous tip
CREATE OR REPLACE FUNCTION audit.fn_chain_audit_log()
RETURNS TRIGGER
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = audit, pg_catalog, public, pg_temp
AS $$
DECLARE
    v_key        TEXT;
    v_prev_hash  CHAR(64);
BEGIN
    v_key := current_setting('app.audit_hmac_key', true);
    IF v_key IS NULL OR char_length(btrim(v_key)) < 32 THEN
        RAISE EXCEPTION
            'Missing or insufficient HMAC key in session GUC "app.audit_hmac_key" (minimum 32 characters required).'
            USING ERRCODE = '22023';
    END IF;

    -- Note: transaction-level advisory lock prevents two concurrent API calls from grabbing the same prev_hash
    PERFORM pg_advisory_xact_lock(772819401234567890);

    NEW.created_at := COALESCE(NEW.created_at, now());
    NEW.chain_seq  := COALESCE((SELECT MAX(l.chain_seq) FROM audit.audit_log l), 0) + 1;

    SELECT l.enc_log_hash
    INTO v_prev_hash
    FROM audit.audit_log l
    ORDER BY l.chain_seq DESC
    LIMIT 1;

    NEW.previous_hash := COALESCE(v_prev_hash, repeat('0', 64));

    NEW.enc_log_hash := audit.fn_compute_row_hmac(
        NEW.log_id,
        NEW.chain_seq,
        NEW.actor_id,
        NEW.action_type,
        NEW.target_entity,
        NEW.target_id,
        NEW.old_value,
        NEW.new_value,
        NEW.ip_address,
        NEW.created_at,
        NEW.previous_hash,
        v_key
    );

    RETURN NEW;
END;
$$;

DROP TRIGGER IF EXISTS trg_audit_log_hash_chain ON audit.audit_log;
CREATE TRIGGER trg_audit_log_hash_chain
    BEFORE INSERT ON audit.audit_log
    FOR EACH ROW
    EXECUTE FUNCTION audit.fn_chain_audit_log();

-- =============================================================================
-- 3. Tamper-Detection Verifier & Out-of-Band Checkpoint Anchor Functions
-- =============================================================================

-- 3.1 Full-ledger + checkpoint integrity verifier
CREATE OR REPLACE FUNCTION audit.fn_verify_audit_chain()
RETURNS TABLE (
    is_valid             BOOLEAN,
    checked_rows         BIGINT,
    first_broken_log_id  BIGINT,
    failure_reason       TEXT
)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = audit, pg_catalog, public, pg_temp
AS $$
DECLARE
    v_key              TEXT;
    v_expected_prev    CHAR(64);
    v_computed_hmac    CHAR(64);
    v_count            BIGINT := 0;
    v_cp_actual_count  BIGINT;
    v_row              audit.audit_log%ROWTYPE;
    v_cp               RECORD;
BEGIN
    v_key := current_setting('app.audit_hmac_key', true);
    IF v_key IS NULL OR char_length(btrim(v_key)) < 32 THEN
        RAISE EXCEPTION
            'Missing or insufficient HMAC key in session GUC "app.audit_hmac_key" (minimum 32 characters required).'
            USING ERRCODE = '22023';
    END IF;

    v_expected_prev := repeat('0', 64);

    -- TODO: batch checkpoint verification in chunks of 50k rows once audit_log grows in prod; single-pass works for now
    FOR v_row IN
        SELECT *
        FROM audit.audit_log
        ORDER BY chain_seq ASC, log_id ASC
    LOOP
        v_count := v_count + 1;

        IF v_row.chain_seq IS DISTINCT FROM v_count THEN
            RETURN QUERY SELECT
                FALSE,
                v_count,
                v_row.log_id,
                format(
                    'Non-contiguous chain_seq at log_id=%s: expected=%s, got=%s',
                    v_row.log_id,
                    v_count,
                    v_row.chain_seq
                );
            RETURN;
        END IF;

        IF v_row.previous_hash IS DISTINCT FROM v_expected_prev THEN
            RETURN QUERY SELECT
                FALSE,
                v_count,
                v_row.log_id,
                format(
                    'Chain linkage mismatch at log_id=%s: expected previous_hash=%s, got=%s',
                    v_row.log_id,
                    v_expected_prev,
                    v_row.previous_hash
                );
            RETURN;
        END IF;

        v_computed_hmac := audit.fn_compute_row_hmac(
            v_row.log_id,
            v_row.chain_seq,
            v_row.actor_id,
            v_row.action_type,
            v_row.target_entity,
            v_row.target_id,
            v_row.old_value,
            v_row.new_value,
            v_row.ip_address,
            v_row.created_at,
            v_row.previous_hash,
            v_key
        );

        IF v_row.enc_log_hash IS DISTINCT FROM v_computed_hmac THEN
            RETURN QUERY SELECT
                FALSE,
                v_count,
                v_row.log_id,
                format(
                    'HMAC mismatch at log_id=%s (tampered payload or wrong app.audit_hmac_key)',
                    v_row.log_id
                );
            RETURN;
        END IF;

        v_expected_prev := v_row.enc_log_hash;
    END LOOP;

    -- Cross-check all external checkpoint anchors against live ledger rows & counts
    FOR v_cp IN
        SELECT
            cp.checkpoint_id,
            cp.anchor_log_id,
            cp.anchor_log_hash,
            cp.row_count,
            l.enc_log_hash AS actual_log_hash
        FROM audit.audit_checkpoint cp
        LEFT JOIN audit.audit_log l ON l.log_id = cp.anchor_log_id
        ORDER BY cp.checkpoint_id ASC
    LOOP
        IF v_cp.actual_log_hash IS NULL OR v_cp.actual_log_hash IS DISTINCT FROM v_cp.anchor_log_hash THEN
            RETURN QUERY SELECT
                FALSE,
                v_count,
                v_cp.anchor_log_id,
                format(
                    'Checkpoint mismatch at checkpoint_id=%s (anchor_log_id=%s): expected=%s, actual=%s',
                    v_cp.checkpoint_id,
                    v_cp.anchor_log_id,
                    v_cp.anchor_log_hash,
                    COALESCE(v_cp.actual_log_hash, '<MISSING>')
                );
            RETURN;
        END IF;

        SELECT COUNT(*)
        INTO v_cp_actual_count
        FROM audit.audit_log l
        WHERE l.log_id <= v_cp.anchor_log_id;

        IF v_cp_actual_count IS DISTINCT FROM v_cp.row_count THEN
            RETURN QUERY SELECT
                FALSE,
                v_count,
                v_cp.anchor_log_id,
                format(
                    'Checkpoint row_count mismatch at checkpoint_id=%s (anchor_log_id=%s): expected=%s, actual=%s',
                    v_cp.checkpoint_id,
                    v_cp.anchor_log_id,
                    v_cp.row_count,
                    v_cp_actual_count
                );
            RETURN;
        END IF;
    END LOOP;

    RETURN QUERY SELECT TRUE, v_count, NULL::BIGINT, 'OK'::TEXT;
    RETURN;
END;
$$;

-- 3.2 Anchor current ledger tip to `audit.audit_checkpoint` with external receipt
CREATE OR REPLACE FUNCTION audit.fn_create_audit_checkpoint(p_external_anchor_ref TEXT)
RETURNS BIGINT
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = audit, pg_catalog, public, pg_temp
AS $$
DECLARE
    v_anchor_log_id    BIGINT;
    v_anchor_log_hash  CHAR(64);
    v_row_count        BIGINT;
    v_checkpoint_id    BIGINT;
BEGIN
    IF p_external_anchor_ref IS NULL OR btrim(p_external_anchor_ref) = '' THEN
        RAISE EXCEPTION
            'External anchor reference (Vault Transit / SIEM receipt) must not be blank.'
            USING ERRCODE = '22023';
    END IF;

    PERFORM pg_advisory_xact_lock(772819401234567890);

    SELECT COUNT(*)
    INTO v_row_count
    FROM audit.audit_log;

    IF v_row_count = 0 THEN
        RAISE EXCEPTION
            'Cannot create audit checkpoint on an empty audit.audit_log ledger.'
            USING ERRCODE = '22023';
    END IF;

    SELECT l.log_id, l.enc_log_hash
    INTO v_anchor_log_id, v_anchor_log_hash
    FROM audit.audit_log l
    ORDER BY l.chain_seq DESC
    LIMIT 1;

    INSERT INTO audit.audit_checkpoint (
        anchor_log_id,
        anchor_log_hash,
        row_count,
        external_anchor_ref
    ) VALUES (
        v_anchor_log_id,
        v_anchor_log_hash,
        v_row_count,
        btrim(p_external_anchor_ref)
    )
    RETURNING checkpoint_id INTO v_checkpoint_id;

    RETURN v_checkpoint_id;
END;
$$;

-- =============================================================================
-- 4. Strict Least-Privilege Grants (Idempotent)
-- =============================================================================

REVOKE ALL ON TABLE audit.audit_checkpoint FROM
    PUBLIC,
    role_app_api, role_iam_auth, role_branch_staff, role_soc_readonly, role_audit_writer,
    svc_api, svc_iam, svc_branch, svc_soc, svc_audit;

REVOKE ALL ON FUNCTION audit.fn_compute_row_hmac(
    BIGINT, BIGINT, UUID, TEXT, TEXT, BIGINT, JSONB, JSONB, INET, TIMESTAMPTZ, TEXT, TEXT
) FROM
    PUBLIC,
    role_app_api, role_iam_auth, role_branch_staff, role_soc_readonly, role_audit_writer,
    svc_api, svc_iam, svc_branch, svc_soc, svc_audit;

REVOKE ALL ON FUNCTION audit.fn_chain_audit_log() FROM
    PUBLIC,
    role_app_api, role_iam_auth, role_branch_staff, role_soc_readonly, role_audit_writer,
    svc_api, svc_iam, svc_branch, svc_soc, svc_audit;

REVOKE ALL ON FUNCTION audit.fn_verify_audit_chain() FROM
    PUBLIC,
    role_app_api, role_iam_auth, role_branch_staff, role_soc_readonly, role_audit_writer,
    svc_api, svc_iam, svc_branch, svc_soc, svc_audit;

REVOKE ALL ON FUNCTION audit.fn_create_audit_checkpoint(TEXT) FROM
    PUBLIC,
    role_app_api, role_iam_auth, role_branch_staff, role_soc_readonly, role_audit_writer,
    svc_api, svc_iam, svc_branch, svc_soc, svc_audit;

-- `role_soc_readonly` may inspect checkpoints and execute chain verification only;
-- `fn_compute_row_hmac`, `fn_chain_audit_log`, and `fn_create_audit_checkpoint`
-- remain restricted to schema owner (`postgres` / dedicated anchoring job)
GRANT SELECT ON TABLE audit.audit_checkpoint TO role_soc_readonly;
GRANT EXECUTE ON FUNCTION audit.fn_verify_audit_chain() TO role_soc_readonly;
