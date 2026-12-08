-- 05_pgcrypto_vault.sql - aes-256 helpers for banking.* and iam.app_user
-- keys come from vault via SET LOCAL (app.banking_dek / app.iam_dek, min 32 chars)
-- compress-algo=0 on purpose so ciphertext length doesn't leak via compression
-- v1.3 2024-11-xx [TICKET-131]

CREATE EXTENSION IF NOT EXISTS pgcrypto;

-- banking domain (app.banking_dek)

CREATE OR REPLACE FUNCTION banking.fn_encrypt_text(p_plaintext TEXT)
RETURNS BYTEA
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp
AS $$
DECLARE
    v_dek TEXT;
BEGIN
    -- Hack: using SET LOCAL here so the DEK is scoped to this transaction and never leaks into PostgreSQL query logs
    v_dek := current_setting('app.banking_dek', true);
    IF v_dek IS NULL OR btrim(v_dek) = '' OR char_length(btrim(v_dek)) < 32 THEN
        RAISE EXCEPTION
            'Missing or insufficient DEK in session GUC "app.banking_dek" (minimum 32 characters required).'
            USING ERRCODE = '22023';
    END IF;

    IF p_plaintext IS NULL THEN
        RETURN NULL;
    END IF;

    RETURN public.pgp_sym_encrypt(
        p_plaintext,
        v_dek,
        'cipher-algo=aes256, compress-algo=0, s2k-digest-algo=sha256'
    );
END;
$$;

CREATE OR REPLACE FUNCTION banking.fn_decrypt_text(p_ciphertext BYTEA)
RETURNS TEXT
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp
AS $$
DECLARE
    v_dek TEXT;
BEGIN
    v_dek := current_setting('app.banking_dek', true);
    IF v_dek IS NULL OR btrim(v_dek) = '' OR char_length(btrim(v_dek)) < 32 THEN
        RAISE EXCEPTION
            'Missing or insufficient DEK in session GUC "app.banking_dek" (minimum 32 characters required).'
            USING ERRCODE = '22023';
    END IF;

    IF p_ciphertext IS NULL THEN
        RETURN NULL;
    END IF;

    RETURN public.pgp_sym_decrypt(p_ciphertext, v_dek);
END;
$$;

-- rotation helper (dba/postgres only, app roles don't get EXECUTE)
CREATE OR REPLACE FUNCTION banking.fn_reencrypt_text(p_ciphertext BYTEA)
RETURNS BYTEA
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp
AS $$
DECLARE
    v_dek_old    TEXT;
    v_dek_new    TEXT;
    v_plaintext  TEXT;
BEGIN
    v_dek_old := current_setting('app.banking_dek_old', true);
    IF v_dek_old IS NULL OR btrim(v_dek_old) = '' OR char_length(btrim(v_dek_old)) < 32 THEN
        RAISE EXCEPTION
            'Missing or insufficient DEK in session GUC "app.banking_dek_old" (minimum 32 characters required).'
            USING ERRCODE = '22023';
    END IF;

    v_dek_new := current_setting('app.banking_dek', true);
    IF v_dek_new IS NULL OR btrim(v_dek_new) = '' OR char_length(btrim(v_dek_new)) < 32 THEN
        RAISE EXCEPTION
            'Missing or insufficient DEK in session GUC "app.banking_dek" (minimum 32 characters required).'
            USING ERRCODE = '22023';
    END IF;

    IF p_ciphertext IS NULL THEN
        RETURN NULL;
    END IF;

    v_plaintext := public.pgp_sym_decrypt(p_ciphertext, v_dek_old);

    RETURN public.pgp_sym_encrypt(
        v_plaintext,
        v_dek_new,
        'cipher-algo=aes256, compress-algo=0, s2k-digest-algo=sha256'
    );
END;
$$;


-- iam MFA secrets (app.iam_dek)

CREATE OR REPLACE FUNCTION iam.fn_encrypt_mfa_secret(p_totp_seed TEXT)
RETURNS BYTEA
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp
AS $$
DECLARE
    v_dek TEXT;
BEGIN
    v_dek := current_setting('app.iam_dek', true);
    IF v_dek IS NULL OR btrim(v_dek) = '' OR char_length(btrim(v_dek)) < 32 THEN
        RAISE EXCEPTION
            'Missing or insufficient DEK in session GUC "app.iam_dek" (minimum 32 characters required).'
            USING ERRCODE = '22023';
    END IF;

    IF p_totp_seed IS NULL OR btrim(p_totp_seed) = '' THEN
        RAISE EXCEPTION
            'MFA TOTP seed must not be NULL or blank.'
            USING ERRCODE = '22023';
    END IF;

    RETURN public.pgp_sym_encrypt(
        p_totp_seed,
        v_dek,
        'cipher-algo=aes256, compress-algo=0, s2k-digest-algo=sha256'
    );
END;
$$;

CREATE OR REPLACE FUNCTION iam.fn_decrypt_mfa_secret(p_ciphertext BYTEA)
RETURNS TEXT
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp
AS $$
DECLARE
    v_dek TEXT;
BEGIN
    v_dek := current_setting('app.iam_dek', true);
    IF v_dek IS NULL OR btrim(v_dek) = '' OR char_length(btrim(v_dek)) < 32 THEN
        RAISE EXCEPTION
            'Missing or insufficient DEK in session GUC "app.iam_dek" (minimum 32 characters required).'
            USING ERRCODE = '22023';
    END IF;

    IF p_ciphertext IS NULL THEN
        RETURN NULL;
    END IF;

    RETURN public.pgp_sym_decrypt(p_ciphertext, v_dek);
END;
$$;

CREATE OR REPLACE FUNCTION iam.fn_reencrypt_mfa_secret(p_ciphertext BYTEA)
RETURNS BYTEA
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp
AS $$
DECLARE
    v_dek_old    TEXT;
    v_dek_new    TEXT;
    v_totp_seed  TEXT;
BEGIN
    v_dek_old := current_setting('app.iam_dek_old', true);
    IF v_dek_old IS NULL OR btrim(v_dek_old) = '' OR char_length(btrim(v_dek_old)) < 32 THEN
        RAISE EXCEPTION
            'Missing or insufficient DEK in session GUC "app.iam_dek_old" (minimum 32 characters required).'
            USING ERRCODE = '22023';
    END IF;

    v_dek_new := current_setting('app.iam_dek', true);
    IF v_dek_new IS NULL OR btrim(v_dek_new) = '' OR char_length(btrim(v_dek_new)) < 32 THEN
        RAISE EXCEPTION
            'Missing or insufficient DEK in session GUC "app.iam_dek" (minimum 32 characters required).'
            USING ERRCODE = '22023';
    END IF;

    IF p_ciphertext IS NULL THEN
        RETURN NULL;
    END IF;

    v_totp_seed := public.pgp_sym_decrypt(p_ciphertext, v_dek_old);

    RETURN public.pgp_sym_encrypt(
        v_totp_seed,
        v_dek_new,
        'cipher-algo=aes256, compress-algo=0, s2k-digest-algo=sha256'
    );
END;
$$;


-- attach NOT VALID if legacy rows lack a secret so deploy doesn't blow up; fix rows then VALIDATE CONSTRAINT
DO $$
BEGIN
    IF NOT EXISTS (
        SELECT 1
        FROM pg_catalog.pg_constraint
        WHERE conname = 'ck_app_user_mfa_secret_required'
          AND conrelid = 'iam.app_user'::regclass
    ) THEN
        IF NOT EXISTS (
            SELECT 1
            FROM iam.app_user
            WHERE mfa_enabled = TRUE
              AND enc_mfa_secret IS NULL
        ) THEN
            ALTER TABLE iam.app_user
                ADD CONSTRAINT ck_app_user_mfa_secret_required
                CHECK (NOT mfa_enabled OR enc_mfa_secret IS NOT NULL);
        ELSE
            ALTER TABLE iam.app_user
                ADD CONSTRAINT ck_app_user_mfa_secret_required
                CHECK (NOT mfa_enabled OR enc_mfa_secret IS NOT NULL) NOT VALID;
            RAISE NOTICE 'Added ck_app_user_mfa_secret_required as NOT VALID because existing iam.app_user rows have mfa_enabled = TRUE with NULL enc_mfa_secret.';
        END IF;
    END IF;
END $$;


-- reset function grants before re-applying (banking stays on api, iam stays on iam)
revoke all on function banking.fn_encrypt_text(TEXT) from
    PUBLIC,
    role_app_api, role_iam_auth, role_branch_staff, role_soc_readonly, role_audit_writer,
    svc_api, svc_iam, svc_branch, svc_soc, svc_audit;

revoke all on function banking.fn_decrypt_text(BYTEA) from
    PUBLIC,
    role_app_api, role_iam_auth, role_branch_staff, role_soc_readonly, role_audit_writer,
    svc_api, svc_iam, svc_branch, svc_soc, svc_audit;

revoke all on function banking.fn_reencrypt_text(BYTEA) from
    PUBLIC,
    role_app_api, role_iam_auth, role_branch_staff, role_soc_readonly, role_audit_writer,
    svc_api, svc_iam, svc_branch, svc_soc, svc_audit;

REVOKE ALL ON FUNCTION iam.fn_encrypt_mfa_secret(TEXT) FROM
    PUBLIC,
    role_app_api, role_iam_auth, role_branch_staff, role_soc_readonly, role_audit_writer,
    svc_api, svc_iam, svc_branch, svc_soc, svc_audit;

REVOKE ALL ON FUNCTION iam.fn_decrypt_mfa_secret(BYTEA) FROM
    PUBLIC,
    role_app_api, role_iam_auth, role_branch_staff, role_soc_readonly, role_audit_writer,
    svc_api, svc_iam, svc_branch, svc_soc, svc_audit;

REVOKE ALL ON FUNCTION iam.fn_reencrypt_mfa_secret(BYTEA) FROM
    PUBLIC,
    role_app_api, role_iam_auth, role_branch_staff, role_soc_readonly, role_audit_writer,
    svc_api, svc_iam, svc_branch, svc_soc, svc_audit;

GRANT EXECUTE ON FUNCTION banking.fn_encrypt_text(TEXT)  TO role_app_api;
GRANT EXECUTE ON FUNCTION banking.fn_decrypt_text(BYTEA) TO role_app_api;

grant execute on function iam.fn_encrypt_mfa_secret(TEXT)  to role_iam_auth;
grant execute on function iam.fn_decrypt_mfa_secret(BYTEA) to role_iam_auth;
