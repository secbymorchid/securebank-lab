-- =============================================================================
-- SecureBank Lab — Domain-Separated Column Encryption (pgcrypto + Vault DEKs)
-- =============================================================================
-- Target Database : securebank (PostgreSQL 15+)
-- Prerequisites   : 03_database_core/01_core_tables.sql
--                   03_database_core/02_roles_rbac.sql
--
-- Compliance & GRC Mapping:
--   - ISO/IEC 27001:2022 : A.8.24 (Use of cryptography — AES-256 symmetric
--                                   encryption with domain-separated DEKs)
--   - PCI-DSS v4.0       : Req. 3.5 (Primary account number & cardholder data
--                                    protected via strong cryptography)
--                          Req. 3.6 (Cryptographic keys secured, separated by
--                                    domain, and rotatable without key leakage)
--   - RGPD (EU 2016/679) : Art. 32  (Security of processing — encryption of PII)
--   - Moroccan Law 09-08 : Art. 23  (Security & confidentiality of personal data)
--
-- Key Management & Zero-Hardcoded-Secrets Architecture:
--   - NO cryptographic keys, passphrases, or test DEKs appear in this script.
--   - At runtime, FastAPI / IAM middleware fetches short-lived Data Encryption
--     Keys (DEKs) from HashiCorp Vault (mTLS port 8200) and injects them per
--     transaction via `SET LOCAL`:
--       * `app.banking_dek`     : Active AES-256 DEK for `banking.*` `enc_*` cols
--       * `app.iam_dek`         : Active AES-256 DEK for `iam.app_user.enc_mfa_secret`
--       * `app.banking_dek_old` : Previous banking DEK during PCI-DSS key rotation
--       * `app.iam_dek_old`     : Previous IAM DEK during key rotation
--   - All helpers enforce `'cipher-algo=aes256, compress-algo=0, s2k-digest-algo=sha256'` (AES-256 with
--     compression disabled to mitigate compression side-channel leakage) and
--     fail closed with SQLSTATE `22023` when the required DEK GUC is missing,
--     blank, or shorter than 32 characters.
--
-- Phase 2 Backlog Closure:
--   - Closes the Phase 2 encrypted MFA secret backlog item by providing
--     dedicated `iam.fn_encrypt_mfa_secret`, `iam.fn_decrypt_mfa_secret`, and
--     `iam.fn_reencrypt_mfa_secret` helpers bound to `app.iam_dek` /
--     `app.iam_dek_old`, plus `ck_app_user_mfa_secret_required` on `iam.app_user`.
-- =============================================================================

CREATE EXTENSION IF NOT EXISTS pgcrypto;

-- =============================================================================
-- 1. Banking Domain Encryption, Decryption & Rotation Helpers (`app.banking_dek`)
-- =============================================================================

-- 1.1 Encrypt sensitive `banking.*` text fields (`enc_cin`, `enc_passport`,
--     `enc_birth_date`, `enc_iban`, `enc_card_number`, `enc_file_path`, `enc_salary`)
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

-- 1.2 Decrypt sensitive `banking.*` ciphertext (`BYTEA` -> `TEXT`)
CREATE OR REPLACE FUNCTION banking.fn_decrypt_text(p_ciphertext BYTEA)
RETURNS TEXT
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

    IF p_ciphertext IS NULL THEN
        RETURN NULL;
    END IF;

    RETURN public.pgp_sym_decrypt(p_ciphertext, v_dek);
END;
$$;

-- 1.3 Rotate `banking.*` ciphertext from `app.banking_dek_old` -> `app.banking_dek`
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

-- =============================================================================
-- 2. IAM Domain MFA Secret Encryption & Rotation Helpers (`app.iam_dek`)
--    Closes Phase 2 Encrypted MFA Secret Backlog Item
-- =============================================================================

-- 2.1 Encrypt MFA TOTP seed (`iam.app_user.enc_mfa_secret`); rejects NULL/blank seeds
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

-- 2.2 Decrypt MFA TOTP seed (`iam.app_user.enc_mfa_secret`)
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

-- 2.3 Rotate MFA TOTP ciphertext from `app.iam_dek_old` -> `app.iam_dek`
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

-- =============================================================================
-- 3. Idempotent `iam.app_user` MFA Secret Integrity Constraint
-- =============================================================================
-- Enforces that MFA-enabled accounts always persist an encrypted MFA secret.
-- Checks existing rows first: validates immediately when clean, or attaches as
-- NOT VALID when legacy rows lack an encrypted secret so new writes are blocked
-- without breaking idempotent deployment.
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

-- =============================================================================
-- 4. Strict Least-Privilege Function Execution Grants
-- =============================================================================

-- Step 4.1: Deny-by-default reset — revoke all privileges on all 6 functions
-- from PUBLIC and all 10 managed roles (5 group + 5 service roles)
REVOKE ALL ON FUNCTION banking.fn_encrypt_text(TEXT) FROM
    PUBLIC,
    role_app_api, role_iam_auth, role_branch_staff, role_soc_readonly, role_audit_writer,
    svc_api, svc_iam, svc_branch, svc_soc, svc_audit;

REVOKE ALL ON FUNCTION banking.fn_decrypt_text(BYTEA) FROM
    PUBLIC,
    role_app_api, role_iam_auth, role_branch_staff, role_soc_readonly, role_audit_writer,
    svc_api, svc_iam, svc_branch, svc_soc, svc_audit;

REVOKE ALL ON FUNCTION banking.fn_reencrypt_text(BYTEA) FROM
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

-- Step 4.2: Domain-separated grants
--   * `banking.fn_encrypt_text` / `fn_decrypt_text` -> ONLY `role_app_api`
--   * `iam.fn_encrypt_mfa_secret` / `fn_decrypt_mfa_secret` -> ONLY `role_iam_auth`
--   * `fn_reencrypt_*` remain restricted to schema owner (`postgres` / DBA rotation)
--   * `role_branch_staff`, `role_soc_readonly`, `role_audit_writer`, `PUBLIC` -> ZERO EXECUTE
GRANT EXECUTE ON FUNCTION banking.fn_encrypt_text(TEXT) TO role_app_api;
GRANT EXECUTE ON FUNCTION banking.fn_decrypt_text(BYTEA) TO role_app_api;

GRANT EXECUTE ON FUNCTION iam.fn_encrypt_mfa_secret(TEXT) TO role_iam_auth;
GRANT EXECUTE ON FUNCTION iam.fn_decrypt_mfa_secret(BYTEA) TO role_iam_auth;
