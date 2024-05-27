-- =============================================================================
-- SecureBank Lab — Automated Security Verification Suite (30 Assertions)
-- =============================================================================
-- Target Database : securebank (PostgreSQL 15+)
-- Prerequisites   : 03_database_core/01_core_tables.sql through 03_database_core/07_hmac_audit_chain.sql
--
-- Compliance & GRC Mapping:
--   - ISO/IEC 27001:2022 : A.8.29 (Security testing in development & acceptance)
--                          Clause 9.1 (Monitoring, measurement, analysis & eval)
--   - PCI-DSS v4.0       : Req. 6.3 / Req. 11 (Security testing & control checks)
--   - RGPD (EU 2016/679) : Art. 32(1)(d) (Regular testing, assessing & evaluating
--                                        effectiveness of technical measures)
--   - Moroccan Law 09-08 : Art. 23 (Verification of security & confidentiality)
--
-- Execution Command:
--   psql -h localhost -U postgres -d securebank -v ON_ERROR_STOP=1 -f 03_database_core/08_security_test_suite.sql
--
-- Zero-Hardcoded-Secrets & Transaction Hygiene:
--   - All DEKs and HMAC keys (`banking_dek_v1/v2`, `iam_dek_v1/v2`,
--     `hmac_key_v1/v2`) are generated ephemerally at runtime via
--     `encode(public.gen_random_bytes(32), 'hex')` inside `pg_temp`.
--   - Entire suite executes inside a single `BEGIN; ... ROLLBACK;` block with
--     `ON COMMIT DROP` temporary tables, leaving zero persistent test rows.
--   - Negative assertions match exact PostgreSQL SQLSTATE codes (`23514`,
--     `42501`, `22023`, `39000`) — never blind `WHEN OTHERS`.
-- =============================================================================

\pset pager off

BEGIN;

-- =============================================================================
-- 0. Empty-Ledger Precondition Guard
-- =============================================================================
DO $$
DECLARE
    v_existing BIGINT;
BEGIN
    SELECT COUNT(*) INTO v_existing FROM audit.audit_log;
    IF v_existing > 0 THEN
        RAISE EXCEPTION
            'Precondition failed: audit.audit_log must be empty before running 08_security_test_suite.sql (found % rows).',
            v_existing;
    END IF;
END $$;

-- =============================================================================
-- 1. Ephemeral Test Result & Context Tables (`pg_temp`, Zero Persistent Data)
-- =============================================================================
CREATE TEMP TABLE pg_temp.security_test_results (
    test_id    TEXT PRIMARY KEY,
    domain     TEXT NOT NULL,
    test_name  TEXT NOT NULL,
    status     TEXT NOT NULL CHECK (status IN ('PASS', 'FAIL')),
    detail     TEXT NOT NULL
) ON COMMIT DROP;

CREATE TEMP TABLE pg_temp.test_ctx (
    banking_dek_v1  TEXT NOT NULL,
    banking_dek_v2  TEXT NOT NULL,
    iam_dek_v1      TEXT NOT NULL,
    iam_dek_v2      TEXT NOT NULL,
    hmac_key_v1     TEXT NOT NULL,
    hmac_key_v2     TEXT NOT NULL,
    agency1_id      BIGINT,
    agency2_id      BIGINT,
    product_id      BIGINT,
    client1_id      BIGINT,
    client2_id      BIGINT,
    actor1_id       UUID,
    actor2_id       UUID,
    account1_id     BIGINT,
    account2_id     BIGINT,
    card1_id        BIGINT,
    card2_id        BIGINT,
    user1_id        BIGINT,
    user2_id        BIGINT,
    incident1_id    BIGINT
) ON COMMIT DROP;

CREATE OR REPLACE FUNCTION pg_temp.record_test(
    p_test_id    TEXT,
    p_domain     TEXT,
    p_test_name  TEXT,
    p_passed     BOOLEAN,
    p_detail     TEXT
)
RETURNS VOID
LANGUAGE plpgsql
AS $$
BEGIN
    INSERT INTO pg_temp.security_test_results (test_id, domain, test_name, status, detail)
    VALUES (
        p_test_id,
        p_domain,
        p_test_name,
        CASE WHEN p_passed THEN 'PASS' ELSE 'FAIL' END,
        p_detail
    );
END;
$$;

-- =============================================================================
-- 2. Generate Ephemeral Cryptographic Keys & Seed Isolated Fixtures
-- =============================================================================
DO $$
DECLARE
    v_b_dek1    TEXT := encode(public.gen_random_bytes(32), 'hex');
    v_b_dek2    TEXT := encode(public.gen_random_bytes(32), 'hex');
    v_i_dek1    TEXT := encode(public.gen_random_bytes(32), 'hex');
    v_i_dek2    TEXT := encode(public.gen_random_bytes(32), 'hex');
    v_hmac1     TEXT := encode(public.gen_random_bytes(32), 'hex');
    v_hmac2     TEXT := encode(public.gen_random_bytes(32), 'hex');
    v_ag1       BIGINT;
    v_ag2       BIGINT;
    v_prod      BIGINT;
    v_cl1       BIGINT;
    v_cl2       BIGINT;
    v_act1      UUID;
    v_act2      UUID;
    v_acc1      BIGINT;
    v_acc2      BIGINT;
    v_cd1       BIGINT;
    v_cd2       BIGINT;
    v_usr1      BIGINT;
    v_usr2      BIGINT;
    v_inc1      BIGINT;
BEGIN
    PERFORM set_config('app.banking_dek', v_b_dek1, true);
    PERFORM set_config('app.iam_dek', v_i_dek1, true);
    PERFORM set_config('app.audit_hmac_key', v_hmac1, true);

    INSERT INTO banking.agency (agency_name, address, city, country)
    VALUES ('T00 Agency One', '10 Ave Mohammed V', 'Rabat', 'MA')
    RETURNING agency_id INTO v_ag1;

    INSERT INTO banking.agency (agency_name, address, city, country)
    VALUES ('T00 Agency Two', '20 Blvd Zerktouni', 'Casablanca', 'MA')
    RETURNING agency_id INTO v_ag2;

    INSERT INTO banking.product (product_name, product_type, interest_rate)
    VALUES ('T00 Epargne Standard', 'SAVINGS', 2.25)
    RETURNING product_id INTO v_prod;

    INSERT INTO banking.client (enc_cin, first_name, last_name, email, phone)
    VALUES (
        banking.fn_encrypt_text('AB123456'),
        'Amina',
        'El Fassi',
        'amina.elfassi@securebank.ma',
        '+212611223344'
    )
    RETURNING client_id, actor_id INTO v_cl1, v_act1;

    INSERT INTO banking.client (enc_cin, first_name, last_name, email, phone)
    VALUES (
        banking.fn_encrypt_text('CD789012'),
        'Youssef',
        'Bennani',
        'youssef.bennani@securebank.ma',
        '+212655667788'
    )
    RETURNING client_id, actor_id INTO v_cl2, v_act2;

    INSERT INTO banking.account (client_id, agency_id, product_id, account_number, enc_iban, balance, currency, account_type)
    VALUES (
        v_cl1, v_ag1, v_prod, 'ACC-2026-00014567',
        banking.fn_encrypt_text('MA64011519000001205000534921'),
        15000.00, 'MAD', 'SAVINGS'
    )
    RETURNING account_id INTO v_acc1;

    INSERT INTO banking.account (client_id, agency_id, product_id, account_number, enc_iban, balance, currency, account_type)
    VALUES (
        v_cl2, v_ag2, v_prod, 'ACC-2026-00028910',
        banking.fn_encrypt_text('MA64011519000001205000999888'),
        8200.00, 'MAD', 'SAVINGS'
    )
    RETURNING account_id INTO v_acc2;

    INSERT INTO banking.card (account_id, enc_card_number, card_last4, card_type, expiry_date)
    VALUES (
        v_acc1,
        banking.fn_encrypt_text('4532015112830366'),
        '0366', 'VISA', '2029-12-31'
    )
    RETURNING card_id INTO v_cd1;

    INSERT INTO banking.card (account_id, enc_card_number, card_last4, card_type, expiry_date)
    VALUES (
        v_acc2,
        banking.fn_encrypt_text('5413330089018910'),
        '8910', 'MASTERCARD', '2030-06-30'
    )
    RETURNING card_id INTO v_cd2;

    INSERT INTO iam.app_user (actor_id, client_id, username, email, enc_password_hash, mfa_enabled, enc_mfa_secret)
    VALUES (
        v_act1, v_cl1, 'amina.elfassi', 'amina.elfassi@securebank.ma',
        '$argon2id$v=19$m=65536,t=3,p=4$fixture1',
        TRUE,
        iam.fn_encrypt_mfa_secret('JBSWY3DPEHPK3PXP')
    )
    RETURNING user_id INTO v_usr1;

    INSERT INTO iam.app_user (actor_id, client_id, username, email, enc_password_hash, mfa_enabled, enc_mfa_secret)
    VALUES (
        v_act2, v_cl2, 'youssef.bennani', 'youssef.bennani@securebank.ma',
        '$argon2id$v=19$m=65536,t=3,p=4$fixture2',
        TRUE,
        iam.fn_encrypt_mfa_secret('KRSXG5CTMVRXEZLU')
    )
    RETURNING user_id INTO v_usr2;

    INSERT INTO audit.incident (actor_id, title, severity, status, description)
    VALUES (v_act1, 'Fixture SOC security alert', 'HIGH', 'OPEN', 'Seeded incident for masked view verification')
    RETURNING incident_id INTO v_inc1;

    INSERT INTO pg_temp.test_ctx VALUES (
        v_b_dek1, v_b_dek2, v_i_dek1, v_i_dek2, v_hmac1, v_hmac2,
        v_ag1, v_ag2, v_prod, v_cl1, v_cl2, v_act1, v_act2,
        v_acc1, v_acc2, v_cd1, v_cd2, v_usr1, v_usr2, v_inc1
    );
END $$;

-- =============================================================================
-- 3. Execute T01–T25 Security Assertions
-- =============================================================================
DO $$
DECLARE
    v_ctx            pg_temp.test_ctx%ROWTYPE;
    v_ok             BOOLEAN;
    v_cnt            BIGINT;
    v_rc             BIGINT;
    v_text           TEXT;
    v_bytes          BYTEA;
    v_sqlstate       TEXT;
    v_err_msg        TEXT;
    v_log_row        audit.audit_log%ROWTYPE;
    v_mid_log_id     BIGINT;
    v_cp_id          BIGINT;
    v_chain_valid    BOOLEAN;
    v_chain_rows     BIGINT;
    v_broken_id      BIGINT;
    v_chain_reason   TEXT;
    v_tamper_valid   BOOLEAN;
    v_tamper_id      BIGINT;
    v_tamper_reason  TEXT;
    v_wrong_valid    BOOLEAN;
    v_wrong_id       BIGINT;
    v_wrong_reason   TEXT;
    v_m_email        TEXT;
    v_m_phone        TEXT;
    v_m_acct         TEXT;
    v_m_pan          TEXT;
    v_priv1          BOOLEAN;
    v_priv2          BOOLEAN;
    v_priv3          BOOLEAN;
    v_priv4          BOOLEAN;
BEGIN
    SELECT * INTO v_ctx FROM pg_temp.test_ctx;

    -- Keep valid HMAC key set as baseline for audited DML tests
    PERFORM set_config('app.audit_hmac_key', v_ctx.hmac_key_v1, true);

    -- -------------------------------------------------------------------------
    -- T01 (3.1 Schema/Integrity): MFA enabled requires non-NULL enc_mfa_secret
    -- -------------------------------------------------------------------------
    v_ok := FALSE;
    v_sqlstate := 'NONE';
    BEGIN
        INSERT INTO iam.app_user (username, enc_password_hash, mfa_enabled, enc_mfa_secret)
        VALUES ('t01_no_mfa', '$argon2id$dummy', TRUE, NULL);
    EXCEPTION
        WHEN SQLSTATE '23514' THEN
            GET STACKED DIAGNOSTICS v_sqlstate = RETURNED_SQLSTATE, v_err_msg = MESSAGE_TEXT;
            v_ok := TRUE;
    END;
    PERFORM pg_temp.record_test('T01', '3.1 Schema', 'ck_app_user_mfa_secret_required rejects NULL enc_mfa_secret', v_ok, 'SQLSTATE=' || v_sqlstate);

    -- -------------------------------------------------------------------------
    -- T02 (3.1 Schema/Integrity): Negative balance and invalid ISO-4217 currency
    -- -------------------------------------------------------------------------
    v_priv1 := FALSE;
    BEGIN
        INSERT INTO banking.account (client_id, agency_id, product_id, account_number, enc_iban, balance, currency, account_type)
        VALUES (v_ctx.client1_id, v_ctx.agency1_id, v_ctx.product_id, 'ACC-T02-NEG', '\x00'::bytea, -10.00, 'MAD', 'CHECKING');
    EXCEPTION
        WHEN SQLSTATE '23514' THEN
            v_priv1 := TRUE;
    END;

    v_priv2 := FALSE;
    BEGIN
        INSERT INTO banking.account (client_id, agency_id, product_id, account_number, enc_iban, balance, currency, account_type)
        VALUES (v_ctx.client1_id, v_ctx.agency1_id, v_ctx.product_id, 'ACC-T02-CUR', '\x00'::bytea, 100.00, 'XX1', 'CHECKING');
    EXCEPTION
        WHEN SQLSTATE '23514' THEN
            v_priv2 := TRUE;
    END;
    PERFORM pg_temp.record_test('T02', '3.1 Schema', 'Negative balance & invalid currency blocked (23514)', v_priv1 AND v_priv2, format('neg_bal=%s, bad_cur=%s', v_priv1, v_priv2));

    -- -------------------------------------------------------------------------
    -- T03 (3.2 RBAC): PUBLIC lockdown on database & all 3 domain schemas
    -- -------------------------------------------------------------------------
    v_priv1 := NOT has_database_privilege('public', 'securebank', 'CONNECT');
    v_priv2 := NOT has_schema_privilege('public', 'banking', 'USAGE');
    v_priv3 := NOT has_schema_privilege('public', 'iam', 'USAGE');
    v_priv4 := NOT has_schema_privilege('public', 'audit', 'USAGE');
    PERFORM pg_temp.record_test('T03', '3.2 RBAC', 'PUBLIC has zero CONNECT and zero schema USAGE', v_priv1 AND v_priv2 AND v_priv3 AND v_priv4, format('db=%s, banking=%s, iam=%s, audit=%s', v_priv1, v_priv2, v_priv3, v_priv4));

    -- -------------------------------------------------------------------------
    -- T04 (3.2 RBAC): svc_api denied iam.*, audit.*, and DELETE on banking.account
    -- -------------------------------------------------------------------------
    v_priv1 := FALSE;
    BEGIN
        SET LOCAL ROLE svc_api;
        SELECT count(*) INTO v_cnt FROM iam.app_user;
    EXCEPTION
        WHEN SQLSTATE '42501' THEN v_priv1 := TRUE;
    END;
    RESET ROLE;

    v_priv2 := FALSE;
    BEGIN
        SET LOCAL ROLE svc_api;
        SELECT count(*) INTO v_cnt FROM audit.audit_log;
    EXCEPTION
        WHEN SQLSTATE '42501' THEN v_priv2 := TRUE;
    END;
    RESET ROLE;

    v_priv3 := FALSE;
    BEGIN
        SET LOCAL ROLE svc_api;
        DELETE FROM banking.account WHERE account_id = v_ctx.account1_id;
    EXCEPTION
        WHEN SQLSTATE '42501' THEN v_priv3 := TRUE;
    END;
    RESET ROLE;
    PERFORM pg_temp.record_test('T04', '3.2 RBAC', 'svc_api denied iam/audit SELECT and banking DELETE (42501)', v_priv1 AND v_priv2 AND v_priv3, format('iam=%s, audit=%s, del_acct=%s', v_priv1, v_priv2, v_priv3));

    -- -------------------------------------------------------------------------
    -- T05 (3.2 RBAC): svc_iam denied banking.client & audit.audit_log
    -- -------------------------------------------------------------------------
    v_priv1 := FALSE;
    BEGIN
        SET LOCAL ROLE svc_iam;
        SELECT count(*) INTO v_cnt FROM banking.client;
    EXCEPTION
        WHEN SQLSTATE '42501' THEN v_priv1 := TRUE;
    END;
    RESET ROLE;

    v_priv2 := FALSE;
    BEGIN
        SET LOCAL ROLE svc_iam;
        SELECT count(*) INTO v_cnt FROM audit.audit_log;
    EXCEPTION
        WHEN SQLSTATE '42501' THEN v_priv2 := TRUE;
    END;
    RESET ROLE;
    PERFORM pg_temp.record_test('T05', '3.2 RBAC', 'svc_iam denied banking.client & audit.audit_log (42501)', v_priv1 AND v_priv2, format('banking=%s, audit=%s', v_priv1, v_priv2));

    -- -------------------------------------------------------------------------
    -- T06 (3.2 RBAC): svc_soc & svc_audit separation of duties
    -- -------------------------------------------------------------------------
    v_priv1 := FALSE;
    BEGIN
        SET LOCAL ROLE svc_soc;
        INSERT INTO audit.audit_log (actor_id, action_type, previous_hash, enc_log_hash)
        VALUES (v_ctx.actor1_id, 'INSERT', repeat('0', 64), repeat('0', 64));
    EXCEPTION
        WHEN SQLSTATE '42501' THEN v_priv1 := TRUE;
    END;
    RESET ROLE;

    v_priv2 := FALSE;
    BEGIN
        SET LOCAL ROLE svc_soc;
        SELECT count(*) INTO v_cnt FROM banking.client;
    EXCEPTION
        WHEN SQLSTATE '42501' THEN v_priv2 := TRUE;
    END;
    RESET ROLE;

    v_priv3 := FALSE;
    BEGIN
        SET LOCAL ROLE svc_audit;
        SELECT count(*) INTO v_cnt FROM audit.audit_log;
    EXCEPTION
        WHEN SQLSTATE '42501' THEN v_priv3 := TRUE;
    END;
    RESET ROLE;
    PERFORM pg_temp.record_test('T06', '3.2 RBAC', 'svc_soc read-only & svc_audit write-only enforced (42501)', v_priv1 AND v_priv2 AND v_priv3, format('soc_ins=%s, soc_bank=%s, audit_sel=%s', v_priv1, v_priv2, v_priv3));

    -- -------------------------------------------------------------------------
    -- T07 (3.3 RLS): svc_api fail-closed with unset app.current_client_id
    -- -------------------------------------------------------------------------
    PERFORM set_config('app.current_client_id', '', true);
    SET LOCAL ROLE svc_api;
    SELECT count(*) INTO v_cnt FROM banking.client;
    v_priv1 := (v_cnt = 0);
    SELECT count(*) INTO v_cnt FROM banking.account;
    v_priv2 := (v_cnt = 0);
    SELECT count(*) INTO v_cnt FROM banking.card;
    v_priv3 := (v_cnt = 0);
    RESET ROLE;

    v_priv4 := FALSE;
    BEGIN
        SET LOCAL ROLE svc_api;
        INSERT INTO banking.account (client_id, agency_id, product_id, account_number, enc_iban, account_type)
        VALUES (v_ctx.client1_id, v_ctx.agency1_id, v_ctx.product_id, 'ACC-T07-FAIL', '\x00'::bytea, 'CHECKING');
    EXCEPTION
        WHEN SQLSTATE '42501' THEN v_priv4 := TRUE;
    END;
    RESET ROLE;
    PERFORM pg_temp.record_test('T07', '3.3 RLS', 'svc_api unset GUC yields 0 rows & 42501 on INSERT', v_priv1 AND v_priv2 AND v_priv3 AND v_priv4, format('cl0=%s, ac0=%s, cd0=%s, ins42501=%s', v_priv1, v_priv2, v_priv3, v_priv4));

    -- -------------------------------------------------------------------------
    -- T08 (3.3 RLS): svc_api cross-tenant isolation when scoped to client1
    -- -------------------------------------------------------------------------
    PERFORM set_config('app.current_client_id', v_ctx.client1_id::TEXT, true);
    SET LOCAL ROLE svc_api;
    SELECT count(*) INTO v_cnt FROM banking.client;
    v_priv1 := (v_cnt = 1);
    UPDATE banking.account SET status = 'FROZEN' WHERE account_id = v_ctx.account2_id;
    GET DIAGNOSTICS v_rc = ROW_COUNT;
    v_priv2 := (v_rc = 0);
    RESET ROLE;

    v_priv3 := FALSE;
    BEGIN
        SET LOCAL ROLE svc_api;
        INSERT INTO banking.account (client_id, agency_id, product_id, account_number, enc_iban, account_type)
        VALUES (v_ctx.client2_id, v_ctx.agency2_id, v_ctx.product_id, 'ACC-T08-CROSS', '\x00'::bytea, 'CHECKING');
    EXCEPTION
        WHEN SQLSTATE '42501' THEN v_priv3 := TRUE;
    END;
    RESET ROLE;
    PERFORM pg_temp.record_test('T08', '3.3 RLS', 'svc_api scoped to client1 blocks cross-tenant R/W', v_priv1 AND v_priv2 AND v_priv3, format('own_cnt1=%s, upd_other0=%s, cross_ins42501=%s', v_priv1, v_priv2, v_priv3));

    -- -------------------------------------------------------------------------
    -- T09 (3.3 RLS): svc_branch agency scoping & svc_iam fail-closed unset GUCs
    -- -------------------------------------------------------------------------
    PERFORM set_config('app.current_agency_id', '', true);
    PERFORM set_config('app.current_client_id', '', true);
    PERFORM set_config('app.access_scope', '', true);
    SET LOCAL ROLE svc_branch;
    SELECT count(*) INTO v_cnt FROM banking.client;
    v_priv1 := (v_cnt = 0);
    PERFORM set_config('app.current_agency_id', v_ctx.agency1_id::TEXT, true);
    SELECT count(*) INTO v_cnt FROM banking.account;
    v_priv2 := (v_cnt = 1);
    SELECT count(*) INTO v_cnt FROM banking.client;
    v_priv3 := (v_cnt = 1);
    RESET ROLE;

    PERFORM set_config('app.current_user_id', '', true);
    PERFORM set_config('app.current_actor_id', '', true);
    PERFORM set_config('app.auth_lookup', '', true);
    SET LOCAL ROLE svc_iam;
    SELECT count(*) INTO v_cnt FROM iam.app_user;
    v_priv4 := (v_cnt = 0);
    RESET ROLE;
    PERFORM pg_temp.record_test('T09', '3.3 RLS', 'svc_branch agency isolation & svc_iam unset-GUC fail-closed', v_priv1 AND v_priv2 AND v_priv3 AND v_priv4, format('br_unset0=%s, br_ag1_ac=%s, br_ag1_cl=%s, iam_unset0=%s', v_priv1, v_priv2, v_priv3, v_priv4));

    -- -------------------------------------------------------------------------
    -- T10 (3.4 Audit): Unprivileged svc_api UPDATE emits scrubbed audit row
    -- -------------------------------------------------------------------------
    PERFORM set_config('app.current_client_id', v_ctx.client1_id::TEXT, true);
    PERFORM set_config('app.current_actor_id', v_ctx.actor1_id::TEXT, true);
    PERFORM set_config('app.audit_hmac_key', v_ctx.hmac_key_v1, true);
    SET LOCAL ROLE svc_api;
    UPDATE banking.client SET phone = '+212699999999' WHERE client_id = v_ctx.client1_id;
    RESET ROLE;

    SELECT * INTO v_log_row
    FROM audit.audit_log
    WHERE target_entity = 'banking.client'
      AND target_id = v_ctx.client1_id
      AND action_type = 'UPDATE'
    ORDER BY log_id DESC
    LIMIT 1;

    v_ok := (
        v_log_row.log_id IS NOT NULL
        AND v_log_row.actor_id = v_ctx.actor1_id
        AND v_log_row.old_value ->> 'phone' = '[REDACTED]'
        AND v_log_row.new_value ->> 'phone' = '[REDACTED]'
        AND v_log_row.old_value ->> 'email' = '[REDACTED]'
        AND v_log_row.new_value ->> 'email' = '[REDACTED]'
        AND v_log_row.old_value ->> 'first_name' = '[REDACTED]'
        AND v_log_row.new_value ->> 'first_name' = '[REDACTED]'
        AND v_log_row.old_value ->> 'last_name' = '[REDACTED]'
        AND v_log_row.new_value ->> 'last_name' = '[REDACTED]'
        AND v_log_row.old_value ->> 'enc_cin' = '[REDACTED]'
        AND v_log_row.new_value ->> 'enc_cin' = '[REDACTED]'
        AND v_log_row.old_value::TEXT NOT LIKE '%611223344%'
        AND v_log_row.new_value::TEXT NOT LIKE '%699999999%'
        AND v_log_row.new_value::TEXT NOT LIKE '%amina.elfassi%'
    );
    PERFORM pg_temp.record_test('T10', '3.4 WORM/Audit', 'svc_api UPDATE emits audit row with all PII/enc_* REDACTED', v_ok, format('log_id=%s, actor=%s', v_log_row.log_id, v_log_row.actor_id));

    -- -------------------------------------------------------------------------
    -- T11 (3.4 WORM): UPDATE, DELETE, TRUNCATE on audit.audit_log raise 42501
    -- -------------------------------------------------------------------------
    v_priv1 := FALSE;
    BEGIN
        UPDATE audit.audit_log SET action_type = 'TAMPERED' WHERE log_id = v_log_row.log_id;
    EXCEPTION WHEN SQLSTATE '42501' THEN v_priv1 := TRUE;
    END;

    v_priv2 := FALSE;
    BEGIN
        DELETE FROM audit.audit_log WHERE log_id = v_log_row.log_id;
    EXCEPTION WHEN SQLSTATE '42501' THEN v_priv2 := TRUE;
    END;

    v_priv3 := FALSE;
    BEGIN
        TRUNCATE TABLE audit.audit_log CASCADE;
    EXCEPTION WHEN SQLSTATE '42501' THEN v_priv3 := TRUE;
    END;
    PERFORM pg_temp.record_test('T11', '3.4 WORM/Audit', 'audit.audit_log blocks UPDATE, DELETE, TRUNCATE (42501)', v_priv1 AND v_priv2 AND v_priv3, format('upd=%s, del=%s, trunc=%s', v_priv1, v_priv2, v_priv3));

    -- -------------------------------------------------------------------------
    -- T12 (3.4/3.7 WORM): UPDATE, DELETE, TRUNCATE on audit.audit_checkpoint -> 42501
    -- -------------------------------------------------------------------------
    v_cp_id := audit.fn_create_audit_checkpoint('vault:transit/audit-anchor:v1:t12-worm');
    v_priv1 := FALSE;
    BEGIN
        UPDATE audit.audit_checkpoint SET external_anchor_ref = 'tampered' WHERE checkpoint_id = v_cp_id;
    EXCEPTION WHEN SQLSTATE '42501' THEN v_priv1 := TRUE;
    END;

    v_priv2 := FALSE;
    BEGIN
        DELETE FROM audit.audit_checkpoint WHERE checkpoint_id = v_cp_id;
    EXCEPTION WHEN SQLSTATE '42501' THEN v_priv2 := TRUE;
    END;

    v_priv3 := FALSE;
    BEGIN
        TRUNCATE TABLE audit.audit_checkpoint;
    EXCEPTION WHEN SQLSTATE '42501' THEN v_priv3 := TRUE;
    END;
    PERFORM pg_temp.record_test('T12', '3.4/3.7 WORM', 'audit.audit_checkpoint blocks UPDATE, DELETE, TRUNCATE (42501)', v_priv1 AND v_priv2 AND v_priv3, format('upd=%s, del=%s, trunc=%s', v_priv1, v_priv2, v_priv3));

    -- -------------------------------------------------------------------------
    -- T13 (3.5 Crypto): Fail-closed DEK check on unset & < 32 char GUCs (22023)
    -- -------------------------------------------------------------------------
    v_priv1 := FALSE;
    BEGIN
        PERFORM set_config('app.banking_dek', '', true);
        PERFORM banking.fn_encrypt_text('AB123456');
    EXCEPTION WHEN SQLSTATE '22023' THEN v_priv1 := TRUE;
    END;

    v_priv2 := FALSE;
    BEGIN
        PERFORM set_config('app.banking_dek', 'short-dek', true);
        PERFORM banking.fn_encrypt_text('AB123456');
    EXCEPTION WHEN SQLSTATE '22023' THEN v_priv2 := TRUE;
    END;

    v_priv3 := FALSE;
    BEGIN
        PERFORM set_config('app.iam_dek', '', true);
        PERFORM iam.fn_encrypt_mfa_secret('JBSWY3DPEHPK3PXP');
    EXCEPTION WHEN SQLSTATE '22023' THEN v_priv3 := TRUE;
    END;

    v_priv4 := FALSE;
    BEGIN
        PERFORM set_config('app.iam_dek', 'short-iam-dek', true);
        PERFORM iam.fn_encrypt_mfa_secret('JBSWY3DPEHPK3PXP');
    EXCEPTION WHEN SQLSTATE '22023' THEN v_priv4 := TRUE;
    END;
    PERFORM pg_temp.record_test('T13', '3.5 Crypto', 'Unset & <32-char banking/iam DEKs fail closed (22023)', v_priv1 AND v_priv2 AND v_priv3 AND v_priv4, format('b_unset=%s, b_short=%s, i_unset=%s, i_short=%s', v_priv1, v_priv2, v_priv3, v_priv4));

    -- -------------------------------------------------------------------------
    -- T14 (3.5 Crypto): Banking CIN/PAN ciphertext-at-rest, decrypt & wrong DEK
    -- -------------------------------------------------------------------------
    PERFORM set_config('app.current_client_id', v_ctx.client1_id::TEXT, true);
    PERFORM set_config('app.banking_dek', v_ctx.banking_dek_v1, true);
    SET LOCAL ROLE svc_api;
    SELECT
        position('AB123456' IN encode(c.enc_cin, 'escape')) = 0
        AND banking.fn_decrypt_text(c.enc_cin) = 'AB123456',
        position('4532015112830366' IN encode(cd.enc_card_number, 'escape')) = 0
        AND banking.fn_decrypt_text(cd.enc_card_number) = '4532015112830366'
    INTO v_priv1, v_priv2
    FROM banking.client c
    JOIN banking.card cd ON cd.card_id = v_ctx.card1_id
    WHERE c.client_id = v_ctx.client1_id;
    RESET ROLE;

    v_priv3 := FALSE;
    BEGIN
        PERFORM set_config('app.banking_dek', v_ctx.banking_dek_v2, true);
        SET LOCAL ROLE svc_api;
        SELECT banking.fn_decrypt_text(enc_cin) INTO v_text
        FROM banking.client WHERE client_id = v_ctx.client1_id;
    EXCEPTION WHEN SQLSTATE '39000' THEN v_priv3 := TRUE;
    END;
    RESET ROLE;
    PERFORM pg_temp.record_test('T14', '3.5 Crypto', 'svc_api CIN/PAN ciphertext-at-rest, round-trip & wrong-DEK 39000', v_priv1 AND v_priv2 AND v_priv3, format('cin_ok=%s, pan_ok=%s, wrong_dek_39000=%s', v_priv1, v_priv2, v_priv3));

    -- -------------------------------------------------------------------------
    -- T15 (3.5 Crypto): IAM MFA secret round-trip & wrong DEK under svc_iam
    -- -------------------------------------------------------------------------
    PERFORM set_config('app.current_user_id', v_ctx.user1_id::TEXT, true);
    PERFORM set_config('app.iam_dek', v_ctx.iam_dek_v1, true);
    SET LOCAL ROLE svc_iam;
    SELECT iam.fn_decrypt_mfa_secret(enc_mfa_secret) = 'JBSWY3DPEHPK3PXP'
    INTO v_priv1
    FROM iam.app_user WHERE user_id = v_ctx.user1_id;
    RESET ROLE;

    v_priv2 := FALSE;
    BEGIN
        PERFORM set_config('app.iam_dek', v_ctx.iam_dek_v2, true);
        SET LOCAL ROLE svc_iam;
        SELECT iam.fn_decrypt_mfa_secret(enc_mfa_secret) INTO v_text
        FROM iam.app_user WHERE user_id = v_ctx.user1_id;
    EXCEPTION WHEN SQLSTATE '39000' THEN v_priv2 := TRUE;
    END;
    RESET ROLE;
    PERFORM pg_temp.record_test('T15', '3.5 Crypto', 'svc_iam MFA round-trip & wrong-DEK 39000', v_priv1 AND v_priv2, format('mfa_ok=%s, wrong_dek_39000=%s', v_priv1, v_priv2));

    -- -------------------------------------------------------------------------
    -- T16 (3.5 Crypto): Key rotation (v1 -> v2) for banking & IAM as postgres
    -- -------------------------------------------------------------------------
    PERFORM set_config('app.audit_hmac_key', v_ctx.hmac_key_v1, true);
    PERFORM set_config('app.banking_dek_old', v_ctx.banking_dek_v1, true);
    PERFORM set_config('app.banking_dek', v_ctx.banking_dek_v2, true);
    PERFORM set_config('app.iam_dek_old', v_ctx.iam_dek_v1, true);
    PERFORM set_config('app.iam_dek', v_ctx.iam_dek_v2, true);

    UPDATE banking.client
    SET enc_cin = banking.fn_reencrypt_text(enc_cin)
    WHERE client_id = v_ctx.client1_id;

    UPDATE iam.app_user
    SET enc_mfa_secret = iam.fn_reencrypt_mfa_secret(enc_mfa_secret)
    WHERE user_id = v_ctx.user1_id;

    SELECT banking.fn_decrypt_text(enc_cin) = 'AB123456' INTO v_priv1
    FROM banking.client WHERE client_id = v_ctx.client1_id;

    SELECT iam.fn_decrypt_mfa_secret(enc_mfa_secret) = 'JBSWY3DPEHPK3PXP' INTO v_priv2
    FROM iam.app_user WHERE user_id = v_ctx.user1_id;

    v_priv3 := FALSE;
    BEGIN
        PERFORM set_config('app.banking_dek', v_ctx.banking_dek_v1, true);
        SELECT banking.fn_decrypt_text(enc_cin) INTO v_text
        FROM banking.client WHERE client_id = v_ctx.client1_id;
    EXCEPTION WHEN SQLSTATE '39000' THEN v_priv3 := TRUE;
    END;

    v_priv4 := FALSE;
    BEGIN
        PERFORM set_config('app.iam_dek', v_ctx.iam_dek_v1, true);
        SELECT iam.fn_decrypt_mfa_secret(enc_mfa_secret) INTO v_text
        FROM iam.app_user WHERE user_id = v_ctx.user1_id;
    EXCEPTION WHEN SQLSTATE '39000' THEN v_priv4 := TRUE;
    END;
    PERFORM pg_temp.record_test('T16', '3.5 Crypto', 'Banking & IAM DEK rotation v1->v2 succeeds & rejects v1 (39000)', v_priv1 AND v_priv2 AND v_priv3 AND v_priv4, format('b_v2=%s, i_v2=%s, b_v1_39000=%s, i_v1_39000=%s', v_priv1, v_priv2, v_priv3, v_priv4));

    -- -------------------------------------------------------------------------
    -- T17 (3.5 Crypto): Cross-domain & unprivileged crypto denials (42501)
    -- -------------------------------------------------------------------------
    v_priv1 := FALSE;
    BEGIN
        SET LOCAL ROLE svc_api;
        PERFORM iam.fn_decrypt_mfa_secret('\x00'::bytea);
    EXCEPTION WHEN SQLSTATE '42501' THEN v_priv1 := TRUE;
    END;
    RESET ROLE;

    v_priv2 := FALSE;
    BEGIN
        SET LOCAL ROLE svc_iam;
        PERFORM banking.fn_decrypt_text('\x00'::bytea);
    EXCEPTION WHEN SQLSTATE '42501' THEN v_priv2 := TRUE;
    END;
    RESET ROLE;

    v_priv3 := FALSE;
    BEGIN
        SET LOCAL ROLE svc_branch;
        PERFORM banking.fn_decrypt_text('\x00'::bytea);
    EXCEPTION WHEN SQLSTATE '42501' THEN
        BEGIN
            SET LOCAL ROLE svc_branch;
            PERFORM iam.fn_decrypt_mfa_secret('\x00'::bytea);
        EXCEPTION WHEN SQLSTATE '42501' THEN v_priv3 := TRUE;
        END;
    END;
    RESET ROLE;

    v_priv4 := FALSE;
    BEGIN
        SET LOCAL ROLE svc_soc;
        PERFORM banking.fn_decrypt_text('\x00'::bytea);
    EXCEPTION WHEN SQLSTATE '42501' THEN
        BEGIN
            SET LOCAL ROLE svc_soc;
            PERFORM iam.fn_decrypt_mfa_secret('\x00'::bytea);
        EXCEPTION WHEN SQLSTATE '42501' THEN v_priv4 := TRUE;
        END;
    END;
    RESET ROLE;
    PERFORM pg_temp.record_test('T17', '3.5 Crypto', 'Cross-domain & branch/SOC crypto calls denied (42501)', v_priv1 AND v_priv2 AND v_priv3 AND v_priv4, format('api_iam=%s, iam_bank=%s, branch=%s, soc=%s', v_priv1, v_priv2, v_priv3, v_priv4));

    -- -------------------------------------------------------------------------
    -- T18 (3.6 Views): pg_class.reloptions security_invoker & security_barrier
    -- -------------------------------------------------------------------------
    SELECT count(*) INTO v_cnt
    FROM pg_catalog.pg_class c
    JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
    WHERE c.relkind = 'v'
      AND (
          (n.nspname = 'banking' AND c.relname IN ('v_branch_client_masked', 'v_branch_account_masked', 'v_branch_card_masked')
           AND c.reloptions @> ARRAY['security_invoker=true', 'security_barrier=true'])
          OR
          (n.nspname = 'audit' AND c.relname IN ('v_soc_audit_feed', 'v_soc_incidents_masked')
           AND c.reloptions @> ARRAY['security_invoker=true', 'security_barrier=true'])
          OR
          (n.nspname = 'audit' AND c.relname = 'v_soc_iam_security_posture'
           AND c.reloptions @> ARRAY['security_barrier=true'])
      );
    PERFORM pg_temp.record_test('T18', '3.6 Views', 'All 6 views carry expected security_invoker/security_barrier options', v_cnt = 6, format('matched_views=%s/6', v_cnt));

    -- -------------------------------------------------------------------------
    -- T19 (3.6 Views): svc_branch masked views preserve RLS & mask PII/PAN
    -- -------------------------------------------------------------------------
    PERFORM set_config('app.current_agency_id', '', true);
    PERFORM set_config('app.current_client_id', '', true);
    PERFORM set_config('app.access_scope', '', true);
    SET LOCAL ROLE svc_branch;
    SELECT
        (SELECT count(*) FROM banking.v_branch_client_masked)
      + (SELECT count(*) FROM banking.v_branch_account_masked)
      + (SELECT count(*) FROM banking.v_branch_card_masked)
    INTO v_cnt;
    v_priv1 := (v_cnt = 0);

    PERFORM set_config('app.current_agency_id', v_ctx.agency1_id::TEXT, true);
    SELECT count(*) INTO v_cnt FROM banking.v_branch_client_masked;
    v_priv2 := (v_cnt = 1);
    SELECT count(*) INTO v_cnt FROM banking.v_branch_account_masked;
    v_priv2 := v_priv2 AND (v_cnt = 1);
    SELECT count(*) INTO v_cnt FROM banking.v_branch_card_masked;
    v_priv2 := v_priv2 AND (v_cnt = 1);

    SELECT masked_email, masked_phone INTO STRICT v_m_email, v_m_phone FROM banking.v_branch_client_masked;
    SELECT masked_account_number INTO STRICT v_m_acct FROM banking.v_branch_account_masked;
    SELECT masked_pan INTO STRICT v_m_pan FROM banking.v_branch_card_masked;
    v_priv2 := v_priv2 AND (
        v_m_email = 'a***@securebank.ma'
        AND v_m_phone = '*********9999'
        AND v_m_acct = '****4567'
        AND v_m_pan = '****-****-****-0366'
    );
    RESET ROLE;

    v_priv3 := FALSE;
    BEGIN
        PERFORM set_config('app.current_agency_id', v_ctx.agency1_id::TEXT, true);
        SET LOCAL ROLE svc_branch;
        SELECT enc_card_number INTO v_bytes FROM banking.card LIMIT 1;
    EXCEPTION WHEN SQLSTATE '42501' THEN v_priv3 := TRUE;
    END;
    RESET ROLE;
    PERFORM pg_temp.record_test('T19', '3.6 Views', 'svc_branch masked views honor RLS, mask PII/PAN, block enc_card_number', v_priv1 AND v_priv2 AND v_priv3, format('unset0=%s, masked_ok=%s, card_col42501=%s', v_priv1, v_priv2, v_priv3));

    -- -------------------------------------------------------------------------
    -- T20 (3.6 Views): svc_soc views pseudonymized telemetry & cross-schema denials
    -- -------------------------------------------------------------------------
    SET LOCAL ROLE svc_soc;
    SELECT count(*) INTO v_cnt FROM audit.v_soc_audit_feed;
    v_priv1 := (v_cnt >= 1);
    SELECT count(*) INTO v_cnt FROM audit.v_soc_incidents_masked;
    v_priv2 := (v_cnt >= 1);
    SELECT count(*) INTO v_cnt FROM audit.v_soc_iam_security_posture WHERE actor_id IS NOT NULL;
    v_priv3 := (v_cnt >= 2);
    RESET ROLE;

    -- Confirm v_soc_iam_security_posture projects zero PII/credential columns
    SELECT count(*) INTO v_cnt
    FROM pg_catalog.pg_attribute a
    JOIN pg_catalog.pg_class c ON c.oid = a.attrelid
    JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
    WHERE n.nspname = 'audit'
      AND c.relname = 'v_soc_iam_security_posture'
      AND a.attnum > 0
      AND a.attname IN ('user_id', 'client_id', 'employee_id', 'username', 'email', 'enc_password_hash', 'enc_mfa_secret');

    v_priv4 := FALSE;
    BEGIN
        SET LOCAL ROLE svc_soc;
        SELECT count(*) INTO v_rc FROM iam.app_user;
    EXCEPTION WHEN SQLSTATE '42501' THEN
        BEGIN
            SET LOCAL ROLE svc_soc;
            SELECT count(*) INTO v_rc FROM banking.v_branch_client_masked;
        EXCEPTION WHEN SQLSTATE '42501' THEN v_priv4 := TRUE;
        END;
    END;
    RESET ROLE;
    PERFORM pg_temp.record_test('T20', '3.6 Views', 'svc_soc reads masked/posture views & gets 42501 on iam/banking', v_priv1 AND v_priv2 AND v_priv3 AND (v_cnt = 0) AND v_priv4, format('feed=%s, inc=%s, posture=%s, forbidden_cols=%s, denials=%s', v_priv1, v_priv2, v_priv3, v_cnt, v_priv4));

    -- -------------------------------------------------------------------------
    -- T21 (3.7 HMAC Chain): Audited DML with unset/short app.audit_hmac_key -> 22023
    -- -------------------------------------------------------------------------
    v_priv1 := FALSE;
    BEGIN
        PERFORM set_config('app.audit_hmac_key', '', true);
        INSERT INTO banking.client (enc_cin, first_name, last_name)
        VALUES ('\x00'::bytea, 'NoHmac', 'Fail');
    EXCEPTION WHEN SQLSTATE '22023' THEN v_priv1 := TRUE;
    END;

    v_priv2 := FALSE;
    BEGIN
        PERFORM set_config('app.audit_hmac_key', 'short-hmac-key', true);
        INSERT INTO banking.client (enc_cin, first_name, last_name)
        VALUES ('\x00'::bytea, 'ShortHmac', 'Fail');
    EXCEPTION WHEN SQLSTATE '22023' THEN v_priv2 := TRUE;
    END;
    PERFORM pg_temp.record_test('T21', '3.7 HMAC Chain', 'Unset & short app.audit_hmac_key fail closed on audited DML (22023)', v_priv1 AND v_priv2, format('unset=%s, short=%s', v_priv1, v_priv2));

    -- -------------------------------------------------------------------------
    -- T22 (3.7 HMAC Chain): svc_soc verifies intact chain with hmac_key_v1
    -- -------------------------------------------------------------------------
    PERFORM set_config('app.audit_hmac_key', v_ctx.hmac_key_v1, true);
    SET LOCAL ROLE svc_soc;
    SELECT is_valid, checked_rows, first_broken_log_id, failure_reason
    INTO v_chain_valid, v_chain_rows, v_broken_id, v_chain_reason
    FROM audit.fn_verify_audit_chain();
    RESET ROLE;
    PERFORM pg_temp.record_test('T22', '3.7 HMAC Chain', 'svc_soc verifies intact HMAC chain (is_valid=TRUE, OK)', v_chain_valid IS TRUE AND v_chain_reason = 'OK' AND v_broken_id IS NULL, format('valid=%s, rows=%s, reason=%s', v_chain_valid, v_chain_rows, v_chain_reason));

    -- -------------------------------------------------------------------------
    -- T23 (3.7 HMAC Chain): Checkpoint anchor creation & post-anchor verification
    -- -------------------------------------------------------------------------
    v_cp_id := audit.fn_create_audit_checkpoint('vault:transit/audit-anchor:v1:ci-test');
    SELECT is_valid, checked_rows, first_broken_log_id, failure_reason
    INTO v_chain_valid, v_chain_rows, v_broken_id, v_chain_reason
    FROM audit.fn_verify_audit_chain();
    PERFORM pg_temp.record_test('T23', '3.7 HMAC Chain', 'Checkpoint anchor created & chain remains valid', (v_cp_id > 0) AND (v_chain_valid IS TRUE) AND v_chain_reason = 'OK', format('cp_id=%s, valid=%s, rows=%s', v_cp_id, v_chain_valid, v_chain_rows));

    -- -------------------------------------------------------------------------
    -- T24 (3.7 HMAC Chain): Rogue-DBA tamper detection & wrong-key rejection
    -- -------------------------------------------------------------------------
    SELECT log_id INTO v_mid_log_id
    FROM audit.audit_log
    WHERE target_entity = 'banking.account'
      AND target_id = v_ctx.account1_id
    ORDER BY log_id ASC
    LIMIT 1;

    BEGIN
        ALTER TABLE audit.audit_log DISABLE TRIGGER trg_audit_log_prevent_row_mutation;
        UPDATE audit.audit_log SET action_type = 'TAMPERED' WHERE log_id = v_mid_log_id;
        ALTER TABLE audit.audit_log ENABLE TRIGGER trg_audit_log_prevent_row_mutation;

        SELECT is_valid, first_broken_log_id, failure_reason
        INTO v_tamper_valid, v_tamper_id, v_tamper_reason
        FROM audit.fn_verify_audit_chain();

        -- Roll back simulated rogue-DBA mutation & trigger disable
        RAISE EXCEPTION USING ERRCODE = 'P0099';
    EXCEPTION
        WHEN SQLSTATE 'P0099' THEN NULL;
    END;

    PERFORM set_config('app.audit_hmac_key', v_ctx.hmac_key_v2, true);
    SELECT is_valid, first_broken_log_id, failure_reason
    INTO v_wrong_valid, v_wrong_id, v_wrong_reason
    FROM audit.fn_verify_audit_chain();
    PERFORM set_config('app.audit_hmac_key', v_ctx.hmac_key_v1, true);

    v_ok := (
        v_tamper_valid IS FALSE
        AND v_tamper_id = v_mid_log_id
        AND v_tamper_reason LIKE 'HMAC mismatch%'
        AND v_wrong_valid IS FALSE
    );
    PERFORM pg_temp.record_test('T24', '3.7 HMAC Chain', 'Rogue-DBA tamper & wrong HMAC key both detected', v_ok, format('tamper_valid=%s, broken_id=%s, expected_id=%s, wrong_valid=%s', v_tamper_valid, v_tamper_id, v_mid_log_id, v_wrong_valid));

    -- -------------------------------------------------------------------------
    -- T25 (3.7 HMAC Chain): Unauthorized verification / checkpoint calls -> 42501
    -- -------------------------------------------------------------------------
    v_priv1 := FALSE;
    BEGIN
        SET LOCAL ROLE svc_api;
        PERFORM * FROM audit.fn_verify_audit_chain();
    EXCEPTION WHEN SQLSTATE '42501' THEN v_priv1 := TRUE;
    END;
    RESET ROLE;

    v_priv2 := FALSE;
    BEGIN
        SET LOCAL ROLE svc_audit;
        PERFORM * FROM audit.fn_verify_audit_chain();
    EXCEPTION WHEN SQLSTATE '42501' THEN v_priv2 := TRUE;
    END;
    RESET ROLE;

    v_priv3 := FALSE;
    BEGIN
        SET LOCAL ROLE svc_soc;
        PERFORM audit.fn_create_audit_checkpoint('x');
    EXCEPTION WHEN SQLSTATE '42501' THEN v_priv3 := TRUE;
    END;
    RESET ROLE;
    PERFORM pg_temp.record_test('T25', '3.7 HMAC Chain', 'Unauthorized verify/checkpoint calls denied (42501)', v_priv1 AND v_priv2 AND v_priv3, format('api_verify=%s, audit_verify=%s, soc_cp=%s', v_priv1, v_priv2, v_priv3));

    -- -------------------------------------------------------------------------
    -- T26 (3.3 RLS Hardening): Malformed non-numeric/non-UUID GUCs -> 0 rows, no 22P02
    -- -------------------------------------------------------------------------
    PERFORM set_config('app.current_client_id', 'not-a-num', true);
    SET LOCAL ROLE svc_api;
    SELECT count(*) INTO v_cnt FROM banking.client;
    v_priv1 := (v_cnt = 0);
    RESET ROLE;

    PERFORM set_config('app.current_agency_id', 'bad', true);
    SET LOCAL ROLE svc_branch;
    SELECT count(*) INTO v_cnt FROM banking.account;
    v_priv2 := (v_cnt = 0);
    RESET ROLE;

    PERFORM set_config('app.current_user_id', 'bad', true);
    PERFORM set_config('app.current_actor_id', 'not-a-uuid', true);
    PERFORM set_config('app.auth_lookup', '', true);
    SET LOCAL ROLE svc_iam;
    SELECT count(*) INTO v_cnt FROM iam.app_user;
    v_priv3 := (v_cnt = 0);
    RESET ROLE;
    PERFORM pg_temp.record_test('T26', '3.3 RLS', 'Malformed non-numeric/non-UUID GUCs fail closed with 0 rows (no 22P02)', v_priv1 AND v_priv2 AND v_priv3, format('api_bad=%s, branch_bad=%s, iam_bad=%s', v_priv1, v_priv2, v_priv3));

    -- -------------------------------------------------------------------------
    -- T27 (3.2 RBAC Hardening): Sensitive enc_* columns denied to svc_api & svc_branch
    -- -------------------------------------------------------------------------
    v_priv1 := FALSE;
    BEGIN
        PERFORM set_config('app.current_agency_id', v_ctx.agency1_id::TEXT, true);
        SET LOCAL ROLE svc_api;
        PERFORM enc_salary FROM banking.employee LIMIT 1;
    EXCEPTION WHEN SQLSTATE '42501' THEN v_priv1 := TRUE;
    END;
    RESET ROLE;

    v_priv2 := FALSE;
    BEGIN
        PERFORM set_config('app.current_agency_id', v_ctx.agency1_id::TEXT, true);
        SET LOCAL ROLE svc_branch;
        PERFORM enc_iban FROM banking.account LIMIT 1;
    EXCEPTION WHEN SQLSTATE '42501' THEN v_priv2 := TRUE;
    END;
    RESET ROLE;

    v_priv3 := FALSE;
    BEGIN
        PERFORM set_config('app.current_agency_id', v_ctx.agency1_id::TEXT, true);
        SET LOCAL ROLE svc_branch;
        PERFORM enc_iban FROM banking.beneficiary LIMIT 1;
    EXCEPTION WHEN SQLSTATE '42501' THEN v_priv3 := TRUE;
    END;
    RESET ROLE;
    PERFORM pg_temp.record_test('T27', '3.2 RBAC', 'enc_salary (svc_api) & enc_iban (svc_branch) column SELECTs denied (42501)', v_priv1 AND v_priv2 AND v_priv3, format('emp_sal=%s, acct_iban=%s, ben_iban=%s', v_priv1, v_priv2, v_priv3));

    -- -------------------------------------------------------------------------
    -- T28 (3.5 Crypto Hardening): Whitespace-padded 32-char DEK fails closed (22023)
    -- -------------------------------------------------------------------------
    v_priv1 := FALSE;
    BEGIN
        PERFORM set_config('app.banking_dek', 'x' || repeat(' ', 31), true);
        PERFORM banking.fn_encrypt_text('AB123456');
    EXCEPTION WHEN SQLSTATE '22023' THEN v_priv1 := TRUE;
    END;

    v_priv2 := FALSE;
    BEGIN
        PERFORM set_config('app.iam_dek', 'x' || repeat(' ', 31), true);
        PERFORM iam.fn_encrypt_mfa_secret('JBSWY3DPEHPK3PXP');
    EXCEPTION WHEN SQLSTATE '22023' THEN v_priv2 := TRUE;
    END;
    PERFORM pg_temp.record_test('T28', '3.5 Crypto', 'Whitespace-padded 32-char DEK fails closed via btrim check (22023)', v_priv1 AND v_priv2, format('b_pad=%s, i_pad=%s', v_priv1, v_priv2));

    -- -------------------------------------------------------------------------
    -- T29 (3.4 Audit Hardening): Beneficiary & permission_role triggers + username/account_number scrubbing
    -- -------------------------------------------------------------------------
    DECLARE
        v_ben_id    BIGINT;
        v_role_id   BIGINT;
        v_perm_id   BIGINT;
        v_ben_log   BIGINT;
        v_pr_log    BIGINT;
        v_pr_tid    BIGINT;
        v_user_log  JSONB;
        v_acct_log  JSONB;
    BEGIN
        PERFORM set_config('app.audit_hmac_key', v_ctx.hmac_key_v1, true);
        PERFORM set_config('app.banking_dek', v_ctx.banking_dek_v1, true);

        INSERT INTO banking.beneficiary (client_id, enc_iban, name, bank_name)
        VALUES (v_ctx.client1_id, banking.fn_encrypt_text('MA64011519000001205000111222'), 'Vendor T29', 'Bank T29')
        RETURNING beneficiary_id INTO v_ben_id;

        INSERT INTO iam.role (role_name, description)
        VALUES ('t29_role', 'Regression test role')
        RETURNING role_id INTO v_role_id;

        INSERT INTO iam.permission (permission_name, resource, action, description)
        VALUES ('t29:read', 'account', 'READ', 'Regression test permission')
        RETURNING permission_id INTO v_perm_id;

        INSERT INTO iam.permission_role (permission_id, role_id)
        VALUES (v_perm_id, v_role_id);

        SELECT log_id INTO v_ben_log
        FROM audit.audit_log
        WHERE target_entity = 'banking.beneficiary' AND target_id = v_ben_id
        ORDER BY log_id DESC LIMIT 1;

        SELECT log_id, target_id INTO v_pr_log, v_pr_tid
        FROM audit.audit_log
        WHERE target_entity = 'iam.permission_role'
        ORDER BY log_id DESC LIMIT 1;

        SELECT new_value INTO v_user_log
        FROM audit.audit_log
        WHERE target_entity = 'iam.app_user' AND target_id = v_ctx.user1_id AND action_type = 'INSERT'
        ORDER BY log_id DESC LIMIT 1;

        SELECT new_value INTO v_acct_log
        FROM audit.audit_log
        WHERE target_entity = 'banking.account' AND target_id = v_ctx.account1_id AND action_type = 'INSERT'
        ORDER BY log_id DESC LIMIT 1;

        v_ok := (
            v_ben_log IS NOT NULL
            AND v_pr_log IS NOT NULL
            AND v_pr_tid IS NULL
            AND v_user_log ->> 'username' = '[REDACTED]'
            AND v_acct_log ->> 'account_number' = '[REDACTED]'
        );
        PERFORM pg_temp.record_test('T29', '3.4 WORM/Audit', 'Beneficiary & permission_role triggers fire; username & account_number REDACTED', v_ok, format('ben_log=%s, pr_log=%s, user_red=%s, acct_red=%s', v_ben_log, v_pr_log, v_user_log ->> 'username', v_acct_log ->> 'account_number'));
    END;

    -- -------------------------------------------------------------------------
    -- T30 (3.3 RLS Hardening): app.auth_lookup='true' allows login SELECT only, blocks writes
    -- -------------------------------------------------------------------------
    PERFORM set_config('app.current_user_id', '', true);
    PERFORM set_config('app.current_actor_id', '', true);
    PERFORM set_config('app.auth_lookup', 'true', true);

    SET LOCAL ROLE svc_iam;
    SELECT count(*) INTO v_cnt FROM iam.app_user WHERE username = 'amina.elfassi';
    v_priv1 := (v_cnt = 1);

    v_priv2 := FALSE;
    BEGIN
        UPDATE iam.app_user SET is_locked = TRUE WHERE user_id = v_ctx.user1_id;
        GET DIAGNOSTICS v_rc = ROW_COUNT;
        v_priv2 := (v_rc = 0);
    EXCEPTION WHEN SQLSTATE '42501' THEN v_priv2 := TRUE;
    END;
    RESET ROLE;

    v_priv3 := FALSE;
    BEGIN
        PERFORM set_config('app.auth_lookup', 'true', true);
        SET LOCAL ROLE svc_iam;
        INSERT INTO iam.session (user_id, enc_token_hash, ip_address, expires_at)
        VALUES (v_ctx.user1_id, 'tok_t30_auth_lookup_blocked', '127.0.0.1'::inet, now() + interval '1 hour');
    EXCEPTION WHEN SQLSTATE '42501' THEN v_priv3 := TRUE;
    END;
    RESET ROLE;
    PERFORM pg_temp.record_test('T30', '3.3 RLS', 'auth_lookup=true permits login SELECT only and blocks IAM writes', v_priv1 AND v_priv2 AND v_priv3, format('lookup_sel=%s, upd_blk=%s, sess_ins42501=%s', v_priv1, v_priv2, v_priv3));
END $$;

-- =============================================================================
-- 4. Output Results & Fail-Loudly CI Gate
-- =============================================================================
SELECT test_id, domain, test_name, status, detail
FROM pg_temp.security_test_results
ORDER BY test_id;

DO $$
DECLARE
    v_total  INTEGER;
    v_failed INTEGER;
BEGIN
    SELECT COUNT(*), COUNT(*) FILTER (WHERE status <> 'PASS')
    INTO v_total, v_failed
    FROM pg_temp.security_test_results;

    IF v_total <> 30 OR v_failed > 0 THEN
        RAISE EXCEPTION
            'SECURITY TEST SUITE FAILED: %/% tests failed (expected 30 PASS).',
            v_failed,
            v_total;
    END IF;

    RAISE NOTICE 'ALL % SECURITY TESTS PASSED.', v_total;
END $$;

ROLLBACK;
