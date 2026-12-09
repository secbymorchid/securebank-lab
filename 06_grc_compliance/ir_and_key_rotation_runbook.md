# SecureBank Lab — Key Rotation & Incident Response Runbooks

**Audience:** Platform Administrators (`sb_admin`), Database Administrators (`sb_dba`), and SOC Analysts (`sb_soc`).  
**Security Rule:** Never paste plaintext DEKs, HMAC keys, or service passwords into shell history, Git commits, or `postgresql.conf` logs (`log_statement = 'ddl'` prevents `SET LOCAL` logging). Inject keys strictly at runtime via environment variables or HashiCorp Vault (`8200/tcp`).

---

## Runbook 1: Banking & IAM DEK Rotation (`fn_reencrypt_text` / `fn_reencrypt_mfa_secret`)

**Trigger:** Scheduled PCI-DSS Req. 3.6 cryptoperiod rotation or suspected exposure of a domain DEK (`app.banking_dek` or `app.iam_dek`).

### 1. Pre-Checks
1. Confirm clean PostgreSQL health and no long-running schema locks:
   ```bash
   sudo -u postgres psql -d securebank -c "SELECT now(), count(*) AS active_sessions FROM pg_stat_activity WHERE datname = 'securebank';"
   ```
2. Verify `log_statement = 'ddl'` is active so `SET LOCAL` key assignments are never logged:
   ```bash
   sudo -u postgres psql -d securebank -c "SHOW log_statement;"
   ```
3. Stage the previous (`*_old`), new DEKs (`>= 32` non-whitespace chars), and current `SB_AUDIT_HMAC_KEY` from Vault into memory-only shell variables (never written to disk).

### 2. Execution (Single Atomic Transaction per Domain)
```bash
psql -h localhost -U postgres -d securebank -v ON_ERROR_STOP=1 <<SQL
BEGIN;
SELECT set_config('app.audit_hmac_key', :'hmac_key', true);
SELECT set_config('app.banking_dek_old', :'banking_dek_old', true);
SELECT set_config('app.banking_dek', :'banking_dek_new', true);

UPDATE banking.client
SET enc_cin        = banking.fn_reencrypt_text(enc_cin),
    enc_passport   = banking.fn_reencrypt_text(enc_passport),
    enc_birth_date = banking.fn_reencrypt_text(enc_birth_date);

UPDATE banking.account
SET enc_iban = banking.fn_reencrypt_text(enc_iban);

UPDATE banking.beneficiary
SET enc_iban = banking.fn_reencrypt_text(enc_iban);

UPDATE banking.card
SET enc_card_number = banking.fn_reencrypt_text(enc_card_number);

UPDATE banking.kyc_document
SET enc_file_path = banking.fn_reencrypt_text(enc_file_path);

UPDATE banking.employee
SET enc_salary = banking.fn_reencrypt_text(enc_salary);
COMMIT;
SQL
```

Rotate the IAM MFA secret domain separately using `app.iam_dek_old` -> `app.iam_dek`:
```bash
psql -h localhost -U postgres -d securebank -v ON_ERROR_STOP=1 <<SQL
BEGIN;
SELECT set_config('app.audit_hmac_key', :'hmac_key', true);
SELECT set_config('app.iam_dek_old', :'iam_dek_old', true);
SELECT set_config('app.iam_dek', :'iam_dek_new', true);

UPDATE iam.app_user
SET enc_mfa_secret = iam.fn_reencrypt_mfa_secret(enc_mfa_secret)
WHERE enc_mfa_secret IS NOT NULL;
COMMIT;
SQL
```

### 3. Rollback & Containment
- Any error inside the `BEGIN; ... COMMIT;` block automatically rolls back all ciphertext updates (`ON_ERROR_STOP=1`).
- If an application tier still holds the old DEK, keep `*_old` available in Vault read-only until all FastAPI/IAM workers refresh, then revoke the old key version in Vault.

### 4. Post-Action Verification
1. Verify decryption succeeds with the new DEK and fails (`39000`) with the retired DEK.
2. Run `python3 05_ops_automation/audit_chain_runner.py` (with `SB_AUDIT_HMAC_KEY` in env) to confirm all rotation audit entries preserved hash-chain integrity.

---

## Runbook 2: Audit HMAC Key Rotation & `audit_checkpoint` Anchoring

**Trigger:** Periodic integrity anchoring (e.g., hourly/daily cron by `postgres`/Vault anchor job) or planned HMAC key rotation.

### 1. Pre-Checks
1. Confirm `SB_AUDIT_HMAC_KEY` (current active key, `>= 32` chars) is exported in the runtime environment.
2. Obtain an out-of-band Vault Transit signature or SIEM receipt string (e.g., `vault:transit/audit-anchor:v1:<receipt_id>`).

### 2. Execution (Verify & Anchor Current Ledger Tip)
```bash
python3 05_ops_automation/audit_chain_runner.py \
  --host localhost --port 5432 --dbname securebank --user postgres \
  --checkpoint-ref "vault:transit/audit-anchor:v1:<receipt_id>" \
  --output-json /tmp/audit_verify_report.json
```
- **HMAC Key Cutover Window:** Because `audit.fn_verify_audit_chain()` validates historical rows with `app.audit_hmac_key`, always anchor a final `audit.audit_checkpoint` with the retiring key, export/archive the verified ledger segment + checkpoint receipt to immutable SIEM storage, and record the `anchor_log_id` / `chain_seq` cutover boundary before switching `app.audit_hmac_key` to the new key version.

### 3. Rollback & Containment
- If `fn_verify_audit_chain()` returns `is_valid = false`, **abort key rotation immediately** and escalate to **Runbook 3**.
- `audit.audit_checkpoint` is WORM-protected (`42501` on `UPDATE`/`DELETE`/`TRUNCATE`); never disable WORM triggers on production ledgers.

### 4. Post-Action Verification
```bash
sudo -u postgres psql -d securebank -c "SELECT checkpoint_id, anchor_log_id, row_count, external_anchor_ref, created_at FROM audit.audit_checkpoint ORDER BY checkpoint_id DESC LIMIT 5;"
```

---

## Runbook 3: Suspected Audit Log / Hash-Chain Tampering or WORM Violation

**Trigger:** `audit_chain_runner.py` exits non-zero (`is_valid=false`), `42501 WORM violation` alerts appear in SIEM/PostgreSQL logs, or `auditd` fires `privilege_esc` / `pg_cfg` alerts.

### 1. Pre-Checks & Immediate Containment
1. **Do NOT run `UPDATE`, `DELETE`, `TRUNCATE`, or `VACUUM FULL` on `audit.*`.** Preserve all volatile evidence.
2. Isolate compromised database/SSH paths:
   - Revoke suspect service sessions / lock compromised OS accounts (`sudo passwd -l <user>`).
   - Restrict UFW ingress if network compromise is suspected (`sudo ufw status numbered`).
3. Record a `CRITICAL` incident in `audit.incident` (as `svc_audit` or `postgres`) and capture an evidence snapshot via `06_grc_compliance/collect_audit_evidence.sh`.

### 2. Forensic Chain Triage
1. Run read-only chain verification as `svc_soc` to pinpoint `first_broken_log_id` and `failure_reason`:
   ```bash
   PGUSER=svc_soc python3 05_ops_automation/audit_chain_runner.py --output-json /tmp/forensic_chain.json
   ```
2. Cross-check `audit.audit_checkpoint` against out-of-band SIEM / Vault Transit receipts to determine whether rows were modified after the last external anchor.
3. Inspect `/var/log/sudo.log`, `ausearch -k privilege_esc -ts recent`, `ausearch -k pg_cfg -ts recent`, and PostgreSQL logs (`journalctl -u postgresql*`).

### 3. Recovery & Escalation
- Follow the **72-hour breach notification workflow (`T+0` to `T+72h`)** documented in [`ropa_law0908_gdpr.md`](./ropa_law0908_gdpr.md#3-72-hour-breach-notification-workflow-t0-to-t72h) to notify CISO / DPO, **CNDP** (Moroccan Law 09-08), **Bank Al-Maghrib (BAM)**, and the competent **GDPR** supervisory authority (Art. 33).
- Restore from the latest verified pre-incident backup (`Runbook 4`) onto a clean rebuilt host (`04_host_hardening/` + `03_database_core/`), targeting the BCP **RTO (<= 30 min)** and **RPO (<= 15 min / continuous WAL in prod)** benchmarks in [`sample_audit_evidence_pack.md`](./sample_audit_evidence_pack.md#41-backup--recovery-targets-rto--rpo-vs-lab-verification), and rotate all DB passwords, DEKs (`Runbook 1`), and HMAC keys (`Runbook 2`).

### 4. Post-Incident Verification
- Confirm `audit.fn_verify_audit_chain()` returns `is_valid = true`, `07_audit_host_hardening.sh` exits `0` (`FAIL=0`), and `08_security_test_suite.sql` returns `31/31 PASS`.

---

## Runbook 4: PostgreSQL Backup & Restore Drill and Credential Containment

**Trigger:** Scheduled backup verification drill (targeting **RTO <= 30 min** / **RPO <= 15 min** in production; see [`sample_audit_evidence_pack.md`](./sample_audit_evidence_pack.md#41-backup--recovery-targets-rto--rpo-vs-lab-verification) & [`risk_register_iso27005.md`](./risk_register_iso27005.md)) or service-role credential compromise (`svc_api`, `svc_iam`, `svc_branch`, `svc_soc`, `svc_audit`).

### 1. Pre-Checks
1. Verify sufficient disk space in the backup destination (`df -h 05_ops_automation/backups`).
2. Ensure `PGHOST`, `PGPORT`, `PGUSER`, and `PGDATABASE` are exported (never pass passwords on the CLI).

### 2. Execution — Backup & Scratch-Restore Drill
```bash
bash 05_ops_automation/backup_restore_drill.sh \
  --backup-dir 05_ops_automation/backups \
  --dbname securebank
```
This creates a `pg_dump -Fc` snapshot, verifies `pg_restore --list`, restores into an ephemeral `sb_restore_drill_<pid>` database (auto-dropped on exit), executes `03_database_core/08_security_test_suite.sql` (`BEGIN; ... ROLLBACK;`), and prunes snapshots beyond `KEEP_LAST=7`.

### 3. Emergency Service-Role Credential Containment
If a service credential (`svc_*`) is suspected compromised:
1. Terminate active connections for that role and rotate its SCRAM-SHA-256 secret via Vault / `psql -v`:
   ```sql
   SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE usename = 'svc_api';
   ALTER ROLE svc_api WITH PASSWORD :'new_scram_pw';
   ```
2. Revoke compromised active sessions in `iam.session` (`is_revoked = TRUE`) if user tokens were exposed.

### 4. Post-Action Verification
```bash
python3 05_ops_automation/verify_tcp_roles.py --host localhost --port 5432 --dbname securebank
psql -h localhost -U postgres -d securebank -v ON_ERROR_STOP=1 -f 03_database_core/08_security_test_suite.sql
```
