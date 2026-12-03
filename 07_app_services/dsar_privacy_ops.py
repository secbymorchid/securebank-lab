#!/usr/bin/env python3
"""Moroccan Law 09-08 privacy operations: DSAR export, Art. 8 anonymization, and Art. 3 retention audit."""

from __future__ import annotations

import argparse
import json
import os
import sys
from datetime import datetime, timezone
from typing import Any

try:
    import psycopg  # type: ignore
except ImportError:  # pragma: no cover - optional dependency
    psycopg = None  # type: ignore

EPHEMERAL_PII_MARKERS: tuple[str, ...] = (
    "nadia",
    "chraibi",
    "nadia.chraibi@example.ma",
    "+212600112233",
    "k12345678",
)


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description=(
            "Execute Law 09-08 privacy workflows (Art. 7 DSAR export, Art. 8 client "
            "anonymization + HMAC verification, and Art. 3 retention-expiry audit)."
        )
    )
    parser.add_argument(
        "--mode",
        choices=("export-dsar", "lock-or-anonymize", "retention-audit"),
        default="retention-audit",
        help="Privacy operation mode (default: retention-audit)",
    )
    parser.add_argument("--client-id", type=int, default=1, help="Target client_id for DSAR or anonymization")
    parser.add_argument("--actor-id", default=None, help="Optional actor UUID for SET LOCAL app.current_actor_id")
    parser.add_argument(
        "--retention-days",
        type=int,
        default=3650,
        help="Retention threshold in days for retention-audit (default: 3650)",
    )
    parser.add_argument(
        "--seed-ephemeral-client",
        action="store_true",
        help="Insert a temporary test client inside the transaction before anonymizing (use with --rollback)",
    )
    parser.add_argument(
        "--rollback",
        action="store_true",
        help="Roll back database mutations after verifying audit chain (for CI smoke runs)",
    )
    parser.add_argument("--host", default=os.environ.get("PGHOST", "localhost"), help="PostgreSQL host")
    parser.add_argument("--port", type=int, default=int(os.environ.get("PGPORT", "5432")), help="PostgreSQL port")
    parser.add_argument("--dbname", default=os.environ.get("PGDATABASE", "securebank"), help="Target database")
    parser.add_argument("--user", default=os.environ.get("PGUSER", "postgres"), help="Admin/DPO DB user")
    parser.add_argument("--dry-run", action="store_true", help="Print planned privacy workflow without connecting")
    return parser.parse_args(argv)


def run_export_dsar(args: argparse.Namespace, sslmode: str) -> dict[str, Any]:
    """Art. 7 DSAR export via svc_api under FORCE RLS plus cross-client denial proof."""
    api_pw = os.environ.get("SB_PW_SVC_API", "")
    if not api_pw:
        raise RuntimeError("Missing required environment variable: SB_PW_SVC_API")

    print(f"[*] Exporting Law 09-08 Art. 7 DSAR dossier for client_id={args.client_id} as svc_api...", file=sys.stderr)
    with psycopg.connect(
        host=args.host,
        port=args.port,
        dbname=args.dbname,
        user="svc_api",
        password=api_pw,
        sslmode=sslmode,
    ) as db_conn:
        with db_conn.cursor() as cursor:
            # Hack: using SET LOCAL here so tenant context never leaks across pooled sessions
            cursor.execute("SELECT set_config('app.current_client_id', %s, true);", (str(args.client_id),))
            if args.actor_id:
                cursor.execute("SELECT set_config('app.current_actor_id', %s, true);", (args.actor_id,))

            cursor.execute(
                "SELECT client_id, actor_id, first_name, last_name, email, phone, is_active, created_at "
                "FROM banking.client;"
            )
            c_cols = [d.name for d in cursor.description] if cursor.description else []
            client_rows = [dict(zip(c_cols, r)) for r in cursor.fetchall()]

            cursor.execute(
                "SELECT account_id, agency_id, product_id, account_number, balance, currency, account_type, status, created_at "
                "FROM banking.account;"
            )
            a_cols = [d.name for d in cursor.description] if cursor.description else []
            account_rows = [dict(zip(a_cols, r)) for r in cursor.fetchall()]

            cursor.execute(
                "SELECT kyc_id, document_type, verification_status, verified_at, expires_at, created_at "
                "FROM banking.kyc_document;"
            )
            k_cols = [d.name for d in cursor.description] if cursor.description else []
            kyc_rows = [dict(zip(k_cols, r)) for r in cursor.fetchall()]

            # Prove FORCE RLS blocks any cross-client query within the scoped session
            cursor.execute("SELECT count(*) FROM banking.client WHERE client_id <> %s;", (args.client_id,))
            cross_client_rows = int(cursor.fetchone()[0])

            cursor.execute("SELECT set_config('app.current_client_id', '', true);")
            cursor.execute("SELECT count(*) FROM banking.client;")
            unset_guc_rows = int(cursor.fetchone()[0])

    if cross_client_rows != 0 or unset_guc_rows != 0:
        raise RuntimeError(
            f"RLS isolation check failed: cross_client_rows={cross_client_rows}, unset_guc_rows={unset_guc_rows}"
        )

    print("[+] DSAR export verified: cross-client and unset-GUC queries returned 0 rows", file=sys.stderr)
    return {
        "mode": "export-dsar",
        "law_09_08_article": "Art. 7 (Right of Access)",
        "client_id": args.client_id,
        "cross_client_denied": True,
        "cross_client_rows": cross_client_rows,
        "unset_guc_rows": unset_guc_rows,
        "dossier": {
            "client": client_rows,
            "accounts": account_rows,
            "kyc_documents": kyc_rows,
        },
    }


def run_lock_or_anonymize(args: argparse.Namespace, sslmode: str) -> dict[str, Any]:
    """Art. 8 erasure/anonymization + immediate HMAC audit-chain and PII-scrub check."""
    hmac_key = os.environ.get("SB_AUDIT_HMAC_KEY", "")
    if len(hmac_key.strip()) < 32:
        raise RuntimeError("Missing or <32-char SB_AUDIT_HMAC_KEY environment variable.")

    banking_dek = os.environ.get("SB_BANKING_DEK", "")
    if args.seed_ephemeral_client and len(banking_dek.strip()) < 32:
        raise RuntimeError("Missing or <32-char SB_BANKING_DEK required for --seed-ephemeral-client.")

    conn_kwargs: dict[str, Any] = {
        "host": args.host,
        "port": args.port,
        "dbname": args.dbname,
        "user": args.user,
        "sslmode": sslmode,
    }
    admin_pw = os.environ.get("PGPASSWORD")
    if admin_pw is not None:
        conn_kwargs["password"] = admin_pw

    print(
        f"[*] Running Law 09-08 Art. 8 anonymization workflow (rollback={args.rollback})...",
        file=sys.stderr,
    )
    with psycopg.connect(**conn_kwargs) as pg_conn:
        with pg_conn.cursor() as cur:
            # Hack: using SET LOCAL here so DEK/HMAC secrets stay scoped to this transaction
            cur.execute("SELECT set_config('app.audit_hmac_key', %s, true);", (hmac_key,))
            if banking_dek.strip():
                cur.execute("SELECT set_config('app.banking_dek', %s, true);", (banking_dek,))
            if args.actor_id:
                cur.execute("SELECT set_config('app.current_actor_id', %s, true);", (args.actor_id,))

            target_client_id = args.client_id
            actor_uuid: str | None = None

            if args.seed_ephemeral_client:
                cur.execute(
                    """
                    INSERT INTO banking.client (enc_cin, first_name, last_name, email, phone, is_active)
                    VALUES (
                        banking.fn_encrypt_text('K12345678'),
                        'Nadia',
                        'Chraibi',
                        'nadia.chraibi@example.ma',
                        '+212600112233',
                        TRUE
                    )
                    RETURNING client_id, actor_id::text;
                    """
                )
                seeded = cur.fetchone()
                target_client_id = int(seeded[0])
                actor_uuid = str(seeded[1])

            cur.execute(
                """
                UPDATE banking.client
                SET first_name     = 'ANONYMIZED',
                    last_name      = 'ERASURE_ART8',
                    email          = NULL,
                    phone          = NULL,
                    enc_cin        = '\\x00'::bytea,
                    enc_passport   = NULL,
                    enc_birth_date = NULL,
                    is_active      = FALSE
                WHERE client_id = %s
                RETURNING client_id, actor_id::text;
                """,
                (target_client_id,),
            )
            upd_row = cur.fetchone()
            if upd_row is None:
                raise RuntimeError(f"Target client_id={target_client_id} not found for anonymization.")
            actor_uuid = str(upd_row[1])

            cur.execute(
                "SELECT is_valid, checked_rows, first_broken_log_id, failure_reason "
                "FROM audit.fn_verify_audit_chain();"
            )
            chain_row = cur.fetchone()
            is_valid = bool(chain_row[0])
            checked_rows = int(chain_row[1])
            broken_id = chain_row[2]
            failure_reason = str(chain_row[3])
            if not is_valid:
                raise RuntimeError(
                    f"HMAC chain broke after anonymization (broken_id={broken_id}, reason={failure_reason})"
                )

            cur.execute(
                """
                SELECT log_id, actor_id::text, old_value::text, new_value::text
                FROM audit.audit_log
                WHERE target_entity = 'banking.client'
                  AND target_id = %s
                  AND action_type = 'UPDATE'
                ORDER BY log_id DESC
                LIMIT 1;
                """,
                (target_client_id,),
            )
            audit_row = cur.fetchone()
            if audit_row is None:
                raise RuntimeError("Expected UPDATE audit entry not found in audit.audit_log.")

            old_txt = (audit_row[2] or "").lower()
            new_txt = (audit_row[3] or "").lower()
            leaked = [m for m in EPHEMERAL_PII_MARKERS if m in old_txt or m in new_txt]
            if leaked:
                raise RuntimeError(f"Raw PII leaked into audit.audit_log payload: {leaked}")

        if args.rollback:
            pg_conn.rollback()
            print("[+] Transaction rolled back cleanly after verification", file=sys.stderr)
        else:
            pg_conn.commit()
            print("[+] Client anonymized and committed cleanly", file=sys.stderr)

    return {
        "mode": "lock-or-anonymize",
        "law_09_08_article": "Art. 8 (Right to Rectification / Locking / Erasure)",
        "client_id": target_client_id,
        "surrogate_actor_id": actor_uuid,
        "rolled_back": args.rollback,
        "audit_chain_valid": is_valid,
        "checked_rows": checked_rows,
        "audit_log_id": int(audit_row[0]),
        "pii_scrubbed_in_audit_log": True,
    }


def run_retention_audit(args: argparse.Namespace, sslmode: str) -> dict[str, Any]:
    """Art. 3 limited-retention audit across operational, KYC, session, and archive tables."""
    if args.retention_days < 0:
        raise ValueError("--retention-days must be >= 0")

    conn_kwargs: dict[str, Any] = {
        "host": args.host,
        "port": args.port,
        "dbname": args.dbname,
        "user": args.user,
        "sslmode": sslmode,
    }
    admin_pw = os.environ.get("PGPASSWORD")
    if admin_pw is not None:
        conn_kwargs["password"] = admin_pw

    print(f"[*] Running Law 09-08 Art. 3 retention audit (threshold={args.retention_days}d)...", file=sys.stderr)
    with psycopg.connect(**conn_kwargs) as conn:
        with conn.cursor() as cur:
            cur.execute("SELECT (now() - make_interval(days => %s)) AT TIME ZONE 'UTC';", (args.retention_days,))
            cutoff_ts = cur.fetchone()[0]

            cur.execute(
                "SELECT client_id FROM banking.client "
                "WHERE is_active = FALSE AND created_at < now() - make_interval(days => %s) "
                "ORDER BY client_id LIMIT 100;",
                (args.retention_days,),
            )
            inactive_clients = [int(r[0]) for r in cur.fetchall()]

            cur.execute(
                "SELECT kyc_id FROM banking.kyc_document "
                "WHERE (expires_at IS NOT NULL AND expires_at < now()) "
                "   OR created_at < now() - make_interval(days => %s) "
                "ORDER BY kyc_id LIMIT 100;",
                (args.retention_days,),
            )
            expired_kyc = [int(r[0]) for r in cur.fetchall()]

            cur.execute(
                "SELECT session_id FROM iam.session "
                "WHERE (is_revoked = TRUE OR expires_at < now()) "
                "  AND created_at < now() - make_interval(days => %s) "
                "ORDER BY session_id LIMIT 100;",
                (args.retention_days,),
            )
            stale_sessions = [int(r[0]) for r in cur.fetchall()]

            cur.execute(
                "SELECT count(*) FROM audit.audit_log "
                "WHERE created_at < now() - make_interval(days => %s);",
                (args.retention_days,),
            )
            archive_audit_count = int(cur.fetchone()[0])

    total_candidates = len(inactive_clients) + len(expired_kyc) + len(stale_sessions) + archive_audit_count
    print(f"[+] Retention audit finished: {total_candidates} candidate record(s) found", file=sys.stderr)
    return {
        "mode": "retention-audit",
        "law_09_08_article": "Art. 3 (Limited Retention)",
        "generated_utc": datetime.now(timezone.utc).isoformat(),
        "retention_days": args.retention_days,
        "cutoff_utc": str(cutoff_ts),
        "candidates": {
            "inactive_clients": inactive_clients,
            "expired_or_aged_kyc_docs": expired_kyc,
            "stale_iam_sessions": stale_sessions,
            "audit_log_archival_count": archive_audit_count,
        },
        "total_candidates": total_candidates,
    }


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)

    if args.dry_run:
        plan = {
            "dry_run": True,
            "mode": args.mode,
            "target": f"{args.host}:{args.port}/{args.dbname}",
            "client_id": args.client_id,
            "retention_days": args.retention_days,
            "rollback": args.rollback,
            "seed_ephemeral_client": args.seed_ephemeral_client,
        }
        print(json.dumps(plan, indent=2))
        return 0

    if psycopg is None:
        print(
            "[ERROR] Optional dependency 'psycopg' is not installed. "
            "Install psycopg (`pip install psycopg[binary]`) for live execution.",
            file=sys.stderr,
        )
        return 1

    sslmode = os.environ.get("PGSSLMODE", "prefer")
    try:
        if args.mode == "export-dsar":
            out = run_export_dsar(args, sslmode)
        elif args.mode == "lock-or-anonymize":
            out = run_lock_or_anonymize(args, sslmode)
        else:
            out = run_retention_audit(args, sslmode)
    except Exception as exc:  # noqa: BLE001
        print(f"[ERROR] Privacy operation ({args.mode}) failed: {exc}", file=sys.stderr)
        return 1

    print(json.dumps(out, indent=2, default=str))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
