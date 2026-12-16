#!/usr/bin/env python3
"""Verify the audit chain and optionally record a checkpoint reference."""

from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

try:
    import psycopg  # type: ignore
except ImportError:  # pragma: no cover - optional dependency
    psycopg = None  # type: ignore


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description=(
            "Verify SecureBank's keyed HMAC-SHA256 audit ledger via "
            "audit.fn_verify_audit_chain() and optionally anchor a WORM checkpoint."
        )
    )
    parser.add_argument("--host", default=os.environ.get("PGHOST", "localhost"), help="PostgreSQL host")
    parser.add_argument(
        "--port", type=int, default=int(os.environ.get("PGPORT", "5432")), help="PostgreSQL port"
    )
    parser.add_argument(
        "--dbname", default=os.environ.get("PGDATABASE", "securebank"), help="Target database"
    )
    parser.add_argument("--user", default=os.environ.get("PGUSER", "svc_soc"), help="Database user")
    parser.add_argument(
        "--checkpoint-ref", default=None, help="Optional Vault/SIEM anchor reference to persist"
    )
    parser.add_argument(
        "--output-json", type=Path, default=None, help="Optional JSON report output file path"
    )
    parser.add_argument(
        "--dry-run", action="store_true", help="Print planned verification steps without connecting"
    )
    return parser.parse_args(argv)


def _dollar_quote(value: str) -> str:
    """Safely wrap a string in PostgreSQL dollar-quoting without collision."""
    tag = "sb_q"
    while f"${tag}$" in value:
        tag += "x"
    return f"${tag}${value}${tag}$"


def run_via_psycopg(
    args: argparse.Namespace,
    hmac_key: str,
    password: str | None,
) -> tuple[bool, int, int | None, str, int | None]:
    """Record a checkpoint only after the verifier returns a valid result."""
    conn_kwargs: dict[str, Any] = {
        "host": args.host,
        "port": args.port,
        "dbname": args.dbname,
        "user": args.user,
    }
    if password is not None:
        conn_kwargs["password"] = password

    checkpoint_id: int | None = None
    with psycopg.connect(**conn_kwargs) as pg_conn:
        with pg_conn.cursor() as cursor:
            # Keep the key local to the transaction that verifies the chain.
            cursor.execute("SELECT set_config('app.audit_hmac_key', %s, true);", (hmac_key,))
            cursor.execute(
                "SELECT is_valid, checked_rows, first_broken_log_id, failure_reason "
                "FROM audit.fn_verify_audit_chain();"
            )
            row = cursor.fetchone()
            if row is None:
                raise RuntimeError("audit.fn_verify_audit_chain() returned no rows.")
            is_valid, checked_rows, broken_id, reason = bool(row[0]), int(row[1]), row[2], str(row[3])

            if is_valid and args.checkpoint_ref:
                cursor.execute("SELECT audit.fn_create_audit_checkpoint(%s);", (args.checkpoint_ref,))
                cp_row = cursor.fetchone()
                checkpoint_id = int(cp_row[0]) if cp_row else None
        pg_conn.commit()
    return is_valid, checked_rows, broken_id, reason, checkpoint_id


def run_via_psql(
    args: argparse.Namespace,
    hmac_key: str,
    password: str | None,
) -> tuple[bool, int, int | None, str, int | None]:
    """Use the psql client when psycopg is unavailable."""
    psql_bin = shutil.which("psql")
    if not psql_bin:
        raise RuntimeError("Neither psycopg nor psql binary is available.")

    env = os.environ.copy()
    if password is not None:
        env["PGPASSWORD"] = password

    key_lit = _dollar_quote(hmac_key)
    sql_parts = [
        "BEGIN;",
        f"SELECT set_config('app.audit_hmac_key', {key_lit}, true);",
        (
            "SELECT is_valid::text || '|' || checked_rows::text || '|' || "
            "COALESCE(first_broken_log_id::text, '') || '|' || failure_reason "
            "FROM audit.fn_verify_audit_chain();"
        ),
    ]
    if args.checkpoint_ref:
        cp_lit = _dollar_quote(args.checkpoint_ref)
        sql_parts.append(f"SELECT 'CHECKPOINT|' || audit.fn_create_audit_checkpoint({cp_lit})::text;")
    sql_parts.append("COMMIT;")

    proc = subprocess.run(
        [
            psql_bin,
            "-h",
            args.host,
            "-p",
            str(args.port),
            "-U",
            args.user,
            "-d",
            args.dbname,
            "-At",
            "-v",
            "ON_ERROR_STOP=1",
        ],
        input="\n".join(sql_parts),
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        raise RuntimeError(proc.stderr.strip() or f"psql exited with code {proc.returncode}")

    return _parse_psql_report(proc.stdout)


def _parse_psql_report(output: str) -> tuple[bool, int, int | None, str, int | None]:
    """Ignore status lines and read the verifier row plus any checkpoint ID."""
    lines = [line.strip() for line in output.splitlines() if "|" in line]
    if not lines:
        raise RuntimeError("No verification output returned from audit.fn_verify_audit_chain().")

    parts = lines[0].split("|", 3)
    is_valid = parts[0].lower() in {"t", "true"}
    checked_rows = int(parts[1])
    broken_id = int(parts[2]) if parts[2] else None
    reason = parts[3]

    checkpoint_id: int | None = None
    for line in lines[1:]:
        if line.startswith("CHECKPOINT|"):
            checkpoint_id = int(line.split("|", 1)[1])

    return is_valid, checked_rows, broken_id, reason, checkpoint_id


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)

    if args.dry_run:
        print(f"[DRY-RUN] Target PostgreSQL: {args.host}:{args.port}/{args.dbname} (user={args.user})")
        print(
            "[DRY-RUN] Would read SB_AUDIT_HMAC_KEY from env (never persisted) and execute audit.fn_verify_audit_chain()"
        )
        if args.checkpoint_ref:
            print(f"[DRY-RUN] Would call audit.fn_create_audit_checkpoint({args.checkpoint_ref!r})")
        print(f"[DRY-RUN] JSON report target: {args.output_json if args.output_json else 'stdout'}")
        return 0

    hmac_key = os.environ.get("SB_AUDIT_HMAC_KEY", "")
    if len(hmac_key.strip()) < 32:
        print(
            "[ERROR] SB_AUDIT_HMAC_KEY environment variable missing or shorter than 32 characters.",
            file=sys.stderr,
        )
        return 2

    password = os.environ.get("PGPASSWORD")
    print(f"[*] Verifying audit hash chain on {args.host}:{args.port}/{args.dbname}...", file=sys.stderr)
    try:
        if psycopg is not None:
            is_valid, checked_rows, broken_id, reason, cp_id = run_via_psycopg(args, hmac_key, password)
        else:
            is_valid, checked_rows, broken_id, reason, cp_id = run_via_psql(args, hmac_key, password)
    except Exception as exc:  # noqa: BLE001
        print(f"[ERROR] Audit chain verification failed: {exc}", file=sys.stderr)
        return 1

    if is_valid:
        print(f"[+] Verified {checked_rows} audit row(s); chain integrity OK", file=sys.stderr)
    else:
        print(f"[!] Chain integrity check failed at log_id={broken_id}: {reason}", file=sys.stderr)

    report: dict[str, Any] = {
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
        "database": f"{args.host}:{args.port}/{args.dbname}",
        "is_valid": is_valid,
        "checked_rows": checked_rows,
        "first_broken_log_id": broken_id,
        "failure_reason": reason,
        "checkpoint_id": cp_id,
    }
    report_json = json.dumps(report, indent=2)

    if args.output_json:
        args.output_json.parent.mkdir(parents=True, exist_ok=True)
        args.output_json.write_text(report_json + "\n", encoding="utf-8")
    else:
        print(report_json)

    return 0 if is_valid else 1


if __name__ == "__main__":
    raise SystemExit(main())
