#!/usr/bin/env python3
"""SecureBank Lab — Phase 7: IAM & SOC Read-Only Service Client (Task 7.3).

Compliance & GRC Mapping:
  - ISO/IEC 27001:2022 : A.5.15 (Access control), A.8.15 (Logging)
  - PCI-DSS v4.0       : Req. 7.2 (Least privilege), Req. 10.2 (Audit logging)
  - RGPD (EU 2016/679) : Art. 25 (By design), Art. 32 (Security of processing)
  - Moroccan Law 09-08 : Art. 23 (Security & confidentiality of personal data)
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from typing import Any

try:
    import psycopg  # type: ignore
except ImportError:  # pragma: no cover - optional dependency
    psycopg = None  # type: ignore

SOC_VIEWS: tuple[str, ...] = (
    "audit.v_soc_audit_feed",
    "audit.v_soc_incidents_masked",
    "audit.v_soc_iam_security_posture",
)


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    """Parse CLI arguments."""
    parser = argparse.ArgumentParser(
        description=(
            "Execute least-privilege IAM lookup/user queries (svc_iam) or SOC "
            "masked telemetry queries (svc_soc) with SET LOCAL RLS context."
        )
    )
    parser.add_argument(
        "--mode",
        choices=("iam-lookup", "iam-user", "soc-audit"),
        default="soc-audit",
        help="Execution mode (default: soc-audit)",
    )
    parser.add_argument("--user-id", type=int, default=None, help="IAM user_id for app.current_user_id")
    parser.add_argument("--actor-id", default=None, help="Pseudonymized actor UUID for app.current_actor_id")
    parser.add_argument("--host", default=os.environ.get("PGHOST", "localhost"), help="PostgreSQL host")
    parser.add_argument("--port", type=int, default=int(os.environ.get("PGPORT", "5432")), help="PostgreSQL port")
    parser.add_argument("--dbname", default=os.environ.get("PGDATABASE", "securebank"), help="Target database")
    parser.add_argument("--dry-run", action="store_true", help="Print planned SET LOCAL GUCs and views without connecting")
    return parser.parse_args(argv)


def build_execution_plan(args: argparse.Namespace) -> tuple[str, str, dict[str, str], list[str]]:
    """Determine DB role, password env var, SET LOCAL GUCs, and target relations."""
    gucs: dict[str, str] = {}
    if args.mode == "iam-lookup":
        gucs["app.auth_lookup"] = "true"
        return "svc_iam", "SB_PW_SVC_IAM", gucs, ["iam.app_user"]

    if args.mode == "iam-user":
        if args.user_id is not None:
            gucs["app.current_user_id"] = str(args.user_id)
        if args.actor_id is not None:
            gucs["app.current_actor_id"] = str(args.actor_id)
        return "svc_iam", "SB_PW_SVC_IAM", gucs, ["iam.app_user", "iam.session"]

    return "svc_soc", "SB_PW_SVC_SOC", gucs, list(SOC_VIEWS)


def main(argv: list[str] | None = None) -> int:
    """Entrypoint."""
    args = parse_args(argv)
    db_role, pw_env, gucs, targets = build_execution_plan(args)

    if args.dry_run:
        plan: dict[str, Any] = {
            "dry_run": True,
            "mode": args.mode,
            "role": db_role,
            "password_env": pw_env,
            "target": f"{args.host}:{args.port}/{args.dbname}",
            "set_local_gucs": gucs,
            "target_relations": targets,
        }
        print(json.dumps(plan, indent=2))
        return 0

    password = os.environ.get(pw_env, "")
    if not password:
        print(f"[ERROR] Missing required password environment variable: {pw_env}", file=sys.stderr)
        return 1

    if psycopg is None:
        print(
            "[ERROR] Optional dependency 'psycopg' is not installed. "
            "Install psycopg (e.g. `pip install psycopg[binary]`) to execute live queries.",
            file=sys.stderr,
        )
        return 1

    sslmode = os.environ.get("PGSSLMODE", "prefer")
    output: dict[str, list[dict[str, Any]]] = {}

    try:
        with psycopg.connect(
            host=args.host,
            port=args.port,
            dbname=args.dbname,
            user=db_role,
            password=password,
            sslmode=sslmode,
        ) as conn:
            with conn.cursor() as cur:
                for guc_name, guc_val in gucs.items():
                    cur.execute("SELECT set_config(%s, %s, true);", (guc_name, guc_val))

                if args.mode == "iam-lookup":
                    cur.execute(
                        "SELECT user_id, actor_id, mfa_enabled, is_locked, locked_until "
                        "FROM iam.app_user LIMIT 25;"
                    )
                    cols = [desc.name for desc in cur.description] if cur.description else []
                    output["iam.app_user"] = [dict(zip(cols, row)) for row in cur.fetchall()]
                elif args.mode == "iam-user":
                    cur.execute(
                        "SELECT user_id, actor_id, mfa_enabled, failed_attempts, is_locked, last_login_at "
                        "FROM iam.app_user LIMIT 25;"
                    )
                    cols = [desc.name for desc in cur.description] if cur.description else []
                    output["iam.app_user"] = [dict(zip(cols, row)) for row in cur.fetchall()]

                    cur.execute(
                        "SELECT session_id, user_id, ip_address, created_at, expires_at, is_revoked "
                        "FROM iam.session LIMIT 25;"
                    )
                    s_cols = [desc.name for desc in cur.description] if cur.description else []
                    output["iam.session"] = [dict(zip(s_cols, row)) for row in cur.fetchall()]
                else:
                    for view_name in SOC_VIEWS:
                        cur.execute(f"SELECT * FROM {view_name} ORDER BY 1 DESC LIMIT 25;")
                        cols = [desc.name for desc in cur.description] if cur.description else []
                        output[view_name] = [dict(zip(cols, row)) for row in cur.fetchall()]
    except Exception as exc:  # noqa: BLE001
        print(f"[ERROR] IAM/SOC query failed: {exc}", file=sys.stderr)
        return 1

    print(json.dumps({"mode": args.mode, "role": db_role, "results": output}, indent=2, default=str))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
