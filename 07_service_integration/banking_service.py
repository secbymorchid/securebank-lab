#!/usr/bin/env python3
"""SecureBank Lab — Phase 7: Banking & Branch Masked-View Client (Task 7.2).

Compliance & GRC Mapping:
  - ISO/IEC 27001:2022 : A.8.3 (Access restriction), A.8.11 (Data masking)
  - PCI-DSS v4.0       : Req. 3.4 (PAN masking), Req. 7.2 (Least privilege)
  - RGPD (EU 2016/679) : Art. 5(1)(c) (Data minimization), Art. 25 (By design)
  - Moroccan Law 09-08 : Art. 3 (Proportionality), Art. 23 (Security)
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

TARGET_VIEWS: tuple[str, ...] = (
    "banking.v_branch_client_masked",
    "banking.v_branch_account_masked",
    "banking.v_branch_card_masked",
)


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    """Parse CLI arguments."""
    parser = argparse.ArgumentParser(
        description=(
            "Query SecureBank masked banking views under transaction-local RLS "
            "GUCs using svc_api (client mode) or svc_branch (branch mode)."
        )
    )
    parser.add_argument(
        "--mode",
        choices=("client", "branch"),
        default="branch",
        help="Access mode: client (svc_api) or branch (svc_branch)",
    )
    parser.add_argument("--client-id", type=int, default=None, help="Retail client_id for app.current_client_id")
    parser.add_argument("--agency-id", type=int, default=None, help="Branch agency_id for app.current_agency_id")
    parser.add_argument("--actor-id", default=None, help="Pseudonymized actor UUID for app.current_actor_id")
    parser.add_argument("--host", default=os.environ.get("PGHOST", "localhost"), help="PostgreSQL host")
    parser.add_argument("--port", type=int, default=int(os.environ.get("PGPORT", "5432")), help="PostgreSQL port")
    parser.add_argument("--dbname", default=os.environ.get("PGDATABASE", "securebank"), help="Target database")
    parser.add_argument("--dry-run", action="store_true", help="Print planned SET LOCAL GUCs and views without connecting")
    return parser.parse_args(argv)


def build_guc_context(args: argparse.Namespace) -> dict[str, str]:
    """Build transaction-local GUC context map from CLI options."""
    gucs: dict[str, str] = {}
    if args.client_id is not None:
        gucs["app.current_client_id"] = str(args.client_id)
    if args.agency_id is not None:
        gucs["app.current_agency_id"] = str(args.agency_id)
    if args.actor_id is not None:
        gucs["app.current_actor_id"] = str(args.actor_id)
    return gucs


def main(argv: list[str] | None = None) -> int:
    """Entrypoint."""
    args = parse_args(argv)
    db_role = "svc_api" if args.mode == "client" else "svc_branch"
    pw_env = "SB_PW_SVC_API" if args.mode == "client" else "SB_PW_SVC_BRANCH"
    gucs = build_guc_context(args)

    if args.dry_run:
        plan: dict[str, Any] = {
            "dry_run": True,
            "mode": args.mode,
            "role": db_role,
            "password_env": pw_env,
            "target": f"{args.host}:{args.port}/{args.dbname}",
            "set_local_gucs": gucs,
            "planned_guc_keys": [
                "app.current_client_id",
                "app.current_agency_id",
                "app.current_actor_id",
            ],
            "target_views": list(TARGET_VIEWS),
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
    results: dict[str, list[dict[str, Any]]] = {}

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

                for view_name in TARGET_VIEWS:
                    cur.execute(f"SELECT * FROM {view_name} LIMIT 25;")
                    cols = [desc.name for desc in cur.description] if cur.description else []
                    rows = [dict(zip(cols, row)) for row in cur.fetchall()]
                    results[view_name] = rows
    except Exception as exc:  # noqa: BLE001
        print(f"[ERROR] Banking view query failed: {exc}", file=sys.stderr)
        return 1

    print(json.dumps({"mode": args.mode, "role": db_role, "views": results}, indent=2, default=str))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
