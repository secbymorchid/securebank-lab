#!/usr/bin/env python3
"""Check each service login and compare its role settings with the lab defaults."""

from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any

try:
    import psycopg  # type: ignore
except ImportError:  # pragma: no cover - optional dependency
    psycopg = None  # type: ignore


@dataclass(frozen=True)
class ServiceRoleSpec:
    """Expected PostgreSQL attributes and credential env var for a service role."""

    role_name: str
    password_env: str
    expected_connlimit: int
    expected_search_path: str


DEFAULT_ROLE_SPECS: tuple[ServiceRoleSpec, ...] = (
    ServiceRoleSpec("svc_api", "SB_PW_SVC_API", 50, "search_path=banking, pg_temp"),
    ServiceRoleSpec("svc_iam", "SB_PW_SVC_IAM", 30, "search_path=iam, pg_temp"),
    ServiceRoleSpec("svc_branch", "SB_PW_SVC_BRANCH", 25, "search_path=banking, pg_temp"),
    ServiceRoleSpec("svc_soc", "SB_PW_SVC_SOC", 10, "search_path=audit, pg_temp"),
    ServiceRoleSpec("svc_audit", "SB_PW_SVC_AUDIT", 15, "search_path=audit, pg_temp"),
)


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description=(
            "Verify PostgreSQL TCP connectivity, SCRAM-SHA-256 authentication, and "
            "least-privilege role attributes for SecureBank service roles."
        )
    )
    parser.add_argument("--host", default=os.environ.get("PGHOST", "localhost"), help="PostgreSQL host")
    parser.add_argument(
        "--port", type=int, default=int(os.environ.get("PGPORT", "5432")), help="PostgreSQL port"
    )
    parser.add_argument(
        "--dbname", default=os.environ.get("PGDATABASE", "securebank"), help="Target database"
    )
    parser.add_argument(
        "--admin-user",
        default=os.environ.get("PGUSER", "postgres"),
        help="Admin user for pg_roles check",
    )
    parser.add_argument(
        "--roles-file", type=Path, default=None, help="Optional JSON file overriding role specs"
    )
    parser.add_argument(
        "--sslmode", default=os.environ.get("PGSSLMODE", "prefer"), help="PostgreSQL SSL mode"
    )
    parser.add_argument(
        "--dry-run", action="store_true", help="Print planned role checks without connecting"
    )
    return parser.parse_args(argv)


def load_role_specs(roles_file: Path | None) -> list[ServiceRoleSpec]:
    """Load default or JSON-specified service role expectations."""
    if roles_file is None:
        return list(DEFAULT_ROLE_SPECS)

    raw_items: list[dict[str, Any]] = json.loads(roles_file.read_text(encoding="utf-8"))
    return [
        ServiceRoleSpec(
            role_name=str(item["role_name"]),
            password_env=str(item["password_env"]),
            expected_connlimit=int(item["expected_connlimit"]),
            expected_search_path=str(item["expected_search_path"]),
        )
        for item in raw_items
    ]


def query_via_psql(
    host: str,
    port: int,
    dbname: str,
    user: str,
    password: str | None,
    sslmode: str,
    sql: str,
) -> str:
    """Execute a read-only SQL query via psql and return trimmed stdout."""
    psql_bin = shutil.which("psql")
    if not psql_bin:
        raise RuntimeError("Neither psycopg nor psql binary is available.")

    env = os.environ.copy()
    env["PGSSLMODE"] = sslmode
    if password is not None:
        env["PGPASSWORD"] = password

    proc = subprocess.run(
        [psql_bin, "-h", host, "-p", str(port), "-U", user, "-d", dbname, "-At", "-F", "|", "-c", sql],
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        raise RuntimeError(proc.stderr.strip() or f"psql exited with code {proc.returncode}")
    return proc.stdout.strip()


def query_role_metadata(
    args: argparse.Namespace,
    spec: ServiceRoleSpec,
    admin_password: str | None,
) -> tuple[bool, int, list[str]]:
    """Fetch rolcanlogin, rolconnlimit, and rolconfig for one role from pg_roles."""
    sql = (
        "SELECT rolcanlogin::text, rolconnlimit::text, COALESCE(array_to_string(rolconfig, ';'), '') "
        f"FROM pg_roles WHERE rolname = '{spec.role_name}';"
    )
    if psycopg is not None:
        conn_kwargs: dict[str, Any] = {
            "host": args.host,
            "port": args.port,
            "dbname": args.dbname,
            "user": args.admin_user,
            "sslmode": args.sslmode,
        }
        if admin_password is not None:
            conn_kwargs["password"] = admin_password
        with psycopg.connect(**conn_kwargs) as db_conn, db_conn.cursor() as cur:
            cur.execute(
                "SELECT rolcanlogin, rolconnlimit, COALESCE(rolconfig, ARRAY[]::text[]) "
                "FROM pg_roles WHERE rolname = %s",
                (spec.role_name,),
            )
            row = cur.fetchone()
            if row is None:
                raise RuntimeError(f"Role '{spec.role_name}' not found in pg_roles.")
            return bool(row[0]), int(row[1]), list(row[2])

    out = query_via_psql(
        args.host, args.port, args.dbname, args.admin_user, admin_password, args.sslmode, sql
    )
    if not out:
        raise RuntimeError(f"Role '{spec.role_name}' not found in pg_roles.")
    parts = out.split("|", 2)
    can_login = parts[0].strip().lower() in {"t", "true"}
    connlimit = int(parts[1].strip())
    rolconfig = [item for item in parts[2].split(";") if item] if len(parts) > 2 else []
    return can_login, connlimit, rolconfig


def verify_tcp_login(args: argparse.Namespace, spec: ServiceRoleSpec, password: str) -> str:
    """Authenticate over TCP as the service role and return current_user."""
    if psycopg is not None:
        with (
            psycopg.connect(
                host=args.host,
                port=args.port,
                dbname=args.dbname,
                user=spec.role_name,
                password=password,
                sslmode=args.sslmode,
            ) as db_conn,
            db_conn.cursor() as cur,
        ):
            cur.execute("SELECT current_user;")
            row = cur.fetchone()
            return str(row[0]) if row else ""

    return query_via_psql(
        args.host,
        args.port,
        args.dbname,
        spec.role_name,
        password,
        args.sslmode,
        "SELECT current_user;",
    )


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    specs = load_role_specs(args.roles_file)

    if args.dry_run:
        print(
            f"[DRY-RUN] Target PostgreSQL: {args.host}:{args.port}/{args.dbname} (sslmode={args.sslmode})"
        )
        for spec in specs:
            print(
                f"[DRY-RUN] Would verify role={spec.role_name} env={spec.password_env} "
                f"rolcanlogin=True rolconnlimit={spec.expected_connlimit} "
                f"rolconfig~='{spec.expected_search_path}'"
            )
        return 0

    admin_password = os.environ.get("PGPASSWORD")
    failures = 0
    print(f"[*] Starting TCP role & SCRAM verification against {args.host}:{args.port}/{args.dbname}...")

    for spec in specs:
        role_pw = os.environ.get(spec.password_env, "")
        if not role_pw:
            print(
                f"[FAIL] {spec.role_name}: missing required password environment variable {spec.password_env}",
                file=sys.stderr,
            )
            failures += 1
            continue

        try:
            can_login, connlimit, rolconfig = query_role_metadata(args, spec, admin_password)
            authed_user = verify_tcp_login(args, spec, role_pw)
            search_ok = any(spec.expected_search_path in cfg for cfg in rolconfig)
            if (
                not can_login
                or connlimit != spec.expected_connlimit
                or not search_ok
                or authed_user != spec.role_name
            ):
                print(
                    f"[FAIL] {spec.role_name}: can_login={can_login} connlimit={connlimit} "
                    f"(expected {spec.expected_connlimit}) rolconfig={rolconfig} authed={authed_user}",
                    file=sys.stderr,
                )
                failures += 1
            else:
                print(
                    f"[+] Verified {spec.role_name}: TCP SCRAM login + connlimit={connlimit} + {spec.expected_search_path}"
                )
        except Exception as exc:  # noqa: BLE001
            print(f"[FAIL] {spec.role_name}: {exc}", file=sys.stderr)
            failures += 1

    return 1 if failures > 0 else 0


if __name__ == "__main__":
    raise SystemExit(main())
