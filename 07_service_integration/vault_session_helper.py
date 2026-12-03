#!/usr/bin/env python3
"""SecureBank Lab — Phase 7: Runtime Vault/Env DEK & HMAC Helper (Task 7.1).

Compliance & GRC Mapping:
  - ISO/IEC 27001:2022 : A.8.24 (Use of cryptography — domain-separated keys)
  - PCI-DSS v4.0       : Req. 3.5 / 3.6 (Key separation & runtime injection)
  - RGPD (EU 2016/679) : Art. 32 (Security of processing)
  - Moroccan Law 09-08 : Art. 23 (Security & confidentiality of personal data)
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from dataclasses import dataclass
from typing import Any


@dataclass(frozen=True)
class SecretPurposeSpec:
    """Mapping from logical key purpose to env var and PostgreSQL session GUC."""

    purpose: str
    env_var: str
    guc_name: str


PURPOSE_MAP: dict[str, SecretPurposeSpec] = {
    "banking-dek": SecretPurposeSpec("banking-dek", "SB_BANKING_DEK", "app.banking_dek"),
    "iam-dek": SecretPurposeSpec("iam-dek", "SB_IAM_DEK", "app.iam_dek"),
    "audit-hmac": SecretPurposeSpec("audit-hmac", "SB_AUDIT_HMAC_KEY", "app.audit_hmac_key"),
}


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    """Parse CLI arguments."""
    parser = argparse.ArgumentParser(
        description=(
            "Validate runtime DEK / HMAC environment secrets and build parameterized "
            "PostgreSQL SET LOCAL GUC injection previews without exposing key values."
        )
    )
    parser.add_argument(
        "--purpose",
        choices=tuple(PURPOSE_MAP.keys()),
        default="banking-dek",
        help="Target cryptographic key domain (default: banking-dek)",
    )
    parser.add_argument(
        "--min-len",
        type=int,
        default=32,
        help="Minimum non-whitespace key length required (default: 32)",
    )
    parser.add_argument(
        "--emit-sql-preview",
        action="store_true",
        help="Emit parameterized SET LOCAL SQL template (never includes key value)",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Print planned validation & GUC metadata without reading live secret values",
    )
    return parser.parse_args(argv)


def get_validated_secret(purpose: str, min_len: int = 32) -> tuple[SecretPurposeSpec, int]:
    """Validate secret presence and minimum trimmed length without returning secret text."""
    spec = PURPOSE_MAP[purpose]
    raw_val = os.environ.get(spec.env_var, "")
    trimmed_len = len(raw_val.strip())
    if trimmed_len < min_len:
        raise ValueError(
            f"Secret environment variable {spec.env_var} is missing or shorter than {min_len} non-whitespace characters."
        )
    return spec, trimmed_len


def build_sql_preview(guc_name: str) -> str:
    """Return a parameterized transaction-local GUC setter statement."""
    return f"SELECT set_config('{guc_name}', %s, true);"


def main(argv: list[str] | None = None) -> int:
    """Entrypoint."""
    args = parse_args(argv)
    if args.min_len < 1:
        print("[ERROR] --min-len must be >= 1.", file=sys.stderr)
        return 2

    spec = PURPOSE_MAP[args.purpose]

    if args.dry_run:
        payload: dict[str, Any] = {
            "dry_run": True,
            "purpose": spec.purpose,
            "env_var": spec.env_var,
            "guc_name": spec.guc_name,
            "min_len": args.min_len,
        }
        if args.emit_sql_preview:
            payload["sql_preview"] = build_sql_preview(spec.guc_name)
        print(json.dumps(payload, indent=2))
        return 0

    try:
        _, trimmed_len = get_validated_secret(args.purpose, args.min_len)
    except ValueError as exc:
        print(f"[ERROR] {exc}", file=sys.stderr)
        return 1

    result: dict[str, Any] = {
        "dry_run": False,
        "purpose": spec.purpose,
        "env_var": spec.env_var,
        "guc_name": spec.guc_name,
        "present": True,
        "trimmed_length": trimmed_len,
        "min_len": args.min_len,
    }
    if args.emit_sql_preview:
        result["sql_preview"] = build_sql_preview(spec.guc_name)
    print(json.dumps(result, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
