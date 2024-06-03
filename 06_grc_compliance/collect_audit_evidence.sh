#!/usr/bin/env bash
# =============================================================================
# SecureBank Lab — Non-Secret Compliance Evidence Collector
# =============================================================================
# Target OS : Ubuntu Server 22.04 / 24.04 LTS (also compatible with Git Bash)
# Usage     : ./06_grc_compliance/collect_audit_evidence.sh [--out-dir PATH] [--dry-run] [--help]
#
# Compliance & GRC Mapping:
#   - ISO/IEC 27001:2022 : A.5.28     (Collection of evidence)
#                          Clause 9.1 (Monitoring, measurement & audit evidence)
#   - PCI-DSS v4.0       : Req. 10.3 / Req. 12.10 (Tamper-evident audit evidence)
#   - RGPD (EU 2016/679) : Art. 30 / Art. 32(1)(d) (Accountability & testing)
#   - Moroccan Law 09-08 : Art. 23    (Compliance verification evidence)
#
# Security Guarantees:
#   - NEVER reads, captures, or echoes environment variables containing keys,
#     passwords, tokens, or `.env` files.
#   - Excludes `.git`, `logs`, `evidence`, `backups`, and `__pycache__`.
# =============================================================================

set -euo pipefail
IFS=$'\n\t'

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"

OUT_DIR="${REPO_ROOT}/06_grc_compliance/evidence"
DRY_RUN=0

log() {
    printf '[%s] %s\n' "$(date -u '+%Y-%m-%dT%H:%M:%SZ')" "$*"
}

err() {
    printf '[ERROR] %s\n' "$*" >&2
}

usage() {
    cat <<'EOF'
Usage: collect_audit_evidence.sh [OPTIONS]

Collect non-secret compliance evidence: SHA-256 file inventory across
03_database_core, 04_host_hardening, 05_ops_automation, and 06_grc_compliance,
git commit metadata, and an audit-ready MANIFEST.md summary.

Options:
  --out-dir PATH   Output base directory (default: 06_grc_compliance/evidence)
  --dry-run        Print planned evidence collection steps without writing files
  -h, --help       Show this help message and exit
EOF
}

parse_args() {
    while [[ $# -gt 0 ]]; do
        case "$1" in
            --out-dir)
                if [[ $# -lt 2 ]]; then
                    err "--out-dir requires a directory path."
                    exit 2
                fi
                OUT_DIR="$2"
                shift 2
                ;;
            --out-dir=*)
                OUT_DIR="${1#*=}"
                shift
                ;;
            --dry-run)
                DRY_RUN=1
                shift
                ;;
            -h|--help)
                usage
                exit 0
                ;;
            *)
                err "Unknown option: $1"
                usage >&2
                exit 2
                ;;
        esac
    done
}

compute_sha256() {
    local file_path="$1"
    if command -v sha256sum >/dev/null 2>&1; then
        sha256sum "${file_path}" | awk '{print $1}'
    elif command -v shasum >/dev/null 2>&1; then
        shasum -a 256 "${file_path}" | awk '{print $1}'
    elif command -v python3 >/dev/null 2>&1; then
        python3 -c 'import hashlib, pathlib, sys; print(hashlib.sha256(pathlib.Path(sys.argv[1]).read_bytes()).hexdigest())' "${file_path}"
    elif command -v python >/dev/null 2>&1; then
        python -c 'import hashlib, pathlib, sys; print(hashlib.sha256(pathlib.Path(sys.argv[1]).read_bytes()).hexdigest())' "${file_path}"
    else
        err "No SHA-256 tool (sha256sum, shasum, or python3) found."
        exit 1
    fi
}

collect_evidence() {
    local ts bundle_dir inv_file manifest_file
    local -a target_dirs=(
        "03_database_core"
        "04_host_hardening"
        "05_ops_automation"
        "06_grc_compliance"
    )
    local rel_dir abs_dir f rel_path digest file_count=0
    local git_head="unavailable" git_branch="unavailable" git_dirty="unavailable"

    ts="$(date -u '+%Y%m%dT%H%M%SZ')"
    bundle_dir="${OUT_DIR}/evidence_${ts}"
    inv_file="${bundle_dir}/sha256_inventory.txt"
    manifest_file="${bundle_dir}/MANIFEST.md"

    if [[ "${DRY_RUN}" -eq 1 ]]; then
        local IFS=' '
        log "[DRY-RUN] Output bundle directory: ${bundle_dir}"
        log "[DRY-RUN] Would hash non-secret artifacts under: ${target_dirs[*]} (excluding .git, logs, evidence, backups, __pycache__, *.env)"
        log "[DRY-RUN] Would write ${inv_file} and ${manifest_file} (zero secret env vars accessed)"
        return 0
    fi

    mkdir -p "${bundle_dir}"
    chmod 0750 "${bundle_dir}"

    : > "${inv_file}"
    for rel_dir in "${target_dirs[@]}"; do
        abs_dir="${REPO_ROOT}/${rel_dir}"
        [[ -d "${abs_dir}" ]] || continue

        while IFS= read -r f; do
            [[ -f "${f}" ]] || continue
            digest="$(compute_sha256 "${f}")"
            rel_path="${f#"${REPO_ROOT}/"}"
            printf '%s  %s\n' "${digest}" "${rel_path}" >> "${inv_file}"
            file_count=$((file_count + 1))
        done < <(
            find "${abs_dir}" \
                -type d \( -name '.git' -o -name 'logs' -o -name 'evidence' -o -name 'backups' -o -name '__pycache__' \) -prune -o \
                -type f ! -name '*.env' ! -name '.env*' ! -name '*.key' ! -name '*.pem' -print | LC_ALL=C sort
        )
    done
    chmod 0640 "${inv_file}"

    if command -v git >/dev/null 2>&1 && git -C "${REPO_ROOT}" rev-parse --is-inside-work-tree >/dev/null 2>&1; then
        git_head="$(git -C "${REPO_ROOT}" rev-parse HEAD 2>/dev/null || printf 'unknown')"
        git_branch="$(git -C "${REPO_ROOT}" rev-parse --abbrev-ref HEAD 2>/dev/null || printf 'unknown')"
        if [[ -z "$(git -C "${REPO_ROOT}" status --porcelain 2>/dev/null || true)" ]]; then
            git_dirty="clean"
        else
            git_dirty="modified"
        fi
    fi

    cat <<EOF > "${manifest_file}"
# SecureBank Lab — Compliance Evidence Manifest

- **Generated (UTC):** ${ts}
- **Git Branch:** ${git_branch}
- **Git Commit:** ${git_head}
- **Working Tree State:** ${git_dirty}
- **Artifact Count Hashed:** ${file_count}
- **Inventory File:** \`sha256_inventory.txt\`
- **Secret Hygiene:** No environment secrets, passwords, private keys, DEKs, or HMAC keys were read or recorded.

## Covered Directories
- \`03_database_core/\` (PostgreSQL 15+ schema, RBAC, RLS, WORM triggers, pgcrypto, masked views, HMAC hash chain, 30-test suite)
- \`04_host_hardening/\` (Ubuntu 22.04/24.04 users/sudo, SSH, UFW/sysctl, Fail2Ban, auditd/rsyslog, host permissions/PG configs, verifier)
- \`05_ops_automation/\` (Orchestrator, TCP role verifier, audit chain runner, backup/restore drill, CI checks)
- \`06_grc_compliance/\` (GRC control mapping notes, STRIDE threat analysis, rotation & IR runbooks, evidence collector)
EOF
    chmod 0640 "${manifest_file}"

    log "Collected ${file_count} artifact hashes into ${bundle_dir}"
}

main() {
    parse_args "$@"
    collect_evidence
    log "SecureBank Task 6.4 evidence collection completed (dry_run=${DRY_RUN})."
}

main "$@"
