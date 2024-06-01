#!/usr/bin/env bash
# =============================================================================
# SecureBank Lab — CI Static, Syntax & Dry-Run Verification
# =============================================================================
# Usage : ./05_ops_automation/run_ci_checks.sh [--with-db] [--dry-run] [--help]
#
# Compliance & GRC Mapping:
#   - ISO/IEC 27001:2022 : A.8.29 (Security testing in dev & acceptance)
#   - PCI-DSS v4.0       : Req. 6.3 / Req. 11 (Automated security checks)
#   - RGPD (EU 2016/679) : Art. 32(1)(d) (Regular control testing)
#   - Moroccan Law 09-08 : Art. 23 (Verification of security controls)
# =============================================================================

set -euo pipefail
IFS=$'\n\t'

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"

WITH_DB=0
DRY_RUN=0

PGHOST="${PGHOST:-localhost}"
PGPORT="${PGPORT:-5432}"
PGDATABASE="${PGDATABASE:-securebank}"
PGUSER="${PGUSER:-postgres}"

log() {
    printf '[%s] %s\n' "$(date -u '+%Y-%m-%dT%H:%M:%SZ')" "$*"
}

err() {
    printf '[ERROR] %s\n' "$*" >&2
}

usage() {
    cat <<'EOF'
Usage: run_ci_checks.sh [OPTIONS]

Run LF line-ending checks (CR_BYTES=0), bash -n syntax validation, Python
py_compile checks, and --help/--dry-run verification across Phase 4 and Phase 5
automation scripts. Optionally execute Phase 3 SQL deployment + 30-test suite.

Options:
  --with-db   Also execute 03_database_core/00_deploy_all.sql against PostgreSQL
  --dry-run   Print planned CI checks without executing them
  -h, --help  Show this help message and exit
EOF
}

parse_args() {
    while [[ $# -gt 0 ]]; do
        case "$1" in
            --with-db)
                WITH_DB=1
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

resolve_python() {
    if command -v python3 >/dev/null 2>&1; then
        printf '%s' "python3"
    elif command -v python >/dev/null 2>&1; then
        printf '%s' "python"
    else
        err "Neither python3 nor python was found in PATH."
        exit 1
    fi
}

main() {
    parse_args "$@"

    if [[ "${DRY_RUN}" -eq 1 ]]; then
        log "[DRY-RUN] Check CR_BYTES=0 and bash -n on 04_host_hardening/*.sh and 05_ops_automation/*.sh"
        log "[DRY-RUN] Run python -m py_compile on 05_ops_automation/*.py"
        log "[DRY-RUN] Run --help and --dry-run on 07_audit_host_hardening.sh, orchestrate.sh, verify_tcp_roles.py, audit_chain_runner.py, backup_restore_drill.sh"
        if [[ "${WITH_DB}" -eq 1 ]]; then
            log "[DRY-RUN] psql -h ${PGHOST} -p ${PGPORT} -U ${PGUSER} -d ${PGDATABASE} -v ON_ERROR_STOP=1 -f ${REPO_ROOT}/03_database_core/00_deploy_all.sql"
        fi
        exit 0
    fi

    local py_bin
    py_bin="$(resolve_python)"

    local -a sh_files=()
    local -a py_files=()
    local f cr_count

    for f in "${REPO_ROOT}/04_host_hardening"/*.sh "${REPO_ROOT}/05_ops_automation"/*.sh; do
        [[ -e "${f}" ]] && sh_files+=("${f}")
    done
    for f in "${REPO_ROOT}/05_ops_automation"/*.py; do
        [[ -e "${f}" ]] && py_files+=("${f}")
    done

    log "1. Checking LF line endings (CR_BYTES=0) and bash -n on ${#sh_files[@]} shell scripts"
    for f in "${sh_files[@]}"; do
        cr_count="$("${py_bin}" -c 'import pathlib, sys; print(pathlib.Path(sys.argv[1]).read_bytes().count(b"\r"))' "${f}")"
        if [[ "${cr_count}" -ne 0 ]]; then
            err "CRLF detected (${cr_count} CR bytes) in ${f}"
            exit 1
        fi
        bash -n "${f}"
        log "  [OK] LF + bash -n: ${f#"${REPO_ROOT}/"}"
    done

    log "2. Checking Python syntax via ${py_bin} -m py_compile on ${#py_files[@]} scripts"
    for f in "${py_files[@]}"; do
        "${py_bin}" -m py_compile "${f}"
        log "  [OK] py_compile: ${f#"${REPO_ROOT}/"}"
    done

    log "3. Verifying --help and --dry-run on key host & ops entrypoints"
    local -a cli_sh=(
        "${REPO_ROOT}/04_host_hardening/07_audit_host_hardening.sh"
        "${REPO_ROOT}/05_ops_automation/orchestrate.sh"
        "${REPO_ROOT}/05_ops_automation/backup_restore_drill.sh"
    )
    local -a cli_py=(
        "${REPO_ROOT}/05_ops_automation/verify_tcp_roles.py"
        "${REPO_ROOT}/05_ops_automation/audit_chain_runner.py"
    )

    for f in "${cli_sh[@]}"; do
        bash "${f}" --help >/dev/null
        bash "${f}" --dry-run >/dev/null
        log "  [OK] --help & --dry-run: ${f#"${REPO_ROOT}/"}"
    done

    for f in "${cli_py[@]}"; do
        "${py_bin}" "${f}" --help >/dev/null
        "${py_bin}" "${f}" --dry-run >/dev/null
        log "  [OK] --help & --dry-run: ${f#"${REPO_ROOT}/"}"
    done

    if [[ "${WITH_DB}" -eq 1 ]]; then
        log "4. Executing database SQL deployment & 30-test security suite (--with-db)"
        if ! command -v psql >/dev/null 2>&1; then
            err "psql binary not found for --with-db execution."
            exit 1
        fi
        psql -h "${PGHOST}" -p "${PGPORT}" -U "${PGUSER}" -d "${PGDATABASE}" \
             -v ON_ERROR_STOP=1 -f "${REPO_ROOT}/03_database_core/00_deploy_all.sql"
        log "  [OK] 03_database_core/00_deploy_all.sql passed."
    fi

    log "All SecureBank CI checks passed."
}

main "$@"
