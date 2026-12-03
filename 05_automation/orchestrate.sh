#!/usr/bin/env bash
# =============================================================================
# SecureBank Lab — Phase 5: End-to-End Hardening Orchestrator (Task 5.1)
# =============================================================================
# Target OS : Ubuntu Server 22.04 / 24.04 LTS + PostgreSQL 15+
# Usage     : ./05_automation/orchestrate.sh [--stage db|host|all] [--dry-run] [--help]
#
# Compliance & GRC Mapping:
#   - ISO/IEC 27001:2022 : A.8.9  (Configuration management)
#                          A.8.25 (Secure development life cycle)
#   - PCI-DSS v4.0       : Req. 6.3  (Security vulnerabilities & secure builds)
#                          Req. 12.10 (Security operational procedures)
#   - RGPD (EU 2016/679) : Art. 32   (Security of processing)
#   - Moroccan Law 09-08 : Art. 23   (Security & confidentiality of personal data)
#
# Security Guarantees:
#   - Zero hardcoded passwords, DEKs, HMAC keys, or private keys.
#   - Live runs log execution status to `05_automation/logs/` without printing
#     secret environment variables.
#   - Fails fast (`set -euo pipefail`) on any non-zero stage exit code.
# =============================================================================

set -euo pipefail
IFS=$'\n\t'

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"

STAGE="all"
DRY_RUN=0
LOG_FILE=""

PGHOST="${PGHOST:-localhost}"
PGPORT="${PGPORT:-5432}"
PGDATABASE="${PGDATABASE:-securebank}"
PGUSER="${PGUSER:-postgres}"

log() {
    local msg
    msg="[$(date -u '+%Y-%m-%dT%H:%M:%SZ')] $*"
    printf '%s\n' "${msg}"
    if [[ "${DRY_RUN}" -eq 0 && -n "${LOG_FILE}" ]]; then
        printf '%s\n' "${msg}" >> "${LOG_FILE}"
    fi
}

err() {
    local msg
    msg="[ERROR] $*"
    printf '%s\n' "${msg}" >&2
    if [[ "${DRY_RUN}" -eq 0 && -n "${LOG_FILE}" ]]; then
        printf '%s\n' "${msg}" >> "${LOG_FILE}"
    fi
}

usage() {
    cat <<'EOF'
Usage: orchestrate.sh [OPTIONS]

Orchestrate SecureBank Phase 3 (PostgreSQL hardening + 30-test suite) and/or
Phase 4 (Ubuntu 22.04/24.04 Linux hardening + read-only verification).

Options:
  --stage db|host|all   Select deployment stage (default: all)
  --dry-run             Print planned execution steps without root or live DB
  -h, --help            Show this help message and exit
EOF
}

parse_args() {
    while [[ $# -gt 0 ]]; do
        case "$1" in
            --stage)
                if [[ $# -lt 2 ]]; then
                    err "--stage requires a value (db|host|all)."
                    exit 2
                fi
                STAGE="$2"
                shift 2
                ;;
            --stage=*)
                STAGE="${1#*=}"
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

    case "${STAGE}" in
        db|host|all) ;;
        *)
            err "Invalid --stage value '${STAGE}'. Expected db, host, or all."
            exit 2
            ;;
    esac
}

init_logging() {
    if [[ "${DRY_RUN}" -eq 1 ]]; then
        return 0
    fi
    local log_dir="${SCRIPT_DIR}/logs"
    mkdir -p "${log_dir}"
    chmod 0750 "${log_dir}"
    LOG_FILE="${log_dir}/orchestrate_$(date -u '+%Y%m%dT%H%M%SZ').log"
    touch "${LOG_FILE}"
    chmod 0640 "${LOG_FILE}"
    log "Initialized orchestration log: ${LOG_FILE}"
}

run_db_stage() {
    local deploy_sql="${REPO_ROOT}/03_secure_db/00_deploy_all.sql"
    log "Stage [db]: Deploying Phase 3 SQL controls & 30-test suite (${deploy_sql})"

    if [[ "${DRY_RUN}" -eq 1 ]]; then
        log "[DRY-RUN] psql -h ${PGHOST} -p ${PGPORT} -U ${PGUSER} -d ${PGDATABASE} -v ON_ERROR_STOP=1 -f ${deploy_sql}"
        return 0
    fi

    if ! command -v psql >/dev/null 2>&1; then
        err "psql binary not found in PATH."
        exit 1
    fi

    psql -h "${PGHOST}" -p "${PGPORT}" -U "${PGUSER}" -d "${PGDATABASE}" -v ON_ERROR_STOP=1 -f "${deploy_sql}" 2>&1 | tee -a "${LOG_FILE}"
    log "Stage [db] completed successfully."
}

run_host_stage() {
    local -a host_scripts=(
        "01_users_sudo.sh"
        "02_ssh_hardening.sh"
        "03_ufw_firewall.sh"
        "04_fail2ban.sh"
        "05_auditd_logging.sh"
        "06_perms_cron_pghost.sh"
        "07_verify_hardening.sh"
    )
    local script_name script_path

    log "Stage [host]: Running Phase 4 Linux hardening scripts (01 through 07)"

    if [[ "${DRY_RUN}" -eq 0 && "${EUID}" -ne 0 ]]; then
        err "Stage '${STAGE}' requires root privileges in live mode (or pass --dry-run)."
        exit 1
    fi

    for script_name in "${host_scripts[@]}"; do
        script_path="${REPO_ROOT}/04_linux_hardening/${script_name}"
        if [[ ! -f "${script_path}" ]]; then
            err "Missing required Phase 4 script: ${script_path}"
            exit 1
        fi
        if [[ "${DRY_RUN}" -eq 1 ]]; then
            log "[DRY-RUN] bash ${script_path}"
        else
            log "Executing ${script_path}"
            bash "${script_path}" 2>&1 | tee -a "${LOG_FILE}"
        fi
    done

    log "Stage [host] completed successfully."
}

main() {
    parse_args "$@"
    init_logging
    log "Starting SecureBank orchestration (stage=${STAGE}, dry_run=${DRY_RUN})"

    case "${STAGE}" in
        db)
            run_db_stage
            ;;
        host)
            run_host_stage
            ;;
        all)
            run_db_stage
            run_host_stage
            ;;
    esac

    log "SecureBank orchestration completed successfully (stage=${STAGE}, dry_run=${DRY_RUN})."
}

main "$@"
