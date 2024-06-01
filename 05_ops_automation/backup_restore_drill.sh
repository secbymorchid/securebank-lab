#!/usr/bin/env bash
# =============================================================================
# SecureBank Lab — Backup, Scratch-Restore & Drill Verifier
# =============================================================================
# Target OS : Ubuntu Server 22.04 / 24.04 LTS + PostgreSQL 15+
# Usage     : ./05_ops_automation/backup_restore_drill.sh [--backup-dir DIR] [--dbname NAME] [--dry-run] [--help]
#
# Compliance & GRC Mapping:
#   - ISO/IEC 27001:2022 : A.8.13 (Information backup)
#                          A.8.29 (Security testing in development & acceptance)
#   - PCI-DSS v4.0       : Req. 12.9 (Backup / recovery operational readiness)
#   - Moroccan Law 09-08 : Art. 23   (Security & integrity of personal data)
# =============================================================================

set -euo pipefail
IFS=$'\n\t'

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"

BACKUP_DIR="${REPO_ROOT}/05_ops_automation/backups"
DBNAME="${PGDATABASE:-securebank}"
PGHOST="${PGHOST:-localhost}"
PGPORT="${PGPORT:-5432}"
PGUSER="${PGUSER:-postgres}"
KEEP_LAST="${KEEP_LAST:-7}"
DRY_RUN=0

SCRATCH_DB=""
TMP_FILES=()

cleanup() {
    local f
    if [[ "${DRY_RUN}" -eq 0 && -n "${SCRATCH_DB}" ]]; then
        if command -v dropdb >/dev/null 2>&1; then
            dropdb --if-exists -h "${PGHOST}" -p "${PGPORT}" -U "${PGUSER}" "${SCRATCH_DB}" >/dev/null 2>&1 || true
        fi
    fi
    if [[ "${#TMP_FILES[@]}" -gt 0 ]]; then
        for f in "${TMP_FILES[@]}"; do
            if [[ -n "${f}" && -e "${f}" ]]; then
                rm -f -- "${f}"
            fi
        done
    fi
}
trap cleanup EXIT

log() {
    printf '[%s] %s\n' "$(date -u '+%Y-%m-%dT%H:%M:%SZ')" "$*"
}

err() {
    printf '[ERROR] %s\n' "$*" >&2
}

usage() {
    cat <<'EOF'
Usage: backup_restore_drill.sh [OPTIONS]

Take a custom-format PostgreSQL backup (pg_dump -Fc), verify archive TOC
integrity (pg_restore --list), perform a scratch-database restore drill, run
the rollback-safe 08_security_test_suite.sql verification suite, and prune
backups beyond KEEP_LAST (default: 7).

Options:
  --backup-dir DIR   Directory to store .dump snapshots
  --dbname NAME      Target database name (default: securebank)
  --dry-run          Print planned backup/restore drill steps without touching DB or disk
  -h, --help         Show this help message and exit
EOF
}

parse_args() {
    while [[ $# -gt 0 ]]; do
        case "$1" in
            --backup-dir)
                if [[ $# -lt 2 ]]; then
                    err "--backup-dir requires a directory path."
                    exit 2
                fi
                BACKUP_DIR="$2"
                shift 2
                ;;
            --backup-dir=*)
                BACKUP_DIR="${1#*=}"
                shift
                ;;
            --dbname)
                if [[ $# -lt 2 ]]; then
                    err "--dbname requires a database name."
                    exit 2
                fi
                DBNAME="$2"
                shift 2
                ;;
            --dbname=*)
                DBNAME="${1#*=}"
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

prune_old_backups() {
    local -a dumps=()
    local f idx=0

    while IFS= read -r f; do
        [[ -n "${f}" ]] && dumps+=("${f}")
    done < <(ls -1t "${BACKUP_DIR}"/*.dump 2>/dev/null || true)

    if [[ "${#dumps[@]}" -le "${KEEP_LAST}" ]]; then
        log "Retention check: ${#dumps[@]} backup(s) present (KEEP_LAST=${KEEP_LAST}); nothing to prune."
        return 0
    fi

    for f in "${dumps[@]}"; do
        idx=$((idx + 1))
        if [[ "${idx}" -gt "${KEEP_LAST}" ]]; then
            log "Pruning expired backup: ${f}"
            rm -f -- "${f}"
        fi
    done
}

main() {
    parse_args "$@"

    local ts dump_file toc_file test_sql
    ts="$(date -u '+%Y%m%dT%H%M%SZ')"
    dump_file="${BACKUP_DIR}/${DBNAME}_${ts}.dump"
    test_sql="${REPO_ROOT}/03_database_core/08_security_test_suite.sql"

    if [[ "${DRY_RUN}" -eq 1 ]]; then
        log "[DRY-RUN] Backup directory: ${BACKUP_DIR} (KEEP_LAST=${KEEP_LAST})"
        log "[DRY-RUN] pg_dump -h ${PGHOST} -p ${PGPORT} -U ${PGUSER} -Fc -f ${dump_file} ${DBNAME}"
        log "[DRY-RUN] pg_restore --list ${dump_file} >/dev/null"
        log "[DRY-RUN] Scratch restore check: createdb sb_restore_drill_<pid> && pg_restore -d sb_restore_drill_<pid> ${dump_file} && dropdb sb_restore_drill_<pid>"
        log "[DRY-RUN] psql -h ${PGHOST} -p ${PGPORT} -U ${PGUSER} -d ${DBNAME} -v ON_ERROR_STOP=1 -f ${test_sql}"
        log "[DRY-RUN] Prune *.dump snapshots beyond KEEP_LAST=${KEEP_LAST}"
        exit 0
    fi

    local cmd
    for cmd in pg_dump pg_restore createdb dropdb psql; do
        if ! command -v "${cmd}" >/dev/null 2>&1; then
            err "Required PostgreSQL client tool '${cmd}' not found in PATH."
            exit 1
        fi
    done

    mkdir -p "${BACKUP_DIR}"
    chmod 0750 "${BACKUP_DIR}"

    # Note: pg_dump client major version must match target server (15.x) so it
    # doesn't emit v17-only SET statements (see scratchpad/pg15_ci_restore_notes.txt).
    log "Creating custom-format snapshot: ${dump_file}"
    pg_dump -h "${PGHOST}" -p "${PGPORT}" -U "${PGUSER}" -Fc -f "${dump_file}" "${DBNAME}"
    chmod 0640 "${dump_file}"

    toc_file="$(mktemp)"
    TMP_FILES+=("${toc_file}")
    log "Verifying archive TOC via pg_restore --list"
    pg_restore --list "${dump_file}" > "${toc_file}"

    SCRATCH_DB="sb_restore_drill_$$"
    log "Running scratch restore check into temporary database: ${SCRATCH_DB}"
    createdb -h "${PGHOST}" -p "${PGPORT}" -U "${PGUSER}" "${SCRATCH_DB}"
    pg_restore -h "${PGHOST}" -p "${PGPORT}" -U "${PGUSER}" -d "${SCRATCH_DB}" --no-owner --no-acl "${dump_file}"
    dropdb --if-exists -h "${PGHOST}" -p "${PGPORT}" -U "${PGUSER}" "${SCRATCH_DB}"
    SCRATCH_DB=""

    log "Executing rollback-safe security verification suite: ${test_sql}"
    psql -h "${PGHOST}" -p "${PGPORT}" -U "${PGUSER}" -d "${DBNAME}" -v ON_ERROR_STOP=1 -f "${test_sql}"

    prune_old_backups
    log "SecureBank Task 5.4 backup & restore drill completed successfully."
}

main "$@"
