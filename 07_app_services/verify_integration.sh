#!/usr/bin/env bash
# =============================================================================
# SecureBank Lab — App Services Integration Verification Suite
# =============================================================================
# Usage : ./07_app_services/verify_integration.sh [--dry-run] [--help]
#
# Compliance & GRC Mapping:
#   - ISO/IEC 27001:2022 : A.8.29 (Security testing in development & acceptance)
#   - PCI-DSS v4.0       : Req. 6.3 / Req. 11 (Automated security verification)
#   - RGPD (EU 2016/679) : Art. 32(1)(d) (Regular testing of technical controls)
#   - Moroccan Law 09-08 : Art. 23 (Verification of security & confidentiality)
# =============================================================================

set -euo pipefail
IFS=$'\n\t'

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
DRY_RUN=0

log() {
    printf '[%s] %s\n' "$(date -u '+%Y-%m-%dT%H:%M:%SZ')" "$*"
}

err() {
    printf '[ERROR] %s\n' "$*" >&2
}

usage() {
    cat <<'EOF'
Usage: verify_integration.sh [OPTIONS]

Verify LF line endings (CR_BYTES=0) across 07_app_services/, run bash -n
on verify_integration.sh, run py_compile on all app service Python scripts, and
verify --help / --dry-run across all four service modules.

Options:
  --dry-run   Print planned verification steps without executing them
  -h, --help  Show this help message and exit
EOF
}

parse_args() {
    while [[ $# -gt 0 ]]; do
        case "$1" in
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
        log "[DRY-RUN] Check CR_BYTES=0 across all files in ${SCRIPT_DIR}"
        log "[DRY-RUN] Run bash -n on ${SCRIPT_DIR}/verify_integration.sh"
        log "[DRY-RUN] Run python -m py_compile on ${SCRIPT_DIR}/*.py"
        log "[DRY-RUN] Run --help and --dry-run on vault_session_helper.py, banking_service.py, iam_soc_service.py, and dsar_privacy_ops.py"
        exit 0
    fi

    local py_bin f cr_count
    py_bin="$(resolve_python)"

    log "1. Checking LF line endings (CR_BYTES=0) across 07_app_services/"
    while IFS= read -r f; do
        [[ -f "${f}" ]] || continue
        cr_count="$("${py_bin}" -c 'import pathlib, sys; print(pathlib.Path(sys.argv[1]).read_bytes().count(b"\r"))' "${f}")"
        if [[ "${cr_count}" -ne 0 ]]; then
            err "CRLF detected (${cr_count} CR bytes) in ${f}"
            exit 1
        fi
        log "  [OK] CR_BYTES=0: $(basename "${f}")"
    done < <(find "${SCRIPT_DIR}" -maxdepth 1 -type f | LC_ALL=C sort)

    log "2. Checking shell syntax with bash -n on verify_integration.sh"
    bash -n "${SCRIPT_DIR}/verify_integration.sh"
    log "  [OK] bash -n: verify_integration.sh"

    log "3. Compiling Python modules via ${py_bin} -m py_compile"
    local -a py_scripts=(
        "${SCRIPT_DIR}/vault_session_helper.py"
        "${SCRIPT_DIR}/banking_service.py"
        "${SCRIPT_DIR}/iam_soc_service.py"
        "${SCRIPT_DIR}/dsar_privacy_ops.py"
    )
    for f in "${py_scripts[@]}"; do
        "${py_bin}" -m py_compile "${f}"
        log "  [OK] py_compile: $(basename "${f}")"
    done

    log "4. Running --help and --dry-run checks on all 4 Python scripts"
    for f in "${py_scripts[@]}"; do
        "${py_bin}" "${f}" --help >/dev/null
        "${py_bin}" "${f}" --dry-run >/dev/null
        log "  [OK] --help & --dry-run: $(basename "${f}")"
    done

    log "All Phase 7 service-integration checks passed."
}

main "$@"
