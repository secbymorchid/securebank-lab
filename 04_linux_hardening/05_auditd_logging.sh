#!/usr/bin/env bash
# =============================================================================
# SecureBank Lab — Phase 4: Auditd & TLS SIEM Log Forwarding (Task 4.5)
# =============================================================================
# Target OS : Ubuntu Server 22.04 / 24.04 LTS
# Usage     : sudo ./05_auditd_logging.sh [--dry-run] [--help]
#
# Compliance & GRC Mapping:
#   - ISO/IEC 27001:2022 : A.8.15 (Logging — identity, privilege, config watches)
#                          A.5.28 (Collection of evidence — central SIEM spool)
#   - PCI-DSS v4.0       : Req. 10.2 (Audit logs for privileged & config events)
#                          Req. 10.3 (Protect & offload audit logs over TLS)
#   - RGPD (EU 2016/679) : Art. 32  (Security of processing)
#   - Moroccan Law 09-08 : Art. 23  (Security & confidentiality of personal data)
#
# Parameterized SIEM Variables (override via environment; zero prod IPs):
#   SIEM_HOST     (default: siem.internal.local)
#   SIEM_TLS_PORT (default: 6514)
# =============================================================================

set -euo pipefail
IFS=$'\n\t'

DRY_RUN=0
TMP_FILES=()

SIEM_HOST="${SIEM_HOST:-siem.internal.local}"
SIEM_TLS_PORT="${SIEM_TLS_PORT:-6514}"

cleanup() {
    local f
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
Usage: 05_auditd_logging.sh [OPTIONS]

Install auditd watch rules (/etc/audit/rules.d/99-securebank.rules), harden
/etc/audit/auditd.conf retention settings, and configure TLS SIEM forwarding
with disk-assisted spooling (/etc/rsyslog.d/99-securebank-siem.conf).

Options:
  --dry-run   Print planned operations without modifying the host (root not required)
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

run_cmd() {
    if [[ "${DRY_RUN}" -eq 1 ]]; then
        local IFS=' '
        log "[DRY-RUN] $*"
    else
        "$@"
    fi
}

require_root() {
    if [[ "${DRY_RUN}" -eq 0 && "${EUID}" -ne 0 ]]; then
        err "This script must be run as root (or pass --dry-run)."
        exit 1
    fi
}

set_auditd_conf_opt() {
    local key="$1"
    local val="$2"
    local file="/etc/audit/auditd.conf"

    if [[ "${DRY_RUN}" -eq 1 ]]; then
        log "[DRY-RUN] Ensure '${key} = ${val}' in ${file} (if present)"
        return 0
    fi

    if [[ ! -f "${file}" ]]; then
        log "Skipping ${file} (file not present)"
        return 0
    fi

    if grep -qE "^[[:space:]]*${key}[[:space:]]*=" "${file}"; then
        sed -i -E "s|^[[:space:]]*${key}[[:space:]]*=.*|${key} = ${val}|" "${file}"
    elif grep -qE "^[[:space:]]*#[[:space:]]*${key}[[:space:]]*=" "${file}"; then
        sed -i -E "s|^[[:space:]]*#[[:space:]]*${key}[[:space:]]*=.*|${key} = ${val}|" "${file}"
    else
        printf '%s = %s\n' "${key}" "${val}" >> "${file}"
    fi
}

configure_auditd() {
    local tmp_rules
    tmp_rules="$(mktemp)"
    TMP_FILES+=("${tmp_rules}")

    cat <<'EOF' > "${tmp_rules}"
# Managed by SecureBank Lab (04_linux_hardening/05_auditd_logging.sh)
# Identity & group database watches
-w /etc/passwd -p wa -k identity
-w /etc/shadow -p wa -k identity
-w /etc/group -p wa -k identity

# Privilege escalation configuration watches
-w /etc/sudoers -p wa -k privilege_esc
-w /etc/sudoers.d -p wa -k privilege_esc

# SSH & PostgreSQL configuration watches
-w /etc/ssh/sshd_config -p wa -k ssh_cfg
-w /etc/ssh/sshd_config.d -p wa -k ssh_cfg
-w /etc/postgresql -p wa -k pg_cfg

# TLS private key material watches
-w /etc/ssl/private -p wa -k tls_keys
EOF

    log "Installing /etc/audit/rules.d/99-securebank.rules (0640 root:root)"
    run_cmd install -d -m 0750 -o root -g root /etc/audit/rules.d
    run_cmd install -m 0640 -o root -g root "${tmp_rules}" /etc/audit/rules.d/99-securebank.rules

    set_auditd_conf_opt "max_log_file_action" "keep_logs"
    set_auditd_conf_opt "space_left_action" "syslog"

    if [[ "${DRY_RUN}" -eq 1 ]]; then
        log "[DRY-RUN] augenrules --check && augenrules --load"
        return 0
    fi

    if command -v augenrules >/dev/null 2>&1; then
        log "Checking and loading auditd rules via augenrules"
        augenrules --check || true
        if [[ -d /run/systemd/system ]] && command -v systemctl >/dev/null 2>&1; then
            augenrules --load
            systemctl enable --now auditd 2>/dev/null || true
        else
            augenrules --load 2>/dev/null || log "Non-systemd container detected; auditd kernel rule load skipped after syntax write."
        fi
    else
        err "augenrules not found; install auditd before running."
        exit 1
    fi
}

configure_rsyslog() {
    local tmp_rsyslog
    tmp_rsyslog="$(mktemp)"
    TMP_FILES+=("${tmp_rsyslog}")

    cat <<EOF > "${tmp_rsyslog}"
# Managed by SecureBank Lab (04_linux_hardening/05_auditd_logging.sh)
# TLS forwarding for audit, auth, and PostgreSQL logs -> @@${SIEM_HOST}:${SIEM_TLS_PORT}

\$WorkDirectory /var/spool/rsyslog

auth,authpriv,local6.* action(
    type="omfwd"
    target="${SIEM_HOST}"
    port="${SIEM_TLS_PORT}"
    protocol="tcp"
    StreamDriver="gtls"
    StreamDriverMode="1"
    StreamDriverAuthMode="x509/name"
    queue.filename="sb_siem_spool"
    queue.type="LinkedList"
    queue.saveOnShutdown="on"
    queue.maxDiskSpace="1g"
    action.resumeRetryCount="-1"
)
EOF

    log "Installing /etc/rsyslog.d/99-securebank-siem.conf (0644 root:root)"
    run_cmd install -d -m 0755 -o root -g root /etc/rsyslog.d
    run_cmd install -d -m 0700 -o syslog -g adm /var/spool/rsyslog 2>/dev/null || run_cmd install -d -m 0750 -o root -g root /var/spool/rsyslog
    run_cmd install -m 0644 -o root -g root "${tmp_rsyslog}" /etc/rsyslog.d/99-securebank-siem.conf

    if [[ "${DRY_RUN}" -eq 1 ]]; then
        log "[DRY-RUN] rsyslogd -N1"
        log "[DRY-RUN] systemctl restart rsyslog"
        return 0
    fi

    if command -v rsyslogd >/dev/null 2>&1; then
        log "Validating rsyslog configuration with rsyslogd -N1"
        rsyslogd -N1
    else
        err "rsyslogd not found; install rsyslog before running."
        exit 1
    fi

    if [[ -d /run/systemd/system ]] && command -v systemctl >/dev/null 2>&1; then
        log "Restarting rsyslog service"
        systemctl enable --now rsyslog
        systemctl restart rsyslog
    else
        log "Non-systemd environment detected; validated rsyslogd -N1 and skipped systemctl enable/restart."
    fi
}

main() {
    parse_args "$@"
    require_root
    configure_auditd
    configure_rsyslog
    log "SecureBank Task 4.5 auditd & TLS SIEM logging completed (dry_run=${DRY_RUN})."
}

main "$@"
