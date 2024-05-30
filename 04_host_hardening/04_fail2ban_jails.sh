#!/usr/bin/env bash
# =============================================================================
# SecureBank Lab — Fail2Ban Intrusion Prevention
# =============================================================================
# Target OS : Ubuntu Server 22.04 / 24.04 LTS
# Usage     : sudo ./04_fail2ban_jails.sh [--dry-run] [--help]
#
# Compliance & GRC Mapping:
#   - ISO/IEC 27001:2022 : A.8.16 (Monitoring activities — brute-force blocking)
#   - PCI-DSS v4.0       : Req. 8.3.4 (Lockout / invalid authentication control)
#                          Req. 11.5  (Detect and respond to network intrusions)
#   - RGPD (EU 2016/679) : Art. 32    (Security of processing)
#   - Moroccan Law 09-08 : Art. 23    (Security & confidentiality of personal data)
# =============================================================================

set -euo pipefail
IFS=$'\n\t'

DRY_RUN=0
TMP_FILES=()

SSH_PORT="${SSH_PORT:-22}"
PG_PORT="${PG_PORT:-5432}"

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
Usage: 04_fail2ban_jails.sh [OPTIONS]

Install the Fail2Ban PostgreSQL authentication filter and SecureBank jail
configuration (/etc/fail2ban/filter.d/postgresql-auth.conf and
/etc/fail2ban/jail.d/99-securebank.local), validated with fail2ban-client -t.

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

configure_fail2ban() {
    local tmp_filter tmp_jail

    tmp_filter="$(mktemp)"
    TMP_FILES+=("${tmp_filter}")
    cat <<'EOF' > "${tmp_filter}"
# Managed by SecureBank Lab (04_host_hardening/04_fail2ban_jails.sh)
[Definition]
failregex = ^.*\[<HOST>\].*FATAL:.*password authentication failed for user.*$
            ^.*host=<HOST>\b.*FATAL:.*password authentication failed for user.*$
            ^.*<HOST>.*FATAL:\s+no pg_hba\.conf entry for host.*$
            ^.*<HOST>.*FATAL:\s+role "[^"]+" does not exist.*$
ignoreregex =
EOF

    log "Installing /etc/fail2ban/filter.d/postgresql-auth.conf (0644 root:root)"
    run_cmd install -d -m 0755 -o root -g root /etc/fail2ban/filter.d
    run_cmd install -m 0644 -o root -g root "${tmp_filter}" /etc/fail2ban/filter.d/postgresql-auth.conf

    tmp_jail="$(mktemp)"
    TMP_FILES+=("${tmp_jail}")
    cat <<EOF > "${tmp_jail}"
# Managed by SecureBank Lab (04_host_hardening/04_fail2ban_jails.sh)
[DEFAULT]
bantime = 1h
findtime = 10m
maxretry = 5
backend = systemd
banaction = ufw

[sshd]
enabled = true
port = ${SSH_PORT}

[postgresql-auth]
enabled = true
port = ${PG_PORT}
filter = postgresql-auth
journalmatch = _SYSTEMD_UNIT=postgresql.service + _SYSTEMD_UNIT=postgresql@15-main.service
EOF

    log "Installing /etc/fail2ban/jail.d/99-securebank.local (0644 root:root)"
    run_cmd install -d -m 0755 -o root -g root /etc/fail2ban/jail.d
    run_cmd install -m 0644 -o root -g root "${tmp_jail}" /etc/fail2ban/jail.d/99-securebank.local

    if [[ "${DRY_RUN}" -eq 1 ]]; then
        log "[DRY-RUN] fail2ban-client -t"
        log "[DRY-RUN] systemctl enable --now fail2ban && systemctl reload fail2ban"
        return 0
    fi

    if ! command -v fail2ban-client >/dev/null 2>&1; then
        err "fail2ban-client not found. Install fail2ban before running."
        exit 1
    fi

    log "Validating Fail2Ban configuration with fail2ban-client -t"
    fail2ban-client -t

    if [[ -d /run/systemd/system ]] && command -v systemctl >/dev/null 2>&1; then
        log "Enabling and reloading fail2ban service"
        systemctl enable --now fail2ban
        systemctl reload fail2ban 2>/dev/null || systemctl restart fail2ban
    else
        log "Non-systemd environment detected; validated fail2ban-client -t and skipped systemctl enable/reload."
    fi
}

main() {
    parse_args "$@"
    require_root
    configure_fail2ban
    log "SecureBank Task 4.4 Fail2Ban configuration completed (dry_run=${DRY_RUN})."
}

main "$@"
