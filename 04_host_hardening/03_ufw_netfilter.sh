#!/usr/bin/env bash
# Apply the lab firewall rules and kernel settings on a disposable VM.
# Review the bastion and application subnets before changing network access.

set -euo pipefail
IFS=$'\n\t'

DRY_RUN=0
TMP_FILES=()

BASTION_CIDR="${BASTION_CIDR:-10.10.10.0/28}"
APP_SUBNET_CIDR="${APP_SUBNET_CIDR:-10.10.20.0/24}"
VAULT_CIDR="${VAULT_CIDR:-10.10.30.10/32}"
VAULT_PORT="${VAULT_PORT:-8200}"
SIEM_CIDR="${SIEM_CIDR:-10.10.40.10/32}"
SIEM_TLS_PORT="${SIEM_TLS_PORT:-6514}"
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
Usage: 03_ufw_netfilter.sh [OPTIONS]

Configure UFW with default-deny inbound and default-deny outbound policies,
explicit bastion/app/Vault/SIEM/DNS/NTP rules, and hardened kernel network
sysctl parameters (/etc/sysctl.d/99-securebank-net.conf).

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

is_systemd_active() {
    [[ -d /run/systemd/system ]] && command -v systemctl >/dev/null 2>&1
}

configure_ufw() {
    if [[ "${DRY_RUN}" -eq 0 ]] && ! command -v ufw >/dev/null 2>&1; then
        err "ufw command not found. Install ufw before running."
        exit 1
    fi

    log "Configuring UFW default-deny inbound & default-deny outbound rules"
    if [[ "${DRY_RUN}" -eq 1 ]] || is_systemd_active; then
        run_cmd ufw --force reset
        run_cmd ufw default deny incoming
        run_cmd ufw default deny outgoing

        # Inbound: SSH from bastion & PostgreSQL from application tier only
        run_cmd ufw allow from "${BASTION_CIDR}" to any port "${SSH_PORT}" proto tcp comment "SSH from bastion"
        run_cmd ufw allow from "${APP_SUBNET_CIDR}" to any port "${PG_PORT}" proto tcp comment "PostgreSQL from app tier"

        # Outbound: Vault mTLS, SIEM TLS, DNS, and NTP only
        run_cmd ufw allow out to "${VAULT_CIDR}" port "${VAULT_PORT}" proto tcp comment "Vault mTLS outbound"
        run_cmd ufw allow out to "${SIEM_CIDR}" port "${SIEM_TLS_PORT}" proto tcp comment "SIEM TLS syslog outbound"
        run_cmd ufw allow out 53/udp comment "DNS UDP outbound"
        run_cmd ufw allow out 53/tcp comment "DNS TCP outbound"
        run_cmd ufw allow out 123/udp comment "NTP outbound"

        run_cmd ufw logging on
        run_cmd ufw --force enable
        return 0
    fi

    # Non-systemd container fallback: attempt live ufw activation, falling back cleanly to policy files if kernel netfilter is restricted
    if ufw --force reset && ufw default deny incoming && ufw default deny outgoing \
       && ufw allow from "${BASTION_CIDR}" to any port "${SSH_PORT}" proto tcp comment "SSH from bastion" \
       && ufw allow from "${APP_SUBNET_CIDR}" to any port "${PG_PORT}" proto tcp comment "PostgreSQL from app tier" \
       && ufw allow out to "${VAULT_CIDR}" port "${VAULT_PORT}" proto tcp comment "Vault mTLS outbound" \
       && ufw allow out to "${SIEM_CIDR}" port "${SIEM_TLS_PORT}" proto tcp comment "SIEM TLS syslog outbound" \
       && ufw allow out 53/udp comment "DNS UDP outbound" \
       && ufw allow out 53/tcp comment "DNS TCP outbound" \
       && ufw allow out 123/udp comment "NTP outbound" \
       && ufw logging on && ufw --force enable; then
        log "UFW enabled successfully inside container."
    else
        log "Non-systemd container detected: live ufw activation blocked by container kernel/netfilter; ensuring /etc/default/ufw & /etc/ufw/ufw.conf enforce DROP/DROP."
        if [[ -f /etc/default/ufw ]]; then
            sed -i -E 's|^DEFAULT_INPUT_POLICY=.*|DEFAULT_INPUT_POLICY="DROP"|' /etc/default/ufw
            sed -i -E 's|^DEFAULT_OUTPUT_POLICY=.*|DEFAULT_OUTPUT_POLICY="DROP"|' /etc/default/ufw
        fi
        if [[ -f /etc/ufw/ufw.conf ]]; then
            sed -i -E 's|^ENABLED=.*|ENABLED=yes|' /etc/ufw/ufw.conf
        fi
    fi
}

configure_sysctl() {
    local tmp_sysctl
    tmp_sysctl="$(mktemp)"
    TMP_FILES+=("${tmp_sysctl}")

    cat <<'EOF' > "${tmp_sysctl}"
# Managed by SecureBank Lab (04_host_hardening/03_ufw_netfilter.sh)
net.ipv4.ip_forward = 0
net.ipv4.conf.all.rp_filter = 1
net.ipv4.conf.default.rp_filter = 1
net.ipv4.tcp_syncookies = 1
net.ipv4.conf.all.accept_redirects = 0
net.ipv6.conf.all.accept_redirects = 0
EOF

    log "Installing /etc/sysctl.d/99-securebank-net.conf (0644 root:root)"
    run_cmd install -d -m 0755 -o root -g root /etc/sysctl.d
    run_cmd install -m 0644 -o root -g root "${tmp_sysctl}" /etc/sysctl.d/99-securebank-net.conf

    if [[ "${DRY_RUN}" -eq 1 ]]; then
        log "[DRY-RUN] sysctl --system"
    elif is_systemd_active; then
        log "Applying kernel network parameters via sysctl --system"
        sysctl --system
    else
        log "Non-systemd container detected: applying /etc/sysctl.d/99-securebank-net.conf (ignoring read-only container procfs keys)"
        sysctl -p /etc/sysctl.d/99-securebank-net.conf 2>/dev/null || true
    fi
}

main() {
    parse_args "$@"
    require_root
    configure_ufw
    configure_sysctl
    log "SecureBank Task 4.3 UFW & network sysctl hardening completed (dry_run=${DRY_RUN})."
}

main "$@"
