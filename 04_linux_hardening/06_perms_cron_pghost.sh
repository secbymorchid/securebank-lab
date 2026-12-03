#!/usr/bin/env bash
# =============================================================================
# SecureBank Lab — Phase 4: Permissions, Cron & PostgreSQL Host Hardening (Task 4.6)
# =============================================================================
# Target OS : Ubuntu Server 22.04 / 24.04 LTS
# Usage     : sudo ./06_perms_cron_pghost.sh [--dry-run] [--help]
#
# Compliance & GRC Mapping:
#   - ISO/IEC 27001:2022 : A.8.9  (Configuration management)
#                          A.8.24 (Use of cryptography — TLSv1.3 & SCRAM-SHA-256)
#   - PCI-DSS v4.0       : Req. 2.2 (Secure system configurations)
#                          Req. 3.5 (Protect stored account/DEK data — no DEKs in logs)
#                          Req. 4.2 (Strong cryptography during transmission)
#   - RGPD (EU 2016/679) : Art. 32  (Security of processing)
#   - Moroccan Law 09-08 : Art. 23  (Security & confidentiality of personal data)
#
# Parameterized Subnet & PostgreSQL Variables (override via env; zero prod IPs):
#   APP_SUBNET_CIDR  (default: 10.10.20.0/24)
#   SOC_CIDR         (default: 10.10.50.0/24)
#   SIEM_CIDR        (default: 10.10.40.10/32)
#   PG_VERSION       (default: 15)
# =============================================================================

set -euo pipefail
IFS=$'\n\t'

DRY_RUN=0
TMP_FILES=()

detect_pg_version() {
    local dir ver best=""
    for dir in /etc/postgresql/[0-9]*/main; do
        [[ -d "${dir}" ]] || continue
        ver="$(basename "$(dirname "${dir}")")"
        best="${ver}"
    done
    printf '%s' "${best:-15}"
}

APP_SUBNET_CIDR="${APP_SUBNET_CIDR:-10.10.20.0/24}"
SOC_CIDR="${SOC_CIDR:-10.10.50.0/24}"
SIEM_CIDR="${SIEM_CIDR:-10.10.40.10/32}"
PG_VERSION="${PG_VERSION:-$(detect_pg_version)}"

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
Usage: 06_perms_cron_pghost.sh [OPTIONS]

Harden sensitive OS file permissions, restrict cron execution to root and
sb_admin via /etc/cron.allow, and deploy TLSv1.3 / SCRAM-SHA-256 / safe-logging
PostgreSQL host configs (conf.d/99-securebank.conf and pg_hba.conf).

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

harden_file_permissions_and_cron() {
    local f d tmp_cron

    for f in /etc/shadow /etc/gshadow; do
        if [[ "${DRY_RUN}" -eq 1 ]]; then
            log "[DRY-RUN] chmod 0600 ${f} && chown root:shadow ${f} (or root:root)"
        elif [[ -e "${f}" ]]; then
            chmod 0600 "${f}"
            if getent group shadow >/dev/null 2>&1; then
                chown root:shadow "${f}"
            else
                chown root:root "${f}"
            fi
        fi
    done

    for f in /etc/passwd /etc/group; do
        if [[ "${DRY_RUN}" -eq 1 ]]; then
            log "[DRY-RUN] chmod 0644 ${f} && chown root:root ${f}"
        elif [[ -e "${f}" ]]; then
            chown root:root "${f}"
            chmod 0644 "${f}"
        fi
    done

    if [[ "${DRY_RUN}" -eq 1 ]]; then
        log "[DRY-RUN] chmod 0600 /etc/ssh/sshd_config.d/*.conf (if present)"
    elif [[ -d /etc/ssh/sshd_config.d ]]; then
        for f in /etc/ssh/sshd_config.d/*.conf; do
            [[ -e "${f}" ]] || continue
            chown root:root "${f}"
            chmod 0600 "${f}"
        done
    fi

    tmp_cron="$(mktemp)"
    TMP_FILES+=("${tmp_cron}")
    cat <<'EOF' > "${tmp_cron}"
root
sb_admin
EOF
    log "Installing /etc/cron.allow (0600 root:root) restricted to root and sb_admin"
    run_cmd install -m 0600 -o root -g root "${tmp_cron}" /etc/cron.allow

    for d in /etc/cron.hourly /etc/cron.daily /etc/cron.weekly /etc/cron.monthly /etc/cron.d; do
        if [[ "${DRY_RUN}" -eq 1 ]]; then
            log "[DRY-RUN] chmod 0700 ${d} && chown root:root ${d}"
        elif [[ -d "${d}" ]]; then
            chown root:root "${d}"
            chmod 0700 "${d}"
        fi
    done

    if [[ "${DRY_RUN}" -eq 1 ]]; then
        log "[DRY-RUN] chmod 0600 /etc/crontab (if present)"
    elif [[ -f /etc/crontab ]]; then
        chown root:root /etc/crontab
        chmod 0600 /etc/crontab
    fi
}

configure_postgres_host() {
    local pg_dir="/etc/postgresql/${PG_VERSION}/main"
    local pg_conf_d="${pg_dir}/conf.d"
    local pg_owner="postgres"
    local tmp_pgconf tmp_pghba

    if [[ "${DRY_RUN}" -eq 0 ]] && ! id -u postgres >/dev/null 2>&1; then
        err "System user 'postgres' does not exist."
        exit 1
    fi

    tmp_pgconf="$(mktemp)"
    TMP_FILES+=("${tmp_pgconf}")
    cat <<'EOF' > "${tmp_pgconf}"
# Managed by SecureBank Lab (04_linux_hardening/06_perms_cron_pghost.sh)
# Transport & authentication hardening
ssl = on
ssl_min_protocol_version = 'TLSv1.3'
password_encryption = 'scram-sha-256'

# Audit logging: strictly 'ddl' so SET LOCAL app.banking_dek / app.iam_dek /
# app.audit_hmac_key statements are NEVER written in plaintext to server logs.
log_statement = 'ddl'
log_connections = on
log_disconnections = on
log_min_error_statement = error
EOF

    tmp_pghba="$(mktemp)"
    TMP_FILES+=("${tmp_pghba}")
    cat <<EOF > "${tmp_pghba}"
# Managed by SecureBank Lab (04_linux_hardening/06_perms_cron_pghost.sh)
# Strict hostssl + scram-sha-256 policy — ZERO trust, md5, or password entries.

# Local superuser maintenance via Unix socket peer authentication
local   all             postgres                                peer

# Application, IAM, and Branch services (TLS + SCRAM-SHA-256)
hostssl securebank      svc_api         ${APP_SUBNET_CIDR}      scram-sha-256
hostssl securebank      svc_iam         ${APP_SUBNET_CIDR}      scram-sha-256
hostssl securebank      svc_branch      ${APP_SUBNET_CIDR}      scram-sha-256

# SOC read-only & Audit writer tiers (TLS + SCRAM-SHA-256)
hostssl securebank      svc_soc         ${SOC_CIDR}             scram-sha-256
hostssl securebank      svc_audit       ${SIEM_CIDR}            scram-sha-256

# Explicit fail-closed catch-all rejection
host    all             all             0.0.0.0/0               reject
host    all             all             ::/0                    reject
EOF

    log "Installing ${pg_conf_d}/99-securebank.conf and ${pg_dir}/pg_hba.conf (0640 ${pg_owner}:${pg_owner})"
    run_cmd install -d -m 0750 -o "${pg_owner}" -g "${pg_owner}" "${pg_conf_d}"
    run_cmd install -m 0640 -o "${pg_owner}" -g "${pg_owner}" "${tmp_pgconf}" "${pg_conf_d}/99-securebank.conf"
    run_cmd install -m 0640 -o "${pg_owner}" -g "${pg_owner}" "${tmp_pghba}" "${pg_dir}/pg_hba.conf"

    if [[ "${DRY_RUN}" -eq 1 ]]; then
        log "[DRY-RUN] systemctl reload postgresql"
    elif [[ -d /run/systemd/system ]] && command -v systemctl >/dev/null 2>&1; then
        log "Reloading PostgreSQL service"
        systemctl reload postgresql 2>/dev/null || true
    else
        log "Non-systemd environment detected; attempting pg_ctlcluster reload if running."
        if command -v pg_ctlcluster >/dev/null 2>&1; then
            pg_ctlcluster "${PG_VERSION}" main reload >/dev/null 2>&1 || true
        fi
    fi
}

main() {
    parse_args "$@"
    require_root
    harden_file_permissions_and_cron
    configure_postgres_host
    log "SecureBank Task 4.6 permissions, cron, and PostgreSQL host hardening completed (dry_run=${DRY_RUN})."
}

main "$@"
