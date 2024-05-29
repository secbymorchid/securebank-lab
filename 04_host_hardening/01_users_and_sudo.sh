#!/usr/bin/env bash
# =============================================================================
# SecureBank Lab — Linux Users, Least-Privilege Groups & Sudo
# =============================================================================
# Target OS : Ubuntu Server 22.04 / 24.04 LTS
# Usage     : sudo ./01_users_and_sudo.sh [--dry-run] [--help]
#
# Compliance & GRC Mapping:
#   - ISO/IEC 27001:2022 : A.5.15 (Access control)
#                          A.8.2  (Privileged access rights)
#                          A.8.5  (Secure authentication)
#   - PCI-DSS v4.0       : Req. 7.2 (Access restricted to least privilege)
#                          Req. 8.2 (Unique user IDs & lifecycle management)
#                          Req. 8.3 (Strong authentication & password quality)
#   - RGPD (EU 2016/679) : Art. 32  (Security of processing — OS access control)
#   - Moroccan Law 09-08 : Art. 23  (Security & confidentiality of personal data)
#
# Security Guarantees:
#   - Zero hardcoded passwords or SSH public/private keys.
#   - Idempotent group/user provisioning with locked initial passwords (`passwd -l`).
#   - Atomic `visudo -cf` validation before installing `/etc/sudoers.d/99-securebank`.
#   - Full sudo session I/O logging (`log_input`, `log_output`, `use_pty`) and
#     zero `NOPASSWD: ALL` rules.
# =============================================================================

set -euo pipefail
IFS=$'\n\t'

DRY_RUN=0
TMP_FILES=()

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
Usage: 01_users_and_sudo.sh [OPTIONS]

Provision role-separated SecureBank Linux groups/users, lock root, enforce
umask/password aging/pwquality policies, and install a visudo-validated sudoers
drop-in at /etc/sudoers.d/99-securebank.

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

# -----------------------------------------------------------------------------
# 1. Role-Separated Groups & Accounts (Idempotent)
# -----------------------------------------------------------------------------
ensure_groups() {
    local -a groups=(sb_ssh_users sb_admins sb_dbas sb_soc)
    local grp

    for grp in "${groups[@]}"; do
        if getent group "${grp}" >/dev/null 2>&1; then
            log "Group already exists: ${grp}"
        else
            log "Creating group: ${grp}"
            run_cmd groupadd "${grp}"
        fi
    done
}

ensure_user() {
    local username="$1"
    local primary_grp="$2"
    local supp_grps="$3"
    local home_dir="/home/${username}"

    if id -u "${username}" >/dev/null 2>&1; then
        log "Synchronizing existing user: ${username} (primary=${primary_grp}, supplementary=${supp_grps})"
        run_cmd usermod -s /bin/bash -g "${primary_grp}" -aG "${supp_grps}" "${username}"
        home_dir="$(getent passwd "${username}" | cut -d: -f6)"
    else
        log "Creating user: ${username} (primary=${primary_grp}, supplementary=${supp_grps})"
        run_cmd useradd -m -d "${home_dir}" -s /bin/bash -g "${primary_grp}" -G "${supp_grps}" "${username}"
        # Lock initial password for newly created accounts (credentials provisioned out-of-band)
        run_cmd passwd -l "${username}"
    fi

    # Enforce strict home directory and .ssh permissions
    run_cmd chown "${username}:${primary_grp}" "${home_dir}"
    run_cmd chmod 0750 "${home_dir}"
    run_cmd install -d -m 0700 -o "${username}" -g "${primary_grp}" "${home_dir}/.ssh"
}

provision_accounts() {
    ensure_user "sb_admin" "sb_admins" "sb_ssh_users"
    ensure_user "sb_dba"   "sb_dbas"   "sb_ssh_users"
    ensure_user "sb_soc"   "sb_soc"    "sb_ssh_users"
}

# -----------------------------------------------------------------------------
# 2. Lock Root & Enforce Password Aging / Quality / Umask Policies
# -----------------------------------------------------------------------------
set_login_def() {
    local key="$1"
    local val="$2"
    local file="/etc/login.defs"

    if [[ "${DRY_RUN}" -eq 1 ]]; then
        log "[DRY-RUN] Set ${key} ${val} in ${file}"
        return 0
    fi

    if grep -qE "^[[:space:]]*${key}[[:space:]]+" "${file}"; then
        sed -i -E "s|^[[:space:]]*${key}[[:space:]]+.*|${key}\t\t${val}|" "${file}"
    elif grep -qE "^[[:space:]]*#[[:space:]]*${key}[[:space:]]+" "${file}"; then
        sed -i -E "s|^[[:space:]]*#[[:space:]]*${key}[[:space:]]+.*|${key}\t\t${val}|" "${file}"
    else
        printf '%s\t\t%s\n' "${key}" "${val}" >> "${file}"
    fi
}

configure_auth_policies() {
    log "Locking root account password"
    run_cmd passwd -l root

    log "Hardening /etc/login.defs defaults"
    set_login_def "UMASK" "027"
    set_login_def "PASS_MAX_DAYS" "90"
    set_login_def "PASS_MIN_DAYS" "1"
    set_login_def "PASS_WARN_AGE" "14"

    log "Setting default inactive account lock period to 30 days"
    run_cmd useradd -D -f 30

    local tmp_umask
    tmp_umask="$(mktemp)"
    TMP_FILES+=("${tmp_umask}")
    cat <<'EOF' > "${tmp_umask}"
# Managed by SecureBank Lab (04_host_hardening/01_users_and_sudo.sh)
umask 027
EOF
    log "Installing /etc/profile.d/99-securebank-umask.sh (0644 root:root)"
    run_cmd install -d -m 0755 -o root -g root /etc/profile.d
    run_cmd install -m 0644 -o root -g root "${tmp_umask}" /etc/profile.d/99-securebank-umask.sh

    local tmp_pwq
    tmp_pwq="$(mktemp)"
    TMP_FILES+=("${tmp_pwq}")
    cat <<'EOF' > "${tmp_pwq}"
# Managed by SecureBank Lab (04_host_hardening/01_users_and_sudo.sh)
minlen = 14
dcredit = -1
ucredit = -1
ocredit = -1
lcredit = -1
maxrepeat = 3
enforce_for_root
EOF
    log "Installing /etc/security/pwquality.conf.d/99-securebank.conf (0644 root:root)"
    run_cmd install -d -m 0755 -o root -g root /etc/security/pwquality.conf.d
    run_cmd install -m 0644 -o root -g root "${tmp_pwq}" /etc/security/pwquality.conf.d/99-securebank.conf
}

# -----------------------------------------------------------------------------
# 3. Atomic, visudo-Validated /etc/sudoers.d/99-securebank & Audit Log
# -----------------------------------------------------------------------------
configure_sudoers() {
    local tmp_sudoers
    local visudo_bin=""
    local log_group="root"

    tmp_sudoers="$(mktemp)"
    TMP_FILES+=("${tmp_sudoers}")

    cat <<'EOF' > "${tmp_sudoers}"
# Managed by SecureBank Lab (04_host_hardening/01_users_and_sudo.sh)
# Least-privilege sudoers policy — ZERO NOPASSWD: ALL rules.

Defaults use_pty
Defaults logfile="/var/log/sudo.log"
Defaults log_input
Defaults log_output
Defaults timestamp_timeout=5
Defaults passwd_tries=3
Defaults env_reset
Defaults secure_path="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"

# Platform administrators (full authentication + full PTY I/O logging)
%sb_admins ALL=(ALL:ALL) ALL

# Learned this from Linux privilege-escalation CTFs: allowing sudo /usr/bin/psql without NOEXEC lets a DBA shell out with \! /bin/bash
%sb_dbas ALL=(root) /usr/bin/systemctl status postgresql, /usr/bin/systemctl reload postgresql, /usr/bin/systemctl restart postgresql
%sb_dbas ALL=(postgres) NOEXEC: /usr/bin/psql

# SOC analysts (NOEXEC read-only log & auditd inspection; explicit safe commands without wildcards)
%sb_soc ALL=(root) NOEXEC: /usr/bin/journalctl -u postgresql, /usr/bin/journalctl -u postgresql@15-main, /usr/bin/journalctl -u ssh, /usr/bin/journalctl -u sshd, /usr/sbin/ausearch -ts recent, /usr/sbin/aureport --summary
EOF

    chmod 0440 "${tmp_sudoers}"

    if command -v visudo >/dev/null 2>&1; then
        visudo_bin="$(command -v visudo)"
    elif [[ -x /usr/sbin/visudo ]]; then
        visudo_bin="/usr/sbin/visudo"
    fi

    if [[ -n "${visudo_bin}" ]]; then
        log "Validating sudoers drop-in with ${visudo_bin} -cf"
        "${visudo_bin}" -cf "${tmp_sudoers}"
    elif [[ "${DRY_RUN}" -eq 1 ]]; then
        log "[DRY-RUN] visudo not found locally; skipping syntax check in dry-run mode"
    else
        err "visudo not found; refusing to install unvalidated sudoers file."
        exit 1
    fi

    log "Atomically installing /etc/sudoers.d/99-securebank (0440 root:root)"
    run_cmd install -d -m 0750 -o root -g root /etc/sudoers.d
    run_cmd install -m 0440 -o root -g root "${tmp_sudoers}" /etc/sudoers.d/99-securebank

    if getent group adm >/dev/null 2>&1; then
        log_group="adm"
    fi
    log "Ensuring /var/log/sudo.log exists with 0640 root:${log_group}"
    run_cmd touch /var/log/sudo.log
    run_cmd chown "root:${log_group}" /var/log/sudo.log
    run_cmd chmod 0640 /var/log/sudo.log
}

main() {
    parse_args "$@"
    require_root
    ensure_groups
    provision_accounts
    configure_auth_policies
    configure_sudoers
    log "SecureBank Task 4.1 user & sudo hardening completed successfully (dry_run=${DRY_RUN})."
}

main "$@"
