#!/usr/bin/env bash
# =============================================================================
# SecureBank Lab — Phase 4: OpenSSH Cryptographic & Access Hardening (Task 4.2)
# =============================================================================
# Target OS : Ubuntu Server 22.04 / 24.04 LTS
# Usage     : sudo ./02_ssh_hardening.sh [--dry-run] [--force] [--help]
#
# Compliance & GRC Mapping:
#   - ISO/IEC 27001:2022 : A.8.20 (Networks security)
#                          A.8.24 (Use of cryptography — strong SSH ciphers/KEX)
#   - PCI-DSS v4.0       : Req. 2.2 (Secure system configurations)
#                          Req. 8.3 (Strong authentication — pubkey only)
#   - RGPD (EU 2016/679) : Art. 32  (Security of processing)
#   - Moroccan Law 09-08 : Art. 23  (Security & confidentiality of personal data)
#
# Security Guarantees:
#   - Zero hardcoded private/public keys or passwords.
#   - Pre-flight lockout guard verifies at least one member of `sb_ssh_users`
#     has a non-empty `authorized_keys` file before disabling passwords.
#   - Validates syntax with `sshd -t` prior to reloading the SSH daemon.
# =============================================================================

set -euo pipefail
IFS=$'\n\t'

DRY_RUN=0
FORCE=0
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
Usage: 02_ssh_hardening.sh [OPTIONS]

Install /etc/ssh/sshd_config.d/99-securebank.conf with pubkey-only access
for sb_ssh_users and modern OpenSSH cryptographic primitives.

Options:
  --dry-run   Print planned operations without modifying the host (root not required)
  --force     Bypass the authorized_keys lockout pre-flight check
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
            --force)
                FORCE=1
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

verify_ssh_keys_present() {
    if [[ "${DRY_RUN}" -eq 1 ]]; then
        log "[DRY-RUN] Skipping live authorized_keys lockout pre-flight check"
        return 0
    fi
    if [[ "${FORCE}" -eq 1 ]]; then
        log "Lockout pre-flight check bypassed via --force"
        return 0
    fi

    local grp_line members member home_dir ak_file
    local found_key=0

    grp_line="$(getent group sb_ssh_users || true)"
    if [[ -z "${grp_line}" ]]; then
        err "Group sb_ssh_users does not exist. Run 01_users_sudo.sh first (or pass --force)."
        exit 1
    fi

    members="$(printf '%s' "${grp_line}" | cut -d: -f4)"
    IFS=',' read -r -a member_arr <<< "${members}"

    for member in "${member_arr[@]:-}"; do
        [[ -z "${member}" ]] && continue
        home_dir="$(getent passwd "${member}" | cut -d: -f6 || true)"
        ak_file="${home_dir}/.ssh/authorized_keys"
        if [[ -n "${home_dir}" && -s "${ak_file}" ]]; then
            found_key=1
            log "Verified non-empty authorized_keys for user: ${member}"
        fi
    done

    if [[ "${found_key}" -eq 0 ]]; then
        err "Lockout guard triggered: no non-empty ~/.ssh/authorized_keys found for any sb_ssh_users member. Provision an SSH public key first or re-run with --force."
        exit 1
    fi
}

configure_sshd() {
    local target="/etc/ssh/sshd_config.d/99-securebank.conf"
    local tmp_cfg backup_cfg=""
    local sshd_bin=""

    tmp_cfg="$(mktemp)"
    TMP_FILES+=("${tmp_cfg}")

    cat <<'EOF' > "${tmp_cfg}"
# Managed by SecureBank Lab (04_linux_hardening/02_ssh_hardening.sh)
PermitRootLogin no
PasswordAuthentication no
KbdInteractiveAuthentication no
PubkeyAuthentication yes
AllowGroups sb_ssh_users
MaxAuthTries 3
LoginGraceTime 30
ClientAliveInterval 300
ClientAliveCountMax 2
X11Forwarding no
AllowTcpForwarding no
Ciphers chacha20-poly1305@openssh.com,aes256-gcm@openssh.com
MACs hmac-sha2-512-etm@openssh.com,hmac-sha2-256-etm@openssh.com
KexAlgorithms curve25519-sha256,sntrup761x25519-sha512@openssh.com
EOF

    chmod 0600 "${tmp_cfg}"

    if [[ "${DRY_RUN}" -eq 1 ]]; then
        log "[DRY-RUN] install -d -m 0755 -o root -g root /etc/ssh/sshd_config.d"
        log "[DRY-RUN] install -m 0600 -o root -g root ${tmp_cfg} ${target}"
        log "[DRY-RUN] sshd -t"
        log "[DRY-RUN] systemctl reload ssh || systemctl reload sshd"
        return 0
    fi

    install -d -m 0755 -o root -g root /etc/ssh/sshd_config.d
    if [[ -f "${target}" ]]; then
        backup_cfg="$(mktemp)"
        TMP_FILES+=("${backup_cfg}")
        cp -p -- "${target}" "${backup_cfg}"
    fi

    install -m 0600 -o root -g root "${tmp_cfg}" "${target}"

    if command -v sshd >/dev/null 2>&1; then
        sshd_bin="$(command -v sshd)"
    elif [[ -x /usr/sbin/sshd ]]; then
        sshd_bin="/usr/sbin/sshd"
    else
        err "sshd binary not found; cannot validate configuration."
        if [[ -n "${backup_cfg}" ]]; then
            cp -p -- "${backup_cfg}" "${target}"
        else
            rm -f -- "${target}"
        fi
        exit 1
    fi

    if [[ ! -d /run/sshd ]]; then
        install -d -m 0755 -o root -g root /run/sshd
    fi
    if ! compgen -G '/etc/ssh/ssh_host_*_key' >/dev/null 2>&1 && command -v ssh-keygen >/dev/null 2>&1; then
        ssh-keygen -A >/dev/null 2>&1 || true
    fi

    log "Validating SSH configuration with ${sshd_bin} -t"
    if ! "${sshd_bin}" -t; then
        err "sshd -t validation failed; rolling back ${target}"
        if [[ -n "${backup_cfg}" ]]; then
            cp -p -- "${backup_cfg}" "${target}"
        else
            rm -f -- "${target}"
        fi
        exit 1
    fi

    if [[ -d /run/systemd/system ]] && command -v systemctl >/dev/null 2>&1; then
        log "Reloading SSH daemon"
        systemctl reload ssh 2>/dev/null || systemctl reload sshd
    else
        log "Non-systemd environment detected; skipping systemctl reload for ssh."
    fi
}

main() {
    parse_args "$@"
    require_root
    verify_ssh_keys_present
    configure_sshd
    log "SecureBank Task 4.2 SSH hardening completed successfully (dry_run=${DRY_RUN})."
}

main "$@"
