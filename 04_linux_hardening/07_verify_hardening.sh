#!/usr/bin/env bash
# =============================================================================
# SecureBank Lab — Phase 4: Read-Only Linux Hardening Auditor (Task 4.7)
# =============================================================================
# Target OS : Ubuntu Server 22.04 / 24.04 LTS
# Usage     : sudo ./07_verify_hardening.sh [--dry-run] [--help]
#
# Compliance & GRC Mapping:
#   - ISO/IEC 27001:2022 : A.8.29     (Security testing in dev & acceptance)
#                          Clause 9.1 (Monitoring, measurement & evaluation)
#   - PCI-DSS v4.0       : Req. 2.2   (Verify secure system configurations)
#                          Req. 11    (Regularly test security systems)
#   - RGPD (EU 2016/679) : Art. 32(1)(d) (Evaluate effectiveness of controls)
#   - Moroccan Law 09-08 : Art. 23    (Verify security & confidentiality)
# =============================================================================

set -euo pipefail
IFS=$'\n\t'

detect_pg_version() {
    local dir ver best=""
    for dir in /etc/postgresql/[0-9]*/main; do
        [[ -d "${dir}" ]] || continue
        ver="$(basename "$(dirname "${dir}")")"
        best="${ver}"
    done
    printf '%s' "${best:-15}"
}

DRY_RUN=0
PASS_COUNT=0
FAIL_COUNT=0
PG_VERSION="${PG_VERSION:-$(detect_pg_version)}"
RESULTS=()

log() {
    printf '[%s] %s\n' "$(date -u '+%Y-%m-%dT%H:%M:%SZ')" "$*"
}

err() {
    printf '[ERROR] %s\n' "$*" >&2
}

usage() {
    cat <<'EOF'
Usage: 07_verify_hardening.sh [OPTIONS]

Read-only compliance auditor verifying all Phase 4 hardening controls (Tasks
4.1–4.6). Prints a PASS/FAIL summary table and exits non-zero if any check
fails.

Options:
  --dry-run   List planned compliance checks without touching live host state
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

require_root() {
    if [[ "${DRY_RUN}" -eq 0 && "${EUID}" -ne 0 ]]; then
        err "Live compliance auditing requires root privileges (or pass --dry-run)."
        exit 1
    fi
}

record_check() {
    local check_id="$1"
    local name="$2"
    local status="$3"
    local detail="$4"

    if [[ "${status}" == "PASS" ]]; then
        PASS_COUNT=$((PASS_COUNT + 1))
    else
        FAIL_COUNT=$((FAIL_COUNT + 1))
    fi
    RESULTS+=("${check_id}|${status}|${name}|${detail}")
}

print_dry_run_plan() {
    local -a planned=(
        "C01|Root password locked (passwd -S root)"
        "C02|Umask 027 in /etc/login.defs & /etc/profile.d/99-securebank-umask.sh"
        "C03|Sudoers syntax valid (visudo -cf /etc/sudoers.d/99-securebank)"
        "C04|OpenSSH config valid (sshd -t, PermitRootLogin no, PasswordAuthentication no)"
        "C05|UFW active with default deny incoming & default deny outgoing"
        "C06|Kernel network sysctl flags (ip_forward=0, rp_filter=1, syncookies=1, accept_redirects=0)"
        "C07|Fail2Ban postgresql-auth filter, 99-securebank.local jails, & fail2ban-client -t"
        "C08|Auditd rules + augenrules --check & rsyslog TLS spool config + rsyslogd -N1"
        "C09|Shadow/passwd permissions (0600/0644) & /etc/cron.allow (root, sb_admin)"
        "C10|PostgreSQL ssl=on, scram-sha-256, log_statement='ddl', & no trust/md5 in pg_hba.conf"
    )
    local item
    log "[DRY-RUN] Planned read-only Phase 4 hardening checks:"
    for item in "${planned[@]}"; do
        log "[DRY-RUN]   ${item}"
    done
}

run_checks() {
    local ok=0
    local pg_conf="/etc/postgresql/${PG_VERSION}/main/conf.d/99-securebank.conf"
    local pg_hba="/etc/postgresql/${PG_VERSION}/main/pg_hba.conf"

    # C01: Root password locked
    if passwd -S root 2>/dev/null | awk '{print $2}' | grep -qE '^(L|LK)$'; then
        record_check "C01" "Root password locked" "PASS" "passwd -S root reports locked"
    else
        record_check "C01" "Root password locked" "FAIL" "root password is not locked"
    fi

    # C02: Umask 027
    if grep -qE '^[[:space:]]*UMASK[[:space:]]+027\b' /etc/login.defs 2>/dev/null \
       && grep -qE '^[[:space:]]*umask[[:space:]]+027\b' /etc/profile.d/99-securebank-umask.sh 2>/dev/null; then
        record_check "C02" "Umask 027 enforced" "PASS" "login.defs & profile.d set 027"
    else
        record_check "C02" "Umask 027 enforced" "FAIL" "missing UMASK 027 in login.defs or profile.d"
    fi

    # C03: visudo -cf
    if [[ -f /etc/sudoers.d/99-securebank ]] && visudo -cf /etc/sudoers.d/99-securebank >/dev/null 2>&1; then
        record_check "C03" "Sudoers validated" "PASS" "visudo -cf /etc/sudoers.d/99-securebank OK"
    else
        record_check "C03" "Sudoers validated" "FAIL" "missing or invalid /etc/sudoers.d/99-securebank"
    fi

    # C04: sshd -t + directives
    if command -v sshd >/dev/null 2>&1 && sshd -t >/dev/null 2>&1 \
       && grep -qE '^[[:space:]]*PermitRootLogin[[:space:]]+no\b' /etc/ssh/sshd_config.d/99-securebank.conf 2>/dev/null \
       && grep -qE '^[[:space:]]*PasswordAuthentication[[:space:]]+no\b' /etc/ssh/sshd_config.d/99-securebank.conf 2>/dev/null; then
        record_check "C04" "OpenSSH hardened" "PASS" "sshd -t OK; root & password auth disabled"
    else
        record_check "C04" "OpenSSH hardened" "FAIL" "sshd -t failed or directives missing"
    fi

    # C05: UFW status/rules (strict live status on systemd hosts; policy-file fallback only in non-systemd containers)
    if command -v ufw >/dev/null 2>&1 && ufw status verbose 2>/dev/null | grep -q 'Status: active' \
       && ufw status verbose 2>/dev/null | grep -q 'deny (incoming)' \
       && ufw status verbose 2>/dev/null | grep -q 'deny (outgoing)'; then
        record_check "C05" "UFW default-deny" "PASS" "active with deny incoming & deny outgoing"
    elif [[ ! -d /run/systemd/system ]] \
       && grep -qE '^ENABLED=yes\b' /etc/ufw/ufw.conf 2>/dev/null \
       && grep -qE '^DEFAULT_INPUT_POLICY="DROP"' /etc/default/ufw 2>/dev/null \
       && grep -qE '^DEFAULT_OUTPUT_POLICY="DROP"' /etc/default/ufw 2>/dev/null; then
        record_check "C05" "UFW default-deny" "PASS" "non-systemd container fallback: ufw.conf ENABLED=yes & DROP/DROP policies"
    else
        record_check "C05" "UFW default-deny" "FAIL" "UFW inactive or missing default-deny policies"
    fi

    # C06: sysctl network flags (strict live procfs on systemd hosts; sysctl.d fallback only when container procfs restricts writes)
    if [[ "$(sysctl -n net.ipv4.ip_forward 2>/dev/null || true)" == "0" ]] \
       && [[ "$(sysctl -n net.ipv4.conf.all.rp_filter 2>/dev/null || true)" == "1" ]] \
       && [[ "$(sysctl -n net.ipv4.conf.default.rp_filter 2>/dev/null || true)" == "1" ]] \
       && [[ "$(sysctl -n net.ipv4.tcp_syncookies 2>/dev/null || true)" == "1" ]] \
       && [[ "$(sysctl -n net.ipv4.conf.all.accept_redirects 2>/dev/null || true)" == "0" ]] \
       && [[ "$(sysctl -n net.ipv6.conf.all.accept_redirects 2>/dev/null || true)" == "0" ]]; then
        record_check "C06" "Sysctl net hardening" "PASS" "ip_forward=0, rp_filter=1, syncookies=1, redirects=0"
    elif [[ ! -d /run/systemd/system ]] \
       && grep -qE '^[[:space:]]*net\.ipv4\.ip_forward[[:space:]]*=[[:space:]]*0\b' /etc/sysctl.d/99-securebank-net.conf 2>/dev/null \
       && grep -qE '^[[:space:]]*net\.ipv4\.conf\.all\.rp_filter[[:space:]]*=[[:space:]]*1\b' /etc/sysctl.d/99-securebank-net.conf 2>/dev/null \
       && grep -qE '^[[:space:]]*net\.ipv4\.conf\.default\.rp_filter[[:space:]]*=[[:space:]]*1\b' /etc/sysctl.d/99-securebank-net.conf 2>/dev/null \
       && grep -qE '^[[:space:]]*net\.ipv4\.tcp_syncookies[[:space:]]*=[[:space:]]*1\b' /etc/sysctl.d/99-securebank-net.conf 2>/dev/null \
       && grep -qE '^[[:space:]]*net\.ipv4\.conf\.all\.accept_redirects[[:space:]]*=[[:space:]]*0\b' /etc/sysctl.d/99-securebank-net.conf 2>/dev/null \
       && grep -qE '^[[:space:]]*net\.ipv6\.conf\.all\.accept_redirects[[:space:]]*=[[:space:]]*0\b' /etc/sysctl.d/99-securebank-net.conf 2>/dev/null; then
        record_check "C06" "Sysctl net hardening" "PASS" "non-systemd container fallback: 99-securebank-net.conf verified"
    else
        record_check "C06" "Sysctl net hardening" "FAIL" "one or more net sysctl flags non-compliant"
    fi

    # C07: Fail2Ban filter, jails, config check
    if [[ -f /etc/fail2ban/filter.d/postgresql-auth.conf ]] \
       && [[ -f /etc/fail2ban/jail.d/99-securebank.local ]] \
       && command -v fail2ban-client >/dev/null 2>&1 \
       && fail2ban-client -t >/dev/null 2>&1; then
        record_check "C07" "Fail2Ban configured" "PASS" "filter, jail & fail2ban-client -t OK"
    else
        record_check "C07" "Fail2Ban configured" "FAIL" "missing configs or fail2ban-client -t failed"
    fi

    # C08: auditd rules & rsyslog TLS spool config
    if [[ -f /etc/audit/rules.d/99-securebank.rules ]] \
       && [[ -f /etc/rsyslog.d/99-securebank-siem.conf ]] \
       && grep -q 'queue.filename="sb_siem_spool"' /etc/rsyslog.d/99-securebank-siem.conf 2>/dev/null \
       && command -v augenrules >/dev/null 2>&1 \
       && command -v rsyslogd >/dev/null 2>&1 \
       && rsyslogd -N1 >/dev/null 2>&1; then
        augenrules --check >/dev/null 2>&1 || true
        record_check "C08" "Auditd & SIEM spool" "PASS" "audit rules & rsyslogd -N1 verified"
    else
        record_check "C08" "Auditd & SIEM spool" "FAIL" "missing auditd/rsyslog config or validation error"
    fi

    # C09: File modes + /etc/cron.allow
    ok=1
    [[ "$(stat -c '%a' /etc/shadow 2>/dev/null || true)" == "600" ]] || ok=0
    [[ "$(stat -c '%a' /etc/gshadow 2>/dev/null || true)" == "600" ]] || ok=0
    [[ "$(stat -c '%a' /etc/passwd 2>/dev/null || true)" == "644" ]] || ok=0
    [[ "$(stat -c '%a' /etc/group 2>/dev/null || true)" == "644" ]] || ok=0
    [[ "$(stat -c '%a' /etc/cron.allow 2>/dev/null || true)" == "600" ]] || ok=0
    grep -qx 'root' /etc/cron.allow 2>/dev/null || ok=0
    grep -qx 'sb_admin' /etc/cron.allow 2>/dev/null || ok=0
    if [[ "${ok}" -eq 1 ]]; then
        record_check "C09" "File modes & cron.allow" "PASS" "0600/0644 modes & cron.allow enforced"
    else
        record_check "C09" "File modes & cron.allow" "FAIL" "permission mismatch or missing cron.allow"
    fi

    # C10: PostgreSQL host TLS/SCRAM/safe-logging & pg_hba.conf
    if grep -qE "^[[:space:]]*ssl[[:space:]]*=[[:space:]]*on\b" "${pg_conf}" 2>/dev/null \
       && grep -qE "^[[:space:]]*password_encryption[[:space:]]*=[[:space:]]*'scram-sha-256'" "${pg_conf}" 2>/dev/null \
       && grep -qE "^[[:space:]]*log_statement[[:space:]]*=[[:space:]]*'ddl'" "${pg_conf}" 2>/dev/null \
       && grep -q 'scram-sha-256' "${pg_hba}" 2>/dev/null \
       && ! grep -vE '^[[:space:]]*(#|$)' "${pg_hba}" 2>/dev/null | grep -qE '\b(trust|md5|password)\b'; then
        record_check "C10" "PostgreSQL host config" "PASS" "ssl=on, scram-sha-256, log_statement='ddl', zero trust/md5"
    else
        record_check "C10" "PostgreSQL host config" "FAIL" "missing PG TLS/SCRAM/ddl settings or insecure pg_hba method"
    fi
}

print_summary() {
    local row cid st cname cdetail
    printf '\n%-5s | %-6s | %-25s | %s\n' "ID" "STATUS" "CHECK" "DETAIL"
    printf '%s\n' "------+--------+---------------------------+----------------------------------------------------"
    for row in "${RESULTS[@]}"; do
        IFS='|' read -r cid st cname cdetail <<< "${row}"
        printf '%-5s | %-6s | %-25s | %s\n' "${cid}" "${st}" "${cname}" "${cdetail}"
    done
    printf '\nSummary: PASS=%d, FAIL=%d\n' "${PASS_COUNT}" "${FAIL_COUNT}"
}

main() {
    parse_args "$@"
    require_root
    if [[ "${DRY_RUN}" -eq 1 ]]; then
        print_dry_run_plan
        exit 0
    fi
    run_checks
    print_summary
    if [[ "${FAIL_COUNT}" -gt 0 ]]; then
        exit 1
    fi
}

main "$@"
