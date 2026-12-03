# Review 4.1 — 04_linux_hardening/01_users_sudo.sh
- Verdict: PASS (Correctness 8 | Security 7 | Governance 9 | Repro 7 | Polish 8)
- Verified: bash -n (exit 0), LF line endings (CR_BYTES=0), --help (exit 0), and --dry-run (exit 0) under Git Bash. Enforces set -euo pipefail, zero hardcoded secrets, role-separated groups/users, root password lock, UMASK 027, password aging/pwquality, and atomic visudo-gated /etc/sudoers.d/99-securebank with full PTY I/O logging.
- Fixes / Hardening: Add NOEXEC: to %sb_dbas /usr/bin/psql rule (blocks \! shell escape); move passwd -l inside new-user branch so re-runs do not break sudo auth; remove duplicate primary group from -G; execute live two-pass Ubuntu 24.04 verification (WSL2 or GitHub Actions ubuntu-latest) + shellcheck.
