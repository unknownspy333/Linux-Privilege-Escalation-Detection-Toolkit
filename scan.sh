#!/bin/bash
# =============================================================================
# Linux Privilege Escalation Detection Toolkit — Bash Launcher
# =============================================================================
# This script performs a lightweight privilege escalation enumeration
# entirely in Bash. Useful on systems without Python3.
#
# Usage:
#   chmod +x scan.sh
#   ./scan.sh             # Basic scan
#   ./scan.sh --full      # Include slower checks
# =============================================================================

RED='\033[0;31m'
YELLOW='\033[0;33m'
GREEN='\033[0;32m'
CYAN='\033[0;36m'
BOLD='\033[1m'
RESET='\033[0m'

FULL_SCAN=false
[[ "$1" == "--full" ]] && FULL_SCAN=true

BANNER=$(cat <<'EOF'
╔══════════════════════════════════════════════════════════════╗
║       Linux Privilege Escalation Detection Toolkit           ║
║       Bash Enumeration Script — Educational Use Only         ║
╚══════════════════════════════════════════════════════════════╝
EOF
)

section() { echo -e "\n${BOLD}══ $1 ══${RESET}"; }
finding_crit() { echo -e "  ${RED}[!!!] $1${RESET}"; }
finding_high() { echo -e "  ${RED}[!!]  $1${RESET}"; }
finding_med()  { echo -e "  ${YELLOW}[!]   $1${RESET}"; }
finding_info() { echo -e "  ${GREEN}[*]   $1${RESET}"; }

echo "$BANNER"
echo ""
echo -e "  Scan started: $(date)"
echo ""

# =============================================================================
# STEP 1: System Information
# =============================================================================
section "SYSTEM INFORMATION"
finding_info "Hostname      : $(hostname)"
finding_info "Current User  : $(whoami) (uid=$(id -u), gid=$(id -g))"
finding_info "Groups        : $(groups)"
finding_info "Kernel        : $(uname -r)"
finding_info "OS            : $(grep PRETTY_NAME /etc/os-release 2>/dev/null | cut -d= -f2 | tr -d '"')"
finding_info "Uptime        : $(uptime -p 2>/dev/null || uptime)"

# PATH check
if echo "$PATH" | grep -qE '(^|:)(\.?:|/tmp)'; then
    finding_crit "Dangerous PATH entry detected: $PATH"
    echo "         Mitigation: Remove '.', empty entries, /tmp from PATH"
fi

# =============================================================================
# STEP 2: SUID/SGID Binaries
# =============================================================================
section "SUID/SGID BINARIES"

GTFOBINS="awk bash cat chmod chown cp curl dash dd env find ftp gdb git less \
          lua make more nmap node perl php python python2 python3 ruby run-parts \
          sed sh socat tail tee telnet vim vi wget zip tar strace xxd"

echo -e "  ${CYAN}Scanning for SUID binaries...${RESET}"
SUID_LIST=$(find / -perm -4000 -type f 2>/dev/null)
SUID_COUNT=$(echo "$SUID_LIST" | grep -c . || echo 0)
finding_info "Total SUID binaries found: $SUID_COUNT"

for binary in $GTFOBINS; do
    MATCH=$(echo "$SUID_LIST" | grep -w "$binary" 2>/dev/null)
    if [[ -n "$MATCH" ]]; then
        finding_crit "Exploitable SUID binary: $MATCH"
        echo "         GTFOBins: https://gtfobins.github.io/gtfobins/$binary/#suid"
    fi
done

# =============================================================================
# STEP 3: Sudo Privileges
# =============================================================================
section "SUDO PRIVILEGES"

SUDO_OUT=$(sudo -l 2>/dev/null)
if [[ -z "$SUDO_OUT" ]]; then
    finding_info "No sudo privileges found or sudo unavailable"
else
    echo "$SUDO_OUT"
    if echo "$SUDO_OUT" | grep -q "NOPASSWD.*ALL"; then
        finding_crit "NOPASSWD ALL detected — root access without password!"
    fi
    if echo "$SUDO_OUT" | grep -q "(ALL.*ALL).*ALL"; then
        finding_high "Full sudo access (ALL) — equivalent to root"
    fi
    for binary in $GTFOBINS; do
        if echo "$SUDO_OUT" | grep -q "$binary"; then
            finding_high "GTFOBins binary in sudo rules: $binary"
            echo "         GTFOBins: https://gtfobins.github.io/gtfobins/$binary/#sudo"
        fi
    done
fi

# =============================================================================
# STEP 4: Sensitive File Permissions
# =============================================================================
section "SENSITIVE FILE PERMISSIONS"

check_file_perm() {
    local file=$1
    local expected_max=$2
    if [[ -f "$file" ]]; then
        PERMS=$(stat -c "%a" "$file" 2>/dev/null)
        OWNER=$(stat -c "%U:%G" "$file" 2>/dev/null)
        if [[ $(( 8#$PERMS & 8#002 )) -ne 0 ]]; then
            finding_crit "$file is world-writable! (perms: $PERMS, owner: $OWNER)"
        elif [[ $(( 8#$PERMS & 8#004 )) -ne 0 ]] && [[ "$file" == "/etc/shadow" ]]; then
            finding_high "$file is world-readable! (perms: $PERMS)"
        else
            finding_info "$file — permissions: $PERMS, owner: $OWNER"
        fi
    fi
}

check_file_perm "/etc/passwd"  644
check_file_perm "/etc/shadow"  640
check_file_perm "/etc/sudoers" 440
check_file_perm "/etc/crontab" 644
check_file_perm "/etc/ssh/sshd_config" 600

# =============================================================================
# STEP 5: World-Writable Files
# =============================================================================
section "WORLD-WRITABLE FILES (sensitive paths)"

echo -e "  ${CYAN}Scanning /etc /usr /bin /sbin...${RESET}"
WW=$(find /etc /usr/bin /usr/sbin /bin /sbin -perm -0002 -type f 2>/dev/null)
if [[ -n "$WW" ]]; then
    while IFS= read -r f; do
        finding_crit "World-writable: $f"
    done <<< "$WW"
else
    finding_info "No world-writable files found in critical directories"
fi

# =============================================================================
# STEP 6: Cron Jobs
# =============================================================================
section "CRON JOB ANALYSIS"

for cron_file in /etc/crontab /etc/cron.d/* /etc/cron.daily/* /etc/cron.weekly/*; do
    [[ -f "$cron_file" ]] || continue
    finding_info "Cron file: $cron_file"
    if [[ $(stat -c "%a" "$cron_file" 2>/dev/null | grep -E '[2367]$') ]]; then
        finding_crit "Cron file is writable: $cron_file"
    fi
    # Extract script paths from cron file and check writability
    grep -v "^#" "$cron_file" 2>/dev/null | grep "/" | awk '{for(i=1;i<=NF;i++) if($i~/^\//){print $i}}' | while read -r script; do
        if [[ -f "$script" ]] && [[ -w "$script" ]]; then
            finding_crit "Writable cron script: $script"
        fi
    done
done

# =============================================================================
# STEP 7: Kernel Version
# =============================================================================
section "KERNEL VERSION"

KERNEL=$(uname -r)
finding_info "Kernel release: $KERNEL"

MAJOR=$(echo "$KERNEL" | cut -d. -f1)
MINOR=$(echo "$KERNEL" | cut -d. -f2)

if [[ $MAJOR -lt 4 ]]; then
    finding_crit "Kernel $KERNEL is END-OF-LIFE. Numerous unpatched CVEs exist!"
elif [[ $MAJOR -eq 4 && $MINOR -lt 10 ]]; then
    finding_high "Kernel $KERNEL may be affected by Dirty COW (CVE-2016-5195)"
    echo "         Mitigation: Upgrade kernel"
fi

if [[ $MAJOR -eq 5 && $MINOR -ge 8 && $MINOR -le 16 ]]; then
    finding_high "Kernel $KERNEL may be vulnerable to Dirty Pipe (CVE-2022-0847)"
    echo "         Mitigation: Upgrade to kernel 5.16.11+"
fi

# =============================================================================
# STEP 8: Capabilities
# =============================================================================
section "LINUX CAPABILITIES"

if command -v getcap &>/dev/null; then
    CAPS=$(getcap -r / 2>/dev/null)
    if [[ -n "$CAPS" ]]; then
        finding_high "Binaries with capabilities set:"
        echo "$CAPS" | while read -r line; do
            echo "    $line"
            if echo "$line" | grep -qE "(cap_setuid|cap_net_admin|cap_sys_admin|cap_dac_override)"; then
                finding_crit "Dangerous capability detected: $line"
            fi
        done
    else
        finding_info "No binaries with special capabilities found"
    fi
else
    finding_info "getcap not available — skipping capabilities check"
fi

# =============================================================================
# STEP 9: Writable Service Files (if full scan)
# =============================================================================
if $FULL_SCAN; then
    section "SYSTEMD SERVICE FILES"
    find /etc/systemd /lib/systemd -name "*.service" -type f 2>/dev/null | while read -r sf; do
        if [[ -w "$sf" ]]; then
            finding_crit "Writable service file: $sf"
        fi
        EXEC=$(grep "^ExecStart=" "$sf" 2>/dev/null | head -1 | cut -d= -f2 | awk '{print $1}')
        if [[ -n "$EXEC" && -f "$EXEC" && -w "$EXEC" ]]; then
            finding_crit "Root service binary is writable: $EXEC (from $sf)"
        fi
    done
fi

# =============================================================================
# Summary
# =============================================================================
section "SCAN COMPLETE"
echo -e "  ${GREEN}For detailed analysis and mitigation, run the Python toolkit:${RESET}"
echo -e "  ${BOLD}  python3 main.py --output report.txt --json${RESET}"
echo ""
echo -e "  ${CYAN}Disclaimer: For authorized auditing only.${RESET}"
echo ""
