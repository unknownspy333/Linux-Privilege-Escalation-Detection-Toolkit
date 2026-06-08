"""
Module: Weak File & Directory Permission Scanner
Detects world-writable files, insecure /etc configs, and writable sensitive paths.
"""

import subprocess
import os
import stat


# Sensitive files and their expected maximum permissions
SENSITIVE_FILES = {
    "/etc/passwd":  0o644,
    "/etc/shadow":  0o640,
    "/etc/sudoers": 0o440,
    "/etc/crontab": 0o644,
    "/etc/ssh/sshd_config": 0o600,
    "/root/.ssh/authorized_keys": 0o600,
    "/etc/hosts": 0o644,
}

# Directories that should never be world-writable
CRITICAL_DIRS = [
    "/etc", "/usr/bin", "/usr/sbin", "/bin", "/sbin",
    "/lib", "/lib64", "/usr/lib", "/boot"
]


def _run(cmd, shell=True):
    try:
        result = subprocess.run(
            cmd, shell=shell, capture_output=True, text=True, timeout=30
        )
        return result.stdout.strip()
    except Exception:
        return ""


def _get_permissions(path):
    """Return numeric permissions of a file."""
    try:
        return oct(stat.S_IMODE(os.stat(path).st_mode))
    except Exception:
        return None


def scan_weak_permissions(verbose=False):
    """
    Scan for world-writable files, sensitive file permission errors,
    and writable directories in critical system paths.

    Returns:
        dict with 'findings' list.
    """
    findings = []

    # --- Check sensitive system files ---
    for filepath, max_perm in SENSITIVE_FILES.items():
        if not os.path.exists(filepath):
            continue
        try:
            file_stat = os.stat(filepath)
            current_perm = stat.S_IMODE(file_stat.st_mode)
            is_world_readable = bool(current_perm & stat.S_IROTH)
            is_world_writable = bool(current_perm & stat.S_IWOTH)
            is_writable_by_group = bool(current_perm & stat.S_IWGRP)

            if filepath == "/etc/shadow" and is_world_readable:
                findings.append({
                    "title": "/etc/shadow is world-readable",
                    "detail": f"{filepath} has permissions {oct(current_perm)}. "
                              "Any user can read hashed passwords and attempt offline cracking.",
                    "severity": "CRITICAL",
                    "mitigation": "Run: `chmod 640 /etc/shadow && chown root:shadow /etc/shadow`"
                })
            elif is_world_writable:
                findings.append({
                    "title": f"Sensitive file is world-writable: {filepath}",
                    "detail": f"{filepath} has permissions {oct(current_perm)}. "
                              "Any user can modify this file.",
                    "severity": "CRITICAL",
                    "mitigation": f"Fix permissions: `chmod {oct(max_perm)[2:]} {filepath}`"
                })
            elif current_perm > max_perm and filepath in ["/etc/shadow", "/etc/sudoers"]:
                findings.append({
                    "title": f"Overly permissive sensitive file: {filepath}",
                    "detail": f"Expected at most {oct(max_perm)}, found {oct(current_perm)}.",
                    "severity": "MEDIUM",
                    "mitigation": f"Fix: `chmod {oct(max_perm)[2:]} {filepath}`"
                })

            if verbose:
                print(f"    {filepath}: {oct(current_perm)}")

        except PermissionError:
            pass

    # --- World-writable files (excluding /proc, /sys, /dev) ---
    ww_output = _run(
        "find / -xdev -not \\( -path '/proc/*' -o -path '/sys/*' -o -path '/dev/*' \\) "
        "-perm -0002 -type f 2>/dev/null"
    )
    ww_files = [l.strip() for l in ww_output.splitlines() if l.strip()]

    # Filter to focus on interesting paths
    high_risk_ww = [
        f for f in ww_files
        if any(f.startswith(d) for d in ["/etc", "/usr", "/bin", "/sbin", "/lib", "/home", "/var"])
    ]

    if high_risk_ww:
        findings.append({
            "title": f"{len(high_risk_ww)} world-writable file(s) in sensitive directories",
            "detail": "World-writable files can be modified by any user:\n  " +
                      "\n  ".join(high_risk_ww[:15]),
            "severity": "HIGH",
            "mitigation": "Remove world-write bit: `chmod o-w <file>` for each listed file."
        })
    elif ww_files:
        findings.append({
            "title": f"{len(ww_files)} world-writable file(s) found (lower-risk paths)",
            "detail": "Files in less critical paths:\n  " + "\n  ".join(ww_files[:10]),
            "severity": "LOW",
            "mitigation": "Review each file and remove world-write if unnecessary."
        })

    # --- World-writable directories in critical paths ---
    ww_dirs_output = _run(
        "find /etc /usr /bin /sbin /lib -xdev -perm -0002 -type d 2>/dev/null"
    )
    ww_dirs = [l.strip() for l in ww_dirs_output.splitlines() if l.strip()]

    for d in ww_dirs:
        findings.append({
            "title": f"World-writable directory in critical path: {d}",
            "detail": f"Any user can write to '{d}'. Attackers can plant malicious scripts "
                      "or binaries that may be executed by privileged processes.",
            "severity": "CRITICAL",
            "mitigation": f"Fix: `chmod o-w {d}`"
        })

    # --- Writable /etc/passwd (direct user add vector) ---
    passwd_stat = _run("ls -la /etc/passwd")
    if "rw-rw-" in passwd_stat or "rw-rwx" in passwd_stat or "rwxrwx" in passwd_stat:
        findings.append({
            "title": "/etc/passwd is writable by non-root users",
            "detail": "An attacker can add a root-privileged user entry to /etc/passwd directly.",
            "severity": "CRITICAL",
            "mitigation": "Run: `chmod 644 /etc/passwd && chown root:root /etc/passwd`"
        })

    if not findings:
        findings.append({
            "title": "No critical permission issues detected",
            "detail": "Sensitive file permissions appear correctly configured.",
            "severity": "INFO",
            "mitigation": "Continue periodic permission audits."
        })

    return {"findings": findings, "world_writable_files": ww_files}
