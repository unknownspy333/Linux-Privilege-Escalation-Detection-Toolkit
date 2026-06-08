"""
Module: System Information Collector
Gathers OS, user, kernel, and group info as baseline context.
"""

import subprocess
import os
import platform


# Known privileged group names that warrant attention
SENSITIVE_GROUPS = {"sudo", "wheel", "docker", "lxd", "disk", "adm", "shadow", "root"}


def _run(cmd, shell=True):
    """Run a shell command and return stdout as string."""
    try:
        result = subprocess.run(
            cmd, shell=shell, capture_output=True, text=True, timeout=10
        )
        return result.stdout.strip()
    except Exception:
        return ""


def collect_system_info(verbose=False):
    """
    Collect baseline system information.

    Returns:
        dict with 'summary' and 'findings' keys.
    """
    findings = []
    summary = {}

    # --- User info ---
    username = _run("whoami")
    uid = os.getuid()
    gid = os.getgid()
    summary["username"] = username
    summary["uid"] = uid
    summary["gid"] = gid

    if uid == 0:
        findings.append({
            "title": "Running as root",
            "detail": "Toolkit is executing with root privileges.",
            "severity": "INFO",
            "mitigation": "N/A — ensure audits are authorized."
        })

    # --- Group membership ---
    groups_raw = _run("id")
    summary["id_output"] = groups_raw
    user_groups = _run("groups").split()
    summary["groups"] = user_groups

    sensitive_found = SENSITIVE_GROUPS.intersection(set(user_groups))
    if sensitive_found:
        findings.append({
            "title": "User in privileged group(s)",
            "detail": f"User '{username}' belongs to: {', '.join(sensitive_found)}. "
                      "Membership in these groups can allow privilege escalation.",
            "severity": "HIGH",
            "mitigation": "Remove unnecessary group memberships. Audit with: `groups <user>`"
        })

    # --- Kernel ---
    kernel = platform.release()
    os_info = _run("cat /etc/os-release | grep PRETTY_NAME").replace("PRETTY_NAME=", "").strip('"')
    summary["kernel"] = kernel
    summary["os"] = os_info

    # --- Hostname ---
    summary["hostname"] = _run("hostname")

    # --- Logged-in users ---
    who_output = _run("who")
    summary["logged_in_users"] = who_output

    # --- Environment PATH ---
    path_var = os.environ.get("PATH", "")
    summary["PATH"] = path_var
    risky_path_entries = [p for p in path_var.split(":") if p in (".", "", "/tmp")]
    if risky_path_entries:
        findings.append({
            "title": "Dangerous PATH entries detected",
            "detail": f"PATH contains risky entries: {risky_path_entries}. "
                      "An attacker could plant malicious binaries in these directories.",
            "severity": "HIGH",
            "mitigation": "Remove '.', empty entries, and /tmp from $PATH in shell profile files."
        })

    if verbose:
        print(f"    User   : {username} (uid={uid})")
        print(f"    Kernel : {kernel}")
        print(f"    OS     : {os_info}")
        print(f"    Groups : {', '.join(user_groups)}")

    return {
        "summary": summary,
        "findings": findings
    }
