"""
Module: Misconfigured Services Scanner
Checks systemd services running as root that point to user-writable files,
insecure PATH entries in service files, and other service misconfigurations.
"""

import subprocess
import os
import glob


def _run(cmd, shell=True):
    try:
        result = subprocess.run(
            cmd, shell=shell, capture_output=True, text=True, timeout=15
        )
        return result.stdout.strip()
    except Exception:
        return ""


def _is_writable_by_others(path):
    """Check if a file/directory is writable by non-owner users."""
    try:
        import stat
        s = os.stat(path)
        return bool(s.st_mode & (stat.S_IWGRP | stat.S_IWOTH))
    except Exception:
        return False


def _parse_service_file(filepath):
    """Extract key directives from a systemd unit file."""
    data = {}
    try:
        with open(filepath, "r", errors="ignore") as f:
            for line in f:
                line = line.strip()
                for key in ("ExecStart", "ExecStartPre", "User", "Group", "Environment", "WorkingDirectory"):
                    if line.startswith(f"{key}="):
                        data[key] = line.split("=", 1)[1]
    except Exception:
        pass
    return data


def scan_services(verbose=False):
    """
    Scan systemd service files for misconfigurations:
    - Services running as root with writable ExecStart binaries
    - Insecure PATH in service Environment directives
    - Missing User= directive (implicit root)

    Returns:
        dict with 'findings' list.
    """
    findings = []

    service_dirs = [
        "/etc/systemd/system/",
        "/lib/systemd/system/",
        "/usr/lib/systemd/system/",
    ]

    service_files = []
    for d in service_dirs:
        service_files.extend(glob.glob(os.path.join(d, "*.service")))

    if verbose:
        print(f"    Found {len(service_files)} service files to inspect")

    for sf in service_files:
        directives = _parse_service_file(sf)
        service_name = os.path.basename(sf)
        runs_as_root = directives.get("User", "root") == "root"

        exec_start = directives.get("ExecStart", "")
        if exec_start:
            # Extract the binary path (first token, strip leading - or @)
            binary = exec_start.lstrip("-@").split()[0] if exec_start else ""

            if runs_as_root and binary and os.path.exists(binary):
                if _is_writable_by_others(binary):
                    findings.append({
                        "title": f"Writable root-service binary: {service_name}",
                        "detail": (
                            f"Service '{service_name}' runs as root and executes '{binary}', "
                            "which is writable by non-privileged users. "
                            "An attacker can replace it with a malicious payload."
                        ),
                        "severity": "CRITICAL",
                        "mitigation": f"Fix binary permissions: `chmod 755 {binary} && chown root:root {binary}`"
                    })

            # Check working directory writability
            work_dir = directives.get("WorkingDirectory", "")
            if work_dir and runs_as_root and _is_writable_by_others(work_dir):
                findings.append({
                    "title": f"Writable WorkingDirectory for root service: {service_name}",
                    "detail": (
                        f"Service '{service_name}' runs as root with WorkingDirectory='{work_dir}', "
                        "which is writable by other users. Library injection or script hijack may be possible."
                    ),
                    "severity": "HIGH",
                    "mitigation": f"Fix: `chmod 755 {work_dir}`"
                })

        # Check for insecure PATH in Environment=
        env_val = directives.get("Environment", "")
        if "PATH=" in env_val:
            path_part = [x for x in env_val.split() if x.startswith("PATH=")]
            for pp in path_part:
                path_dirs = pp.replace("PATH=", "").split(":")
                risky = [d for d in path_dirs if d in (".", "", "/tmp", "/var/tmp")]
                if risky and runs_as_root:
                    findings.append({
                        "title": f"Insecure PATH in root service: {service_name}",
                        "detail": (
                            f"Service '{service_name}' sets PATH to include risky entries: {risky}. "
                            "An attacker may plant a malicious binary in these directories."
                        ),
                        "severity": "HIGH",
                        "mitigation": "Remove risky directories from PATH in the service's Environment= directive."
                    })

    # --- Check for services that failed / are in a broken state ---
    failed_services = _run("systemctl list-units --state=failed --no-legend 2>/dev/null")
    if failed_services:
        findings.append({
            "title": "Failed systemd services detected",
            "detail": f"The following services have failed state:\n{failed_services}\n"
                      "Failed services can sometimes be abused for restart-based privilege escalation.",
            "severity": "LOW",
            "mitigation": "Investigate each failed service: `journalctl -xe -u <service>`"
        })

    if not findings:
        findings.append({
            "title": "No service misconfigurations detected",
            "detail": "Scanned systemd services appear correctly configured.",
            "severity": "INFO",
            "mitigation": "Re-audit after any new service installation."
        })

    return {"findings": findings, "service_files_scanned": len(service_files)}
