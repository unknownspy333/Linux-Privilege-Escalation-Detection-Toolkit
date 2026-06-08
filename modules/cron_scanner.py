"""
Module: Cron Job Vulnerability Scanner
Identifies system cron jobs with writable scripts, insecure paths,
and timing-based attack vectors.
"""

import subprocess
import os
import stat
import glob


CRON_DIRS = [
    "/etc/cron.d/",
    "/etc/cron.daily/",
    "/etc/cron.hourly/",
    "/etc/cron.weekly/",
    "/etc/cron.monthly/",
]

CRON_FILES = [
    "/etc/crontab",
    "/var/spool/cron/crontabs/root",
]


def _run(cmd, shell=True):
    try:
        result = subprocess.run(
            cmd, shell=shell, capture_output=True, text=True, timeout=15
        )
        return result.stdout.strip()
    except Exception:
        return ""


def _is_writable_by_others(path):
    """Return True if file/dir is writable by group or others."""
    try:
        s = os.stat(path)
        return bool(s.st_mode & (stat.S_IWGRP | stat.S_IWOTH))
    except Exception:
        return False


def _extract_scripts_from_crontab(filepath):
    """Parse a crontab file and extract script/command paths."""
    scripts = []
    try:
        with open(filepath, "r", errors="ignore") as f:
            for line in f:
                line = line.strip()
                if not line or line.startswith("#"):
                    continue
                # Crontab format: min hr dom mon dow [user] command
                parts = line.split()
                # Skip environment variable lines
                if "=" in parts[0]:
                    continue
                # The command starts at index 5 (system crontab) or 5 (user crontab)
                cmd_index = 5 if len(parts) > 5 else 5
                if len(parts) > cmd_index:
                    command = parts[cmd_index]
                    # Try to extract the actual script path
                    if command.startswith("/") and not command.startswith("/usr/bin/env"):
                        scripts.append((filepath, command, line))
                    elif len(parts) > cmd_index + 1:
                        next_part = parts[cmd_index + 1]
                        if next_part.startswith("/"):
                            scripts.append((filepath, next_part, line))
    except Exception:
        pass
    return scripts


def scan_cron_jobs(verbose=False):
    """
    Scan all system cron jobs for:
    - Writable script files executed by root
    - Writable parent directories (script replacement attack)
    - Scripts referencing non-existent files (hijackable paths)
    - Wildcard injection possibilities

    Returns:
        dict with 'findings' list.
    """
    findings = []
    all_cron_scripts = []

    # Collect all crontab files to inspect
    cron_sources = list(CRON_FILES)
    for d in CRON_DIRS:
        cron_sources.extend(glob.glob(os.path.join(d, "*")))

    if verbose:
        print(f"    Scanning {len(cron_sources)} cron source(s)")

    for source in cron_sources:
        if not os.path.isfile(source):
            continue
        scripts = _extract_scripts_from_crontab(source)
        all_cron_scripts.extend(scripts)

        # Check if the cron file itself is writable
        if _is_writable_by_others(source):
            findings.append({
                "title": f"Cron file is writable by non-root: {source}",
                "detail": f"The cron configuration file '{source}' can be modified by "
                          "non-privileged users. An attacker can inject malicious cron jobs.",
                "severity": "CRITICAL",
                "mitigation": f"Fix: `chmod 644 {source} && chown root:root {source}`"
            })

    # Check scripts referenced by cron
    for cron_file, script_path, raw_line in all_cron_scripts:
        if not os.path.exists(script_path):
            findings.append({
                "title": f"Cron references non-existent script: {script_path}",
                "detail": (
                    f"Cron job in '{cron_file}' references '{script_path}' which does not exist.\n"
                    f"  Full cron line: {raw_line}\n"
                    "An attacker who can create this file gains code execution as the cron user."
                ),
                "severity": "HIGH",
                "mitigation": "Remove the cron entry or create the script with correct permissions."
            })
            continue

        if _is_writable_by_others(script_path):
            findings.append({
                "title": f"Writable cron script: {script_path}",
                "detail": (
                    f"Script '{script_path}' is executed by cron but is writable by non-privileged users.\n"
                    f"  Referenced in: {cron_file}\n"
                    "An attacker can overwrite this script to execute arbitrary code as root."
                ),
                "severity": "CRITICAL",
                "mitigation": f"Fix: `chmod 700 {script_path} && chown root:root {script_path}`"
            })

        # Check parent directory writability (script replacement via directory write)
        parent = os.path.dirname(script_path)
        if parent and _is_writable_by_others(parent):
            findings.append({
                "title": f"Writable parent directory of cron script: {parent}",
                "detail": (
                    f"The directory '{parent}' is writable, allowing an attacker to "
                    f"replace '{script_path}' using directory write access."
                ),
                "severity": "HIGH",
                "mitigation": f"Fix: `chmod 755 {parent}`"
            })

        # Check for wildcard injection in cron command
        if "*" in raw_line and any(cmd in raw_line for cmd in ["tar", "chown", "chmod", "rsync"]):
            findings.append({
                "title": f"Wildcard injection risk in cron job",
                "detail": (
                    f"Cron job uses wildcard with a potentially injectable command:\n"
                    f"  {raw_line}\n"
                    f"  Source: {cron_file}\n"
                    "An attacker can create files with names like '--checkpoint-action=exec=sh shell.sh' "
                    "to inject commands into tar/rsync/chmod operations."
                ),
                "severity": "HIGH",
                "mitigation": "Avoid wildcards in privileged cron commands. Use absolute file lists instead."
            })

    # Check user-level crontabs
    user_crontab = _run("crontab -l 2>/dev/null")
    if user_crontab and "no crontab" not in user_crontab.lower():
        if verbose:
            print(f"    User crontab found with {len(user_crontab.splitlines())} entries")

    if not findings:
        findings.append({
            "title": "No cron job vulnerabilities detected",
            "detail": "Cron configurations and scripts appear correctly secured.",
            "severity": "INFO",
            "mitigation": "Re-audit after any cron configuration changes."
        })

    return {"findings": findings, "scripts_checked": len(all_cron_scripts)}
