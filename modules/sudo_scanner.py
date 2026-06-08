"""
Module: Sudo Misconfiguration Scanner
Detects dangerous sudo rules including NOPASSWD, ALL privileges,
and GTFOBins-exploitable sudo commands.
"""

import subprocess
import re
import os


# Binaries that are exploitable via sudo (GTFOBins sudo list)
GTFOBINS_SUDO = {
    "awk", "bash", "cat", "chmod", "chown", "cp", "curl", "dd",
    "env", "find", "ftp", "gdb", "git", "less", "lua", "make",
    "more", "nmap", "node", "perl", "php", "python", "python2",
    "python3", "ruby", "sed", "sh", "socat", "tail", "tee",
    "telnet", "vim", "vi", "wget", "zip", "tar", "strace",
    "tcpdump", "openssl", "nc", "netcat", "docker", "kubectl",
    "ansible", "mysql", "sqlite3", "zip", "unzip", "ed",
    "nano", "man", "pico", "mail", "systemctl", "journalctl",
    "rsync", "screen", "tmux", "xxd", "xargs"
}


def _run(cmd, shell=True):
    try:
        result = subprocess.run(
            cmd, shell=shell, capture_output=True, text=True, timeout=10
        )
        return result.stdout.strip()
    except Exception:
        return ""


def _extract_binary_name(cmd_path):
    """Extract the base binary name from a command string."""
    # Strip arguments and get the binary name
    binary = cmd_path.strip().split()[0] if cmd_path.strip() else ""
    return os.path.basename(binary)


def scan_sudo(verbose=False):
    """
    Analyze sudo privileges for the current user.
    Checks for:
    - NOPASSWD entries (no authentication required)
    - ALL=(ALL) ALL privileges (full root access)
    - GTFOBins-exploitable commands in sudo rules
    - Sudo rules that allow running as any user

    Returns:
        dict with 'findings' list.
    """
    findings = []

    sudo_output = _run("sudo -l 2>/dev/null")

    if not sudo_output or "not allowed" in sudo_output.lower() or "not found" in sudo_output.lower():
        findings.append({
            "title": "No sudo privileges detected for current user",
            "detail": "The current user has no sudo privileges or sudo is unavailable.",
            "severity": "INFO",
            "mitigation": "N/A"
        })
        return {"findings": findings, "sudo_output": sudo_output}

    if verbose:
        print(f"    sudo -l output captured ({len(sudo_output.splitlines())} lines)")

    # --- Full sudo access ---
    if re.search(r"\(ALL\s*:\s*ALL\)\s+ALL", sudo_output) or re.search(r"\(ALL\)\s+ALL", sudo_output):
        findings.append({
            "title": "User has full sudo access (ALL commands)",
            "detail": (
                "The current user can run ALL commands as root via sudo. "
                "This is equivalent to having a root account."
            ),
            "severity": "HIGH",
            "mitigation": "Restrict sudo access to only required commands. Edit /etc/sudoers with `visudo`."
        })

    # --- NOPASSWD rules ---
    nopasswd_lines = [l for l in sudo_output.splitlines() if "NOPASSWD" in l]
    for line in nopasswd_lines:
        line = line.strip()
        # Extract commands from the rule
        cmd_section = line.split("NOPASSWD:", 1)[-1].strip() if "NOPASSWD:" in line else ""

        if cmd_section == "ALL":
            findings.append({
                "title": "NOPASSWD ALL — root without any password",
                "detail": (
                    f"Rule: {line}\n"
                    "This user can gain root access without any password. "
                    "Extremely dangerous — trivially exploitable."
                ),
                "severity": "CRITICAL",
                "mitigation": "Remove NOPASSWD:ALL from sudoers. Require password authentication for all sudo use."
            })
        else:
            # Check individual commands
            commands = [c.strip() for c in cmd_section.split(",")]
            for cmd in commands:
                binary = _extract_binary_name(cmd)
                if binary in GTFOBINS_SUDO:
                    findings.append({
                        "title": f"NOPASSWD sudo for GTFOBins binary: {binary}",
                        "detail": (
                            f"Rule: {line}\n"
                            f"User can run '{binary}' as root without a password. "
                            f"This binary is listed in GTFOBins and can be abused to spawn a root shell.\n"
                            f"  GTFOBins reference: https://gtfobins.github.io/gtfobins/{binary}/#sudo"
                        ),
                        "severity": "CRITICAL",
                        "mitigation": (
                            f"Remove '{binary}' from NOPASSWD sudo rules. "
                            "If needed, restrict to specific arguments. Prefer alternatives that don't allow shell escape."
                        )
                    })
                else:
                    findings.append({
                        "title": f"NOPASSWD sudo for: {binary}",
                        "detail": (
                            f"Rule: {line}\n"
                            f"User can run '{binary}' without password. Review for privilege escalation risk."
                        ),
                        "severity": "MEDIUM",
                        "mitigation": f"Evaluate whether NOPASSWD is necessary for '{binary}'. Consider requiring password."
                    })

    # --- Rules without NOPASSWD but with GTFOBins commands ---
    for line in sudo_output.splitlines():
        if "NOPASSWD" in line or line.strip().startswith("User") or line.strip().startswith("Matching"):
            continue
        # Look for sudo rules with GTFOBins binaries
        for binary in GTFOBINS_SUDO:
            pattern = rf"(?:^|[\s,/]){re.escape(binary)}(?:\s|$|,)"
            if re.search(pattern, line):
                findings.append({
                    "title": f"Sudo access to GTFOBins binary (with password): {binary}",
                    "detail": (
                        f"Rule: {line.strip()}\n"
                        f"Sudo access to '{binary}' (password required). "
                        "If the attacker has the password, this can be used for privilege escalation.\n"
                        f"  GTFOBins: https://gtfobins.github.io/gtfobins/{binary}/#sudo"
                    ),
                    "severity": "MEDIUM",
                    "mitigation": f"Replace '{binary}' in sudo rules with safer, more restricted alternatives."
                })
                break  # Avoid duplicate findings per line

    # --- Include raw sudo -l for report context ---
    findings.insert(0, {
        "title": "Sudo privileges enumerated",
        "detail": f"Full output of `sudo -l`:\n{sudo_output}",
        "severity": "INFO",
        "mitigation": "Review all entries for least-privilege violations."
    })

    return {"findings": findings, "sudo_output": sudo_output}
