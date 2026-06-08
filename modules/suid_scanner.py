"""
Module: SUID/SGID Binary Scanner
Finds binaries with SUID/SGID bits set and cross-references GTFOBins-known exploitable binaries.
"""

import subprocess
import os


# GTFOBins-sourced list of commonly exploitable SUID binaries
# Reference: https://gtfobins.github.io/
GTFOBINS_SUID = {
    "awk", "bash", "cat", "chmod", "chown", "cp", "curl", "dash",
    "dd", "env", "find", "ftp", "gdb", "git", "less", "lua",
    "make", "more", "nmap", "node", "perl", "php", "python", "python2",
    "python3", "ruby", "run-parts", "sed", "sh", "socat", "tail",
    "tee", "telnet", "vim", "vi", "wget", "zip", "unzip", "tar",
    "strace", "time", "timeout", "watch", "xargs", "xxd"
}


def _run(cmd, shell=True):
    try:
        result = subprocess.run(
            cmd, shell=shell, capture_output=True, text=True, timeout=30
        )
        return result.stdout.strip()
    except Exception:
        return ""


def scan_suid_sgid(verbose=False):
    """
    Scan filesystem for SUID and SGID binaries.
    Flags any binary found in the GTFOBins known-exploitable list.

    Returns:
        dict with 'findings' list.
    """
    findings = []

    # Search for SUID binaries
    suid_output = _run("find / -perm -4000 -type f 2>/dev/null")
    sgid_output = _run("find / -perm -2000 -type f 2>/dev/null")

    suid_binaries = [line.strip() for line in suid_output.splitlines() if line.strip()]
    sgid_binaries = [line.strip() for line in sgid_output.splitlines() if line.strip()]

    if verbose:
        print(f"    Found {len(suid_binaries)} SUID binaries")
        print(f"    Found {len(sgid_binaries)} SGID binaries")

    # Check SUID binaries against GTFOBins
    exploitable_suid = []
    for path in suid_binaries:
        name = os.path.basename(path)
        if name in GTFOBINS_SUID:
            exploitable_suid.append(path)
            findings.append({
                "title": f"Exploitable SUID binary: {name}",
                "detail": (
                    f"Binary '{path}' has the SUID bit set and is listed in GTFOBins. "
                    f"An attacker can use it to escalate privileges.\n"
                    f"  GTFOBins reference: https://gtfobins.github.io/gtfobins/{name}/#suid"
                ),
                "severity": "CRITICAL",
                "mitigation": (
                    f"Remove SUID bit if not required: `chmod u-s {path}`\n"
                    f"  Or restrict execution to authorized users only."
                )
            })

    # Check SGID binaries against GTFOBins
    for path in sgid_binaries:
        name = os.path.basename(path)
        if name in GTFOBINS_SUID:
            findings.append({
                "title": f"Exploitable SGID binary: {name}",
                "detail": (
                    f"Binary '{path}' has the SGID bit set and is listed in GTFOBins. "
                    f"May allow group privilege escalation."
                ),
                "severity": "HIGH",
                "mitigation": f"Remove SGID bit if not required: `chmod g-s {path}`"
            })

    # Report all SUID binaries (non-exploitable, for awareness)
    non_exploitable = [p for p in suid_binaries if os.path.basename(p) not in GTFOBINS_SUID]
    if non_exploitable:
        findings.append({
            "title": f"{len(non_exploitable)} non-GTFOBins SUID binaries found",
            "detail": "The following SUID binaries were not in the GTFOBins list, "
                      "but should still be reviewed:\n  " + "\n  ".join(non_exploitable[:20]),
            "severity": "LOW",
            "mitigation": "Audit each binary to confirm SUID is required for its function."
        })

    if not findings:
        findings.append({
            "title": "No exploitable SUID/SGID binaries found",
            "detail": "No GTFOBins-listed binaries with SUID/SGID bits were detected.",
            "severity": "INFO",
            "mitigation": "Continue periodic audits."
        })

    return {
        "suid_binaries": suid_binaries,
        "sgid_binaries": sgid_binaries,
        "exploitable_suid": exploitable_suid,
        "findings": findings
    }
