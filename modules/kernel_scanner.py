"""
Module: Kernel CVE Exposure Scanner
Detects outdated/vulnerable kernel versions by matching against known CVEs.
No exploit code is executed — detection and advisory only.
"""

import subprocess
import platform
import re


# Known CVE database (kernel version → CVE, description, severity)
# This is a curated educational list of high-impact kernel privilege escalation CVEs.
KERNEL_CVE_DB = [
    {
        "cve": "CVE-2022-0847",
        "name": "Dirty Pipe",
        "affected_range": ((5, 8, 0), (5, 16, 11)),
        "description": "Allows unprivileged users to overwrite read-only files via pipe splice. "
                       "CVSS: 7.8 (HIGH). Trivially exploitable for local root.",
        "severity": "CRITICAL",
        "mitigation": "Upgrade kernel to 5.16.11+, 5.15.25+, or 5.10.102+."
    },
    {
        "cve": "CVE-2021-4034",
        "name": "PwnKit (pkexec)",
        "affected_range": ((0, 0, 0), (5, 16, 1)),
        "description": "Memory corruption in polkit pkexec allows any local user to gain root. "
                       "CVSS: 7.8 (HIGH). Affects all major Linux distributions.",
        "severity": "CRITICAL",
        "mitigation": "Patch polkit: `apt upgrade policykit-1` or equivalent. "
                      "Temporary: `chmod 0755 /usr/bin/pkexec`"
    },
    {
        "cve": "CVE-2021-3493",
        "name": "Ubuntu OverlayFS",
        "affected_range": ((5, 4, 0), (5, 11, 0)),
        "description": "OverlayFS privilege escalation specific to Ubuntu kernels. "
                       "CVSS: 7.8 (HIGH).",
        "severity": "HIGH",
        "mitigation": "Apply Ubuntu kernel security update. See USN-4946-1."
    },
    {
        "cve": "CVE-2019-13272",
        "name": "PTRACE_TRACEME",
        "affected_range": ((4, 0, 0), (5, 1, 17)),
        "description": "ptrace_link in kernel/ptrace.c mishandles the case of a process "
                       "creating a child then calling execve. CVSS: 7.8 (HIGH).",
        "severity": "HIGH",
        "mitigation": "Upgrade kernel to 5.1.17+ or apply vendor patch."
    },
    {
        "cve": "CVE-2018-18955",
        "name": "Nested User Namespaces",
        "affected_range": ((4, 15, 0), (4, 18, 19)),
        "description": "Subuid/subgid mapping in user namespaces allows privilege escalation. "
                       "CVSS: 7.0 (HIGH).",
        "severity": "HIGH",
        "mitigation": "Upgrade kernel to 4.18.19+ or 4.14.82+."
    },
    {
        "cve": "CVE-2017-0358",
        "name": "NTFS-3G Privilege Escalation",
        "affected_range": ((2, 6, 0), (4, 9, 8)),
        "description": "ntfs-3g FUSE allows privilege escalation via environment variables.",
        "severity": "MEDIUM",
        "mitigation": "Upgrade ntfs-3g to 2017.3.23+."
    },
    {
        "cve": "CVE-2016-5195",
        "name": "Dirty COW",
        "affected_range": ((2, 6, 22), (4, 8, 3)),
        "description": "Race condition in copy-on-write implementation allows local privilege escalation. "
                       "CVSS: 7.8 (HIGH). Widely exploited.",
        "severity": "CRITICAL",
        "mitigation": "Upgrade kernel to 4.8.3+. Patch has been backported to many LTS kernels."
    },
    {
        "cve": "CVE-2021-22555",
        "name": "Netfilter heap out-of-bounds write",
        "affected_range": ((2, 6, 19), (5, 12, 0)),
        "description": "A heap out-of-bounds write in net/netfilter/x_tables.c allows "
                       "local privilege escalation. CVSS: 7.8 (HIGH).",
        "severity": "HIGH",
        "mitigation": "Upgrade kernel to 5.12+ or apply vendor security patch."
    },
]


def _run(cmd, shell=True):
    try:
        result = subprocess.run(
            cmd, shell=shell, capture_output=True, text=True, timeout=10
        )
        return result.stdout.strip()
    except Exception:
        return ""


def _parse_kernel_version(version_str):
    """Extract (major, minor, patch) tuple from kernel version string."""
    match = re.search(r"(\d+)\.(\d+)\.(\d+)", version_str)
    if match:
        return tuple(int(x) for x in match.groups())
    match = re.search(r"(\d+)\.(\d+)", version_str)
    if match:
        return (int(match.group(1)), int(match.group(2)), 0)
    return (0, 0, 0)


def _version_in_range(version, low, high):
    """Return True if low <= version <= high."""
    return low <= version <= high


def scan_kernel(verbose=False):
    """
    Detect kernel version and match against known CVEs.
    Flags end-of-life kernels and suggests patching.

    Returns:
        dict with 'findings' list.
    """
    findings = []

    kernel_version_str = platform.release()
    kernel_tuple = _parse_kernel_version(kernel_version_str)
    uname_full = _run("uname -a")
    os_release = _run("cat /etc/os-release 2>/dev/null | grep -E 'NAME|VERSION'")

    if verbose:
        print(f"    Kernel: {kernel_version_str} → parsed as {kernel_tuple}")
        print(f"    Full uname: {uname_full}")

    # --- Check against CVE database ---
    matched_cves = []
    for cve_entry in KERNEL_CVE_DB:
        low = cve_entry["affected_range"][0]
        high = cve_entry["affected_range"][1]
        if _version_in_range(kernel_tuple, low, high):
            matched_cves.append(cve_entry)
            findings.append({
                "title": f"Kernel may be vulnerable: {cve_entry['cve']} ({cve_entry['name']})",
                "detail": (
                    f"Kernel version {kernel_version_str} falls within the affected range "
                    f"for {cve_entry['cve']}.\n"
                    f"  Description: {cve_entry['description']}"
                ),
                "severity": cve_entry["severity"],
                "mitigation": cve_entry["mitigation"]
            })

    # --- Check for EOL kernel (< 4.x) ---
    if kernel_tuple[0] < 4:
        findings.append({
            "title": "End-of-life kernel detected",
            "detail": (
                f"Kernel {kernel_version_str} is no longer supported and receives no security patches. "
                "Numerous unpatched CVEs exist for kernels below 4.x."
            ),
            "severity": "CRITICAL",
            "mitigation": "Upgrade to a supported LTS kernel immediately (5.15 LTS or 6.1 LTS recommended)."
        })
    elif kernel_tuple[0] == 4:
        findings.append({
            "title": "Aging kernel branch (4.x)",
            "detail": (
                f"Kernel {kernel_version_str} is in the 4.x branch. "
                "Many 4.x kernels are at end-of-life. Verify your specific version still receives patches."
            ),
            "severity": "MEDIUM",
            "mitigation": "Evaluate upgrading to kernel 5.15 LTS or 6.1 LTS."
        })

    # --- Report kernel info regardless ---
    findings.insert(0, {
        "title": "Kernel version identified",
        "detail": (
            f"Kernel: {kernel_version_str}\n"
            f"  Full uname: {uname_full}\n"
            f"  OS: {os_release}\n"
            f"  Matched {len(matched_cves)} CVE(s) in database."
        ),
        "severity": "INFO",
        "mitigation": "Keep kernel updated: `apt update && apt upgrade` (Debian/Ubuntu) "
                      "or `dnf update kernel` (RHEL/Fedora)."
    })

    return {
        "findings": findings,
        "kernel_version": kernel_version_str,
        "kernel_tuple": kernel_tuple,
        "matched_cves": [c["cve"] for c in matched_cves]
    }
