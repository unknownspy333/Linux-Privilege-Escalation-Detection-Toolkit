#!/usr/bin/env python3
"""
Linux Privilege Escalation Detection Toolkit
=============================================
Educational toolkit for scanning Linux systems for privilege escalation
misconfiguration. Detection only — no exploitation is performed.

Usage:
    python3 main.py [--output report.txt] [--json] [--verbose]
"""

import argparse
import sys
import os
import datetime

from modules.system_info import collect_system_info
from modules.suid_scanner import scan_suid_sgid
from modules.permission_scanner import scan_weak_permissions
from modules.service_scanner import scan_services
from modules.cron_scanner import scan_cron_jobs
from modules.kernel_scanner import scan_kernel
from modules.sudo_scanner import scan_sudo
from modules.report_generator import generate_report


BANNER = r"""
╔══════════════════════════════════════════════════════════════╗
║       Linux Privilege Escalation Detection Toolkit           ║
║       For Educational & Authorized Auditing Use Only         ║
╚══════════════════════════════════════════════════════════════╝
"""


def parse_args():
    parser = argparse.ArgumentParser(
        description="Linux Privilege Escalation Detection Toolkit"
    )
    parser.add_argument(
        "--output", "-o",
        default=None,
        help="Save report to a text file (e.g., report.txt)"
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Also save findings as JSON"
    )
    parser.add_argument(
        "--verbose", "-v",
        action="store_true",
        help="Show detailed output during scanning"
    )
    return parser.parse_args()


def check_permissions():
    """Warn if not running as root (some checks may be limited)."""
    if os.geteuid() != 0:
        print("[!] WARNING: Not running as root. Some checks may return incomplete results.")
        print("[!] For full coverage, consider running with: sudo python3 main.py\n")


def run_all_modules(verbose=False):
    """Execute all scanning modules and collect findings."""
    all_findings = {}

    modules = [
        ("System Information",        collect_system_info),
        ("SUID/SGID Binaries",        scan_suid_sgid),
        ("Weak File Permissions",     scan_weak_permissions),
        ("Misconfigured Services",    scan_services),
        ("Cron Job Vulnerabilities",  scan_cron_jobs),
        ("Kernel CVE Exposure",       scan_kernel),
        ("Sudo Misconfigurations",    scan_sudo),
    ]

    for name, func in modules:
        print(f"[*] Running: {name} ...")
        try:
            result = func(verbose=verbose)
            all_findings[name] = result
            count = len(result.get("findings", []))
            print(f"    └─ {count} finding(s) recorded.")
        except Exception as e:
            print(f"    └─ ERROR in {name}: {e}")
            all_findings[name] = {"error": str(e), "findings": []}

    return all_findings


def main():
    print(BANNER)
    args = parse_args()
    check_permissions()

    print(f"[+] Scan started: {datetime.datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n")

    findings = run_all_modules(verbose=args.verbose)

    print("\n[+] Scan complete. Generating report...\n")
    generate_report(
        findings,
        output_file=args.output,
        save_json=args.json
    )


if __name__ == "__main__":
    main()
