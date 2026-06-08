"""
Module: Report Generator
Produces structured, color-coded terminal output and optional file reports
from all module findings.
"""

import json
import datetime
import os
import sys


# ANSI color codes (disabled automatically for file output)
COLORS = {
    "CRITICAL": "\033[1;31m",  # Bold Red
    "HIGH":     "\033[0;31m",  # Red
    "MEDIUM":   "\033[0;33m",  # Yellow
    "LOW":      "\033[0;36m",  # Cyan
    "INFO":     "\033[0;32m",  # Green
    "RESET":    "\033[0m",
    "BOLD":     "\033[1m",
    "DIM":      "\033[2m",
}

SEVERITY_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}
SEVERITY_SYMBOLS = {
    "CRITICAL": "[!!!]",
    "HIGH":     "[!!] ",
    "MEDIUM":   "[!]  ",
    "LOW":      "[~]  ",
    "INFO":     "[*]  ",
}


def _color(text, severity, use_color=True):
    if not use_color:
        return text
    c = COLORS.get(severity, "")
    reset = COLORS["RESET"]
    return f"{c}{text}{reset}"


def _supports_color():
    """Check if terminal supports ANSI color."""
    return sys.stdout.isatty() and os.environ.get("TERM") != "dumb"


def _count_by_severity(all_findings):
    counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "INFO": 0}
    for module_data in all_findings.values():
        for f in module_data.get("findings", []):
            sev = f.get("severity", "INFO")
            counts[sev] = counts.get(sev, 0) + 1
    return counts


def _format_finding(finding, use_color=True, indent="  "):
    sev = finding.get("severity", "INFO")
    symbol = SEVERITY_SYMBOLS.get(sev, "[?]  ")
    title = finding.get("title", "Untitled Finding")
    detail = finding.get("detail", "")
    mitigation = finding.get("mitigation", "")

    lines = []
    lines.append(_color(f"{symbol} {title}", sev, use_color))

    if detail:
        for dl in detail.strip().splitlines():
            lines.append(f"{indent}  {dl}")

    if mitigation and sev not in ("INFO",):
        miti_label = _color("Mitigation:", "INFO", use_color)
        lines.append(f"{indent}  {miti_label} {mitigation}")

    return "\n".join(lines)


def generate_report(all_findings, output_file=None, save_json=False):
    """
    Print a structured report to stdout and optionally save to file.

    Args:
        all_findings: dict of {module_name: {findings: [...], ...}}
        output_file: path to save plaintext report
        save_json: whether to save a JSON report alongside
    """
    use_color = _supports_color()
    timestamp = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    counts = _count_by_severity(all_findings)
    total = sum(counts.values())

    lines = []

    # ── Header ─────────────────────────────────────────────────────────────
    sep = "═" * 64
    lines.append(sep)
    lines.append("  Linux Privilege Escalation Detection Toolkit — Final Report")
    lines.append(f"  Generated: {timestamp}")
    lines.append(sep)
    lines.append("")

    # ── Summary ────────────────────────────────────────────────────────────
    lines.append("  FINDING SUMMARY")
    lines.append("  " + "─" * 40)
    for sev in ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]:
        count = counts.get(sev, 0)
        label = _color(f"  {sev:<10}", sev, use_color)
        lines.append(f"{label} : {count}")
    lines.append(f"  {'TOTAL':<10} : {total}")
    lines.append("")

    # ── Per-module findings ─────────────────────────────────────────────────
    for module_name, module_data in all_findings.items():
        module_findings = module_data.get("findings", [])
        if not module_findings:
            continue

        lines.append("  " + "─" * 64)
        lines.append(f"  MODULE: {module_name.upper()}")
        lines.append("  " + "─" * 64)

        # Sort findings by severity
        sorted_findings = sorted(
            module_findings,
            key=lambda f: SEVERITY_ORDER.get(f.get("severity", "INFO"), 99)
        )

        for finding in sorted_findings:
            lines.append("")
            lines.append(_format_finding(finding, use_color=use_color, indent="  "))

        lines.append("")

    # ── Footer ─────────────────────────────────────────────────────────────
    lines.append(sep)
    lines.append("  DISCLAIMER: This toolkit is for AUTHORIZED AUDITING only.")
    lines.append("  Unauthorized use against systems you do not own is illegal.")
    lines.append(sep)

    # Print to stdout
    report_text = "\n".join(lines)
    print(report_text)

    # Save plaintext report
    if output_file:
        # Strip ANSI codes for file output
        import re
        clean_text = re.sub(r"\033\[[0-9;]*m", "", report_text)
        with open(output_file, "w") as f:
            f.write(clean_text)
        print(f"\n[+] Report saved to: {output_file}")

    # Save JSON report
    if save_json:
        json_path = (output_file.rsplit(".", 1)[0] + ".json") if output_file else "report.json"
        json_data = {
            "generated": timestamp,
            "summary": counts,
            "total_findings": total,
            "modules": all_findings
        }
        with open(json_path, "w") as f:
            json.dump(json_data, f, indent=2, default=str)
        print(f"[+] JSON report saved to: {json_path}")

    return report_text
