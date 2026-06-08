# Linux Privilege Escalation Detection Toolkit

> **Educational & Authorized Auditing Use Only**  
> This toolkit performs **detection only** — no exploitation is executed.

---

## Project Overview

An automated toolkit that scans a Linux system for privilege escalation misconfigurations.
Built as a practical cybersecurity project covering red-team enumeration and blue-team auditing techniques.

---

## Project Structure

```
linux-privesc-toolkit/
├── main.py                      # Main entry point (Python)
├── scan.sh                      # Lightweight Bash scanner
├── requirements.txt
├── modules/
│   ├── __init__.py
│   ├── system_info.py           # OS, user, group, PATH analysis
│   ├── suid_scanner.py          # SUID/SGID binary detection (GTFOBins)
│   ├── permission_scanner.py    # World-writable files & /etc configs
│   ├── service_scanner.py       # Systemd service misconfigurations
│   ├── cron_scanner.py          # Cron job vulnerability analysis
│   ├── kernel_scanner.py        # Kernel CVE matching
│   ├── sudo_scanner.py          # Sudo misconfiguration detection
│   └── report_generator.py     # Terminal + file report output
├── tests/
│   └── test_modules.py          # Unit tests (pytest)
├── reports/                     # Output directory for generated reports
└── docs/                        # Documentation and flowcharts
```

---

## Scanning Modules

| Module | What It Detects |
|--------|----------------|
| **System Info** | User, groups, kernel, PATH weaknesses |
| **SUID Scanner** | SUID/SGID binaries cross-referenced with GTFOBins |
| **Permission Scanner** | World-writable files, /etc/shadow, /etc/passwd |
| **Service Scanner** | Root services with writable binaries/directories |
| **Cron Scanner** | Writable cron scripts, wildcard injection, missing files |
| **Kernel Scanner** | CVE matching (Dirty COW, Dirty Pipe, PwnKit, etc.) |
| **Sudo Scanner** | NOPASSWD rules, GTFOBins-exploitable sudo commands |

---

## Installation

```bash
# Clone the repository
git clone https://github.com/YOUR_USERNAME/linux-privesc-toolkit.git
cd linux-privesc-toolkit

# (Optional) Install test dependencies
pip3 install -r requirements.txt

# Make bash script executable
chmod +x scan.sh
```

---

## Usage

### Python Toolkit (Full Analysis + Report)

```bash
# Basic scan (output to terminal)
python3 main.py

# Save report to text file
python3 main.py --output reports/scan_report.txt

# Save report as JSON too
python3 main.py --output reports/scan_report.txt --json

# Verbose mode (show details during scan)
python3 main.py --verbose

# Full options
python3 main.py --output report.txt --json --verbose

# For complete coverage (some checks require root)
sudo python3 main.py --output reports/full_report.txt --json
```

### Bash Script (Quick Enumeration)

```bash
# Basic scan
./scan.sh

# Full scan (includes service file checks)
./scan.sh --full

# Save output
./scan.sh --full | tee reports/bash_scan.txt
```

### Run Unit Tests

```bash
python3 -m pytest tests/ -v
```

---

## Example Output

```
══ FINDING SUMMARY ══
  CRITICAL   : 3
  HIGH       : 5
  MEDIUM     : 2
  LOW        : 1
  INFO       : 7
  TOTAL      : 18

══ MODULE: SUID/SGID BINARIES ══

  [!!!] Exploitable SUID binary: find
        Binary '/usr/bin/find' has the SUID bit set and is listed in GTFOBins.
        Mitigation: chmod u-s /usr/bin/find

  [!!!] Exploitable SUID binary: vim
        Binary '/usr/bin/vim' has the SUID bit set and is listed in GTFOBins.
        Mitigation: chmod u-s /usr/bin/vim
```

---

## Severity Scale

| Level | Symbol | Meaning |
|-------|--------|---------|
| CRITICAL | `[!!!]` | Direct privilege escalation path |
| HIGH | `[!!]` | Significant misconfiguration |
| MEDIUM | `[!]` | Risk present, harder to exploit |
| LOW | `[~]` | Minor issue, awareness item |
| INFO | `[*]` | Informational, no immediate risk |

---

## CVEs Covered (Kernel Module)

- CVE-2022-0847 — Dirty Pipe
- CVE-2021-4034 — PwnKit
- CVE-2021-3493 — Ubuntu OverlayFS
- CVE-2021-22555 — Netfilter heap OOB
- CVE-2019-13272 — PTRACE_TRACEME
- CVE-2018-18955 — Nested User Namespaces
- CVE-2016-5195 — Dirty COW

---

## Mitigation Philosophy (Blue Team)

Each finding includes a specific mitigation step. General hardening principles:

1. **Least Privilege** — Remove unnecessary SUID bits, sudo access, group memberships
2. **Permission Hardening** — `/etc/shadow` (640), `/etc/passwd` (644), `/etc/sudoers` (440)
3. **Cron Security** — Cron scripts owned by root, no world-writable directories
4. **Kernel Patching** — Keep kernel updated; use LTS releases (5.15 or 6.1 recommended)
5. **Service Isolation** — Run services as non-root; use `User=` in systemd units

---

## Disclaimer

This toolkit is intended for:
- Authorized penetration testing on systems you own or have written permission to test
- Security education and laboratory environments
- Blue-team auditing and hardening

**Unauthorized use against systems you do not own is illegal and unethical.**

---

## Tools & Technologies

- Python 3.x (standard library only for core functionality)
- Bash 4+
- Linux utilities: `find`, `stat`, `getcap`, `sudo`, `systemctl`, `uname`

---

## License

MIT License — See LICENSE file for details.
