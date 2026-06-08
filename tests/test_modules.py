"""
Tests for Linux Privilege Escalation Detection Toolkit
Run with: python3 -m pytest tests/ -v
"""

import sys
import os
import unittest
from unittest.mock import patch, MagicMock

# Add parent directory to path
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from modules.kernel_scanner import _parse_kernel_version, _version_in_range, KERNEL_CVE_DB
from modules.suid_scanner import GTFOBINS_SUID
from modules.sudo_scanner import GTFOBINS_SUDO, _extract_binary_name
from modules.report_generator import _count_by_severity, SEVERITY_ORDER


class TestKernelScanner(unittest.TestCase):

    def test_parse_kernel_version_standard(self):
        self.assertEqual(_parse_kernel_version("5.15.0-91-generic"), (5, 15, 0))

    def test_parse_kernel_version_short(self):
        self.assertEqual(_parse_kernel_version("4.4"), (4, 4, 0))

    def test_parse_kernel_version_complex(self):
        self.assertEqual(_parse_kernel_version("5.10.102-microsoft-standard-WSL2"), (5, 10, 102))

    def test_version_in_range_true(self):
        self.assertTrue(_version_in_range((5, 10, 0), (5, 8, 0), (5, 16, 11)))

    def test_version_in_range_false(self):
        self.assertFalse(_version_in_range((6, 0, 0), (5, 8, 0), (5, 16, 11)))

    def test_version_in_range_boundary(self):
        self.assertTrue(_version_in_range((5, 8, 0), (5, 8, 0), (5, 16, 11)))  # lower bound
        self.assertTrue(_version_in_range((5, 16, 11), (5, 8, 0), (5, 16, 11)))  # upper bound

    def test_dirty_cow_in_db(self):
        cves = [entry["cve"] for entry in KERNEL_CVE_DB]
        self.assertIn("CVE-2016-5195", cves)

    def test_dirty_pipe_in_db(self):
        cves = [entry["cve"] for entry in KERNEL_CVE_DB]
        self.assertIn("CVE-2022-0847", cves)

    def test_all_cve_entries_have_required_fields(self):
        required = {"cve", "name", "affected_range", "description", "severity", "mitigation"}
        for entry in KERNEL_CVE_DB:
            for field in required:
                self.assertIn(field, entry, f"CVE entry missing field '{field}': {entry}")

    @patch("modules.kernel_scanner.platform.release", return_value="5.10.100-generic")
    @patch("modules.kernel_scanner._run", return_value="")
    def test_scan_kernel_returns_findings(self, mock_run, mock_release):
        from modules.kernel_scanner import scan_kernel
        result = scan_kernel()
        self.assertIn("findings", result)
        self.assertIsInstance(result["findings"], list)
        self.assertGreater(len(result["findings"]), 0)

    @patch("modules.kernel_scanner.platform.release", return_value="3.10.0-old")
    @patch("modules.kernel_scanner._run", return_value="")
    def test_scan_kernel_eol_detection(self, mock_run, mock_release):
        from modules.kernel_scanner import scan_kernel
        result = scan_kernel()
        severities = [f["severity"] for f in result["findings"]]
        self.assertIn("CRITICAL", severities)


class TestSuidScanner(unittest.TestCase):

    def test_gtfobins_set_not_empty(self):
        self.assertGreater(len(GTFOBINS_SUID), 10)

    def test_common_binaries_in_gtfobins(self):
        for binary in ["find", "perl", "python", "vim", "bash"]:
            self.assertIn(binary, GTFOBINS_SUID)

    @patch("modules.suid_scanner._run")
    def test_scan_detects_exploitable_suid(self, mock_run):
        mock_run.side_effect = lambda cmd, **kwargs: (
            "/usr/bin/find\n/usr/bin/awk\n/bin/ping" if "4000" in cmd else ""
        )
        from modules.suid_scanner import scan_suid_sgid
        result = scan_suid_sgid()
        self.assertIn("findings", result)
        critical = [f for f in result["findings"] if f["severity"] == "CRITICAL"]
        self.assertGreater(len(critical), 0)

    @patch("modules.suid_scanner._run", return_value="")
    def test_scan_no_suid_binaries(self, mock_run):
        from modules.suid_scanner import scan_suid_sgid
        result = scan_suid_sgid()
        self.assertIn("findings", result)
        # Should have an INFO finding when nothing is found
        info = [f for f in result["findings"] if f["severity"] == "INFO"]
        self.assertGreater(len(info), 0)


class TestSudoScanner(unittest.TestCase):

    def test_extract_binary_name_simple(self):
        self.assertEqual(_extract_binary_name("/usr/bin/vim"), "vim")

    def test_extract_binary_name_with_args(self):
        self.assertEqual(_extract_binary_name("/bin/bash -i"), "bash")

    def test_extract_binary_name_empty(self):
        self.assertEqual(_extract_binary_name(""), "")

    def test_gtfobins_sudo_includes_common(self):
        for binary in ["vim", "python", "bash", "find", "tar"]:
            self.assertIn(binary, GTFOBINS_SUDO)

    @patch("modules.sudo_scanner._run")
    def test_nopasswd_all_detected(self, mock_run):
        mock_run.return_value = (
            "User testuser may run the following commands on host:\n"
            "    (ALL : ALL) NOPASSWD: ALL"
        )
        from modules.sudo_scanner import scan_sudo
        result = scan_sudo()
        critical = [f for f in result["findings"] if f["severity"] == "CRITICAL"]
        self.assertGreater(len(critical), 0)

    @patch("modules.sudo_scanner._run", return_value="")
    def test_no_sudo_access(self, mock_run):
        from modules.sudo_scanner import scan_sudo
        result = scan_sudo()
        self.assertIn("findings", result)
        self.assertTrue(any("No sudo privileges" in f["title"] for f in result["findings"]))


class TestReportGenerator(unittest.TestCase):

    def setUp(self):
        self.sample_findings = {
            "Module A": {
                "findings": [
                    {"title": "Critical issue", "severity": "CRITICAL",
                     "detail": "Test detail", "mitigation": "Fix it"},
                    {"title": "Info item", "severity": "INFO",
                     "detail": "Just info", "mitigation": "N/A"},
                ]
            },
            "Module B": {
                "findings": [
                    {"title": "High issue", "severity": "HIGH",
                     "detail": "Some detail", "mitigation": "Patch it"},
                ]
            }
        }

    def test_count_by_severity(self):
        counts = _count_by_severity(self.sample_findings)
        self.assertEqual(counts["CRITICAL"], 1)
        self.assertEqual(counts["HIGH"], 1)
        self.assertEqual(counts["INFO"], 1)

    def test_severity_order_critical_first(self):
        self.assertLess(SEVERITY_ORDER["CRITICAL"], SEVERITY_ORDER["HIGH"])
        self.assertLess(SEVERITY_ORDER["HIGH"], SEVERITY_ORDER["MEDIUM"])
        self.assertLess(SEVERITY_ORDER["MEDIUM"], SEVERITY_ORDER["LOW"])
        self.assertLess(SEVERITY_ORDER["LOW"], SEVERITY_ORDER["INFO"])

    def test_generate_report_returns_string(self):
        from modules.report_generator import generate_report
        result = generate_report(self.sample_findings)
        self.assertIsInstance(result, str)
        self.assertIn("CRITICAL", result)

    def test_generate_report_saves_file(self, tmp_path=None):
        import tempfile
        from modules.report_generator import generate_report
        with tempfile.NamedTemporaryFile(suffix=".txt", delete=False) as tmp:
            tmp_name = tmp.name
        try:
            generate_report(self.sample_findings, output_file=tmp_name)
            self.assertTrue(os.path.exists(tmp_name))
            with open(tmp_name) as f:
                content = f.read()
            self.assertIn("CRITICAL", content)
        finally:
            os.unlink(tmp_name)


if __name__ == "__main__":
    unittest.main(verbosity=2)
