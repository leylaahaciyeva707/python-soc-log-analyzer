"""Unit tests for the SSH authentication log analyzer."""

import csv
import io
import json
import tempfile
import unittest
from collections import Counter
from pathlib import Path
from unittest.mock import patch

from log_analyzer import (
    analyze_logs,
    build_csv_report,
    build_json_report,
    build_report,
    extract_failed_login_ips,
    main,
)


class TestLogAnalyzer(unittest.TestCase):
    def test_counts_failed_logins_by_ip(self):
        lines = [
            "Failed password for admin from 192.168.1.10 port 22",
            "Failed password for root from 192.168.1.10 port 22",
            "Failed password for user from 192.168.1.11 port 22",
        ]
        self.assertEqual(
            extract_failed_login_ips(lines),
            Counter({"192.168.1.10": 2, "192.168.1.11": 1}),
        )

    def test_ignores_successful_logins_and_unrelated_lines(self):
        lines = [
            "Accepted password for admin from 192.168.1.10 port 22",
            "Connection closed by 192.168.1.10 port 22",
            "Failed password for root from 192.168.1.10 port 22",
        ]
        self.assertEqual(
            extract_failed_login_ips(lines), Counter({"192.168.1.10": 1})
        )

    def test_ignores_invalid_source_addresses(self):
        lines = [
            "Failed password for root from 999.999.999.999 port 22",
            "Failed password for root from not-an-ip port 22",
        ]
        self.assertEqual(extract_failed_login_ips(lines), Counter())

    def test_supports_ipv6_sources(self):
        lines = [
            "Failed password for root from 2001:db8::1 port 22",
            "Failed password for admin from 2001:db8::1 port 22",
        ]
        self.assertEqual(
            extract_failed_login_ips(lines), Counter({"2001:db8::1": 2})
        )

    def test_normalizes_equivalent_ip_addresses(self):
        lines = [
            "Failed password for root from 2001:0db8:0:0:0:0:0:1 port 22",
            "Failed password for root from 2001:db8::1 port 22",
        ]
        self.assertEqual(
            extract_failed_login_ips(lines), Counter({"2001:db8::1": 2})
        )

    def test_handles_invalid_user_format(self):
        lines = ["Failed password for invalid user guest from 203.0.113.8 port 22"]
        self.assertEqual(
            extract_failed_login_ips(lines), Counter({"203.0.113.8": 1})
        )

    def test_reads_log_file(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "sample.log"
            path.write_text(
                "Failed password for root from 192.0.2.10 port 22\n",
                encoding="utf-8",
            )
            self.assertEqual(
                analyze_logs(path), Counter({"192.0.2.10": 1})
            )

    def test_missing_file_raises_file_not_found(self):
        with self.assertRaises(FileNotFoundError):
            analyze_logs("does-not-exist-auth.log")

    def test_report_marks_threshold(self):
        report = build_report(Counter({"192.0.2.10": 5, "192.0.2.11": 2}))
        self.assertIn("192.0.2.10", report)
        self.assertIn("[ALERT: threshold reached]", report)
        self.assertIn("Sources at or above threshold: 1", report)

    def test_empty_report_is_informative(self):
        report = build_report(Counter())
        self.assertIn("No matching failed-login events found.", report)
        self.assertIn("Sources at or above threshold: 0", report)

    def test_report_rejects_invalid_options(self):
        with self.assertRaises(ValueError):
            build_report(Counter(), threshold=0)
        with self.assertRaises(ValueError):
            build_report(Counter(), top=0)

    def test_json_report_has_summary_and_source_alerts(self):
        report = build_json_report(Counter({"192.0.2.10": 5, "192.0.2.11": 2}))
        self.assertEqual(report["total_failed_attempts"], 7)
        self.assertEqual(report["alert_sources"], 1)
        self.assertTrue(report["sources"][0]["alert"])
        self.assertFalse(report["sources"][1]["alert"])

    def test_csv_report_is_valid_and_machine_readable(self):
        csv_text = build_csv_report(Counter({"192.0.2.10": 5, "192.0.2.11": 2}))
        rows = list(csv.DictReader(io.StringIO(csv_text)))
        self.assertEqual(rows[0]["source_ip"], "192.0.2.10")
        self.assertEqual(rows[0]["failed_attempts"], "5")
        self.assertEqual(rows[0]["alert"], "true")
        self.assertEqual(rows[1]["alert"], "false")

    def test_cli_exports_json_and_csv(self):
        with tempfile.TemporaryDirectory() as directory:
            log_path = Path(directory) / "auth.log"
            json_path = Path(directory) / "report.json"
            csv_path = Path(directory) / "report.csv"
            log_path.write_text(
                "Failed password for root from 192.0.2.10 port 22\n" * 5,
                encoding="utf-8",
            )
            with patch("builtins.print"):
                result = main([
                    "--file", str(log_path),
                    "--json", str(json_path),
                    "--csv", str(csv_path),
                ])
            self.assertEqual(result, 0)
            report = json.loads(json_path.read_text(encoding="utf-8"))
            self.assertEqual(report["total_failed_attempts"], 5)
            self.assertEqual(report["alert_sources"], 1)
            self.assertTrue(report["sources"][0]["alert"])
            self.assertIn("192.0.2.10", csv_path.read_text(encoding="utf-8"))

    def test_cli_fail_on_alert_returns_one(self):
        with tempfile.TemporaryDirectory() as directory:
            log_path = Path(directory) / "auth.log"
            log_path.write_text(
                "Failed password for root from 192.0.2.10 port 22\n" * 5,
                encoding="utf-8",
            )
            with patch("builtins.print"):
                result = main(["--file", str(log_path), "--fail-on-alert"])
            self.assertEqual(result, 1)

    def test_cli_fail_on_alert_returns_zero_without_alert(self):
        with tempfile.TemporaryDirectory() as directory:
            log_path = Path(directory) / "auth.log"
            log_path.write_text(
                "Failed password for root from 192.0.2.10 port 22\n",
                encoding="utf-8",
            )
            with patch("builtins.print"):
                result = main(["--file", str(log_path), "--fail-on-alert"])
            self.assertEqual(result, 0)

    def test_cli_rejects_zero_threshold(self):
        with self.assertRaises(SystemExit) as error:
            main(["--threshold", "0"])
        self.assertEqual(error.exception.code, 2)

    def test_cli_rejects_zero_top(self):
        with self.assertRaises(SystemExit) as error:
            main(["--top", "0"])
        self.assertEqual(error.exception.code, 2)


if __name__ == "__main__":
    unittest.main()
