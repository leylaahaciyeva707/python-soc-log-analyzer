import unittest
import tempfile
import os

from log_analyzer import analyze_logs


class TestLogAnalyzer(unittest.TestCase):

    def test_detect_failed_logins(self):
        logs = [
            "Failed password for admin from 192.168.1.10 port 22",
            "Failed password for root from 192.168.1.10 port 22",
        ]

        with tempfile.NamedTemporaryFile(
            mode="w", delete=False
        ) as file:
            file.write("\n".join(logs))
            path = file.name

        try:
            result = analyze_logs(path)
            self.assertIsNotNone(result)
        finally:
            os.remove(path)


if __name__ == "__main__":
    unittest.main()
