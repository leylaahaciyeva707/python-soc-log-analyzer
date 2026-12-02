"""Analyze SSH authentication logs for repeated failed login attempts."""

from __future__ import annotations

import argparse
import csv
import ipaddress
import json
import re
import sys
from collections import Counter
from io import StringIO
from pathlib import Path
from typing import Iterable

FAILED_LOGIN_PATTERN = re.compile(
    r"Failed password for (?:invalid user )?.+? from (?P<ip>\\S+)",
    re.IGNORECASE,
)
DEFAULT_THRESHOLD = 5
DEFAULT_LOG_FILE = Path(__file__).with_name("auth.log")


def extract_failed_login_ips(lines: Iterable[str]) -> Counter[str]:
    """Return failed-login counts grouped by normalized, valid source IP."""
    attempts: Counter[str] = Counter()

    for line in lines:
        match = FAILED_LOGIN_PATTERN.search(line)
        if not match:
            continue

        candidate = match.group("ip").rstrip(",:")
        try:
            address = ipaddress.ip_address(candidate)
        except ValueError:
            continue

        attempts[str(address)] += 1

    return attempts


def analyze_logs(file_path: str | Path) -> Counter[str]:
    """Read a log file and return failed-login counts by source IP.

    Raises:
        FileNotFoundError: If the requested log file does not exist.
        OSError: If the file cannot be read.
    """
    path = Path(file_path)
    with path.open("r", encoding="utf-8", errors="replace") as log_file:
        return extract_failed_login_ips(log_file)


def _validate_report_options(threshold: int, top: int) -> None:
    if threshold < 1:
        raise ValueError("threshold must be at least 1")
    if top < 1:
        raise ValueError("top must be at least 1")


def build_report(
    attempts: Counter[str], threshold: int = DEFAULT_THRESHOLD, top: int = 10
) -> str:
    """Create a readable triage summary; alerts are not proof of compromise."""
    _validate_report_options(threshold, top)
    alert_count = sum(count >= threshold for count in attempts.values())
    lines = [
        "SOC LOG ANALYZER",
        "=" * 40,
        f"Unique source IPs: {len(attempts)}",
        f"Failed login events: {sum(attempts.values())}",
        f"Alert threshold: {threshold}",
        "",
        "Failed login attempts by source:",
    ]

    if not attempts:
        lines.append("No matching failed-login events found.")
    else:
        for ip, count in attempts.most_common(top):
            status = "  [ALERT: threshold reached]" if count >= threshold else ""
            lines.append(f"{ip:<39} {count:>5}{status}")

    lines.extend(
        [
            "",
            f"Sources at or above threshold: {alert_count}",
            "Note: Alerts are triage indicators and require analyst investigation.",
        ]
    )
    return "\n".join(lines)


def build_csv_report(attempts: Counter[str], threshold: int = DEFAULT_THRESHOLD) -> str:
    """Serialize per-source counts as CSV for spreadsheet or SIEM workflows."""
    if threshold < 1:
        raise ValueError("threshold must be at least 1")

    output = StringIO(newline="")
    writer = csv.writer(output)
    writer.writerow(("source_ip", "failed_attempts", "alert"))
    for ip, count in attempts.most_common():
        writer.writerow((ip, count, str(count >= threshold).lower()))
    return output.getvalue()


def build_json_report(attempts: Counter[str], threshold: int = DEFAULT_THRESHOLD) -> dict:
    """Build a machine-readable report with explicit triage alert fields."""
    if threshold < 1:
        raise ValueError("threshold must be at least 1")

    sources = [
        {
            "ip": ip,
            "failed_attempts": count,
            "alert": count >= threshold,
        }
        for ip, count in attempts.most_common()
    ]
    return {
        "threshold": threshold,
        "total_failed_attempts": sum(attempts.values()),
        "alert_sources": sum(source["alert"] for source in sources),
        "sources": sources,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Identify repeated failed SSH logins by source IP."
    )
    parser.add_argument(
        "-f", "--file", type=Path, default=DEFAULT_LOG_FILE,
        help=f"authentication log path (default: {DEFAULT_LOG_FILE})",
    )
    parser.add_argument(
        "-t", "--threshold", type=int, default=DEFAULT_THRESHOLD,
        help=f"failed attempts needed to raise an alert (default: {DEFAULT_THRESHOLD})",
    )
    parser.add_argument(
        "-n", "--top", type=int, default=10,
        help="maximum number of source IPs to display (default: 10)",
    )
    parser.add_argument(
        "--json", dest="json_path", type=Path, metavar="PATH",
        help="export a machine-readable JSON report",
    )
    parser.add_argument(
        "--csv", dest="csv_path", type=Path, metavar="PATH",
        help="export per-source counts as CSV",
    )
    parser.add_argument(
        "--fail-on-alert",
        action="store_true",
        help="exit with status 1 when at least one source reaches the threshold",
    )
    args = parser.parse_args(argv)

    if args.threshold < 1:
        parser.error("--threshold must be at least 1")
    if args.top < 1:
        parser.error("--top must be at least 1")

    try:
        attempts = analyze_logs(args.file)
    except FileNotFoundError:
        print(f"Error: log file not found: {args.file}", file=sys.stderr)
        return 2
    except OSError as error:
        print(f"Error: could not read log file: {error}", file=sys.stderr)
        return 2

    print(build_report(attempts, threshold=args.threshold, top=args.top))
    report = build_json_report(attempts, threshold=args.threshold)

    if args.json_path:
        try:
            args.json_path.write_text(
                json.dumps(report, indent=2) + "\n", encoding="utf-8"
            )
        except OSError as error:
            print(f"Error: could not write JSON report: {error}", file=sys.stderr)
            return 2
        print(f"JSON report saved to: {args.json_path}")

    if args.csv_path:
        try:
            args.csv_path.write_text(
                build_csv_report(attempts, threshold=args.threshold),
                encoding="utf-8",
                newline="",
            )
        except OSError as error:
            print(f"Error: could not write CSV report: {error}", file=sys.stderr)
            return 2
        print(f"CSV report saved to: {args.csv_path}")

    if args.fail_on_alert and report["alert_sources"]:
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
