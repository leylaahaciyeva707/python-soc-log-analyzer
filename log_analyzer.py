"""Analyze SSH authentication logs for repeated failed login attempts."""

from __future__ import annotations

import argparse
import ipaddress
import json
import re
import sys
from collections import Counter
from pathlib import Path
from typing import Iterable

FAILED_LOGIN_PATTERN = re.compile(
    r"Failed password for (?:invalid user )?.+? from (?P<ip>\S+)",
    re.IGNORECASE,
)
DEFAULT_THRESHOLD = 5
DEFAULT_LOG_FILE = Path(__file__).with_name("auth.log")


def extract_failed_login_ips(lines: Iterable[str]) -> Counter[str]:
    """Return failed-login counts grouped by valid source IP address."""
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

        # SSH authentication logs may contain IPv6 too; preserve its
        # normalized representation so equivalent addresses group together.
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


def build_report(
    attempts: Counter[str], threshold: int = DEFAULT_THRESHOLD, top: int = 10
) -> str:
    """Create a readable summary without making claims of confirmed compromise."""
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
        return "\n".join(lines)

    for ip, count in attempts.most_common(top):
        status = "  [ALERT: threshold reached]" if count >= threshold else ""
        lines.append(f"{ip:<39} {count:>5}{status}")

    alert_count = sum(count >= threshold for count in attempts.values())
    lines.extend(
        [
            "",
            f"Sources at or above threshold: {alert_count}",
            "Note: Alerts are triage indicators and require analyst investigation.",
        ]
    )
    return "\n".join(lines)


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
        help="also export the counts and alerts as JSON",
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

    if args.json_path:
        payload = {
            "threshold": args.threshold,
            "total_failed_attempts": sum(attempts.values()),
            "sources": [
                {
                    "ip": ip,
                    "failed_attempts": count,
                    "alert": count >= args.threshold,
                }
                for ip, count in attempts.most_common()
            ],
        }
        try:
            args.json_path.write_text(
                json.dumps(payload, indent=2) + "\n", encoding="utf-8"
            )
        except OSError as error:
            print(f"Error: could not write JSON report: {error}", file=sys.stderr)
            return 2
        print(f"JSON report saved to: {args.json_path}")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
