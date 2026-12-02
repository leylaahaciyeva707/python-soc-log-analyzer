<div align="center">

# 🛡️ Python SOC Log Analyzer

**A lightweight Blue Team command-line tool for detecting repeated SSH authentication failures.**

[![Python](https://img.shields.io/badge/Python-3.11%2B-3776AB?logo=python&logoColor=white)](https://www.python.org/)
[![Blue Team](https://img.shields.io/badge/Focus-Blue%20Team%20%7C%20SOC-0A7B55)](#)
[![CI](https://github.com/leylaahaciyeva707/python-soc-log-analyzer/actions/workflows/tests.yml/badge.svg)](https://github.com/leylaahaciyeva707/python-soc-log-analyzer/actions/workflows/tests.yml)
[![License](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

</div>

---

## Project overview

Python SOC Log Analyzer parses SSH authentication logs, counts failed password attempts by source IP, and flags sources that meet a configurable threshold. It is designed as a small, reproducible Blue Team project that demonstrates practical log-analysis and Python automation skills.

**Use case:** A SOC analyst receives an SSH authentication log and needs a quick first-pass view of repeated login failures before investigating the relevant source addresses.

> Alerts are triage indicators, not proof of malicious activity or system compromise. This educational utility is not a replacement for a SIEM or endpoint security platform.

## Key capabilities

- **SSH event parsing:** identifies `Failed password` events in common Linux authentication log lines.
- **IPv4 and IPv6 validation:** rejects malformed addresses and normalizes valid addresses before counting.
- **Threshold-based detection:** highlights source IPs whose failed-login count reaches a configurable threshold.
- **Analyst-friendly output:** prints a readable console summary with total events and alert counts.
- **JSON export:** produces structured output for scripts and downstream processing.
- **CSV export:** creates a spreadsheet-friendly source summary.
- **Automation-friendly exit code:** optional `--fail-on-alert` returns exit status `1` when an alert is present.
- **Automated tests and CI:** unit tests run on Python 3.11, 3.12, and 3.13 through GitHub Actions.

## Technology

- Python 3.11+
- Python standard library only (`argparse`, `ipaddress`, `re`, `collections`, `json`, `csv`, `unittest`)
- GitHub Actions

No third-party runtime dependencies are required.

## Quick start

```bash
git clone https://github.com/leylaahaciyeva707/python-soc-log-analyzer.git
cd python-soc-log-analyzer
python log_analyzer.py
```

Use a real authentication log file on a Linux system where you have permission to read it:

```bash
python log_analyzer.py --file /var/log/auth.log --threshold 5
```

On some distributions, authentication events may be stored in `/var/log/secure`. On Windows, use `py` instead of `python` if that is your configured launcher.

## Usage examples

| Goal | Command |
|---|---|
| Analyze a custom log | `python log_analyzer.py --file auth.log` |
| Set alert threshold | `python log_analyzer.py --threshold 3` |
| Show top 20 source IPs | `python log_analyzer.py --top 20` |
| Export JSON | `python log_analyzer.py --json report.json` |
| Export CSV | `python log_analyzer.py --csv report.csv` |
| Export both formats | `python log_analyzer.py --json report.json --csv report.csv` |
| Return non-zero when an alert exists | `python log_analyzer.py --fail-on-alert` |

All options can be combined. Run `python log_analyzer.py --help` to see the complete command-line reference.

## Example output

The committed `auth.log` contains synthetic documentation IP addresses only. With the default threshold of five, the output includes:

```text
SOC LOG ANALYZER
========================================
Unique source IPs: 2
Failed login events: 6
Alert threshold: 5

Failed login attempts by source:
192.0.2.10                                    5  [ALERT: threshold reached]
198.51.100.15                                 1

Sources at or above threshold: 1
Note: Alerts are triage indicators and require analyst investigation.
```

## JSON and CSV reports

JSON contains the configured threshold, total number of failed attempts, number of alerting sources, and a per-IP breakdown:

```json
{
  "threshold": 5,
  "total_failed_attempts": 6,
  "alert_sources": 1,
  "sources": [
    {
      "ip": "192.0.2.10",
      "failed_attempts": 5,
      "alert": true
    },
    {
      "ip": "198.51.100.15",
      "failed_attempts": 1,
      "alert": false
    }
  ]
}
```

CSV contains `source_ip`, `failed_attempts`, and `alert` columns, making it easy to inspect results in spreadsheet tools.

## Detection workflow

1. Read the supplied authentication log.
2. Identify SSH `Failed password` events.
3. Extract and validate each source IP address.
4. Normalize addresses and count failed attempts per source.
5. Compare each count with the configured threshold.
6. Print the triage summary and optionally export JSON and/or CSV.

## Testing

Run the test suite locally:

```bash
python -m unittest discover -v
```

The tests cover IPv4 and IPv6 parsing, address normalization, successful-login exclusion, invalid addresses, missing files, threshold behavior, empty input, JSON/CSV output, and CLI exit codes.

Every push and pull request targeting `main` triggers the GitHub Actions workflow. The workflow compiles the Python files and runs the unit tests on Python 3.11, 3.12, and 3.13. See the [latest workflow results](https://github.com/leylaahaciyeva707/python-soc-log-analyzer/actions).

## Project structure

```text
python-soc-log-analyzer/
├── .github/
│   ├── ISSUE_TEMPLATE/
│   │   ├── bug_report.md
│   │   └── feature_request.md
│   ├── PULL_REQUEST_TEMPLATE.md
│   └── workflows/
│       └── tests.yml
├── auth.log
├── log_analyzer.py
├── test_log_analyzer.py
├── requirements.txt
├── LICENSE
├── SECURITY.md
├── CONTRIBUTING.md
├── CHANGELOG.md
└── README.md
```

## Current scope and limitations

- Supports common SSH `Failed password` log messages; other authentication formats may need additional parsers.
- Counts are cumulative across the supplied file; time-window correlation is not implemented.
- Does not correlate failed attempts with later successful logins.
- Does not geolocate, block, or attribute source IP addresses.
- Does not confirm whether an account or host has been compromised.

These boundaries are intentional: the tool reports observable log evidence and leaves final interpretation to the analyst.

## Safe use and data handling

- Analyze only logs you own or are explicitly authorized to access.
- Prefer synthetic or sanitized samples when sharing the project.
- Review files before committing; authentication logs may contain usernames, IP addresses, hostnames, and operational details.
- Never commit passwords, API tokens, private keys, or sensitive production logs.

See [SECURITY.md](SECURITY.md) for responsible vulnerability reporting.

## Roadmap

- [ ] Add time-window-based brute-force detection.
- [ ] Correlate repeated failures with subsequent successful logins.
- [ ] Support additional authentication log formats.
- [ ] Add structured severity levels and richer event context.

## Skills demonstrated

`Python` · `Blue Team` · `SOC Fundamentals` · `SSH Log Analysis` · `Regular Expressions` · `IP Address Validation` · `CLI Design` · `JSON` · `CSV` · `Unit Testing` · `GitHub Actions`

## Author

**Leyla Hacıyeva**  
Computer Science student focused on cybersecurity, Blue Team operations, and Python security automation.

- GitHub: [@leylaahaciyeva707](https://github.com/leylaahaciyeva707)

---

<div align="center">

**Built for practical Blue Team learning and security automation.**

</div>
