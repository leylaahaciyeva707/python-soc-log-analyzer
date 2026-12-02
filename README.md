<div align="center">

# 🛡️ Python SOC Log Analyzer

**A lightweight Blue Team utility for identifying repeated failed SSH logins from authentication logs.**

[![Python](https://img.shields.io/badge/Python-3.11%2B-3776AB?logo=python&logoColor=white)](https://www.python.org/)
[![Security](https://img.shields.io/badge/Focus-Blue%20Team%20%7C%20SOC-0A7B55)](#)
[![CI](https://github.com/leylaahaciyeva707/python-soc-log-analyzer/actions/workflows/tests.yml/badge.svg)](https://github.com/leylaahaciyeva707/python-soc-log-analyzer/actions/workflows/tests.yml)
[![License](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

</div>

---

## Overview

Python SOC Log Analyzer is an educational security tool that parses SSH authentication logs, groups failed password attempts by source IP address, and highlights sources that reach a configurable threshold.

It demonstrates practical SOC foundations: log parsing, IP address validation, Python collections, command-line interfaces, JSON reporting, unit testing, and continuous integration.

> **Important:** An alert is a triage signal, not proof of malicious activity or system compromise. This project is a learning tool, not an enterprise SIEM replacement.

## Features

- Parses SSH-style `Failed password` events.
- Groups attempts by validated IPv4 and IPv6 source addresses.
- Ignores successful logins, unrelated events, and invalid IP values.
- Configurable alert threshold and displayed result count.
- Console summary with clear alert indicators.
- Optional JSON report for downstream analysis.
- Unit tests for parsing, validation, reporting, CLI behavior, and edge cases.
- GitHub Actions CI across supported Python versions.

## Requirements

- Python 3.11 or newer
- No third-party Python packages required

## Quick start

Clone the repository and enter the project directory:

```bash
git clone https://github.com/leylaahaciyeva707/python-soc-log-analyzer.git
cd python-soc-log-analyzer
```

Run the sample log:

```bash
python log_analyzer.py
```

Use a different log file and threshold:

```bash
python log_analyzer.py --file /var/log/auth.log --threshold 5
```

Display the top 20 sources and export a JSON report:

```bash
python log_analyzer.py --file auth.log --threshold 5 --top 20 --json report.json
```

On Windows, use `py` instead of `python` if that is your configured Python launcher.

## Example output

The exact results depend on the input log. A sample alert looks like:

```text
SOC LOG ANALYZER
========================================
Unique source IPs: 2
Failed login events: 6
Alert threshold: 5

Failed login attempts by source:
192.0.2.10                                  5  [ALERT: threshold reached]
198.51.100.15                               1

Sources at or above threshold: 1
Note: Alerts are triage indicators and require analyst investigation.
```

The IP ranges in the sample log are reserved for documentation and examples; they are not real public attacker addresses.

## Testing

Run the automated test suite:

```bash
python -m unittest discover -v
```

The tests cover failed-login counting, successful-login exclusion, malformed IPs, IPv6, invalid-user messages, file handling, threshold reporting, and JSON export.

GitHub Actions runs the same test suite automatically on pushes and pull requests targeting `main`. Check the **Actions** tab for the actual run result.

## Project structure

```text
python-soc-log-analyzer/
├── .github/
│   └── workflows/
│       └── tests.yml
├── auth.log
├── log_analyzer.py
├── test_log_analyzer.py
├── requirements.txt
├── LICENSE
├── SECURITY.md
├── CONTRIBUTING.md
└── README.md
```

## Detection logic

1. Read each line from the supplied authentication log.
2. Match SSH failed-password events.
3. Validate and normalize the source IP address.
4. Count failed attempts for each source.
5. Compare each count with the configured threshold.
6. Display a triage alert and optionally export the results as JSON.

## Limitations

- Detection is based on the SSH `Failed password` message format.
- Counts are cumulative for the entire supplied file; there is no time-window correlation yet.
- The tool does not correlate failed attempts with later successful logins.
- It does not identify users, geolocate IPs, block sources, or confirm compromise.
- Different Linux distributions and authentication services may use different log formats.

## Security and privacy

- Use synthetic logs or logs you are authorized to analyze.
- Review log files before committing them; they can contain usernames, IP addresses, hostnames, and operational details.
- Never commit credentials, access tokens, private keys, or sensitive production logs.
- See [SECURITY.md](SECURITY.md) for responsible reporting guidance.

## Roadmap

- [ ] Add time-window-based brute-force detection.
- [ ] Correlate repeated failures with subsequent successful logins.
- [ ] Add CSV export.
- [ ] Support additional authentication log formats.
- [ ] Add structured severity levels and richer event context.

## Skills demonstrated

`Python` · `Blue Team` · `SOC Fundamentals` · `Log Analysis` · `Regular Expressions` · `IP Address Validation` · `CLI` · `JSON` · `Unit Testing` · `GitHub Actions`

## Author

**Leyla Hacıyeva**  
Computer Science student interested in cybersecurity, Blue Team operations, and Python security automation.

- GitHub: [@leylaahaciyeva707](https://github.com/leylaahaciyeva707)

---

<div align="center">

**Built for learning, experimentation, and practical Blue Team skill development.**

</div>
