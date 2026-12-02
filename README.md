<div align="center">

# ð¡ï¸ Python SOC Log Analyzer

**A lightweight Python tool for analyzing authentication logs and identifying suspicious login activity.**

[![Python](https://img.shields.io/badge/Python-3.11%2B-3776AB?logo=python&logoColor=white)](https://www.python.org/)
[![Security](https://img.shields.io/badge/Focus-Blue%20Team%20%7C%20SOC-0A7B55)](#)
[![Tests](https://img.shields.io/badge/Tests-unverified-yellow)](#testing)
[![License](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

</div>

---

## Overview

**Python SOC Log Analyzer** is an educational Blue Team project that reviews authentication log entries, counts failed login attempts by source IP address, and highlights activity that may indicate a brute-force attempt.

The project demonstrates practical foundations of SOC work: log analysis, regular expressions, Python dictionaries, automated testing, and GitHub Actions.

> **Scope:** This is a learning and portfolio project. Its alerts are indicators for further investigation, not proof that an account or system has been compromised. It is not a replacement for an enterprise SIEM.

## Features

- Reads authentication events from a log file.
- Extracts source IPv4 addresses from matching log entries.
- Counts failed login attempts per IP address.
- Displays the most frequent failed-attempt sources.
- Prints a warning when an IP reaches the configured threshold of **5 attempts**.
- Includes unit tests.
- Includes a GitHub Actions workflow intended to run tests on pushes and pull requests to `main`.

## How detection works

1. The analyzer opens the selected authentication log.
2. It scans each line for the expected failed-login pattern.
3. It extracts the source IP address from matching entries.
4. It increments the failed-attempt counter for that IP.
5. It prints a summary and warns when the count is at least five.

A threshold alert is a triage signal. Analysts should validate timestamps, usernames, successful logins after failures, and surrounding events before deciding whether the activity is malicious.

## Repository structure

```text
python-soc-log-analyzer/
âââ .github/
â   âââ workflows/
â       âââ tests.yml
âââ auth.log
âââ log_analyzer.py
âââ requirements.txt
âââ test_log_analyzer.py
âââ LICENSE
âââ README.md
```

## Requirements

- Python 3.11 or compatible Python 3 version
- Git (optional, for cloning the repository)

The analyzer uses Python's standard library for the functionality shown in the current implementation. Check `requirements.txt` for the repository's declared dependencies.

## Run locally

Clone the repository:

```bash
git clone https://github.com/leylaahaciyeva707/python-soc-log-analyzer.git
cd python-soc-log-analyzer
```

Run the analyzer:

```bash
python log_analyzer.py
```

Run the unit tests:

```bash
python -m unittest -v test_log_analyzer
```

If your environment uses the Python launcher on Windows, you can use `py` instead of `python`.

## Example alert

The exact output depends on the contents of `auth.log`. When a source IP has five or more matching failed-login entries, the analyzer displays a warning similar to:

```text
===== SOC LOG ANALYZER =====

Failed Login Attempts:
IP: 203.0.113.10 | Attempts: 5
WARNING: Suspicious activity detected!
```

The address above is a documentation-only example IP.

## Automated testing

The repository contains a GitHub Actions workflow at:

```text
.github/workflows/tests.yml
```

The workflow is configured for pushes and pull requests targeting `main`, sets up Python, and runs unittest discovery. A successful workflow run should be confirmed in the repository's **Actions** tab; the presence of a workflow file alone does not prove that the tests have passed.

## Security and privacy notes

- Use synthetic or properly authorized log data when testing.
- Review logs before publishing them. Authentication logs may contain usernames, IP addresses, hostnames, and other sensitive operational details.
- Do not commit passwords, tokens, private keys, or real customer/system logs.
- Treat detected activity as suspicious until investigated; avoid claiming a confirmed attack based only on a threshold.
- See [SECURITY.md](SECURITY.md) if the repository includes a security policy.

## Current limitations

- Detection is based on the log pattern implemented in `log_analyzer.py`.
- The visible implementation groups failed attempts by source IP; it does not establish whether an attempt succeeded or whether an account was compromised.
- A simple total-count threshold does not apply a time window, so it can flag attempts spread over a long period.
- Log formats that do not match the expected pattern may not be counted.

## Roadmap

- [ ] Add configurable thresholds and command-line arguments.
- [ ] Add time-window-based brute-force detection.
- [ ] Parse timestamps and usernames into structured events.
- [ ] Detect a successful login following repeated failures.
- [ ] Export alerts to JSON and CSV.
- [ ] Add clearer test coverage for malformed lines, missing files, and threshold boundaries.
- [ ] Add sanitized screenshots of sample output and passing CI runs.

## Skills demonstrated

`Python` Â· `Log Analysis` Â· `Regular Expressions` Â· `Blue Team` Â· `SOC Fundamentals` Â· `Unit Testing` Â· `Git` Â· `GitHub Actions`

## Author

**Leyla HacÄ±yeva**  
Computer Science student interested in Blue Team operations, cybersecurity, and Python security automation.

- GitHub: [@leylaahaciyeva707](https://github.com/leylaahaciyeva707)

---

<div align="center">

**Built for learning, experimentation, and practical Blue Team skill development.**

</div>
