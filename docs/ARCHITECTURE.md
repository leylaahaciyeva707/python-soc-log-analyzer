# Architecture

## Purpose

The tool performs first-pass analysis of SSH authentication logs. It counts failed password events by source IP and emits a triage alert when a configurable threshold is reached.

## Data flow

```text
Authentication log
       |
       v
Read log lines
       |
       v
Match SSH failed-password events
       |
       v
Extract and validate source IP
       |
       v
Normalize address and count events
       |
       v
Compare counts with threshold
       |
       +------> Console summary
       |
       +------> JSON report (optional)
       |
       +------> CSV report (optional)
```

## Main components

- `extract_failed_login_ips`: parses iterable log lines and returns a counter keyed by normalized IP addresses.
- `analyze_logs`: reads a UTF-8 log file and delegates parsing.
- `build_report`: creates the human-readable analyst summary.
- `build_json_report`: creates structured output for automation.
- `build_csv_report`: creates tabular output for spreadsheet workflows.
- `main`: validates CLI options, handles file errors, writes requested reports, and returns the process exit status.

## Detection semantics

A source is marked when its total failed-password count in the supplied file is greater than or equal to the configured threshold. Counts are cumulative across the entire file; no time-window logic is currently applied.

## Trust boundaries and limitations

- IP addresses are validated with Python's `ipaddress` module.
- Malformed source addresses and unrelated log events are ignored.
- The tool does not block traffic, attribute an IP to a person, or establish compromise.
- Log formats other than the supported SSH failed-password pattern require parser extensions.
