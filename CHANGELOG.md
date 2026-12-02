# Changelog

All notable project changes are documented here.

## [1.1.0] - 2026-12-02

### Added
- CSV report export with source IP, failed-attempt count, and alert status.
- Automation-friendly `--fail-on-alert` command-line option.
- Structured JSON summary with an alert-source count.
- Expanded unit tests for IPv6 normalization, empty reports, CSV/JSON output, and CLI exit behavior.

### Improved
- Centralized report-option validation.
- Made empty-log output consistent with normal report summaries.
- Expanded README with practical usage examples, scope boundaries, and testing guidance.

### Security
- Reiterated that alerts are investigation leads, not proof of compromise.
- Kept committed authentication-log examples synthetic and documentation-only.
