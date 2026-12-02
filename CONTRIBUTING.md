# Contributing

Thank you for helping improve Python SOC Log Analyzer.

## Development setup

1. Fork this repository.
2. Clone your fork.
3. Use Python 3.11 or newer.
4. Create a branch for your change.

The project uses only the Python standard library; no third-party runtime dependencies are required.

## Before submitting

Run:

```bash
python -m unittest discover -v
python -m compileall -q .
```

For behavior changes:
- Add or update unit tests.
- Keep sample logs synthetic or sanitized.
- Document new command-line options in the README.
- Preserve clear boundaries between detection indicators and confirmed incidents.
- Avoid unnecessary dependencies.

Open a pull request with a concise summary and the validation performed.
