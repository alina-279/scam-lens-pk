# Contributing

Thanks for helping improve ScamLens PK.

## Setup

    python -m venv .venv
    pip install -e ".[dev]"
    python -m pytest

## Pull requests

- Explain the user problem being solved.
- Include tests for new behavior and regression fixes.
- Keep core analysis deterministic and free of network requests.
- Document new signals, weights, and limitations.
- Do not log or persist submitted URLs.
- Keep dependencies minimal.

For false positives or missed warnings, open an issue with a sanitized example. Remove tokens, email addresses, session IDs, and private query parameters first. Be respectful and constructive in all project discussions.
