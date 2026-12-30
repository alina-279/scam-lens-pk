"""Command-line interface."""
import argparse
import json
from .analyzer import analyze_url


def main() -> None:
    parser = argparse.ArgumentParser(
        prog="scamlens",
        description="Check a URL for common phishing warning signs; no network access is used.",
    )
    parser.add_argument("url", help="URL or hostname to analyze")
    args = parser.parse_args()
    try:
        result = analyze_url(args.url)
    except ValueError as exc:
        parser.error(str(exc))
    print(json.dumps(result.to_dict(), indent=2))


if __name__ == "__main__":
    main()
