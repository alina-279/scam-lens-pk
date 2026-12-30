# ScamLens PK

A free, privacy-first URL safety checker that explains common phishing warning signs. It analyzes the URL text locally; it does not visit the destination, resolve DNS, follow redirects, or store submitted URLs.

## Why?
Suspicious links arrive through WhatsApp, SMS, email, and social media. ScamLens highlights visible clues—such as IP-address hosts, embedded credentials, punycode, URL shorteners, suspicious wording, unusual ports, and unencrypted HTTP—so people can make a more informed decision.

**Important:** This is a heuristic aid, not a guarantee. A low score does not prove a site is safe. Never rely on it alone before logging in, paying, or downloading files.

## Install

Requires Python 3.10+.

    python -m venv .venv
    # Windows: .venv\Scripts\activate
    # macOS/Linux: source .venv/bin/activate
    pip install -e ".[dev]"

## CLI

    scamlens "http://login.example.test/verify"

## API

    uvicorn scamlens.api:app --reload

Open http://127.0.0.1:8000/docs.

    curl -X POST http://127.0.0.1:8000/api/v1/analyze -H "Content-Type: application/json" -d '{"url":"http://login.example.test/verify"}'

## Python

    from scamlens import analyze_url
    result = analyze_url("https://example.com")
    print(result.score, result.risk_level)
    for signal in result.signals:
        print(signal.title, signal.description)

## Scoring

| Signal | Points |
| --- | ---: |
| Embedded URL credentials | 25 |
| IP address as host | 20 |
| Punycode hostname | 15 |
| Sensitive-action wording | 10 |
| More than three subdomain labels | 10 |
| Known URL shortener | 10 |
| Non-standard port | 10 |
| Plain HTTP | 10 |

Scores are capped at 100. Risk levels: low (0–29), medium (30–59), high (60–100). These simple weights need validation against labelled data; they are not calibrated probabilities.

## Privacy and limitations

- No network access is performed by the analyzer.
- No DNS lookups, redirect checks, or reputation-feed checks.
- The API does not persist submitted URLs.
- Do not publish private, one-time, or tokenized URLs in issues.
- Legitimate sites can trigger warnings, and malicious sites can evade them.

## Roadmap

- [ ] Curated, opt-in threat-feed integration.
- [ ] Browser extension to inspect links before navigation.
- [ ] Urdu and English explanations.
- [ ] Labelled evaluation dataset with precision/recall metrics.
- [ ] Carefully sandboxed, opt-in redirect inspection.

See CONTRIBUTING.md and SECURITY.md. MIT licensed; see LICENSE.
