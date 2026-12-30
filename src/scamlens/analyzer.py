"""Local-only URL analysis. This module never makes network requests."""
from __future__ import annotations

import ipaddress
import re
from dataclasses import asdict, dataclass
from urllib.parse import urlsplit, urlunsplit


@dataclass(frozen=True)
class Signal:
    code: str
    title: str
    description: str
    points: int


@dataclass(frozen=True)
class AnalysisResult:
    url: str
    normalized_url: str
    score: int
    risk_level: str
    signals: tuple[Signal, ...]
    disclaimer: str = "Heuristic assessment only; this result cannot prove a URL is safe."

    def to_dict(self) -> dict:
        data = asdict(self)
        data["signals"] = [asdict(signal) for signal in self.signals]
        return data


_TERMS = ("login", "signin", "verify", "verification", "password", "secure",
          "account", "update", "wallet", "payment", "recover", "confirm")
_SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd",
               "buff.ly", "rebrand.ly", "cutt.ly", "shorturl.at"}
_DEFAULT_PORTS = {"http": 80, "https": 443}


def _parse(raw: str):
    if not isinstance(raw, str) or not raw.strip():
        raise ValueError("URL must be a non-empty string.")
    candidate = raw.strip()
    if len(candidate) > 4096:
        raise ValueError("URL is too long (maximum 4096 characters).")
    if any(ord(c) < 32 or c.isspace() for c in candidate):
        raise ValueError("URL must not contain whitespace or control characters.")
    if "://" not in candidate:
        candidate = "https://" + candidate
    try:
        parsed = urlsplit(candidate)
        port = parsed.port
        host = parsed.hostname
    except ValueError as exc:
        raise ValueError("URL has an invalid host or port.") from exc
    scheme = parsed.scheme.lower()
    if scheme not in {"http", "https"}:
        raise ValueError("Only HTTP and HTTPS URLs can be analyzed.")
    if not host:
        raise ValueError("URL must contain a hostname.")
    ascii_host = host.encode("idna").decode("ascii").lower()
    netloc = ascii_host
    if port is not None:
        netloc += f":{port}"
    if parsed.username is not None:
        credentials = parsed.username
        if parsed.password is not None:
            credentials += ":" + parsed.password
        netloc = credentials + "@" + netloc
    normalized = urlunsplit((scheme, netloc, parsed.path or "", parsed.query, parsed.fragment))
    return parsed, normalized, ascii_host, port


def analyze_url(url: str) -> AnalysisResult:
    """Return a deterministic heuristic score without opening the submitted URL."""
    parsed, normalized, host, port = _parse(url)
    signals: list[Signal] = []

    def add(code: str, title: str, description: str, points: int) -> None:
        signals.append(Signal(code, title, description, points))

    if parsed.username is not None or parsed.password is not None:
        add("embedded_credentials", "Credentials embedded in URL",
            "Text before the @ symbol may be used to disguise the actual destination.", 25)

    try:
        ipaddress.ip_address(host)
    except ValueError:
        pass
    else:
        add("ip_host", "Host is an IP address",
            "The destination is written as a numeric IP address instead of a domain name.", 20)

    if "xn--" in host:
        add("punycode_host", "Encoded internationalized hostname",
            "Punycode can be legitimate, but it is also used in lookalike-domain attacks.", 15)

    if len(host.rstrip(".").split(".")) > 4:
        add("many_subdomains", "Unusually many subdomains",
            "More than three subdomain labels can make the registered domain harder to spot.", 10)

    if host.rstrip(".") in _SHORTENERS:
        add("url_shortener", "URL shortener",
            "The final destination is hidden behind a redirect and is not visible in this URL.", 10)

    searchable = (host + " " + parsed.path.lower()).replace("-", " ")
    found = sorted({term for term in _TERMS if re.search(
        rf"(?<![a-z0-9]){re.escape(term)}(?![a-z0-9])", searchable)})
    if found:
        add("suspicious_terms", "Sensitive-action wording",
            "The hostname or path contains terms often used in credential or payment lures: "
            + ", ".join(found) + ". Legitimate sites may use these words too.", 10)

    if port is not None and port != _DEFAULT_PORTS[parsed.scheme.lower()]:
        add("nonstandard_port", "Non-standard web port",
            f"The URL uses port {port}, rather than the usual port for {parsed.scheme.upper()}.", 10)

    if parsed.scheme.lower() == "http":
        add("plain_http", "Connection is not encrypted",
            "The URL uses HTTP rather than HTTPS; data may not be encrypted in transit.", 10)

    score = min(100, sum(s.points for s in signals))
    level = "low" if score < 30 else "medium" if score < 60 else "high"
    return AnalysisResult(url, normalized, score, level, tuple(signals))
