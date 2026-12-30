import pytest
from scamlens import analyze_url


def test_clean_https_url():
    result = analyze_url("https://example.com")
    assert result.score == 0
    assert result.risk_level == "low"
    assert result.signals == ()


def test_bare_hostname_defaults_to_https():
    assert analyze_url("example.com").normalized_url == "https://example.com"


def test_http_is_flagged():
    assert "plain_http" in {s.code for s in analyze_url("http://example.com").signals}


def test_ip_host_is_flagged():
    assert "ip_host" in {s.code for s in analyze_url("http://192.0.2.10/path").signals}


def test_credentials_and_sensitive_words_are_flagged():
    codes = {s.code for s in analyze_url("https://trusted.example@evil.example/login").signals}
    assert {"embedded_credentials", "suspicious_terms"} <= codes


def test_punycode_is_flagged():
    assert "punycode_host" in {s.code for s in analyze_url("https://xn--e1afmkfd.example").signals}


def test_shortener_and_nonstandard_port():
    codes = {s.code for s in analyze_url("http://bit.ly:8080/redirect").signals}
    assert {"url_shortener", "nonstandard_port", "plain_http"} <= codes


@pytest.mark.parametrize("url", ["", "   ", "ftp://example.com", "https:///missing-host"])
def test_invalid_urls_raise(url):
    with pytest.raises(ValueError):
        analyze_url(url)


def test_whitespace_rejected():
    with pytest.raises(ValueError):
        analyze_url("https://example.com/a b")


def test_score_stays_within_documented_range():
    result = analyze_url("http://user:pass@192.0.2.10:8080/login.verify.secure.example.com/path")
    assert 0 <= result.score <= 100
