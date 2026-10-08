"""Unit tests for CTI / Dark Web modules and sanitizers."""
import pytest
from modules.cti.tor_searcher import (
    _is_valid_onion_url,
    _unwrap_ahmia_redirect,
    _extract_onion_domain,
)
from modules.cti.tor_fetcher import _build_proxies
from modules.cti.sanitizers import sanitize_html, sanitize_fetch_result_html


def test_onion_url_validation():
    # Valid v3 .onion (56 chars base32)
    v3_url = "http://invest2q7duh543awm5mytwkfotbay6rmysgaiuusnooxloo5mcpy5id.onion/bitcoin-fee/index20.html"
    assert _is_valid_onion_url(v3_url) is True

    # Valid v2 .onion (16 chars base32)
    v2_url = "http://expyuz5wqqfdgah5.onion/index.html"
    assert _is_valid_onion_url(v2_url) is True

    # Non-onion URLs must be rejected
    assert _is_valid_onion_url("https://google.com/search") is False
    assert _is_valid_onion_url("ftp://expyuz5wqqfdgah5.onion") is False

    # Ahmia search gateway and its own onion domain must be excluded
    assert _is_valid_onion_url("https://ahmia.fi/search/?q=test") is False
    assert _is_valid_onion_url("http://juhanurmihxlp77nkq76byazcldy2hlmovfu2epvl5ankdibsot4csyd.onion/") is False


def test_unwrap_ahmia_redirect():
    raw_href = "/search/redirect?search_term=bitcoin&redirect_url=http://bitcopifydhtqv4tqdg24lzn37c5eingusblp652qbttbjyc5xrsllyd.onion/wallet"
    unwrapped = _unwrap_ahmia_redirect(raw_href)
    assert unwrapped == "http://bitcopifydhtqv4tqdg24lzn37c5eingusblp652qbttbjyc5xrsllyd.onion/wallet"

    legacy_href = "/redirect?url=http://exampleonion37qv3kj2d3xscixizziplqjhjqid24576nbcp.onion/page"
    assert "exampleonion" in _unwrap_ahmia_redirect(legacy_href)


def test_build_proxies_socks5h():
    proxies = _build_proxies("socks5://127.0.0.1:9150")
    assert proxies["http"] == "socks5h://127.0.0.1:9150"
    assert proxies["https"] == "socks5h://127.0.0.1:9150"

    proxies_direct = _build_proxies("127.0.0.1:9050")
    assert proxies_direct["http"] == "socks5h://127.0.0.1:9050"


def test_sanitizers_threat_scrubbing():
    dirty_html = (
        "<html><head><script>alert('xss')</script></head>"
        "<body>"
        "<h1 onload='stealCookies()'>Dangerous Page</h1>"
        "<svg><circle r='10'/></svg>"
        "<iframe src='http://malicious.onion'></iframe>"
        "<img src='tracker.gif' onerror='pwn()' />"
        "<p>Safe intelligence content.</p>"
        "</body></html>"
    )

    clean_html = sanitize_html(dirty_html)

    # High-attention vectors must be completely scrubbed
    for tag in ("<script", "<svg", "<iframe", "<img", "onload=", "onerror="):
        assert tag not in clean_html.lower()

    # Legitimate content preserved
    assert "Dangerous Page" in clean_html
    assert "Safe intelligence content." in clean_html
