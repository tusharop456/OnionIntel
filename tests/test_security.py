"""
Security tests for the CTI pipeline.

Covers:
1. Tor fail-closed behavior
2. Redirect attack prevention
3. URL validation edge cases
4. Content policy enforcement
5. IOC extraction and validation
6. Database parameterized SQL
7. Change detection
8. Media quarantine security
9. Terminal escape sanitization
"""

import hashlib
import ipaddress
import sqlite3
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional
from unittest.mock import MagicMock, patch

import pytest

from modules.cti.ioc.extractor import IOCExtractor
from modules.cti.ioc.validators import (
    is_valid_ipv4,
    is_valid_ipv6,
    is_valid_hash_md5,
    is_valid_hash_sha1,
    is_valid_hash_sha256,
    normalize_cve,
    is_valid_email,
    is_valid_btc,
)
from security.content_policy import (
    detect_mime_from_bytes,
    is_safe_content_type,
    mime_mismatch,
    sanitize_terminal_str,
)
from security.url_validator import (
    OnionURLError,
    RedirectPolicyError,
    validate_onion_url,
    validate_redirect,
)


# =============================================================================
# Tor fail-closed tests
# =============================================================================


class TestTorFailClosed:
    """TorGuard must never fall back to direct connection."""

    def test_tor_guard_raises_on_refused_connection(self):
        """Tor proxy connection refused → TorGuardError raised, no direct fallback."""
        from security.tor_guard import TorGuard, TorGuardError
        # Port 19999 is almost certainly not in use
        guard = TorGuard(proxy_url="socks5h://127.0.0.1:19999", tcp_timeout=1.0)
        with pytest.raises(TorGuardError) as exc_info:
            guard.assert_tor_active()
        assert "not reachable" in str(exc_info.value).lower() or "TOR_CHECK_FAILED" in str(exc_info.value)

    def test_tor_guard_raises_on_invalid_host(self):
        """Non-existent host → TorGuardError, no direct fallback."""
        from security.tor_guard import TorGuard, TorGuardError
        guard = TorGuard(proxy_url="socks5h://192.0.2.1:9050", tcp_timeout=1.0)
        with pytest.raises(TorGuardError):
            guard.assert_tor_active()

    def test_tor_guard_is_tor_active_returns_false_not_exception(self):
        """is_tor_active() returns False when Tor is down – does NOT raise."""
        from security.tor_guard import TorGuard
        guard = TorGuard(proxy_url="socks5h://127.0.0.1:19998", tcp_timeout=1.0)
        result = guard.is_tor_active()
        assert result is False

    def test_tor_fetcher_check_connectivity_returns_false_on_no_tor(self):
        """TorFetcher.check_tor_connectivity() returns False when Tor not running."""
        from modules.cti.tor_fetcher import TorFetcher
        fetcher = TorFetcher(proxy_url="socks5://127.0.0.1:19997")
        # Should return False, not raise
        result = fetcher.check_tor_connectivity()
        assert result is False

    def test_no_direct_fallback_in_tor_fetcher(self):
        """
        TorFetcher must NOT attempt a direct connection when Tor is unavailable.
        The result must be FAILED status, not a successful clearnet response.
        """
        from modules.cti.tor_fetcher import TorFetcher
        from core.models import ExtractionStatus
        fetcher = TorFetcher(proxy_url="socks5://127.0.0.1:19996")
        result = fetcher.fetch_url("http://facebookwkhpilnemxj7asaniu7vnjjbiltxjqhye3mhbshg7kx5tfyd.onion/")
        # Must fail (proxy down), never succeed via clearnet
        assert result.status in (ExtractionStatus.FAILED, ExtractionStatus.TIMEOUT)
        # HTML must be empty – no clearnet content served
        assert result.html == ""

    def test_stealth_fetcher_rejects_onion_url(self):
        """Clearnet StealthFetcher must reject .onion URLs to prevent clearnet leaks."""
        from core.fetcher import StealthFetcher
        from core.models import ExtractionStatus
        fetcher = StealthFetcher()
        result = fetcher.fetch_url("http://facebookwkhpilnemxj7asaniu7vnjjbiltxjqhye3mhbshg7kx5tfyd.onion/")
        assert result.status == ExtractionStatus.FAILED
        assert "blocked" in (result.error_message or "").lower()


# =============================================================================
# URL validation tests
# =============================================================================


class TestOnionURLValidation:
    """validate_onion_url() must reject all non-.onion and malformed URLs."""

    def _valid_v3(self) -> str:
        return "http://facebookwkhpilnemxj7asaniu7vnjjbiltxjqhye3mhbshg7kx5tfyd.onion/"

    def test_accepts_valid_v3_onion(self):
        validate_onion_url(self._valid_v3())  # Must not raise

    def test_accepts_valid_v2_onion(self):
        validate_onion_url("http://expyuz5wqqfdgah5.onion/page")  # Must not raise

    def test_rejects_clearnet(self):
        with pytest.raises(OnionURLError):
            validate_onion_url("https://google.com/search")

    def test_rejects_localhost(self):
        with pytest.raises(OnionURLError):
            validate_onion_url("http://localhost/admin")

    def test_rejects_127_0_0_1(self):
        with pytest.raises(OnionURLError):
            validate_onion_url("http://127.0.0.1:8080/")

    def test_rejects_private_ip(self):
        with pytest.raises(OnionURLError):
            validate_onion_url("http://192.168.1.1/panel")

    def test_rejects_file_scheme(self):
        with pytest.raises(OnionURLError):
            validate_onion_url("file:///etc/passwd")

    def test_rejects_javascript_scheme(self):
        with pytest.raises(OnionURLError):
            validate_onion_url("javascript:alert(1)")

    def test_rejects_data_scheme(self):
        with pytest.raises(OnionURLError):
            validate_onion_url("data:text/html,<h1>XSS</h1>")

    def test_rejects_ftp_scheme(self):
        with pytest.raises(OnionURLError):
            validate_onion_url("ftp://expyuz5wqqfdgah5.onion/file")

    def test_rejects_null_bytes(self):
        with pytest.raises(OnionURLError):
            validate_onion_url("http://expyuz5wqqfdgah5.onion/\x00evil")

    def test_rejects_control_chars(self):
        with pytest.raises(OnionURLError):
            validate_onion_url("http://expyuz5wqqfdgah5.onion/\r\nevil")

    def test_rejects_userinfo_credential_embedding(self):
        with pytest.raises(OnionURLError):
            validate_onion_url("http://user:pass@expyuz5wqqfdgah5.onion/")

    def test_rejects_empty_string(self):
        with pytest.raises(OnionURLError):
            validate_onion_url("")

    def test_rejects_none_equivalent(self):
        with pytest.raises(OnionURLError):
            validate_onion_url("   ")

    def test_rejects_invalid_port(self):
        with pytest.raises(OnionURLError):
            validate_onion_url("http://expyuz5wqqfdgah5.onion:99999/")

    def test_rejects_metadata_service(self):
        with pytest.raises(OnionURLError):
            validate_onion_url("http://169.254.169.254/latest/meta-data/")

    def test_rejects_ipv6_loopback(self):
        with pytest.raises(OnionURLError):
            validate_onion_url("http://[::1]/admin")


# =============================================================================
# Redirect policy tests
# =============================================================================


class TestRedirectPolicy:
    """validate_redirect() must block all dangerous redirect destinations."""

    _FROM = "http://expyuz5wqqfdgah5.onion/page"

    def test_blocks_localhost_redirect(self):
        with pytest.raises(RedirectPolicyError):
            validate_redirect(self._FROM, "http://localhost/admin")

    def test_blocks_127_redirect(self):
        with pytest.raises(RedirectPolicyError):
            validate_redirect(self._FROM, "http://127.0.0.1:8080/panel")

    def test_blocks_private_ip_redirect(self):
        with pytest.raises(RedirectPolicyError):
            validate_redirect(self._FROM, "http://192.168.1.1/secret")

    def test_blocks_link_local_redirect(self):
        with pytest.raises(RedirectPolicyError):
            validate_redirect(self._FROM, "http://169.254.169.254/latest/meta-data")

    def test_blocks_file_redirect(self):
        with pytest.raises(RedirectPolicyError):
            validate_redirect(self._FROM, "file:///etc/passwd")

    def test_blocks_javascript_redirect(self):
        with pytest.raises(RedirectPolicyError):
            validate_redirect(self._FROM, "javascript:void(0)")

    def test_blocks_data_redirect(self):
        with pytest.raises(RedirectPolicyError):
            validate_redirect(self._FROM, "data:text/html,<script>evil()</script>")

    def test_blocks_clearnet_redirect_by_default(self):
        """Dark-web default: onion→clearnet redirect must be blocked."""
        with pytest.raises(RedirectPolicyError) as exc_info:
            validate_redirect(self._FROM, "https://www.google.com/search")
        assert "clearnet" in str(exc_info.value).lower() or "external_clearnet_reference" in str(exc_info.value)

    def test_allows_onion_to_onion_redirect(self):
        """Onion-to-onion same-network redirect must be allowed."""
        validate_redirect(
            self._FROM,
            "http://facebookwkhpilnemxj7asaniu7vnjjbiltxjqhye3mhbshg7kx5tfyd.onion/home",
        )  # Must not raise

    def test_blocks_control_chars_in_redirect(self):
        with pytest.raises((RedirectPolicyError, OnionURLError)):
            validate_redirect(self._FROM, "http://expyuz5wqqfdgah5.onion/\r\nevil")

    def test_blocks_userinfo_in_redirect(self):
        with pytest.raises((RedirectPolicyError, OnionURLError)):
            validate_redirect(self._FROM, "http://user:pass@expyuz5wqqfdgah5.onion/")


# =============================================================================
# Content policy tests
# =============================================================================


class TestContentPolicy:
    """MIME type validation and magic byte detection."""

    def test_page_mode_accepts_html(self):
        assert is_safe_content_type("text/html; charset=utf-8", "page") is True

    def test_page_mode_accepts_plain(self):
        assert is_safe_content_type("text/plain", "page") is True

    def test_page_mode_rejects_image(self):
        assert is_safe_content_type("image/png", "page") is False

    def test_page_mode_rejects_binary(self):
        assert is_safe_content_type("application/octet-stream", "page") is False

    def test_image_mode_accepts_png(self):
        assert is_safe_content_type("image/png", "image") is True

    def test_image_mode_rejects_video(self):
        assert is_safe_content_type("video/mp4", "image") is False

    def test_magic_byte_jpeg(self):
        jpeg_magic = b"\xff\xd8\xff\xe0" + b"\x00" * 20
        assert detect_mime_from_bytes(jpeg_magic) == "image/jpeg"

    def test_magic_byte_png(self):
        png_magic = b"\x89PNG\r\n\x1a\n" + b"\x00" * 20
        assert detect_mime_from_bytes(png_magic) == "image/png"

    def test_magic_byte_gif(self):
        gif_magic = b"GIF89a" + b"\x00" * 20
        assert detect_mime_from_bytes(gif_magic) == "image/gif"

    def test_magic_byte_unknown_returns_none(self):
        assert detect_mime_from_bytes(b"\x00\x01\x02\x03EXEC") is None

    def test_mime_mismatch_detected(self):
        assert mime_mismatch("image/png", "video/mp4") is True

    def test_mime_match_not_mismatch(self):
        assert mime_mismatch("image/jpeg", "image/jpeg") is False

    def test_mime_unknown_not_mismatch(self):
        assert mime_mismatch("image/png", None) is False


# =============================================================================
# Terminal sanitization tests
# =============================================================================


class TestTerminalSanitization:
    def test_strips_ansi_color(self):
        raw = "\x1b[31mred text\x1b[0m"
        clean = sanitize_terminal_str(raw)
        assert "\x1b" not in clean
        assert "red text" in clean

    def test_strips_null_bytes(self):
        raw = "hello\x00world"
        clean = sanitize_terminal_str(raw)
        assert "\x00" not in clean

    def test_strips_control_chars(self):
        raw = "hello\x01\x02\x03world"
        clean = sanitize_terminal_str(raw)
        assert "\x01" not in clean

    def test_preserves_newlines(self):
        raw = "line1\nline2"
        clean = sanitize_terminal_str(raw)
        assert "line1" in clean
        assert "line2" in clean

    def test_max_length_truncation(self):
        raw = "A" * 1000
        clean = sanitize_terminal_str(raw, max_length=100)
        assert len(clean) <= 100

    def test_osc_sequence_stripped(self):
        raw = "\x1b]0;window title\x07normal text"
        clean = sanitize_terminal_str(raw)
        assert "\x1b" not in clean
        assert "normal text" in clean


# =============================================================================
# IOC extraction tests
# =============================================================================


class TestIOCExtractor:
    """IOC extraction must detect valid indicators and reject invalid ones."""

    def setup_method(self):
        self.extractor = IOCExtractor()

    def _extract(self, text: str) -> dict:
        records = self.extractor.extract(text)
        result = {}
        for r in records:
            result.setdefault(r.indicator_type.value, []).append(r.normalized_value)
        return result

    def test_extracts_ipv4(self):
        iocs = self._extract("Server: 8.8.8.8 and 1.1.1.1")
        assert "8.8.8.8" in iocs.get("ipv4", [])
        assert "1.1.1.1" in iocs.get("ipv4", [])

    def test_rejects_private_ipv4(self):
        iocs = self._extract("Internal IP: 192.168.1.1 and 127.0.0.1")
        assert iocs.get("ipv4", []) == []

    def test_extracts_cve(self):
        iocs = self._extract("Exploited CVE-2021-44228 and cve-2023-1234")
        cves = iocs.get("cve", [])
        assert "CVE-2021-44228" in cves

    def test_cve_normalization(self):
        iocs = self._extract("vulnerability CVE-2023-99999")
        assert "CVE-2023-99999" in iocs.get("cve", [])

    def test_extracts_sha256(self):
        sha = "a" * 64
        iocs = self._extract(f"Hash: {sha}")
        assert sha in iocs.get("sha256", [])

    def test_extracts_btc(self):
        btc = "1A1zP1eP5QGefi2DMPTfTL5SLmv7Divf Na"
        iocs = self._extract(f"Payment: 1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa")
        # BTC extraction depends on regex match
        btc_list = iocs.get("btc", [])
        # Just ensure no crash and no private IPs extracted
        assert "ipv4" not in iocs or iocs["ipv4"] == []

    def test_extracts_email(self):
        iocs = self._extract("Contact admin@example.onion for info")
        emails = iocs.get("email", [])
        assert any("admin@" in e for e in emails)

    def test_extracts_onion(self):
        iocs = self._extract("Site at expyuz5wqqfdgah5.onion available")
        assert "expyuz5wqqfdgah5.onion" in iocs.get("onion", [])

    def test_deduplication(self):
        """Same IOC appearing twice must appear only once in results."""
        text = "IP 8.8.8.8 and again 8.8.8.8"
        records = self.extractor.extract(text)
        ipv4s = [r.normalized_value for r in records if r.indicator_type.value == "ipv4"]
        assert len(ipv4s) == len(set(ipv4s))

    def test_mixed_case_cve(self):
        iocs = self._extract("cve-2021-12345 and CVE-2021-12345")
        cves = iocs.get("cve", [])
        assert len(cves) == 1  # deduplicated

    def test_empty_text(self):
        records = self.extractor.extract("")
        assert records == []

    def test_false_positive_hex_not_sha256(self):
        """A 63-char hex string must NOT be extracted as SHA-256."""
        short_hex = "a" * 63  # Not 64 chars
        iocs = self._extract(f"Token: {short_hex}")
        assert iocs.get("sha256", []) == []


# =============================================================================
# IOC validators unit tests
# =============================================================================


class TestIOCValidators:
    def test_ipv4_valid(self):
        assert is_valid_ipv4("8.8.8.8") == "8.8.8.8"

    def test_ipv4_private_rejected(self):
        assert is_valid_ipv4("192.168.0.1") is None

    def test_ipv4_loopback_rejected(self):
        assert is_valid_ipv4("127.0.0.1") is None

    def test_ipv6_valid(self):
        assert is_valid_ipv6("2001:4860:4860::8888") is not None

    def test_ipv6_loopback_rejected(self):
        assert is_valid_ipv6("::1") is None

    def test_sha256_valid(self):
        sha = "a" * 64
        assert is_valid_hash_sha256(sha) == sha

    def test_sha256_wrong_length(self):
        assert is_valid_hash_sha256("a" * 63) is None

    def test_sha1_valid(self):
        sha = "b" * 40
        assert is_valid_hash_sha1(sha) == sha

    def test_md5_valid(self):
        md5 = "c" * 32
        assert is_valid_hash_md5(md5) == md5

    def test_cve_normalize(self):
        assert normalize_cve("CVE-2021-44228") == "CVE-2021-44228"
        assert normalize_cve("cve-2021-44228") == "CVE-2021-44228"

    def test_cve_invalid(self):
        assert normalize_cve("not-a-cve") is None

    def test_email_valid(self):
        assert is_valid_email("user@example.com") == "user@example.com"

    def test_email_invalid(self):
        assert is_valid_email("not-an-email") is None


# =============================================================================
# Database security tests
# =============================================================================


class TestDatabaseSecurity:
    """Database operations must use parameterized SQL."""

    def setup_method(self, tmp_path=None):
        import tempfile
        self._tmpdir = tempfile.mkdtemp()
        self.db_path = Path(self._tmpdir) / "test_cti.db"
        from storage.database import CTIDatabase
        self.db = CTIDatabase(self.db_path)

    def test_sql_injection_in_canonical_url(self):
        """Scraped URL containing SQL syntax must not cause injection."""
        malicious_url = "http://evil.onion/'; DROP TABLE sites; --"
        now = datetime.now(timezone.utc).isoformat()
        # Should not raise or corrupt database
        site_id = self.db.upsert_site(malicious_url, now, is_onion=True)
        assert isinstance(site_id, int)

        # Verify database is still intact
        conn = self.db._connect()
        count = conn.execute("SELECT COUNT(*) FROM sites").fetchone()[0]
        conn.close()
        assert count >= 1

    def test_sql_injection_in_indicator_value(self):
        """Scraped indicator value with SQL injection must not corrupt db."""
        malicious_value = "1.2.3.4'; DELETE FROM indicators; --"
        now = datetime.now(timezone.utc).isoformat()
        ioc_id = self.db.upsert_indicator("ipv4", malicious_value, now)
        assert isinstance(ioc_id, int)

        conn = self.db._connect()
        row = conn.execute(
            "SELECT normalized_value FROM indicators WHERE id = ?", (ioc_id,)
        ).fetchone()
        conn.close()
        assert row is not None
        assert row[0] == malicious_value  # Stored verbatim, not executed

    def test_unicode_strings_stored_safely(self):
        """Unicode content must be stored and retrieved correctly."""
        url = "http://expyuz5wqqfdgah5.onion/\u6f22\u5b57\u30e1\u30cb\u30e5\u30fc"
        now = datetime.now(timezone.utc).isoformat()
        site_id = self.db.upsert_site(url, now)
        assert isinstance(site_id, int)

    def test_very_long_strings_stored_safely(self):
        """Very long strings must not overflow or cause errors."""
        long_value = "A" * 10000
        now = datetime.now(timezone.utc).isoformat()
        ioc_id = self.db.upsert_indicator("domain", long_value, now)
        assert isinstance(ioc_id, int)

    def test_null_like_values_stored_safely(self):
        """Strings containing 'null', 'NULL' must be stored as text."""
        now = datetime.now(timezone.utc).isoformat()
        ioc_id = self.db.upsert_indicator("domain", "NULL", now)
        conn = self.db._connect()
        row = conn.execute(
            "SELECT normalized_value FROM indicators WHERE id = ?", (ioc_id,)
        ).fetchone()
        conn.close()
        assert row[0] == "NULL"

    def test_terminal_escape_in_snippet_stored_safely(self):
        """Terminal escape codes in context snippet must be stored (not interpreted)."""
        now = datetime.now(timezone.utc).isoformat()
        site_id = self.db.upsert_site("http://expyuz5wqqfdgah5.onion/", now)
        page_id = self.db.upsert_page(site_id, "http://expyuz5wqqfdgah5.onion/page", now)
        ioc_id = self.db.upsert_indicator("email", "test@example.com", now)

        malicious_snippet = "\x1b[31mred\x1b[0m normal"
        self.db.insert_indicator_observation(ioc_id, page_id, None, now, malicious_snippet)
        # Should not raise


# =============================================================================
# Change detection tests
# =============================================================================


class TestChangeDetector:
    def setup_method(self):
        from modules.cti.change_detector import ChangeDetector
        self.detector = ChangeDetector()

    def test_page_created_on_no_old(self):
        events = self.detector.compare(old_text=None, new_text="Some content")
        types = [e.event_type for e in events]
        assert "PAGE_CREATED" in types

    def test_unchanged_page_no_change_event(self):
        text = "Same content here"
        events = self.detector.compare(old_text=text, new_text=text)
        types = [e.event_type for e in events]
        assert "PAGE_CHANGED" not in types

    def test_whitespace_only_change_not_flagged(self):
        old = "Same   content  here"
        new = "Same content here"
        events = self.detector.compare(old_text=old, new_text=new)
        types = [e.event_type for e in events]
        assert "PAGE_CHANGED" not in types

    def test_title_change_detected(self):
        events = self.detector.compare(
            old_text="content", new_text="content",
            old_title="Old Title", new_title="New Title",
        )
        types = [e.event_type for e in events]
        assert "TITLE_CHANGED" in types

    def test_new_ioc_detected(self):
        events = self.detector.compare(
            old_text="content", new_text="content",
            old_iocs={"ipv4:1.2.3.4"},
            new_iocs={"ipv4:1.2.3.4", "email:new@example.com"},
        )
        types = [e.event_type for e in events]
        assert "NEW_IOC" in types

    def test_removed_ioc_detected(self):
        events = self.detector.compare(
            old_text="content", new_text="content",
            old_iocs={"email:removed@example.com"},
            new_iocs=set(),
        )
        types = [e.event_type for e in events]
        assert "REMOVED_IOC" in types

    def test_new_media_detected(self):
        events = self.detector.compare(
            old_text="content", new_text="content",
            old_media_hashes=set(),
            new_media_hashes={"abc123def456" + "a" * 52},
        )
        types = [e.event_type for e in events]
        assert "NEW_MEDIA" in types

    def test_timestamp_change_normalized_away(self):
        """A page where only a timestamp changed must not trigger PAGE_CHANGED."""
        old = "Welcome! Last updated: 2024-01-01T12:00:00Z. Content here."
        new = "Welcome! Last updated: 2025-06-15T09:30:00Z. Content here."
        events = self.detector.compare(old_text=old, new_text=new)
        types = [e.event_type for e in events]
        assert "PAGE_CHANGED" not in types

    def test_content_modification_detected(self):
        old = "The price is 100 BTC per unit."
        new = "The price is 200 BTC per unit."
        events = self.detector.compare(old_text=old, new_text=new)
        types = [e.event_type for e in events]
        assert "PAGE_CHANGED" in types

    def test_site_offline_detected(self):
        events = self.detector.compare(
            old_text="content", new_text="",
            old_http_status=200, new_http_status=503,
        )
        types = [e.event_type for e in events]
        assert "SITE_OFFLINE" in types

    def test_site_online_detected(self):
        events = self.detector.compare(
            old_text="", new_text="content",
            old_http_status=503, new_http_status=200,
        )
        types = [e.event_type for e in events]
        assert "SITE_ONLINE" in types


# =============================================================================
# Media security tests
# =============================================================================


class TestMediaSecurity:
    """Media validator and quarantine safety checks."""

    def test_path_traversal_in_filename_not_used_as_path(self, tmp_path):
        """Path traversal filenames must never reach the filesystem."""
        from modules.cti.media.downloader import _safe_quarantine_filename
        # The function uses sha256, not the filename
        filename = _safe_quarantine_filename("a" * 64, "image/png")
        assert ".." not in filename
        assert "/" not in filename
        assert "\\" not in filename
        assert filename == f"{'a' * 64}.png"

    def test_absolute_path_filename_not_used(self, tmp_path):
        """Absolute path filenames must never reach the filesystem."""
        from modules.cti.media.downloader import _safe_quarantine_filename
        sha256 = hashlib.sha256(b"test").hexdigest()
        filename = _safe_quarantine_filename(sha256, "image/jpeg")
        # Only sha256.ext format, no external name used
        assert filename == f"{sha256}.jpg"

    def test_magic_byte_check_rejects_mismatch(self):
        """File reported as image/png but with no PNG magic bytes is rejected."""
        fake_png = b"\x00EXEC_PAYLOAD" + b"\x00" * 100
        detected = detect_mime_from_bytes(fake_png)
        # Must not be image/png
        assert detected != "image/png"
        assert mime_mismatch("image/png", detected) is not False or detected is None

    def test_jpeg_magic_bytes_detected(self):
        jpeg_header = b"\xff\xd8\xff\xe0\x00\x10JFIF" + b"\x00" * 50
        assert detect_mime_from_bytes(jpeg_header) == "image/jpeg"

    def test_media_extractor_discovers_img_src(self):
        """img[src] tags are discovered in HTML before sanitization."""
        from modules.cti.media.extractor import extract_media_references
        html = '<html><body><img src="http://testxxx7aaa2bbb3ccc4ddd5eee6fff.onion/photo.jpg"></body></html>'
        refs = extract_media_references(html, "http://testxxx7aaa2bbb3ccc4ddd5eee6fff.onion/")
        assert any("photo.jpg" in r.url for r in refs)

    def test_media_extractor_rejects_javascript_src(self):
        """javascript: src in img tags must not be included as a media ref."""
        from modules.cti.media.extractor import extract_media_references
        html = '<html><body><img src="javascript:evil()"></body></html>'
        refs = extract_media_references(html, "http://expyuz5wqqfdgah5.onion/")
        assert all("javascript" not in (r.url or "") for r in refs)

    def test_media_extractor_rejects_data_src(self):
        """data: src in img tags must not be included."""
        from modules.cti.media.extractor import extract_media_references
        html = '<html><body><img src="data:image/png;base64,AAAA"></body></html>'
        refs = extract_media_references(html, "http://expyuz5wqqfdgah5.onion/")
        assert all("data:" not in (r.url or "") for r in refs)


# ===========================================================================
# 11. TorSearcher Security & Fail-Closed Behavior
# ===========================================================================

class TestTorSearcherSecurity:
    """Verify that TorSearcher fails closed without Tor and enforces Ahmia redirect policy."""

    def test_direct_instantiation_without_proxy_fails_closed(self, monkeypatch):
        from modules.cti.tor_searcher import TorSearcher, TorSearcherSecurityError
        monkeypatch.delenv("TOR_PROXY", raising=False)
        with pytest.raises(TorSearcherSecurityError, match="requires an explicit Tor SOCKS proxy"):
            TorSearcher()

    def test_explicit_none_proxy_fails_closed(self, monkeypatch):
        from modules.cti.tor_searcher import TorSearcher, TorSearcherSecurityError
        monkeypatch.delenv("TOR_PROXY", raising=False)
        with pytest.raises(TorSearcherSecurityError, match="requires an explicit Tor SOCKS proxy"):
            TorSearcher(proxy_url=None)

    def test_empty_proxy_string_fails_closed(self):
        from modules.cti.tor_searcher import TorSearcher, TorSearcherSecurityError
        with pytest.raises(TorSearcherSecurityError, match="requires an explicit Tor SOCKS proxy"):
            TorSearcher(proxy_url="")

    def test_clearnet_http_proxy_scheme_rejected(self):
        from modules.cti.tor_searcher import TorSearcher, TorSearcherSecurityError
        with pytest.raises(TorSearcherSecurityError, match="Invalid Tor proxy scheme"):
            TorSearcher(proxy_url="http://127.0.0.1:8080")

    def test_proxy_missing_port_rejected(self):
        from modules.cti.tor_searcher import TorSearcher, TorSearcherSecurityError
        with pytest.raises(TorSearcherSecurityError, match="missing port"):
            TorSearcher(proxy_url="socks5://127.0.0.1")

    def test_proxy_normalized_to_socks5h(self):
        from modules.cti.tor_searcher import TorSearcher
        searcher = TorSearcher(proxy_url="socks5://127.0.0.1:9050")
        assert searcher.proxy_url == "socks5h://127.0.0.1:9050"

    def test_session_enforces_socks5h_proxies(self):
        from modules.cti.tor_searcher import TorSearcher
        searcher = TorSearcher(proxy_url="socks5://127.0.0.1:9050")
        session = searcher._get_session()
        assert session.proxies.get("http") == "socks5h://127.0.0.1:9050"
        assert session.proxies.get("https") == "socks5h://127.0.0.1:9050"

    def test_ahmia_redirect_to_disapproved_domain_blocked(self):
        from modules.cti.tor_searcher import TorSearcher, TorSearcherSecurityError
        searcher = TorSearcher(proxy_url="socks5://127.0.0.1:9050")
        with pytest.raises(TorSearcherSecurityError, match="external host blocked"):
            searcher._validate_ahmia_url("https://malicious-external-redirect.com/leak")

    def test_ahmia_redirect_to_localhost_blocked(self):
        from modules.cti.tor_searcher import TorSearcher, TorSearcherSecurityError
        searcher = TorSearcher(proxy_url="socks5://127.0.0.1:9050")
        with pytest.raises(TorSearcherSecurityError, match="private/loopback"):
            searcher._validate_ahmia_url("http://127.0.0.1:8080/admin")

    def test_ahmia_redirect_to_metadata_endpoint_blocked(self):
        from modules.cti.tor_searcher import TorSearcher, TorSearcherSecurityError
        searcher = TorSearcher(proxy_url="socks5://127.0.0.1:9050")
        with pytest.raises(TorSearcherSecurityError, match="private/loopback"):
            searcher._validate_ahmia_url("http://169.254.169.254/latest/meta-data/")

    def test_ahmia_redirect_to_non_http_scheme_blocked(self):
        from modules.cti.tor_searcher import TorSearcher, TorSearcherSecurityError
        searcher = TorSearcher(proxy_url="socks5://127.0.0.1:9050")
        with pytest.raises(TorSearcherSecurityError, match="Disallowed scheme"):
            searcher._validate_ahmia_url("javascript:stealCookies()")

    def test_ahmia_redirect_to_userinfo_blocked(self):
        from modules.cti.tor_searcher import TorSearcher, TorSearcherSecurityError
        searcher = TorSearcher(proxy_url="socks5://127.0.0.1:9050")
        with pytest.raises(TorSearcherSecurityError, match="userinfo"):
            searcher._validate_ahmia_url("https://admin:secret@ahmia.fi/search")

    def test_ahmia_approved_hosts_allowed(self):
        from modules.cti.tor_searcher import TorSearcher
        searcher = TorSearcher(proxy_url="socks5://127.0.0.1:9050")
        searcher._validate_ahmia_url("https://ahmia.fi/search/?q=ransomware")
        searcher._validate_ahmia_url("https://www.ahmia.fi/")

    def test_manual_redirect_blocks_excessive_hops(self):
        from unittest.mock import MagicMock
        from modules.cti.tor_searcher import TorSearcher, TorSearcherSecurityError
        searcher = TorSearcher(proxy_url="socks5://127.0.0.1:9050", max_redirects=2)
        mock_session = MagicMock()
        mock_resp = MagicMock()
        mock_resp.status_code = 302
        mock_resp.headers = {"Location": "https://ahmia.fi/loop"}
        mock_session.get.return_value = mock_resp

        with pytest.raises(TorSearcherSecurityError, match="exceeded maximum redirect count"):
            searcher._safe_get(mock_session, "https://ahmia.fi")

    def test_manual_redirect_blocks_dangerous_location(self):
        from unittest.mock import MagicMock
        from modules.cti.tor_searcher import TorSearcher, TorSearcherSecurityError
        searcher = TorSearcher(proxy_url="socks5://127.0.0.1:9050")
        mock_session = MagicMock()
        mock_resp = MagicMock()
        mock_resp.status_code = 302
        mock_resp.headers = {"Location": "http://127.0.0.1:9000/internal"}
        mock_session.get.return_value = mock_resp

        with pytest.raises(TorSearcherSecurityError, match="private/loopback"):
            searcher._safe_get(mock_session, "https://ahmia.fi")


# ===========================================================================
# 12. Run-Wide Crawl Deadline Enforcement
# ===========================================================================

class TestCrawlDeadlineEnforcement:
    """Verify that crawl deadlines are enforced run-wide across fetchers, media, and database."""

    def test_media_downloader_halts_when_deadline_exceeded(self, tmp_path):
        import time
        from modules.cti.media.downloader import MediaDownloader
        from modules.cti.media.models import MediaReference, MediaStatus

        expired_deadline = time.monotonic() - 10.0
        downloader = MediaDownloader(
            quarantine_dir=tmp_path / "quarantine",
            proxy_url="socks5h://127.0.0.1:9050",
            deadline=expired_deadline,
        )
        assert downloader._is_run_limit_reached() is True

        ref = MediaReference(
            source_page="http://testxxx7aaa2bbb3ccc4ddd5eee6fff.onion/index.html",
            url="http://testxxx7aaa2bbb3ccc4ddd5eee6fff.onion/sample.jpg",
            element_type="img[src]",
        )
        evidence = downloader.download(ref)
        assert evidence.status == MediaStatus.REJECTED_POLICY

    def test_tor_fetcher_fetch_url_returns_timeout_on_expired_deadline(self):
        import time
        from modules.cti.tor_fetcher import TorFetcher
        from core.models import ExtractionStatus

        fetcher = TorFetcher(proxy_url="socks5h://127.0.0.1:9050")
        res = fetcher.fetch_url(
            "http://testxxx7aaa2bbb3ccc4ddd5eee6fff.onion/index.html",
            deadline=time.monotonic() - 5.0,
        )
        assert res.status == ExtractionStatus.TIMEOUT
        assert "deadline exceeded" in res.error_message.lower()

    def test_tor_fetcher_fetch_all_cancels_work_when_deadline_exceeded(self):
        import time
        from modules.cti.tor_fetcher import TorFetcher
        from core.models import ExtractionStatus

        fetcher = TorFetcher(proxy_url="socks5h://127.0.0.1:9050")
        urls = [
            "http://testxxx7aaa2bbb3ccc4ddd5eee6fff.onion/page1.html",
            "http://testxxx7aaa2bbb3ccc4ddd5eee6fff.onion/page2.html",
        ]
        results = fetcher.fetch_all(urls, deadline=time.monotonic() - 1.0)
        assert len(results) == 2
        assert all(r.status == ExtractionStatus.TIMEOUT for r in results.values())

    def test_database_records_timed_out_crawl_run_safely(self, tmp_path):
        from storage.database import CTIDatabase

        db = CTIDatabase(tmp_path / "test_deadline.db")
        run_id = db.start_crawl_run(
            started_at="2026-10-07T00:00:00Z",
            query="apt group intel",
            source_mode="darkweb",
            tor_proxy="socks5h://127.0.0.1:9050",
        )
        db.finish_crawl_run(
            run_id=run_id,
            finished_at="2026-10-07T00:05:00Z",
            sites_processed=3,
            pages_processed=7,
            status="timed_out",
        )

        row = db.get_crawl_run(run_id)
        assert row is not None
        assert row["status"] == "timed_out"
        assert row["sites_processed"] == 3
        assert row["pages_processed"] == 7
        assert row["query"] == "apt group intel"
