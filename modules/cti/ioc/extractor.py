"""
IOC extractor – candidate extraction + validation + deduplication pipeline.

Pipeline:
  raw text
    → regex-based candidate extraction
    → type-specific validation (stdlib + structured checks)
    → normalization
    → deduplication
    → IOCRecord list

Notes
-----
- Does NOT rely exclusively on regex for validation.
- IPv4/IPv6 validated with Python's ipaddress module.
- Hash candidates filtered by exact hex length.
- Rejects obviously false-positive hex strings (e.g., git commit SHAs
  that appear adjacent to word chars).
- Context snippets sanitized and size-limited before storage.
"""

import logging
import re
from typing import Optional
from urllib.parse import urlparse

from modules.cti.ioc.models import IOCRecord, IOCType
from modules.cti.ioc.validators import (
    _BTC_RE, _CVE_RE, _EMAIL_RE, _ETH_RE, _IPV4_CANDIDATE_RE,
    _IPV6_CANDIDATE_RE, _MD5_RE, _ONION_RE, _PGP_FP_RE, _SHA1_RE,
    _SHA256_RE, _TELEGRAM_RE, _URL_RE, _XMR_RE,
    is_valid_btc, is_valid_domain, is_valid_email, is_valid_eth,
    is_valid_hash_md5, is_valid_hash_sha1, is_valid_hash_sha256,
    is_valid_ipv4, is_valid_ipv6, is_valid_onion_ioc, is_valid_xmr,
    normalize_cve,
)
from security.content_policy import safe_context_snippet

logger = logging.getLogger(__name__)

# Max context snippet stored per IOC observation
_MAX_SNIPPET = 500

# Minimum text length to bother extracting IOCs (performance gate)
_MIN_TEXT_LEN = 10

# Word-boundary context window (chars) around matched indicator
_CONTEXT_WINDOW = 120


def _extract_context(text: str, start: int, end: int) -> str:
    """Extract a sanitized context window around a match."""
    ctx_start = max(0, start - _CONTEXT_WINDOW)
    ctx_end = min(len(text), end + _CONTEXT_WINDOW)
    raw = text[ctx_start:ctx_end]
    return safe_context_snippet(raw, max_len=_MAX_SNIPPET)


class IOCExtractor:
    """
    Extracts and validates indicators of compromise from plain text.

    Usage
    -----
    extractor = IOCExtractor()
    records = extractor.extract(text, source_page=url, source_site=domain)
    """

    def extract(
        self,
        text: str,
        source_page: str = "",
        source_site: str = "",
    ) -> list[IOCRecord]:
        """
        Extract all IOCs from *text*.

        Parameters
        ----------
        text : str
            Plain text content (sanitized HTML text or markdown body).
        source_page : str
            URL of the page the text was sourced from.
        source_site : str
            Root domain / .onion hostname.

        Returns
        -------
        list[IOCRecord]
            Deduplicated list of validated IOC records.
        """
        if not text or len(text) < _MIN_TEXT_LEN:
            return []

        seen: dict[tuple[IOCType, str], IOCRecord] = {}

        def _add(ioc_type: IOCType, raw: str, normalized: str, context: str, confidence: str = "medium") -> None:
            key = (ioc_type, normalized)
            if key not in seen:
                seen[key] = IOCRecord(
                    indicator=raw,
                    indicator_type=ioc_type,
                    normalized_value=normalized,
                    source_page=source_page,
                    source_site=source_site,
                    context_snippet=context,
                    confidence=confidence,
                )

        # ── IPv4 ─────────────────────────────────────────────────────
        for m in _IPV4_CANDIDATE_RE.finditer(text):
            normalized = is_valid_ipv4(m.group())
            if normalized:
                _add(IOCType.IPV4, m.group(), normalized, _extract_context(text, m.start(), m.end()), "high")

        # ── IPv6 ─────────────────────────────────────────────────────
        for m in _IPV6_CANDIDATE_RE.finditer(text):
            normalized = is_valid_ipv6(m.group())
            if normalized:
                _add(IOCType.IPV6, m.group(), normalized, _extract_context(text, m.start(), m.end()), "high")

        # ── .onion addresses (treated as separate IOC type) ──────────
        for m in _ONION_RE.finditer(text):
            normalized = is_valid_onion_ioc(m.group())
            if normalized:
                _add(IOCType.ONION, m.group(), normalized, _extract_context(text, m.start(), m.end()), "high")

        # ── URLs ─────────────────────────────────────────────────────
        for m in _URL_RE.finditer(text):
            raw = m.group().rstrip(".,;:)>\"'")
            try:
                parsed = urlparse(raw)
                if parsed.scheme in ("http", "https") and parsed.netloc:
                    _add(IOCType.URL, raw, raw.lower(), _extract_context(text, m.start(), m.end()), "medium")
            except Exception:
                pass

        # ── Emails ───────────────────────────────────────────────────
        for m in _EMAIL_RE.finditer(text):
            normalized = is_valid_email(m.group())
            if normalized:
                _add(IOCType.EMAIL, m.group(), normalized, _extract_context(text, m.start(), m.end()), "high")

        # ── CVEs ─────────────────────────────────────────────────────
        for m in _CVE_RE.finditer(text):
            normalized = normalize_cve(m.group())
            if normalized:
                _add(IOCType.CVE, m.group(), normalized, _extract_context(text, m.start(), m.end()), "high")

        # ── SHA256 hashes ─────────────────────────────────────────────
        for m in _SHA256_RE.finditer(text):
            raw = m.group()
            # Avoid false-positives: reject if adjacent to non-space word chars
            # that would suggest it's part of a larger token
            start_ok = m.start() == 0 or not text[m.start()-1].isalnum()
            end_ok = m.end() == len(text) or not text[m.end()].isalnum()
            if not (start_ok and end_ok):
                continue
            normalized = is_valid_hash_sha256(raw)
            if normalized:
                _add(IOCType.SHA256, raw, normalized, _extract_context(text, m.start(), m.end()), "high")

        # ── SHA1 hashes (40 hex, not matching SHA256 subsets) ────────
        for m in _SHA1_RE.finditer(text):
            raw = m.group()
            # Skip if this is part of a 64-char hex string (SHA256)
            ctx_pre = text[max(0, m.start()-1):m.start()]
            ctx_post = text[m.end():m.end()+25]
            if ctx_pre and ctx_pre[-1:].isalnum():
                continue
            if re.match(r"^[0-9a-fA-F]{24}", ctx_post):
                continue  # Likely a SHA256 with the first 40 chars
            normalized = is_valid_hash_sha1(raw)
            if normalized:
                _add(IOCType.SHA1, raw, normalized, _extract_context(text, m.start(), m.end()), "medium")

        # ── MD5 hashes (32 hex) ───────────────────────────────────────
        for m in _MD5_RE.finditer(text):
            raw = m.group()
            # Skip if this is the start of a longer hex string
            ctx_pre = text[max(0, m.start()-1):m.start()]
            ctx_post = text[m.end():m.end()+9]
            if ctx_pre and ctx_pre[-1:].isalnum():
                continue
            if re.match(r"^[0-9a-fA-F]{8}", ctx_post):
                continue  # Likely SHA1 or SHA256 prefix
            normalized = is_valid_hash_md5(raw)
            if normalized:
                _add(IOCType.MD5, raw, normalized, _extract_context(text, m.start(), m.end()), "medium")

        # ── Bitcoin addresses ─────────────────────────────────────────
        for m in _BTC_RE.finditer(text):
            normalized = is_valid_btc(m.group())
            if normalized:
                _add(IOCType.BTC, m.group(), normalized, _extract_context(text, m.start(), m.end()), "high")

        # ── Ethereum addresses ────────────────────────────────────────
        for m in _ETH_RE.finditer(text):
            normalized = is_valid_eth(m.group())
            if normalized:
                _add(IOCType.ETH, m.group(), normalized, _extract_context(text, m.start(), m.end()), "high")

        # ── Monero addresses ──────────────────────────────────────────
        for m in _XMR_RE.finditer(text):
            normalized = is_valid_xmr(m.group())
            if normalized:
                _add(IOCType.XMR, m.group(), normalized, _extract_context(text, m.start(), m.end()), "medium")

        # ── Telegram ─────────────────────────────────────────────────
        for m in _TELEGRAM_RE.finditer(text):
            username = m.group(1) or m.group(2)
            if username:
                _add(IOCType.TELEGRAM, m.group(), username.lower(), _extract_context(text, m.start(), m.end()), "medium")

        # ── PGP fingerprints ──────────────────────────────────────────
        for m in _PGP_FP_RE.finditer(text):
            raw = m.group()
            # Normalize: remove spaces, lowercase
            normalized = raw.replace(" ", "").lower()
            if len(normalized) == 40:
                _add(IOCType.PGP_FINGERPRINT, raw, normalized, _extract_context(text, m.start(), m.end()), "medium")

        # ── Domains (last – many false positives, lower confidence) ──
        # Only extract if there's a suspicious context (skip common words)
        _common_tlds = {"com", "net", "org", "io", "co", "uk", "de", "fr", "ru", "cn"}
        for m in re.finditer(
            r"\b(?:[a-zA-Z0-9](?:[a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,}\b",
            text,
        ):
            raw = m.group()
            # Skip if already caught as email, URL, or .onion
            if "@" in text[max(0, m.start()-1):m.start()+1]:
                continue
            if raw.endswith(".onion"):
                continue
            normalized = is_valid_domain(raw)
            if not normalized:
                continue
            tld = normalized.split(".")[-1]
            confidence = "low" if tld in _common_tlds else "medium"
            _add(IOCType.DOMAIN, raw, normalized, _extract_context(text, m.start(), m.end()), confidence)

        results = list(seen.values())
        logger.debug(
            "IOCExtractor: extracted %d unique indicators from %d chars of text",
            len(results),
            len(text),
        )
        return results
