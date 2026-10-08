"""
IOC validators – type-specific validation using Python stdlib where possible.

Design: validation uses structured checks (ipaddress module for IPs,
regex for CVE with normalization, hex length for hashes, etc.) rather
than trusting regex alone.
"""

import ipaddress
import re
from typing import Optional

# ---------------------------------------------------------------------------
# Compiled regexes
# ---------------------------------------------------------------------------

# CVE – CVE-YYYY-NNNNN (4-digit year, 4-7 digit number)
_CVE_RE = re.compile(r"\bCVE-(\d{4})-(\d{4,7})\b", re.IGNORECASE)

# MD5 – 32 hex chars
_MD5_RE = re.compile(r"\b[0-9a-fA-F]{32}\b")

# SHA1 – 40 hex chars
_SHA1_RE = re.compile(r"\b[0-9a-fA-F]{40}\b")

# SHA256 – 64 hex chars
_SHA256_RE = re.compile(r"\b[0-9a-fA-F]{64}\b")

# Email – RFC5321 simplified (avoids catastrophic backtracking)
_EMAIL_RE = re.compile(
    r"\b[a-zA-Z0-9.!#$%&'*+/=?^_`{|}~-]{1,64}"
    r"@"
    r"[a-zA-Z0-9](?:[a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?"
    r"(?:\.[a-zA-Z0-9](?:[a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?)*"
    r"\.[a-zA-Z]{2,}\b"
)

# Domain – basic pattern (validated further by ipaddress to exclude IPs)
_DOMAIN_RE = re.compile(
    r"\b(?:[a-zA-Z0-9](?:[a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,}\b"
)

# URL – http(s) only
_URL_RE = re.compile(
    r"https?://[^\s\"'<>\[\](){}|\\^`\x00-\x1f]{3,512}"
)

# IPv4 – validated with ipaddress module
_IPV4_CANDIDATE_RE = re.compile(
    r"\b(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})\b"
)

# IPv6 – rough candidate (validated with ipaddress module)
_IPV6_CANDIDATE_RE = re.compile(
    r"\b(?:[0-9a-fA-F]{1,4}:){2,7}[0-9a-fA-F]{1,4}\b"
    r"|\b::(?:[0-9a-fA-F]{1,4}:)*[0-9a-fA-F]{1,4}\b"
    r"|\b[0-9a-fA-F]{1,4}::(?:[0-9a-fA-F]{1,4}:)*[0-9a-fA-F]{1,4}\b"
)

# Bitcoin – Base58Check, starts with 1, 3 or bc1
_BTC_RE = re.compile(r"\b((?:1|3)[a-km-zA-HJ-NP-Z1-9]{25,34}|bc1[a-z0-9]{25,87})\b")

# Ethereum – 0x + 40 hex (checksum-cased or lowercase)
_ETH_RE = re.compile(r"\b0x[0-9a-fA-F]{40}\b")

# Monero – 95-char base58 starting with 4
_XMR_RE = re.compile(r"\b4[0-9A-Za-z]{94}\b")

# Telegram – @username or t.me/username
_TELEGRAM_RE = re.compile(r"(?:@([a-zA-Z0-9_]{5,32})|t\.me/([a-zA-Z0-9_]{5,32}))")

# PGP fingerprint – 40 hex chars, often space-grouped in blocks of 4
_PGP_FP_RE = re.compile(
    r"\b(?:[0-9A-F]{4}\s){9}[0-9A-F]{4}\b"   # space-grouped
    r"|\b[0-9A-F]{40}\b"                       # compact 40 hex
)

# .onion hostnames
_ONION_RE = re.compile(r"\b[a-z2-7]{16}\.onion\b|\b[a-z2-7]{56}\.onion\b", re.IGNORECASE)


# ---------------------------------------------------------------------------
# Private / reserved IP exclusion
# ---------------------------------------------------------------------------

_PRIVATE_NETWORKS = [
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("169.254.0.0/16"),
    ipaddress.ip_network("0.0.0.0/8"),
    ipaddress.ip_network("255.255.255.255/32"),
    ipaddress.ip_network("240.0.0.0/4"),
]

_LOOPBACK = ipaddress.ip_network("127.0.0.0/8")


# ---------------------------------------------------------------------------
# Validators
# ---------------------------------------------------------------------------


def is_valid_ipv4(candidate: str) -> Optional[str]:
    """Return normalized IPv4 string or None. Rejects private/loopback."""
    try:
        addr = ipaddress.IPv4Address(candidate)
        if any(addr in net for net in _PRIVATE_NETWORKS):
            return None
        return str(addr)
    except ValueError:
        return None


def is_valid_ipv6(candidate: str) -> Optional[str]:
    """Return normalized IPv6 string or None. Rejects private/loopback."""
    try:
        addr = ipaddress.IPv6Address(candidate)
        if addr.is_private or addr.is_loopback or addr.is_link_local:
            return None
        return str(addr)
    except ValueError:
        return None


def is_valid_domain(candidate: str) -> Optional[str]:
    """
    Return normalized domain or None.
    Excludes pure IPs, .onion addresses (handled separately),
    and TLDs that are too short to be meaningful.
    """
    if not candidate or len(candidate) > 253:
        return None
    lower = candidate.lower().rstrip(".")

    # Exclude .onion (tracked separately)
    if lower.endswith(".onion"):
        return None

    # Exclude if it looks like an IP
    try:
        ipaddress.ip_address(lower)
        return None
    except ValueError:
        pass

    parts = lower.split(".")
    if len(parts) < 2:
        return None
    tld = parts[-1]
    if len(tld) < 2:
        return None

    return lower


def is_valid_hash_sha256(candidate: str) -> Optional[str]:
    """Return normalized (lower) SHA256 or None."""
    if len(candidate) != 64:
        return None
    try:
        int(candidate, 16)
        return candidate.lower()
    except ValueError:
        return None


def is_valid_hash_sha1(candidate: str) -> Optional[str]:
    """Return normalized (lower) SHA1 or None."""
    if len(candidate) != 40:
        return None
    try:
        int(candidate, 16)
        return candidate.lower()
    except ValueError:
        return None


def is_valid_hash_md5(candidate: str) -> Optional[str]:
    """Return normalized (lower) MD5 or None. Distinguishes from SHA1/SHA256."""
    if len(candidate) != 32:
        return None
    try:
        int(candidate, 16)
        return candidate.lower()
    except ValueError:
        return None


def normalize_cve(candidate: str) -> Optional[str]:
    """Return normalized CVE-YYYY-NNNNN or None."""
    m = _CVE_RE.fullmatch(candidate.strip())
    if m:
        return f"CVE-{m.group(1)}-{m.group(2)}"
    # Also match without "CVE-" prefix
    m2 = re.fullmatch(r"(\d{4})-(\d{4,7})", candidate.strip())
    if m2:
        return f"CVE-{m2.group(1)}-{m2.group(2)}"
    return None


def is_valid_email(candidate: str) -> Optional[str]:
    """Return normalized (lower) email or None."""
    if len(candidate) > 320:
        return None
    m = _EMAIL_RE.fullmatch(candidate.strip())
    if m:
        return candidate.strip().lower()
    return None


def is_valid_btc(candidate: str) -> Optional[str]:
    """Return BTC address or None (basic structural check only)."""
    m = _BTC_RE.fullmatch(candidate.strip())
    if m:
        return candidate.strip()
    return None


def is_valid_eth(candidate: str) -> Optional[str]:
    """Return Ethereum address or None."""
    m = _ETH_RE.fullmatch(candidate.strip())
    if m:
        return candidate.strip().lower()
    return None


def is_valid_xmr(candidate: str) -> Optional[str]:
    """Return Monero address or None."""
    m = _XMR_RE.fullmatch(candidate.strip())
    if m:
        return candidate.strip()
    return None


def is_valid_onion_ioc(candidate: str) -> Optional[str]:
    """Return normalized .onion hostname or None."""
    lower = candidate.strip().lower()
    if _ONION_RE.fullmatch(lower):
        return lower
    return None
