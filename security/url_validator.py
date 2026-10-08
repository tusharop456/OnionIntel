"""
URL validation for the CTI dark-web pipeline.

All URL validation operates on parsed URL *components* – never substring
matching – to prevent parser-confusion attacks.

Public API
----------
validate_onion_url(url)  -> None (raises OnionURLError on failure)
validate_redirect(from_url, to_url, policy) -> None (raises RedirectPolicyError)
"""

import ipaddress
import logging
import re
from typing import Optional
from urllib.parse import urlparse

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Exceptions
# ---------------------------------------------------------------------------


class OnionURLError(ValueError):
    """Raised when a URL fails .onion security validation."""


class RedirectPolicyError(ValueError):
    """Raised when a redirect destination violates dark-web network policy."""


# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

# Valid .onion hostname patterns:
#   v2 = 16 base32 chars (deprecated but still seen)
#   v3 = 56 base32 chars
_ONION_HOSTNAME_RE = re.compile(
    r"^[a-z2-7]{16}\.onion$|^[a-z2-7]{56}\.onion$",
    re.IGNORECASE,
)

# Schemes that are unconditionally rejected for any network request
_REJECTED_SCHEMES = frozenset({
    "javascript", "vbscript", "data", "blob", "file",
    "ftp", "ftps", "about", "jar", "ms-its",
})

# Allowed schemes for .onion fetches
_ALLOWED_ONION_SCHEMES = frozenset({"http", "https"})

# Private / loopback / link-local / metadata CIDR ranges
_PRIVATE_NETWORKS = [
    ipaddress.ip_network("127.0.0.0/8"),       # loopback
    ipaddress.ip_network("::1/128"),            # IPv6 loopback
    ipaddress.ip_network("10.0.0.0/8"),         # RFC1918
    ipaddress.ip_network("172.16.0.0/12"),      # RFC1918
    ipaddress.ip_network("192.168.0.0/16"),     # RFC1918
    ipaddress.ip_network("169.254.0.0/16"),     # link-local
    ipaddress.ip_network("fe80::/10"),          # IPv6 link-local
    ipaddress.ip_network("fc00::/7"),           # IPv6 ULA
    ipaddress.ip_network("100.64.0.0/10"),      # RFC6598 shared
    ipaddress.ip_network("198.18.0.0/15"),      # RFC2544 benchmarking
    ipaddress.ip_network("240.0.0.0/4"),        # reserved
    ipaddress.ip_network("0.0.0.0/8"),          # unspecified
    ipaddress.ip_network("169.254.169.254/32"), # AWS/GCP metadata
    ipaddress.ip_network("fd00:ec2::254/128"),  # GCP metadata
]

# Localhost aliases that bypass IP-based checks
_LOCALHOST_NAMES = frozenset({
    "localhost",
    "localhost.localdomain",
    "ip6-localhost",
    "ip6-loopback",
})

# Control characters and null bytes that must not appear in URLs
_CONTROL_CHAR_RE = re.compile(r"[\x00-\x1f\x7f]")


# ---------------------------------------------------------------------------
# Internal helpers
# ---------------------------------------------------------------------------


def _reject_control_chars(url: str) -> None:
    """Raise OnionURLError if url contains control chars or null bytes."""
    if _CONTROL_CHAR_RE.search(url):
        raise OnionURLError(
            f"URL contains control characters or null bytes: {url!r}"
        )


def _is_private_ip(hostname: str) -> bool:
    """Return True if hostname resolves to a private/loopback/metadata address."""
    if not hostname:
        return False
    if hostname.lower() in _LOCALHOST_NAMES:
        return True
    # Strip IPv6 brackets
    host = hostname.strip("[]")
    try:
        addr = ipaddress.ip_address(host)
        return any(addr in net for net in _PRIVATE_NETWORKS)
    except ValueError:
        return False


def _parse_scheme(url: str) -> str:
    """Return lowercase scheme from url, or empty string."""
    try:
        parsed = urlparse(url)
        return (parsed.scheme or "").lower()
    except Exception:
        return ""


# ---------------------------------------------------------------------------
# Primary validation functions
# ---------------------------------------------------------------------------


def validate_onion_url(url: str) -> None:
    """
    Validate that *url* is a well-formed, safe .onion URL suitable for
    submission to the Tor fetcher.

    Raises OnionURLError (a ValueError subclass) on any violation.

    Checks performed (in order):
    1.  Not empty / not a string
    2.  No control characters / null bytes
    3.  Scheme is http or https (NOT file/ftp/data/javascript/…)
    4.  Has a netloc / hostname component
    5.  No userinfo (user:pass@ in URL) – credential injection attack
    6.  Hostname matches v2 or v3 .onion pattern
    7.  Hostname is not a private/loopback/metadata IP (belt-and-suspenders)
    8.  Port, if present, is a positive integer ≤ 65535
    """
    if not url or not isinstance(url, str):
        raise OnionURLError("URL must be a non-empty string")

    url = url.strip()
    _reject_control_chars(url)

    try:
        parsed = urlparse(url)
    except Exception as exc:
        raise OnionURLError(f"URL could not be parsed: {exc}") from exc

    scheme = (parsed.scheme or "").lower()

    # 1. Reject dangerous schemes immediately
    if scheme in _REJECTED_SCHEMES:
        logger.warning("UNSUPPORTED_PROTOCOL: rejected scheme '%s' in URL", scheme)
        raise OnionURLError(f"Scheme '{scheme}' is not permitted for .onion requests")

    # 2. Only http/https allowed
    if scheme not in _ALLOWED_ONION_SCHEMES:
        raise OnionURLError(
            f"Only http:// and https:// are allowed for .onion URLs; got '{scheme}://'"
        )

    # 3. Must have a netloc
    if not parsed.netloc:
        raise OnionURLError("URL has no hostname component")

    # 4. Reject userinfo (user:pass@host credential embedding)
    if parsed.username or parsed.password:
        raise OnionURLError("URL contains username/password – rejected")

    hostname = (parsed.hostname or "").lower()
    if not hostname:
        raise OnionURLError("URL has an empty hostname")

    # 5. Hostname must be a valid .onion address
    if not _ONION_HOSTNAME_RE.match(hostname):
        logger.warning(
            "INVALID_ONION_REJECTED: '%s' is not a valid v2/v3 .onion hostname", hostname
        )
        raise OnionURLError(
            f"Hostname '{hostname}' is not a valid .onion address"
        )

    # 6. Belt-and-suspenders: .onion addresses should never be private IPs,
    #    but if something strange is presented, catch it
    if _is_private_ip(hostname):
        logger.warning("PRIVATE_ADDRESS_REJECTED: '%s'", hostname)
        raise OnionURLError(f"Hostname '{hostname}' resolves to a private address")

    # 7. Validate port
    try:
        if parsed.port is not None:
            port = parsed.port
            if not (1 <= port <= 65535):
                raise OnionURLError(f"Invalid port number: {port}")
    except ValueError as exc:
        raise OnionURLError(f"Invalid port number: {exc}") from exc

    logger.debug("validate_onion_url: accepted '%s'", url)


def validate_redirect(
    from_url: str,
    to_url: str,
    allow_clearnet: bool = False,
) -> None:
    """
    Validate a redirect destination from a dark-web request.

    Default dark-web policy:
    - Reject ALL non-.onion destinations (onion→clearnet = blocked)
    - Reject localhost / private network targets
    - Reject dangerous schemes
    - Reject control characters in redirect URL
    - Log the redirect as evidence before making a policy decision

    Parameters
    ----------
    from_url : str
        The URL that issued the redirect.
    to_url : str
        The redirect destination to validate.
    allow_clearnet : bool
        If True, clearnet (non-.onion) redirects are allowed but still
        validated for dangerous schemes and private addresses.
        Default: False (dark-web default = reject clearnet redirects).

    Raises
    ------
    RedirectPolicyError
        If the redirect destination violates policy.
    """
    if not to_url or not isinstance(to_url, str):
        raise RedirectPolicyError("Redirect destination is empty")

    to_url = to_url.strip()
    _reject_control_chars(to_url)

    try:
        parsed = urlparse(to_url)
    except Exception as exc:
        raise RedirectPolicyError(
            f"Redirect destination could not be parsed: {exc}"
        ) from exc

    scheme = (parsed.scheme or "").lower()
    hostname = (parsed.hostname or "").lower()

    logger.info(
        "REDIRECT_INSPECTION: %s -> %s (scheme=%s, host=%s)",
        from_url,
        to_url,
        scheme,
        hostname,
    )

    # 1. Always reject dangerous/non-HTTP schemes in redirects
    if scheme in _REJECTED_SCHEMES:
        logger.warning(
            "REDIRECT_BLOCKED: dangerous scheme '%s' in redirect from %s to %s",
            scheme,
            from_url,
            to_url,
        )
        raise RedirectPolicyError(
            f"Redirect to dangerous scheme '{scheme}' blocked from {from_url}"
        )

    if scheme not in _ALLOWED_ONION_SCHEMES:
        raise RedirectPolicyError(
            f"Redirect scheme '{scheme}' is not permitted (only http/https)"
        )

    # 2. Reject localhost / private network targets in redirects
    if _is_private_ip(hostname):
        logger.warning(
            "REDIRECT_BLOCKED: private/local address '%s' in redirect from %s",
            hostname,
            from_url,
        )
        raise RedirectPolicyError(
            f"Redirect to private/localhost address '{hostname}' blocked "
            f"(SSRF prevention) from {from_url}"
        )

    # 3. Reject userinfo in redirect URL
    if parsed.username or parsed.password:
        raise RedirectPolicyError(
            "Redirect destination contains username/password – rejected"
        )

    # 4. Dark-web default: reject clearnet redirects from .onion sources
    is_onion = _ONION_HOSTNAME_RE.match(hostname)
    if not is_onion and not allow_clearnet:
        logger.warning(
            "REDIRECT_BLOCKED: onion-to-clearnet redirect from %s to %s "
            "recorded as external_clearnet_reference",
            from_url,
            to_url,
        )
        raise RedirectPolicyError(
            f"Redirect from .onion to clearnet host '{hostname}' blocked. "
            f"Destination recorded as 'external_clearnet_reference'. "
            f"Use allow_clearnet=True in a separate policy-controlled workflow."
        )

    logger.debug("validate_redirect: redirect accepted %s -> %s", from_url, to_url)


def is_onion_hostname(hostname: str) -> bool:
    """Return True if hostname is a valid .onion address (no scheme required)."""
    return bool(_ONION_HOSTNAME_RE.match((hostname or "").lower()))
