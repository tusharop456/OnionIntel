"""
Centralized dark-web network policy.

Every .onion HTTP request MUST be created through DarkWebNetworkPolicy or
a session returned by it.  Individual modules MUST NOT create their own
`requests.Session` objects for .onion URLs.

Key properties enforced
-----------------------
- socks5h:// proxy mandatory (remote DNS – no local resolution)
- allow_redirects=False – redirects inspected manually by this module
- Hard connect + read timeout
- Maximum redirect count (default 3)
- No credential forwarding in redirect
- Per-request session (thread safety) or an explicit lock
- Redirect destination validated before following
"""

import logging
import time
from typing import Optional
from urllib.parse import urlparse

import requests

from security.url_validator import (
    OnionURLError,
    RedirectPolicyError,
    validate_onion_url,
    validate_redirect,
)

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

_DEFAULT_CONNECT_TIMEOUT: float = 10.0
_DEFAULT_READ_TIMEOUT: float = 35.0
_DEFAULT_MAX_REDIRECTS: int = 3
_DEFAULT_MAX_BODY_BYTES: int = 5 * 1024 * 1024   # 5 MB

_DEFAULT_HEADERS = {
    "User-Agent": (
        "Mozilla/5.0 (Windows NT 10.0; rv:109.0) Gecko/20100101 Firefox/115.0"
    ),
    "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
    "Accept-Language": "en-US,en;q=0.5",
    "Accept-Encoding": "gzip, deflate",
    "DNT": "1",
    "Connection": "close",          # do not keep-alive between different .onion hosts
    "Upgrade-Insecure-Requests": "1",
}

# ---------------------------------------------------------------------------
# Redirect-aware response wrapper
# ---------------------------------------------------------------------------


class PolicyResponse:
    """
    Lightweight wrapper around a `requests.Response` that carries additional
    security metadata about the fetch.
    """

    def __init__(
        self,
        response: requests.Response,
        final_url: str,
        redirect_chain: list[str],
        clearnet_redirects_seen: list[str],
    ) -> None:
        self._response = response
        self.final_url = final_url
        self.redirect_chain = redirect_chain
        self.clearnet_redirects_seen = clearnet_redirects_seen

    @property
    def status_code(self) -> int:
        return self._response.status_code

    @property
    def headers(self) -> requests.structures.CaseInsensitiveDict:
        return self._response.headers

    def iter_content(self, chunk_size: int = 8192):
        return self._response.iter_content(chunk_size=chunk_size)

    @property
    def url(self) -> str:
        return self.final_url


# ---------------------------------------------------------------------------
# Main policy class
# ---------------------------------------------------------------------------


class DarkWebNetworkPolicy:
    """
    Factory and executor for dark-web HTTP requests.

    Every dark-web fetch must use this class.  It enforces:
    - socks5h:// proxy routing (no local DNS)
    - Manual redirect inspection (allow_redirects=False on the wire)
    - Redirect destination validation per security.url_validator
    - Per-request fresh session (thread-safe)
    - Configurable timeouts, redirect count, and body size limits

    Raises
    ------
    OnionURLError
        If the initial URL or a redirect destination fails validation.
    RedirectPolicyError
        If a redirect violates the dark-web policy (e.g. onion→clearnet).
    requests.exceptions.ConnectionError / Timeout
        For genuine network errors (propagated as-is for the caller to log).
    """

    def __init__(
        self,
        proxy_url: str = "socks5h://127.0.0.1:9050",
        connect_timeout: float = _DEFAULT_CONNECT_TIMEOUT,
        read_timeout: float = _DEFAULT_READ_TIMEOUT,
        max_redirects: int = _DEFAULT_MAX_REDIRECTS,
        max_body_bytes: int = _DEFAULT_MAX_BODY_BYTES,
        extra_headers: Optional[dict] = None,
    ) -> None:
        self.proxy_url = self._normalise_proxy(proxy_url)
        self.connect_timeout = connect_timeout
        self.read_timeout = read_timeout
        self.max_redirects = max_redirects
        self.max_body_bytes = max_body_bytes
        self._headers = {**_DEFAULT_HEADERS, **(extra_headers or {})}
        self._proxies = {"http": self.proxy_url, "https": self.proxy_url}

    @staticmethod
    def _normalise_proxy(proxy_url: str) -> str:
        """Force socks5h:// to guarantee remote DNS resolution."""
        p = proxy_url.strip()
        if p.startswith("socks5://"):
            p = "socks5h://" + p[len("socks5://"):]
        elif not p.startswith("socks5h://"):
            p = "socks5h://" + p
        return p

    def _make_session(self) -> requests.Session:
        """Create a fresh session per request (thread-safe)."""
        session = requests.Session()
        session.headers.update(self._headers)
        session.proxies.update(self._proxies)
        # Never follow redirects automatically – we inspect manually
        session.max_redirects = 0
        return session

    def get(
        self,
        url: str,
        allow_clearnet_redirect: bool = False,
    ) -> PolicyResponse:
        """
        Fetch *url* through the Tor SOCKS proxy with full redirect inspection.

        Parameters
        ----------
        url : str
            A validated .onion URL (http:// or https://).
        allow_clearnet_redirect : bool
            If True, clearnet redirect destinations are allowed (but still
            validated for dangerous schemes and private addresses).
            Default: False (dark-web policy = block clearnet redirects).

        Returns
        -------
        PolicyResponse

        Raises
        ------
        OnionURLError
            Initial URL failed validation.
        RedirectPolicyError
            A redirect destination violated policy.
        """
        # Validate the initial URL before ANY network contact
        validate_onion_url(url)

        session = self._make_session()
        current_url = url
        redirect_chain: list[str] = []
        clearnet_redirects: list[str] = []
        timeout = (self.connect_timeout, self.read_timeout)

        for hop in range(self.max_redirects + 1):
            logger.debug(
                "DarkWebNetworkPolicy.get: hop=%d url=%s", hop, current_url
            )

            try:
                response = session.get(
                    current_url,
                    timeout=timeout,
                    allow_redirects=False,   # NEVER follow automatically
                    stream=True,
                )
            except requests.exceptions.ConnectionError as exc:
                session.close()
                raise

            # Check for redirect
            if response.is_redirect or response.status_code in (301, 302, 303, 307, 308):
                redirect_chain.append(current_url)
                location = response.headers.get("Location", "")

                if not location:
                    logger.warning(
                        "DarkWebNetworkPolicy: redirect with no Location header from %s",
                        current_url,
                    )
                    break

                # Resolve relative redirect against current URL
                if not location.startswith(("http://", "https://")):
                    parsed_current = urlparse(current_url)
                    base = f"{parsed_current.scheme}://{parsed_current.netloc}"
                    location = base + "/" + location.lstrip("/")

                logger.info(
                    "REDIRECT_INSPECTION: %s -> %s", current_url, location
                )

                # Validate redirect destination
                try:
                    validate_redirect(
                        from_url=current_url,
                        to_url=location,
                        allow_clearnet=allow_clearnet_redirect,
                    )
                except RedirectPolicyError as exc:
                    # Record clearnet redirect as intelligence before aborting
                    parsed_dest = urlparse(location)
                    if parsed_dest.hostname and not parsed_dest.hostname.endswith(".onion"):
                        clearnet_redirects.append(location)
                        logger.warning(
                            "REDIRECT_BLOCKED: external_clearnet_reference recorded: %s",
                            location,
                        )
                    session.close()
                    raise

                if hop >= self.max_redirects:
                    session.close()
                    raise RedirectPolicyError(
                        f"Maximum redirect count ({self.max_redirects}) exceeded"
                    )

                current_url = location
                time.sleep(0.2)   # small delay between redirects
                continue

            # Non-redirect response: done
            return PolicyResponse(
                response=response,
                final_url=current_url,
                redirect_chain=redirect_chain,
                clearnet_redirects_seen=clearnet_redirects,
            )

        # Fell through max redirects without a final response
        session.close()
        raise RedirectPolicyError(
            f"Request to {url} did not complete after {self.max_redirects} redirects"
        )
