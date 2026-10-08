"""
CTI – Tor Searcher: Safe .onion discovery via Ahmia search gateway.

Architecture
------------
Ahmia (https://ahmia.fi) provides an indexed catalog of Tor hidden services (.onion).
To prevent automated abuse, Ahmia embeds dynamic honeypot/anti-bot parameters in its
homepage search form.

This module:
  1. Obtains the dynamic session/honeypot tokens directly from Ahmia's homepage form.
  2. Queries Ahmia's search endpoint with browser TLS impersonation via curl_cffi.
  3. Unwraps /search/redirect?redirect_url=<onion_url> links.
  4. Validates and deduplicates v2/v3 .onion hostnames.

Security properties
-------------------
* URL allowlist – only accepts .onion hostnames matching v2/v3 base32 patterns.
* Excludes Ahmia's own domain from discovered results.
* Domain deduplication – at most ``max_per_domain`` results per .onion host.
* Ahmia redirect unwrapping – extracts clean canonical .onion destination URLs.
"""

import logging
import os
import re
import time
from typing import Dict, List, Optional
from urllib.parse import parse_qs, unquote, urljoin, urlparse

from bs4 import BeautifulSoup
from curl_cffi import requests as cffi

from core.models import SearchResult
from security.url_validator import _is_private_ip, _reject_control_chars

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Exceptions & Constants
# ---------------------------------------------------------------------------

class TorSearcherSecurityError(RuntimeError):
    """Raised when TorSearcher proxy configuration is missing/invalid or redirect policy is violated."""


AHMIA_BASE_URL = "https://ahmia.fi"
AHMIA_SEARCH_URL = "https://ahmia.fi/search/"

# Approved Ahmia hosts for redirect destination validation
_APPROVED_AHMIA_HOSTS = frozenset({
    "ahmia.fi",
    "www.ahmia.fi",
})

# Strict regex for valid .onion hostnames (16-char v2 or 56-char v3 base32)
_ONION_HOSTNAME_RE = re.compile(
    r"^[a-z2-7]{16}\.onion$|^[a-z2-7]{56}\.onion$",
    re.IGNORECASE,
)

# Known search engine domains to exclude from result discovery
_EXCLUDED_HOSTNAMES = {
    "ahmia.fi",
    "juhanurmihxlp77nkq76byazcldy2hlmovfu2epvl5ankdibsot4csyd.onion",
}

_MAX_ALLOWED_RESULTS = 100
_INTER_REQUEST_DELAY = 1.0  # seconds between pages


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _is_valid_onion_url(url: str) -> bool:
    if not url or not isinstance(url, str):
        return False
    url = url.strip()
    if not url.startswith(("http://", "https://")):
        return False
    try:
        parsed = urlparse(url)
        hostname = (parsed.hostname or "").lower()
        if hostname in _EXCLUDED_HOSTNAMES:
            return False
        return bool(_ONION_HOSTNAME_RE.match(hostname))
    except Exception:
        return False


def _unwrap_ahmia_redirect(raw_href: str) -> Optional[str]:
    """Unwrap destination .onion URL from Ahmia's redirect link."""
    if not raw_href:
        return None
    try:
        if "redirect_url=" in raw_href or "url=" in raw_href:
            parsed = urlparse(raw_href)
            qs = parse_qs(parsed.query)
            target = qs.get("redirect_url", [None])[0] or qs.get("url", [None])[0]
            if target:
                return unquote(target).strip()
        if ".onion" in raw_href:
            return raw_href.strip()
    except Exception:
        pass
    return None


def _extract_onion_domain(url: str) -> str:
    try:
        return (urlparse(url).hostname or url).lower()
    except Exception:
        return url


def _parse_onion_links_from_html(html: str) -> List[dict]:
    """Parse .onion search results from Ahmia HTML."""
    soup = BeautifulSoup(html, "html.parser")
    entries: List[dict] = []

    result_items = soup.select("li.result, .result")
    for item in result_items:
        anchor = item.find("a", href=True)
        if not anchor:
            continue
        onion_url = _unwrap_ahmia_redirect(anchor["href"])
        if not onion_url or not _is_valid_onion_url(onion_url):
            continue

        title = anchor.get_text(strip=True) or ""
        snippet_tag = (
            item.find("p", class_=re.compile(r"description|snippet", re.I)) or
            item.find("p")
        )
        snippet = snippet_tag.get_text(strip=True) if snippet_tag else ""
        entries.append({"url": onion_url, "title": title, "snippet": snippet})

    # Fallback to any anchors if no result containers were matched
    if not entries:
        for anchor in soup.find_all("a", href=True):
            onion_url = _unwrap_ahmia_redirect(anchor["href"])
            if onion_url and _is_valid_onion_url(onion_url):
                title = anchor.get_text(strip=True) or ""
                entries.append({"url": onion_url, "title": title, "snippet": ""})

    return entries


# ---------------------------------------------------------------------------
# Main class
# ---------------------------------------------------------------------------

class TorSearcher:
    """
    Discovers .onion hidden service URLs via Ahmia's search catalog.
    Handles dynamic honeypot token acquisition and TLS fingerprint impersonation.

    Invariants:
    - Never issues direct clearnet requests: requires an explicit Tor SOCKS proxy.
    - Normalizes proxy to socks5h:// (remote DNS).
    - Manual redirect validation for Ahmia requests (never follows arbitrary redirects).
    """

    def __init__(
        self,
        proxy_url: Optional[str] = None,
        timeout: int = 20,
        max_per_domain: int = 2,
        impersonate: str = "chrome124",
        max_redirects: int = 3,
    ) -> None:
        raw_proxy = proxy_url or os.environ.get("TOR_PROXY")
        self.proxy_url = self._validate_and_normalize_proxy(raw_proxy)
        self.timeout = timeout
        self.max_per_domain = max_per_domain
        self.impersonate = impersonate
        self.max_redirects = max_redirects
        self._session: Optional[cffi.Session] = None
        self._tokens: Dict[str, str] = {}

    @staticmethod
    def _validate_and_normalize_proxy(proxy_url: Optional[str]) -> str:
        """
        Validate and normalize proxy URL to socks5h://.
        Fails closed on missing or non-SOCKS schemes.
        """
        if not proxy_url or not isinstance(proxy_url, str):
            raise TorSearcherSecurityError(
                "TorSearcher requires an explicit Tor SOCKS proxy. "
                "Direct clearnet requests without Tor are prohibited."
            )
        p = proxy_url.strip()
        if not p:
            raise TorSearcherSecurityError(
                "TorSearcher requires an explicit Tor SOCKS proxy. "
                "Direct clearnet requests without Tor are prohibited."
            )

        lower_p = p.lower()
        if lower_p.startswith(("http://", "https://", "ftp://", "socks4://", "file://")):
            raise TorSearcherSecurityError(
                f"Invalid Tor proxy scheme in '{proxy_url}'. Must use socks5:// or socks5h://."
            )

        if lower_p.startswith("socks5://"):
            p = "socks5h://" + p[len("socks5://"):]
        elif not lower_p.startswith("socks5h://"):
            if "://" in p:
                raise TorSearcherSecurityError(
                    f"Unsupported proxy scheme in '{proxy_url}'. Must use socks5:// or socks5h://."
                )
            p = "socks5h://" + p

        parsed = urlparse(p)
        if not parsed.hostname:
            raise TorSearcherSecurityError(f"Tor proxy URL '{proxy_url}' is missing hostname.")
        if not parsed.port:
            raise TorSearcherSecurityError(f"Tor proxy URL '{proxy_url}' is missing port.")

        return p

    def _validate_ahmia_url(self, url: str) -> None:
        """
        Validate destination URL against approved Ahmia hosts and security policy.
        Rejects non-HTTP(S), private IPs, localhost, and unapproved external domains.
        """
        if not url or not isinstance(url, str):
            raise TorSearcherSecurityError("Invalid Ahmia destination URL: empty or non-string.")

        url = url.strip()
        _reject_control_chars(url)

        parsed = urlparse(url)
        scheme = (parsed.scheme or "").lower()
        if scheme not in ("http", "https"):
            raise TorSearcherSecurityError(
                f"Disallowed scheme '{scheme}' for Ahmia request. Only http(s) permitted."
            )

        if parsed.username or parsed.password:
            raise TorSearcherSecurityError(
                "Ahmia destination URL must not contain embedded userinfo credentials."
            )

        hostname = (parsed.hostname or "").lower()
        if not hostname:
            raise TorSearcherSecurityError(f"Ahmia destination URL '{url}' has no hostname.")

        if _is_private_ip(hostname):
            raise TorSearcherSecurityError(
                f"Ahmia redirect to private/loopback/link-local address blocked: {hostname}"
            )

        if hostname not in _APPROVED_AHMIA_HOSTS:
            raise TorSearcherSecurityError(
                f"Ahmia redirect to external host blocked: '{hostname}'. "
                f"Only approved Ahmia hosts ({', '.join(sorted(_APPROVED_AHMIA_HOSTS))}) are permitted."
            )

    def _safe_get(
        self,
        session: cffi.Session,
        url: str,
        params: Optional[dict] = None,
    ) -> cffi.Response:
        """
        Execute an HTTP GET request to Ahmia with manual redirect handling and strict policy validation.
        Does NOT rely on automatic curl_cffi redirect following.
        """
        self._validate_ahmia_url(url)
        current_url = url
        current_params = params
        redirect_count = 0

        while True:
            resp = session.get(
                current_url,
                params=current_params,
                timeout=self.timeout,
                allow_redirects=False,  # Enforce manual redirect handling
            )
            current_params = None  # query params only apply to initial request

            if resp.status_code in (301, 302, 303, 307, 308):
                redirect_count += 1
                if redirect_count > self.max_redirects:
                    raise TorSearcherSecurityError(
                        f"Ahmia request exceeded maximum redirect count ({self.max_redirects})"
                    )

                location = resp.headers.get("Location") or resp.headers.get("location")
                if not location:
                    raise TorSearcherSecurityError(
                        f"Redirect {resp.status_code} received without Location header from {current_url}"
                    )

                next_url = urljoin(current_url, location.strip())
                self._validate_ahmia_url(next_url)

                logger.debug(
                    "TorSearcher: safe redirect %d/%d: %s -> %s",
                    redirect_count,
                    self.max_redirects,
                    current_url,
                    next_url,
                )
                current_url = next_url
                continue

            return resp

    def _get_session(self) -> cffi.Session:
        if self._session is None:
            if not self.proxy_url:
                raise TorSearcherSecurityError("Tor proxy is not configured. Direct connections are blocked.")
            proxies = {"http": self.proxy_url, "https": self.proxy_url}
            self._session = cffi.Session(impersonate=self.impersonate, proxies=proxies)
        return self._session

    def _refresh_tokens(self) -> Dict[str, str]:
        """Fetch Ahmia homepage to extract dynamic anti-bot/honeypot form tokens."""
        session = self._get_session()
        try:
            resp = self._safe_get(session, AHMIA_BASE_URL)
            if resp.status_code == 200:
                soup = BeautifulSoup(resp.text, "html.parser")
                form = soup.find("form")
                tokens = {}
                if form:
                    for inp in form.find_all("input"):
                        name = inp.get("name")
                        val = inp.get("value", "")
                        if name and name != "q":
                            tokens[name] = val
                self._tokens = tokens
                logger.debug(
    "TorSearcher: extracted %d Ahmia form token(s)",
    len(self._tokens),
)
        except Exception as exc:
            logger.warning("TorSearcher: could not refresh form tokens: %s", exc)
        return self._tokens

    def search(self, query: str, max_results: int = 10) -> List[SearchResult]:
        """Search Ahmia for query and return up to max_results SearchResult models."""
        if not query or not query.strip():
            return []

        max_results = min(max(1, max_results), _MAX_ALLOWED_RESULTS)
        query = query.strip()
        logger.info("TorSearcher: querying Ahmia for '%s' (target=%d)...", query, max_results)

        # Refresh form tokens
        self._refresh_tokens()

        results: List[SearchResult] = []
        seen_urls: set = set()
        domain_counts: dict = {}
        page = 0

        session = self._get_session()

        while len(results) < max_results:
            params = {"q": query}
            params.update(self._tokens)
            if page > 0:
                params["page"] = page

            try:
                resp = self._safe_get(
                    session,
                    AHMIA_SEARCH_URL,
                    params=params,
                )
                if resp.status_code != 200:
                    logger.warning("TorSearcher: Ahmia returned status %d at page=%d", resp.status_code, page)
                    break

                page_entries = _parse_onion_links_from_html(resp.text)
                if not page_entries:
                    logger.debug("TorSearcher: no more results from Ahmia at page=%d", page)
                    break

                new_results_added = 0
                for entry in page_entries:
                    url = entry["url"]
                    if url in seen_urls:
                        continue
                    domain = _extract_onion_domain(url)
                    count = domain_counts.get(domain, 0)
                    if count >= self.max_per_domain:
                        continue

                    seen_urls.add(url)
                    domain_counts[domain] = count + 1
                    results.append(SearchResult(
                        url=url,
                        title=entry.get("title", ""),
                        snippet=entry.get("snippet", ""),
                        source_domain=domain,
                    ))
                    new_results_added += 1
                    if len(results) >= max_results:
                        break

                if new_results_added == 0:
                    # Avoid infinite loops when all items on page are seen or saturated
                    logger.debug("TorSearcher: no new results added from page=%d, terminating pagination", page)
                    break

            except Exception as exc:
                logger.error("TorSearcher: request failed at page %d: %s", page, exc)
                break

            page += 1
            if len(results) < max_results:
                time.sleep(_INTER_REQUEST_DELAY)

        logger.info("TorSearcher: discovered %d validated .onion links.", len(results))
        return results
