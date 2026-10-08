"""
CTI – Tor Fetcher: Hardened SOCKS5-routed HTTP fetcher for .onion hidden services.

Security Model (Updated)
------------------------
1. **Proxy routing** – All traffic is routed through the Tor SOCKS5 proxy using
   ``socks5h://`` (the ``h`` ensures hostname resolution happens inside Tor,
   preventing DNS leaks to the local network). This is enforced via
   ``security.network_policy.DarkWebNetworkPolicy``.

2. **No JavaScript** – Only plain HTTP requests are made. No browser, no JS
   engine, no DOM renderer.

3. **35-second timeout** – Hard network-level timeout on connect + read.

4. **Binary drop guard** – Responses whose ``Content-Type`` header is not
   ``text/html``, ``text/plain``, or ``application/xhtml+xml`` are rejected
   with a ``FAILED`` status to prevent drive-by binary downloads.

5. **5 MB body cap** – Response bodies larger than 5 MB are truncated before
   any further processing. Combined with the binary guard this prevents memory
   exhaustion from malicious large payloads.

6. **URL allowlist** – Only validated ``.onion`` URLs (matching the v2/v3
   hostname regex) are ever submitted to the network layer.

7. **No persistent sessions across requests** – ``DarkWebNetworkPolicy``
   creates a fresh session per request, providing thread safety.

8. **Redirect inspection** – All redirects are intercepted, validated by
   ``security.url_validator.validate_redirect()``, and blocked if they
   point to clearnet, localhost, private networks, or dangerous schemes.
   ``allow_redirects=True`` is NEVER used for .onion requests.

9. **Fail-closed Tor guard** – ``TorGuard`` verifies Tor via a raw SOCKS5h
   handshake probe. False positives from corporate proxies are impossible.

Compatibility
-------------
Returns ``FetchResult`` instances (from ``core.fetcher``) so the results
plug directly into ``core.parser.ContentParser.parse()`` without any adapter.
"""

import logging
import random
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Callable, Dict, List, Optional

# FetchResult is a dataclass – re-using it keeps the pipeline type-consistent
from core.fetcher import FetchResult
from core.models import ExtractionStatus
from security.content_policy import is_safe_content_type
from security.network_policy import DarkWebNetworkPolicy
from security.url_validator import OnionURLError, RedirectPolicyError, validate_onion_url

logger = logging.getLogger(__name__)


def _build_proxies(proxy_url: str) -> dict[str, str]:
    """Build SOCKS5h proxies dictionary ensuring remote DNS resolution."""
    normalised = DarkWebNetworkPolicy._normalise_proxy(proxy_url)
    return {"http": normalised, "https": normalised}


# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

# Hard network timeout (seconds): connect + read
_CONNECT_TIMEOUT: float = 10.0
_READ_TIMEOUT: float = 35.0

# Maximum response body we will buffer (bytes) – 5 MB
_MAX_BODY_BYTES: int = 5 * 1024 * 1024

# Jitter range between concurrent fetches to avoid flooding a single Tor circuit
_MIN_JITTER: float = 0.5  # seconds
_MAX_JITTER: float = 2.0  # seconds


# ---------------------------------------------------------------------------
# Body decoder
# ---------------------------------------------------------------------------


def _decode_body(policy_response, max_bytes: int = _MAX_BODY_BYTES) -> str:
    """
    Safely decode the response body up to ``max_bytes``.
    Streams the content to avoid loading arbitrarily large payloads.
    """
    chunks: list[bytes] = []
    total = 0

    for chunk in policy_response.iter_content(chunk_size=8192):
        if not chunk:
            continue
        total += len(chunk)
        if total > max_bytes:
            remaining = max_bytes - (total - len(chunk))
            if remaining > 0:
                chunks.append(chunk[:remaining])
            logger.warning(
                "TorFetcher: response body truncated at %d bytes for %s",
                max_bytes,
                policy_response.url,
            )
            break
        chunks.append(chunk)

    raw_bytes = b"".join(chunks)

    # Detect encoding: check encoding hint, then fall back to utf-8
    encoding = "utf-8"
    try:
        import charset_normalizer
        res = charset_normalizer.detect(raw_bytes)
        encoding = res.get("encoding") or "utf-8"
    except Exception:
        pass

    return raw_bytes.decode(encoding, errors="replace")


# ---------------------------------------------------------------------------
# Main class
# ---------------------------------------------------------------------------


class TorFetcher:
    """
    Hardened HTTP fetcher that routes all traffic through a SOCKS5 Tor proxy.

    **JavaScript is never executed** – this class uses ``requests`` (plain
    HTTP), not any browser engine.  Combined with the binary-drop guard,
    response size cap, and redirect inspection, this provides defence-in-depth
    against client-side exploitation from malicious hidden services.

    SECURITY INVARIANT: A direct network fallback MUST NEVER occur for .onion
    requests.  All retry attempts stay on the same Tor proxy.

    Parameters
    ----------
    proxy_url : str
        SOCKS5 proxy address.  Default: ``socks5://127.0.0.1:9050``.
        Will be normalised to ``socks5h://`` automatically.
    timeout : int
        Hard read timeout in seconds.  Default: 35.
    max_retries : int
        Number of retry attempts per URL on transient failures.  Default: 2.
        Retries NEVER switch to a direct connection.
    """

    def __init__(
        self,
        proxy_url: str = "socks5://127.0.0.1:9050",
        timeout: int = int(_READ_TIMEOUT),
        max_retries: int = 2,
    ) -> None:
        self.proxy_url = proxy_url
        self.timeout = timeout
        self.max_retries = max_retries

        # Centralized network policy – all fetches go through this
        self._policy = DarkWebNetworkPolicy(
            proxy_url=proxy_url,
            connect_timeout=_CONNECT_TIMEOUT,
            read_timeout=float(timeout),
            max_redirects=3,
            max_body_bytes=_MAX_BODY_BYTES,
        )

        logger.info(
            "TorFetcher initialised – proxy=%s, timeout=%ds, JS=DISABLED, "
            "redirects=INSPECT_ONLY, thread_safe=YES",
            proxy_url,
            timeout,
        )

    # ------------------------------------------------------------------
    # Public interface
    # ------------------------------------------------------------------

    def check_tor_connectivity(self) -> bool:
        """
        Verify that the Tor proxy is reachable and routing .onion traffic.

        Uses the security.tor_guard.TorGuard SOCKS5h handshake probe, which
        provides stronger verification than HTTP-based checks that can be
        intercepted by transparent proxies.

        Returns True if Tor is verified, False otherwise.
        NEVER silently falls back to clearnet.
        """
        from security.tor_guard import TorGuard
        guard = TorGuard(proxy_url=self.proxy_url)
        result = guard.is_tor_active()
        if result:
            logger.info("TorFetcher: Tor connectivity confirmed via SOCKS5h probe.")
        else:
            logger.error(
                "TOR_CHECK_FAILED: Tor proxy at %s could not be verified. "
                "DIRECT_NETWORK_BLOCKED. Dark-web collection must not proceed.",
                self.proxy_url,
            )
        return result

    def fetch_url(self, url: str, deadline: Optional[float] = None) -> FetchResult:
        """
        Fetch a single .onion URL through Tor with full exploit-mitigation.

        Parameters
        ----------
        url : str
            A validated ``.onion`` HTTP(S) URL.
        deadline : float, optional
            Monotonic time deadline for run-wide crawl limit.

        Returns
        -------
        FetchResult
            Compatible with ``core.fetcher.FetchResult`` and ready for
            ``core.parser.ContentParser.parse()``.

        Security invariants
        -------------------
        - URL validated before network contact.
        - Redirects intercepted and validated – never followed blindly.
        - Retries stay on Tor proxy – NEVER fall back to direct network.
        - Body size capped at 5 MB.
        - Binary Content-Type rejected.
        - Hard deadline enforced to prevent unbounded crawls.
        """
        if deadline is not None and time.monotonic() >= deadline:
            logger.warning("TorFetcher: crawl deadline exceeded before fetching %s", url)
            return FetchResult(
                url=url,
                html="",
                status_code=None,
                status=ExtractionStatus.TIMEOUT,
                error_message="Run-wide crawl deadline exceeded",
            )

        # ── Input validation ──────────────────────────────────────────
        try:
            validate_onion_url(url)
        except OnionURLError as exc:
            logger.warning("TorFetcher: INVALID_ONION_REJECTED: %s – %s", url, exc)
            return FetchResult(
                url=url,
                html="",
                status_code=None,
                status=ExtractionStatus.FAILED,
                error_message=f"URL failed .onion validation – {exc}",
            )

        last_error: Optional[str] = None
        last_status = ExtractionStatus.FAILED

        for attempt in range(1, self.max_retries + 1):
            if deadline is not None and time.monotonic() >= deadline:
                logger.warning("TorFetcher: crawl deadline reached during retry attempt %d for %s", attempt, url)
                return FetchResult(
                    url=url,
                    html="",
                    status_code=None,
                    status=ExtractionStatus.TIMEOUT,
                    error_message="Run-wide crawl deadline exceeded",
                )

            # Jitter to avoid thundering-herd on a single Tor circuit
            if attempt > 1:
                time.sleep(random.uniform(_MIN_JITTER, _MAX_JITTER))

            try:
                logger.debug(
                    "TorFetcher: fetching %s (attempt %d/%d)…",
                    url,
                    attempt,
                    self.max_retries,
                )

                # ── Fetch through policy (redirect-safe) ──────────────
                policy_response = self._policy.get(url)

                # ── Binary-drop guard ─────────────────────────────────
                content_type = policy_response.headers.get("Content-Type", "")
                if not is_safe_content_type(content_type, mode="page"):
                    logger.warning(
                        "TorFetcher: DROPPED %s – unsafe Content-Type: %s",
                        url,
                        content_type or "(none)",
                    )
                    return FetchResult(
                        url=url,
                        html="",
                        status_code=policy_response.status_code,
                        status=ExtractionStatus.FAILED,
                        error_message=(
                            f"Binary/non-text response dropped "
                            f"(Content-Type: {content_type or 'unknown'})"
                        ),
                    )

                # ── HTTP error check ──────────────────────────────────
                if policy_response.status_code >= 400:
                    last_error = f"HTTP {policy_response.status_code}"
                    last_status = ExtractionStatus.FAILED
                    logger.warning(
                        "TorFetcher: HTTP %d for %s",
                        policy_response.status_code,
                        url,
                    )
                    continue

                # ── Decode body with size cap ─────────────────────────
                html_body = _decode_body(policy_response, max_bytes=_MAX_BODY_BYTES)

                logger.debug(
                    "TorFetcher: successfully fetched %s (%d chars)",
                    url,
                    len(html_body),
                )
                return FetchResult(
                    url=url,
                    html=html_body,
                    status_code=policy_response.status_code,
                    status=ExtractionStatus.SUCCESS,
                )

            except OnionURLError as exc:
                # Should not happen (pre-validated above) but handle defensively
                last_error = f"URL validation failed mid-flight: {exc}"
                last_status = ExtractionStatus.FAILED
                logger.error("TorFetcher: unexpected OnionURLError: %s", exc)
                break  # No retry – URL itself is the problem

            except RedirectPolicyError as exc:
                last_error = f"Redirect blocked: {exc}"
                last_status = ExtractionStatus.FAILED
                logger.warning(
                    "REDIRECT_BLOCKED: %s – %s", url, exc
                )
                break  # No retry – redirect policy violation

            except Exception as exc:
                import requests as _req
                err_str = str(exc)

                if isinstance(exc, _req.exceptions.ConnectTimeout):
                    last_error = f"Connection timed out"
                    last_status = ExtractionStatus.TIMEOUT
                    logger.warning("TorFetcher: connect timeout for %s", url)

                elif isinstance(exc, _req.exceptions.ReadTimeout):
                    last_error = f"Read timed out"
                    last_status = ExtractionStatus.TIMEOUT
                    logger.warning("TorFetcher: read timeout for %s", url)

                elif isinstance(exc, _req.exceptions.ConnectionError):
                    if "SOCKS" in err_str or "proxy" in err_str.lower():
                        last_error = (
                            f"Tor proxy unreachable – is Tor running on {self.proxy_url}?"
                        )
                        last_status = ExtractionStatus.FAILED
                        logger.error(
                            "TorFetcher: SOCKS proxy error for %s: %s", url, exc
                        )
                        # No point retrying if the proxy itself is down
                        break
                    else:
                        last_error = f"Connection error: {exc}"
                        last_status = ExtractionStatus.FAILED
                        logger.warning(
                            "TorFetcher: connection error for %s: %s", url, exc
                        )

                else:
                    last_error = f"Unexpected error: {exc}"
                    last_status = ExtractionStatus.FAILED
                    logger.warning(
                        "TorFetcher: unexpected error fetching %s: %s", url, exc
                    )

        return FetchResult(
            url=url,
            html="",
            status_code=None,
            status=last_status,
            error_message=last_error or "All retry attempts exhausted",
        )

    def fetch_all(
        self,
        urls: List[str],
        concurrency: int = 3,
        progress_callback: Optional[Callable[[str, FetchResult], None]] = None,
        deadline: Optional[float] = None,
    ) -> Dict[str, FetchResult]:
        """
        Concurrently fetch multiple .onion URLs through Tor.

        Concurrency is intentionally kept lower than clearnet scraping
        (default=3) because Tor circuits have limited bandwidth and sharing
        too many simultaneous streams risks de-anonymisation.

        Thread safety: DarkWebNetworkPolicy creates a fresh session per
        request, so concurrent calls are safe.

        Parameters
        ----------
        urls : List[str]
            Target .onion URLs.
        concurrency : int
            Maximum parallel workers. Recommended ≤ 5 for Tor.
        progress_callback : callable, optional
            Called as ``callback(url, result)`` when each URL completes.
        deadline : float, optional
            Monotonic time deadline for run-wide crawl limit.

        Returns
        -------
        Dict[str, FetchResult]
            Mapping of URL → FetchResult.
        """
        results: Dict[str, FetchResult] = {}

        if not urls:
            return results

        # Cap concurrency at a Tor-safe maximum
        workers = min(concurrency, 5)

        logger.info(
            "TorFetcher: starting concurrent fetch of %d .onion URLs "
            "(concurrency=%d, timeout=%ds)…",
            len(urls),
            workers,
            self.timeout,
        )

        with ThreadPoolExecutor(max_workers=workers) as executor:
            future_to_url = {}
            for url in urls:
                if deadline is not None and time.monotonic() >= deadline:
                    logger.warning(
                        "TorFetcher: crawl deadline exceeded before scheduling %s", url
                    )
                    timed_out_result = FetchResult(
                        url=url,
                        html="",
                        status_code=None,
                        status=ExtractionStatus.TIMEOUT,
                        error_message="Run-wide crawl deadline reached before dispatch",
                    )
                    results[url] = timed_out_result
                    if progress_callback:
                        progress_callback(url, timed_out_result)
                    continue

                fut = executor.submit(self.fetch_url, url, deadline)
                future_to_url[fut] = url

            for future in as_completed(future_to_url):
                target_url = future_to_url[future]
                try:
                    result = future.result()
                except Exception as exc:
                    result = FetchResult(
                        url=target_url,
                        html="",
                        status_code=None,
                        status=ExtractionStatus.FAILED,
                        error_message=f"Thread exception: {exc}",
                    )

                results[target_url] = result
                if progress_callback:
                    progress_callback(target_url, result)

                # Cancel remaining queued futures if deadline exceeded
                if deadline is not None and time.monotonic() >= deadline:
                    logger.warning(
                        "TorFetcher: deadline exceeded during crawl execution, cancelling pending tasks"
                    )
                    for remaining_fut in future_to_url:
                        if not remaining_fut.done():
                            remaining_fut.cancel()

        return results
