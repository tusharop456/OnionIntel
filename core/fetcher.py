"""Stealth concurrent fetcher module utilizing Scrapling with anti-bot resilience."""
import logging
import random
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass
from typing import Callable, Dict, List, Optional

from config.settings import ScraperSettings, get_settings
from core.models import ExtractionStatus

logger = logging.getLogger(__name__)

CLOUDFLARE_INDICATORS = [
    "attention required! | cloudflare",
    "just a moment...",
    "cf-browser-verification",
    "challenge-running",
    "turnstile",
    "cloudflare ray id",
    "verifying you are human",
]


@dataclass
class FetchResult:
    """Raw result of fetching a web page."""
    url: str
    html: str
    status_code: Optional[int]
    status: ExtractionStatus
    error_message: Optional[str] = None


class StealthFetcher:
    """
    Stealth web fetcher supporting Scrapling's Fetcher and StealthyFetcher
    with rate limiting, exponential backoff, and Cloudflare challenge mitigation.
    """

    def __init__(self, settings: Optional[ScraperSettings] = None):
        self.settings = settings or get_settings()

    def _apply_rate_limit(self) -> None:
        """Inject an intentional jittered delay to bypass trigger thresholds."""
        delay = random.uniform(self.settings.min_delay, self.settings.max_delay)
        time.sleep(delay)

    def _is_cloudflare_blocked(self, html: str, status_code: Optional[int]) -> bool:
        """Detect whether Cloudflare or similar WAF has intercepted the request."""
        if status_code in (403, 503):
            return True
        if not html:
            return False
        html_lower = html[:4000].lower()
        return any(ind in html_lower for ind in CLOUDFLARE_INDICATORS)

    def _extract_html(self, response) -> str:
        """Properly extract and decode HTML text from Scrapling Response object."""
        if hasattr(response, "body") and response.body:
            if isinstance(response.body, bytes):
                return response.body.decode("utf-8", errors="replace")
            return str(response.body)
        if hasattr(response, "html_content") and response.html_content:
            return str(response.html_content)
        if hasattr(response, "text") and response.text:
            return str(response.text)
        return ""

    def _fetch_with_scrapling_fetcher(self, url: str) -> FetchResult:
        """Attempt fast stealth request using Scrapling Fetcher (curl_cffi with TLS spoofing)."""
        from scrapling import Fetcher

        headers = {
            "User-Agent": self.settings.default_user_agent,
            "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,*/*;q=0.8",
            "Accept-Language": "en-US,en;q=0.9",
            "Sec-Ch-Ua": '"Not A(Brand";v="8", "Chromium";v="133", "Google Chrome";v="133"',
            "Sec-Ch-Ua-Mobile": "?0",
            "Sec-Ch-Ua-Platform": '"Windows"',
            "Sec-Fetch-Dest": "document",
            "Sec-Fetch-Mode": "navigate",
            "Sec-Fetch-Site": "none",
            "Sec-Fetch-User": "?1",
            "Upgrade-Insecure-Requests": "1",
        }

        # Fetcher provides TLS fingerprint impersonation
        response = Fetcher.get(
            url,
            headers=headers,
            timeout=self.settings.request_timeout,
            follow_redirects=True,
        )

        status_code = getattr(response, "status", None) or getattr(response, "status_code", 200)
        html_content = self._extract_html(response)

        if self._is_cloudflare_blocked(html_content, status_code):
            return FetchResult(
                url=url,
                html=html_content,
                status_code=status_code,
                status=ExtractionStatus.BLOCKED,
                error_message="Intercepted by Cloudflare / anti-bot challenge",
            )

        if status_code >= 400:
            return FetchResult(
                url=url,
                html=html_content,
                status_code=status_code,
                status=ExtractionStatus.FAILED,
                error_message=f"HTTP Error {status_code}",
            )

        return FetchResult(
            url=url,
            html=html_content,
            status_code=status_code,
            status=ExtractionStatus.SUCCESS,
        )

    def _fetch_with_stealthy_fetcher(self, url: str) -> FetchResult:
        """Attempt browser-level stealth request using Scrapling StealthyFetcher."""
        from scrapling import StealthyFetcher

        response = StealthyFetcher.fetch(
            url,
            headless=self.settings.headless,
            timeout=self.settings.request_timeout * 1000,  # Playwright uses milliseconds
            network_idle=True,
        )

        status_code = getattr(response, "status", None) or getattr(response, "status_code", 200)
        html_content = self._extract_html(response)

        if self._is_cloudflare_blocked(html_content, status_code):
            return FetchResult(
                url=url,
                html=html_content,
                status_code=status_code,
                status=ExtractionStatus.BLOCKED,
                error_message="Cloudflare Turnstile or captcha wall active",
            )

        return FetchResult(
            url=url,
            html=html_content,
            status_code=status_code,
            status=ExtractionStatus.SUCCESS,
        )

    def fetch_url(self, url: str, force_browser: bool = False) -> FetchResult:
        """
        Fetch a single URL with retries, exponential backoff, rate limiting,
        and fallback between Fast TLS and Browser Stealth modes.
        """
        # Fail closed on .onion URLs – clearnet fetcher MUST NEVER touch dark web
        try:
            from urllib.parse import urlparse
            parsed_host = (urlparse(url).hostname or "").lower()
            if parsed_host.endswith(".onion"):
                logger.error(
                    "DIRECT_NETWORK_BLOCKED: Clearnet StealthFetcher cannot fetch .onion URL: %s. "
                    "Use TorFetcher through DarkWebNetworkPolicy.",
                    url,
                )
                return FetchResult(
                    url=url,
                    html="",
                    status_code=None,
                    status=ExtractionStatus.FAILED,
                    error_message="Direct connection to .onion hidden service is blocked. Use TorFetcher.",
                )
        except Exception:
            pass

        retries = self.settings.max_retries
        backoff = self.settings.backoff_factor

        last_error: Optional[str] = None
        last_status = ExtractionStatus.FAILED

        for attempt in range(1, retries + 1):
            try:
                # Apply intentional delay between requests
                self._apply_rate_limit()

                # Choose engine: Browser Stealth or Fast TLS Fetcher
                use_browser = force_browser or self.settings.use_stealth_browser

                if use_browser:
                    try:
                        logger.debug(f"Fetching {url} via StealthyFetcher (attempt {attempt})...")
                        res = self._fetch_with_stealthy_fetcher(url)
                        if res.status == ExtractionStatus.SUCCESS:
                            return res
                        if res.status == ExtractionStatus.BLOCKED:
                            logger.warning(f"Cloudflare block detected on {url}")
                            return res
                    except Exception as browser_err:
                        logger.warning(f"StealthyFetcher failed for {url} ({browser_err}). Falling back to Fetcher...")
                        res = self._fetch_with_scrapling_fetcher(url)
                        if res.status == ExtractionStatus.SUCCESS:
                            return res
                else:
                    logger.debug(f"Fetching {url} via Scrapling Fetcher (attempt {attempt})...")
                    res = self._fetch_with_scrapling_fetcher(url)

                    # If fast fetcher was blocked by Cloudflare, upgrade to StealthyFetcher
                    if res.status == ExtractionStatus.BLOCKED:
                        logger.info(f"Fast fetcher encountered block on {url}. Upgrading to StealthyFetcher...")
                        try:
                            browser_res = self._fetch_with_stealthy_fetcher(url)
                            if browser_res.status == ExtractionStatus.SUCCESS:
                                return browser_res
                            return browser_res
                        except Exception as sf_err:
                            logger.debug(f"StealthyFetcher upgrade failed: {sf_err}")
                            return res

                    if res.status == ExtractionStatus.SUCCESS:
                        return res

                last_error = res.error_message
                last_status = res.status

            except TimeoutError:
                last_error = "Request timed out"
                last_status = ExtractionStatus.TIMEOUT
                logger.warning(f"Timeout while fetching {url} (attempt {attempt}/{retries})")
            except Exception as e:
                err_str = str(e)
                if "timeout" in err_str.lower():
                    last_error = f"Timeout: {err_str}"
                    last_status = ExtractionStatus.TIMEOUT
                elif any(b in err_str.lower() for b in ["403", "forbidden", "blocked"]):
                    last_error = f"Blocked: {err_str}"
                    last_status = ExtractionStatus.BLOCKED
                else:
                    last_error = f"Fetch error: {err_str}"
                    last_status = ExtractionStatus.FAILED
                logger.warning(f"Error fetching {url} (attempt {attempt}/{retries}): {err_str}")

            # Sleep with exponential backoff before retry
            if attempt < retries:
                sleep_time = (backoff ** attempt) + random.uniform(0.1, 0.5)
                time.sleep(sleep_time)

        return FetchResult(
            url=url,
            html="",
            status_code=None,
            status=last_status,
            error_message=last_error or "Exhausted all retry attempts",
        )

    def fetch_all(
        self,
        urls: List[str],
        concurrency: Optional[int] = None,
        force_browser: bool = False,
        progress_callback: Optional[Callable[[str, FetchResult], None]] = None,
        deadline: Optional[float] = None,
    ) -> Dict[str, FetchResult]:
        """
        Concurrently scrape multiple URLs with a bounded worker pool.
        Calls progress_callback(url, result) whenever a URL finishes.
        """
        import time
        max_workers = concurrency or self.settings.concurrency_limit
        results: Dict[str, FetchResult] = {}

        if not urls:
            return results

        logger.info(f"Initiating concurrent scrape of {len(urls)} URLs (concurrency={max_workers})...")

        with ThreadPoolExecutor(max_workers=max_workers) as executor:
            future_to_url = {}
            for url in urls:
                if deadline is not None and time.monotonic() >= deadline:
                    logger.warning(f"StealthFetcher: crawl deadline reached before scheduling {url}")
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

                fut = executor.submit(self.fetch_url, url, force_browser)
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

                if deadline is not None and time.monotonic() >= deadline:
                    logger.warning("StealthFetcher: crawl deadline exceeded, cancelling pending tasks.")
                    for remaining_fut in future_to_url:
                        if not remaining_fut.done():
                            remaining_fut.cancel()

        return results
