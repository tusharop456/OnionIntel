"""Search discovery and URL sanitization module using DuckDuckGo."""
import logging
import re
from itertools import islice
from typing import List, Optional, Set
from urllib.parse import parse_qsl, urlencode, urlparse, urlunparse

try:
    from ddgs import DDGS
    from ddgs.exceptions import DDGSException as DuckDuckGoSearchException
except ImportError:
    from duckduckgo_search import DDGS
    from duckduckgo_search.exceptions import DuckDuckGoSearchException

from config.settings import ScraperSettings, get_settings
from core.models import SearchResult

logger = logging.getLogger(__name__)

TRACKING_PARAMS = {
    "utm_source", "utm_medium", "utm_campaign", "utm_term", "utm_content",
    "fbclid", "gclid", "msclkid", "ref", "source", "mc_cid", "mc_eid",
}


def sanitize_url(raw_url: str) -> Optional[str]:
    """Clean and normalize a URL, stripping tracking params."""
    if not raw_url or not isinstance(raw_url, str):
        return None
    raw_url = raw_url.strip()
    if not raw_url.startswith(("http://", "https://")):
        return None

    try:
        parsed = urlparse(raw_url)
        if not parsed.netloc:
            return None

        # Clean tracking query parameters
        filtered_queries = [
            (k, v) for k, v in parse_qsl(parsed.query, keep_blank_values=True)
            if k.lower() not in TRACKING_PARAMS
        ]
        clean_query = urlencode(filtered_queries)

        clean_parts = (
            parsed.scheme.lower(),
            parsed.netloc.lower(),
            parsed.path,
            parsed.params,
            clean_query,
            "",  # Strip fragment / hash
        )
        return urlunparse(clean_parts)
    except Exception as e:
        logger.debug(f"Failed to parse URL {raw_url}: {e}")
        return None


def extract_domain(url: str) -> str:
    """Extract root or normalized domain from URL."""
    parsed = urlparse(url)
    netloc = parsed.netloc.lower()
    if ":" in netloc:
        netloc = netloc.split(":")[0]
    # Strip leading www.
    if netloc.startswith("www."):
        netloc = netloc[4:]
    return netloc


def is_valid_article_url(url: str, settings: Optional[ScraperSettings] = None) -> bool:
    """Check whether a URL points to an HTML article instead of media/login walls."""
    if not url:
        return False

    cfg = settings or get_settings()
    parsed = urlparse(url)
    path = parsed.path.lower()
    domain = parsed.netloc.lower()

    # 1. Check blocked file extensions
    for ext in cfg.blocked_extensions:
        if path.endswith(ext):
            return False

    # 2. Check blocked domains and subdomains (.onion never allowed in clearnet)
    if domain.endswith(".onion"):
        return False
    for blocked in cfg.blocked_domains:
        if domain == blocked or domain.endswith("." + blocked):
            return False

    # 3. Check specific URL patterns for login walls or non-content paths
    blocked_path_keywords = [
        "/login", "/signin", "/signup", "/auth/", "/cart", "/checkout",
        "/wp-login.php", "/user/login", "/session/new"
    ]
    if any(keyword in path for keyword in blocked_path_keywords):
        return False

    return True


def extract_search_keywords(query: str, max_words: int = 25) -> str:
    """
    Extract concise, high-signal search keywords from a potentially long or prompt-style query.
    Extracts the headline/primary topic, strips bullet formatting/punctuation, and retains core terms.
    """
    if not query or not query.strip():
        return ""

    clean_q = query.strip()
    if "\n" not in clean_q and len(clean_q.split()) <= 10:
        return clean_q

    lines = [line.strip() for line in clean_q.splitlines() if line.strip()]
    if not lines:
        return clean_q

    # Take first line as primary subject
    first_line = re.sub(r"^[-*#•\d\.\s]+", "", lines[0]).strip()

    # If there are sub-bullets or focus areas, extract relevant keywords
    sub_keywords = []
    for line in lines[1:]:
        cleaned = re.sub(r"^[-*#•\d\.\s]+", "", line).strip()
        cleaned = re.sub(r"^(core\s+focus\s+areas?|reference\s+prompts?|topics?|keywords?|focus):\s*", "", cleaned, flags=re.IGNORECASE)
        terms = [w for w in re.split(r"[,;&/\s]+", cleaned) if len(w) > 2 and w.lower() not in {"and", "for", "the", "with", "etc", "that", "this", "from"}]
        sub_keywords.extend(terms[:10])

    combined_terms = first_line.split() + sub_keywords
    seen = set()
    result_words = []
    for word in combined_terms:
        w_clean = re.sub(r"[^\w-]", "", word)
        if w_clean and w_clean.lower() not in seen:
            seen.add(w_clean.lower())
            result_words.append(w_clean)
        if len(result_words) >= max_words:
            break

    return " ".join(result_words) if result_words else first_line


class SearchService:
    """Discovers web sources using DuckDuckGo with sanitization and domain deduplication."""

    def __init__(self, settings: Optional[ScraperSettings] = None):
        self.settings = settings or get_settings()

    def search(
        self,
        query: str,
        limit: Optional[int] = None,
        max_per_domain: int = 1,
    ) -> List[SearchResult]:
        """
        Execute DuckDuckGo search, sanitize URLs, filter out noise,
        and deduplicate by domain up to `max_per_domain`.
        """
        target_limit = limit or self.settings.default_results_limit
        # Request more from DDG so after filtering/dedup we still meet target_limit
        fetch_multiplier = 3
        fetch_limit = target_limit * fetch_multiplier

        search_query = extract_search_keywords(query)
        logger.info(f"Searching DuckDuckGo for '{search_query}' (aiming for {target_limit} clean sources)...")

        raw_results = []
        try:
            with DDGS() as ddgs:
                try:
                    res = ddgs.text(search_query, max_results=fetch_limit)
                    raw_results = list(res) if res else []
                except TypeError:
                    search_gen = ddgs.text(search_query, region="wt-wt", safesearch="moderate")
                    raw_results = list(islice(search_gen, fetch_limit))
        except Exception as e:
            logger.warning(f"Initial search attempt encountered {e}. Trying fallback backends...")

        # If empty, try html backend / method fallback
        if not raw_results:
            try:
                with DDGS() as ddgs:
                    if hasattr(ddgs, "_text_html"):
                        raw_results = ddgs._text_html(search_query, None, None, fetch_limit)
                    else:
                        search_gen = ddgs.text(search_query, backend="html")
                        raw_results = list(islice(search_gen, fetch_limit))
            except Exception as fallback_err:
                logger.debug(f"HTML fallback failed: {fallback_err}")

        results: List[SearchResult] = []
        domain_counts: dict[str, int] = {}
        seen_urls: Set[str] = set()

        for item in raw_results:
            raw_url = item.get("href") or item.get("link") or item.get("url")
            if not raw_url:
                continue

            cleaned_url = sanitize_url(raw_url)
            if not cleaned_url or cleaned_url in seen_urls:
                continue

            if not is_valid_article_url(cleaned_url, self.settings):
                continue

            domain = extract_domain(cleaned_url)
            if not domain:
                continue

            current_count = domain_counts.get(domain, 0)
            if current_count >= max_per_domain:
                continue

            seen_urls.add(cleaned_url)
            domain_counts[domain] = current_count + 1

            title = item.get("title", "").strip()
            snippet = (item.get("body") or item.get("snippet") or "").strip()

            results.append(
                SearchResult(
                    url=cleaned_url,
                    title=title,
                    snippet=snippet,
                    source_domain=domain,
                )
            )

            if len(results) >= target_limit:
                break

        logger.info(f"Discovered {len(results)} sanitized, deduplicated sources.")
        return results
