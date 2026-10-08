"""
CTI (Cyber Threat Intelligence) extension package.

Provides safe dark-web discovery and hardened fetching capabilities
as a fully isolated layer on top of the core scraping engine.

Public API
----------
TorSearcher  – discovers .onion links via Ahmia's clearnet gateway
TorFetcher   – fetches .onion pages through a SOCKS5 Tor proxy
sanitize_html     – strips dangerous HTML payloads before storage
extract_safe_text – returns plain text from sanitized HTML
"""

from modules.cti.tor_searcher import TorSearcher, TorSearcherSecurityError
from modules.cti.tor_fetcher import TorFetcher
from modules.cti.sanitizers import sanitize_html, extract_safe_text

__all__ = [
    "TorSearcher",
    "TorSearcherSecurityError",
    "TorFetcher",
    "sanitize_html",
    "extract_safe_text",
]
