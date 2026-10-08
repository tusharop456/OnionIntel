"""
CTI – Sanitizers: HTML/text threat isolation for untrusted dark-web content.

Purpose
-------
Dark-web pages frequently contain:
  • Inline JavaScript (eval, obfuscated XSS payloads)
  • Event-handler attributes (onload, onerror, onclick, onmouseover …)
  • External media embeds that beacon back to adversary infrastructure
  • javascript: / data: URI schemes in href/src attributes
  • SVG with <use> foreign-object patterns, <object> / <embed> / <applet> tags
  • Meta-refresh redirect injection
  • Base64-encoded payloads hidden in data: URIs

Even though TorFetcher never executes JavaScript (plain requests, no browser),
the raw HTML may later be rendered or opened by an analyst.  This module
provides a **parse-time sanitization pass** that strips every known vector
before the content reaches the storage layer or is presented in a report.

API
---
sanitize_html(raw_html: str) -> str
    Returns a sanitized HTML string.  Safe tags and their text content are
    preserved; only dangerous attributes and tags are removed.

extract_safe_text(raw_html: str) -> str
    Runs sanitize_html() then returns the visible plain-text content, suitable
    for feeding into ContentParser / Trafilatura.
"""

import logging
import re
from typing import Optional

from bs4 import BeautifulSoup, Tag

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Configuration: what to strip
# ---------------------------------------------------------------------------

# Tags that are unconditionally removed (including all their children)
_DANGEROUS_TAGS = {
    "script",
    "style",
    "noscript",
    "iframe",
    "object",
    "embed",
    "applet",
    "link",          # <link rel="stylesheet"> or preload – may fetch external resources
    "meta",          # remove all meta; we don't need them post-scrape
    "base",          # <base href="…"> – can redirect relative URLs
    "form",          # no form submission from stored content
    "input",
    "button",
    "select",
    "textarea",
    "canvas",
    "svg",           # SVG can contain script, foreignObject, use-xlink attacks
    "math",          # MathML can be abused similarly
    "picture",       # may load external sources
    "video",
    "audio",
    "track",
    "source",
    "portal",        # Chromium portal element – embedded browsing context
    "xmp",
    "plaintext",
    "listing",
}

# Attribute names that must be stripped from any surviving tag
# Matches all event handlers: onclick, onload, onerror, onmouseover, etc.
_EVENT_HANDLER_RE = re.compile(r"^on\w+$", re.IGNORECASE)

# Specific named attributes to always remove
_DANGEROUS_ATTRS = {
    "style",          # CSS expressions (expression(), url()) in IE/legacy
    "formaction",     # overrides form target
    "action",
    "background",     # HTML4 background= attribute can load external image
    "dynsrc",         # IE proprietary video loading
    "lowsrc",         # IE proprietary image
    "ping",           # hyperlink ping attribute – beacons on click
    "srcdoc",         # <iframe srcdoc> – not stripped (iframe removed), safety belt
    "xlink:href",     # SVG use element remote reference
    "xml:base",
    "data-bind",      # Angular / Knockout binding expressions
}

# URI schemes that are dangerous regardless of which attribute they appear in
_DANGEROUS_URI_SCHEMES_RE = re.compile(
    r"^\s*(javascript|vbscript|data|blob|about|jar|ms-its):",
    re.IGNORECASE,
)

# Attributes that carry URLs and must be validated against the dangerous scheme list
_URL_CARRYING_ATTRS = {"href", "src", "action", "formaction", "poster", "manifest"}

# Tags whose text content should be preserved but the tag itself removed
# (i.e. unwrap: keep children, drop the element wrapper)
_UNWRAP_TAGS = {
    "span", "font", "center", "blink", "marquee", "small", "big",
    "strike", "s", "u", "tt", "kbd", "samp", "var", "cite",
}

# ---------------------------------------------------------------------------
# Core sanitizer
# ---------------------------------------------------------------------------

def sanitize_html(raw_html: str) -> str:
    """
    Sanitize untrusted HTML from a dark-web source.

    Operations performed (in order):
    1. Parse with BeautifulSoup (``html.parser`` – no external C libs needed).
    2. Decompose (remove + children) all tags in ``_DANGEROUS_TAGS``.
    3. Strip event-handler attributes (``on*``) from all remaining elements.
    4. Strip other dangerous attributes (``style``, ``ping``, ``xlink:href``…).
    5. Validate URL-carrying attributes – remove if scheme is ``javascript:``,
       ``data:``, ``vbscript:``, etc.
    6. Strip ``<img>`` tags whose ``src`` is an external URL (allows nothing –
       all images from .onion pages are treated as potential beacons).
    7. Unwrap cosmetic/presentational tags (``<font>``, ``<blink>`` …).
    8. Re-serialize to HTML string.

    Parameters
    ----------
    raw_html : str
        Raw HTML as returned by ``TorFetcher``.

    Returns
    -------
    str
        Sanitized HTML string.  All dangerous vectors have been removed.
        Returns an empty string if *raw_html* is empty or None.
    """
    if not raw_html:
        return ""

    try:
        soup = BeautifulSoup(raw_html, "html.parser")
    except Exception as exc:
        logger.warning("sanitize_html: HTML parsing failed – %s", exc)
        return ""

    removed_tags = 0
    removed_attrs = 0

    # ── Step 1: Remove dangerous tags (and all their children) ───────────────
    for tag_name in _DANGEROUS_TAGS:
        for element in soup.find_all(tag_name):
            element.decompose()
            removed_tags += 1

    # ── Step 2 & 3: Walk remaining elements and scrub attributes ─────────────
    for element in soup.find_all(True):  # True = all tags
        if not isinstance(element, Tag):
            continue

        attrs_to_delete = []

        for attr_name, attr_value in list(element.attrs.items()):
            attr_name_lower = attr_name.lower()

            # Strip all event handlers: onclick, onload, onerror …
            if _EVENT_HANDLER_RE.match(attr_name_lower):
                attrs_to_delete.append(attr_name)
                continue

            # Strip explicitly dangerous named attributes
            if attr_name_lower in _DANGEROUS_ATTRS:
                attrs_to_delete.append(attr_name)
                continue

            # Validate URL-carrying attributes
            if attr_name_lower in _URL_CARRYING_ATTRS:
                val = attr_value if isinstance(attr_value, str) else " ".join(attr_value)
                if _DANGEROUS_URI_SCHEMES_RE.match(val):
                    attrs_to_delete.append(attr_name)
                    removed_attrs += 1
                    logger.debug(
                        "sanitize_html: stripped dangerous URI in <%s %s>: %.80s",
                        element.name,
                        attr_name,
                        val,
                    )
                    continue

        for attr in attrs_to_delete:
            del element.attrs[attr]
            removed_attrs += 1

    # ── Step 4: Remove <img> tags (all external images = potential beacons) ──
    for img in soup.find_all("img"):
        img.decompose()
        removed_tags += 1

    # ── Step 5: Unwrap cosmetic presentational tags ───────────────────────────
    for tag_name in _UNWRAP_TAGS:
        for element in soup.find_all(tag_name):
            element.unwrap()

    if removed_tags or removed_attrs:
        logger.debug(
            "sanitize_html: removed %d dangerous tags, %d dangerous attributes.",
            removed_tags,
            removed_attrs,
        )

    return str(soup)


# ---------------------------------------------------------------------------
# Plain-text extractor
# ---------------------------------------------------------------------------

def extract_safe_text(raw_html: str) -> str:
    """
    Sanitize raw HTML from a dark-web page and return clean plain text.

    Useful when you want to pass .onion page content directly to
    ``ContentParser`` or ``Trafilatura`` without storing intermediate HTML.

    Steps:
    1. ``sanitize_html()`` – remove all dangerous elements/attributes.
    2. ``BeautifulSoup.get_text()`` – extract visible text only.
    3. Normalize whitespace.

    Parameters
    ----------
    raw_html : str
        Raw HTML from ``TorFetcher``.

    Returns
    -------
    str
        Plain text, safe for storage and downstream NLP processing.
    """
    sanitized = sanitize_html(raw_html)
    if not sanitized:
        return ""

    try:
        soup = BeautifulSoup(sanitized, "html.parser")
        text = soup.get_text(separator="\n", strip=True)
    except Exception as exc:
        logger.warning("extract_safe_text: text extraction failed – %s", exc)
        return ""

    # Normalize: collapse multiple blank lines to one
    text = re.sub(r"\n{3,}", "\n\n", text)
    # Normalize horizontal whitespace
    text = re.sub(r"[ \t]+", " ", text)
    return text.strip()


# ---------------------------------------------------------------------------
# Convenience: sanitize a FetchResult in-place
# ---------------------------------------------------------------------------

def sanitize_fetch_result_html(html: str) -> str:
    """
    Thin wrapper that sanitizes the ``html`` field of a FetchResult before
    it is passed to ``ContentParser.parse()``.

    This is the primary integration point used by ``main.py``::

        clean_html = sanitize_fetch_result_html(fetch_result.html)
        article = ContentParser.parse(url=url, html=clean_html, …)
    """
    return sanitize_html(html)
