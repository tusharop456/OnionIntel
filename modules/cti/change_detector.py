"""
Change detection engine for CTI page monitoring.

Compares normalized text snapshots to detect meaningful changes.
Avoids false positives from timestamps, session IDs, and whitespace.

Event types emitted:
  PAGE_CREATED     – first time a page is seen
  PAGE_CHANGED     – content SHA-256 differs (after normalization)
  TITLE_CHANGED    – page title changed
  NEW_IOC          – indicator present in new snapshot, absent in old
  REMOVED_IOC      – indicator absent in new snapshot, present in old
  NEW_MEDIA        – media SHA-256 present in new snapshot, absent in old
  REMOVED_MEDIA    – media SHA-256 absent in new snapshot, present in old
  SITE_ONLINE      – site was offline, now reachable
  SITE_OFFLINE     – site was online, now unreachable

Design principles:
- Store evidence first, interpretation last.
- Do not infer attribution from detected changes.
- Normalization removes known dynamic tokens to reduce noise.
"""

import hashlib
import logging
import re
from typing import Optional

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Normalization patterns
# ---------------------------------------------------------------------------

# Patterns that produce noise in page comparisons
_NOISE_PATTERNS = [
    # Timestamps in common formats
    re.compile(r"\b\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})?\b"),
    re.compile(r"\b\d{10,13}\b"),  # Unix timestamps
    # Session/request IDs (UUIDs, 32-char hex tokens)
    re.compile(r"\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b", re.IGNORECASE),
    re.compile(r"\b[0-9a-f]{32}\b", re.IGNORECASE),  # request IDs / nonces
    # HTML comment timestamps
    re.compile(r"<!--.*?-->", re.DOTALL),
]


def normalize_text(text: str) -> str:
    """
    Apply noise-reduction normalization to text for change-detection comparison.

    - Strips known dynamic tokens (timestamps, UUIDs, nonces).
    - Normalizes whitespace.
    - Lowercases for case-insensitive comparison.

    Does NOT remove security-meaningful indicators.
    """
    if not text:
        return ""

    result = text
    for pattern in _NOISE_PATTERNS:
        result = pattern.sub("__DYNAMIC__", result)

    # Normalize whitespace
    result = re.sub(r"\s+", " ", result).strip().lower()
    return result


def sha256_of(text: str) -> str:
    """Return SHA-256 hex digest of text (UTF-8 encoded)."""
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


# ---------------------------------------------------------------------------
# Change detector
# ---------------------------------------------------------------------------


class ChangeEvent:
    """Represents a single detected change."""

    def __init__(
        self,
        event_type: str,
        metadata: Optional[dict] = None,
    ) -> None:
        self.event_type = event_type
        self.metadata = metadata or {}

    def __repr__(self) -> str:
        return f"ChangeEvent({self.event_type}, metadata={self.metadata})"


class ChangeDetector:
    """
    Detects changes between two page snapshots.

    Usage
    -----
    detector = ChangeDetector()
    events = detector.compare(
        old_snapshot=old,
        new_snapshot=new,
        old_iocs=old_ioc_set,
        new_iocs=new_ioc_set,
        old_media_hashes=old_hashes,
        new_media_hashes=new_hashes,
    )
    """

    def compare(
        self,
        old_text: Optional[str],
        new_text: str,
        old_title: Optional[str] = None,
        new_title: Optional[str] = None,
        old_iocs: Optional[set[str]] = None,
        new_iocs: Optional[set[str]] = None,
        old_media_hashes: Optional[set[str]] = None,
        new_media_hashes: Optional[set[str]] = None,
        old_http_status: Optional[int] = None,
        new_http_status: Optional[int] = None,
        *,
        previous_digest: Optional[str] = None,
        legacy_digest: bool = False,
    ) -> list[ChangeEvent]:
        """
        Compare old vs new page state and return detected ChangeEvents.

        Parameters
        ----------
        old_text : str or None
            Previous normalized page text. None = page not previously seen.
        new_text : str
            Current normalized page text.
        old_title / new_title : str
            Page titles.
        old_iocs / new_iocs : set[str]
            Sets of "type:normalized_value" strings for IOC comparison.
        old_media_hashes / new_media_hashes : set[str]
            Sets of media SHA-256 hashes for media comparison.
        old_http_status / new_http_status : int
            HTTP status codes for online/offline detection.

        Returns
        -------
        list[ChangeEvent]
        """
        events: list[ChangeEvent] = []

        # ── PAGE_CREATED ──────────────────────────────────────────────
        if old_text is None and previous_digest is None:
            events.append(ChangeEvent("PAGE_CREATED"))
            logger.debug("ChangeDetector: PAGE_CREATED")

        else:
            # ── Online / offline transitions ──────────────────────────
            if old_http_status is not None and new_http_status is not None:
                was_online = old_http_status < 400
                is_online = new_http_status < 400
                if was_online and not is_online:
                    events.append(ChangeEvent("SITE_OFFLINE", {
                        "old_status": old_http_status,
                        "new_status": new_http_status,
                    }))
                elif not was_online and is_online:
                    events.append(ChangeEvent("SITE_ONLINE", {
                        "old_status": old_http_status,
                        "new_status": new_http_status,
                    }))

            # ── Content change ────────────────────────────────────────
            # The original writer hashed unnormalized Markdown despite the column name.
            old_hash = previous_digest or sha256_of(normalize_text(old_text or ""))
            new_hash = sha256_of(new_text if legacy_digest else normalize_text(new_text))

            if old_hash != new_hash:
                events.append(ChangeEvent("PAGE_CHANGED", {
                    "old_sha256": old_hash,
                    "new_sha256": new_hash,
                }))
                logger.debug("ChangeDetector: PAGE_CHANGED")

            # ── Title change ──────────────────────────────────────────
            if (
                old_title is not None
                and new_title is not None
                and old_title.strip().lower() != new_title.strip().lower()
            ):
                events.append(ChangeEvent("TITLE_CHANGED", {
                    "old_title": old_title,
                    "new_title": new_title,
                }))

        # ── IOC changes ───────────────────────────────────────────────
        old_ioc_set = old_iocs or set()
        new_ioc_set = new_iocs or set()

        added_iocs = new_ioc_set - old_ioc_set
        removed_iocs = old_ioc_set - new_ioc_set

        for ioc in added_iocs:
            events.append(ChangeEvent("NEW_IOC", {"indicator": ioc}))

        for ioc in removed_iocs:
            events.append(ChangeEvent("REMOVED_IOC", {"indicator": ioc}))

        # ── Media changes ─────────────────────────────────────────────
        old_media_set = old_media_hashes or set()
        new_media_set = new_media_hashes or set()

        added_media = new_media_set - old_media_set
        removed_media = old_media_set - new_media_set

        for sha in added_media:
            events.append(ChangeEvent("NEW_MEDIA", {"sha256": sha}))

        for sha in removed_media:
            events.append(ChangeEvent("REMOVED_MEDIA", {"sha256": sha}))

        if events:
            logger.info(
                "ChangeDetector: %d event(s) detected: %s",
                len(events),
                [e.event_type for e in events],
            )

        return events
