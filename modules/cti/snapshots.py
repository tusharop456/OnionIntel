"""Local snapshot comparison without persisting the article body."""
from typing import Optional

from storage.database import CTIDatabase
from .change_detector import ChangeDetector, ChangeEvent, normalize_text, sha256_of


def record_snapshot(
    db: CTIDatabase, *, page_id: int, run_id: Optional[int], timestamp: str,
    text: Optional[str], indicators: Optional[set[str]], title: Optional[str],
    http_status: Optional[int], word_count: int, content_sha: Optional[str],
) -> list[ChangeEvent]:
    """Missing text or indicators cannot establish a removal. An empty set can."""
    complete = bool(text and text.strip()) and indicators is not None and (
        http_status is None or http_status < 400
    )
    previous, old_iocs = db.comparison_baseline(page_id)
    digest = sha256_of(normalize_text(text)) if complete else None
    snapshot_id = db.insert_snapshot(
        page_id, run_id, timestamp, content_sha, digest, http_status, title,
        word_count, comparison_iocs=indicators if complete else None,
    )
    if not complete:
        return []
    changes = ChangeDetector().compare(
        old_text=None, new_text=text,
        previous_digest=previous["normalized_text_sha256"] if previous else None,
        legacy_digest=previous is not None and previous["comparison_iocs"] is None,
        old_title=previous["title"] if previous else None, new_title=title,
        old_iocs=old_iocs, new_iocs=indicators,
        old_http_status=previous["http_status"] if previous else None,
        new_http_status=http_status,
    )
    for change in changes:
        db.insert_change_event(
            page_id=page_id, event_type=change.event_type, detected_at=timestamp,
            old_snapshot_id=previous["id"] if previous else None,
            new_snapshot_id=snapshot_id, metadata=change.metadata,
        )
    return changes
