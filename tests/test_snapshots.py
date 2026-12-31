import sqlite3

import pytest

from modules.cti.change_detector import sha256_of
from modules.cti.snapshots import record_snapshot
from storage.database import CTIDatabase

NOW = "2026-01-01T00:00:00Z"
IOC = "domain:example.invalid"


@pytest.fixture
def page(tmp_path):
    db = CTIDatabase(tmp_path / "local.db")
    site = db.upsert_site("example.invalid", NOW, is_onion=False)
    return db, db.upsert_page(site, "example.invalid/a", NOW)


def record(page, **changes):
    db, page_id = page
    data = dict(page_id=page_id, run_id=None, timestamp=NOW, text="Page body",
                indicators={IOC}, title="Heading", http_status=200, word_count=2, content_sha=None)
    return [event.event_type for event in record_snapshot(db, **{**data, **changes})]


def test_body_title_and_indicators_are_independent(page):
    assert record(page) == ["PAGE_CREATED", "NEW_IOC"]
    assert record(page) == []
    assert record(page, text="  Page   body ") == []
    assert record(page, title="Different") == ["TITLE_CHANGED"]
    assert record(page, title="Different", text="New body") == ["PAGE_CHANGED"]
    assert record(page, title="Different", text="New body", indicators=set()) == ["REMOVED_IOC"]
    assert record(page, title="Different", text="New body") == ["NEW_IOC"]


@pytest.mark.parametrize("gap", [
    {"text": None}, {"text": " "}, {"indicators": None},
    {"text": "error", "http_status": 503, "indicators": set()},
])
def test_gap_never_establishes_removal(page, gap):
    record(page)
    assert record(page, **gap) == []
    db, pid = page
    assert db.get_latest_snapshot(pid)["normalized_text_sha256"] is None
    assert record(page) == []
    assert record(page, text="Revised body", indicators=set()) == ["PAGE_CHANGED", "REMOVED_IOC"]
    with sqlite3.connect(db.db_path) as conn:
        assert conn.execute("SELECT old_snapshot_id, new_snapshot_id FROM change_events "
                            "WHERE event_type='REMOVED_IOC'").fetchone() == (3, 4)


def test_legacy_database_reopens_with_exact_observation_scope(page):
    db, pid = page
    db.insert_snapshot(pid, None, NOW, None, sha256_of("Page body"), 200, "Heading", 2)
    indicator = db.upsert_indicator("domain", "example.invalid", NOW)
    db.insert_indicator_observation(indicator, pid, None, NOW)
    other = db.upsert_indicator("domain", "other.invalid", NOW)
    db.insert_indicator_observation(other, pid, None, "2025-12-30")
    with sqlite3.connect(db.db_path) as conn:
        conn.execute("ALTER TABLE page_snapshots DROP COLUMN comparison_iocs")
    reopened = CTIDatabase(db.db_path)
    assert reopened.comparison_baseline(pid)[1] == {IOC}
    assert record((reopened, pid)) == []
    assert record((reopened, pid), indicators=set()) == ["REMOVED_IOC"]
