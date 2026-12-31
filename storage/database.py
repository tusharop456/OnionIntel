"""
CTI SQLite intelligence database.

Design principles
-----------------
- Parameterized SQL everywhere – no string concatenation of scraped values.
- WAL journal mode for safe concurrent reads alongside writes.
- Schema versioning via a user_version PRAGMA.
- All text from untrusted sources is stored as-is (sanitized before display).
- Foreign key constraints enforced.

Schema version history
----------------------
v1 – Initial schema: sites, pages, page_snapshots, media_objects,
     media_observations, indicators, indicator_observations,
     site_fingerprints, change_events, crawl_runs.
"""

import json
import logging
import sqlite3
from contextlib import contextmanager
from pathlib import Path
from typing import Generator, Optional

logger = logging.getLogger(__name__)

_SCHEMA_VERSION = 1

_SCHEMA_SQL = """
PRAGMA journal_mode = WAL;
PRAGMA foreign_keys = ON;
PRAGMA user_version = {version};

-- Track each scraping session
CREATE TABLE IF NOT EXISTS crawl_runs (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    started_at      TEXT NOT NULL,
    finished_at     TEXT,
    query           TEXT NOT NULL,
    source_mode     TEXT NOT NULL,          -- 'darkweb', 'clearnet', 'all'
    tor_proxy       TEXT,
    sites_processed INTEGER DEFAULT 0,
    pages_processed INTEGER DEFAULT 0,
    status          TEXT DEFAULT 'completed'
);

-- One row per unique .onion (or clearnet) site
CREATE TABLE IF NOT EXISTS sites (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    canonical_url   TEXT NOT NULL UNIQUE,
    first_seen      TEXT NOT NULL,
    last_seen       TEXT NOT NULL,
    status          TEXT NOT NULL DEFAULT 'unknown',  -- 'online','offline','unknown'
    is_onion        INTEGER NOT NULL DEFAULT 1
);

-- One row per unique page URL within a site
CREATE TABLE IF NOT EXISTS pages (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    site_id         INTEGER NOT NULL REFERENCES sites(id) ON DELETE CASCADE,
    canonical_url   TEXT NOT NULL UNIQUE,
    first_seen      TEXT NOT NULL,
    last_seen       TEXT NOT NULL
);

-- Snapshot of page content at each crawl
CREATE TABLE IF NOT EXISTS page_snapshots (
    id                    INTEGER PRIMARY KEY AUTOINCREMENT,
    page_id               INTEGER NOT NULL REFERENCES pages(id) ON DELETE CASCADE,
    crawl_run_id          INTEGER REFERENCES crawl_runs(id),
    retrieved_at          TEXT NOT NULL,
    content_sha256        TEXT,
    normalized_text_sha256 TEXT,
    http_status           INTEGER,
    title                 TEXT,
    word_count            INTEGER DEFAULT 0,
    raw_html_stored       INTEGER DEFAULT 0  -- 0=no, 1=yes (avoid storing raw onion HTML)
);

-- Unique media file (identified by SHA-256)
CREATE TABLE IF NOT EXISTS media_objects (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    sha256          TEXT NOT NULL UNIQUE,
    mime_detected   TEXT,
    mime_reported   TEXT,
    size_bytes      INTEGER,
    storage_path    TEXT,           -- relative path within quarantine directory
    first_seen      TEXT NOT NULL,
    status          TEXT NOT NULL DEFAULT 'quarantined'
);

-- Each time a media object is observed on a page
CREATE TABLE IF NOT EXISTS media_observations (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    media_id        INTEGER NOT NULL REFERENCES media_objects(id),
    page_id         INTEGER NOT NULL REFERENCES pages(id),
    source_url      TEXT,           -- original URL on the page
    original_filename TEXT,         -- untrusted original filename (stored only, never used as path)
    observed_at     TEXT NOT NULL
);

-- Unique indicator (by type + normalized_value)
CREATE TABLE IF NOT EXISTS indicators (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    type            TEXT NOT NULL,            -- 'ipv4','ipv6','domain','url','email','cve','md5','sha1','sha256','btc','eth','xmr','telegram','pgp'
    normalized_value TEXT NOT NULL,
    first_seen      TEXT NOT NULL,
    last_seen       TEXT NOT NULL,
    UNIQUE(type, normalized_value)
);

-- Each page on which an indicator was observed
CREATE TABLE IF NOT EXISTS indicator_observations (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    indicator_id    INTEGER NOT NULL REFERENCES indicators(id),
    page_id         INTEGER NOT NULL REFERENCES pages(id),
    crawl_run_id    INTEGER REFERENCES crawl_runs(id),
    observed_at     TEXT NOT NULL,
    context_snippet TEXT    -- sanitized, size-limited snippet
);

-- Site fingerprints for cross-site correlation
CREATE TABLE IF NOT EXISTS site_fingerprints (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    site_id         INTEGER NOT NULL REFERENCES sites(id) ON DELETE CASCADE,
    observed_at     TEXT NOT NULL,
    favicon_hash    TEXT,
    html_similarity_hash TEXT,
    title           TEXT,
    server_header   TEXT
);

-- Detected changes between page snapshots
CREATE TABLE IF NOT EXISTS change_events (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    page_id         INTEGER NOT NULL REFERENCES pages(id),
    event_type      TEXT NOT NULL,   -- 'PAGE_CREATED','PAGE_CHANGED','TITLE_CHANGED','NEW_IOC','REMOVED_IOC','NEW_MEDIA','REMOVED_MEDIA','SITE_ONLINE','SITE_OFFLINE'
    detected_at     TEXT NOT NULL,
    old_snapshot_id INTEGER REFERENCES page_snapshots(id),
    new_snapshot_id INTEGER REFERENCES page_snapshots(id),
    metadata_json   TEXT            -- additional event details as JSON
);

-- Correlation results
CREATE TABLE IF NOT EXISTS correlations (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    site_a_id       INTEGER NOT NULL REFERENCES sites(id),
    site_b_id       INTEGER NOT NULL REFERENCES sites(id),
    confidence      TEXT NOT NULL,  -- 'high','medium','low'
    evidence_json   TEXT NOT NULL,  -- JSON array of evidence items
    first_detected  TEXT NOT NULL,
    last_updated    TEXT NOT NULL
);
""".strip()


class CTIDatabase:
    """
    SQLite-backed CTI intelligence store.

    All SQL queries use parameterized placeholders (?). Scraped text is
    NEVER interpolated into SQL strings.
    """

    def __init__(self, db_path: Path) -> None:
        self.db_path = db_path
        self._ensure_schema()

    def _connect(self) -> sqlite3.Connection:
        """Open a connection with security-appropriate settings."""
        conn = sqlite3.connect(
            str(self.db_path),
            timeout=30,
            check_same_thread=False,
        )
        conn.row_factory = sqlite3.Row
        # Apply PRAGMAs on every new connection
        conn.execute("PRAGMA journal_mode = WAL")
        conn.execute("PRAGMA foreign_keys = ON")
        conn.execute("PRAGMA busy_timeout = 10000")
        return conn

    @contextmanager
    def _transaction(self) -> Generator[sqlite3.Connection, None, None]:
        """Context manager that commits on success and rolls back on error."""
        conn = self._connect()
        try:
            yield conn
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()

    def _ensure_schema(self) -> None:
        """Create tables if they don't exist and verify schema version."""
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        conn = self._connect()
        try:
            current_version = conn.execute("PRAGMA user_version").fetchone()[0]
            if current_version == 0:
                # Fresh database – apply schema
                # Execute statements individually for SQLite compatibility
                for statement in self._split_schema():
                    if statement.strip():
                        conn.execute(statement)
                conn.execute(f"PRAGMA user_version = {_SCHEMA_VERSION}")
                conn.commit()
                logger.info(
                    "CTIDatabase: schema v%d created at %s",
                    _SCHEMA_VERSION,
                    self.db_path,
                )
            elif current_version != _SCHEMA_VERSION:
                logger.warning(
                    "CTIDatabase: schema version mismatch (db=%d, code=%d) – "
                    "manual migration may be required",
                    current_version,
                    _SCHEMA_VERSION,
                )
            else:
                logger.debug(
                    "CTIDatabase: schema v%d OK at %s", current_version, self.db_path
                )
            # NULL indicates a legacy snapshot or an unavailable extraction.
            columns = {row[1] for row in conn.execute("PRAGMA table_info(page_snapshots)")}
            if "comparison_iocs" not in columns:
                conn.execute("ALTER TABLE page_snapshots ADD COLUMN comparison_iocs TEXT")
                conn.commit()
            # Ensure crawl_runs has status column for backward-compatibility
            try:
                conn.execute("ALTER TABLE crawl_runs ADD COLUMN status TEXT DEFAULT 'completed'")
                conn.commit()
            except sqlite3.OperationalError:
                pass
        finally:
            conn.close()

    @staticmethod
    def _split_schema() -> list[str]:
        """Split schema SQL into individual executable statements."""
        statements = []
        for block in _SCHEMA_SQL.split(";"):
            stmt = block.strip()
            if stmt and not stmt.startswith("PRAGMA user_version"):
                statements.append(stmt)
        return statements

    # ----------------------------------------------------------------
    # crawl_runs
    # ----------------------------------------------------------------

    def start_crawl_run(
        self,
        started_at: str,
        query: str,
        source_mode: str,
        tor_proxy: Optional[str] = None,
    ) -> int:
        """Insert a new crawl_run row and return its id."""
        with self._transaction() as conn:
            cur = conn.execute(
                """
                INSERT INTO crawl_runs (started_at, query, source_mode, tor_proxy)
                VALUES (?, ?, ?, ?)
                """,
                (started_at, query, source_mode, tor_proxy),
            )
            return cur.lastrowid  # type: ignore[return-value]

    def finish_crawl_run(
        self,
        run_id: int,
        finished_at: str,
        sites_processed: int,
        pages_processed: int,
        status: str = "completed",
    ) -> None:
        with self._transaction() as conn:
            conn.execute(
                """
                UPDATE crawl_runs
                SET finished_at = ?, sites_processed = ?, pages_processed = ?, status = ?
                WHERE id = ?
                """,
                (finished_at, sites_processed, pages_processed, status, run_id),
            )

    def get_crawl_run(self, run_id: int) -> Optional[dict]:
        with self._transaction() as conn:
            conn.row_factory = sqlite3.Row
            cur = conn.execute("SELECT * FROM crawl_runs WHERE id = ?", (run_id,))
            row = cur.fetchone()
            return dict(row) if row else None

    # ----------------------------------------------------------------
    # sites
    # ----------------------------------------------------------------

    def upsert_site(
        self,
        canonical_url: str,
        now: str,
        status: str = "unknown",
        is_onion: bool = True,
    ) -> int:
        """Insert or update a site row and return its id."""
        with self._transaction() as conn:
            conn.execute(
                """
                INSERT INTO sites (canonical_url, first_seen, last_seen, status, is_onion)
                VALUES (?, ?, ?, ?, ?)
                ON CONFLICT(canonical_url) DO UPDATE SET
                    last_seen = excluded.last_seen,
                    status    = excluded.status
                """,
                (canonical_url, now, now, status, int(is_onion)),
            )
            row = conn.execute(
                "SELECT id FROM sites WHERE canonical_url = ?", (canonical_url,)
            ).fetchone()
            return row["id"]

    # ----------------------------------------------------------------
    # pages
    # ----------------------------------------------------------------

    def upsert_page(self, site_id: int, canonical_url: str, now: str) -> int:
        """Insert or update a page row and return its id."""
        with self._transaction() as conn:
            conn.execute(
                """
                INSERT INTO pages (site_id, canonical_url, first_seen, last_seen)
                VALUES (?, ?, ?, ?)
                ON CONFLICT(canonical_url) DO UPDATE SET
                    last_seen = excluded.last_seen
                """,
                (site_id, canonical_url, now, now),
            )
            row = conn.execute(
                "SELECT id FROM pages WHERE canonical_url = ?", (canonical_url,)
            ).fetchone()
            return row["id"]

    # ----------------------------------------------------------------
    # page_snapshots
    # ----------------------------------------------------------------

    def insert_snapshot(
        self,
        page_id: int,
        crawl_run_id: Optional[int],
        retrieved_at: str,
        content_sha256: Optional[str],
        normalized_text_sha256: Optional[str],
        http_status: Optional[int],
        title: Optional[str],
        word_count: int,
        comparison_iocs: Optional[set[str]] = None,
    ) -> int:
        with self._transaction() as conn:
            cur = conn.execute(
                """
                INSERT INTO page_snapshots
                    (page_id, crawl_run_id, retrieved_at, content_sha256,
                     normalized_text_sha256, http_status, title, word_count, comparison_iocs)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    page_id, crawl_run_id, retrieved_at, content_sha256,
                    normalized_text_sha256, http_status, title, word_count,
                    json.dumps(sorted(comparison_iocs)) if comparison_iocs is not None else None,
                ),
            )
            return cur.lastrowid  # type: ignore[return-value]

    def comparison_baseline(self, page_id: int) -> tuple[Optional[sqlite3.Row], set[str]]:
        """Skip extraction gaps. Older writers linked observations by run and timestamp."""
        conn = self._connect()
        try:
            row = conn.execute("""
                SELECT * FROM page_snapshots
                WHERE page_id = ? AND normalized_text_sha256 IS NOT NULL
                  AND (http_status IS NULL OR http_status < 400)
                ORDER BY retrieved_at DESC, id DESC LIMIT 1
            """, (page_id,)).fetchone()
            if row is None:
                return None, set()
            if row["comparison_iocs"] is not None:
                return row, set(json.loads(row["comparison_iocs"]))
            observations = conn.execute("""
                SELECT i.type, i.normalized_value FROM indicator_observations io
                JOIN indicators i ON i.id = io.indicator_id
                WHERE io.page_id = ? AND io.crawl_run_id IS ? AND io.observed_at = ?
            """, (page_id, row["crawl_run_id"], row["retrieved_at"]))
            return row, {f"{kind}:{value}" for kind, value in observations}
        finally:
            conn.close()

    def get_latest_snapshot(self, page_id: int) -> Optional[sqlite3.Row]:
        """Return the most recent snapshot for a page, or None."""
        conn = self._connect()
        try:
            return conn.execute(
                """
                SELECT * FROM page_snapshots
                WHERE page_id = ?
                ORDER BY retrieved_at DESC, id DESC
                LIMIT 1
                """,
                (page_id,),
            ).fetchone()
        finally:
            conn.close()

    # ----------------------------------------------------------------
    # media_objects / media_observations
    # ----------------------------------------------------------------

    def upsert_media_object(
        self,
        sha256: str,
        mime_detected: Optional[str],
        mime_reported: Optional[str],
        size_bytes: Optional[int],
        storage_path: Optional[str],
        now: str,
        status: str = "quarantined",
    ) -> int:
        with self._transaction() as conn:
            conn.execute(
                """
                INSERT INTO media_objects
                    (sha256, mime_detected, mime_reported, size_bytes,
                     storage_path, first_seen, status)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(sha256) DO NOTHING
                """,
                (sha256, mime_detected, mime_reported, size_bytes,
                 storage_path, now, status),
            )
            row = conn.execute(
                "SELECT id FROM media_objects WHERE sha256 = ?", (sha256,)
            ).fetchone()
            return row["id"]

    def insert_media_observation(
        self,
        media_id: int,
        page_id: int,
        source_url: Optional[str],
        original_filename: Optional[str],
        observed_at: str,
    ) -> None:
        with self._transaction() as conn:
            conn.execute(
                """
                INSERT INTO media_observations
                    (media_id, page_id, source_url, original_filename, observed_at)
                VALUES (?, ?, ?, ?, ?)
                """,
                (media_id, page_id, source_url, original_filename, observed_at),
            )

    # ----------------------------------------------------------------
    # indicators / indicator_observations
    # ----------------------------------------------------------------

    def upsert_indicator(
        self,
        ioc_type: str,
        normalized_value: str,
        now: str,
    ) -> int:
        with self._transaction() as conn:
            conn.execute(
                """
                INSERT INTO indicators (type, normalized_value, first_seen, last_seen)
                VALUES (?, ?, ?, ?)
                ON CONFLICT(type, normalized_value) DO UPDATE SET
                    last_seen = excluded.last_seen
                """,
                (ioc_type, normalized_value, now, now),
            )
            row = conn.execute(
                "SELECT id FROM indicators WHERE type = ? AND normalized_value = ?",
                (ioc_type, normalized_value),
            ).fetchone()
            return row["id"]

    def insert_indicator_observation(
        self,
        indicator_id: int,
        page_id: int,
        crawl_run_id: Optional[int],
        observed_at: str,
        context_snippet: str = "",
    ) -> None:
        with self._transaction() as conn:
            conn.execute(
                """
                INSERT INTO indicator_observations
                    (indicator_id, page_id, crawl_run_id, observed_at, context_snippet)
                VALUES (?, ?, ?, ?, ?)
                """,
                (indicator_id, page_id, crawl_run_id, observed_at, context_snippet),
            )

    def get_indicators_for_page(self, page_id: int) -> list[sqlite3.Row]:
        conn = self._connect()
        try:
            return conn.execute(
                """
                SELECT i.type, i.normalized_value, io.context_snippet, io.observed_at
                FROM indicator_observations io
                JOIN indicators i ON i.id = io.indicator_id
                WHERE io.page_id = ?
                """,
                (page_id,),
            ).fetchall()
        finally:
            conn.close()

    # ----------------------------------------------------------------
    # site_fingerprints
    # ----------------------------------------------------------------

    def insert_fingerprint(
        self,
        site_id: int,
        observed_at: str,
        favicon_hash: Optional[str] = None,
        html_similarity_hash: Optional[str] = None,
        title: Optional[str] = None,
        server_header: Optional[str] = None,
    ) -> None:
        with self._transaction() as conn:
            conn.execute(
                """
                INSERT INTO site_fingerprints
                    (site_id, observed_at, favicon_hash, html_similarity_hash,
                     title, server_header)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (site_id, observed_at, favicon_hash, html_similarity_hash,
                 title, server_header),
            )

    # ----------------------------------------------------------------
    # change_events
    # ----------------------------------------------------------------

    def insert_change_event(
        self,
        page_id: int,
        event_type: str,
        detected_at: str,
        old_snapshot_id: Optional[int] = None,
        new_snapshot_id: Optional[int] = None,
        metadata: Optional[dict] = None,
    ) -> int:
        metadata_json = json.dumps(metadata or {})
        with self._transaction() as conn:
            cur = conn.execute(
                """
                INSERT INTO change_events
                    (page_id, event_type, detected_at, old_snapshot_id,
                     new_snapshot_id, metadata_json)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (
                    page_id, event_type, detected_at,
                    old_snapshot_id, new_snapshot_id, metadata_json,
                ),
            )
            return cur.lastrowid  # type: ignore[return-value]

    def get_change_events_for_page(self, page_id: int) -> list[sqlite3.Row]:
        conn = self._connect()
        try:
            return conn.execute(
                """
                SELECT * FROM change_events WHERE page_id = ?
                ORDER BY detected_at DESC
                """,
                (page_id,),
            ).fetchall()
        finally:
            conn.close()

    # ----------------------------------------------------------------
    # correlations
    # ----------------------------------------------------------------

    def upsert_correlation(
        self,
        site_a_id: int,
        site_b_id: int,
        confidence: str,
        evidence: list[dict],
        now: str,
    ) -> int:
        # Normalize ordering so (A,B) and (B,A) don't create duplicates
        a, b = (min(site_a_id, site_b_id), max(site_a_id, site_b_id))
        evidence_json = json.dumps(evidence)
        with self._transaction() as conn:
            conn.execute(
                """
                INSERT INTO correlations
                    (site_a_id, site_b_id, confidence, evidence_json,
                     first_detected, last_updated)
                VALUES (?, ?, ?, ?, ?, ?)
                ON CONFLICT DO NOTHING
                """,
                (a, b, confidence, evidence_json, now, now),
            )
            # Update if already exists
            conn.execute(
                """
                UPDATE correlations SET
                    confidence = ?, evidence_json = ?, last_updated = ?
                WHERE site_a_id = ? AND site_b_id = ?
                """,
                (confidence, evidence_json, now, a, b),
            )
            row = conn.execute(
                "SELECT id FROM correlations WHERE site_a_id = ? AND site_b_id = ?",
                (a, b),
            ).fetchone()
            return row["id"] if row else -1

    def get_all_correlations(self) -> list[sqlite3.Row]:
        conn = self._connect()
        try:
            return conn.execute(
                "SELECT * FROM correlations ORDER BY confidence, last_updated DESC"
            ).fetchall()
        finally:
            conn.close()

    # ----------------------------------------------------------------
    # Shared indicator lookup for correlation
    # ----------------------------------------------------------------

    def get_sites_sharing_indicator(
        self, ioc_type: str, normalized_value: str
    ) -> list[int]:
        """Return site IDs that share a specific indicator value."""
        conn = self._connect()
        try:
            rows = conn.execute(
                """
                SELECT DISTINCT s.id
                FROM sites s
                JOIN pages p ON p.site_id = s.id
                JOIN indicator_observations io ON io.page_id = p.id
                JOIN indicators i ON i.id = io.indicator_id
                WHERE i.type = ? AND i.normalized_value = ?
                """,
                (ioc_type, normalized_value),
            ).fetchall()
            return [r["id"] for r in rows]
        finally:
            conn.close()

    def get_sites_sharing_media(self, sha256: str) -> list[int]:
        """Return site IDs that share a specific media SHA-256."""
        conn = self._connect()
        try:
            rows = conn.execute(
                """
                SELECT DISTINCT s.id
                FROM sites s
                JOIN pages p ON p.site_id = s.id
                JOIN media_observations mo ON mo.page_id = p.id
                JOIN media_objects m ON m.id = mo.media_id
                WHERE m.sha256 = ?
                """,
                (sha256,),
            ).fetchall()
            return [r["id"] for r in rows]
        finally:
            conn.close()
