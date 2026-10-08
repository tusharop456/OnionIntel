"""
Correlation engine – finds cross-site associations based on observable evidence.

Confidence scoring methodology (explicit, no magic numbers)
-----------------------------------------------------------
HIGH:
  Multiple strong indicators match (e.g. two or more of: BTC wallet, ETH
  address, XMR address, PGP fingerprint, email, media SHA-256).
  OR one cryptocurrency address + one other strong indicator.

MEDIUM:
  One strong unique indicator matches (crypto address, PGP fingerprint, email,
  identical media SHA-256).
  OR three or more medium-weight indicators match (domain, Telegram handle,
  favicon hash).

LOW:
  Only weak indicators match (content similarity, shared common domains,
  server headers, title patterns).
  No uniquely identifying indicator is shared.

The engine queries the CTI database for shared indicators and media.
It does NOT make attribution claims. The caller is responsible for
displaying the disclaimer from CorrelationResult.
"""

import logging
from typing import Optional

from modules.cti.correlation.models import CorrelationResult, EvidenceItem
from storage.database import CTIDatabase

logger = logging.getLogger(__name__)

# Indicator types considered "strong" (unique/high-value identifiers)
_STRONG_IOC_TYPES = frozenset({
    "btc", "eth", "xmr",
    "pgp_fingerprint",
    "email",
    "sha256",   # Matching SHA256 hashes in IOC context are rare and meaningful
})

# Indicator types considered "medium"
_MEDIUM_IOC_TYPES = frozenset({
    "md5", "sha1",
    "telegram",
    "onion",
})

# Indicator types considered "weak"
_WEAK_IOC_TYPES = frozenset({
    "domain", "url", "ipv4", "ipv6", "cve",
})


def _weight_for_type(ioc_type: str) -> str:
    if ioc_type in _STRONG_IOC_TYPES:
        return "strong"
    if ioc_type in _MEDIUM_IOC_TYPES:
        return "medium"
    return "weak"


class CorrelationEngine:
    """
    Queries the CTI database to find cross-site associations based on
    shared observable evidence.

    Parameters
    ----------
    db : CTIDatabase
        Initialized database instance.
    """

    def __init__(self, db: CTIDatabase) -> None:
        self.db = db

    def correlate_all_sites(self) -> list[CorrelationResult]:
        """
        Run full correlation analysis across all sites in the database.

        Returns a list of CorrelationResult objects for site pairs with
        at least one piece of shared evidence.

        DISCLAIMER: Results indicate similarity/association, NOT shared operators.
        """
        # Get all unique indicators and find which sites share them
        results: list[CorrelationResult] = []
        conn = self.db._connect()

        try:
            # Get all indicators with more than one site association
            rows = conn.execute("""
                SELECT i.type, i.normalized_value, COUNT(DISTINCT p.site_id) AS site_count
                FROM indicators i
                JOIN indicator_observations io ON io.indicator_id = i.id
                JOIN pages p ON p.id = io.page_id
                GROUP BY i.type, i.normalized_value
                HAVING site_count > 1
            """).fetchall()
        finally:
            conn.close()

        # For each shared indicator, get the sites that share it
        site_pair_evidence: dict[tuple[int, int], list[EvidenceItem]] = {}

        for row in rows:
            ioc_type = row["type"]
            ioc_value = row["normalized_value"]
            sites = self.db.get_sites_sharing_indicator(ioc_type, ioc_value)

            weight = _weight_for_type(ioc_type)

            for i in range(len(sites)):
                for j in range(i + 1, len(sites)):
                    pair = (min(sites[i], sites[j]), max(sites[i], sites[j]))
                    ev = EvidenceItem(
                        evidence_type="shared_ioc",
                        description=f"Shared {ioc_type}: {ioc_value[:40]}{'...' if len(ioc_value) > 40 else ''}",
                        indicator_type=ioc_type,
                        indicator_value=ioc_value,
                        weight=weight,
                    )
                    site_pair_evidence.setdefault(pair, []).append(ev)

        # Also check shared media SHA-256
        conn = self.db._connect()
        try:
            media_rows = conn.execute("""
                SELECT m.sha256, COUNT(DISTINCT p.site_id) AS site_count
                FROM media_objects m
                JOIN media_observations mo ON mo.media_id = m.id
                JOIN pages p ON p.id = mo.page_id
                GROUP BY m.sha256
                HAVING site_count > 1
            """).fetchall()
        finally:
            conn.close()

        for row in media_rows:
            sha256 = row["sha256"]
            sites = self.db.get_sites_sharing_media(sha256)

            for i in range(len(sites)):
                for j in range(i + 1, len(sites)):
                    pair = (min(sites[i], sites[j]), max(sites[i], sites[j]))
                    ev = EvidenceItem(
                        evidence_type="shared_media",
                        description=f"Identical media file: sha256={sha256[:16]}…",
                        indicator_value=sha256,
                        weight="strong",
                    )
                    site_pair_evidence.setdefault(pair, []).append(ev)

        # Build CorrelationResult objects
        conn = self.db._connect()
        try:
            site_url_map: dict[int, str] = {
                row["id"]: row["canonical_url"]
                for row in conn.execute("SELECT id, canonical_url FROM sites").fetchall()
            }
        finally:
            conn.close()

        for (site_a_id, site_b_id), evidence_items in site_pair_evidence.items():
            confidence = self._compute_confidence(evidence_items)

            result = CorrelationResult(
                site_a_id=site_a_id,
                site_b_id=site_b_id,
                site_a_url=site_url_map.get(site_a_id, str(site_a_id)),
                site_b_url=site_url_map.get(site_b_id, str(site_b_id)),
                confidence=confidence,
                evidence=evidence_items,
            )
            results.append(result)

            logger.info(
                "CorrelationEngine: %s <-> %s | confidence=%s | evidence=%d items",
                result.site_a_url,
                result.site_b_url,
                confidence,
                len(evidence_items),
            )

        return results

    @staticmethod
    def _compute_confidence(evidence: list[EvidenceItem]) -> str:
        """
        Compute confidence from explicit evidence weights.

        Methodology (documented – no magic numbers):
        - Count strong, medium, weak evidence items.
        - HIGH: ≥2 strong items, OR 1 crypto/PGP/email + 1 other strong.
        - MEDIUM: ≥1 strong item, OR ≥3 medium items.
        - LOW: anything weaker.
        """
        strong_count = sum(1 for e in evidence if e.weight == "strong")
        medium_count = sum(1 for e in evidence if e.weight == "medium")

        if strong_count >= 2:
            return "high"
        if strong_count == 1 and medium_count >= 1:
            return "high"
        if strong_count >= 1:
            return "medium"
        if medium_count >= 3:
            return "medium"
        return "low"
