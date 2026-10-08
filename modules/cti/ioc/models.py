"""
IOC data models.
"""
from datetime import datetime
from enum import Enum
from typing import Optional
from pydantic import BaseModel, Field


class IOCType(str, Enum):
    IPV4 = "ipv4"
    IPV6 = "ipv6"
    DOMAIN = "domain"
    URL = "url"
    EMAIL = "email"
    CVE = "cve"
    MD5 = "md5"
    SHA1 = "sha1"
    SHA256 = "sha256"
    BTC = "btc"
    ETH = "eth"
    XMR = "xmr"
    TELEGRAM = "telegram"
    PGP_FINGERPRINT = "pgp_fingerprint"
    ONION = "onion"


class IOCRecord(BaseModel):
    """A single extracted and validated indicator of compromise."""

    indicator: str = Field(..., description="Raw extracted value")
    indicator_type: IOCType
    normalized_value: str = Field(..., description="Canonical form")
    source_page: str = Field(default="", description="URL of the page this was found on")
    source_site: str = Field(default="", description="Root domain or .onion hostname")
    context_snippet: str = Field(default="", description="Sanitized surrounding text (max 500 chars)")
    confidence: str = Field(default="medium", description="high / medium / low")
    first_seen: Optional[datetime] = None
    last_seen: Optional[datetime] = None
