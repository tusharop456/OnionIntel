"""Pydantic data schemas for Autonomous Deep Scraper."""
from datetime import datetime, timezone
from enum import Enum
from typing import List, Optional
from pydantic import BaseModel, Field, HttpUrl


class ExtractionStatus(str, Enum):
    """Status outcomes for a web page scrape operation."""
    SUCCESS = "success"
    TIMEOUT = "timeout"
    BLOCKED = "blocked"
    FAILED = "failed"


class SearchResult(BaseModel):
    """Discovered web link and preliminary metadata from search engine."""
    url: str = Field(..., description="Target canonical web link")
    title: str = Field(default="", description="Search snippet title")
    snippet: str = Field(default="", description="Summary excerpt from search result")
    source_domain: str = Field(..., description="Root domain or FQDN")


class ScrapedArticle(BaseModel):
    """Extracted, cleansed and structured page data."""
    url: str = Field(..., description="Canonical page URL")
    title: str = Field(default="", description="Extracted document title")
    source_domain: str = Field(..., description="Extracted root domain for source crediting")
    content_markdown: str = Field(default="", description="Cleaned, readable text body in Markdown")
    author: Optional[str] = Field(default=None, description="Identified author if present")
    published_date: Optional[str] = Field(default=None, description="Publication date if available")
    word_count: int = Field(default=0, description="Word count of markdown content")
    preview_text: str = Field(default="", description="First 200-300 characters excerpt")
    status: ExtractionStatus = Field(default=ExtractionStatus.SUCCESS, description="Scraping outcome status")
    error_message: Optional[str] = Field(default=None, description="Error reason if scrape failed")
    extracted_at: datetime = Field(
        default_factory=lambda: datetime.now(timezone.utc),
        description="UTC timestamp of extraction"
    )


class ScrapedArticleSummary(BaseModel):
    """Compact representation for consolidated summary report."""
    url: str
    title: str
    source_domain: str
    word_count: int
    status: ExtractionStatus
    preview_text: str
    markdown_file: Optional[str] = None
    error_message: Optional[str] = None


class ScrapeSummary(BaseModel):
    """Consolidated summary report for the entire scraping run."""
    query: str
    timestamp: str
    total_discovered: int
    total_scraped: int
    successful: int
    failed: int
    blocked: int
    timed_out: int
    output_dir: str
    articles: List[ScrapedArticleSummary]
