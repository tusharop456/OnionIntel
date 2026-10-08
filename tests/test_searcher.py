"""Unit tests for search discovery and URL sanitization."""
from unittest.mock import MagicMock, patch
import pytest

from config.settings import ScraperSettings
from core.searcher import (
    SearchService,
    extract_domain,
    extract_search_keywords,
    is_valid_article_url,
    sanitize_url,
)


def test_sanitize_url_removes_tracking_and_fragment():
    raw = "https://example.com/article/deep-learning?utm_source=twitter&utm_medium=social&keep_this=1#comments"
    clean = sanitize_url(raw)
    assert clean == "https://example.com/article/deep-learning?keep_this=1"


def test_sanitize_url_handles_invalid_schemes():
    assert sanitize_url("ftp://server.com/file.txt") is None
    assert sanitize_url("javascript:void(0)") is None
    assert sanitize_url("") is None
    assert sanitize_url(None) is None


def test_extract_domain():
    assert extract_domain("https://www.nature.com/articles/d41586-024-00001") == "nature.com"
    assert extract_domain("https://blog.google:8080/products/") == "blog.google"
    assert extract_domain("http://github.com/scrapling") == "github.com"


def test_is_valid_article_url_filters_files_and_media():
    settings = ScraperSettings()

    # Blocked extensions
    assert not is_valid_article_url("https://example.com/whitepaper.pdf", settings)
    assert not is_valid_article_url("https://example.com/archive.zip", settings)
    assert not is_valid_article_url("https://example.com/track.mp3", settings)
    assert not is_valid_article_url("https://example.com/video.mp4", settings)
    assert not is_valid_article_url("https://example.com/binary.exe", settings)

    # Blocked domains
    assert not is_valid_article_url("https://www.youtube.com/watch?v=dQw4w9WgXcQ", settings)
    assert not is_valid_article_url("https://youtu.be/dQw4w9WgXcQ", settings)
    assert not is_valid_article_url("https://facebook.com/post/123", settings)
    assert not is_valid_article_url("https://instagram.com/p/abc", settings)
    assert not is_valid_article_url("https://play.google.com/store/apps/details?id=test", settings)

    # Blocked login paths
    assert not is_valid_article_url("https://example.com/user/login", settings)
    assert not is_valid_article_url("https://example.com/auth/signin", settings)

    # Valid URLs
    assert is_valid_article_url("https://techcrunch.com/2025/01/01/ai-breakthroughs", settings)
    assert is_valid_article_url("https://arstechnica.com/science/2025/02/quantum-computing", settings)


def test_search_service_deduplication():
    settings = ScraperSettings()
    service = SearchService(settings=settings)

    mock_ddg_output = [
        {"href": "https://techcrunch.com/post-1", "title": "Post 1", "body": "Snippet 1"},
        {"href": "https://techcrunch.com/post-2", "title": "Post 2", "body": "Snippet 2"},  # Duplicate domain
        {"href": "https://arstechnica.com/article-1", "title": "Ars 1", "body": "Snippet Ars"},
        {"href": "https://youtube.com/watch?v=123", "title": "YT Video", "body": "Video snippet"},  # Blocked domain
        {"href": "https://research.google/papers/test.pdf", "title": "PDF paper", "body": "PDF"},  # Blocked extension
        {"href": "https://nature.com/articles/sample", "title": "Nature", "body": "Nature snippet"},
    ]

    with patch("core.searcher.DDGS") as mock_ddgs_cls:
        mock_instance = MagicMock()
        mock_instance.text.return_value = iter(mock_ddg_output)
        mock_ddgs_cls.return_value.__enter__.return_value = mock_instance

        results = service.search("artificial intelligence", limit=5, max_per_domain=1)

        domains = [r.source_domain for r in results]
        # Should contain techcrunch.com only once, arstechnica.com, and nature.com
        assert domains == ["techcrunch.com", "arstechnica.com", "nature.com"]
        assert len(results) == 3


def test_extract_search_keywords():
    # Simple query stays intact
    assert extract_search_keywords("quantum computing") == "quantum computing"

    # Multi-line complex user prompt
    prompt = """AI FOR BUSINESS & PRODUCTIVITY
- Core Focus Areas: Multi-Agent Workflows & Autonomous Ops, Enterprise Knowledge Retrieval & RAG
- Reference Prompts: Agentic customer support for edge cases; meeting copilot"""

    extracted = extract_search_keywords(prompt)
    assert "AI FOR BUSINESS PRODUCTIVITY" in extracted
    assert "Multi-Agent" in extracted
    assert "Autonomous" in extracted
    assert "RAG" in extracted

