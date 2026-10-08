"""Unit tests for content cleansing, metadata extraction and Markdown generation."""
import pytest
from core.models import ExtractionStatus
from core.parser import ContentParser


SAMPLE_HTML = """
<!DOCTYPE html>
<html>
<head>
    <title>Quantum Computing Breakthrough 2025</title>
    <meta name="author" content="Dr. Alan Turing">
    <meta property="article:published_time" content="2025-06-15T10:00:00Z">
</head>
<body>
    <header>
        <nav>
            <a href="/">Home</a> | <a href="/news">News</a>
        </nav>
    </header>
    <div class="cookie-banner">Please accept all tracking cookies!</div>
    
    <article>
        <h1>Quantum Computing Breakthrough 2025</h1>
        <p class="byline">By Dr. Alan Turing on June 15, 2025</p>
        
        <p>Researchers have demonstrated fault-tolerant topological qubits operating at room temperature.
        This milestone paves the way for commercial scale quantum advantage across drug discovery and cryptography.</p>
        
        <div class="advertisement">Buy our quantum stock now!</div>
        
        <p>The new architecture leverages Majorana zero modes with error suppression rates exceeding 99.99%.
        Future experiments aim to scale to 1,000 logical qubits by the end of the decade.</p>
    </article>
    
    <aside class="sidebar">
        <h3>Related Stories</h3>
        <ul><li>Other news item</li></ul>
    </aside>
    <footer>
        <p>&copy; 2025 Quantum News Daily. All rights reserved.</p>
    </footer>
    <script>console.log("tracking code");</script>
</body>
</html>
"""


def test_clean_html_dom_removes_boilerplate():
    soup = ContentParser.clean_html_dom(SAMPLE_HTML)

    # Boilerplate tags should be stripped
    assert soup.find("nav") is None
    assert soup.find("footer") is None
    assert soup.find("script") is None
    assert soup.find("aside") is None

    # Boilerplate classes should be stripped
    assert soup.find(class_="cookie-banner") is None
    assert soup.find(class_="advertisement") is None

    # Main article should remain intact
    article = soup.find("article")
    assert article is not None
    assert "fault-tolerant topological qubits" in article.get_text()


def test_extract_metadata_fallback():
    soup = ContentParser.clean_html_dom(SAMPLE_HTML)
    title, author, date = ContentParser.extract_metadata_fallback(soup)

    assert title == "Quantum Computing Breakthrough 2025"
    assert author == "Dr. Alan Turing"
    assert date == "2025-06-15T10:00:00Z"


def test_parse_scraped_article():
    article = ContentParser.parse(
        url="https://quantum-daily.org/breakthrough-2025",
        html=SAMPLE_HTML,
        fallback_title="Fallback Title",
        status=ExtractionStatus.SUCCESS,
    )

    assert article.status == ExtractionStatus.SUCCESS
    assert article.source_domain == "quantum-daily.org"
    assert "Quantum Computing Breakthrough" in article.title
    assert article.author is not None and "Alan Turing" in article.author
    assert article.word_count > 20
    assert "topological qubits" in article.content_markdown
    # Ensure ads and cookie banners are not in markdown output
    assert "Buy our quantum stock" not in article.content_markdown
    assert "Please accept all tracking cookies" not in article.content_markdown
    assert len(article.preview_text) > 0


def test_parse_failed_status():
    article = ContentParser.parse(
        url="https://blocked-domain.com/secret",
        html="",
        fallback_title="Blocked Page",
        status=ExtractionStatus.BLOCKED,
        error_message="Access denied by Cloudflare",
    )

    assert article.status == ExtractionStatus.BLOCKED
    assert article.word_count == 0
    assert article.content_markdown == ""
    assert article.error_message == "Access denied by Cloudflare"
