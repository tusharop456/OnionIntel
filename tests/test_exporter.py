"""Unit tests for file persistence, Markdown generation, and JSON summaries."""
import json
from pathlib import Path
import pytest

from core.models import ExtractionStatus, ScrapedArticle
from storage.exporter import ReportExporter, slugify


def test_slugify():
    assert slugify("Hello World! 2025") == "hello_world_2025"
    assert slugify("https://techcrunch.com/article/") == "httpstechcrunchcomarticle"
    assert slugify("quantum---computing___breakthrough") == "quantum_computing_breakthrough"


def test_export_run(tmp_path: Path):
    exporter = ReportExporter(base_output_dir=tmp_path)

    articles = [
        ScrapedArticle(
            url="https://example.com/ai-news",
            title="AI Revolution in 2025",
            source_domain="example.com",
            content_markdown="Artificial intelligence has advanced substantially.",
            author="Ada Lovelace",
            published_date="2025-05-01",
            word_count=5,
            preview_text="Artificial intelligence has advanced substantially.",
            status=ExtractionStatus.SUCCESS,
        ),
        ScrapedArticle(
            url="https://blocked.com/paywall",
            title="Exclusive Content",
            source_domain="blocked.com",
            content_markdown="",
            word_count=0,
            status=ExtractionStatus.BLOCKED,
            error_message="Cloudflare Turnstile Active",
        ),
    ]

    run_dir, report_path = exporter.export_run("AI Revolution", articles)

    assert run_dir.exists()
    assert report_path.exists()
    assert report_path.name == "report.md"

    # Verify consolidated report contents
    report_content = report_path.read_text(encoding="utf-8")
    assert "# Research & Intelligence Report: AI Revolution" in report_content
    assert "Page 01" in report_content
    assert "Ada Lovelace" in report_content
    assert "Artificial intelligence has advanced substantially." in report_content
    assert "Table of Contents" in report_content

    pages_dir = run_dir / "pages"
    assert pages_dir.exists()

    # Verify Markdown files generated
    md_files = list(pages_dir.glob("*.md"))
    assert len(md_files) == 2

    # Check content of first markdown file
    site_1_md = pages_dir / "01_examplecom.md"
    assert site_1_md.exists()
    content = site_1_md.read_text(encoding="utf-8")
    assert 'title: "AI Revolution in 2025"' in content
    assert 'url: "https://example.com/ai-news"' in content
    assert 'author: "Ada Lovelace"' in content
    assert "Artificial intelligence has advanced substantially." in content

    # Verify summary.json exists
    summary_path = run_dir / "summary.json"
    assert summary_path.exists()
    summary_data = json.loads(summary_path.read_text(encoding="utf-8"))
    assert summary_data["query"] == "AI Revolution"
    assert summary_data["total_scraped"] == 2
    assert summary_data["successful"] == 1
    assert summary_data["blocked"] == 1
    assert len(summary_data["articles"]) == 2


def test_export_run_single_file(tmp_path: Path):
    exporter = ReportExporter(base_output_dir=tmp_path)

    articles = [
        ScrapedArticle(
            url="https://example.com/ai-direct",
            title="Direct Insights",
            source_domain="example.com",
            content_markdown="Direct extracted content without folders.",
            word_count=5,
            status=ExtractionStatus.SUCCESS,
        )
    ]

    output_dir, report_file = exporter.export_run("Direct Insights", articles, single_file=True)

    assert report_file.exists()
    assert report_file.name == "direct_insights_report.md"
    assert "Direct extracted content without folders." in report_file.read_text(encoding="utf-8")

    # Should not create nested pages folder or summary.json
    assert not (tmp_path / "pages").exists()
    assert not (tmp_path / "summary.json").exists()

