"""Persistence and report generation for scraped articles and JSON summaries."""
import json
import logging
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import List, Optional

from config.settings import ScraperSettings, get_settings
from core.models import ExtractionStatus, ScrapedArticle, ScrapedArticleSummary, ScrapeSummary

logger = logging.getLogger(__name__)


def slugify(text: str, max_length: int = 50) -> str:
    """Transform text into a safe filename slug."""
    text = text.lower().strip()
    text = re.sub(r"[^\w\s-]", "", text)
    text = re.sub(r"[\s_-]+", "_", text)
    return text[:max_length].strip("_")


class ReportExporter:
    """Exports scraped articles to per-page Markdown files and a consolidated summary.json."""

    def __init__(self, base_output_dir: Optional[Path] = None, settings: Optional[ScraperSettings] = None):
        self.settings = settings or get_settings()
        self.base_dir = base_output_dir or self.settings.output_dir

    def create_run_directory(self, query: str) -> Path:
        """Create timestamped folder for the current query run."""
        timestamp = datetime.now().strftime("%Y-%m-%d_%H%M%S")
        first_line = query.strip().splitlines()[0] if query and query.strip() else ""
        query_slug = slugify(first_line, max_length=30) or "search"
        run_folder = self.base_dir / f"{timestamp}_{query_slug}"
        pages_folder = run_folder / "pages"

        pages_folder.mkdir(parents=True, exist_ok=True)
        return run_folder

    def export_article_markdown(self, article: ScrapedArticle, pages_dir: Path, index: int) -> Path:
        """Save an individual article as a clean Markdown file with YAML frontmatter."""
        domain_slug = slugify(article.source_domain, max_length=25) or f"site_{index}"
        filename = f"{index:02d}_{domain_slug}.md"
        filepath = pages_dir / filename

        # Prepare frontmatter
        clean_title = (article.title or "Untitled").replace('"', '\\"')
        author_str = f'"{article.author}"' if article.author else "null"
        date_str = f'"{article.published_date}"' if article.published_date else "null"
        err_str = f'"{article.error_message}"' if article.error_message else "null"

        frontmatter = (
            "---\n"
            f'title: "{clean_title}"\n'
            f'url: "{article.url}"\n'
            f'source_domain: "{article.source_domain}"\n'
            f"author: {author_str}\n"
            f"published_date: {date_str}\n"
            f'scraped_at: "{article.extracted_at.isoformat()}"\n'
            f"word_count: {article.word_count}\n"
            f'status: "{article.status.value}"\n'
            f"error_message: {err_str}\n"
            "---\n\n"
        )

        body = article.content_markdown if article.content_markdown else f"*(No content extracted: {article.error_message or article.status.value})*"
        full_content = f"{frontmatter}# {article.title}\n\n{body}\n"

        filepath.write_text(full_content, encoding="utf-8")
        return filepath

    def export_summary(
        self,
        query: str,
        articles: List[ScrapedArticle],
        run_dir: Path,
        markdown_paths: dict[str, Path],
    ) -> Path:
        """Generate and save summary.json with run metrics and previews."""
        successful = sum(1 for a in articles if a.status == ExtractionStatus.SUCCESS)
        blocked = sum(1 for a in articles if a.status == ExtractionStatus.BLOCKED)
        timed_out = sum(1 for a in articles if a.status == ExtractionStatus.TIMEOUT)
        failed = len(articles) - successful

        article_summaries: List[ScrapedArticleSummary] = []
        for a in articles:
            md_path = markdown_paths.get(a.url)
            rel_path = str(md_path.relative_to(run_dir)) if md_path else None

            article_summaries.append(
                ScrapedArticleSummary(
                    url=a.url,
                    title=a.title,
                    source_domain=a.source_domain,
                    word_count=a.word_count,
                    status=a.status,
                    preview_text=a.preview_text,
                    markdown_file=rel_path,
                    error_message=a.error_message,
                )
            )

        summary = ScrapeSummary(
            query=query,
            timestamp=datetime.now(timezone.utc).isoformat(),
            total_discovered=len(articles),
            total_scraped=len(articles),
            successful=successful,
            failed=failed,
            blocked=blocked,
            timed_out=timed_out,
            output_dir=str(run_dir),
            articles=article_summaries,
        )

        summary_file = run_dir / "summary.json"
        summary_file.write_text(
            summary.model_dump_json(indent=2),
            encoding="utf-8",
        )
        return summary_file

    def export_consolidated_report(
        self,
        query: str,
        articles: List[ScrapedArticle],
        output_file: Path,
    ) -> Path:
        """
        Generate a single, comprehensive markdown document combining all extracted pages.
        Includes a Table of Contents, metadata summary, and the full content of each page.
        """
        output_file.parent.mkdir(parents=True, exist_ok=True)
        now_str = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        total_words = sum(a.word_count for a in articles)
        successful_articles = [a for a in articles if a.status == ExtractionStatus.SUCCESS]

        # Clean query display title (first non-empty line if multi-line)
        lines_query = [line.strip() for line in query.strip().splitlines() if line.strip()]
        query_title = lines_query[0] if lines_query else "Web Research Report"
        if len(query_title) > 90:
            query_title = query_title[:90] + "..."

        lines: List[str] = [
            f"# Research & Intelligence Report: {query_title}",
            "",
            "> **Automated Multi-Source Content Report**",
            ">",
            f"> - **Generated:** {now_str}",
            f"> - **Sources Scraped:** {len(articles)} total ({len(successful_articles)} successful)",
            f"> - **Total Content Extracted:** {total_words:,} words",
            "",
            "## 📑 Table of Contents",
            "",
            "| Page | Title | Source Domain | Words | Status |",
            "| :--- | :--- | :--- | :---: | :---: |",
        ]

        # Table of Contents rows
        for idx, article in enumerate(articles, start=1):
            anchor = f"page-{idx}-{slugify(article.source_domain, max_length=20)}"
            clean_title = (article.title or f"Page {idx}").replace("|", "\\|").strip()
            status_badge = "✅ Success" if article.status == ExtractionStatus.SUCCESS else f"⚠️ {article.status.value.capitalize()}"
            lines.append(f"| [Page {idx:02d}](#{anchor}) | [{clean_title}](#{anchor}) | `{article.source_domain}` | {article.word_count:,} | {status_badge} |")

        lines.extend(["", "---", ""])

        # Extracted pages content
        for idx, article in enumerate(articles, start=1):
            anchor = f"page-{idx}-{slugify(article.source_domain, max_length=20)}"
            page_title = article.title or "Untitled Document"

            lines.append(f'<a id="{anchor}"></a>')
            lines.append(f"## 📄 Page {idx:02d}: {page_title}")
            lines.append("")
            
            meta_items = [
                f"🔗 **Source:** [{article.url}]({article.url})",
                f"🌐 **Domain:** `{article.source_domain}`",
                f"📊 **Words:** {article.word_count:,}",
            ]
            if article.author:
                meta_items.append(f"✍️ **Author:** {article.author}")
            if article.published_date:
                meta_items.append(f"📅 **Date:** {article.published_date}")

            lines.append(" | ".join(meta_items))
            lines.append("")

            if article.content_markdown and article.content_markdown.strip():
                lines.append(article.content_markdown.strip())
            else:
                reason = article.error_message or article.status.value
                lines.append(f"> ⚠️ *No full text content extracted from this page (Status: `{reason}`).*")

            lines.append("")
            lines.append("---")
            lines.append("")

        output_file.write_text("\n".join(lines), encoding="utf-8")
        return output_file

    def export_run(
        self,
        query: str,
        articles: List[ScrapedArticle],
        single_file: bool = False,
        include_json: bool = True,
        custom_report_path: Optional[Path] = None,
    ) -> tuple[Path, Path]:
        """
        Perform export:
        - If single_file=True: exports only the consolidated report to output_dir without folder nesting.
        - Otherwise: creates run folder with report.md, pages/*.md, and summary.json.
        Returns: (run_dir_or_report_dir, report_file_path)
        """
        if single_file:
            first_line = query.strip().splitlines()[0] if query and query.strip() else ""
            query_slug = slugify(first_line, max_length=40) or "research_report"
            if custom_report_path:
                report_file = custom_report_path
            else:
                self.base_dir.mkdir(parents=True, exist_ok=True)
                report_file = self.base_dir / f"{query_slug}_report.md"

            self.export_consolidated_report(query, articles, report_file)
            logger.info(f"Consolidated single-file report exported to: {report_file}")
            return report_file.parent, report_file

        run_dir = self.create_run_directory(query)
        pages_dir = run_dir / "pages"

        markdown_paths: dict[str, Path] = {}
        for idx, article in enumerate(articles, start=1):
            md_file = self.export_article_markdown(article, pages_dir, idx)
            markdown_paths[article.url] = md_file

        # Generate the consolidated report.md as primary deliverable
        report_file = run_dir / "report.md"
        self.export_consolidated_report(query, articles, report_file)

        if include_json:
            self.export_summary(query, articles, run_dir, markdown_paths)

        logger.info(f"Scrape results exported to: {run_dir} (Report: {report_file})")
        return run_dir, report_file
