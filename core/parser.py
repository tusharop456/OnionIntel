"""HTML parsing, noise stripping, metadata extraction and Markdown conversion."""
import json
import logging
import re
from typing import Optional, Tuple
from bs4 import BeautifulSoup
import markdownify
import trafilatura

try:
    from scrapling.parser import Adaptor
except ImportError:
    try:
        from scrapling import Adaptor
    except ImportError:
        from scrapling import Selector as Adaptor
from core.models import ExtractionStatus, ScrapedArticle
from core.searcher import extract_domain

logger = logging.getLogger(__name__)

# Boilerplate tag names to discard
BOILERPLATE_TAGS = [
    "script", "style", "noscript", "nav", "header", "footer", "aside",
    "form", "iframe", "svg", "canvas", "button", "input", "select",
    "textarea", "dialog"
]

# Targeted regex for advertising, cookie walls, and sharing widgets
JUNK_CLASSES_REGEX = re.compile(
    r"\b(cookie[-_]?banner|cookie[-_]?consent|advertisement|ad[-_]?(?:slot|banner|unit|container|wrapper|box)?|ads[-_]?(?:slot|banner|unit|container)?|sponsor(?:ed)?|social[-_]?share|share[-_]?buttons|newsletter[-_]?box|newsletter[-_]?popup|modal[-_]?overlay|reactions[-_]?bar)\b",
    re.IGNORECASE,
)


class ContentParser:
    """Extracts metadata and clean, noise-free Markdown content from raw HTML."""

    @staticmethod
    def _clean_text(text: Optional[str]) -> str:
        """Strip redundant whitespace while preserving paragraph breaks."""
        if not text:
            return ""
        # Normalize double newlines and multiple spaces
        text = re.sub(r"[ \t]+", " ", text)
        text = re.sub(r"\n{3,}", "\n\n", text)
        return text.strip()

    @classmethod
    def extract_metadata_fallback(cls, soup: BeautifulSoup) -> Tuple[str, Optional[str], Optional[str]]:
        """Fallback extraction for title, author, and published date from HTML tags."""
        title = ""
        author = None
        date = None

        # 1. Title Extraction
        og_title = soup.find("meta", property="og:title")
        if og_title and og_title.get("content"):
            title = og_title["content"].strip()
        elif soup.title and soup.title.string:
            title = soup.title.string.strip()
        elif soup.h1:
            title = soup.h1.get_text().strip()

        # 2. Author Extraction
        meta_author = (
            soup.find("meta", attrs={"name": "author"}) or
            soup.find("meta", property="article:author") or
            soup.find("meta", property="og:author")
        )
        if meta_author and meta_author.get("content"):
            author = meta_author["content"].strip()
        else:
            author_tag = soup.find(class_=re.compile(r"author|byline", re.I))
            if author_tag:
                author_text = cls._clean_text(author_tag.get_text())
                if len(author_text) < 80:
                    author = author_text

        # 3. Published Date Extraction
        date_meta = (
            soup.find("meta", property="article:published_time") or
            soup.find("meta", attrs={"name": "pubdate"}) or
            soup.find("meta", attrs={"name": "publication_date"}) or
            soup.find("meta", attrs={"name": "date"})
        )
        if date_meta and date_meta.get("content"):
            date = date_meta["content"].strip()
        else:
            time_tag = soup.find("time")
            if time_tag:
                date = time_tag.get("datetime") or time_tag.get_text().strip()

        # 4. JSON-LD schema check if author or date missing
        if not author or not date:
            for script in soup.find_all("script", type="application/ld+json"):
                try:
                    data = json.loads(script.string or "")
                    if isinstance(data, list):
                        data = data[0] if data else {}
                    if isinstance(data, dict):
                        if not author and "author" in data:
                            auth_entry = data["author"]
                            if isinstance(auth_entry, dict):
                                author = auth_entry.get("name")
                            elif isinstance(auth_entry, list) and auth_entry:
                                author = auth_entry[0].get("name") if isinstance(auth_entry[0], dict) else str(auth_entry[0])
                            elif isinstance(auth_entry, str):
                                author = auth_entry
                        if not date and "datePublished" in data:
                            date = str(data["datePublished"])
                except Exception:
                    pass

        return title, author, date

    @classmethod
    def clean_html_dom(cls, html: str) -> BeautifulSoup:
        """Parse HTML with BeautifulSoup and prune noise nodes."""
        soup = BeautifulSoup(html, "html.parser")

        # Drop boilerplate tags
        for tag_name in BOILERPLATE_TAGS:
            for element in soup.find_all(tag_name):
                element.decompose()

        # Drop boilerplate classes and IDs using targeted word-boundary regex
        for element in soup.find_all(True):
            if not element.name:
                continue
            classes = " ".join(element.get("class", []))
            element_id = element.get("id", "")
            combined = f"{classes} {element_id}"
            if JUNK_CLASSES_REGEX.search(combined):
                element.decompose()

        return soup

    @classmethod
    def parse(
        cls,
        url: str,
        html: str,
        fallback_title: str = "",
        status: ExtractionStatus = ExtractionStatus.SUCCESS,
        error_message: Optional[str] = None,
    ) -> ScrapedArticle:
        """
        Parse raw HTML into a structured ScrapedArticle.
        Employs Trafilatura for primary main-text extraction with BS4 + Markdownify fallback.
        """
        domain = extract_domain(url)

        if status != ExtractionStatus.SUCCESS or not html:
            return ScrapedArticle(
                url=url,
                title=fallback_title or "Extraction Failed",
                source_domain=domain,
                content_markdown="",
                author=None,
                published_date=None,
                word_count=0,
                preview_text="",
                status=status,
                error_message=error_message,
            )

        title = fallback_title
        author = None
        published_date = None
        markdown_body = ""

        # Pre-clean DOM to guarantee elimination of ad divs, cookie banners, nav, footer
        soup = cls.clean_html_dom(html)
        cleaned_html = str(soup)

        # Strategy 1: Trafilatura (gold standard for noise stripping and article extraction)
        try:
            trafilatura_meta = trafilatura.extract_metadata(html)
            if trafilatura_meta:
                title = trafilatura_meta.title or title
                author = trafilatura_meta.author or author
                published_date = trafilatura_meta.date or published_date

            extracted_md = trafilatura.extract(
                cleaned_html,
                output_format="markdown",
                include_links=True,
                include_images=False,
                include_tables=True,
                favor_recall=True,
            )

            if extracted_md and len(extracted_md.strip()) > 80:
                markdown_body = cls._clean_text(extracted_md)
        except Exception as e:
            logger.debug(f"Trafilatura extraction encountered an issue: {e}")

        # Strategy 2: Scrapling Adaptor & BeautifulSoup fallback
        if not markdown_body or len(markdown_body.split()) < 20:
            logger.debug(f"Falling back to DOM pruning + Markdownify for {url}")
            try:
                # Use Scrapling Adaptor to inspect/validate if needed
                adaptor = Adaptor(cleaned_html)
                if not title and adaptor.css("title::text"):
                    title = str(adaptor.css("title::text")[0]).strip()

                dom_title, dom_author, dom_date = cls.extract_metadata_fallback(soup)
                title = title or dom_title or fallback_title
                author = author or dom_author
                published_date = published_date or dom_date

                # Find main content container
                main_container = (
                    soup.find("article") or
                    soup.find("main") or
                    soup.find(role="main") or
                    soup.find("div", class_=re.compile(r"content|article-body|post-content", re.I)) or
                    soup.body or
                    soup
                )

                converted = markdownify.markdownify(
                    str(main_container),
                    heading_style="ATX",
                    strip=["img", "button"],
                )
                markdown_body = cls._clean_text(converted)
            except Exception as e:
                logger.warning(f"Fallback parser error for {url}: {e}")
                markdown_body = ""

        # Compute word count and clean preview text
        words = markdown_body.split()
        word_count = len(words)
        
        # Clean preview snippet without Markdown hashes/links
        preview_clean = re.sub(r"[#*`\[\]\(\)>_]", "", markdown_body)
        preview_clean = cls._clean_text(preview_clean)
        preview_text = (preview_clean[:280] + "...") if len(preview_clean) > 280 else preview_clean

        # If after parsing, virtually no content was retrieved, mark appropriately
        final_status = status
        final_error = error_message
        if status == ExtractionStatus.SUCCESS and word_count < 15:
            final_status = ExtractionStatus.FAILED
            final_error = "Insufficient article body content found"

        return ScrapedArticle(
            url=url,
            title=title or fallback_title or "Untitled Page",
            source_domain=domain,
            content_markdown=markdown_body,
            author=author,
            published_date=published_date,
            word_count=word_count,
            preview_text=preview_text,
            status=final_status,
            error_message=final_error,
        )
