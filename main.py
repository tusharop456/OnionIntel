"""Main CLI entrypoint for Autonomous Deep Scraper using Typer and Rich."""
import logging
import sys
import time
from enum import Enum
from pathlib import Path
from typing import List, Optional
import typer
from rich import box
from rich.console import Console
from rich.panel import Panel
from rich.progress import BarColumn, Progress, SpinnerColumn, TextColumn, TimeElapsedColumn
from rich.table import Table

from config.settings import ScraperSettings, get_settings
from core.fetcher import StealthFetcher
from core.models import ExtractionStatus, ScrapedArticle, SearchResult
from core.parser import ContentParser
from core.searcher import SearchService
from storage.exporter import ReportExporter


# ---------------------------------------------------------------------------
# CTI / Dark-web source mode
# ---------------------------------------------------------------------------

class SourceMode(str, Enum):
    """Routing mode that controls which discovery + fetch pipeline is used."""
    CLEARNET = "clearnet"
    DARKWEB = "darkweb"
    ALL = "all"

# Configure logging
logging.basicConfig(
    level=logging.WARNING,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    datefmt="%H:%M:%S",
)
logger = logging.getLogger(__name__)
# Configure UTF-8 encoding on Windows to support Unicode and Rich box characters
if sys.platform == "win32":
    try:
        if hasattr(sys.stdout, "reconfigure"):
            sys.stdout.reconfigure(encoding="utf-8", errors="replace")
        if hasattr(sys.stderr, "reconfigure"):
            sys.stderr.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass

console = Console(legacy_windows=False)
app = typer.Typer(
    name="autonomous-scraper",
    help="Autonomous Deep Scraper: Stealth web discovery, extraction & structured reporting.",
    add_completion=False,
)

BANNER = """[bold cyan]╔═══════════════════════════════════════════════════════════════╗[/]
[bold cyan]║[/]       [bold white]AUTONOMOUS DEEP SCRAPER[/] [dim]v0.2.0[/]  [bold red]+ CTI Dark Web[/]         [bold cyan]║[/]
[bold cyan]║[/]  [dim]Clearnet • Dark Web (.onion) • Anti-Bot • Clean Markdown[/]   [bold cyan]║[/]
[bold cyan]╚═══════════════════════════════════════════════════════════════╝[/]"""


@app.callback(invoke_without_command=True)
def main_callback(ctx: typer.Context):
    """Global callback."""
    if ctx.invoked_subcommand is None:
        console.print(BANNER)
        console.print("\n[dim]Run [bold white]python main.py scrape --help[/] for usage instructions.[/dim]\n")


@app.command(name="version")
def version_cmd():
    """Display tool version and engine information."""
    console.print(BANNER)
    console.print("\n[bold green]Autonomous Deep Scraper[/] [cyan]v0.2.0[/]")
    console.print("[dim]Python 3.11+ • Scrapling • DuckDuckGo • Trafilatura • Rich • Typer[/dim]")
    console.print("[dim]CTI Extension: Ahmia .onion discovery • Tor SOCKS5 • Threat sanitizer[/dim]\n")


def parse_prompt_file_content(raw_text: str) -> tuple[str, dict]:
    """
    Parse a prompt file which may include in-file configuration options either in
    YAML/Markdown frontmatter (--- ... ---) or simple key: value header lines.

    Supported in-file keys:
      - limit / sources / websites / count (int): number of sites to discover & scrape
      - no_json / no-json / skip_json (bool): skip generating summary.json
      - single_file / single-file / report_only (bool): single consolidated report.md
      - concurrency / threads (int): worker threads
      - stealth / stealth_browser (bool): enable browser stealth mode
      - min_delay (float): minimum delay in seconds
      - max_delay (float): maximum delay in seconds
      - headless (bool): headless browser mode
      - output_dir (str / Path): output directory
    """
    import json
    import re

    raw = raw_text.strip()
    config = {}

    def _parse_bool(val: str) -> bool:
        return str(val).strip().lower() in ("true", "yes", "1", "y", "enable", "enabled", "on")

    # 1. Check if the file is formatted as pure JSON
    if raw.startswith("{") and raw.endswith("}"):
        try:
            data = json.loads(raw)
            if isinstance(data, dict):
                prompt = data.get("query") or data.get("prompt") or data.get("topic") or ""
                for k, v in data.items():
                    k_clean = k.lower().replace("-", "_")
                    if k_clean in ("query", "prompt", "topic"):
                        continue
                    config[k_clean] = v
                return str(prompt).strip(), config
        except Exception:
            pass

    # 2. Check for YAML frontmatter between '---'
    frontmatter_match = re.match(r"^---\s*\r?\n(.*?)\r?\n---\s*\r?\n?(.*)$", raw, re.DOTALL)
    header_block = ""
    body = raw
    if frontmatter_match:
        header_block = frontmatter_match.group(1)
        body = frontmatter_match.group(2).strip()
    else:
        # Check for top-of-file key-value lines
        recognized_keys = {
            "limit", "sources", "websites", "count",
            "no_json", "no-json", "skip_json",
            "single_file", "single-file", "report_only",
            "concurrency", "threads",
            "stealth", "stealth_browser",
            "min_delay", "min-delay",
            "max_delay", "max-delay",
            "headless", "output_dir", "output",
            "source", "mode", "tor_proxy", "tor", "proxy", "max_results",
        }
        lines = raw.splitlines()
        header_lines = []
        body_lines = []
        in_header = True
        for line in lines:
            stripped = line.strip()
            if in_header:
                if not stripped:
                    in_header = False
                    continue
                if stripped.startswith(("#", "-", "*", ">")):
                    in_header = False
                    body_lines.append(line)
                    continue
                if ":" in stripped:
                    potential_key = stripped.split(":", 1)[0].strip().lower().replace("-", "_")
                    if potential_key in recognized_keys:
                        header_lines.append(stripped)
                        continue
                in_header = False
                body_lines.append(line)
            else:
                body_lines.append(line)
        if header_lines:
            header_block = "\n".join(header_lines)
            body = "\n".join(body_lines).strip()

    # Parse header_block key-values
    if header_block:
        for line in header_block.splitlines():
            line = line.strip()
            if not line or line.startswith("#") or ":" not in line:
                continue
            key_raw, val_raw = line.split(":", 1)
            key = key_raw.strip().lower().replace("-", "_")
            val = val_raw.strip().strip("'\"")

            if key in ("limit", "sources", "websites", "count"):
                try:
                    config["limit"] = int(val)
                except ValueError:
                    pass
            elif key in ("no_json", "skip_json"):
                config["no_json"] = _parse_bool(val)
            elif key in ("single_file", "report_only"):
                config["single_file"] = _parse_bool(val)
            elif key in ("concurrency", "threads"):
                try:
                    config["concurrency"] = int(val)
                except ValueError:
                    pass
            elif key in ("stealth", "stealth_browser"):
                config["stealth_browser"] = _parse_bool(val)
            elif key in ("min_delay",):
                try:
                    config["min_delay"] = float(val)
                except ValueError:
                    pass
            elif key in ("max_delay",):
                try:
                    config["max_delay"] = float(val)
                except ValueError:
                    pass
            elif key in ("headless",):
                config["headless"] = _parse_bool(val)
            elif key in ("output_dir", "output"):
                config["output_dir"] = Path(val)
            elif key in ("source", "mode"):
                config["source"] = val.lower()
            elif key in ("tor_proxy", "tor", "proxy"):
                config["tor_proxy"] = val
            elif key in ("max_results",):
                try:
                    config["max_results"] = int(val)
                except ValueError:
                    pass

    return body, config


@app.command(name="scrape")
def scrape_cmd(
    query: Optional[str] = typer.Argument(
        None,
        help="Search query, research topic, keywords, or path to a prompt file (e.g. prompt.txt or @prompt.txt)",
    ),
    file: Optional[Path] = typer.Option(
        None,
        "--file",
        "-f",
        help="Path to a text or markdown file containing the prompt or search topic",
    ),
    limit: Optional[int] = typer.Option(None, "--limit", "-n", min=1, max=50, help="Number of distinct sources to discover and scrape (default: 10)"),
    concurrency: Optional[int] = typer.Option(None, "--concurrency", "-c", min=1, max=20, help="Concurrent scraping threads (default: 5)"),
    headless: Optional[bool] = typer.Option(None, "--headless/--no-headless", help="Run stealth browser in headless mode (default: True)"),
    stealth_browser: Optional[bool] = typer.Option(None, "--stealth-browser", "-s", help="Force Camoufox/Playwright stealth browser mode (default: False)"),
    min_delay: Optional[float] = typer.Option(None, "--min-delay", help="Minimum intentional delay between requests (default: 0.8s)"),
    max_delay: Optional[float] = typer.Option(None, "--max-delay", help="Maximum intentional delay between requests (default: 1.5s)"),
    output_dir: Optional[Path] = typer.Option(None, "--output-dir", "-o", help="Custom base output directory"),
    single_file: Optional[bool] = typer.Option(None, "--single-file", "--report-only", help="Export all extracted pages directly into a single consolidated report.md"),
    no_json: Optional[bool] = typer.Option(None, "--no-json", help="Skip generating summary.json and only produce human-readable Markdown report"),
    verbose: bool = typer.Option(False, "--verbose", "-v", help="Enable verbose debug logs"),
    # ── CTI / Dark-web flags ────────────────────────────────────────────────
    source: SourceMode = typer.Option(
        SourceMode.CLEARNET,
        "--source",
        help="Discovery pipeline: 'clearnet' (DuckDuckGo), 'darkweb' (.onion via Tor), or 'all' (both merged)",
        case_sensitive=False,
    ),
    tor_proxy: str = typer.Option(
        "socks5://127.0.0.1:9050",
        "--tor-proxy",
        help="SOCKS5 Tor proxy address used for .onion fetching (default: socks5://127.0.0.1:9050)",
    ),
    max_results: Optional[int] = typer.Option(
        None,
        "--max-results",
        min=1,
        max=100,
        help="Maximum .onion results to discover in dark-web / all mode (overrides --limit for dark-web)",
    ),
    db_path: Optional[Path] = typer.Option(
        None,
        "--db-path",
        help="Path to SQLite CTI intelligence database (default: evidence/cti_intel.db for dark-web/all)",
    ),
    quarantine_media: bool = typer.Option(
        False,
        "--quarantine-media",
        help="Download and quarantine discovered media files through Tor with magic-byte verification",
    ),
    max_crawl_seconds: int = typer.Option(
        900,
        "--max-crawl-seconds",
        min=1,
        help="Maximum run-wide crawl duration in seconds (default: 900s)",
    ),
):
    """
    Search web sources for a query, stealth-scrape content, and output clean Markdown + consolidated reports.

    Source modes
    ------------
    clearnet  – Default.  DuckDuckGo discovery + Scrapling stealth fetcher.
                Identical to the original pipeline; no Tor proxy is contacted.
    darkweb   – Ahmia .onion discovery + SOCKS5-routed Tor fetcher.
                Requires a local Tor process (default port 9050 or 9150).
    all       – Both pipelines run; results are merged before export.
    """
    if verbose:
        logging.getLogger().setLevel(logging.DEBUG)
        logger.setLevel(logging.DEBUG)

    # Resolve prompt from --file or positional argument / file path
    loaded_from_file: Optional[Path] = None
    prompt_text: Optional[str] = None
    file_config: dict = {}

    if file is not None:
        if not file.is_file():
            console.print(f"[bold red]✖ Prompt file not found:[/] {file}")
            raise typer.Exit(code=1)
        raw_text = file.read_text(encoding="utf-8").strip()
        loaded_from_file = file
        prompt_text, file_config = parse_prompt_file_content(raw_text)
    elif query is not None:
        is_explicit_at = query.startswith("@")
        candidate_str = query[1:] if is_explicit_at else query
        if len(candidate_str) < 260:
            try:
                candidate_path = Path(candidate_str)
                if is_explicit_at:
                    if not candidate_path.is_file():
                        console.print(f"[bold red]✖ Prompt file not found for '@':[/] {candidate_path}")
                        raise typer.Exit(code=1)
                    raw_text = candidate_path.read_text(encoding="utf-8").strip()
                    loaded_from_file = candidate_path
                    prompt_text, file_config = parse_prompt_file_content(raw_text)
                elif candidate_path.is_file() and (
                    candidate_path.suffix != ""
                    or "/" in candidate_str
                    or "\\" in candidate_str
                    or candidate_str.startswith(".")
                ):
                    raw_text = candidate_path.read_text(encoding="utf-8").strip()
                    loaded_from_file = candidate_path
                    prompt_text, file_config = parse_prompt_file_content(raw_text)
            except (OSError, ValueError):
                pass

        if prompt_text is None:
            prompt_text = query.strip()
    else:
        # Auto-detect prompt.txt in the current directory if no query or file specified
        default_prompt = Path("prompt.txt")
        if default_prompt.is_file():
            raw_text = default_prompt.read_text(encoding="utf-8").strip()
            loaded_from_file = default_prompt
            prompt_text, file_config = parse_prompt_file_content(raw_text)

    if not prompt_text:
        console.print(BANNER)
        console.print("\n[bold red]✖ Error: Missing search query or prompt.[/]")
        console.print("[dim]Please provide a search topic, specify a prompt file with [bold white]-f / --file <filename>[/], or create a [bold white]prompt.txt[/].[/dim]")
        console.print("[dim]Examples:[/dim]")
        console.print("  [bold white].venv\\Scripts\\python main.py scrape -f prompt.txt[/]")
        console.print("  [bold white].venv\\Scripts\\python main.py scrape prompt.txt[/]")
        console.print("  [bold white].venv\\Scripts\\python main.py scrape \"AI agents for productivity\" --single-file[/]\n")
        raise typer.Exit(code=1)

    query = prompt_text

    # Merge configuration: CLI options take precedence over file-level settings, followed by defaults
    limit = limit if limit is not None else file_config.get("limit", 10)
    concurrency = concurrency if concurrency is not None else file_config.get("concurrency", 5)
    single_file = single_file if single_file is not None else file_config.get("single_file", False)
    no_json = no_json if no_json is not None else file_config.get("no_json", False)
    stealth_browser = stealth_browser if stealth_browser is not None else file_config.get("stealth_browser", False)
    headless = headless if headless is not None else file_config.get("headless", True)
    if min_delay is None and "min_delay" in file_config:
        min_delay = file_config["min_delay"]
    if max_delay is None and "max_delay" in file_config:
        max_delay = file_config["max_delay"]
    if output_dir is None and "output_dir" in file_config:
        output_dir = Path(file_config["output_dir"])
    if "source" in file_config and source == SourceMode.CLEARNET:
        try:
            source = SourceMode(file_config["source"])
        except (ValueError, KeyError):
            pass
    if "tor_proxy" in file_config and tor_proxy == "socks5://127.0.0.1:9050":
        tor_proxy = str(file_config["tor_proxy"])
    if max_results is None and "max_results" in file_config:
        max_results = file_config["max_results"]
    if db_path is None and "db_path" in file_config:
        db_path = Path(file_config["db_path"])
    if not quarantine_media and "quarantine_media" in file_config:
        quarantine_media = bool(file_config["quarantine_media"])

    console.print(BANNER)

    # Resolve effective dark-web result count
    darkweb_limit = max_results if max_results is not None else limit

    # Format query display in panel
    lines = [l.strip() for l in query.splitlines() if l.strip()]
    if len(lines) > 1:
        query_display = f"{lines[0]} [dim]({len(lines)} lines in prompt)[/dim]"
    else:
        query_display = (query[:80] + "...") if len(query) > 80 else query

    file_note = f"\n[bold yellow]Prompt File:[/] [cyan]{loaded_from_file}[/]" if loaded_from_file else ""
    cfg_summary = [f"[cyan]{k}:[/] {v}" for k, v in file_config.items()]
    file_cfg_note = f"\n[bold yellow]File Settings:[/] {', '.join(cfg_summary)}" if cfg_summary else ""

    # Build source mode label for the panel
    if source == SourceMode.CLEARNET:
        source_label = "[bold green]Clearnet[/] (DuckDuckGo)"
        proxy_note = ""
    elif source == SourceMode.DARKWEB:
        source_label = "[bold red]Dark Web[/] (.onion via Tor)"
        proxy_note = f"\n[bold yellow]Tor Proxy:[/] [dim]{tor_proxy}[/]"
    else:
        source_label = "[bold magenta]All[/] (Clearnet + Dark Web)"
        proxy_note = f"\n[bold yellow]Tor Proxy:[/] [dim]{tor_proxy}[/]"

    console.print(
        Panel.fit(
            f"[bold yellow]Query:[/] [white]{query_display}[/]{file_note}\n"
            f"[bold yellow]Source Mode:[/] {source_label}{proxy_note}\n"
            f"[bold yellow]Target Sources:[/] {limit}  │  "
            f"[bold yellow]Concurrency:[/] {concurrency}  │  "
            f"[bold yellow]Single File:[/] {'Yes' if single_file else 'No'}  │  "
            f"[bold yellow]Skip JSON:[/] {'Yes' if no_json else 'No'}\n"
            f"[bold yellow]Fetch Mode:[/] {'Browser Stealth' if stealth_browser else 'Fast TLS Impersonation (Auto-Upgrade)'}{file_cfg_note}",
            title="[bold green]Task Parameters[/]",
            border_style="cyan",
        )
    )

    # Initialize settings and override with CLI args if specified
    settings = get_settings()
    if min_delay is not None:
        settings.min_delay = min_delay
    if max_delay is not None:
        settings.max_delay = max_delay
    settings.headless = headless
    settings.use_stealth_browser = stealth_browser
    if output_dir:
        settings.output_dir = output_dir

    scraped_articles: List[ScrapedArticle] = []
    crawl_start_mono = time.monotonic()
    crawl_deadline = crawl_start_mono + float(max_crawl_seconds)

    # =========================================================================
    # CLEARNET PIPELINE  (source=clearnet or source=all)
    # Identical to the original implementation – zero behavioral changes.
    # =========================================================================
    if source in (SourceMode.CLEARNET, SourceMode.ALL):
        # 1. Search & URL Discovery
        searcher = SearchService(settings=settings)
        with console.status("[bold cyan]Discovering top sources via DuckDuckGo...", spinner="dots"):
            clearnet_results: List[SearchResult] = searcher.search(query=query, limit=limit)

        if not clearnet_results and source == SourceMode.CLEARNET:
            console.print("[bold red]✖ No accessible web sources discovered for the query.[/]")
            console.print("[dim]Try refining your keywords or checking your internet connection.[/dim]")
            raise typer.Exit(code=1)

        if clearnet_results:
            # Display discovered sources table
            src_table = Table(
                title=f"[cyan]Clearnet[/] Discovered Sources ({len(clearnet_results)} links)",
                box=box.ROUNDED,
                header_style="bold magenta",
            )
            src_table.add_column("#", style="dim", width=4, justify="right")
            src_table.add_column("Domain", style="cyan", width=22)
            src_table.add_column("Snippet Title", style="white", min_width=30)
            src_table.add_column("URL", style="dim blue", no_wrap=True)

            for idx, r in enumerate(clearnet_results, start=1):
                clean_title = (r.title[:45] + "...") if len(r.title) > 45 else r.title
                src_table.add_row(str(idx), r.source_domain, clean_title or "[dim]No title[/]", r.url)

            console.print(src_table)
            console.print()

            # 2. Stealth Concurrent Extraction
            fetcher = StealthFetcher(settings=settings)
            url_to_search_res = {r.url: r for r in clearnet_results}
            urls_to_scrape = [r.url for r in clearnet_results]

            with Progress(
                SpinnerColumn(),
                TextColumn("[progress.description]{task.description}"),
                BarColumn(bar_width=40, style="cyan", complete_style="green"),
                TextColumn("[progress.percentage]{task.percentage:>3.0f}%"),
                TextColumn("•"),
                TimeElapsedColumn(),
                console=console,
            ) as progress:
                scrape_task = progress.add_task(
                    "[bold cyan]Extracting clearnet pages under anti-bot radar...",
                    total=len(urls_to_scrape),
                )

                def on_clearnet_fetch_completed(url: str, fetch_res):
                    search_item = url_to_search_res.get(url)
                    fallback_title = search_item.title if search_item else ""
                    article = ContentParser.parse(
                        url=url,
                        html=fetch_res.html,
                        fallback_title=fallback_title,
                        status=fetch_res.status,
                        error_message=fetch_res.error_message,
                    )
                    scraped_articles.append(article)
                    progress.advance(scrape_task)

                fetcher.fetch_all(
                    urls=urls_to_scrape,
                    concurrency=concurrency,
                    force_browser=stealth_browser,
                    progress_callback=on_clearnet_fetch_completed,
                    deadline=crawl_deadline,
                )

    # =========================================================================
    # DARK WEB PIPELINE  (source=darkweb or source=all)
    # Uses TorSearcher (Ahmia discovery) + TorFetcher (SOCKS5h) + sanitizers.
    # =========================================================================
    if source in (SourceMode.DARKWEB, SourceMode.ALL):
        # Lazy import so clearnet-only runs never load CTI dependencies
        from modules.cti.tor_searcher import TorSearcher
        from modules.cti.tor_fetcher import TorFetcher
        from modules.cti.sanitizers import sanitize_fetch_result_html

        dw_limit = darkweb_limit or 10

        # ── Tor connectivity pre-flight check ─────────────────────────────────
        console.print()
        console.print(
            Panel.fit(
                f"[bold red]🧅 CTI Dark Web Mode Active[/]\n"
                f"[dim]Tor proxy:[/] [cyan]{tor_proxy}[/]\n"
                f"[dim]Discovery:[/] Ahmia clearnet gateway (ahmia.fi)\n"
                f"[dim]Fetching:[/] SOCKS5h-routed • JS disabled • 35s timeout • 5MB cap",
                title="[bold red]CTI Engine[/]",
                border_style="red",
            )
        )

        tor_fetcher = TorFetcher(proxy_url=tor_proxy)
        with console.status("[bold red]Verifying Tor proxy connectivity...", spinner="dots"):
            tor_alive = tor_fetcher.check_tor_connectivity()

        if not tor_alive:
            console.print(
                "[bold red]✖ Tor proxy unreachable.[/] "
                f"[dim]Ensure Tor is running on [white]{tor_proxy}[/].[/dim]"
            )
            if source == SourceMode.DARKWEB:
                console.print("[dim]Install Tor: https://www.torproject.org/download/ and start the service.[/dim]")
                raise typer.Exit(code=1)
            else:
                console.print("[bold yellow]⚠  Skipping dark-web pipeline (continuing with clearnet results).[/]")
        else:
            console.print("[bold green]✔ Tor proxy reachable.[/] Proceeding with .onion discovery.")

            # 1. Dark-web discovery via Ahmia (routed through Tor)
            tor_searcher = TorSearcher(proxy_url=tor_proxy)
            with console.status(
                "[bold red]Querying Ahmia for .onion hidden services...", spinner="dots"
            ):
                onion_results: List[SearchResult] = tor_searcher.search(
                    query=query, max_results=dw_limit
                )

            if not onion_results:
                console.print("[bold yellow]⚠ Ahmia returned no indexed .onion results for this query.[/]")
            else:
                # Display discovered .onion sources
                onion_table = Table(
                    title=f"[red]Dark Web[/] .onion Sources ({len(onion_results)} links)",
                    box=box.ROUNDED,
                    header_style="bold red",
                )
                onion_table.add_column("#", style="dim", width=4, justify="right")
                onion_table.add_column(".onion Domain", style="red", width=30)
                onion_table.add_column("Snippet Title", style="white", min_width=30)

                for idx, r in enumerate(onion_results, start=1):
                    clean_title = (r.title[:45] + "...") if len(r.title) > 45 else r.title
                    onion_table.add_row(
                        str(idx), r.source_domain, clean_title or "[dim]No title[/]"
                    )

                console.print(onion_table)
                console.print()

                # 2. Tor-routed extraction with JS-disabled fetcher and CTI intelligence pipeline
                import hashlib
                from datetime import datetime, timezone
                from storage.database import CTIDatabase
                from modules.cti.ioc import IOCExtractor
                from modules.cti.media import extract_media_references, MediaDownloader
                from modules.cti.change_detector import ChangeDetector
                from modules.cti.correlation import CorrelationEngine

                effective_db_path = db_path or Path("evidence/cti_intel.db")
                effective_db_path.parent.mkdir(parents=True, exist_ok=True)
                cti_db = CTIDatabase(effective_db_path)
                start_iso = datetime.now(timezone.utc).isoformat()
                crawl_run_id = cti_db.start_crawl_run(
                    started_at=start_iso,
                    query=query,
                    source_mode=source.value,
                    tor_proxy=tor_proxy,
                )
                ioc_extractor = IOCExtractor()
                change_detector = ChangeDetector()
                media_downloader = (
                    MediaDownloader(
                        quarantine_dir=effective_db_path.parent / "quarantine",
                        proxy_url=tor_proxy,
                        deadline=crawl_deadline,
                    )
                    if quarantine_media
                    else None
                )

                total_iocs_extracted = 0
                total_media_refs_found = 0
                total_changes_detected = 0

                onion_urls = [r.url for r in onion_results]
                url_to_onion_res = {r.url: r for r in onion_results}

                with Progress(
                    SpinnerColumn(),
                    TextColumn("[progress.description]{task.description}"),
                    BarColumn(bar_width=40, style="red", complete_style="bold red"),
                    TextColumn("[progress.percentage]{task.percentage:>3.0f}%"),
                    TextColumn("•"),
                    TimeElapsedColumn(),
                    console=console,
                ) as progress:
                    dw_task = progress.add_task(
                        "[bold red]Fetching .onion pages through Tor (JS disabled)...",
                        total=len(onion_urls),
                    )

                    def on_darkweb_fetch_completed(url: str, fetch_res):
                        nonlocal total_iocs_extracted, total_media_refs_found, total_changes_detected
                        search_item = url_to_onion_res.get(url)
                        fallback_title = search_item.title if search_item else ""

                        # ── Media Discovery (BEFORE sanitization on raw HTML) ──
                        media_refs = extract_media_references(fetch_res.html, source_page=url)
                        total_media_refs_found += len(media_refs)
                        quarantined_evidences = []
                        if media_downloader and media_refs and time.monotonic() < crawl_deadline:
                            for m_ref in media_refs:
                                if time.monotonic() >= crawl_deadline:
                                    logger.warning("Crawl deadline reached: stopping media collection for %s", url)
                                    break
                                try:
                                    ev = media_downloader.download(m_ref)
                                    quarantined_evidences.append(ev)
                                except Exception as exc:
                                    logger.warning("Media download failed for %s: %s", m_ref.url, exc)

                        # ── Sanitize before parsing: strip all dangerous HTML ──
                        safe_html = sanitize_fetch_result_html(fetch_res.html)

                        article = ContentParser.parse(
                            url=url,
                            html=safe_html,
                            fallback_title=fallback_title,
                            status=fetch_res.status,
                            error_message=fetch_res.error_message,
                        )
                        scraped_articles.append(article)

                        # ── IOC Extraction from article content ──
                        extracted_iocs = ioc_extractor.extract(
                            text=article.content_markdown or article.preview_text,
                            source_page=url,
                            source_site=article.source_domain,
                        )
                        total_iocs_extracted += len(extracted_iocs)

                        # ── CTI Storage & Change Detection ──
                        now_iso = datetime.now(timezone.utc).isoformat()
                        site_id = cti_db.upsert_site(
                            canonical_url=article.source_domain,
                            now=now_iso,
                            status="online" if fetch_res.status == ExtractionStatus.SUCCESS else "offline",
                            is_onion=True,
                        )
                        page_id = cti_db.upsert_page(site_id=site_id, canonical_url=url, now=now_iso)

                        # Change detection vs previous snapshot
                        prev_snap = cti_db.get_latest_snapshot(page_id)
                        old_text = prev_snap["title"] if prev_snap else None
                        change_events = change_detector.compare(
                            old_text=old_text,
                            new_text=article.content_markdown or article.preview_text,
                            old_title=prev_snap["title"] if prev_snap else None,
                            new_title=article.title,
                            new_iocs={f"{i.indicator_type.value}:{i.normalized_value}" for i in extracted_iocs},
                            old_http_status=prev_snap["http_status"] if prev_snap else None,
                            new_http_status=fetch_res.status_code,
                        )
                        total_changes_detected += len(change_events)
                        for ch_ev in change_events:
                            cti_db.insert_change_event(
                                page_id=page_id,
                                event_type=ch_ev.event_type,
                                detected_at=now_iso,
                                old_snapshot_id=prev_snap["id"] if prev_snap else None,
                                metadata=ch_ev.metadata,
                            )

                        content_sha = hashlib.sha256(fetch_res.html.encode("utf-8")).hexdigest() if fetch_res.html else None
                        norm_sha = hashlib.sha256(article.content_markdown.encode("utf-8")).hexdigest() if article.content_markdown else None
                        cti_db.insert_snapshot(
                            page_id=page_id,
                            crawl_run_id=crawl_run_id,
                            retrieved_at=now_iso,
                            content_sha256=content_sha,
                            normalized_text_sha256=norm_sha,
                            http_status=fetch_res.status_code,
                            title=article.title,
                            word_count=article.word_count,
                        )

                        for ioc in extracted_iocs:
                            ind_id = cti_db.upsert_indicator(
                                ioc_type=ioc.indicator_type.value,
                                normalized_value=ioc.normalized_value,
                                now=now_iso,
                            )
                            cti_db.insert_indicator_observation(
                                indicator_id=ind_id,
                                page_id=page_id,
                                crawl_run_id=crawl_run_id,
                                observed_at=now_iso,
                                context_snippet=ioc.context_snippet,
                            )

                        for ev in quarantined_evidences:
                            if ev.sha256:
                                mime_folder = "images" if (ev.mime_detected or "").startswith("image/") else "videos"
                                media_id = cti_db.upsert_media_object(
                                    sha256=ev.sha256,
                                    mime_detected=ev.mime_detected,
                                    mime_reported=ev.mime_reported,
                                    size_bytes=ev.size_bytes,
                                    storage_path=f"quarantine/{mime_folder}/{ev.sha256}",
                                    now=now_iso,
                                    status=ev.status.value,
                                )
                                cti_db.insert_media_observation(
                                    media_id=media_id,
                                    page_id=page_id,
                                    source_url=ev.source_url,
                                    original_filename=ev.original_filename,
                                    observed_at=now_iso,
                                )

                        progress.advance(dw_task)

                    tor_fetcher.fetch_all(
                        urls=onion_urls,
                        concurrency=min(concurrency, 3),   # Tor-safe concurrency cap
                        progress_callback=on_darkweb_fetch_completed,
                        deadline=crawl_deadline,
                    )

                # ── Correlation analysis across CTI database ──
                unique_domains = {a.source_domain for a in scraped_articles}
                now_finished = datetime.now(timezone.utc).isoformat()
                is_crawl_timed_out = (time.monotonic() >= crawl_deadline) or any(
                    a.status == ExtractionStatus.TIMEOUT for a in scraped_articles
                )
                run_status = "timed_out" if is_crawl_timed_out else "completed"
                cti_db.finish_crawl_run(
                    run_id=crawl_run_id,
                    finished_at=now_finished,
                    sites_processed=len(unique_domains),
                    pages_processed=len(scraped_articles),
                    status=run_status,
                )
                if is_crawl_timed_out:
                    console.print(
                        f"[bold yellow]⏱ Run-wide crawl deadline reached ({max_crawl_seconds}s). "
                        f"Partial results ({len(scraped_articles)} pages) safely persisted to database.[/]"
                    )
                correlation_engine = CorrelationEngine(db=cti_db)
                correlations = correlation_engine.correlate_all_sites()
                now_corr = datetime.now(timezone.utc).isoformat()
                for c in correlations:
                    cti_db.upsert_correlation(
                        site_a_id=c.site_a_id,
                        site_b_id=c.site_b_id,
                        confidence=c.confidence,
                        evidence=[e.model_dump() for e in c.evidence],
                        now=now_corr,
                    )

                # Display CTI overview panel
                cti_panel_text = (
                    f"[bold white]CTI Database:[/]          [cyan]{effective_db_path}[/]\n"
                    f"[bold white]Unique Sites Stored:[/]   {len(unique_domains)}\n"
                    f"[bold white]Extracted IOCs:[/]        {total_iocs_extracted}\n"
                    f"[bold white]Media Refs Discovered:[/] {total_media_refs_found}\n"
                    f"[bold white]Change Events:[/]         {total_changes_detected}\n"
                    f"[bold white]Correlations Found:[/]    {len(correlations)}"
                )
                if correlations:
                    high_confs = sum(1 for c in correlations if c.confidence == "high")
                    med_confs = sum(1 for c in correlations if c.confidence == "medium")
                    cti_panel_text += f" [dim]({high_confs} HIGH, {med_confs} MEDIUM)[/dim]"
                console.print()
                console.print(
                    Panel(
                        cti_panel_text,
                        title="[bold red]CTI Intelligence Collection Summary[/]",
                        border_style="red",
                    )
                )

    # Guard: nothing was fetched at all
    if not scraped_articles:
        console.print("[bold red]✖ No content was extracted from any source.[/]")
        raise typer.Exit(code=1)

    # 3. Export to Markdown and Reports
    exporter = ReportExporter(settings=settings)
    export_msg = "Writing consolidated report.md..." if single_file else "Writing consolidated report.md, pages, and summary..."
    with console.status(f"[bold green]{export_msg}", spinner="bouncingBar"):
        run_dir, report_path = exporter.export_run(
            query=query,
            articles=scraped_articles,
            single_file=single_file,
            include_json=not no_json,
        )

    # 4. Results Summary Table
    results_table = Table(
        title="Scrape Results Overview",
        box=box.DOUBLE_EDGE,
        header_style="bold yellow",
    )
    results_table.add_column("Status", justify="center", width=12)
    results_table.add_column("Domain", style="cyan", width=22)
    results_table.add_column("Extracted Title", style="white", min_width=30)
    results_table.add_column("Words", justify="right", style="green", width=8)
    results_table.add_column("Author / Date", style="dim", width=20)

    success_count = 0
    blocked_count = 0
    timeout_count = 0
    failed_count = 0

    for article in scraped_articles:
        if article.status == ExtractionStatus.SUCCESS:
            status_badge = "[bold green]SUCCESS[/]"
            success_count += 1
        elif article.status == ExtractionStatus.BLOCKED:
            status_badge = "[bold red]BLOCKED[/]"
            blocked_count += 1
        elif article.status == ExtractionStatus.TIMEOUT:
            status_badge = "[bold yellow]TIMEOUT[/]"
            timeout_count += 1
        else:
            status_badge = "[dim red]FAILED[/]"
            failed_count += 1

        title_display = (article.title[:38] + "...") if len(article.title) > 38 else article.title
        author_date = []
        if article.author:
            author_date.append(article.author[:12])
        if article.published_date:
            author_date.append(article.published_date[:10])
        meta_display = " • ".join(author_date) if author_date else "[dim]N/A[/]"

        results_table.add_row(
            status_badge,
            article.source_domain,
            title_display,
            f"{article.word_count:,}",
            meta_display,
        )

    console.print()
    console.print(results_table)

    # Final metrics banner
    total_words = sum(a.word_count for a in scraped_articles)
    if single_file:
        summary_panel_text = (
            f"[bold green]✔ Execution Completed Successfully[/]\n\n"
            f"[bold white]Total Sources Scraped:[/] {len(scraped_articles)} "
            f"([green]{success_count} success[/], [red]{blocked_count} blocked[/], [yellow]{timeout_count} timeout[/], [dim]{failed_count} failed[/])\n"
            f"[bold white]Total Extracted Words:[/] {total_words:,}\n\n"
            f"[bold yellow]📖 Consolidated Report:[/] [bold cyan]{report_path}[/]\n"
            f"[dim]All extracted content compiled into a single document organized by page.[/dim]"
        )
    else:
        summary_file = run_dir / "summary.json"
        summary_panel_text = (
            f"[bold green]✔ Execution Completed Successfully[/]\n\n"
            f"[bold white]Total Sources Scraped:[/] {len(scraped_articles)} "
            f"([green]{success_count} success[/], [red]{blocked_count} blocked[/], [yellow]{timeout_count} timeout[/], [dim]{failed_count} failed[/])\n"
            f"[bold white]Total Extracted Words:[/] {total_words:,}\n\n"
            f"[bold yellow]📖 Consolidated Report:[/] [bold cyan]{report_path}[/]\n"
            f"[bold yellow]📁 Run Directory:[/]        [cyan]{run_dir}[/]\n"
            f"[bold yellow]📄 Individual Pages:[/]    [cyan]{run_dir / 'pages'}[/]"
        )
        if not no_json and summary_file.exists():
            summary_panel_text += f"\n[dim white]⚙️ Raw Summary JSON:[/]    [dim cyan]{summary_file}[/]"

    console.print(
        Panel(
            summary_panel_text,
            title="[bold green]Summary Statistics & Report Output[/]",
            border_style="green",
        )
    )


# ---------------------------------------------------------------------------
# CTI Subcommands
# ---------------------------------------------------------------------------

@app.command(name="correlate")
def correlate_cmd(
    db_path: Path = typer.Option(
        Path("evidence/cti_intel.db"),
        "--db-path",
        "-d",
        help="Path to SQLite CTI intelligence database",
    ),
):
    """Run cross-site correlation analysis on collected dark-web intelligence."""
    if not db_path.is_file():
        console.print(f"[bold red]✖ CTI database not found at:[/] {db_path}")
        raise typer.Exit(code=1)

    from storage.database import CTIDatabase
    from modules.cti.correlation import CorrelationEngine

    db = CTIDatabase(db_path)
    engine = CorrelationEngine(db)
    results = engine.correlate_all_sites()

    console.print(BANNER)
    console.print(f"\n[bold red]Cross-Site Correlation Analysis[/] [dim]({db_path})[/]\n")

    if not results:
        console.print("[yellow]No cross-site correlations found based on shared indicators.[/]")
        return

    table = Table(title="Observed Associations (Similarity Evidence)", box=box.ROUNDED)
    table.add_column("Site A", style="cyan")
    table.add_column("Site B", style="magenta")
    table.add_column("Confidence", justify="center")
    table.add_column("Evidence Count", justify="right")
    table.add_column("Evidence Details", style="white")

    for r in results:
        conf_style = "bold green" if r.confidence == "high" else ("bold yellow" if r.confidence == "medium" else "dim")
        ev_summary = "; ".join(e.description for e in r.evidence[:3])
        table.add_row(
            r.site_a_url,
            r.site_b_url,
            f"[{conf_style}]{r.confidence.upper()}[/]",
            str(len(r.evidence)),
            ev_summary,
        )

    console.print(table)
    console.print("\n[dim yellow]⚠️  DISCLAIMER: Correlation indicates similarity/association. NOT proof of shared operator or attribution.[/]\n")


@app.command(name="iocs")
def iocs_cmd(
    db_path: Path = typer.Option(
        Path("evidence/cti_intel.db"),
        "--db-path",
        "-d",
        help="Path to SQLite CTI intelligence database",
    ),
    ioc_type: Optional[str] = typer.Option(
        None,
        "--type",
        "-t",
        help="Filter by IOC type (e.g. btc, cve, ipv4, onion, email, sha256)",
    ),
):
    """View and filter extracted Indicators of Compromise (IOCs) from database."""
    if not db_path.is_file():
        console.print(f"[bold red]✖ CTI database not found at:[/] {db_path}")
        raise typer.Exit(code=1)

    from storage.database import CTIDatabase
    db = CTIDatabase(db_path)
    conn = db._connect()

    query = "SELECT type, normalized_value, first_seen, last_seen FROM indicators"
    params = []
    if ioc_type:
        query += " WHERE type = ?"
        params.append(ioc_type.lower())
    query += " ORDER BY type, last_seen DESC LIMIT 100"

    rows = conn.execute(query, params).fetchall()

    console.print(BANNER)
    console.print(f"\n[bold red]Extracted Indicators of Compromise[/] [dim]({len(rows)} records)[/]\n")

    if not rows:
        console.print("[yellow]No matching IOCs found in database.[/]")
        return

    table = Table(title="Indicators of Compromise (IOCs)", box=box.ROUNDED)
    table.add_column("Type", style="bold cyan", width=15)
    table.add_column("Indicator Value", style="white", min_width=35)
    table.add_column("First Seen", style="dim", width=20)
    table.add_column("Last Seen", style="dim", width=20)

    for r in rows:
        table.add_row(r["type"], r["normalized_value"], r["first_seen"][:19], r["last_seen"][:19])

    console.print(table)


@app.command(name="changes")
def changes_cmd(
    db_path: Path = typer.Option(
        Path("evidence/cti_intel.db"),
        "--db-path",
        "-d",
        help="Path to SQLite CTI intelligence database",
    ),
):
    """View change detection events across monitored hidden services."""
    if not db_path.is_file():
        console.print(f"[bold red]✖ CTI database not found at:[/] {db_path}")
        raise typer.Exit(code=1)

    import json
    from storage.database import CTIDatabase
    db = CTIDatabase(db_path)
    conn = db._connect()

    rows = conn.execute("""
        SELECT ce.event_type, ce.detected_at, ce.metadata_json, p.canonical_url
        FROM change_events ce
        JOIN pages p ON p.id = ce.page_id
        ORDER BY ce.detected_at DESC
        LIMIT 100
    """).fetchall()

    console.print(BANNER)
    console.print(f"\n[bold red]Change Detection Timeline[/] [dim]({len(rows)} events)[/]\n")

    if not rows:
        console.print("[yellow]No change events recorded in database.[/]")
        return

    table = Table(title="Monitored Page Change Events", box=box.ROUNDED)
    table.add_column("Event Type", style="bold yellow", width=18)
    table.add_column("Target Page", style="cyan", min_width=30)
    table.add_column("Detected At", style="dim", width=20)
    table.add_column("Details", style="white")

    for r in rows:
        meta = json.loads(r["metadata_json"] or "{}")
        details = ", ".join(f"{k}: {v}" for k, v in meta.items()) if meta else "-"
        table.add_row(r["event_type"], r["canonical_url"], r["detected_at"][:19], details)

    console.print(table)


@app.command(name="media")
def media_cmd(
    db_path: Path = typer.Option(
        Path("evidence/cti_intel.db"),
        "--db-path",
        "-d",
        help="Path to SQLite CTI intelligence database",
    ),
):
    """Inspect quarantined media evidence, hashes, and validation status."""
    if not db_path.is_file():
        console.print(f"[bold red]✖ CTI database not found at:[/] {db_path}")
        raise typer.Exit(code=1)

    from storage.database import CTIDatabase
    db = CTIDatabase(db_path)
    conn = db._connect()

    rows = conn.execute("""
        SELECT sha256, mime_detected, mime_reported, size_bytes, storage_path, status, first_seen
        FROM media_objects
        ORDER BY first_seen DESC
        LIMIT 100
    """).fetchall()

    console.print(BANNER)
    console.print(f"\n[bold red]Quarantined Media Evidence[/] [dim]({len(rows)} files)[/]\n")

    if not rows:
        console.print("[yellow]No quarantined media recorded in database.[/]")
        return

    table = Table(title="Quarantined Media Artifacts", box=box.ROUNDED)
    table.add_column("SHA-256", style="dim cyan", width=20)
    table.add_column("Verified MIME", style="green", width=15)
    table.add_column("Reported MIME", style="dim", width=15)
    table.add_column("Size (Bytes)", justify="right", width=12)
    table.add_column("Status", justify="center", width=14)
    table.add_column("Storage Path", style="white")

    for r in rows:
        status_style = "bold green" if r["status"] == "quarantined" else "bold red"
        sha_short = (r["sha256"][:16] + "...") if len(r["sha256"]) > 16 else r["sha256"]
        table.add_row(
            sha_short,
            r["mime_detected"] or "unknown",
            r["mime_reported"] or "none",
            f"{r['size_bytes']:,}" if r["size_bytes"] else "0",
            f"[{status_style}]{r['status']}[/]",
            r["storage_path"] or "N/A",
        )

    console.print(table)


if __name__ == "__main__":
    app()
