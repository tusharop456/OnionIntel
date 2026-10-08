"""Unit tests for CLI command handling and prompt file resolution."""
from pathlib import Path
from typer.testing import CliRunner
from unittest.mock import patch, MagicMock

from main import app
from core.models import ScrapedArticle, SearchResult

runner = CliRunner()


def test_cli_help():
    result = runner.invoke(app, ["scrape", "--help"])
    assert result.exit_code == 0
    assert "--file" in result.output
    assert "-f" in result.output


def test_cli_missing_prompt():
    with patch("main.Path.is_file", return_value=False):
        result = runner.invoke(app, ["scrape"])
        assert result.exit_code == 1
        assert "Missing search query or prompt" in result.output


def test_cli_file_flag(tmp_path: Path):
    prompt_file = tmp_path / "research_prompt.txt"
    prompt_file.write_text("Autonomous AI Agents in Healthcare", encoding="utf-8")

    with patch("main.SearchService") as mock_search_cls, \
         patch("main.StealthFetcher") as mock_fetch_cls, \
         patch("main.ReportExporter") as mock_export_cls:

        mock_search = MagicMock()
        mock_search.search.return_value = [
            SearchResult(
                url="https://health-ai.example.com/article",
                title="AI in Healthcare",
                source_domain="health-ai.example.com",
                snippet="Overview of AI in healthcare",
            )
        ]
        mock_search_cls.return_value = mock_search

        mock_fetch = MagicMock()
        def fake_fetch_all(urls, **kwargs):
            cb = kwargs.get("progress_callback")
            if cb:
                from core.fetcher import FetchResult
                from core.models import ExtractionStatus
                for u in urls:
                    cb(u, FetchResult(url=u, html="<h1>AI in Healthcare</h1><p>Content</p>", status=ExtractionStatus.SUCCESS, status_code=200))
        mock_fetch.fetch_all.side_effect = fake_fetch_all
        mock_fetch_cls.return_value = mock_fetch

        mock_exporter = MagicMock()
        mock_exporter.export_run.return_value = (tmp_path, tmp_path / "report.md")
        mock_export_cls.return_value = mock_exporter

        result = runner.invoke(app, ["scrape", "-f", str(prompt_file), "--single-file"])
        assert result.exit_code == 0
        assert "Autonomous AI Agents in Healthcare" in result.output
        mock_search.search.assert_called_once()
        assert mock_search.search.call_args[1]["query"] == "Autonomous AI Agents in Healthcare"


def test_cli_direct_file_argument(tmp_path: Path):
    prompt_file = tmp_path / "topic.md"
    prompt_file.write_text("Next-Gen Quantum Computing\n- Superconducting qubits\n- Error mitigation", encoding="utf-8")

    with patch("main.SearchService") as mock_search_cls, \
         patch("main.StealthFetcher") as mock_fetch_cls, \
         patch("main.ReportExporter") as mock_export_cls:

        mock_search = MagicMock()
        mock_search.search.return_value = []
        mock_search_cls.return_value = mock_search

        result = runner.invoke(app, ["scrape", str(prompt_file)])
        # Will exit 1 because no sources found, but query should be resolved
        assert result.exit_code == 1
        assert "Next-Gen Quantum Computing" in result.output
        mock_search.search.assert_called_once()
        assert "Next-Gen Quantum Computing" in mock_search.search.call_args[1]["query"]


def test_cli_at_file_prefix(tmp_path: Path):
    prompt_file = tmp_path / "query.txt"
    prompt_file.write_text("Solid State Battery Breakthroughs", encoding="utf-8")

    with patch("main.SearchService") as mock_search_cls, \
         patch("main.StealthFetcher") as mock_fetch_cls, \
         patch("main.ReportExporter") as mock_export_cls:

        mock_search = MagicMock()
        mock_search.search.return_value = []
        mock_search_cls.return_value = mock_search

        result = runner.invoke(app, ["scrape", f"@{prompt_file}"])
        assert result.exit_code == 1
        assert "Solid State Battery Breakthroughs" in result.output
        mock_search.search.assert_called_once()
        assert mock_search.search.call_args[1]["query"] == "Solid State Battery Breakthroughs"


def test_cli_in_file_frontmatter_config(tmp_path: Path):
    prompt_file = tmp_path / "research.md"
    prompt_file.write_text(
        "---\n"
        "limit: 7\n"
        "no_json: true\n"
        "single_file: true\n"
        "concurrency: 3\n"
        "---\n"
        "# Quantum Computing Breakthroughs 2026\n"
        "- Superconducting qubits\n",
        encoding="utf-8",
    )

    with patch("main.SearchService") as mock_search_cls, \
         patch("main.StealthFetcher") as mock_fetch_cls, \
         patch("main.ReportExporter") as mock_export_cls:

        mock_search = MagicMock()
        mock_search.search.return_value = [
            SearchResult(
                url="https://quantum.example.com/paper",
                title="Quantum 2026",
                source_domain="quantum.example.com",
                snippet="Superconducting qubits overview",
            )
        ]
        mock_search_cls.return_value = mock_search

        mock_fetch = MagicMock()
        def fake_fetch_all(urls, **kwargs):
            cb = kwargs.get("progress_callback")
            if cb:
                from core.fetcher import FetchResult
                from core.models import ExtractionStatus
                for u in urls:
                    cb(u, FetchResult(url=u, html="<h1>Quantum 2026</h1><p>Superconducting qubits</p>", status=ExtractionStatus.SUCCESS, status_code=200))
        mock_fetch.fetch_all.side_effect = fake_fetch_all
        mock_fetch_cls.return_value = mock_fetch

        mock_exporter = MagicMock()
        mock_exporter.export_run.return_value = (tmp_path, tmp_path / "report.md")
        mock_export_cls.return_value = mock_exporter

        result = runner.invoke(app, ["scrape", "-f", str(prompt_file)])
        assert result.exit_code == 0
        # Verify limit passed to searcher was 7 from file
        mock_search.search.assert_called_once()
        assert mock_search.search.call_args[1]["limit"] == 7
        # Verify single_file=True and include_json=False passed to exporter
        mock_exporter.export_run.assert_called_once()
        assert mock_exporter.export_run.call_args[1]["single_file"] is True
        assert mock_exporter.export_run.call_args[1]["include_json"] is False


def test_cli_in_file_key_value_config(tmp_path: Path):
    prompt_file = tmp_path / "topic.txt"
    prompt_file.write_text(
        "websites: 4\n"
        "no_json: true\n"
        "single_file: true\n\n"
        "Microplastic Degradation Fungi",
        encoding="utf-8",
    )

    with patch("main.SearchService") as mock_search_cls, \
         patch("main.StealthFetcher") as mock_fetch_cls, \
         patch("main.ReportExporter") as mock_export_cls:

        mock_search = MagicMock()
        mock_search.search.return_value = []
        mock_search_cls.return_value = mock_search

        result = runner.invoke(app, ["scrape", "-f", str(prompt_file)])
        assert result.exit_code == 1
        assert "Microplastic Degradation Fungi" in result.output
        mock_search.search.assert_called_once()
        assert mock_search.search.call_args[1]["limit"] == 4


def test_cli_cti_commands_missing_db(tmp_path: Path):
    non_existent = tmp_path / "missing.db"
    for cmd in ["correlate", "iocs", "changes", "media"]:
        result = runner.invoke(app, [cmd, "--db-path", str(non_existent)])
        assert result.exit_code == 1
        assert "not found" in result.output


def test_cli_cti_commands_with_valid_db(tmp_path: Path):
    from storage.database import CTIDatabase
    db_file = tmp_path / "test_intel.db"
    db = CTIDatabase(db_file)
    run_id = db.start_crawl_run("2026-10-07T00:00:00Z", "ransomware", "darkweb", "socks5h://127.0.0.1:9050")
    site_id = db.upsert_site("ransom1234567890abcdef.onion", "2026-10-07T00:00:00Z", "online", True)
    page_id = db.upsert_page(site_id, "http://ransom1234567890abcdef.onion/leak", "2026-10-07T00:00:00Z")
    db.insert_snapshot(page_id, run_id, "2026-10-07T00:00:00Z", "sha1", "sha2", 200, "Leak Site", 150)
    ind_id = db.upsert_indicator("btc", "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa", "2026-10-07T00:00:00Z")
    db.insert_indicator_observation(ind_id, page_id, run_id, "2026-10-07T00:00:00Z", "Payment BTC:")
    db.insert_change_event(page_id, "PAGE_CREATED", "2026-10-07T00:00:00Z")
    db.upsert_media_object("a" * 64, "image/jpeg", "image/jpeg", 1024, "quarantine/images/test.jpg", "2026-10-07T00:00:00Z")
    db.finish_crawl_run(run_id, "2026-10-07T00:00:00Z", 1, 1)

    # Test correlate
    res_corr = runner.invoke(app, ["correlate", "--db-path", str(db_file)])
    assert res_corr.exit_code == 0

    # Test iocs
    res_iocs = runner.invoke(app, ["iocs", "--db-path", str(db_file)])
    assert res_iocs.exit_code == 0
    assert "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa" in res_iocs.output

    # Test changes
    res_changes = runner.invoke(app, ["changes", "--db-path", str(db_file)])
    assert res_changes.exit_code == 0
    assert "PAGE_CREATED" in res_changes.output

    # Test media
    res_media = runner.invoke(app, ["media", "--db-path", str(db_file)])
    assert res_media.exit_code == 0
    assert "image/jpeg" in res_media.output


def test_cli_scrape_darkweb_integration(tmp_path: Path):
    db_file = tmp_path / "crawl_intel.db"
    out_dir = tmp_path / "outputs"

    from core.fetcher import FetchResult
    from core.models import ExtractionStatus

    with patch("modules.cti.tor_fetcher.TorFetcher.check_tor_connectivity", return_value=True), \
         patch("modules.cti.tor_searcher.TorSearcher.search") as mock_dw_search, \
         patch("modules.cti.tor_fetcher.TorFetcher.fetch_all") as mock_dw_fetch:

        mock_dw_search.return_value = [
            SearchResult(
                url="http://testsite1234567890abcdef.onion/home",
                title="CTI Forum",
                snippet="Threat actors leak data",
                source_domain="testsite1234567890abcdef.onion",
            )
        ]

        def fake_dw_fetch(urls, **kwargs):
            cb = kwargs.get("progress_callback")
            if cb:
                html = (
                    "<html><body><h1>CTI Forum</h1>"
                    "<p>Contact: threat@darknet.onion or 1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa</p>"
                    "<img src='http://testsite1234567890abcdef.onion/logo.png'>"
                    "</body></html>"
                )
                for u in urls:
                    cb(u, FetchResult(url=u, html=html, status=ExtractionStatus.SUCCESS, status_code=200))
        mock_dw_fetch.side_effect = fake_dw_fetch

        result = runner.invoke(app, [
            "scrape",
            "ransomware operations",
            "--source", "darkweb",
            "--db-path", str(db_file),
            "--output-dir", str(out_dir),
            "--single-file",
        ])

        assert result.exit_code == 0
        assert db_file.is_file()
        assert "CTI Intelligence Collection Summary" in result.output

