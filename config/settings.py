"""Application settings and configuration defaults."""
from functools import lru_cache
from pathlib import Path
from typing import Set
from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict


class ScraperSettings(BaseSettings):
    """Centralized configuration for Autonomous Deep Scraper."""

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    # Concurrency and Network Limits
    concurrency_limit: int = Field(default=5, description="Max concurrent page scrapes")
    request_timeout: int = Field(default=30, description="HTTP / Browser fetch timeout in seconds")
    min_delay: float = Field(default=0.8, description="Minimum anti-bot delay between requests in seconds")
    max_delay: float = Field(default=1.5, description="Maximum anti-bot delay between requests in seconds")
    max_retries: int = Field(default=3, description="Number of retry attempts for failed requests")
    backoff_factor: float = Field(default=2.0, description="Exponential backoff multiplier")

    # Anti-Bot & Fetching strategy
    headless: bool = Field(default=True, description="Run stealth browser headless")
    use_stealth_browser: bool = Field(
        default=False,
        description="Force Camoufox/Playwright browser stealth mode instead of fast TLS fetcher"
    )
    default_user_agent: str = Field(
        default="Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/133.0.0.0 Safari/537.36",
        description="Default realistic user agent header",
    )

    # Search defaults
    default_results_limit: int = Field(default=10, description="Default number of search results to discover")

    # Output storage
    output_dir: Path = Field(default=Path("outputs"), description="Base directory for persistence")

    # Filter rules for URL sanitization
    blocked_extensions: Set[str] = {
        ".pdf", ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx",
        ".zip", ".tar", ".gz", ".7z", ".rar", ".bz2",
        ".mp3", ".mp4", ".wav", ".avi", ".mov", ".mkv", ".flv", ".wmv", ".webm",
        ".jpg", ".jpeg", ".png", ".gif", ".svg", ".webp", ".ico", ".bmp", ".tiff",
        ".exe", ".bin", ".dmg", ".iso", ".apk", ".msi",
    }

    blocked_domains: Set[str] = {
        "youtube.com", "youtu.be", "vimeo.com", "tiktok.com", "dailymotion.com",
        "facebook.com", "instagram.com", "twitter.com", "x.com",
        "pinterest.com", "threads.net", "snapchat.com",
        "play.google.com", "apps.apple.com",
        "accounts.google.com", "login.microsoftonline.com", "appleid.apple.com",
    }


@lru_cache()
def get_settings() -> ScraperSettings:
    """Return cached settings instance."""
    return ScraperSettings()
