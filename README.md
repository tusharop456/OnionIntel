# 🚀 Autonomous Deep Scraper + Cyber Threat Intelligence (CTI)

[![Python](https://img.shields.io/badge/Python-3.11%2B-blue.svg)](https://python.org)
[![Scrapling](https://img.shields.io/badge/Scrapling-Adaptive_Anti--Bot-green.svg)](https://github.com/D4Vinci/Scrapling)
[![DuckDuckGo](https://img.shields.io/badge/Search-DuckDuckGo_DDGS-orange.svg)](https://pypi.org/project/duckduckgo-search/)
[![Tor](https://img.shields.io/badge/Dark%20Web-Tor%20SOCKS5-purple.svg)](https://www.torproject.org/)
[![Pydantic](https://img.shields.io/badge/Schema-Pydantic_v2-e92063.svg)](https://docs.pydantic.dev/)
[![CLI](https://img.shields.io/badge/CLI-Typer_%26_Rich-purple.svg)](https://typer.tiangolo.com/)

**Autonomous Deep Scraper** is an enterprise-grade Python CLI system for automated, stealth web discovery, Cyber Threat Intelligence (CTI) reconnaissance, content extraction, noise stripping, and structured reporting across both **Clearnet** and **Dark Web (.onion)** services.

Given any research topic or high-level query, the tool autonomously discovers relevant sources, bypasses bot detection mechanisms under the radar, safely routes `.onion` queries through Tor with strict client-side exploit defenses, strips boilerplate noise and malicious payloads, and exports individual clean Markdown documents alongside a consolidated `summary.json` report.

---

## 🏗 Architecture Overview

```mermaid
flowchart TD
    A[User Query / Prompt CLI] --> B{Source Mode?}
    
    %% Clearnet Pipeline
    B -- "clearnet (Default)" --> C[SearchService: DuckDuckGo DDGS]
    C --> D[URL Sanitizer & Domain Deduplicator]
    D --> E[StealthFetcher Engine]
    
    subgraph Clearnet Anti-Bot Layer
        E --> F{Cloudflare / WAF Barrier?}
        F -- No --> G[Fast TLS Impersonation: Scrapling Fetcher]
        F -- Yes --> H[Browser Stealth: Scrapling StealthyFetcher]
        E --> I[Jittered Rate Limiter 0.8s-1.5s]
    end
    
    %% Dark Web Pipeline
    B -- "darkweb (.onion)" --> J[TorSearcher: Ahmia Discovery Gateway]
    J --> K[Dynamic Honeypot Token Extraction: curl_cffi]
    K --> L[Strict .onion Hostname & Base32 Validator]
    L --> M[TorFetcher: SOCKS5 Routing 9050/9150]
    
    subgraph Hardened CTI Threat Defense
        M --> N[JS Execution DISABLED: Pure HTTP Stream]
        M --> O[Binary Drop Guard: Safe Content-Types Only]
        M --> P[5MB Payload Cap Decompression Bomb Defense]
        M --> Q[Static DOM Threat Sanitizer: Strip script/svg/iframe/onload]
    end
    
    %% Extraction & Output
    G --> R[ContentParser & Trafilatura]
    H --> R
    Q --> R
    
    R --> S[ReportExporter]
    
    subgraph Persistence Layer
        S --> T[outputs/YYYY-MM-DD_query/report.md]
        S --> U[outputs/YYYY-MM-DD_query/pages/01_site.md]
        S --> V[outputs/YYYY-MM-DD_query/summary.json]
    end
```

---

## 📁 Project File Structure

```
c:\Users\acer\Desktop\web_scraper\
├── config/
│   ├── __init__.py
│   └── settings.py          # Concurrency limits, timeouts, rate delays, blocked domains
│
├── core/                    # Core Clearnet Scraping Pipeline (Untouched & Modular)
│   ├── __init__.py
│   ├── searcher.py          # DuckDuckGo search integration, domain dedup & URL sanitization
│   ├── fetcher.py           # Scrapling StealthyFetcher/Fetcher with retries & rate-limiting
│   ├── parser.py            # DOM extraction, boilerplate stripping & Markdown formatting
│   └── models.py            # Pydantic models (SearchResult, ScrapedArticle, ScrapeSummary)
│
├── modules/
│   └── cti/                 # Enterprise Cyber Threat Intelligence Extension
│       ├── __init__.py
│       ├── tor_searcher.py  # Ahmia discovery, honeypot token extraction, redirect unwrapping
│       ├── tor_fetcher.py   # SOCKS5-routed fetcher (JS disabled, binary drop, bomb defense)
│       └── sanitizers.py    # Threat scrubber (strips <script>, <svg>, <iframe>, <img event handlers)
│
├── storage/
│   ├── __init__.py
│   └── exporter.py          # Writes per-page Markdown files & consolidated summary.json
│
├── outputs/                 # Auto-generated scrape runs
│   └── 2026-09-15_topic/
│       ├── report.md
│       ├── summary.json
│       └── pages/
│           ├── 01_site.md
│           └── 02_onion_site.md
│
├── tests/
│   ├── __init__.py
│   ├── test_searcher.py     # Tests for URL sanitization and domain deduplication
│   ├── test_parser.py       # Tests for noise removal and Markdown extraction
│   └── test_exporter.py     # Tests for file persistence and summary report creation
│
├── main.py                  # Rich + Typer CLI entrypoint with Strategy Router
├── use.md                   # Complete quick-reference command cheat sheet
├── requirements.txt         # Pinned core dependencies
└── pyproject.toml           # Project metadata and package configuration
```

---

## ⚡ Key Features

1. **Autonomous Web Discovery**: Free, unlimited web search using DuckDuckGo (`duckduckgo-search`). No paid API keys required.
2. **Cyber Threat Intelligence (CTI) & Dark Web**:
   - Discovers live `.onion` services safely via Ahmia's indexed catalog.
   - Dynamically acquires anti-bot honeypot tokens from Ahmia's form using `curl_cffi` browser TLS impersonation.
   - Automatically validates base32 `.onion` hostnames (v2/v3) and unwraps redirect URLs.
3. **Hardened Exploit & Payload Defenses**:
   - **Zero Client-Side JS Execution:** All `.onion` pages are fetched over plain HTTP via Tor SOCKS5 without browser script execution engines.
   - **Threat Sanitization:** Cleans DOM of all executable vectors (`<script>`, `<svg>`, `<iframe>`, `<img>`, `onload=`, `javascript:`) before markdown conversion.
   - **Decompression Bomb Defense:** Capped at 5 MB max body size with streaming verification.
4. **Dual-Tier Clearnet Anti-Bot Engine**:
   - **Tier 1 (Fast TLS Impersonation)**: Uses Scrapling's `Fetcher` (powered by `curl_cffi`) with real Chrome/Firefox TLS client handshakes.
   - **Tier 2 (Browser Stealth)**: Upgrades to Scrapling's `StealthyFetcher` (Camoufox / Playwright browser spoofing) when Cloudflare Turnstile or challenge barriers are encountered.
5. **Anti-Ban Throttling & Circuit Jitter**: Enforces intentional jittered delays between requests to stay beneath rate limits and protect Tor circuits.
6. **Clean Markdown & JSON Outputs**: Every scraped article is saved as a standalone `.md` document with YAML frontmatter containing title, source URL, root domain, author, publication date, and word count.
7. **Production CLI Experience**: Interactive terminal interface built with **Rich** and **Typer**, featuring live spinners, progress bars, and formatted results tables.

---

## 🛠 Installation & Setup

### 1. Prerequisites
- Python 3.11 or higher.
- *(For Dark Web)* Tor Browser or Tor Expert Bundle / daemon running locally.

### 2. Create Virtual Environment
```bash
# Windows
python -m venv .venv
.venv\Scripts\activate

# macOS / Linux
python3 -m venv .venv
source .venv/bin/activate
```

### 3. Install Dependencies
```bash
pip install -r requirements.txt
```

---

## 💻 CLI Usage

### 🌐 1. Clearnet Web Scraping
```bash
# Standard 10-source scrape
python main.py scrape "state of generative AI in 2026"

# Consolidated single report file (no subfolders or JSON)
python main.py scrape "quantum computing breakthroughs 2026" --single-file

# Force stealth browser for Cloudflare Turnstile sites
python main.py scrape "semiconductor manufacturing trends" --stealth-browser
```

### 🧅 2. Dark Web (.onion) CTI Scraping
Ensure your Tor proxy is running before invoking `--source darkweb`:

```bash
# With Tor Browser running in background (port 9150):
python main.py scrape "bug bounty bitcoin" --source darkweb --tor-proxy socks5://127.0.0.1:9150

# With standalone Tor daemon (port 9050):
python main.py scrape "ransomware leak directory" --source darkweb

# Dark web crawl into a single clean report file:
python main.py scrape "threat intelligence breach databases" --source darkweb --tor-proxy socks5://127.0.0.1:9150 --single-file
```

### 🔀 3. Dual-Pipeline Search (Clearnet + Dark Web Merged)
```bash
python main.py scrape "zero-day vulnerabilities 2026" --source all --tor-proxy socks5://127.0.0.1:9150 --limit 10
```

### 📄 4. Running With a Prompt File (`prompt.txt`)
```bash
# Auto-detects prompt.txt in the current directory:
python main.py scrape

# Explicit file:
python main.py scrape -f prompt.txt --single-file
```

---

## 📋 CLI Command Options

| Option | Flag | Default | Description |
|---|---|---|---|
| `--file` | `-f` | `None` | Path to text or markdown file containing research prompt / query |
| `--source` | | `clearnet` | Source pipeline: `clearnet` (DDG), `darkweb` (Ahmia/Tor), or `all` |
| `--tor-proxy` | | `socks5://127.0.0.1:9050` | Tor SOCKS proxy address (`socks5://127.0.0.1:9150` for Tor Browser) |
| `--limit` | `-n` | `10` | Number of distinct sources to discover & scrape (1–50) |
| `--max-results` | | `None` | Maximum `.onion` results to discover (overrides `--limit` for Tor) |
| `--single-file` | `--report-only` | `False` | Export all pages directly into a single consolidated `report.md` |
| `--no-json` | | `False` | Skip generating `summary.json` (report only) |
| `--headless / --no-headless` | | `True` | Run browser in headless mode |
| `--stealth-browser` | `-s` | `False` | Force Camoufox/Playwright browser mode |
| `--concurrency` | `-c` | `5` | Number of concurrent scraping worker threads |
| `--min-delay` | | `0.8` | Minimum intentional delay between requests (seconds) |
| `--max-delay` | | `1.5` | Maximum intentional delay between requests (seconds) |
| `--output-dir` | `-o` | `outputs` | Target base output folder |
| `--verbose` | `-v` | `False` | Print detailed debug logs |

---

## 📊 Sample Output Structure

```
outputs/
├── 2026-09-15_002330_bug_bounty_bitcoin/
│   ├── report.md           <-- 📖 Master Document: Table of Contents & All Pages Full Text
│   ├── summary.json        <-- ⚙️ Metadata & Crawl Telemetry
│   └── pages/
│       ├── 01_wsdwonpewkwtshchi7g24576n.md
│       └── 02_invest2q7duh543awm5mytwkf.md
└── bug_bounty_bitcoin_report.md  <-- (Generated when using --single-file)
```

---

## 🔍 Threat Audit & Verification (PowerShell)

Verify that output markdown files are completely cleansed of tracking beacons and executable payloads:

```powershell
Select-String -Path "outputs\*\pages\*.md" -Pattern "<script", "<svg", "<iframe", "onload=", "javascript:", "<img"
```

*Expected Result:* **Zero matches**.

---

## 🧪 Running Automated Tests

Run the test suite with `pytest`:
```bash
.venv\Scripts\pytest tests/ -v
```

---

## 📜 License
MIT License
