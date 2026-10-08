# 📖 Autonomous Deep Scraper — Quick Reference & Command Cheat Sheet (`use.md`)

This guide contains all copy-paste commands, shortcuts, and usage scenarios for running clearnet and dark web (`.onion`) reconnaissance scrapes without having to remember the flags.

---

## ⚡ 1. The Fastest Way to Run (No Activation Needed)

You can run commands directly from your terminal inside the project folder using `.venv\Scripts\...`:

### 🌐 Clearnet: Single Clean Report File (No Folders, No JSON Clutter)
Outputs everything into a single readable `outputs/<topic>_report.md`:
```powershell
.venv\Scripts\python main.py scrape "YOUR TOPIC HERE" --single-file
```

### 🧅 Dark Web (.onion): Direct CTI Reconnaissance Scrape
Search Tor hidden services via Ahmia discovery and fetch safely through your Tor proxy:
```powershell
# With Tor Browser running in the background (port 9150):
.venv\Scripts\python main.py scrape "bug bounty bitcoin" --source darkweb --tor-proxy socks5://127.0.0.1:9150

# With standalone Tor service / expert bundle (port 9050):
.venv\Scripts\python main.py scrape "bug bounty bitcoin" --source darkweb
```

### 🔀 Merged Mode (Clearnet + Dark Web):
Runs both DuckDuckGo and Ahmia discovery pipelines simultaneously and combines results:
```powershell
.venv\Scripts\python main.py scrape "zero-day vulnerabilities 2026" --source all --tor-proxy socks5://127.0.0.1:9150 --limit 10
```

---

## 🧅 2. Dark Web & CTI Reconnaissance Reference

### 🔌 Prerequisites for Dark Web Scraping:
Ensure you have a Tor SOCKS proxy active before running `--source darkweb`:

| Setup Option | Default Proxy Address | How to Launch |
|---|---|---|
| **Tor Browser** *(Easiest)* | `socks5://127.0.0.1:9150` | Open Tor Browser and let it connect to the Tor network. |
| **Tor Expert Bundle / Service** | `socks5://127.0.0.1:9050` | Run `tor.exe` in the background or start the Windows Tor service. |

> **Security Guarantee:**
> - **JavaScript Execution:** Completely disabled during `.onion` fetching (uses hardened requests over Tor SOCKS proxy, never a browser engine).
> - **Threat Sanitization:** Active scripts (`<script>`), vector tags (`<svg>`, `<iframe>`, `<img>`), and execution attributes (`onload=`, `onerror=`) are scrubbed before saving to disk.
> - **Decompression Bomb Defense:** Response payload size capped at 5 MB max per page.

---

## 💻 3. Command Examples by Use Case

### Scenario 1: Dark Web CTI Scrape into a Single Report
```powershell
.venv\Scripts\python main.py scrape "threat intelligence ransomware leaks" --source darkweb --tor-proxy socks5://127.0.0.1:9150 --single-file
```
*Output:* `outputs\threat_intelligence_ransomware_leaks_report.md` (Table of Contents + sanitized `.onion` findings).

---

### Scenario 2: Clearnet Single Report File
```powershell
.venv\Scripts\python main.py scrape "quantum computing breakthroughs 2026" --single-file
```
*Output:* `outputs\quantum_computing_breakthroughs_2026_report.md`.

---

### Scenario 3: Limit Dark Web Results & Concurrency
Control how many `.onion` pages are fetched and how many concurrent circuits are opened:
```powershell
.venv\Scripts\python main.py scrape "crypto mixers audit" --source darkweb --tor-proxy socks5://127.0.0.1:9150 --limit 5 --concurrency 3 -v
```

---

### Scenario 4: Deep Research Across Both Clearnet and Dark Web
```powershell
.venv\Scripts\python main.py scrape "advanced persistent threats 2026" --source all --tor-proxy socks5://127.0.0.1:9150 --limit 15 --single-file
```

---

### Scenario 5: Strict Clearnet Anti-Bot Sites (Cloudflare / Turnstile)
For heavily protected clearnet sites requiring browser-level spoofing:
```powershell
.venv\Scripts\python main.py scrape "enterprise cybersecurity trends" --stealth-browser
```

---

### Scenario 6: Custom Output Folder & Skip JSON
```powershell
.venv\Scripts\python main.py scrape "financial markets ai" --output-dir my_investigations --no-json
```

---

## 📄 4. Using a Prompt File (`prompt.txt` / `prompt.md`)

You can provide research topics via a prompt file and configure settings at the top.

### 🚀 Terminal Invocation:
```powershell
# 1. Zero-argument run (automatically detects prompt.txt in project root):
.venv\Scripts\python main.py scrape

# 2. Specifying prompt.txt explicitly:
.venv\Scripts\python main.py scrape -f prompt.txt

# 3. Using a file from Downloads:
.venv\Scripts\python main.py scrape -f "C:\Users\acer\Downloads\prompt.txt"
```

### ⚙️ Dark Web Configuration Inside `prompt.txt`:
Add YAML frontmatter or key-value pairs directly at the top of your prompt file:

```markdown
---
source: darkweb
tor_proxy: socks5://127.0.0.1:9150
limit: 5
single_file: true
---

# CTI INVESTIGATION PROMPT
- Discover recent database leaks and credentials dumps
- Focus on corporate exposure and high-severity IOCs
```

*Or as simple header lines:*
```text
source: darkweb
tor_proxy: socks5://127.0.0.1:9150
limit: 5
single_file: true

Investigate active cryptocurrency wallet vulnerabilities and zero-days.
```

---

## 🔍 5. PowerShell Audit & Verification Commands

Use these quick commands to inspect, verify, and audit your generated outputs directly in PowerShell:

### 1. Locate the Latest Output Directory:
```powershell
$latestDir = Get-ChildItem -Path outputs -Directory | Sort-Object LastWriteTime -Descending | Select-Object -First 1
Write-Host "Inspecting: $($latestDir.FullName)"
Get-ChildItem -Path "$($latestDir.FullName)\pages"
```

### 2. Check for Discovered `.onion` Articles:
```powershell
Select-String -Path "outputs\*\pages\*.md" -Pattern "\.onion" | Select-Object -First 5
```

### 3. Inspect Latest Crawl Telemetry (`summary.json`):
```powershell
$latest = Get-ChildItem -Path outputs -Directory | Sort-Object LastWriteTime -Descending | Select-Object -First 1
Get-Content -Path (Join-Path $latest.FullName "summary.json")
```

### 4. Audit for Leaked Dangerous Payloads (Sanitization Proof):
```powershell
Select-String -Path "$($latestDir.FullName)\pages\*.md" -Pattern "<script", "<svg", "<iframe", "onload=", "javascript:", "<img"
```
*Expected Result:* **Zero matches**. Confirms all execution vectors and tracking beacons were stripped before writing to disk.

---

## 📋 6. Complete Flags & Options Reference

| Option | Short Flag | Long Flag | Default | Description |
|---|:---:|---|:---:|---|
| **Prompt File** | `-f` | `--file <PATH>` | `None` | Read research query from file (supports YAML frontmatter) |
| **Source Mode** | | `--source <MODE>` | `clearnet` | Discovery pipeline: `clearnet`, `darkweb`, or `all` |
| **Tor SOCKS Proxy**| | `--tor-proxy <URL>` | `socks5://127.0.0.1:9050` | Tor SOCKS proxy address (use `9150` for Tor Browser) |
| **Source Limit** | `-n` | `--limit <N>` | `10` | Number of distinct sources to scrape (1–50) |
| **Dark Web Limit** | | `--max-results <N>` | `None` | Overrides `--limit` specifically for `.onion` discovery |
| **Single File Report** | | `--single-file` / `--report-only` | `False` | Consolidate entire scrape into a single `report.md` |
| **Skip JSON** | | `--no-json` | `False` | Suppress `summary.json`; produce Markdown report only |
| **Stealth Browser** | `-s` | `--stealth-browser` | `False` | Force Camoufox/Playwright stealth browser for clearnet |
| **Concurrency** | `-c` | `--concurrency <N>` | `5` | Simultaneous scraping worker threads |
| **Output Directory** | `-o` | `--output-dir <PATH>` | `outputs` | Target folder for exported results |
| **Min Request Delay**| | `--min-delay <SEC>` | `0.8` | Minimum intentional delay between requests |
| **Max Request Delay**| | `--max-delay <SEC>` | `1.5` | Maximum intentional delay between requests |
| **Verbose Debug** | `-v` | `--verbose` | `False` | Print detailed debug and network logs |

---

## 📂 7. Output Directory Structure

### 1. When Using `--single-file`:
```
outputs/
└── <topic_name>_report.md   <-- Master markdown report (clean, sanitized, self-contained)
```

### 2. When Running Standard Scrape:
```
outputs/
└── YYYY-MM-DD_HHMMSS_<topic>/
    ├── report.md           <-- 📖 Master Document (TOC, metadata table & all articles)
    ├── summary.json        <-- ⚙️ Technical telemetry, word counts, and crawl statuses
    └── pages/              <-- 📄 Individual sanitized Markdown documents per domain
        ├── 01_domain.md
        └── 02_onion_domain.md
```
