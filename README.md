# OnionIntel

A Python research tool for organizing threat intelligence into **local observations, change records and reviewable reports**. The defensive question is simple. When a source changes, which indicators deserve another look and what evidence supports that decision?

The repository includes network collection components. This walkthrough focuses on local analysis and synthetic fixtures. You can evaluate the safeguards below without running the collection CLI or connecting to any target.

## When did the evidence change?

[![Snapshot comparison showing a retained address, an addition, a removal and an inconclusive extraction](docs/assets/overview.png)](docs/assets/walkthrough.mp4)

**[Watch the offline comparison (42 seconds)](docs/assets/walkthrough.mp4)** · [Animated preview](docs/assets/preview.gif) · [SQLite regression cases](tests/test_snapshots.py)

A repeated observation produces zero new events. When the third extraction fails, the [snapshot writer](modules/cti/snapshots.py) keeps the second observation as its baseline. Only the fourth observation establishes a removal.

These documentation reports arrange results from a synthetic, offline run in a temporary SQLite database. An external script formatted the evidence. No live sources were contacted.

<details>
<summary>Inspect the four steps behind the comparison</summary>

![Sanitization and extraction of two documentation addresses](docs/assets/input.png)
![SQLite snapshots with digest prefixes and indicator counts](docs/assets/records.png)
![Repeated observation with no change events](docs/assets/repeat.png)
![Missing extraction leaves the usable baseline intact](docs/assets/gap.png)

</details>

### Offline demonstration path

```mermaid
flowchart TD
  A[Synthetic HTML] --> B[Sanitize HTML and read text]
  B --> C[Extract indicators]
  C --> D[Record snapshot]
  E[Missing extraction] --> D
  D <-->|Last usable baseline| F[(Temporary SQLite)]
  C -->|Observations| F
  D --> G[Compare complete records]
  G -->|Change events| F
  F --> H[External documentation report]
```

## Follow one observation

| Step | Evidence in the code |
| --- | --- |
| Check the input | [URL and redirect validation](security/url_validator.py) checks destinations and rejects disallowed schemes and addresses. [Content policy](security/content_policy.py) checks media and sanitizes terminal output. |
| Reduce active content | The [CTI sanitizer](modules/cti/sanitizers.py) strips active HTML elements and unsafe attributes before the [parser](core/parser.py) produces article text and Markdown. |
| Normalize indicators | The [extractor](modules/cti/ioc/extractor.py) and [validators](modules/cti/ioc/validators.py) separate candidate matches from validated values. A syntactically valid indicator still needs context. |
| Keep provenance | [SQLite storage](storage/database.py) separates sites, pages, snapshots, indicators and observations. The same indicator can appear in multiple observations without becoming a new identity each time. |
| Compare and review | The [change detector](modules/cti/change_detector.py) compares content and indicator sets. The [correlation engine](modules/cti/correlation/engine.py) can associate shared evidence across sites. |
| Report | The [exporter](storage/exporter.py) formats articles into Markdown and supports JSON summaries. The database retains analysis records beyond the article export. |

### A synthetic review exercise

Suppose a training page mentions `192.0.2.15` in one snapshot. A second snapshot adds `192.0.2.27`. Both addresses are documentation examples. A useful review records which value appeared, when it appeared and where the supporting text came from. If both pages quote the same public advisory, that overlap alone does not establish common ownership or malicious activity.

The [change tests](tests/test_security.py) exercise additions, removals, title changes and normalization. This example illustrates how to interpret a change. It is not a captured investigation.

## Run the offline checks

Use Python 3.11 or newer as specified in [pyproject.toml](pyproject.toml). These PowerShell commands use Python 3.12. Installation downloads packages. The selected tests use local inputs and temporary files. They need no API key, browser, proxy or external dataset.

```powershell
py -3.12 -m venv .venv
$python = '.\.venv\Scripts\python.exe'
& $python -m pip install -r requirements.txt
$checks = @(
    'tests/test_security.py::TestOnionURLValidation'
    'tests/test_security.py::TestRedirectPolicy'
    'tests/test_security.py::TestContentPolicy'
    'tests/test_security.py::TestTerminalSanitization'
    'tests/test_security.py::TestIOCExtractor'
    'tests/test_security.py::TestIOCValidators'
    'tests/test_security.py::TestDatabaseSecurity'
    'tests/test_security.py::TestChangeDetector'
    'tests/test_exporter.py'
    'tests/test_snapshots.py'
    'tests/test_cti.py::test_sanitizers_threat_scrubbing'
)
& $python -m pytest -q @checks
```

The [requirements](requirements.txt) include pytest and use lower bounds. Record the installed versions when comparing results across machines. The focused checks cover validation, sanitization, local storage, comparison and [report formatting](tests/test_exporter.py). They do not demonstrate live routing, anonymity or end-to-end collection reliability.

## Reading and sharing a report

The standard export can contain `report.md`, `pages/*.md` and `summary.json`. A consolidated export can contain only the Markdown report. Inspect the extraction status and error message before interpreting missing text. A timeout or rejected response gives no evidence that an indicator disappeared.

- Use only material you have permission to process. Keep the original evidence restricted and minimize what you retain.
- Treat exported links, Markdown and quarantined files as untrusted. Review text without loading remote content. Sanitization cannot guarantee safe rendering in every viewer.
- Redact identifiers, private URLs, query strings and unrelated personal details before sharing. Prefer a short finding, supporting observation, confidence assessment and follow-up question over a raw database dump.
- The Tor-specific path is designed to stop on connection failure. Other paths have different network assumptions. Static checks cannot verify the route taken by a live request.

## Limits worth investigating

The [snapshot writer](modules/cti/snapshots.py) compares normalized body digests and per-snapshot indicator sets. A failed or blank extraction leaves a gap. A successful nonempty body with zero indicators can establish removals. [SQLite regressions](tests/test_snapshots.py) exercise both paths using synthetic data.

Opening an older database adds a nullable comparison column. Back up the database first. Legacy rows have raw Markdown hashes, so whitespace changes can still register once at the transition. Legacy indicator recovery relies on matching page, run and observation time. Missing historical observations cannot be recovered. Protect the database because indicator values and context can be sensitive.

The previous README identified the project as MIT licensed. This checkout has no standalone license file or copyright notice establishing the full terms. Confirm the terms with the maintainer before redistribution.
