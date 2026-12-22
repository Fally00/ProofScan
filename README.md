# ProofScan

**Evidence-Based Web Application Vulnerability Assessment**

ProofScan is a lightweight web application security assessment platform designed to detect, verify, and document vulnerabilities in authorized web applications.

Its primary objective is to reduce false positives by separating vulnerability detection from verification. Findings should be supported by collected evidence, a documented verification process, and a confidence classification.

## Core Workflow

1. **Discover** — Crawl authorized applications and identify endpoints, parameters, and forms.
2. **Detect** — Identify potential security weaknesses.
3. **Verify** — Validate findings through controlled testing and baseline comparisons.
4. **Collect** — Capture relevant requests, responses, and supporting evidence.
5. **Classify** — Assign a verification status and confidence level.
6. **Report** — Generate structured reports with reproducible evidence.

## Planned Capabilities

### Target Management
- Authorized target registration.
- Configurable scanning scope.
- Request rate limits and scan configuration.

### Discovery
- HTTP crawling.
- Endpoint and parameter extraction.
- HTML form discovery.

### Vulnerability Detection
- Security header misconfigurations.
- Cookie security weaknesses.
- Information disclosure.
- TLS configuration issues.
- Cross-Site Scripting (XSS).
- SQL Injection (SQLi).

### Verification
- Baseline response comparison.
- Controlled validation.
- Reproducibility checks.
- Confidence classification.
- False-positive reduction.

### Evidence and Reporting
- HTTP request and response capture.
- Sensitive data sanitization.
- SHA-256 evidence integrity verification.
- JSON and PDF reports.

## Technology Stack

| Layer | Technology | Purpose |
|---|---|---|
| Language | Python 3.12+ | Main development language |
| Backend | FastAPI | API and application logic |
| Frontend | React | Interactive interface |
| Styling | Tailwind CSS | Interface styling |
| Database | SQLite | Local persistent storage |
| HTTP | HTTPX | HTTP requests |
| Crawling | BeautifulSoup | HTML and endpoint extraction |
| Testing | Pytest | Automated testing |

## Project Structure

```text
ProofScan/
├── README.md
├── requirements.txt
├── .env.example
├── .gitignore
├── run.py
├── app/
│   ├── __init__.py
│   ├── main.py
│   ├── config.py
│   ├── models.py
│   ├── database.py
│   ├── security.py
│   └── routes/
│       ├── __init__.py
│       ├── targets.py
│       ├── scans.py
│       ├── findings.py
│       └── reports.py
├── scanner/
│   ├── __init__.py
│   ├── engine.py
│   ├── crawler.py
│   ├── http_client.py
│   ├── detectors.py
│   └── scope.py
├── verification/
│   ├── __init__.py
│   ├── verifier.py
│   ├── baseline.py
│   └── confidence.py
├── evidence/
│   ├── __init__.py
│   ├── collector.py
│   ├── integrity.py
│   └── storage.py
├── reports/
│   ├── __init__.py
│   └── generator.py
├── frontend/
│   ├── index.html
│   ├── app.jsx
│   ├── api.js
│   └── styles.css
├── storage/
│   ├── database/
│   ├── evidence/
│   └── reports/
├── tests/
│   ├── test_scanner.py
│   ├── test_verification.py
│   ├── test_evidence.py
│   └── test_security.py
└── docs/
    ├── ARCHITECTURE.md
    ├── SECURITY.md
    └── ROADMAP.md
```

## Security Principles

ProofScan is intended exclusively for authorized security assessments.

- Enforce explicit target scope.
- Validate destinations and redirects to prevent SSRF.
- Apply controlled request rates.
- Protect credentials and sensitive evidence.
- Keep verification records auditable.
- Do not perform destructive tests by default.

## Development Status

**Status: Initial project scaffold.**

The repository currently contains the planned directory structure and placeholder files. Scanner and application functionality will be implemented incrementally.

## License

To be determined.

---

**ProofScan — Every finding should have evidence.**
