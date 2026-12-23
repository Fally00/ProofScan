# ProofScan — Team Roles & Responsibilities

**Project:** ProofScan — Evidence-Based Web Application Vulnerability Assessment  
**Core Goal:** Detect, verify, and document vulnerabilities in authorized web applications while minimizing false positives through controlled verification, reproducible evidence, and confidence classification.

---

## Team Overview

| # | Member | Role | Assigned Folders |
|---|---|---|---|
| 1 | **Rayan** *(Team Leader)* | Team Leader, Verification & QA | `storage/`, `tests/`, `verification/` |
| 2 | Member 2 *Remas* | Backend & API Developer | `app/` |
| 3 | Member 3 *Basouny* | Frontend Developer | `frontend/` |
| 4 | Member 4 *Haneen* | Scanner & Discovery Engineer | `scanner/` |
| 5 | Member 5 *Jomana* | Evidence & Reporting Engineer | `reports/`, `evidence/` |

> **Note:** Replace `Member 2–5 (TBD)` with team members' names once confirmed.

---

## Detailed Role Breakdown

### 1. Rayan — Team Leader, Verification & Quality Assurance
**Owned Folders:** `verification/`, `tests/`, `storage/`

**Core Objective:** Lead overall project direction, integrate all modules, own the false-positive reduction pipeline (the core differentiator of ProofScan), manage local storage layout, and enforce quality/security via automated tests.

**File Responsibilities:**
- **`verification/`**
  - `__init__.py` — Package exports and interfaces.
  - `baseline.py` — Baseline HTTP response capture and comparison logic.
  - `verifier.py` — Controlled validation and reproducibility checks for candidate findings.
  - `confidence.py` — Confidence classification and verification status scoring.
- **`tests/`**
  - `test_scanner.py` — Unit and integration tests for crawling, scope, and detectors.
  - `test_verification.py` — Tests for baseline diffing, validation, and confidence scoring.
  - `test_evidence.py` — Tests for evidence capture, sanitization, and SHA-256 integrity.
  - `test_security.py` — Security tests (scope enforcement, SSRF protection, rate limits, non-destructive defaults).
- **`storage/`**
  - `database/` — Local SQLite database directory layout (runtime files gitignored via `.gitkeep`).
  - `evidence/` — Persisted sanitized evidence artifacts directory layout.
  - `reports/` — Generated JSON and PDF reports directory layout.

**Team Leadership Duties:**
- Coordinate interface contracts between `app/`, `scanner/`, `verification/`, `evidence/`, `reports/`, and `frontend/`.
- Review pull requests and ensure adherence to ProofScan's security principles (authorized scope only, non-destructive defaults, auditable records).
- Track progress and approve merges into `main`.

---

### 2. Member 2 — Backend & API Developer
**Owned Folder:** `app/`

**Core Objective:** Build the FastAPI backend that orchestrates targets, scans, findings, and report endpoints, connects to SQLite, and enforces application-level security controls.

**File Responsibilities:**
- **`app/`**
  - `__init__.py` — Package initialization.
  - `main.py` — FastAPI application setup, middleware, CORS, and router registration.
  - `config.py` — Environment configuration loading (`.env` / settings).
  - `database.py` — SQLite connection management and session/table initialization.
  - `models.py` — Data models / Pydantic schemas for targets, scans, findings, evidence, and reports.
  - `security.py` — Backend security safeguards (input validation, SSRF guards, authorization/scope checks).
- **`app/routes/`**
  - `__init__.py` — Routes package exports.
  - `targets.py` — Authorized target registration, scope rules, and rate-limit config endpoints.
  - `scans.py` — Scan lifecycle endpoints (start, status, cancel, list) triggering `scanner/` and `verification/`.
  - `findings.py` — Endpoints for listing, filtering, and inspecting findings with confidence & evidence references.
  - `reports.py` — Endpoints to generate and download JSON/PDF reports via `reports/`.

**Key Dependencies:**
- Consumes interfaces from `scanner/`, `verification/`, `evidence/`, and `reports/`.
- Persists data into `storage/database/` (coordinated with Rayan).
- Exposes REST API contracts consumed by `frontend/api.js`.

---

### 3. Member 3 — Frontend Developer
**Owned Folder:** `frontend/`

**Core Objective:** Build a clean, interactive React + Tailwind CSS interface for managing authorized targets, launching scans, reviewing verified findings with evidence, and exporting reports.

**File Responsibilities:**
- **`frontend/`**
  - `index.html` — Application entry HTML document.
  - `app.jsx` — React UI components and views (Targets, Scans, Findings, Evidence Viewer, Reports).
  - `api.js` — Client module communicating with the FastAPI backend (`app/routes/`).
  - `styles.css` — Styling rules and Tailwind CSS configuration/overrides.

**Key Dependencies:**
- Aligns request/response payloads with Member 2's API routes in `app/routes/`.
- Displays verification status, confidence levels, sanitized evidence, and report download actions.

---

### 4. Member 4 — Scanner & Discovery Engineer
**Owned Folder:** `scanner/`

**Core Objective:** Implement safe, scope-enforced web crawling and initial vulnerability detection to feed candidate findings into the verification stage.

**File Responsibilities:**
- **`scanner/`**
  - `__init__.py` — Package exports and interfaces.
  - `scope.py` — Explicit target scope enforcement and URL/redirect validation (SSRF prevention).
  - `http_client.py` — Async/sync HTTPX client wrapper with timeouts, rate limiting, and safe defaults.
  - `crawler.py` — BeautifulSoup-based HTML crawler for endpoint, parameter, and form discovery.
  - `detectors.py` — Vulnerability detection checks:
    - Security header misconfigurations
    - Cookie security weaknesses
    - Information disclosure
    - TLS configuration issues
    - Cross-Site Scripting (XSS)
    - SQL Injection (SQLi)
  - `engine.py` — Scan orchestration pipeline connecting scope, HTTP client, crawler, and detectors.

**Key Dependencies:**
- Hands off raw candidate findings and HTTP context to Rayan's `verification/` module.
- Must follow strict non-destructive testing and scope validation rules.

---

### 5. Member 5 — Evidence & Reporting Engineer
**Owned Folders:** `evidence/`, `reports/`

**Core Objective:** Capture, sanitize, hash, and store reproducible HTTP evidence for findings, and generate structured JSON and PDF assessment reports.

**File Responsibilities:**
- **`evidence/`**
  - `__init__.py` — Package exports and interfaces.
  - `collector.py` — Capture relevant HTTP requests, responses, and supporting artifacts with sensitive data sanitization (redacting tokens, cookies, passwords, etc.).
  - `integrity.py` — SHA-256 hashing and integrity verification for stored evidence.
  - `storage.py` — Read/write persistence logic for evidence files stored inside `storage/evidence/`.
- **`reports/`**
  - `__init__.py` — Package exports and interfaces.
  - `generator.py` — Structured JSON and PDF report generation including findings, verification status, confidence levels, and reproducible evidence references.

**Key Dependencies:**
- Coordinates storage paths with Rayan's `storage/evidence/` and `storage/reports/` layout.
- Receives verified finding records from `verification/` and serves generation calls from `app/routes/reports.py`.

---

## Workflow Integration Across Roles

```text
[Target & Scan Trigger]
  frontend/ (Member 3) ──► app/ (Member 2)
                                │
                                ▼
                     scanner/ (Member 4)
                    (Discover & Detect)
                                │
                                ▼
                  verification/ (Rayan)
               (Baseline, Verify, Classify)
                                │
                                ▼
              evidence/ & reports/ (Member 5)
            (Capture, Sanitize, Hash, Export)
                                │
                                ▼
                    storage/ & tests/ (Rayan)
```

---

## Unassigned / Shared Infrastructure & Documentation

Everything outside the five members' assigned folders is maintained separately as shared project infrastructure (AI-assisted setup and documentation, reviewed by **Rayan** as Team Leader):

| Path | Purpose |
|---|---|
| `README.md` | Project overview, workflow, stack, and security principles |
| `TeamRoles.MD` | Team role assignments and module ownership |
| `docs/ARCHITECTURE.md` | System architecture and inter-module contracts |
| `docs/SECURITY.md` | Security policy, SSRF/scope rules, and authorized-use guidelines |
| `docs/ROADMAP.md` | Incremental implementation milestones |
| `run.py` | Application entry point to launch ProofScan |
| `requirements.txt` | Python dependency manifest |
| `.env.example` | Environment variable template |
| `.gitignore` | Git ignore rules (protects `.env`, runtime DB, evidence, and reports) |

---

## Collaboration Guidelines

1. **Respect Module Ownership:** Make changes inside your assigned folders; open a discussion or PR review with the owner before modifying another member's folder.
2. **Agree on Interfaces Early:** Define function signatures and JSON schemas between adjacent modules before parallel implementation.
3. **Security First:** Every module must enforce authorized scope, sanitize sensitive data, and default to non-destructive behavior.
4. **Evidence Required:** No finding is considered final without supporting evidence, a verification step, and a confidence level.
