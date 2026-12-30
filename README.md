<div align="center">

![RESILEX Cyber Patrol Banner](docs/assets/banner.svg)

</div>

# RESILEX — Agentic AI for Cyber Patrolling and Digital Intelligence

A fully local, privacy-preserving web application built for the **TN Police Hackathon — Cyber Patrolling and Digital Intelligence** (Team RESILEX, Paavai Engineering College).

> **Passive & Human-in-the-Loop Rule:** RESILEX performs passive inspection only. It never makes payments, never submits credentials or personal data, and never takes automated enforcement action. All AI outputs are recommendations only; authorised officer verification is mandatory before any Section 79(3)(b) draft notice is generated.

<div align="center">

![RESILEX Cyber Patrol Status](docs/assets/status-card.svg)

</div>

---

## Problem Statement

Cyber crime cells receive high volumes of multilingual cyber-fraud complaints (English, Tamil, and Tanglish) containing domains, payment handles, phone numbers, and social aliases that must be correlated, safely inspected, risk-scored, and documented with tamper-evident evidence. Relying on cloud LLMs exposes sensitive investigation data, while manual triage slows correlation across repeat scam infrastructure. **RESILEX** runs 100% locally (`127.0.0.1`), combining regex-first extraction, local Ollama LLM fallback, sandboxed passive inspection, explainable YAML scoring, and officer-gated reporting.

---

## Key Features

- **11-Agent Investigation Pipeline (`backend/agents/`):** Ingestion, Extraction (regex + local Ollama JSON schema), Correlation, Web Inspection, Domain Intelligence, Blacklist matching, Payment Analysis, Risk & Classification (21 categories), Human Review Gate, Reporting, and Monitoring.
- **Officer Web Console (`frontend/`):** 10 React + Vite + Tailwind pages (`Login`, `Dashboard`, `Upload`, `Websites`, `Intel`, `NetworkGraph`, `Notices`, `Monitoring`, `Settings`, `HealthCheck`) with Cytoscape network graph visualization and Tamil toggle support.
- **Config-Driven Intelligence (`/config`):** Scoring weights, fraud categories, blacklist sources, official brands, UPI/IFSC tables, and Section 79(3)(b) Jinja2 placeholder templates live in declarative YAML/Jinja2 files.
- **Tamper-Evident Evidence & Audit (`backend/services/`):** Write-once evidence storage with SHA-256 verification (`409 Conflict` on tamper), hash-chained audit logging, and `SensitiveLogFilter` log masking.
- **Localhost & Sandbox Hardening (Phase 11):** Strict `127.0.0.1` binding, SSRF protection blocking private/loopback target inspections, Argon2 password hashing, sliding-window rate limits, upload validation, and backup/restore scripts.

---

## Tech Stack

| Layer | Technologies | Source |
| :--- | :--- | :--- |
| **User Interface (`frontend/`)** | React 18, Vite 7, Tailwind CSS, `cytoscape`, `lucide-react` | `frontend/package.json` |
| **API (`backend/`)** | FastAPI (`0.115.6`), Uvicorn (`0.34.0`), SQLAlchemy (`2.0.36`), Pydantic (`2.10.4`), `pydantic-settings` | `backend/app/main.py`, `backend/requirements.txt` |
| **Agents & OSINT** | `tldextract`, `phonenumbers`, `dnstwist`, `rapidfuzz`, `dnspython`, `python-whois`, `networkx`, `apscheduler` | `backend/agents/` |
| **Evidence & Reports** | `opencv-python-headless`, `pytesseract`, `pillow`, `qrcode`, `jinja2`, `python-docx`, `fpdf2`, `uharfbuzz`, `pypdf` | `backend/services/`, `backend/agents/reporting.py` |
| **Auth & Security** | `argon2-cffi`, `itsdangerous`, `python-multipart` | `backend/auth/` |
| **Local Services** | Ollama (`qwen2.5:7b-instruct` on `127.0.0.1:11434`), Docker Playwright sandbox (`docker/playwright-inspector/`), Tesseract OCR | `docker-compose.yml`, `.env.example` |
| **Storage (`data/`)** | SQLite (`data/db/resilex.db`), evidence vault (`data/evidence/`), feeds (`data/feeds/`), notices (`data/notices/`) | `backend/db/` |

---

## Verified System Architecture

<div align="center">

![RESILEX Cyber Patrol Verified Architecture](docs/assets/architecture.svg)

</div>

### Architecture Layers

| Layer | Technology / Contents |
| :--- | :--- |
| **User Interface (`frontend/`)** | React, Vite, Tailwind CSS — Login, Dashboard, Upload, Websites List, Case View, Network Graph, Notices, Monitoring, Settings, Health Check |
| **API (`backend/`)** | FastAPI, SQLAlchemy (SQLite default, database-agnostic), Pydantic, role-based access, hash-chained audit logging (14 API routers) |
| **Agent Pipeline (`backend/agents/`)** | Orchestrator coordinating 11 agents: Ingestion, Extraction, Correlation, Web Inspection, Domain Intelligence, Blacklist, Payment Analysis, Risk & Classification, Human Review, Reporting, Monitoring |
| **Local Services** | Ollama (`qwen2.5:7b-instruct` on `127.0.0.1:11434`), Playwright sandbox container (Phase 4+), Tesseract OCR (English + Tamil) |
| **Configuration (`config/`)** | Declarative YAML rules, fraud categories, blacklist sources, official brands, UPI/IFSC tables, and Jinja2 notice placeholder templates |
| **Local Storage (`data/`)** | SQLite database (`data/db/`), evidence vault (`data/evidence/`), feeds (`data/feeds/`), sample files (`data/sample/`), notices (`data/notices/`), mock sites (`data/mock_sites/`) |

See [PLAN.md](PLAN.md), [docs/RESILEX_Development_Plan_Local_Build.pdf](docs/RESILEX_Development_Plan_Local_Build.pdf), and [docs/HOW_IT_WORKS.pdf](docs/HOW_IT_WORKS.pdf) for the full design and implementation plan.

---

## Development Timeline (`git log`)

| Date | Commit | Author | Milestone |
| :--- | :--- | :--- | :--- |
| `2026-12-24` | `fc2839c` | `Rohith` | Phase 0 to 2 complete (core app, auth/RBAC, ingestion, extraction) |
| `2026-12-28` | `3ea0cdf` | `Rohith` | Phase 3 complete (correlation & intelligence feeds) |
| `2026-12-28` | `94c1e0b` | `Rohith` | Phase 4 done (Playwright sandbox web inspection) |
| `2026-12-28` | `d90f739` | `Rohith` | Phase 5 done (domain intelligence & look-alike detection) |
| `2026-12-29` | `7265cbc` | `Rohith` | Phase 6 done + demo mock domain fix |
| `2026-12-29` | `64419ad` | `Rohith` | Scanner error fix |
| `2026-12-29` | `46fb728` | `Rohith` | Phase 6 false-flag fixes |
| `2026-12-29` | `61fbdea` | `Rohith` | Phase 7 done: classification, websites list, officer review |
| `2026-12-29` | `dd80fc8` | `Rohith` | Phase 8 done: draft notices, exports, case ZIP |
| `2026-12-29` | `516b3bc` | `Rohith` | Phase 8 done: notice templates and frontend |
| `2026-12-29` | `d4e7a15` | `Rohith` | Export: only officer-confirmed flags for reviewed rows |
| `2026-12-29` | `e813eb3` | `Rohith` | Phase 10 done: dashboard, settings, health check, Tamil toggle |
| `2026-12-29` | `a5d4d43` | `Rohith` | Phase 11 done: security hardening, backup, e2e tests |
| `2026-12-29` | `17e7460` | `Rohith` | Phase 9 done: network graph and passive monitoring |
| `2026-12-30` | `f5fc0e1` | `Rohith` | Ignore local backup folder |
| `2026-12-30` | `bc5fb10` | `Rohith` | Add how-it-works project report (`docs/HOW_IT_WORKS.pdf`) |

---

## Prerequisites

- **OS:** Windows 11 (with WSL2) or Ubuntu 22.04 / 24.04
- **Python:** 3.11+ (tested with Python 3.13)
- **Node.js:** 20 LTS (with `npm`)
- **Ollama:** Local LLM runtime bound to `127.0.0.1:11434` (`ollama pull qwen2.5:7b-instruct`)
- **Docker Desktop:** Optional in Phase 0; required in Phase 4+ for the sandboxed Playwright browser
- **Tesseract OCR:** English and Tamil language packs (used in later phases for screenshot/payment OCR)

---

## Installation & Setup

1. **Copy `.env.example` to `.env`:**
   ```bash
   cp .env.example .env   # Windows PowerShell: Copy-Item .env.example .env
   ```
   *(The start scripts `run.bat` and `run.sh` copy `.env.example` to `.env` automatically if missing.)*

2. **Backend setup (manual alternative to start script):**
   ```bash
   cd backend
   python -m venv .venv
   # Windows: .venv\Scripts\activate
   # Linux/macOS: source .venv/bin/activate
   pip install -r requirements.txt
   ```

3. **Frontend setup (manual alternative to start script):**
   ```bash
   cd frontend
   npm install
   ```

4. **Optional offline ASN database:**
   Download MaxMind `GeoLite2-ASN.mmdb` and place it at `./data/feeds/GeoLite2-ASN.mmdb`. If missing, RESILEX falls back gracefully to `"ASN unavailable"`.

---

## Usage (One-Command Start)

### Windows (`run.bat`)
```bat
run.bat
```
Creates `.env` (if missing), sets up `backend/.venv` and `frontend/node_modules` (if missing), and launches FastAPI and Vite in separate windows.

### Linux / WSL2 (`run.sh`)
```bash
chmod +x run.sh
./run.sh
```

### Docker Compose (optional)
```bash
docker compose up --build
```
Optional profile for the Playwright sandbox:
```bash
docker compose --profile sandbox up -d playwright-sandbox
```

### Local URLs
- **Frontend UI:** `http://127.0.0.1:5173`
- **Backend API:** `http://127.0.0.1:8001` (configurable via `APP_PORT` in `.env`)
- **Health Check:** `http://127.0.0.1:8001/health`

---

## Configuration (`/config`)

Scoring rules, categories, and intelligence feeds live in YAML files under `config/` so authorised personnel can update behaviour without modifying application code:

- `config/rules.yaml` — Risk thresholds (`low`, `medium`, `high`, `critical`) and domain, content, payment, and intelligence red flags with weights and human-readable reasons.
- `config/categories.yaml` — The 21 website/fraud classification categories (`PLAN.md` Appendix D.1).
- `config/sources.yaml` — Local intelligence CSV enabled by default; external feeds (`urlhaus`, `openphish`, `google_safe_browsing`) disabled by default for local-first privacy.
- `config/brands.yaml` — Official Indian banks, payment networks, and government domains for impersonation checks.
- `config/upi_handles.yaml` — Starter public UPI PSP handle suffixes and placeholder IFSC bank prefixes.
- `config/templates/section_79_3_b_placeholder.j2` — Draft Section 79(3)(b) Jinja2 template with explicit `[PLACEHOLDER - REPLACE WITH APPROVED LEGAL WORDING]` markers (must be replaced with wording approved by the Cyber Crime Wing / legal advisor).

---

## Testing & Honest Verification Results

`backend/tests/` contains `14` test modules (`test_phase0.py` through `test_phase11.py`, `test_hard_set.py`, `test_sample_data.py`).

### Full Suite Run (Temporary Windows Python 3.14.7 Venv)

```bash
cd backend
pytest -p no:cacheprovider -q
```

- **Observed Result:** `113 passed, 16 failed` in `121.60s`:
  - **Passed (`113` tests):** `test_phase0.py`, `test_phase1.py`, `test_phase5.py`, `test_phase6.py`, `test_phase7.py`, `test_phase9.py`, and all non-sample/non-Docker tests in `phase2`, `phase3`, `phase4`, `phase10`, and `phase11`.
  - **8 failures due to untracked local sample files (`.gitignore` excludes `data/sample/*.xlsx` and `data/sample/*.csv`):** `test_hard_set.py` (1), `test_phase2.py` (1), `test_phase3.py` (1), `test_phase10.py` (1), `test_phase11.py` (1), `test_sample_data.py` (3). Generate local sample workbooks via `backend/scripts/generate_sample_complaints.py` and `backend/scripts/generate_hard_cases.py` before running sample-dependent tests.
  - **7 failures in `test_phase8.py`:** `ModuleNotFoundError: No module named 'uharfbuzz'` in the Windows Python 3.14 environment (no MSVC Build Tools / prebuilt `uharfbuzz` wheel for Python 3.14; installs cleanly on Python 3.13 / Linux).
  - **1 failure in `test_phase4.py`:** `test_real_docker_playwright_scan_against_local_mock_site` requires the optional Docker Playwright sandbox container running locally.

### Standalone CI-Safe Subset (Verified)

Running the 6 standalone suites (`test_phase0.py`, `test_phase1.py`, `test_phase5.py`, `test_phase6.py`, `test_phase7.py`, `test_phase9.py`) passed cleanly without external Docker containers or generated `.xlsx` sample files:

```text
48 passed, 1 warning in 56.11s
```

---

## Troubleshooting

- **Missing `complaints.xlsx` / `hard_cases.xlsx` during tests:** `.gitignore` excludes generated sample datasets from git. Run `python backend/scripts/generate_sample_complaints.py` and `python backend/scripts/generate_hard_cases.py` locally when testing sample ingestion.
- **Wheel build errors on Python 3.14 (`pyyaml`, `pydantic-core`, `uharfbuzz`):** `backend/requirements.txt` is tested on **Python 3.13** (`README.md` Prerequisites). Use Python 3.11–3.13 in `backend/.venv`.
- **`Playwright` sandbox test fails:** Start the optional sandbox profile via `docker compose --profile sandbox up -d playwright-sandbox`.

---

## Security Controls, Backup/Restore, and Considerations (Phase 11)

- **Localhost binding:** `APP_HOST=127.0.0.1` (`run.bat`, `run.sh`, `vite.config.js`, and `docker-compose.yml` port mappings bind to `127.0.0.1` only).
- **Rate limits & input validation:** Configurable sliding-window rate limits (`RATE_LIMIT_LOGIN_PER_MIN`, `RATE_LIMIT_HEAVY_PER_MIN` in `.env`) protect `/api/auth/login` and heavy endpoints. Upload validation blocks macro-enabled/ZIP-bomb `.xlsx` files, binary CSV payloads, invalid headers, and oversized row counts (`MAX_UPLOAD_ROWS`).
- **Log privacy & security headers:** `SensitiveLogFilter` masks phone numbers, emails, bank account numbers, and bearer/password tokens across Python/Uvicorn loggers, and API responses set `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, and `Cache-Control: no-store`.
- **Evidence re-verification:** Opening or downloading an evidence artifact (`GET /api/scans/{scan_id}/evidence/{evidence_id}/file`) re-computes its SHA-256 against the DB and `manifest.json`, refusing tampered artifacts with `409 Conflict`.
- **Backup & safe restore:**
  ```powershell
  # Create a SHA-256 verified snapshot of database, config/, evidence/, and notices/
  backend\.venv\Scripts\python.exe scripts/backup_resilex.py --zip

  # Verify integrity and restore (refuses to overwrite existing data unless --force is passed)
  backend\.venv\Scripts\python.exe scripts/restore_resilex.py data\backups\resilex_backup_<timestamp> --force
  ```
- **Fresh demo database:**
  ```powershell
  backend\.venv\Scripts\python.exe scripts/fresh_demo_db.py
  ```
- **Audit-chain transparency:** Historical entries in the original development database prior to the `record_audit` serialization fix show a `previous_hash` break at `id=45` due to an earlier concurrent Dashboard polling loop; existing rows are never rewritten or deleted. New databases and new concurrent audit writes maintain an unbroken SHA-256 chain.
- **Vulnerability Reporting:** See [SECURITY.md](SECURITY.md).

---

## Project Rules & Legal Wording

1. **No cloud AI APIs** — All AI/LLM inference runs locally via Ollama.
2. **Passive inspection only** — Never submit forms, credentials, payments, or personal data on visited websites.
3. **Human in the loop** — AI outputs are recommendations only; officer verification is mandatory before generating notices or taking action.
4. **Config-driven rules** — Scoring weights, fraud categories, blacklist sources, and payment rules reside in `/config`.
5. **Explainable red flags** — Every triggered flag records a human-readable reason.
6. **Legal wording safety** — Section 79(3)(b) notice templates use placeholders until approved legal text is supplied.

---

## How It Works

- [RESILEX project report (Tanglish PDF)](docs/HOW_IT_WORKS.pdf)
- [RESILEX Development Plan (Local Build PDF)](docs/RESILEX_Development_Plan_Local_Build.pdf)

---

## Contributors & Attribution

- **Team RESILEX (Paavai Engineering College — TN Police Hackathon):** Rohith S. ([`@rohith45637`](https://github.com/rohith45637)) & Santhosh Kumar (listed in [PLAN.md](PLAN.md))
