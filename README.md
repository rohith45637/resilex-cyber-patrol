# RESILEX — Agentic AI for Cyber Patrolling and Digital Intelligence

A fully local web application built for the **TN Police Hackathon — Cyber Patrolling and Digital Intelligence** (Team RESILEX, Paavai Engineering College).

> **Passive & Human-in-the-Loop Rule:** RESILEX performs passive inspection only. It never makes payments, never submits credentials or personal data, and never takes automated enforcement action. All AI outputs are recommendations only; authorised officer verification is mandatory before any Section 79(3)(b) draft notice is generated.

---

## Architecture Overview

RESILEX runs locally on the officer's workstation or department LAN with no cloud AI APIs:

| Layer | Technology / Contents |
| --- | --- |
| **User Interface (`frontend/`)** | React, Vite, Tailwind CSS — Login, Dashboard, Upload, Websites List, Case View, Network Graph, Notices, Monitoring, Settings, Health Check |
| **API (`backend/`)** | FastAPI, SQLAlchemy (SQLite default, database-agnostic), Pydantic, role-based access, hash-chained audit logging |
| **Agent Pipeline (`backend/agents/`)** | Orchestrator coordinating 11 agents: Ingestion, Extraction, Correlation, Web Inspection, Domain Intelligence, Blacklist, Payment Analysis, Risk & Classification, Human Review, Reporting, Monitoring |
| **Local Services** | Ollama (`qwen2.5:7b-instruct` on `127.0.0.1:11434`), Playwright sandbox container (Phase 4+), Tesseract OCR (English + Tamil) |
| **Configuration (`config/`)** | Declarative YAML rules, fraud categories, blacklist sources, official brands, UPI/IFSC tables, and Jinja2 notice placeholder templates |
| **Local Storage (`data/`)** | SQLite database (`data/db/`), evidence vault (`data/evidence/`), feeds (`data/feeds/`), sample files (`data/sample/`), notices (`data/notices/`), mock sites (`data/mock_sites/`) |

See [PLAN.md](PLAN.md) and [docs/RESILEX_Development_Plan_Local_Build.pdf](docs/RESILEX_Development_Plan_Local_Build.pdf) for the complete phase-by-phase development plan.

---

## Prerequisites

- **OS:** Windows 11 (with WSL2) or Ubuntu 22.04 / 24.04
- **Python:** 3.11+ (tested with Python 3.13)
- **Node.js:** 20 LTS (with `npm`)
- **Ollama:** Local LLM runtime bound to `127.0.0.1:11434` (`ollama pull qwen2.5:7b-instruct`)
- **Docker Desktop:** Optional in Phase 0; required in Phase 4+ for the sandboxed Playwright browser
- **Tesseract OCR:** English and Tamil language packs (used in later phases for screenshot/payment OCR)

---

## Setup Steps

1. **Clone / open the repository root** and review `.env.example`:
   ```bash
   cp .env.example .env   # On Windows PowerShell: Copy-Item .env.example .env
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
   Download MaxMind `GeoLite2-ASN.mmdb` (free account required) and place it at `./data/feeds/GeoLite2-ASN.mmdb`. If missing, RESILEX falls back gracefully to `"ASN unavailable"`.

---

## One-Command Start

### Windows (`run.bat`)
Double-click `run.bat` or run from Command Prompt / PowerShell:
```bat
run.bat
```
This creates `.env` (if missing), sets up `backend/.venv` and `frontend/node_modules` (if missing), and launches the FastAPI backend and Vite frontend in separate windows.

### Linux / WSL2 (`run.sh`)
```bash
chmod +x run.sh
./run.sh
```

### Docker Compose (optional)
```bash
docker compose up --build
```
Optional profiles in `docker-compose.yml`:
- `--profile sandbox` for the `playwright-sandbox` container.

### Local URLs
- **Frontend UI:** http://127.0.0.1:5173
- **Backend API:** http://127.0.0.1:8001 (configurable via `APP_PORT` in `.env`)
- **Health Check:** http://127.0.0.1:8001/health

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

## Project Rules

1. **No cloud AI APIs** — All AI/LLM inference runs locally via Ollama.
2. **Passive inspection only** — Never submit forms, credentials, payments, or personal data on visited websites.
3. **Human in the loop** — AI outputs are recommendations only; officer verification is mandatory before generating notices or taking action.
4. **Config-driven rules** — Scoring weights, fraud categories, blacklist sources, and payment rules reside in `/config`.
5. **Explainable red flags** — Every triggered flag records a human-readable reason.
6. **Legal wording safety** — Section 79(3)(b) notice templates use placeholders until approved legal text is supplied.

---

## Security Controls, Backup/Restore, and Fresh Demo Database (Phase 11)

- **Localhost binding:** `APP_HOST=127.0.0.1` (`run.bat`, `run.sh`, `vite.config.js`, and `docker-compose.yml` port mappings bind to `127.0.0.1` only).
- **Rate limits & input validation:** Configurable sliding-window rate limits (`RATE_LIMIT_LOGIN_PER_MIN`, `RATE_LIMIT_HEAVY_PER_MIN` in `.env`) protect `/api/auth/login` and heavy endpoints (`/api/ingestion/upload`, `/api/scans`, `/api/scans/{id}/score`, `/api/scans/{id}/notice`, `/api/exports/consolidated`, `/api/demo/load-sample`). Upload validation blocks macro-enabled/ZIP-bomb `.xlsx` files, binary CSV payloads, invalid headers, and oversized row counts (`MAX_UPLOAD_ROWS`).
- **Log privacy & security headers:** `SensitiveLogFilter` masks phone numbers, emails, bank account numbers, and bearer/password tokens across Python/Uvicorn loggers, and API responses set `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, and `Cache-Control: no-store`.
- **Evidence re-verification:** Opening or downloading an evidence artifact (`GET /api/scans/{scan_id}/evidence/{evidence_id}/file`) re-computes its SHA-256 against the DB and `manifest.json`, refusing tampered artifacts with `409 Conflict`.
- **Backup & safe restore:**
  ```powershell
  # Create a SHA-256 verified snapshot of database, config/, evidence/, and notices/
  backend\.venv\Scripts\python.exe scripts/backup_resilex.py --zip

  # Verify integrity and restore (refuses to overwrite existing data unless --force is passed)
  backend\.venv\Scripts\python.exe scripts/restore_resilex.py data\backups\resilex_backup_<timestamp> --force
  ```
- **Fresh demo database:** Creates a new seeded SQLite database while **backing up and archiving** any existing database without deleting it:
  ```powershell
  backend\.venv\Scripts\python.exe scripts/fresh_demo_db.py
  ```
- **Audit-chain transparency:** Historical entries in the original development database prior to the `record_audit` serialization fix show a `previous_hash` break at `id=45` due to an earlier concurrent Dashboard polling loop; existing rows are never rewritten or deleted. New databases and new concurrent audit writes maintain an unbroken SHA-256 chain.

## How it works

[RESILEX project report (Tanglish PDF)](docs/HOW_IT_WORKS.pdf)
