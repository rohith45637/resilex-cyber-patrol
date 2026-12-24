# Complete Development Plan

## Agentic AI for Cyber Patrolling and Digital Intelligence

**Fully local web application | Build guide to follow in Antigravity**

| Field | Details |
| --- | --- |
| Team | RESILEX |
| College | Paavai Engineering College |
| Members | Rohith, Santhosh Kumar |
| Event | TN Police Hackathon - Cyber Patrolling and Digital Intelligence |
| Version | 1.1 \| December 2026 (checked against the hackathon requirement document) |

**What is inside:** (1) how to use this plan with Antigravity, (2) what to install and what hardware is needed, (3) system design, (4) a table that maps every requirement of the hackathon document to a module, (5) risk scoring design, (6) a simple UI design, (7) the security plan, (8) phase-by-phase build prompts, (9) testing and demo plan, (10) recommended extra features, (11) risks, (12) a final checklist, (13) a requirement compliance audit, and Appendices A to E with the full lists from the hackathon document.

> **Important rule for the whole project:** the system is passive. It never makes a payment, never submits credentials or personal data, and never takes enforcement action by itself. AI gives recommendations only. An authorised officer must verify before any notice is generated.

---

## Key points to remember (read this first)

| # | Point | What it means |
| --- | --- | --- |
| 1 | Sandboxed browser | Every website visit runs inside a Docker container. Form submission and file downloads are blocked, so nothing can be sent or installed by mistake. |
| 2 | SSRF protection | Internal and private addresses (127.x, 10.x, 192.168.x and similar) are refused. A complaint cannot trick the system into opening pages on the local network. |
| 3 | Prompt-injection defence | Text on scam pages is untrusted. The AI never follows instructions found in it. The LLM only returns JSON in a fixed schema and has no tools. |
| 4 | Hash-chained audit log and evidence SHA-256 | Every action is logged in a tamper-evident chain. Every screenshot, HTML and QR file has a SHA-256 hash that is re-checked when opened. |
| 5 | Roles, localhost only, encryption | Admin, Officer and Viewer roles. API and Ollama bound to localhost. Full-disk and evidence encryption. |
| 6 | Notice legal wording | The plan does not invent the Section 79(3)(b) legal wording. The notice is a template with placeholders. Ask the organisers for a sample format, or confirm the wording with a legal advisor. |
| 7 | Finish P0 first, then P1, then P2 | A small system that works perfectly in the demo is better than a large system that fails. |

---

## 1. How to use this plan with Antigravity

- Create a project folder named `resilex-cyber-patrol`. Save this plan as `PLAN.md` in the root folder, so the agent can read it every time.
- Give the agent **one phase at a time** (Section 8). Never ask for the whole project in one prompt. Big prompts create messy code.
- At the end of each phase, ask the agent to **run the tests**, show a short summary, and fix any failure. Then commit to Git before the next phase.
- Build the **P0 items first** (Section 4). They give a complete working demo. P1 and P2 items are added only after P0 works end to end.
- Always check the agent's work yourself: open the UI, upload the sample file, and click through the flow. Do not trust a phase as finished until you have seen it work.

### Master context prompt (paste this at the start of the first session)

```text
You are building RESILEX, a fully local web application for cyber patrolling.
Read PLAN.md fully before writing code.
Stack: Python 3.11 + FastAPI, SQLite via SQLAlchemy, Ollama for the local LLM,
Playwright (Chromium) for website inspection, React + Vite + Tailwind for the UI.
Rules:
1. No cloud AI APIs. All AI runs locally through Ollama.
2. Never submit forms, credentials, payments or personal data on visited websites.
3. AI output is a recommendation only. Officer verification is mandatory.
4. Scoring weights, fraud categories, blacklist sources and payment rules live in
   YAML files in /config, not in code.
5. Every red flag must store a human-readable reason.
6. Keep code simple, commented, and covered by tests.
Work only on the phase I give you. When done, run tests and summarise what changed.
```

---

## 2. What you need to run it locally

### 2.1 Hardware

| Item | Minimum (works, slower) | Recommended (smooth demo) |
| --- | --- | --- |
| CPU | 4 cores | 8 cores or more |
| RAM | 16 GB | 32 GB |
| GPU | Not required (CPU only) | NVIDIA GPU with 8 GB VRAM or more |
| Disk | 50 GB free SSD | 100 GB free SSD (models, screenshots, evidence) |
| Internet | Needed only to visit websites, check domains and refresh feeds | Same. AI and data never leave the machine |

These figures are approximate. Test the model on your own laptop early. If it is too slow, use a smaller model.

### 2.2 Software

| Software | Purpose | Notes |
| --- | --- | --- |
| Windows 11 (with WSL2) or Ubuntu 22.04/24.04 | Operating system | Linux is easiest for Docker and Playwright |
| Python 3.11+ | Backend, agents, scoring | Use a virtual environment (venv) |
| Node.js 20 LTS | React user interface | Used with Vite |
| Ollama | Runs the local LLM | Keep it bound to localhost only |
| Docker Desktop | Sandbox for the browser, one-command start | Docker Compose file for the whole system |
| Playwright + Chromium | Opens websites, screenshots, page text | Run inside a container for safety |
| Tesseract OCR (+ Tamil data) | Reads text from screenshots and images | Install English and Tamil language packs |
| SQLite (default), PostgreSQL optional | Database | SQLite is enough for the demo; keep the code database-agnostic |
| Git | Version control | Commit after every phase |
| Antigravity | Your coding environment | Use it to build phase by phase |

### 2.3 Main libraries

| Area | Libraries |
| --- | --- |
| Backend and data | fastapi, uvicorn, sqlalchemy, pydantic, pandas, openpyxl, pyyaml |
| Extraction | regex, spaCy, tldextract, phonenumbers, validators, rapidfuzz, ollama (Python client) |
| Website and evidence | playwright, beautifulsoup4, pytesseract, pillow, opencv-python, pyzbar or opencv QR decoder |
| Domain intelligence | dnspython, ssl and cryptography, RDAP/WHOIS client (python-whois), geoip2 (offline ASN database) |
| Look-alike domains | dnstwist, rapidfuzz (Levenshtein) |
| Graph | networkx (backend), Cytoscape.js (UI) |
| Reports and notices | python-docx, reportlab, jinja2 (templates) |
| Scheduler and security | apscheduler, argon2-cffi or bcrypt, python-jose or itsdangerous, slowapi (rate limit) |
| UI | react, vite, tailwindcss, recharts, cytoscape |

### 2.4 Local LLM choice

- **Main model:** Qwen2.5 7B Instruct (good multilingual support). **Alternative:** Llama 3.1 8B. **Low-RAM option:** Qwen2.5 3B.
- Tamil and Tanglish quality differs by model. **Test 2 models on 30 sample complaints** and keep the better one. Record the accuracy for your presentation.
- The pipeline always runs **regex rules first**, then the LLM for hard cases. This is faster and more reliable than using only the LLM.
- Force the LLM to return **JSON only** and validate the JSON against a schema. If it is invalid, retry once, then fall back to the regex result.

### 2.5 Offline data to prepare before development

| Data | Why it is needed | Where to get it |
| --- | --- | --- |
| Synthetic NCRP-style complaint file (60 to 100 rows) | Real NCRP data is not available. You need realistic test data in English, Tamil and Tanglish | Create it yourself (the agent can generate it in Phase 1) |
| Local mock scam websites (3 to 5 pages) | Safe and repeatable demo. Fake investment, fake bank login, fake loan, crypto-only payment. For the demo only: the real system inspects any real URL found in complaints | Build as simple HTML pages served on localhost |
| Internal intelligence CSV | Previously reported, blacklisted, whitelisted, monitored, actioned domains | Create a sample file with all statuses |
| Brand and government list | Detect impersonation and look-alike domains (SBI, HDFC, ICICI, India Post, GST, income tax, etc.) | Write a YAML list of official domains |
| UPI handle and IFSC bank tables | Check whether a UPI ID or bank account fits the claimed business | Public lists of UPI handles and IFSC codes |
| Offline ASN database | IP to ASN and organisation without internet | MaxMind GeoLite2 ASN (free account required) |
| Public blacklist feeds (optional) | Authorised, configurable blacklist sources | URLhaus (free Auth-Key, fair use) and OpenPhish (community feed is non-commercial). PhishTank new registration is closed. See Section 13.2 |

---

## 3. System design

### 3.1 Architecture in one view

| Layer | What it contains |
| --- | --- |
| User interface (React) | Login, Dashboard, Upload, Websites list, Website case view, Network graph, Notices, Monitoring, Settings |
| API (FastAPI) | Authentication and roles, REST endpoints, background job queue, audit logging |
| Agent pipeline (Python) | Orchestrator that runs the agents below in order and records every step |
| Local services | Ollama (LLM), Playwright sandbox container (browser), Tesseract (OCR), scheduler |
| Data (local disk) | SQLite database, evidence vault (screenshots, HTML, QR images), YAML config files, logs |

### 3.2 The agents

| Agent | Input | Output | Uses LLM? |
| --- | --- | --- | --- |
| 1. Ingestion | XLSX/CSV file | Clean complaint rows stored in the database | No |
| 2. Extraction | Complaint text and suspect fields | URLs, domains, handles, UPI IDs, phones, emails, crypto wallets | Yes (hard cases) |
| 3. Correlation | Indicators | Status: New, Previously Reported, Blacklisted, Under Monitoring, Previously Actioned, Whitelisted. Look-alike matches | No |
| 4. Web Inspection | URL | Screenshot, final URL, status, redirects, SHA-256, page text, forms, failure reason | No |
| 5. Domain Intelligence | Domain | Registrar, dates, DNS, MX, IP, ASN, hosting, SSL details | No |
| 6. Blacklist | Domain | Confirmed Blacklisted / Reported / Suspected / Not Found / Unknown with source and date | No |
| 7. Payment Analysis | Page text, images, links | Payment modes, gateway, UPI IDs, QR content, payment red flags | Yes (page meaning), OCR |
| 8. Risk and Classification | All findings | Risk percentage, level, website type, fraud type, confidence, reasons | Yes (type suggestion) |
| 9. Review | AI recommendation | Officer decision: accept, reject, modify, remarks | No (human) |
| 10. Reporting | Verified record | Section 79(3)(b) draft notice (DOCX, PDF), CSV/XLSX export, case ZIP | Light (wording) |
| 11. Monitoring | Monitored domains | Change detection and alerts | No |

### 3.3 Folder structure

```text
resilex-cyber-patrol/
  PLAN.md  README.md  docker-compose.yml  run.bat  run.sh
  backend/
    app/main.py  auth/  api/  models/  schemas/  db/
    agents/  ingestion.py  extraction.py  correlation.py  web_inspect.py
             domain_intel.py  blacklist.py  payment.py  risk.py  classify.py
             reporting.py  monitoring.py  orchestrator.py
    services/  llm.py  ocr.py  evidence.py  audit.py  graph.py
    tests/
  frontend/  (React + Vite + Tailwind)
  config/  rules.yaml  categories.yaml  sources.yaml  brands.yaml  upi_handles.yaml
  data/  db/  evidence/  feeds/  sample/  notices/  mock_sites/
  docs/
```

### 3.4 Database tables

| Table | Key fields |
| --- | --- |
| users, roles | username, password_hash, role (admin, officer, viewer), last_login |
| complaints | complaint_id, raw_text, suspect_fields, amount (if present), upload_batch, created_at |
| indicators | type (url, domain, upi, phone, telegram...), value, complaint_id, extraction_method, confidence |
| domains | domain, status label, first_seen, last_seen, tld, notes |
| intel_entries | indicator, list (blacklist, whitelist, monitored, actioned, reported), source, date, reason, reliability, previous_action, related_domains |
| scans | url, final_url, scheme (http or https), http_status, redirects, accessed_at, failure_reason, page_title, text_path, page_elements (registration, login, payment, contact, claims) |
| evidence | scan_id, file_path, sha256, type (screenshot, html, qr), created_at, locked, payment_method_shown, intel_source_ref |
| domain_info | registrar, registration_details, created, expires, domain_status, abuse_email, legal_email, dns_records, nameservers, mx, ip, asn, hosting_org, cdn_proxy, ssl_issuer, ssl_valid_from, ssl_valid_to |
| payment_findings | scan_id, mode, gateway, gateway_domain, identifier, beneficiary_visible, image_only, anonymous, illegal_gateway (yes, no, requires verification), international |
| red_flags | scan_id, category, rule_id, weight, reason, confirmed_by_officer |
| assessments | scan_id, risk_percent, payment_risk_percent, level, website_type, fraud_type, confidence, action_recommended, human_verification, rules_version |
| reviews | assessment_id, officer, decision, final_category, remarks, supporting_evidence, reviewed_at |
| notices | review_id, template, docx_path, pdf_path, created_at |
| monitors, alerts | domain, schedule, last_snapshot_hash, change_type, alert_time |
| audit_log | time, user, action, object, previous_hash, entry_hash (hash chain) |

### 3.5 Configuration files (change behaviour without changing code)

```yaml
# config/rules.yaml (example)
levels: {low: 0, medium: 25, high: 50, critical: 75}
flags:
  - {id: DOM_NEW_30D,      category: domain,  weight: 15}
  - {id: PAY_PERSONAL_ACC, category: payment, weight: 15}
  - {id: PAY_CRYPTO_ONLY,  category: payment, weight: 12}
  - {id: CNT_FAKE_LOGIN,   category: content, weight: 15}
  - {id: INT_REPEAT_UPI,   category: intel,   weight: 12}
# each flag also has a 'text' field with the human-readable reason
```

New fraud categories, red-flag rules, blacklist sources and payment-risk indicators are added by editing these config files. No major code change is needed.

---

## 4. Requirement coverage table (what to add from the hackathon document)

**P0** = must have for the demo. **P1** = should have. **P2** = nice to have. Build in this order: all P0, then P1, then P2.

| Req. | What the document asks | Module | Where it appears in the UI | Priority |
| --- | --- | --- | --- | --- |
| (a) | Read daily XLSX/CSV, use Crime Additional Information and suspect fields | Ingestion | Upload page with preview and column mapping | P0 |
| (b) | Extract URLs, domains, social handles, Telegram, WhatsApp, email, phone, payment IDs (patterns + NLP + local LLM) | Extraction | Indicators tab with highlighted text in the complaint | P0 |
| (c) | Compare with local database. Status labels. Look-alike, TLD and typo variants | Correlation | Status badge on each domain; 'Similar domains' box | P0 |
| (d) | Open site in controlled environment, screenshot, final URL, time, status, redirects, SHA-256, text, page elements. Log failures | Web Inspection | Case view: screenshot, timeline, failure reason | P0 |
| (e) | Registrar, dates, DNS, MX, IP, ASN, hosting, SSL | Domain Intelligence | 'Domain and hosting' card | P0 |
| (f) | Blacklist check with source, date, reason, reliability. Five status values. A match is an indicator, not final proof | Blacklist | Blacklist card with source and confidence | P0 local list, P1 feeds |
| (g) | Detect payment modes and infrastructure passively | Payment Analysis | 'Payment' card with modes and gateway | P0 |
| (g) | 16 payment red flags (full list in Appendix A) | Payment Analysis + rules.yaml | Flag list with reasons | P0 (main ones), P1 (rest) |
| (h) | Payment risk table and percentage using configurable weights (fields in Appendix B) | Risk | Payment risk gauge and table | P0 |
| (i)(j) | Website risk profile and overall score: flags, applicable criteria, weighted score, percentage, level, reasons (all red flags in Appendix C) | Risk | Big risk badge plus 'Why this score?' panel | P0 |
| (k) | Website type and fraud type (21 categories, Appendix D) | Classification | Category chip with confidence | P0 |
| (l) | Officer can accept, reject, modify, select another category, mark Requires Further Examination or Benign/False Positive, add remarks, record supporting evidence, confirm each flag | Review | Action bar at the bottom of the case view | P0 |
| (m) | Related domains, shared IP, nameservers, certificates, payment infrastructure | Graph | Network graph page | P1 (differentiator) |
| (n) | Preserve URL, final URL, screenshot, time, title, text, payment details, QR image, HTML | Evidence | Evidence tab with hashes and lock icon | P0 |
| (o) | Draft Section 79(3)(b) notice in DOCX and PDF using the verified category | Reporting | 'Generate notice' button (enabled only after verification) | P0 |
| (p) | Periodic monitoring of IP, DNS, hosting, registrar, SSL, content, payment, blacklist, status. Alerts. Export CSV/XLSX | Monitoring | Monitoring page with change timeline and alerts | P1 |
| Output | Consolidated record with all 24 listed fields (Appendix E) | Reporting | Websites table and export button | P0 |
| Cond. | Local only, local LLM, explainable, human in the loop, evidence integrity, configurable, extensible | All | Settings page for rules, categories, sources | P0 |

> **Notice wording:** the legal text of the Section 79(3)(b) notice must follow the format approved by the Cyber Crime Wing or a legal advisor. Build the notice as a **template with placeholders** (URL, category, justification, evidence list, officer name, date). Do not invent legal wording yourself. Ask the organisers for a sample format if possible.

---

## 5. Risk scoring design

### 5.1 Formula

```text
Risk % = (sum of weights of flags that were TRIGGERED)
         / (sum of weights of flags that were APPLICABLE) x 100
Applicable = the flag could be checked. If a site is unreachable, content flags
are 'not applicable', so missing data does not lower or inflate the score.
Levels: 0-24 Low | 25-49 Medium | 50-74 High | 75-100 Critical (configurable)
```

Show these values separately on screen: **number of red flags, number of applicable criteria, weighted score, red-flag percentage, risk level, and the reason for every flag**. Also show **data completeness** (for example, 'Content not checked: site unreachable').

### 5.2 Example starting weights (the Cyber Crime Wing can change them)

| Group | Red flag | Weight |
| --- | --- | --- |
| Domain | Registered less than 30 days ago | 15 |
| Domain | Look-alike or typosquatting of a known brand | 15 |
| Domain | Blacklist or threat-intelligence match | 15 |
| Domain | Hosting shared with known bad infrastructure | 10 |
| Domain | Privacy-protected or missing registration data; suspicious SSL | 5 each |
| Content | Fake login or credential collection form | 15 |
| Content | Fake government, bank or institution identity | 15 |
| Content | Unrealistic returns or offers; requests sensitive information | 10 each |
| Content | Urgent payment demand | 8 |
| Payment | Personal account or UPI used for a business claim | 15 |
| Payment | Anonymous transfer; cryptocurrency only; gift card payment | 12 each |
| Payment | Payment domain differs from website; multiple unrelated UPI IDs | 10 each |
| Payment | Payment details only inside an image | 8 |
| Intelligence | Same payment ID in earlier complaints; linked to a blacklisted domain | 12 / 10 |

### 5.3 AI confidence

Confidence is high when the **rule engine and the LLM agree** on the website type, medium when they differ but evidence exists, and low when data is missing. Show confidence next to every AI suggestion. Show `'Recommendation only. Needs officer verification'` on every AI result.

**Action recommended** (output field) comes from the level: Low = Monitor, Medium = Verify, High = Notice, Critical = Block/Notice. The officer can override it, and no Block or Notice happens before human verification.

---

## 6. User interface design (simple and clear for everyone)

### 6.1 Design rules

- **One screen, one job.** Each page has one main action button.
- **Plain words.** Say `'Why is this risky?'` not `'Heuristic evaluation matrix'`. Short labels, no jargon, tooltips for technical terms.
- **Risk shown three ways:** colour, icon and text (for example, red + warning icon + `'Critical 91%'`). Never colour alone.
- **Always explain.** Next to every score, a `'Why?'` button opens the list of flags with reasons.
- **Big, clear buttons:** Accept, Reject, Modify, Needs more checking, Benign. Confirm before important actions.
- **Guided flow:** Upload -> Review -> Verify -> Notice. A step bar at the top shows where the officer is.
- **English and Tamil labels** for main menu and buttons (language toggle). Light theme, large fonts, good contrast.
- **Honest states:** show progress while scanning, clear failure messages (CAPTCHA, timeout, DNS failure), and friendly empty pages.
- **Demo button:** `'Load sample data'` on the dashboard so the demo never depends on typing.

### 6.2 Screens

| Screen | What the officer sees | Main action |
| --- | --- | --- |
| Login | Username, password, role-based access | Sign in |
| Dashboard | Today's complaints, websites found, how many Critical/High, pending reviews, time saved, recent alerts | Review top risks |
| Upload | Drag and drop XLSX/CSV, preview of rows, column mapping check, progress bar per stage | Start analysis |
| Websites list | Table with risk badge, type, status label, domain age, payment mode, review status. Filters and search. `'Review first'` sort | Open case |
| Case view (main page) | Left: screenshot and evidence. Middle: complaint text with highlighted indicators, domain and hosting card, payment card. Right: risk badge, flags with reasons, AI type with confidence | Accept / Reject / Modify |
| Network graph | Complaints, domains, IPs, UPI IDs and handles as connected nodes. Click a node to open details | Find linked cases |
| Notices | Draft list, preview, download DOCX/PDF. Locked until the case is verified | Generate notice |
| Monitoring | Watched domains, last check, change timeline, alerts | Add or pause monitor |
| Settings (admin) | Scoring weights, thresholds, categories, blacklist sources, notice templates, users | Save changes |
| Health check | Ollama running, browser sandbox ready, feeds updated, disk space | Fix issues |

### 6.3 Case view layout

| EVIDENCE (left) | DETAILS (middle) | DECISION (right) |
| --- | --- | --- |
| Screenshot<br>Final URL and time<br>SHA-256 hash with lock icon<br>Page text and forms | Complaint text with highlighted indicators<br>Domain and hosting card<br>Payment card and QR<br>Related domains | CRITICAL 91% (red badge with warning icon)<br>Fake investment website<br>AI confidence: High<br>'Why?' button shows the flags<br>Buttons: Accept, Reject, Modify, Benign |
| Top bar: Upload > Analysed > **Verify** > Notice | Bottom bar: remarks box, tick box to confirm each red flag | Generate notice button (locked until verified) |

---

## 7. Security plan

The data is sensitive (victim details, bank and UPI information) and the system visits dangerous websites. Security is part of the design, not an extra step. Mention this clearly in your presentation.

| Area | What to do | Why |
| --- | --- | --- |
| Local-only network | Bind the API to 127.0.0.1 (or the department LAN with HTTPS). Keep Ollama on localhost. Turn off all telemetry. Block outbound calls from the AI service | Complaint data never leaves the machine |
| Login and roles | Password hashing with Argon2 or bcrypt. Roles: Admin (authorised Cyber Crime Wing personnel who set scoring and rules), Officer (review, notice), Viewer (read only). Session timeout. Lock account after repeated failures | Only authorised people can verify or act |
| Audit log | Record every login, view, decision, export and setting change. Use a hash chain (each entry stores the hash of the previous one) so tampering is detectable | Accountability and court trust |
| Evidence integrity | SHA-256 for every screenshot, HTML and QR file. Store in a write-once evidence folder. Re-check hashes when opened. Mark as locked after verification. Keep a manifest file. Only Officer and Admin roles can open evidence (role-based access control) | Evidence can be proved unchanged |
| Sandboxed browser | Run Playwright inside a Docker container with a fresh profile for every scan. No saved cookies. Block file downloads. Block all form submissions and POST requests. Set page time limits. Drop the container after use | Safe handling of malicious sites and no accidental submission |
| SSRF protection | Before opening any URL, resolve it and refuse private or internal addresses (127.x, 10.x, 172.16-31.x, 192.168.x, 169.254.x). Allow only http and https | Stops a complaint from tricking the system into attacking the local network |
| Prompt-injection defence | Treat website text and complaint text as **untrusted data**. The LLM only returns JSON in a fixed schema. It has no tools and cannot browse, run code or change settings. Ignore any instruction found inside page text | Scam pages may contain text that tries to control the AI |
| File upload checks | Accept only .xlsx and .csv, size limit, scan column names, reject macros and unexpected types | Stops malicious uploads |
| CSV/Excel injection | When exporting, prefix cells that start with =, +, - or @ with a quote character | Stops formula attacks when officers open exports |
| Encryption at rest | Use full-disk encryption (BitLocker or LUKS) and an encrypted evidence folder or database. Keep secrets in a .env file, never in code | Protects data if the laptop is lost |
| Privacy in logs | Mask phone numbers, account numbers and emails in application logs. Show full values only to authorised roles | Reduces data exposure |
| Rate limits and validation | Validate every API input with schemas. Add rate limits on login and heavy endpoints | Prevents abuse and crashes |
| Dependencies | Pin library versions, keep a lockfile, install only from official sources, and prepare an offline install bundle | Reduces supply-chain risk |
| Backup and retention | Daily encrypted backup of database and evidence. Configurable retention period. Export and restore script | Data safety and compliance |
| Legal safety | Passive inspection only. Use only authorised intelligence sources. No payments, no credentials. State this in the UI footer and in the documentation | Required by the hackathon document |

---

## 8. Build phases with Antigravity prompts

Each phase has a goal, a `'done when'` test and a prompt. Copy the prompt into Antigravity. After the agent finishes, test the `'done when'` item yourself.

### Phase 0: Project skeleton and setup [P0]

**Goal:** Working empty project that starts with one command.  
**Done when:** run script starts backend, UI and shows `/health` OK, login page opens.

```text
Create the project skeleton from PLAN.md section 3.3. Add a FastAPI app with /health,
SQLAlchemy models for all tables in section 3.4, a YAML config loader for /config,
a React + Vite + Tailwind app with a login page and an empty dashboard, a README with
setup steps, docker-compose.yml, and run.bat / run.sh that start everything.
```

### Phase 1: Login, roles, audit log and sample data [P0]

**Goal:** Secure access and realistic test data.  
**Done when:** three roles work; every action appears in the audit log; sample files exist.

```text
Add login with Argon2 password hashing, roles (admin, officer, viewer) and session timeout.
Add a hash-chained audit log service. Generate data/sample/complaints.xlsx with 80 NCRP-style
complaints in English, Tamil and Tanglish (fake investment, loan app, job scam, fake bank login,
crypto-only), with realistic URLs, UPI IDs, Telegram handles and phone numbers (all fictional).
```

### Phase 2: Ingestion and extraction [P0]

**Goal:** Read the file and find every indicator.  
**Done when:** upload the sample file and see indicators highlighted; extraction accuracy is measured on a labelled set.

```text
Build the Ingestion agent (XLSX/CSV, column mapping, validation, optional watch folder for the
daily file) and the Extraction agent. Read the Crime Additional Information and the suspect
detail fields. Regex rules first (URL, domain name, social media profile URL, Instagram, Facebook,
Telegram,
WhatsApp link or number, email, phone, UPI ID, payment link, crypto wallet, other digital
identifiers), then Ollama (qwen2.5:7b-instruct) returning JSON validated by a schema for hard
cases and Tamil/Tanglish text. Store method and confidence. Add an Upload page with progress and
an Indicators tab with highlighted text. Add tests with a labelled set of 30 complaints.
```

### Phase 3: Correlation and local intelligence [P0]

**Goal:** Label each domain from the local database.  
**Done when:** each domain shows New, Previously Reported, Blacklisted, Under Monitoring, Previously Actioned or Whitelisted/Benign.

```text
Create intel_entries import from CSV with a list type per entry (reported, blacklisted,
whitelisted, monitored, actioned). Build the Correlation agent: exact match plus look-alike
detection (dnstwist, rapidfuzz), TLD variants, typo variants, repeated URLs, repeated social
handles, repeated payment IDs, and domains linked to known cybercrime infrastructure. Return one
of the six status labels. Show a status badge and a 'Similar domains' box. Add a test per status.
```

### Phase 4: Safe website inspection and evidence [P0]

**Goal:** Open sites safely and preserve evidence.  
**Done when:** mock sites are scanned; screenshot, hash, final URL, timestamp, status and failure reasons are saved.

```text
Build the Web Inspection agent with Playwright in a Docker container using a fresh profile per
scan. Block downloads, block form submission and POST requests, add SSRF checks and time limits.
Record: URL, final URL, redirects, date and time, HTTP or HTTPS, status code, page title, visible
text, HTML, screenshot with SHA-256, and page elements (registration form, login page, payment
page, contact information, suspicious claims). Classify failures: page unavailable, login
required, private profile, account suspended, access denied, CAPTCHA or bot protection,
geo-blocked, timeout, domain expired, DNS resolution failure. Build the evidence vault with a
manifest and hash re-check. Create 4 local mock scam sites in data/mock_sites for the demo.
```

### Phase 5: Domain intelligence and blacklist [P0]

**Goal:** Know who owns and hosts each domain.  
**Done when:** domain card shows all domain details; blacklist card shows source, date, reason and status.

```text
Build the Domain Intelligence agent: registrar, registration details, creation and expiry dates,
domain status, abuse and legal contact email where available, DNS records, nameservers, MX,
resolved IP, offline GeoLite2 ASN, hosting organisation, CDN or proxy information, SSL issuer
and validity. Store a snapshot on every lookup to build local history. Use historical DNS/IP
sources only if authorised. Build the Blacklist agent that reads config/sources.yaml and returns
Confirmed Blacklisted, Reported, Suspected, Not Found or Unknown with source, date and time,
reason or category, source reliability, previous internal complaints, previous blocking or
takedown action, and related blacklisted domains. A match is an indicator, not proof of fraud.
```

### Phase 6: Payment analysis and risk scoring [P0]

**Goal:** Find payment methods and score the risk.  
**Done when:** payment card, flags with reasons, risk percentage and level appear for every scanned site.

```text
Build the Payment Analysis agent: detect UPI, UPI QR, bank transfer, IMPS/NEFT/RTGS, debit or
credit card, net banking, payment gateway, wallets, cryptocurrency, gift cards or vouchers,
payment links, QR payments, international methods and other mechanisms, from public page
content only. Use OCR and QR decoding for details inside images. Check UPI handle and IFSC
against the claimed business. Implement all 16 payment red flags (Appendix A) and the Payment
Risk table (Appendix B). Build the Risk agent using config/rules.yaml with every red flag in
Appendix C, the formula in section 5, applicable criteria, levels and a reason for each flag.
```

### Phase 7: Classification and human review [P0]

**Goal:** AI suggests, officer decides.  
**Done when:** officer can use every review action; all decisions are logged; AI result is labelled as a recommendation.

```text
Build the Classification agent (rules + LLM JSON output) for the 21 categories in Appendix D,
using the 12 input factors listed there, and return a confidence score. Build the Websites
list and the Case view as in section 6. Add review actions: accept, reject, modify, select
another category, Requires Further Examination, Benign/False Positive, remarks, attach
supporting evidence, and confirm individual red flags. Show 'Recommendation only' on all AI
results. Disable notice generation until a review is saved.
```

### Phase 8: Notices and exports [P0]

**Goal:** Produce the report and the draft notice.  
**Done when:** DOCX and PDF notice generated from verified data; CSV/XLSX export has all 24 required fields.

```text
Build the Reporting agent: Jinja2 notice templates with placeholders for Section 79(3)(b).
Select the justification template automatically from the officer-approved category for the URL
or handle, and include the verified classification and the evidence list. Export DOCX
(python-docx) and PDF. Build the consolidated record export with all 24 fields of Appendix E.
Add CSV injection protection and a case ZIP export (evidence + manifest + notice).
```

### Phase 9: Infrastructure graph and monitoring [P1]

**Goal:** Link cases and watch domains.  
**Done when:** graph shows linked domains, IPs and UPI IDs; monitoring detects a change on a mock site and raises an alert.

```text
Build the graph service (networkx) linking complaints, domains, IPs, shared nameservers, SSL
certificates, shared registration patterns where lawfully available, payment infrastructure,
related domains found through redirects or page references, historical IP/domain relationships
and infrastructure clusters. Build the Network graph page with Cytoscape.js. Build the
Monitoring agent with APScheduler comparing snapshots (IP, DNS, hosting, registrar, SSL,
content hash, payment gateway, payment IDs, newly found related domains, blacklist status,
availability) and creating alerts. Add the Monitoring page and CSV/XLSX export.
```

### Phase 10: Dashboard, settings, polish [P0]

**Goal:** Make it easy to use and easy to demo.  
**Done when:** a new user can complete the full flow without help; admin can change weights and see new scores.

```text
Build the Dashboard (counts, risk distribution chart, review-first queue, time saved) and the
Settings page (weights, thresholds, categories, sources, users). Add the Health check page,
English/Tamil labels, tooltips, loading and error states, and a 'Load sample data' button.
```

### Phase 11: Security hardening and tests [P0]

**Goal:** Close the gaps before the demo.  
**Done when:** all items of PLAN.md section 7 are implemented; tests pass; the full flow runs on a clean machine.

```text
Review the project against PLAN.md section 7. Implement missing items: input validation, rate
limits, upload checks, log masking, hash re-verification, backup script, localhost binding.
Write end-to-end tests for the whole pipeline using the sample file and mock sites. Update README.
```

---

## 9. Testing and demo plan

### 9.1 What to measure (put these numbers in your presentation)

- **Extraction accuracy** on 30 to 50 labelled complaints, split by English, Tamil and Tanglish.
- **Time per complaint:** manual (estimate by timing yourself doing 3 complaints) versus RESILEX. Show the difference.
- **Correct status labels** for all six domain statuses using the sample intelligence file.
- **Failure handling:** show at least three failure types being recorded correctly.
- **Evidence check:** change one byte of a screenshot and show the hash check failing.

### 9.2 Five-minute demo script

| Minute | Show | Message |
| --- | --- | --- |
| 0:00 | Problem in one slide: manual work, thousands of complaints | Why this matters |
| 0:45 | Upload sample file. Watch stages run | Fully local, automatic |
| 1:45 | Open a Critical case: screenshot, flags, payment card, `'Why?'` | Explainable |
| 2:45 | Tamil/Tanglish complaint extracted correctly | Real-world language support |
| 3:15 | Network graph: one UPI ID linking five sites | Finds the gang, not just one site |
| 3:45 | Officer accepts, notice DOCX/PDF generated, audit log entry | Human in the loop |
| 4:30 | Settings: change a weight, score changes. Monitoring alert | Configurable, continuous |

> **Safety for the demo:** use your own local mock scam sites and cached results. Real scam websites may go offline during the demo and can also be unsafe. Also record a backup video of the full flow.

---

## 10. Recommended extra features (to stand out)

| # | Feature | Why it helps | Effort | Priority |
| --- | --- | --- | --- | --- |
| 1 | Local mock scam sites and cached demo data | Safe, repeatable, no surprises on stage | Low | P0 |
| 2 | Tamil/Tanglish test set with an accuracy page | Proves a real strength with numbers | Low | P0 |
| 3 | UPI handle and IFSC intelligence (bank behind the ID, mismatch with claimed business) | Cheap and strong payment red flag | Low | P1 |
| 4 | Fraud network graph (shared UPI, IP, nameserver, certificate) | Moves from single sites to gangs | Medium | P1 |
| 5 | OCR and QR decoding of payment details in images | Covers red flag 16 and QR red flag 13 | Medium | P1 |
| 6 | 'Review first' priority queue (risk, repeat count, amount lost if present) | Saves officer time on busy days | Low | P1 |
| 7 | Case ZIP export (evidence, manifest with hashes, notice) | Ready to hand over | Low | P1 |
| 8 | Officer feedback learning: save corrections, reuse as examples, show AI vs officer agreement | Shows the system improves | Medium | P2 |
| 9 | Scam-kit clustering (same page structure or text across sites) | Detects campaigns | Medium | P2 |
| 10 | Visual clone check (perceptual hash against official brand screenshots) | Strong impersonation proof | Medium | P2 |
| 11 | Daily digest PDF and 'time saved' counter | Clear business value | Low | P2 |
| 12 | Health check page and one-command Docker start | Easy deployment, fewer demo failures | Low | P1 |

Do not start P2 items until all P0 items work end to end. A smaller system that works perfectly scores better than a large system that fails in the demo.

---

## 11. Risks and fallback plan

| Risk | What to do |
| --- | --- |
| LLM is too slow on the laptop | Use the 3B model, process in a background queue, cache results, and rely on regex for easy cases |
| Tamil extraction is weak | Keep regex first, add Tamil examples in the prompt, test two models, show honest accuracy numbers |
| Live websites are down or blocked during the demo | Use mock sites and saved scan results; keep a backup video |
| Time is short | Finish P0 only. Cut graph visuals, scheduled monitoring or OCR first, never the core flow or the human review |
| Unsafe website behaviour | Container sandbox, no downloads, no form submission, fresh profile, destroy container after scan |
| Agent writes messy or wrong code | One phase at a time, tests after each phase, commit often, review the UI yourself |
| Blacklist feed access or terms problems | Use the local intelligence CSV as the main source; add feeds only if their terms allow it |

---

## 12. Final checklist before submission

| Check | Done |
| --- | --- |
| Full flow works on a clean machine: upload, analyse, review, notice, export | [ ] |
| All P0 items in Section 4 are working | [ ] |
| Every score has a visible reason; every AI result says `'recommendation only'` | [ ] |
| Notice cannot be generated before officer verification | [ ] |
| No payments or form submissions possible during scans (tested on a mock login page) | [ ] |
| Evidence hashes verified; audit log shows all actions | [ ] |
| Weights, categories and sources can be changed from Settings | [ ] |
| Sample data, mock sites and backup demo video ready | [ ] |
| README with install steps, one-command start, and architecture diagram | [ ] |
| Notice format confirmed with the organisers or a legal advisor | [ ] |
| All 16 payment red flags, 21 website types and 24 output fields are working (Appendices A, D, E) | [ ] |
| Presentation includes: problem, architecture, differentiators, security, numbers, demo | [ ] |

---

## 13. Requirement compliance audit (master check)

Every item of the hackathon requirement document was checked against this plan. `'Covered'` means the plan includes it and tells you where. It becomes `'Satisfied'` only after you build and test it (use Section 9 and Section 12).

| Item | Requirement in the hackathon document | Plan status | Where in this plan |
| --- | --- | --- | --- |
| (a) | Ingest daily XLSX/CSV; analyse Crime Additional Information and suspect fields | Covered | Section 3.2 agent 1; Phase 2; Upload screen |
| (b) | Extract websites, URLs, domains, social profiles, Instagram, Facebook, Telegram, WhatsApp, email, phone, payment identifiers or links, other identifiers using patterns, NLP and local LLM | Covered | Phase 2; Section 2.4 |
| (c) | Correlate with local database; six status labels; look-alike, TLD and typo variants; repeated indicators; related infrastructure | Covered | Phase 3; Section 3.2 agent 3 |
| (d) | Controlled website access; screenshot; URLs; time; HTTP/HTTPS status; redirects; SHA-256; local storage; text; page elements; 10 failure types; no transactions | Covered | Phase 4; Section 7 (sandbox) |
| (e) | Domain intelligence: registrar, dates, status, abuse and legal email, DNS, NS, MX, IP, hosting, ASN, CDN, SSL, history | Covered | Phase 5; Section 3.4 domain_info |
| (f) | Blacklist check with source, date, reason, reliability, internal history, takedown, related domains; five statuses; indicator not proof | Covered | Phase 5; Appendix C |
| (g) | Payment modes (14 types) and 16 payment red flags, passive only | Covered | Phase 6; Appendix A |
| (h) | Payment risk table with 11 outputs; configurable weighted percentage | Covered | Appendix B; Section 5 |
| (i) | Website risk profile: domain, content, payment, intelligence red flags | Covered | Appendix C; Section 5 |
| (j) | Overall score: flag count, applicable criteria, weighted score, percentage, level, reasons; configurable | Covered | Section 5.1; Section 3.5 |
| (k) | 21 website/fraud types using 12 input factors | Covered | Appendix D; Phase 7 |
| (l) | Human verification: accept, reject, modify, select another category, further examination, benign, remarks, evidence, confirm flags | Covered | Phase 7; Section 6 |
| (m) | Infrastructure correlation: related domains, clusters, shared NS and SSL, registrant patterns, payment infrastructure, redirect links | Covered | Phase 9; Section 10 item 4 |
| (n) | Evidence: URL, final URL, screenshot, time, title, text, payment details, QR, HTML, source reference | Covered | Phase 4 and 8; Section 3.4 evidence |
| (o) | Draft Section 79(3)(b) notice in DOCX and PDF, template chosen by approved category, uses human-verified data | Covered | Phase 8; legal note in Section 4 |
| (p) | Periodic monitoring of 11 change types, alerts, CSV/XLSX export | Covered | Phase 9 and 8 |
| Output | Consolidated record with 24 fields | Covered | Appendix E; Phase 8 |
| Cond. 1-2 | Fully local; local AI/LLM for analysis and classification | Covered | Section 2; Section 2.4; Section 7 |
| Cond. 3-4 | Explainability, evidence preservation, human in the loop; authorised and configurable blacklist sources | Covered | Section 5, 6; config/sources.yaml |
| Cond. 5-6 | Passive, automated analysis; no real credentials, payments or personal data submitted | Covered | Phase 4, 6; Section 7 |
| Cond. 7-8 | AI output is decision support; human verification mandatory before action | Covered | Section 5.3; Phase 7 and 8 |
| Cond. 9 | Evidence stored locally with integrity protection and access control | Covered | Section 7 (evidence, roles, encryption) |
| Cond. 10-11 | Scoring configurable by authorised personnel; new categories, rules, sources and indicators without major changes | Covered | Section 3.5; Settings screen; Admin role |

### 13.1 Gaps found in the first version and fixed in this version

- **Failure types:** added private profile, account suspended and access denied (all 10 now listed in Phase 4).
- **Domain intelligence:** added domain status, abuse and legal contact email, CDN or proxy information, registration details.
- **Website access:** added HTTP/HTTPS identification and the page elements (registration, login, payment, contact, claims).
- **Payment:** the 16 red flags and the Payment Risk table are now written in full (Appendix A and B). International and other payment methods added.
- **Red flags:** complete catalogue of domain, content, payment and intelligence flags added (Appendix C).
- **Classification:** all 21 website types and the 12 input factors added (Appendix D).
- **Human review:** added `'select another category'` and `'record supporting evidence'`.
- **Correlation and monitoring:** added domains linked to cybercrime infrastructure, shared registration patterns, redirect-based related domains, newly found related domains.
- **Output:** all 24 fields of the Expected Outputs table are listed with their source (Appendix E).
- Added the seven key points page, the Admin role for authorised personnel, and the rule that Block or Notice never happens before human verification.

### 13.2 Items that depend on you or on the organisers (checked 21 December 2026)

| Item | Who checks | What was found | Where to update |
| --- | --- | --- | --- |
| Section 79(3)(b) notice format | Organisers / Cyber Crime Wing / legal advisor | Notices are issued through the MHA I4C Sahyog portal by authorised agencies, with the legal basis selected in a form. A government press release says 79(3)(b) notices containing directions similar to Section 69A orders should be carefully avoided. The exact format is not public in the sources checked. | Notice templates in `/config` (Phase 8). Replace the placeholder wording with the approved format. |
| Blacklist feed: URLhaus (abuse.ch) | Checked | Free, but an Auth-Key from `auth.abuse.ch` is mandatory (since 30 June 2025). Free use is for non-commercial or non-profit fair use. | `config/sources.yaml` (add the key in `.env`) |
| Blacklist feed: OpenPhish | Checked | Free community feed is non-commercial only. Its site says law enforcement agencies may be eligible for the Premium Gov Feed at no cost. | `config/sources.yaml`. Ask organisers whether the department can request the Gov Feed. |
| Blacklist feed: PhishTank | Checked | New user registration has been closed since 2020 (still closed as of June 2026), so a new API key may not be possible. Do not depend on it. | Remove from the plan; keep it as optional only if you already have an account. |
| Google Safe Browsing | Not checked here | Terms were not verified. It also sends URLs to Google, which conflicts with the local-first design. | Keep off by default in `sources.yaml`. |
| Historical DNS/IP data | You and organisers | Use only authorised sources. Your own stored snapshots build history from the first scan. | Phase 5 (`domain_info` snapshots) |
| LLM speed on your laptop | You (cannot be tested remotely) | Run the speed test below on your laptop. Rule of thumb: about 10 tokens per second or more feels smooth; below 5 is slow, so use the 3B model. | Model name in config (Section 2.4) |

```bash
# LLM speed test (run in a terminal on your laptop)
ollama pull qwen2.5:7b-instruct
ollama run qwen2.5:7b-instruct --verbose "Extract the URL and UPI ID: I paid 5000 to raj123@ybl on fastprofit-india.com"
# Read the 'eval rate' line (tokens per second). If too slow, repeat with qwen2.5:3b-instruct
```

Use only authorised blacklist sources and keep every source's terms in your documentation. Terms can change, so re-check before the final submission.

---

## Appendix A. The 16 payment red flags

Weights are starting values and can be changed in `config/rules.yaml` by authorised personnel.

| # | Red flag (from the document) | Rule ID | Simple detection idea | Weight |
| --- | --- | --- | --- | --- |
| 1 | Anonymous fund transfer mechanisms | PAY_ANON | Wallet-only or crypto transfer, no named beneficiary | 12 |
| 2 | Payment instructions to personal or individual bank accounts | PAY_PERSONAL_ACC | Account holder looks like a person, not a company | 15 |
| 3 | Payment to unrelated third-party accounts | PAY_THIRD_PARTY | Beneficiary name does not match the claimed business | 12 |
| 4 | UPI IDs inconsistent with the claimed business or entity | PAY_UPI_MISMATCH | UPI name or handle does not fit the brand | 12 |
| 5 | Multiple unrelated UPI IDs or accounts | PAY_MULTI_ID | Two or more different payee IDs on the site | 10 |
| 6 | Payment links redirecting to unknown or suspicious domains | PAY_LINK_SUSP | Link domain is new, unknown or blacklisted | 12 |
| 7 | Suspicious or unidentified payment gateways | PAY_GW_UNKNOWN | Gateway not in the recognised gateway list | 10 |
| 8 | Illegal or unauthorised payment gateway integration | PAY_GW_ILLEGAL | Gateway in a blocked list; if unsure mark Requires Verification | 15 |
| 9 | Payment gateway and domain mismatch | PAY_GW_MISMATCH | Gateway brand differs from the payee domain | 10 |
| 10 | Payment pages hosted on a different suspicious domain | PAY_PAGE_OFFDOMAIN | Payment form host differs from the site domain | 12 |
| 11 | Cryptocurrency-only or difficult-to-trace payment requests | PAY_CRYPTO_ONLY | Only crypto options shown | 12 |
| 12 | Requests for payment through gift cards or vouchers | PAY_GIFTCARD | Gift card or voucher keywords and forms | 12 |
| 13 | QR codes with unidentified beneficiary information | PAY_QR_NOBENEF | QR decoded but no payee name | 10 |
| 14 | Payment methods inconsistent with the claimed business | PAY_METHOD_ODD | For example, a shop that accepts only personal transfers | 8 |
| 15 | Repeated changes in payment identifiers | PAY_ID_CHANGES | Monitoring snapshots show different IDs | 10 |
| 16 | Payment details inside images or text, not a recognised payment interface | PAY_IMAGE_ONLY | OCR finds payment details only in an image | 8 |

---

## Appendix B. Payment Risk table (one per website)

| Parameter | Output | Stored in |
| --- | --- | --- |
| Payment Mode | UPI / Card / Bank Transfer / Gateway / Crypto / Other | `payment_findings.mode` |
| Payment Gateway | Identified / Not Identified | `payment_findings.gateway` |
| Gateway Domain | Domain name, where available | `payment_findings.gateway_domain` |
| Beneficiary Information | Visible / Not Visible | `payment_findings.beneficiary_visible` |
| Anonymous Payment Indicator | Yes / No | `payment_findings.anonymous` |
| Suspicious Payment Indicator | Yes / No | derived from payment flags |
| Illegal/Unauthorised Gateway Indicator | Yes / No / Requires Verification | `payment_findings.illegal_gateway` |
| Number of Payment Red Flags | Numeric | count of payment `red_flags` |
| Payment Risk Percentage | 0 to 100 percent, weighted and configurable | `assessments.payment_risk_percent` |
| AI Explanation | Reason for each flag | `red_flags.reason` |
| Human Verification | Pending / Confirmed / Rejected | `reviews.decision` |

---

## Appendix C. Website red-flag catalogue

| Group | Red flag | Rule ID | Detected by |
| --- | --- | --- | --- |
| Domain | Domain recently registered | DOM_NEW | Domain intelligence |
| Domain | Registration information unavailable or privacy protected | DOM_NO_WHOIS | Domain intelligence |
| Domain | Suspicious or frequently changing infrastructure | DOM_INFRA_CHANGE | Monitoring snapshots |
| Domain | Hosting or IP linked to known malicious infrastructure | DOM_BAD_HOSTING | Blacklist and intelligence |
| Domain | Multiple suspicious domains on common infrastructure | DOM_CLUSTER | Graph |
| Domain | Look-alike or typosquatting characteristics | DOM_LOOKALIKE | Correlation |
| Domain | Blacklist or threat-intelligence match | DOM_BLACKLIST | Blacklist agent |
| Domain | Suspicious SSL or certificate characteristics | DOM_SSL_SUSP | Domain intelligence |
| Domain | Frequent DNS or IP changes | DOM_DNS_CHURN | Monitoring snapshots |
| Content | False or misleading claims | CNT_FALSE_CLAIMS | LLM and rules |
| Content | Fake government, financial or institutional identity | CNT_FAKE_IDENTITY | LLM and brand list |
| Content | Unrealistic offers or returns | CNT_UNREAL_RETURNS | LLM and keywords |
| Content | Urgent payment demands | CNT_URGENT_PAY | Keywords and LLM |
| Content | Requests for sensitive information | CNT_SENSITIVE_REQ | Form analysis |
| Content | Fake customer-support or contact information | CNT_FAKE_CONTACT | Rules and LLM |
| Content | Fake login or credential collection page | CNT_FAKE_LOGIN | Form analysis |
| Content | Inconsistent branding or domain identity | CNT_BRAND_MISMATCH | Brand list and LLM |
| Content | Suspicious redirects | CNT_SUSP_REDIRECT | Web inspection |
| Content | Newly created website with high-risk content | CNT_NEW_HIGHRISK | Domain age and content |
| Content | Content matching previously reported fraudulent websites | CNT_MATCH_KNOWN | Text and structure similarity |
| Payment | All 16 payment red flags | PAY_* | See Appendix A |
| Intelligence | Previous NCRP complaints | INT_PREV_NCRP | Correlation |
| Intelligence | Previous internal reports | INT_PREV_REPORT | Correlation |
| Intelligence | Previous blocking or takedown action | INT_PREV_ACTION | Correlation |
| Intelligence | Association with blacklisted domains | INT_ASSOC_BLACKLIST | Graph and blacklist |
| Intelligence | Association with known malicious infrastructure | INT_ASSOC_MALINFRA | Graph and blacklist |
| Intelligence | Similarity to known fraudulent websites | INT_SIMILAR_KNOWN | Correlation |
| Intelligence | Repeated use of the same payment identifiers | INT_REPEAT_PAYID | Correlation |

---

## Appendix D. Website and fraud types, and classification inputs

### D.1 The 21 types (`config/categories.yaml`)

| # | Type | # | Type |
| --- | --- | --- | --- |
| 1 | Phishing website | 12 | Fake social-media/login page |
| 2 | Fake website | 13 | Malware/malicious download website |
| 3 | Impersonation website | 14 | Scam/fraud landing page |
| 4 | Fake government website | 15 | Gambling/betting-related website |
| 5 | Fake banking/financial website | 16 | Illegal content website |
| 6 | Fake investment/trading website | 17 | Fraudulent payment website |
| 7 | Fake loan website | 18 | Cryptocurrency/virtual-asset scam website |
| 8 | Fake job/recruitment website | 19 | Other cyber-fraud website |
| 9 | Fake e-commerce/shopping website | 20 | Suspicious website - category undetermined |
| 10 | Fake customer-care/support website | 21 | Benign/legitimate website |
| 11 | Fake service-provider website | | |

### D.2 The 12 inputs the classifier uses

| # | Input | # | Input |
| --- | --- | --- | --- |
| 1 | NCRP complaint narrative | 7 | Payment mechanisms |
| 2 | URL and domain characteristics | 8 | Domain age and intelligence |
| 3 | Website content | 9 | Infrastructure correlation |
| 4 | Keywords and NLP analysis | 10 | Blacklist and threat-intelligence results |
| 5 | Page structure | 11 | Similarity with previously classified websites |
| 6 | Forms and input fields | 12 | Historical internal intelligence |

New types can be added in `config/categories.yaml` without changing code. The AI result is a recommendation. The officer confirms the final type.

---

## Appendix E. The 24 output fields of the consolidated record

| # | Field | Allowed values or description | Source |
| --- | --- | --- | --- |
| 1 | Complaint ID | Source NCRP complaint | complaints |
| 2 | URL | Extracted URL | indicators |
| 3 | Final URL | URL after redirection | scans |
| 4 | Domain | Domain name | domains |
| 5 | Website Type | AI-recommended type | assessments |
| 6 | Fraud Type | AI-recommended fraud type | assessments |
| 7 | Blacklist Status | Yes / No / Unknown (detailed status shown next to it) | intel_entries |
| 8 | Blacklist Source | Source, if available | intel_entries |
| 9 | Domain Age | Available registration information | domain_info |
| 10 | Hosting/IP | Infrastructure information | domain_info |
| 11 | Payment Mode | Identified payment methods | payment_findings |
| 12 | Payment Gateway | Identified gateway | payment_findings |
| 13 | Anonymous Transfer | Yes / No | payment_findings |
| 14 | Suspicious Payment Indicator | Yes / No | payment flags |
| 15 | Payment Red Flags | Number and list | red_flags |
| 16 | Website Red Flags | Number and list | red_flags |
| 17 | Red-Flag Percentage | Calculated percentage | assessments |
| 18 | Risk Level | Low / Medium / High / Critical | assessments |
| 19 | AI Confidence | Confidence score | assessments |
| 20 | Evidence Available | Yes / No | evidence |
| 21 | Human Verification | Pending / Confirmed / Rejected | reviews |
| 22 | Reviewer Remarks | Manual remarks | reviews |
| 23 | Action Recommended | Monitor / Verify / Block / Notice / Other | assessments |
| 24 | Date/Time | Evidence capture timestamp | scans |

**Blacklist Status mapping:** Yes if the detailed status is Confirmed Blacklisted, Reported or Suspected; No if Not Found; Unknown if sources could not be checked.
