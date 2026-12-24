# RESILEX Indicator Extraction Accuracy Report

**Evaluation Date:** 2026-12-22  
**Local LLM:** Ollama `qwen2.5:7b-instruct` (`7.6B` parameters, `Q4_K_M`, 4.68 GB GGUF, `http://127.0.0.1:11434`, `temperature=0.0`, `format="json"`)  
**Runtime / Hardware Context:** Windows, Python `3.13.11`, AMD Ryzen 5 7535HS (6 cores / 12 threads), NVIDIA GeForce RTX 3050 6GB Laptop GPU, 15.3 GB RAM  
**Benchmark Scripts:** `backend/scripts/eval_hard_set.py` (4-mode development benchmark) & `scripts/eval_blind.py` (held-out blind evaluation)

---

## 1. Dataset Distinction: Synthetic Sample, Development Hard Set, and Held-Out Blind Set

It is critical to separate the three evaluation datasets/protocols in this repository:

1. **Phase 2 Synthetic Sample (`data/sample/complaints.xlsx` & `data/sample/labels.json`, 80 rows):**  
   Generated programmatically by `backend/scripts/generate_sample_complaints.py` with clean templates (5 structured indicators per complaint = 400 total; `English`: 28, `Tamil`: 26, `Tanglish`: 26) and populated `Suspect Website/URL`, `Suspect Payment ID`, `Suspect Social/Handle`, and `Suspect Phone` columns. Deterministic regex extraction achieves **100.00% Precision and 100.00% Recall** on this set because every row follows uniform synthetic formatting.

2. **DEVELOPMENT Set — Hard Test Cases (`data/sample/hard_cases.xlsx` & `data/sample/hard_labels.json`, 40 rows):**  
   > **IMPORTANT — DEVELOPMENT SET ONLY:** `hard_cases.xlsx` and `hard_labels.json` were originally authored independently in `backend/scripts/generate_hard_cases.py` with zero extractor dependencies (`English`: 14, `Tamil`: 13, `Tanglish`: 13; 143 total indicators across all 13 types). Because general regex, normalization, and merge rules were subsequently hardened after inspecting errors from the initial baseline run, this dataset is now classified as a **DEVELOPMENT set** (not a blind test). Both the **pre-fix honest baseline** and the **post-hardening** scores are preserved below.

   Key characteristics of the 40-row development set:
   - **Sparse suspect columns:** 35 of 40 rows leave all 4 suspect columns empty, forcing extraction directly from unstructured narrative text.
   - **5 zero-indicator decoy rows** (`NCRP-2026-HARD-0008`, `0009`, `0020`, `0021`, `0033`) containing dates, times, rupee amounts, bank names, PIN codes, and reference/UTR/order IDs to measure false-positive resistance.
   - **Real-world messiness:** typos (`frod`, `mony`, `acount`, `teligram`, `watsapp`), very short 5–8 word reports, 100+ word rambling narratives with Aadhaar/PIN/Order/UTR decoys, WhatsApp forwarded chat logs, mixed English + Tamil + Tanglish within single sentences, Tamil suffixes attached directly to URLs/handles/UPI IDs, `@`-less labeled handles (`Instagram page ...`, `டெலிகிராம் ஐடி ...`), scheme-less and space-padded URLs (`https : // ...`, `host.example/path`), and spoken-word English phone numbers (`nine zero zero ...`).

3. **Held-Out Blind Evaluation Set (`data/blind/`, single-shot external evaluation):**  
   Reserved for unseen complaints placed locally at `data/blind/blind_cases.xlsx` and `data/blind/blind_labels.json` (not committed to git; tracked via `data/blind/.gitkeep`) and evaluated **once** via `scripts/eval_blind.py`. See Section 6 for the blind evaluation protocol.

---

## 2. Pre-Fix Honest Baseline vs. Post-Hardening Results (Development Set, 40 Complaints)

### Pre-Fix Honest Baseline (Before Inspecting Development-Set Errors)

| Mode (`use_llm`) | Overall FP | Overall FN | Precision | Recall | F1 |
|---|---:|---:|---:|---:|---:|
| `regex_only` (`"never"`) | 4 | 26 | 0.9669 | 0.8182 | 0.8864 |
| `llm_only` (`"only"`) | 16 | 57 | 0.8431 | 0.6014 | 0.7020 |
| `regex_plus_llm` (`"always"`) | 17 | 17 | 0.8811 | 0.8811 | 0.8811 |

### Post-Hardening Benchmark Results (`eval_hard_set.py` on 40 Development Complaints)

After adding general regex/normalization fixes plus Phase 2 merge-rule hardening (`config/rules.yaml` `extraction:` config, `auto` selective fallback, regex-wins span/structured merge rules, truncated URL removal, and bare social host filtering), all 4 modes were benchmarked live against `qwen2.5:7b-instruct`:

| Mode (`use_llm`) | Ollama Model | Complaints Using LLM | LLM Calls | Total Time | Avg / Complaint | TP | FP | FN | Precision | Recall | F1 |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `regex_only` (`"never"`) | `qwen2.5:7b-instruct` (unused) | 0 / 40 | 0 | 0.46s | 0.011s | 143 | 0 | 0 | **1.0000** | **1.0000** | **1.0000** |
| `auto` (`"auto"`) | `qwen2.5:7b-instruct` | **16 / 40** | **17\*** | **89.75s** | **2.244s** | 143 | **0** | **0** | **1.0000** | **1.0000** | **1.0000** |
| `llm_only` (`"only"`) | `qwen2.5:7b-instruct` | 40 / 40 | 41\* | 228.69s | 5.717s | 99 | 6 | 44 | **0.9429** | **0.6923** | **0.7984** |
| `regex_plus_llm` (`"always"`) | `qwen2.5:7b-instruct` | 40 / 40 | 41\* | 228.61s | 5.715s | 143 | **0** | **0** | **1.0000** | **1.0000** | **1.0000** |

*\*`17` calls across `16` triggered complaints in `auto`, and `41` calls across `40` complaints in `llm_only`/`regex_plus_llm`: 1 complaint triggered 1 schema-validation retry (`ValidationError` when `qwen2.5:7b-instruct` emitted `'ifsc'` instead of `'other_id'`), which cleanly fell back to deterministic regex results in `auto` and `regex_plus_llm`.*

### Per-Language Breakdown (Post-Hardening)

#### Mode 1: `regex_only` (`use_llm='never'`, 0/40 complaints used LLM, 0 calls, 0.011s/complaint)

| Language | TP | FP | FN | Precision | Recall | F1 |
|---|---:|---:|---:|---:|---:|---:|
| English | 50 | 0 | 0 | 1.0000 | 1.0000 | 1.0000 |
| Tamil | 43 | 0 | 0 | 1.0000 | 1.0000 | 1.0000 |
| Tanglish | 50 | 0 | 0 | 1.0000 | 1.0000 | 1.0000 |
| **Overall** | **143** | **0** | **0** | **1.0000** | **1.0000** | **1.0000** |

#### Mode 2: `auto` (`use_llm='auto'`, 16/40 complaints used LLM, 17 calls, 2.244s/complaint)

| Language | TP | FP | FN | Precision | Recall | F1 |
|---|---:|---:|---:|---:|---:|---:|
| English | 50 | 0 | 0 | 1.0000 | 1.0000 | 1.0000 |
| Tamil | 43 | 0 | 0 | 1.0000 | 1.0000 | 1.0000 |
| Tanglish | 50 | 0 | 0 | 1.0000 | 1.0000 | 1.0000 |
| **Overall** | **143** | **0** | **0** | **1.0000** | **1.0000** | **1.0000** |

#### Mode 3: `llm_only` (`use_llm='only'`, 40/40 complaints used LLM, 41 calls, 5.717s/complaint)

| Language | TP | FP | FN | Precision | Recall | F1 |
|---|---:|---:|---:|---:|---:|---:|
| English | 33 | 1 | 17 | 0.9706 | 0.6600 | 0.7857 |
| Tamil | 30 | 2 | 13 | 0.9375 | 0.6977 | 0.8000 |
| Tanglish | 36 | 3 | 14 | 0.9231 | 0.7200 | 0.8090 |
| **Overall** | **99** | **6** | **44** | **0.9429** | **0.6923** | **0.7984** |

#### Mode 4: `regex_plus_llm` (`use_llm='always'`, 40/40 complaints used LLM, 41 calls, 5.715s/complaint)

| Language | TP | FP | FN | Precision | Recall | F1 |
|---|---:|---:|---:|---:|---:|---:|
| English | 50 | 0 | 0 | 1.0000 | 1.0000 | 1.0000 |
| Tamil | 43 | 0 | 0 | 1.0000 | 1.0000 | 1.0000 |
| Tanglish | 50 | 0 | 0 | 1.0000 | 1.0000 | 1.0000 |
| **Overall** | **143** | **0** | **0** | **1.0000** | **1.0000** | **1.0000** |

---

## 3. Cross-Mode Comparison

### Post-Hardening True-Positive Differences

- **Found by `regex_only`, MISSED by `llm_only`:** **44** indicators  
  Breakdown across categories (`9 + 6 + 12 + 12 + 5 = 44`):
  - **Spoken-word & formatted phones (9):** `[NCRP-2026-HARD-0003] +919000000202`, `[0004] +919000000203`, `[0007] +919000000206`, `[0010] +919000000207`, `[0017] +919000000211`, `[0024] +919000000215`, `[0026] +919000000217`, `[0030] +919000000220`, `[0036] +919000000225`
  - **WhatsApp-labeled phones & links (6):** `[0006] +919000000205`, `[0018] wa.me/919000000212`, `[0025] +919000000216`, `[0031] +919000000221`, `[0035] wa.me/919000000223`, `[0038] wa.me/919000000226`
  - **`@`-less, social links & Tamil-script-adjacent handles (12):** `[0003] @vip_trades_demo`, `[0007] @fast_cash_tn_demo`, `[0007] @chennai_deals_demo`, `[0014] t.me/crypto_signals_tn_demo`, `[0018] fb.com/madurai.jobs.demo`, `[0022] @stock_tips_tn_demo`, `[0026] @loan_offers_tn_demo`, `[0027] @bull_tips_demo`, `[0030] t.me/nifty_calls_demo`, `[0037] t.me/equity_master_demo`, `[0039] facebook.com/tn.wfh.jobs.demo`, `[0040] @coinvault_support_demo`
  - **URLs, domains & deep links (12):** `[0003] https://www.tn-equity-vip.example/ipo` & `tn-equity-vip.example`, `[0007] https://loan-clear-desk.example/noc`, `[0010] upi://pay?pa=crypto.desk9@paytm&pn=DemoEx`, `[0014] fake-staking.example`, `[0017] https://yono-alert-tn.example/verify`, `[0019] http://coin-double.example/app`, `[0024] https://www.usdt-swap-in.example/p2p` & `usdt-swap-in.example`, `[0031] https://cash-emi-app.example/fee`, `[0032] https://web3-airdrop-tn.example/claim`, `[0040] coinvault-in.example`
  - **IFSC / PAN / UPI / Email (5):** `[0003] SBIN0004812`, `[0005] support@arb-pool-tn.example`, `[0013] ABCDE1234F`, `[0030] nifty.vip@ybl`, `[0035] p2p.desk@okicici`
- **Found by `llm_only`, MISSED by `regex_only`:** **0** indicators (post-hardening).
- **Gains of `regex_plus_llm` over `regex_only`:** **+0 TP**, **0 FP** (merge rules cleanly suppressed all 4 prior LLM false positives!).
- **Gains of `regex_plus_llm` over `llm_only`:** **+44 TP**, **-6 FP**.
- **Efficiency of `auto` vs. `regex_plus_llm`:** Identical accuracy (**TP=143, FP=0, FN=0, F1=1.0000**) while skipping Ollama on **24 of 40** clean complaints (`16/40` used LLM, `2.244s/complaint` vs. `5.715s/complaint` — **2.55x faster**).

*(Note: During the initial pre-fix baseline run, `llm_only` found 9 indicators that the initial regex missed—namely scheme-less URLs with paths, `@`-less labeled handles, and spoken-word phones—which directly informed the general fixes in Section 5.)*

---

## 4. Remaining False Positives and False Negatives (Post-Hardening)

### `regex_only`: 0 FP, 0 FN
- **False Positives:** none (all 5 zero-indicator decoy rows produced 0 FPs).
- **False Negatives:** none.

### `auto`: 0 FP, 0 FN
- **False Positives:** none.
- **False Negatives:** none.

### `regex_plus_llm`: 0 FP, 0 FN
- **False Positives:** none (all 4 prior LLM-mode FPs—`fb.com`, `t.me`, `facebook.com` emitted as bare `domain`s, and the truncated `https://cash-emi-app.example` URL—are now suppressed by the Phase 2 merge rules).
- **False Negatives:** none.

### `llm_only`: 6 FP, 44 FN

#### False Positives (`llm_only`, 6)

| Complaint ID | Language | Type | Value | Notes |
|---|---|---|---|---|
| `NCRP-2026-HARD-0006` | English | `phone` | `+919000000205` | Labeled `watsapp no` -> expected `whatsapp`, not `phone` |
| `NCRP-2026-HARD-0018` | Tamil | `domain` | `fb.com` | Social platform host emitted as `domain` |
| `NCRP-2026-HARD-0025` | Tamil | `phone` | `+919000000216` | Labeled `வாட்ஸ்அப் எண்` -> expected `whatsapp`, not `phone` |
| `NCRP-2026-HARD-0030` | Tanglish | `domain` | `t.me` | Social platform host emitted as `domain` |
| `NCRP-2026-HARD-0031` | Tanglish | `url` | `https://cash-emi-app.example` | Truncated `/fee` path from `cash-emi-app.example/fee` |
| `NCRP-2026-HARD-0039` | Tanglish | `domain` | `facebook.com` | Social platform host emitted as `domain` |

*(44 `llm_only` false negatives are the exact 44 items listed in Section 3.)*

---

## 5. Summary of General Fixes & Phase 2 Hardening

### Before vs. After Overall Comparison (Development Set)

| Mode | Pre-Fix Baseline P / R / F1 (FP / FN) | Post-Hardening P / R / F1 (FP / FN) |
|---|---|---|
| `regex_only` | 0.9669 / 0.8182 / 0.8864 (4 FP, 26 FN) | **1.0000 / 1.0000 / 1.0000** (0 FP, 0 FN) |
| `auto` | *(not benchmarked pre-fix)* | **1.0000 / 1.0000 / 1.0000** (0 FP, 0 FN; `16/40` LLM) |
| `llm_only` | 0.8431 / 0.6014 / 0.7020 (16 FP, 57 FN) | **0.9429 / 0.6923 / 0.7984** (6 FP, 44 FN) |
| `regex_plus_llm` | 0.8811 / 0.8811 / 0.8811 (17 FP, 17 FN) | **1.0000 / 1.0000 / 1.0000** (0 FP, 0 FN) |

### General Fixes & Merge Hardening Implemented

1. **Space-padded URL schemes (`_refang_spaced_url`):** Collapsed space-padded scheme separators such as `https : //` and `hxxp : //` (`(?i)(hxxps?|https?)\s*:\s*/\s*/\s*` -> `\1://`).
2. **Scheme-less URLs with paths (`_COMPACT_DOMAIN_RE` / `_SPACED_DOMAIN_RE`):** Matched optional `/path` on valid domains, emitting both `url` (`https://...`) and `domain`, or classifying social/payment links via `_classify_url_indicator`.
3. **WhatsApp spellings, Tamil labels, and span reservation (`_WHATSAPP_LABEL_RE`):** Supported variants (`whatsapp`, `watsapp`, `whatsap`, `whats app`, `wa`, `வாட்ஸ்அப்`) and Tamil/English number labels (`no.`, `number`, `எண்`, `நம்பர்`), and reserved `occupied_spans` so WhatsApp numbers are not double-emitted as `phone`.
4. **Bank account label variants (`_BANK_ACCOUNT_RE`):** Added optional `(?:no\.?|number|num|#)?` after `a/c` and `acct` (covering `A/c No: 309812345678`).
5. **`@`-less labeled social handles (`_LABELED_SOCIAL_HANDLE_RE`):** Extracted handles following explicit English/Tamil platform + label prefixes (`Instagram page ...`, `Telegram id: ...`, `டெலிகிராம் ஐடி ...`, `facebook page ...`), filtering stop-words and valid domains.
6. **Reference/Order ID phone exclusion (`_is_non_phone_reference_context`):** Rejected phone candidates preceded immediately by `letters + '-'` (`ORD-2026-519082`) or labels like `Order ID`, `Ref No`, `UTR`, `Txn`, `Aadhaar`, and `PIN`.
7. **Spoken-word Indian phone extraction (`_SPOKEN_PHONE_RE`, `_spoken_digits_to_str`):** Converted runs of 10–12 English digit words (`zero`/`oh`/`one`..`nine`, with optional `+91`/`91`/`plus nine one`) into `+91XXXXXXXXXX`, and updated `_passes_hallucination_check` to verify spoken-word phones.
8. **LLM normalization, hallucination guard, and prompt clarity:** Stripped trailing prose/prefixes from LLM tokens (`_normalize_and_classify_llm_value`), reclassified mis-typed social/payment URLs, emitted companion `domain` for LLM-discovered `url`s, rejected `domain` hits that only match email local-parts, restricted LLM `other_id` to IFSC/PAN/bank accounts, and clarified type definitions in `_SYSTEM_PROMPT`.
9. **Regex-wins merge rules (`backend/agents/extraction.py`):**
   - Regex wins for structured types (`url`, `phone`, `upi_id`, `email`, `other_id`, `crypto_wallet`).
   - `_find_indicator_span_in_narrative` computes each LLM item's literal/refanged/digit/spoken span in the narrative and rejects any LLM item overlapping an existing regex `matched_span`.
   - `_is_shorter_or_truncated_url` drops truncated/prefix LLM URLs (same `scheme + netloc`, shorter suffix) when regex already extracted the fuller URL.
   - `_filter_bare_social_domains` drops bare social platform hosts (`facebook.com`, `fb.com`, `fb.me`, `instagram.com`, `instagr.am`, `t.me`, `telegram.me`, `telegram.dog`, `wa.me`, `chat.whatsapp.com`, `api.whatsapp.com`, `x.com`, `twitter.com`, `youtube.com`, `youtu.be`, `linkedin.com`) emitted as `domain` alongside social profile/link indicators or matching URLs.
10. **Configurable `auto` LLM fallback (`config/rules.yaml` & `backend/app/config.py`):**
    - `config/rules.yaml` adds `extraction:` (`use_llm: auto`, `llm_confidence_threshold: 0.85`, `llm_long_text_chars: 300`), loaded by `get_extraction_config()` and defaulted in `backend/api/ingestion.py`.
    - In `auto` mode (`_needs_llm_fallback`), Ollama is invoked **only** when regex returns 0 hits, any regex hit has `confidence < 0.85`, `len(combined_text) >= 300`, obfuscation markers (`[.]`, `(.)`, `{.}`, `[at]`, `(at)`, `\bdot\b`) appear, or a platform keyword (`telegram`, `instagram`, `facebook`, `whatsapp`) appears without a matching regex social indicator.

---

## 6. Blind Evaluation Protocol (`scripts/eval_blind.py` & `data/blind/`)

To evaluate true out-of-sample generalization without data leakage:

- **Directory:** `data/blind/` (tracked via `data/blind/.gitkeep`; actual blind files `blind_cases.xlsx` and `blind_labels.json` are held locally and never tuned against).
- **Runner:** `scripts/eval_blind.py` at the project root:
  - Uses `agents.ingestion.detect_column_mapping` (with fallback to `Complaint ID`, `Language`, `Crime Additional Information`, and `Suspect *` columns) so arbitrary NCRP-style spreadsheets work seamlessly.
  - Fails cleanly with exit code `1` and an actionable message when `data/blind/blind_cases.xlsx` or `data/blind/blind_labels.json` is not present yet.
  - Runs `regex_only`, `llm_only`, and `regex_plus_llm` (plus optional `--include-auto`) **once**, printing per-language and overall Precision, Recall, and F1, Ollama model name, LLM calls, and average seconds/complaint.
  - **Strict rule:** *BLIND EVALUATION ONLY — DO NOT TUNE ANY RULE, REGEX, PROMPT, OR THRESHOLD USING THE BLIND SET.*

Usage once blind files are placed in `data/blind/`:

```bash
backend/.venv/Scripts/python.exe scripts/eval_blind.py
# Optional custom paths or including auto mode:
backend/.venv/Scripts/python.exe scripts/eval_blind.py --xlsx path/to/blind.xlsx --labels path/to/labels.json --include-auto
```

---

## 7. Limitations

- **Development-set generalization vs. unseen data:** Although `regex_only`, `auto`, and `regex_plus_llm` all score **1.0000 F1 (0 FP, 0 FN)** on the 40-complaint development set after hardening, true generalization must be measured via single-shot execution of `scripts/eval_blind.py` on an unseen blind set.
- **Local 7B inference latency when LLM is called:** `qwen2.5:7b-instruct` averages **5.72s per complaint** when called unconditionally (`always` / `only`, `~229s` for 40 rows). With `use_llm="auto"` (default in `config/rules.yaml`), Ollama runs on only `16/40` hard/ambiguous rows, cutting average time to **2.244s/complaint** (`89.75s` total).
- **LLM-only recall gap across messy & Tamil/Tanglish text:** `llm_only` achieves **69.23% overall recall** (44 FNs: English 66.00%, Tamil 69.77%, Tanglish 72.00%), often missing spoken-word phones, `@`-less handles, `upi://` deep links, IFSC/PAN codes, and indicators with attached Tamil suffixes—confirming why RESILEX uses a **regex-first** pipeline rather than LLM-only.
- **Spoken-word numbers in Tamil script:** `_SPOKEN_PHONE_RE` handles English digit words (`zero`/`oh`..`nine`), but Tamil-word numerals (e.g., `ஒன்பது பூஜ்ஜியம்...`) are not yet converted.
- **Synthetic test indicators vs. live NCRP exports:** Test domains, handles, UPI IDs, wallets, and phones in `hard_cases.xlsx` use safe fictional `.example` / `*_demo` / `+91-90000002xx` values; live NCRP exports may introduce unseen regional transliterations, OCR artifacts, or new payment shorteners.

---

## 8. After Fixes (Development Set, Not Blind)

> **IMPORTANT — DEVELOPMENT SETS (NOT BLIND):** All official first-run numbers in Sections 2–5 and in [`docs/BLIND_RESULT_2.md`](BLIND_RESULT_2.md) are preserved untouched above. The runs below were executed **after** fixing: (1) Tamil case-suffix platform cues in `backend/agents/extraction.py` (`\u0BCD?[\u0B80-\u0BFF]*`), (2) general `url` normalization in `scripts/eval_blind.py` and `backend/scripts/eval_hard_set.py` (ignoring `http://` vs `https://`, lowercasing host, stripping trailing `/` on empty path, while keeping indicator `type` strict and strict scoring unchanged), and (3) the `social_handle` safety rule (`needs_review=True` with `confidence=0.72` for bare `@handle` without a nearby platform cue, instead of defaulting to `telegram`). Because `data/blind/` and `data/blind_dev/` were inspected prior to these fixes, both datasets are **development sets (not blind)**.

### A. `data/blind/` (30 complaints, 63 indicators)

- **Command:** `backend/.venv/Scripts/python.exe scripts/eval_blind.py --include-auto`
- **Ollama Model:** `qwen2.5:7b-instruct` (`http://127.0.0.1:11434`)

| Mode (`use_llm`) | Complaints Using LLM | LLM Calls | Total Time | Avg / Complaint | Strict P / R / F1 (TP/FP/FN) | Norm P / R / F1 (TP/FP/FN) |
|---|---:|---:|---:|---:|---|---|
| `regex_only` (`"never"`) | 0 / 30 | 0 | 0.66s | 0.022s | 0.9048 / 0.9048 / 0.9048 (`57/6/6`) | 1.0000 / 1.0000 / 1.0000 (`63/0/0`) |
| `auto` (`"auto"`) | 7 / 30 | 7 | 47.41s | 1.580s | 0.9048 / 0.9048 / 0.9048 (`57/6/6`) | 1.0000 / 1.0000 / 1.0000 (`63/0/0`) |
| `llm_only` (`"only"`) | 30 / 30 | 30 | 160.31s | 5.344s | 0.8000 / 0.7619 / 0.7805 (`48/12/15`) | 0.8333 / 0.7937 / 0.8130 (`50/10/13`) |
| `regex_plus_llm` (`"always"`) | 30 / 30 | 30 | 173.21s | 5.774s | 0.9048 / 0.9048 / 0.9048 (`57/6/6`) | 1.0000 / 1.0000 / 1.0000 (`63/0/0`) |

**Per-language (`data/blind/`):**
- `regex_only` (`0` calls, `0.022s/c`): English Strict `0.9200/0.9200/0.9200 (23/2/2)` | Norm `1.0000/1.0000/1.0000 (25/0/0)`; Tamil Strict `0.9412/0.9412/0.9412 (16/1/1)` | Norm `1.0000/1.0000/1.0000 (17/0/0)`; Tanglish Strict `0.8571/0.8571/0.8571 (18/3/3)` | Norm `1.0000/1.0000/1.0000 (21/0/0)`; Overall Strict `0.9048/0.9048/0.9048 (57/6/6)` | Norm `1.0000/1.0000/1.0000 (63/0/0)`.
- `auto` (`7` calls, `1.580s/c`): English Strict `0.9200/0.9200/0.9200 (23/2/2)` | Norm `1.0000/1.0000/1.0000 (25/0/0)`; Tamil Strict `0.9412/0.9412/0.9412 (16/1/1)` | Norm `1.0000/1.0000/1.0000 (17/0/0)`; Tanglish Strict `0.8571/0.8571/0.8571 (18/3/3)` | Norm `1.0000/1.0000/1.0000 (21/0/0)`; Overall Strict `0.9048/0.9048/0.9048 (57/6/6)` | Norm `1.0000/1.0000/1.0000 (63/0/0)`.
- `llm_only` (`30` calls, `5.344s/c`): English Strict `0.8333/0.8000/0.8163 (20/4/5)` | Norm `0.9167/0.8800/0.8980 (22/2/3)`; Tamil Strict `0.7778/0.8235/0.8000 (14/4/3)` | Norm `0.7778/0.8235/0.8000 (14/4/3)`; Tanglish Strict `0.7778/0.6667/0.7179 (14/4/7)` | Norm `0.7778/0.6667/0.7179 (14/4/7)`; Overall Strict `0.8000/0.7619/0.7805 (48/12/15)` | Norm `0.8333/0.7937/0.8130 (50/10/13)`.
- `regex_plus_llm` (`30` calls, `5.774s/c`): English Strict `0.9200/0.9200/0.9200 (23/2/2)` | Norm `1.0000/1.0000/1.0000 (25/0/0)`; Tamil Strict `0.9412/0.9412/0.9412 (16/1/1)` | Norm `1.0000/1.0000/1.0000 (17/0/0)`; Tanglish Strict `0.8571/0.8571/0.8571 (18/3/3)` | Norm `1.0000/1.0000/1.0000 (21/0/0)`; Overall Strict `0.9048/0.9048/0.9048 (57/6/6)` | Norm `1.0000/1.0000/1.0000 (63/0/0)`.

### B. `data/blind_dev/` (30 complaints, 53 indicators)

- **Command:** `backend/.venv/Scripts/python.exe scripts/eval_blind.py --xlsx data/blind_dev/blind_cases.xlsx --labels data/blind_dev/blind_labels.json --include-auto`
- **Ollama Model:** `qwen2.5:7b-instruct` (`http://127.0.0.1:11434`)

| Mode (`use_llm`) | Complaints Using LLM | LLM Calls | Total Time | Avg / Complaint | Strict P / R / F1 (TP/FP/FN) | Norm P / R / F1 (TP/FP/FN) |
|---|---:|---:|---:|---:|---|---|
| `regex_only` (`"never"`) | 0 / 30 | 0 | 0.65s | 0.022s | 0.5254 / 0.5849 / 0.5536 (`31/28/22`) | 0.9811 / 0.9811 / 0.9811 (`52/1/1`) |
| `auto` (`"auto"`) | 10 / 30 | 10 | 50.00s | 1.667s | 0.5254 / 0.5849 / 0.5536 (`31/28/22`) | 0.9811 / 0.9811 / 0.9811 (`52/1/1`) |
| `llm_only` (`"only"`) | 30 / 30 | 30 | 155.16s | 5.172s | 0.4483 / 0.4906 / 0.4685 (`26/32/27`) | 0.8654 / 0.8491 / 0.8571 (`45/7/8`) |
| `regex_plus_llm` (`"always"`) | 30 / 30 | 30 | 164.82s | 5.494s | 0.5167 / 0.5849 / 0.5487 (`31/29/22`) | 0.9815 / 1.0000 / 0.9907 (`53/1/0`) |

**Per-language (`data/blind_dev/`):**
- `regex_only` (`0` calls, `0.022s/c`): English Strict `0.5652/0.6500/0.6047 (13/10/7)` | Norm `1.0000/1.0000/1.0000 (20/0/0)`; Tamil Strict `0.5294/0.5625/0.5455 (9/8/7)` | Norm `1.0000/1.0000/1.0000 (16/0/0)`; Tanglish Strict `0.4737/0.5294/0.5000 (9/10/8)` | Norm `0.9412/0.9412/0.9412 (16/1/1)`; Overall Strict `0.5254/0.5849/0.5536 (31/28/22)` | Norm `0.9811/0.9811/0.9811 (52/1/1)`.
- `auto` (`10` calls, `1.667s/c`): English Strict `0.5652/0.6500/0.6047 (13/10/7)` | Norm `1.0000/1.0000/1.0000 (20/0/0)`; Tamil Strict `0.5294/0.5625/0.5455 (9/8/7)` | Norm `1.0000/1.0000/1.0000 (16/0/0)`; Tanglish Strict `0.4737/0.5294/0.5000 (9/10/8)` | Norm `0.9412/0.9412/0.9412 (16/1/1)`; Overall Strict `0.5254/0.5849/0.5536 (31/28/22)` | Norm `0.9811/0.9811/0.9811 (52/1/1)`.
- `llm_only` (`30` calls, `5.172s/c`): English Strict `0.4762/0.5000/0.4878 (10/11/10)` | Norm `0.8889/0.8000/0.8421 (16/2/4)`; Tamil Strict `0.4211/0.5000/0.4571 (8/11/8)` | Norm `0.8333/0.9375/0.8824 (15/3/1)`; Tanglish Strict `0.4444/0.4706/0.4571 (8/10/9)` | Norm `0.8750/0.8235/0.8485 (14/2/3)`; Overall Strict `0.4483/0.4906/0.4685 (26/32/27)` | Norm `0.8654/0.8491/0.8571 (45/7/8)`.
- `regex_plus_llm` (`30` calls, `5.494s/c`): English Strict `0.5652/0.6500/0.6047 (13/10/7)` | Norm `1.0000/1.0000/1.0000 (20/0/0)`; Tamil Strict `0.5294/0.5625/0.5455 (9/8/7)` | Norm `1.0000/1.0000/1.0000 (16/0/0)`; Tanglish Strict `0.4500/0.5294/0.4865 (9/11/8)` | Norm `0.9444/1.0000/0.9714 (17/1/0)`; Overall Strict `0.5167/0.5849/0.5487 (31/29/22)` | Norm `0.9815/1.0000/0.9907 (53/1/0)`.

### C. `social_handle` Safety Rule Note

Bare `@handle` values without a nearby platform cue or platform `field_hint` are no longer defaulted to `telegram`: `backend/agents/extraction.py` emits `type="social_handle"` with `confidence=0.72` and `needs_review=True` (`review_reason="Platform unknown for bare @handle; officer review required before issuing takedown notice."`), persisted on `Indicator` and surfaced via `IndicatorResponse` and the frontend `"Needs officer review"` badge.
