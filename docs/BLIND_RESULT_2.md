# Blind Evaluation Result #2 (`BLIND_RESULT_2`)

- **Date:** `2026-12-24`
- **Ollama Model:** `qwen2.5:7b-instruct` (base URL: `http://127.0.0.1:11434`)
- **Dataset:** `30 complaints, 63 indicators (3 empty)` (`data/blind/blind_cases.xlsx` & `data/blind/blind_labels.json`)
- **Command:** `backend\.venv\Scripts\python.exe scripts\eval_blind.py --include-auto`

> [!IMPORTANT]
> **Dataset Status Update — NOW A DEVELOPMENT SET:** Because the errors on `data/blind/blind_cases.xlsx` and `data/blind/blind_labels.json` were analysed in this report, `data/blind/` is **now a DEVELOPMENT set** (no longer an unseen held-out blind evaluation set). A fresh, unanalysed blind set is required for any future true blind evaluation.

---

## 1. Official 4-Mode Blind Benchmark Results

### Summary Overview

| Mode | `use_llm` | Complaints Using LLM | LLM Calls | Total Time (s) | Avg/Complaint (s) | Strict P / R / F1 (TP/FP/FN) | Normalized P / R / F1 (TP/FP/FN) |
| :--- | :--- | ---: | ---: | ---: | ---: | :--- | :--- |
| `regex_only` | `'never'` | 0/30 | 0 | 0.46s | 0.015s | 0.8889 / 0.8889 / 0.8889 (`56/7/7`) | 0.9206 / 0.9206 / 0.9206 (`58/5/5`) |
| `auto` | `'auto'` | 7/30 | 7 | 34.63s | 1.154s | 0.8889 / 0.8889 / 0.8889 (`56/7/7`) | 0.9206 / 0.9206 / 0.9206 (`58/5/5`) |
| `llm_only` | `'only'` | 30/30 | 30 | 139.60s | 4.653s | 0.7797 / 0.7302 / 0.7541 (`46/13/17`) | 0.7797 / 0.7302 / 0.7541 (`46/13/17`) |
| `regex_plus_llm` | `'always'` | 30/30 | 30 | 139.75s | 4.658s | 0.8889 / 0.8889 / 0.8889 (`56/7/7`) | 0.9206 / 0.9206 / 0.9206 (`58/5/5`) |

---

### Per-Language & Overall Breakdown

#### `regex_only` (`use_llm='never'`)
- **Ollama Model:** `qwen2.5:7b-instruct` | **Complaints Using LLM:** `0/30` | **LLM Calls:** `0` | **Total Time:** `0.46s` | **Avg/Complaint:** `0.015s`

| Language | Strict TP | Strict FP | Strict FN | Strict P | Strict R | Strict F1 | Norm TP | Norm FP | Norm FN | Norm P | Norm R | Norm F1 |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| English | 23 | 2 | 2 | 0.9200 | 0.9200 | 0.9200 | 23 | 2 | 2 | 0.9200 | 0.9200 | 0.9200 |
| Tamil | 15 | 2 | 2 | 0.8824 | 0.8824 | 0.8824 | 15 | 2 | 2 | 0.8824 | 0.8824 | 0.8824 |
| Tanglish | 18 | 3 | 3 | 0.8571 | 0.8571 | 0.8571 | 20 | 1 | 1 | 0.9524 | 0.9524 | 0.9524 |
| **Overall** | **56** | **7** | **7** | **0.8889** | **0.8889** | **0.8889** | **58** | **5** | **5** | **0.9206** | **0.9206** | **0.9206** |

#### `auto` (`use_llm='auto'`)
- **Ollama Model:** `qwen2.5:7b-instruct` | **Complaints Using LLM:** `7/30` | **LLM Calls:** `7` | **Total Time:** `34.63s` | **Avg/Complaint:** `1.154s`

| Language | Strict TP | Strict FP | Strict FN | Strict P | Strict R | Strict F1 | Norm TP | Norm FP | Norm FN | Norm P | Norm R | Norm F1 |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| English | 23 | 2 | 2 | 0.9200 | 0.9200 | 0.9200 | 23 | 2 | 2 | 0.9200 | 0.9200 | 0.9200 |
| Tamil | 15 | 2 | 2 | 0.8824 | 0.8824 | 0.8824 | 15 | 2 | 2 | 0.8824 | 0.8824 | 0.8824 |
| Tanglish | 18 | 3 | 3 | 0.8571 | 0.8571 | 0.8571 | 20 | 1 | 1 | 0.9524 | 0.9524 | 0.9524 |
| **Overall** | **56** | **7** | **7** | **0.8889** | **0.8889** | **0.8889** | **58** | **5** | **5** | **0.9206** | **0.9206** | **0.9206** |

#### `llm_only` (`use_llm='only'`)
- **Ollama Model:** `qwen2.5:7b-instruct` | **Complaints Using LLM:** `30/30` | **LLM Calls:** `30` | **Total Time:** `139.60s` | **Avg/Complaint:** `4.653s`

| Language | Strict TP | Strict FP | Strict FN | Strict P | Strict R | Strict F1 | Norm TP | Norm FP | Norm FN | Norm P | Norm R | Norm F1 |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| English | 19 | 5 | 6 | 0.7917 | 0.7600 | 0.7755 | 19 | 5 | 6 | 0.7917 | 0.7600 | 0.7755 |
| Tamil | 13 | 4 | 4 | 0.7647 | 0.7647 | 0.7647 | 13 | 4 | 4 | 0.7647 | 0.7647 | 0.7647 |
| Tanglish | 14 | 4 | 7 | 0.7778 | 0.6667 | 0.7179 | 14 | 4 | 7 | 0.7778 | 0.6667 | 0.7179 |
| **Overall** | **46** | **13** | **17** | **0.7797** | **0.7302** | **0.7541** | **46** | **13** | **17** | **0.7797** | **0.7302** | **0.7541** |

#### `regex_plus_llm` (`use_llm='always'`)
- **Ollama Model:** `qwen2.5:7b-instruct` | **Complaints Using LLM:** `30/30` | **LLM Calls:** `30` | **Total Time:** `139.75s` | **Avg/Complaint:** `4.658s`

| Language | Strict TP | Strict FP | Strict FN | Strict P | Strict R | Strict F1 | Norm TP | Norm FP | Norm FN | Norm P | Norm R | Norm F1 |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| English | 23 | 2 | 2 | 0.9200 | 0.9200 | 0.9200 | 23 | 2 | 2 | 0.9200 | 0.9200 | 0.9200 |
| Tamil | 15 | 2 | 2 | 0.8824 | 0.8824 | 0.8824 | 15 | 2 | 2 | 0.8824 | 0.8824 | 0.8824 |
| Tanglish | 18 | 3 | 3 | 0.8571 | 0.8571 | 0.8571 | 20 | 1 | 1 | 0.9524 | 0.9524 | 0.9524 |
| **Overall** | **56** | **7** | **7** | **0.8889** | **0.8889** | **0.8889** | **58** | **5** | **5** | **0.9206** | **0.9206** | **0.9206** |

---

## 2. Error Classification Key

- **A — Convention / scoring difference:** Both extractor and ground truth identified the same underlying indicator, differing only in canonical formatting (e.g., `https://` added to schemeless non-social URLs while `normalize_indicator()` only strips `https://` for `t.me`/`telegram.me`, or `+91` E.164 normalization vs raw 10-digit WhatsApp numbers).
- **B — Genuine extractor miss:** The extractor missed a valid indicator or misclassified its indicator type under its own rules (e.g., WhatsApp-context number emitted as `phone` instead of `whatsapp`, or Instagram handle emitted as `telegram` instead of `instagram`).
- **C — Genuine extractor false positive:** The extractor emitted a bogus or non-indicator token (date, amount, non-indicator word, or hallucinated entity).

---

## 3. All False Positives and False Negatives — `regex_only` (7 Strict FPs, 7 Strict FNs; 5 Norm FPs, 5 Norm FNs)

| # | Kind (FP/FN) | Complaint ID | Language | Indicator Type | Value (Found or Expected) | Exact Text Snippet | Strict vs Normalized Status | Class (A/B/C) | One-line Reason |
| ---: | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :---: | :--- |
| 1 | FP | `BLIND2-001` | English | `url` | `https://bit.ly/amz-refund-9x2` | `sent me a link bit.ly/amz-refund-9x2 .` | Strict: **FP** \| Norm: **FP** | A | RESILEX prepends `https://` to schemeless non-social URLs, whereas ground truth keeps `bit.ly/amz-refund-9x2` and `normalize_indicator()` only strips `https://` for `t.me`/`telegram.me`. |
| 2 | FN | `BLIND2-001` | English | `url` | `bit.ly/amz-refund-9x2` | `sent me a link bit.ly/amz-refund-9x2 .` | Strict: **FN** \| Norm: **FN** | A | Companion FN to #1: ground truth keeps schemeless `bit.ly/amz-refund-9x2` while RESILEX emits `https://bit.ly/amz-refund-9x2`. |
| 3 | FP | `BLIND2-010` | English | `url` | `https://dtdc-redelivery.top/track` | `with link dtdc-redelivery.top/track.` | Strict: **FP** \| Norm: **FP** | A | RESILEX prepends `https://` to schemeless non-social URLs, whereas ground truth keeps `dtdc-redelivery.top/track` and `normalize_indicator()` does not strip `https://` on general URLs. |
| 4 | FN | `BLIND2-010` | English | `url` | `dtdc-redelivery.top/track` | `with link dtdc-redelivery.top/track.` | Strict: **FN** \| Norm: **FN** | A | Companion FN to #3: ground truth keeps schemeless `dtdc-redelivery.top/track` while RESILEX emits `https://dtdc-redelivery.top/track`. |
| 5 | FP | `BLIND2-011` | Tamil | `phone` | `+919944012121` | `99440 12121 என்ற எண்ணிலிருந்து வாட்ஸ்அப்பில் மெசேஜ் வந்தது` | Strict: **FP** \| Norm: **FP** (`9944012121`) | B | Genuine miss (WhatsApp misclassified as `phone`): Tamil locative `வாட்ஸ்அப்பில்` fails `_WHATSAPP_KEYWORD_PATTERN`'s trailing Tamil lookahead, so the number falls back to `phone`. |
| 6 | FN | `BLIND2-011` | Tamil | `whatsapp` | `9944012121` | `99440 12121 என்ற எண்ணிலிருந்து வாட்ஸ்அப்பில் மெசேஜ் வந்தது` | Strict: **FN** \| Norm: **FN** (`9944012121`) | B | Genuine miss (companion FN to #5): extractor emitted `phone` instead of `whatsapp` because `வாட்ஸ்அப்பில்` did not match `_WHATSAPP_KEYWORD_PATTERN`. |
| 7 | FP | `BLIND2-015` | Tamil | `telegram` | `@fashion_queen_chn` | `இன்ஸ்டாகிராம் @fashion_queen_chn என்ற கணக்கு மூலம்` | Strict: **FP** \| Norm: **FP** (`fashion_queen_chn`) | B | Genuine miss (Instagram handle misclassified as `telegram`): `_LABELED_SOCIAL_HANDLE_RE` requires label-before-handle and `_TELEGRAM_AT_RE` checks only English Instagram keywords, missing Tamil `இன்ஸ்டாகிராம்`. |
| 8 | FN | `BLIND2-015` | Tamil | `instagram` | `@fashion_queen_chn` | `இன்ஸ்டாகிராம் @fashion_queen_chn என்ற கணக்கு மூலம்` | Strict: **FN** \| Norm: **FN** (`fashion_queen_chn`) | B | Genuine miss (companion FN to #7): extractor emitted `telegram` instead of `instagram` for `@fashion_queen_chn`. |
| 9 | FP | `BLIND2-021` | Tanglish | `url` | `https://goldsavings.tech/app` | `app link: goldsavings.tech/app .` | Strict: **FP** \| Norm: **FP** | A | RESILEX prepends `https://` to schemeless non-social URLs, whereas ground truth keeps `goldsavings.tech/app` and `normalize_indicator()` does not strip `https://` on general URLs. |
| 10 | FN | `BLIND2-021` | Tanglish | `url` | `goldsavings.tech/app` | `app link: goldsavings.tech/app .` | Strict: **FN** \| Norm: **FN** | A | Companion FN to #9: ground truth keeps schemeless `goldsavings.tech/app` while RESILEX emits `https://goldsavings.tech/app`. |
| 11 | FP | `BLIND2-022` | Tanglish | `whatsapp` | `+917358901234` | `WhatsApp number 7358 90 1234 la contact pannan.` | Strict: **FP** \| Norm: **TP (Matched)** | A | RESILEX normalizes 10-digit Indian WhatsApp number to `+917358901234`, whereas ground truth uses raw 10 digits (`7358901234`); normalized scoring resolves to TP. |
| 12 | FN | `BLIND2-022` | Tanglish | `whatsapp` | `7358901234` | `WhatsApp number 7358 90 1234 la contact pannan.` | Strict: **FN** \| Norm: **TP (Matched)** | A | Companion FN to #11: ground truth omits `+91` prefix; normalized scoring resolves to TP. |
| 13 | FP | `BLIND2-029` | Tanglish | `whatsapp` | `+917092334455` | `unknown number 70 92 33 44 55 irundhu whatsapp la msg vandhuchu` | Strict: **FP** \| Norm: **TP (Matched)** | A | RESILEX normalizes 10-digit Indian WhatsApp number to `+917092334455`, whereas ground truth uses raw 10 digits (`7092334455`); normalized scoring resolves to TP. |
| 14 | FN | `BLIND2-029` | Tanglish | `whatsapp` | `7092334455` | `unknown number 70 92 33 44 55 irundhu whatsapp la msg vandhuchu` | Strict: **FN** \| Norm: **TP (Matched)** | A | Companion FN to #13: ground truth omits `+91` prefix; normalized scoring resolves to TP. |

---

## 4. Exact Class Counts (`A`, `B`, `C`) — `regex_only`

### Strict Scoring Class Counts

| Class | FPs | FNs | Total Errors |
| :--- | ---: | ---: | ---: |
| **A** (Convention / Scoring Difference) | 5 | 5 | 10 |
| **B** (Genuine Extractor Miss) | 2 | 2 | 4 |
| **C** (Genuine Extractor False Positive) | 0 | 0 | 0 |
| **Total** | **7** | **7** | **14** |

### Normalized Scoring Class Counts

| Class | FPs | FNs | Total Errors |
| :--- | ---: | ---: | ---: |
| **A** (Convention / Scoring Difference) | 3 | 3 | 6 |
| **B** (Genuine Extractor Miss) | 2 | 2 | 4 |
| **C** (Genuine Extractor False Positive) | 0 | 0 | 0 |
| **Total** | **5** | **5** | **10** |

---

## 5. Concise Gap Summary

- **Zero Class C false positives:** `regex_only` produced `0` bogus/non-indicator tokens across all 30 complaints (including all 3 empty complaints).
- **Convention / scoring gap (Class A — 10/14 strict errors, 6/10 normalized errors):**
  - `2` WhatsApp `+91` E.164 normalization mismatches (`BLIND2-022`, `BLIND2-029`) resolve completely under normalized scoring (`56/7/7` -> `58/5/5`).
  - `3` schemeless non-social URL mismatches (`BLIND2-001`, `BLIND2-010`, `BLIND2-021`) remain under normalized scoring because RESILEX prepends `https://` while `eval_blind.normalize_indicator()` only strips `https://` for `t.me`/`telegram.me`.
- **Genuine extractor misses (Class B — 4/14 strict errors, 4/10 normalized errors, both in Tamil):**
  1. `BLIND2-011` (`வாட்ஸ்அப்பில்`): inflected Tamil WhatsApp form blocked by `_WHATSAPP_KEYWORD_PATTERN` trailing Tamil-script negative lookahead, misclassifying `whatsapp` as `phone`.
  2. `BLIND2-015` (`இன்ஸ்டாகிராம் @fashion_queen_chn`): `@handle` fallback (`_TELEGRAM_AT_RE`) lacks Tamil `இன்ஸ்டாகிராம்` keyword in its context check, misclassifying `instagram` as `telegram`.
- **`auto` and `regex_plus_llm` vs `regex_only`:** Both `auto` (7 LLM calls, 34.63s) and `regex_plus_llm` (30 LLM calls, 139.75s) produced identical `56/7/7` strict / `58/5/5` normalized scores to `regex_only` (0.46s), while `llm_only` scored `46/13/17` (`P=0.7797 R=0.7302 F1=0.7541`).

---

## 6. After Fixes (Development Set, Not Blind)

> [!NOTE]
> The results below were measured **after** fixing: (1) Tamil case-suffix platform cues in `backend/agents/extraction.py` (`\u0BCD?[\u0B80-\u0BFF]*`), (2) general URL normalization in `scripts/eval_blind.py` and `backend/scripts/eval_hard_set.py` (ignoring `http://` vs `https://`, lowercasing host, stripping trailing `/` on empty path, while keeping indicator `type` strict and strict scoring unchanged), and (3) the `social_handle` safety rule (`needs_review=True` with `confidence=0.72` for bare `@handle` without a nearby platform cue, instead of defaulting to `telegram`). Because `data/blind/` and `data/blind_dev/` were inspected prior to these fixes, both datasets are **development sets (not blind)**.

### A. `data/blind/` (30 complaints, 63 indicators)

- **Command:** `backend/.venv/Scripts/python.exe scripts/eval_blind.py --include-auto`
- **Ollama Model:** `qwen2.5:7b-instruct` (`http://127.0.0.1:11434`)

#### Summary Overview (`data/blind/` — After Fixes)

| Mode | `use_llm` | Complaints Using LLM | LLM Calls | Total Time (s) | Avg/Complaint (s) | Strict P / R / F1 (TP/FP/FN) | Normalized P / R / F1 (TP/FP/FN) |
| :--- | :--- | ---: | ---: | ---: | ---: | :--- | :--- |
| `regex_only` | `'never'` | 0/30 | 0 | 0.66s | 0.022s | 0.9048 / 0.9048 / 0.9048 (`57/6/6`) | 1.0000 / 1.0000 / 1.0000 (`63/0/0`) |
| `auto` | `'auto'` | 7/30 | 7 | 47.41s | 1.580s | 0.9048 / 0.9048 / 0.9048 (`57/6/6`) | 1.0000 / 1.0000 / 1.0000 (`63/0/0`) |
| `llm_only` | `'only'` | 30/30 | 30 | 160.31s | 5.344s | 0.8000 / 0.7619 / 0.7805 (`48/12/15`) | 0.8333 / 0.7937 / 0.8130 (`50/10/13`) |
| `regex_plus_llm` | `'always'` | 30/30 | 30 | 173.21s | 5.774s | 0.9048 / 0.9048 / 0.9048 (`57/6/6`) | 1.0000 / 1.0000 / 1.0000 (`63/0/0`) |

#### Per-Language Breakdown (`data/blind/` — After Fixes)

- **`regex_only` (`0/30` LLM, `0` calls, `0.66s`, `0.022s/complaint`)**

| Language | Strict TP | Strict FP | Strict FN | Strict P | Strict R | Strict F1 | Norm TP | Norm FP | Norm FN | Norm P | Norm R | Norm F1 |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| English | 23 | 2 | 2 | 0.9200 | 0.9200 | 0.9200 | 25 | 0 | 0 | 1.0000 | 1.0000 | 1.0000 |
| Tamil | 16 | 1 | 1 | 0.9412 | 0.9412 | 0.9412 | 17 | 0 | 0 | 1.0000 | 1.0000 | 1.0000 |
| Tanglish | 18 | 3 | 3 | 0.8571 | 0.8571 | 0.8571 | 21 | 0 | 0 | 1.0000 | 1.0000 | 1.0000 |
| **Overall** | **57** | **6** | **6** | **0.9048** | **0.9048** | **0.9048** | **63** | **0** | **0** | **1.0000** | **1.0000** | **1.0000** |

- **`auto` (`7/30` LLM, `7` calls, `47.41s`, `1.580s/complaint`)**

| Language | Strict TP | Strict FP | Strict FN | Strict P | Strict R | Strict F1 | Norm TP | Norm FP | Norm FN | Norm P | Norm R | Norm F1 |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| English | 23 | 2 | 2 | 0.9200 | 0.9200 | 0.9200 | 25 | 0 | 0 | 1.0000 | 1.0000 | 1.0000 |
| Tamil | 16 | 1 | 1 | 0.9412 | 0.9412 | 0.9412 | 17 | 0 | 0 | 1.0000 | 1.0000 | 1.0000 |
| Tanglish | 18 | 3 | 3 | 0.8571 | 0.8571 | 0.8571 | 21 | 0 | 0 | 1.0000 | 1.0000 | 1.0000 |
| **Overall** | **57** | **6** | **6** | **0.9048** | **0.9048** | **0.9048** | **63** | **0** | **0** | **1.0000** | **1.0000** | **1.0000** |

- **`llm_only` (`30/30` LLM, `30` calls, `160.31s`, `5.344s/complaint`)**

| Language | Strict TP | Strict FP | Strict FN | Strict P | Strict R | Strict F1 | Norm TP | Norm FP | Norm FN | Norm P | Norm R | Norm F1 |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| English | 20 | 4 | 5 | 0.8333 | 0.8000 | 0.8163 | 22 | 2 | 3 | 0.9167 | 0.8800 | 0.8980 |
| Tamil | 14 | 4 | 3 | 0.7778 | 0.8235 | 0.8000 | 14 | 4 | 3 | 0.7778 | 0.8235 | 0.8000 |
| Tanglish | 14 | 4 | 7 | 0.7778 | 0.6667 | 0.7179 | 14 | 4 | 7 | 0.7778 | 0.6667 | 0.7179 |
| **Overall** | **48** | **12** | **15** | **0.8000** | **0.7619** | **0.7805** | **50** | **10** | **13** | **0.8333** | **0.7937** | **0.8130** |

- **`regex_plus_llm` (`30/30` LLM, `30` calls, `173.21s`, `5.774s/complaint`)**

| Language | Strict TP | Strict FP | Strict FN | Strict P | Strict R | Strict F1 | Norm TP | Norm FP | Norm FN | Norm P | Norm R | Norm F1 |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| English | 23 | 2 | 2 | 0.9200 | 0.9200 | 0.9200 | 25 | 0 | 0 | 1.0000 | 1.0000 | 1.0000 |
| Tamil | 16 | 1 | 1 | 0.9412 | 0.9412 | 0.9412 | 17 | 0 | 0 | 1.0000 | 1.0000 | 1.0000 |
| Tanglish | 18 | 3 | 3 | 0.8571 | 0.8571 | 0.8571 | 21 | 0 | 0 | 1.0000 | 1.0000 | 1.0000 |
| **Overall** | **57** | **6** | **6** | **0.9048** | **0.9048** | **0.9048** | **63** | **0** | **0** | **1.0000** | **1.0000** | **1.0000** |

---

### B. `data/blind_dev/` (30 complaints, 53 indicators)

- **Command:** `backend/.venv/Scripts/python.exe scripts/eval_blind.py --xlsx data/blind_dev/blind_cases.xlsx --labels data/blind_dev/blind_labels.json --include-auto`
- **Ollama Model:** `qwen2.5:7b-instruct` (`http://127.0.0.1:11434`)

#### Summary Overview (`data/blind_dev/` — After Fixes)

| Mode | `use_llm` | Complaints Using LLM | LLM Calls | Total Time (s) | Avg/Complaint (s) | Strict P / R / F1 (TP/FP/FN) | Normalized P / R / F1 (TP/FP/FN) |
| :--- | :--- | ---: | ---: | ---: | ---: | :--- | :--- |
| `regex_only` | `'never'` | 0/30 | 0 | 0.65s | 0.022s | 0.5254 / 0.5849 / 0.5536 (`31/28/22`) | 0.9811 / 0.9811 / 0.9811 (`52/1/1`) |
| `auto` | `'auto'` | 10/30 | 10 | 50.00s | 1.667s | 0.5254 / 0.5849 / 0.5536 (`31/28/22`) | 0.9811 / 0.9811 / 0.9811 (`52/1/1`) |
| `llm_only` | `'only'` | 30/30 | 30 | 155.16s | 5.172s | 0.4483 / 0.4906 / 0.4685 (`26/32/27`) | 0.8654 / 0.8491 / 0.8571 (`45/7/8`) |
| `regex_plus_llm` | `'always'` | 30/30 | 30 | 164.82s | 5.494s | 0.5167 / 0.5849 / 0.5487 (`31/29/22`) | 0.9815 / 1.0000 / 0.9907 (`53/1/0`) |

#### Per-Language Breakdown (`data/blind_dev/` — After Fixes)

- **`regex_only` (`0/30` LLM, `0` calls, `0.65s`, `0.022s/complaint`)**

| Language | Strict TP | Strict FP | Strict FN | Strict P | Strict R | Strict F1 | Norm TP | Norm FP | Norm FN | Norm P | Norm R | Norm F1 |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| English | 13 | 10 | 7 | 0.5652 | 0.6500 | 0.6047 | 20 | 0 | 0 | 1.0000 | 1.0000 | 1.0000 |
| Tamil | 9 | 8 | 7 | 0.5294 | 0.5625 | 0.5455 | 16 | 0 | 0 | 1.0000 | 1.0000 | 1.0000 |
| Tanglish | 9 | 10 | 8 | 0.4737 | 0.5294 | 0.5000 | 16 | 1 | 1 | 0.9412 | 0.9412 | 0.9412 |
| **Overall** | **31** | **28** | **22** | **0.5254** | **0.5849** | **0.5536** | **52** | **1** | **1** | **0.9811** | **0.9811** | **0.9811** |

- **`auto` (`10/30` LLM, `10` calls, `50.00s`, `1.667s/complaint`)**

| Language | Strict TP | Strict FP | Strict FN | Strict P | Strict R | Strict F1 | Norm TP | Norm FP | Norm FN | Norm P | Norm R | Norm F1 |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| English | 13 | 10 | 7 | 0.5652 | 0.6500 | 0.6047 | 20 | 0 | 0 | 1.0000 | 1.0000 | 1.0000 |
| Tamil | 9 | 8 | 7 | 0.5294 | 0.5625 | 0.5455 | 16 | 0 | 0 | 1.0000 | 1.0000 | 1.0000 |
| Tanglish | 9 | 10 | 8 | 0.4737 | 0.5294 | 0.5000 | 16 | 1 | 1 | 0.9412 | 0.9412 | 0.9412 |
| **Overall** | **31** | **28** | **22** | **0.5254** | **0.5849** | **0.5536** | **52** | **1** | **1** | **0.9811** | **0.9811** | **0.9811** |

- **`llm_only` (`30/30` LLM, `30` calls, `155.16s`, `5.172s/complaint`)**

| Language | Strict TP | Strict FP | Strict FN | Strict P | Strict R | Strict F1 | Norm TP | Norm FP | Norm FN | Norm P | Norm R | Norm F1 |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| English | 10 | 11 | 10 | 0.4762 | 0.5000 | 0.4878 | 16 | 2 | 4 | 0.8889 | 0.8000 | 0.8421 |
| Tamil | 8 | 11 | 8 | 0.4211 | 0.5000 | 0.4571 | 15 | 3 | 1 | 0.8333 | 0.9375 | 0.8824 |
| Tanglish | 8 | 10 | 9 | 0.4444 | 0.4706 | 0.4571 | 14 | 2 | 3 | 0.8750 | 0.8235 | 0.8485 |
| **Overall** | **26** | **32** | **27** | **0.4483** | **0.4906** | **0.4685** | **45** | **7** | **8** | **0.8654** | **0.8491** | **0.8571** |

- **`regex_plus_llm` (`30/30` LLM, `30` calls, `164.82s`, `5.494s/complaint`)**

| Language | Strict TP | Strict FP | Strict FN | Strict P | Strict R | Strict F1 | Norm TP | Norm FP | Norm FN | Norm P | Norm R | Norm F1 |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| English | 13 | 10 | 7 | 0.5652 | 0.6500 | 0.6047 | 20 | 0 | 0 | 1.0000 | 1.0000 | 1.0000 |
| Tamil | 9 | 8 | 7 | 0.5294 | 0.5625 | 0.5455 | 16 | 0 | 0 | 1.0000 | 1.0000 | 1.0000 |
| Tanglish | 9 | 11 | 8 | 0.4500 | 0.5294 | 0.4865 | 17 | 1 | 0 | 0.9444 | 1.0000 | 0.9714 |
| **Overall** | **31** | **29** | **22** | **0.5167** | **0.5849** | **0.5487** | **53** | **1** | **0** | **0.9815** | **1.0000** | **0.9907** |

> [!IMPORTANT]
> **Safety Rule for Bare `@handle` (`social_handle`, `needs_review=True`):** Under `backend/agents/extraction.py`, a bare `@handle` with no nearby platform cue or platform `field_hint` no longer defaults to `telegram`. It is emitted as `type="social_handle"` with `confidence=0.72` and `needs_review=True` (`review_reason="Platform unknown for bare @handle; officer review required before issuing takedown notice."`), surfaced in the API (`IndicatorResponse`) and frontend (`Needs officer review` badge).
