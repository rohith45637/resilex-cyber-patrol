# Blind Evaluation Result #1 (`BLIND_RESULT_1`)

> [!IMPORTANT]
> **Dataset Status Update — NOW A DEVELOPMENT SET:** Because the errors on `data/blind_dev/blind_cases.xlsx` and `data/blind_dev/blind_labels.json` (originally evaluated at `data/blind/`) were analysed in this report, this first blind dataset (`data/blind_dev/`) is **now a DEVELOPMENT set** (no longer an unseen held-out blind evaluation set). A fresh, unanalysed blind set is required for any future true blind evaluation.

## 1. Official First Blind Run & Observed Per-Language Metrics

Official first-run numbers on the held-out blind benchmark (`30 complaints, 53 indicators`):

```text
regex_only P=0.5345 R=0.5849 | auto P=0.5254 R=0.5849 | llm_only P=0.4561 R=0.4906 | regex_plus_llm P=0.5254 R=0.5849 (30 complaints, 53 indicators)
```

Read-only in-memory verification run (`scripts.eval_blind.load_blind_dataset` + `agents.extraction.extract_indicators_with_meta`, Ollama model `qwen2.5:7b-instruct`):

### `regex_only` (`use_llm="never"`)

| Language | TP | FP | FN | Precision | Recall | F1 |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: |
| English | 13 | 10 | 7 | 0.5652 | 0.6500 | 0.6047 |
| Tamil | 9 | 8 | 7 | 0.5294 | 0.5625 | 0.5455 |
| Tanglish | 9 | 9 | 8 | 0.5000 | 0.5294 | 0.5143 |
| **Overall** | **31** | **27** | **22** | **0.5345** | **0.5849** | **0.5586** |

### `regex_plus_llm` (`use_llm="always"`, `OllamaClient()`)

| Language | TP | FP | FN | Precision | Recall | F1 |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: |
| English | 13 | 10 | 7 | 0.5652 | 0.6500 | 0.6047 |
| Tamil | 9 | 8 | 7 | 0.5294 | 0.5625 | 0.5455 |
| Tanglish | 9 | 10 | 8 | 0.4737 | 0.5294 | 0.5000 |
| **Overall** | **31** | **28** | **22** | **0.5254** | **0.5849** | **0.5536** |

---

## 2. Error Classification Key

- **(A)** Labelling or scoring convention difference (e.g., companion `domain` emitted alongside `url`, `www.` prefix stripped on `domain`, `+91` E.164 prefix normalization on 10-digit phone, `@` prefix normalization on social handle, scheme stripping on `t.me` URLs).
- **(B)** Genuine extractor miss (the extractor failed to extract a valid indicator present in the text under its own rules, or misclassified a WhatsApp-labelled number as `phone` instead of `whatsapp`).
- **(C)** Genuine extractor false positive (the extractor emitted a bogus/non-indicator token such as a date, amount, non-indicator word, or hallucinated/mis-parsed entity).

---

## 3. All False Positives and False Negatives — `regex_only` (27 FPs, 22 FNs)

| # | Kind (FP/FN) | Complaint ID | Language | Type | Value (Found or Expected) | Exact Text Snippet | Class (A/B/C) | One-line Reason |
| ---: | :--- | :--- | :--- | :--- | :--- | :--- | :---: | :--- |
| 1 | FP | BLIND-001 | English | `domain` | `goldcrest-trade.com` | `www.goldcrest-trade.com` | A | RESILEX strips `www.` prefix from standalone domains, whereas blind label keeps `www.goldcrest-trade.com`. |
| 2 | FP | BLIND-001 | English | `phone` | `+919876501234` | `phone 9876 501 234.` | A | RESILEX normalizes 10-digit Indian numbers to `+91` E.164 format, whereas blind label uses raw 10 digits. |
| 3 | FN | BLIND-001 | English | `domain` | `www.goldcrest-trade.com` | `www.goldcrest-trade.com` | A | Companion FN to #1: blind label retains `www.` prefix that RESILEX strips. |
| 4 | FN | BLIND-001 | English | `phone` | `9876501234` | `phone 9876 501 234.` | A | Companion FN to #2: blind label uses unprefixed 10 digits instead of `+91` E.164 format. |
| 5 | FP | BLIND-002 | English | `domain` | `sbi-kyc-update.in` | `https://sbi-kyc-update.in/login` | A | RESILEX emits a companion `domain` alongside every non-social `url`, whereas blind label annotates only `url`. |
| 6 | FP | BLIND-002 | English | `phone` | `+919000344556` | `+91 90003 44556.` | A | RESILEX normalizes phone to `+919000344556`, whereas blind label strips `+91` to 10 digits. |
| 7 | FN | BLIND-002 | English | `phone` | `9000344556` | `+91 90003 44556.` | A | Companion FN to #6: blind label strips `+91` prefix to 10 digits. |
| 8 | FP | BLIND-003 | English | `telegram` | `@hr_careers_india_official` | `Telegram @hr_careers_india_official` | A | RESILEX preserves leading `@` on social handles, whereas blind label strips `@`. |
| 9 | FN | BLIND-003 | English | `telegram` | `hr_careers_india_official` | `Telegram @hr_careers_india_official` | A | Companion FN to #8: blind label omits leading `@`. |
| 10 | FP | BLIND-005 | English | `phone` | `+918754321098` | `google pay to 8754 321 098.` | A | RESILEX normalizes 10-digit Indian numbers to `+91` E.164 format, whereas blind label uses raw 10 digits. |
| 11 | FN | BLIND-005 | English | `phone` | `8754321098` | `google pay to 8754 321 098.` | A | Companion FN to #10: blind label omits `+91` prefix. |
| 12 | FP | BLIND-007 | English | `domain` | `tneb-bill-help.com` | `http://tneb-bill-help.com/app.apk.` | A | RESILEX emits a companion `domain` alongside full `url`, whereas blind label annotates only `url`. |
| 13 | FP | BLIND-007 | English | `phone` | `+919944112233` | `call 9944 112 233 immediately.` | A | RESILEX normalizes 10-digit Indian numbers to `+91` E.164 format, whereas blind label uses raw 10 digits. |
| 14 | FN | BLIND-007 | English | `phone` | `9944112233` | `call 9944 112 233 immediately.` | A | Companion FN to #13: blind label omits `+91` prefix. |
| 15 | FP | BLIND-008 | English | `instagram` | `@rahul_fx_signals` | `instagram id @rahul_fx_signals` | A | RESILEX preserves leading `@` on Instagram handles, whereas blind label strips `@`. |
| 16 | FN | BLIND-008 | English | `instagram` | `rahul_fx_signals` | `instagram id @rahul_fx_signals` | A | Companion FN to #15: blind label omits leading `@`. |
| 17 | FP | BLIND-010 | English | `domain` | `lotto-mega-win.xyz` | `hxxps://lotto-mega-win[.]xyz/claim` | A | RESILEX emits a companion `domain` alongside refanged `url`, whereas blind label annotates only `url`. |
| 18 | FP | BLIND-011 | Tamil | `domain` | `profitgrow-india.com` | `இணையதளம் www.profitgrow-india.com வழியாக` | A | RESILEX strips `www.` prefix from standalone domains, whereas blind label keeps `www.profitgrow-india.com`. |
| 19 | FN | BLIND-011 | Tamil | `domain` | `www.profitgrow-india.com` | `இணையதளம் www.profitgrow-india.com வழியாக` | A | Companion FN to #18: blind label retains `www.` prefix that RESILEX strips. |
| 20 | FP | BLIND-012 | Tamil | `phone` | `+919047556612` | `வாட்ஸ்அப் எண் 9047 556 612` | B | Genuine miss (WhatsApp misclassified as `phone`): 4-3-3 spacing bypassed `_WHATSAPP_LABEL_RE` and fell back to `phonenumbers` as `phone` instead of `whatsapp`. |
| 21 | FP | BLIND-012 | Tamil | `telegram` | `t.me/+AbCdEf12GhIjK` | `https://t.me/+AbCdEf12GhIjK` | A | RESILEX strips `https://` scheme on `t.me` platform links, whereas blind label keeps `https://`. |
| 22 | FN | BLIND-012 | Tamil | `telegram` | `https://t.me/+AbCdEf12GhIjK` | `https://t.me/+AbCdEf12GhIjK` | A | Companion FN to #21: blind label retains `https://` scheme stripped by RESILEX. |
| 23 | FN | BLIND-012 | Tamil | `whatsapp` | `9047556612` | `வாட்ஸ்அப் எண் 9047 556 612` | B | Genuine miss (companion FN to #20): extractor failed to emit `whatsapp` for `வாட்ஸ்அப் எண் 9047 556 612` (emitted `phone` instead). |
| 24 | FP | BLIND-014 | Tamil | `domain` | `taskpay-earn.online` | `https://taskpay-earn.online/register` | A | RESILEX emits a companion `domain` alongside full `url`, whereas blind label annotates only `url`. |
| 25 | FP | BLIND-014 | Tamil | `phone` | `+917010223345` | `எண் 7010 223 345 க்கும்` | A | RESILEX normalizes 10-digit Indian numbers to `+91` E.164 format, whereas blind label uses raw 10 digits. |
| 26 | FN | BLIND-014 | Tamil | `phone` | `7010223345` | `எண் 7010 223 345 க்கும்` | A | Companion FN to #25: blind label omits `+91` prefix. |
| 27 | FP | BLIND-015 | Tamil | `phone` | `+919884300700` | `9884 300 700 என்ற எண்ணுக்கு` | A | RESILEX normalizes 10-digit Indian numbers to `+91` E.164 format, whereas blind label uses raw 10 digits. |
| 28 | FN | BLIND-015 | Tamil | `phone` | `9884300700` | `9884 300 700 என்ற எண்ணுக்கு` | A | Companion FN to #27: blind label omits `+91` prefix. |
| 29 | FP | BLIND-017 | Tamil | `telegram` | `@stock_guru_tamil` | `டெலிகிராம் ஐடி @stock_guru_tamil` | A | RESILEX preserves leading `@` on Telegram handles, whereas blind label strips `@`. |
| 30 | FN | BLIND-017 | Tamil | `telegram` | `stock_guru_tamil` | `டெலிகிராம் ஐடி @stock_guru_tamil` | A | Companion FN to #29: blind label omits leading `@`. |
| 31 | FP | BLIND-020 | Tamil | `phone` | `+918870112334` | `8870 112 334 என்ற எண்ணிலிருந்து` | A | RESILEX normalizes 10-digit Indian numbers to `+91` E.164 format, whereas blind label uses raw 10 digits. |
| 32 | FN | BLIND-020 | Tamil | `phone` | `8870112334` | `8870 112 334 என்ற எண்ணிலிருந்து` | A | Companion FN to #31: blind label omits `+91` prefix. |
| 33 | FP | BLIND-021 | Tanglish | `domain` | `primewealth-fx.com` | `https://primewealth-fx.com/download` | A | RESILEX emits a companion `domain` alongside full `url`, whereas blind label annotates only `url`. |
| 34 | FP | BLIND-021 | Tanglish | `phone` | `+919361200100` | `WhatsApp la 9361 200 100 number` | B | Genuine miss (WhatsApp misclassified as `phone`): 4-3-3 spacing + Tanglish particle `la` bypassed `_WHATSAPP_LABEL_RE` and fell back to `phone` instead of `whatsapp`. |
| 35 | FN | BLIND-021 | Tanglish | `whatsapp` | `9361200100` | `WhatsApp la 9361 200 100 number` | B | Genuine miss (companion FN to #34): extractor failed to emit `whatsapp` for `WhatsApp la 9361 200 100 number` (emitted `phone` instead). |
| 36 | FP | BLIND-022 | Tanglish | `phone` | `+919500678123` | `9500 678 123 ku.` | A | RESILEX normalizes 10-digit Indian numbers to `+91` E.164 format, whereas blind label uses raw 10 digits. |
| 37 | FN | BLIND-022 | Tanglish | `instagram` | `sweetpriya_chennai` | `instagram la ... id : sweetpriya_chennai` | B | Genuine regex miss: `_LABELED_SOCIAL_HANDLE_RE` requires adjacent `<platform> id`, so it missed unprefixed `id : sweetpriya_chennai` separated from `instagram`. |
| 38 | FN | BLIND-022 | Tanglish | `phone` | `9500678123` | `9500 678 123 ku.` | A | Companion FN to #36: blind label omits `+91` prefix. |
| 39 | FP | BLIND-025 | Tanglish | `domain` | `sharepro-ipo.in` | `http://sharepro-ipo.in/app` | A | RESILEX emits a companion `domain` alongside full `url`, whereas blind label annotates only `url`. |
| 40 | FP | BLIND-025 | Tanglish | `phone` | `+919876543210` | `Group admin number +91 98765 43210` | A | RESILEX normalizes phone to `+919876543210`, whereas blind label strips `+91` to 10 digits. |
| 41 | FP | BLIND-025 | Tanglish | `telegram` | `@sharepro_support` | `Telegram la kooda @sharepro_support` | A | RESILEX preserves leading `@` on Telegram handles, whereas blind label strips `@`. |
| 42 | FN | BLIND-025 | Tanglish | `phone` | `9876543210` | `Group admin number +91 98765 43210` | A | Companion FN to #40: blind label strips `+91` prefix to 10 digits. |
| 43 | FN | BLIND-025 | Tanglish | `telegram` | `sharepro_support` | `Telegram la kooda @sharepro_support` | A | Companion FN to #41: blind label omits leading `@`. |
| 44 | FP | BLIND-026 | Tanglish | `phone` | `+919840122334` | `avan number 98 40 12 23 34` | A | RESILEX normalizes 10-digit Indian numbers to `+91` E.164 format, whereas blind label uses raw 10 digits. |
| 45 | FN | BLIND-026 | Tanglish | `phone` | `9840122334` | `avan number 98 40 12 23 34` | A | Companion FN to #44: blind label omits `+91` prefix. |
| 46 | FP | BLIND-027 | Tanglish | `telegram` | `@quick_money_tamil` | `telegram la @quick_money_tamil` | A | RESILEX preserves leading `@` on Telegram handles, whereas blind label strips `@`. |
| 47 | FN | BLIND-027 | Tanglish | `telegram` | `quick_money_tamil` | `telegram la @quick_money_tamil` | A | Companion FN to #46: blind label omits leading `@`. |
| 48 | FP | BLIND-028 | Tanglish | `phone` | `+917305998877` | `contact no 7305 998 877` | A | RESILEX normalizes 10-digit Indian numbers to `+91` E.164 format, whereas blind label uses raw 10 digits. |
| 49 | FN | BLIND-028 | Tanglish | `phone` | `7305998877` | `contact no 7305 998 877` | A | Companion FN to #48: blind label omits `+91` prefix. |

---

## 4. All False Positives and False Negatives — `regex_plus_llm` (28 FPs, 22 FNs)

| # | Kind (FP/FN) | Complaint ID | Language | Type | Value (Found or Expected) | Exact Text Snippet | Class (A/B/C) | One-line Reason |
| ---: | :--- | :--- | :--- | :--- | :--- | :--- | :---: | :--- |
| 1 | FP | BLIND-001 | English | `domain` | `goldcrest-trade.com` | `www.goldcrest-trade.com` | A | RESILEX strips `www.` prefix from standalone domains, whereas blind label keeps `www.goldcrest-trade.com`. |
| 2 | FP | BLIND-001 | English | `phone` | `+919876501234` | `phone 9876 501 234.` | A | RESILEX normalizes 10-digit Indian numbers to `+91` E.164 format, whereas blind label uses raw 10 digits. |
| 3 | FN | BLIND-001 | English | `domain` | `www.goldcrest-trade.com` | `www.goldcrest-trade.com` | A | Companion FN to #1: blind label retains `www.` prefix that RESILEX strips. |
| 4 | FN | BLIND-001 | English | `phone` | `9876501234` | `phone 9876 501 234.` | A | Companion FN to #2: blind label uses unprefixed 10 digits instead of `+91` E.164 format. |
| 5 | FP | BLIND-002 | English | `domain` | `sbi-kyc-update.in` | `https://sbi-kyc-update.in/login` | A | RESILEX emits a companion `domain` alongside every non-social `url`, whereas blind label annotates only `url`. |
| 6 | FP | BLIND-002 | English | `phone` | `+919000344556` | `+91 90003 44556.` | A | RESILEX normalizes phone to `+919000344556`, whereas blind label strips `+91` to 10 digits. |
| 7 | FN | BLIND-002 | English | `phone` | `9000344556` | `+91 90003 44556.` | A | Companion FN to #6: blind label strips `+91` prefix to 10 digits. |
| 8 | FP | BLIND-003 | English | `telegram` | `@hr_careers_india_official` | `Telegram @hr_careers_india_official` | A | RESILEX preserves leading `@` on social handles, whereas blind label strips `@`. |
| 9 | FN | BLIND-003 | English | `telegram` | `hr_careers_india_official` | `Telegram @hr_careers_india_official` | A | Companion FN to #8: blind label omits leading `@`. |
| 10 | FP | BLIND-005 | English | `phone` | `+918754321098` | `google pay to 8754 321 098.` | A | RESILEX normalizes 10-digit Indian numbers to `+91` E.164 format, whereas blind label uses raw 10 digits. |
| 11 | FN | BLIND-005 | English | `phone` | `8754321098` | `google pay to 8754 321 098.` | A | Companion FN to #10: blind label omits `+91` prefix. |
| 12 | FP | BLIND-007 | English | `domain` | `tneb-bill-help.com` | `http://tneb-bill-help.com/app.apk.` | A | RESILEX emits a companion `domain` alongside full `url`, whereas blind label annotates only `url`. |
| 13 | FP | BLIND-007 | English | `phone` | `+919944112233` | `call 9944 112 233 immediately.` | A | RESILEX normalizes 10-digit Indian numbers to `+91` E.164 format, whereas blind label uses raw 10 digits. |
| 14 | FN | BLIND-007 | English | `phone` | `9944112233` | `call 9944 112 233 immediately.` | A | Companion FN to #13: blind label omits `+91` prefix. |
| 15 | FP | BLIND-008 | English | `instagram` | `@rahul_fx_signals` | `instagram id @rahul_fx_signals` | A | RESILEX preserves leading `@` on Instagram handles, whereas blind label strips `@`. |
| 16 | FN | BLIND-008 | English | `instagram` | `rahul_fx_signals` | `instagram id @rahul_fx_signals` | A | Companion FN to #15: blind label omits leading `@`. |
| 17 | FP | BLIND-010 | English | `domain` | `lotto-mega-win.xyz` | `hxxps://lotto-mega-win[.]xyz/claim` | A | RESILEX emits a companion `domain` alongside refanged `url`, whereas blind label annotates only `url`. |
| 18 | FP | BLIND-011 | Tamil | `domain` | `profitgrow-india.com` | `இணையதளம் www.profitgrow-india.com வழியாக` | A | RESILEX strips `www.` prefix from standalone domains, whereas blind label keeps `www.profitgrow-india.com`. |
| 19 | FN | BLIND-011 | Tamil | `domain` | `www.profitgrow-india.com` | `இணையதளம் www.profitgrow-india.com வழியாக` | A | Companion FN to #18: blind label retains `www.` prefix that RESILEX strips. |
| 20 | FP | BLIND-012 | Tamil | `phone` | `+919047556612` | `வாட்ஸ்அப் எண் 9047 556 612` | B | Genuine miss (WhatsApp misclassified as `phone`): 4-3-3 spacing bypassed `_WHATSAPP_LABEL_RE` and fell back to `phonenumbers` as `phone` instead of `whatsapp`. |
| 21 | FP | BLIND-012 | Tamil | `telegram` | `t.me/+AbCdEf12GhIjK` | `https://t.me/+AbCdEf12GhIjK` | A | RESILEX strips `https://` scheme on `t.me` platform links, whereas blind label keeps `https://`. |
| 22 | FN | BLIND-012 | Tamil | `telegram` | `https://t.me/+AbCdEf12GhIjK` | `https://t.me/+AbCdEf12GhIjK` | A | Companion FN to #21: blind label retains `https://` scheme stripped by RESILEX. |
| 23 | FN | BLIND-012 | Tamil | `whatsapp` | `9047556612` | `வாட்ஸ்அப் எண் 9047 556 612` | B | Genuine miss (companion FN to #20): extractor failed to emit `whatsapp` for `வாட்ஸ்அப் எண் 9047 556 612` (emitted `phone` instead). |
| 24 | FP | BLIND-014 | Tamil | `domain` | `taskpay-earn.online` | `https://taskpay-earn.online/register` | A | RESILEX emits a companion `domain` alongside full `url`, whereas blind label annotates only `url`. |
| 25 | FP | BLIND-014 | Tamil | `phone` | `+917010223345` | `எண் 7010 223 345 க்கும்` | A | RESILEX normalizes 10-digit Indian numbers to `+91` E.164 format, whereas blind label uses raw 10 digits. |
| 26 | FN | BLIND-014 | Tamil | `phone` | `7010223345` | `எண் 7010 223 345 க்கும்` | A | Companion FN to #25: blind label omits `+91` prefix. |
| 27 | FP | BLIND-015 | Tamil | `phone` | `+919884300700` | `9884 300 700 என்ற எண்ணுக்கு` | A | RESILEX normalizes 10-digit Indian numbers to `+91` E.164 format, whereas blind label uses raw 10 digits. |
| 28 | FN | BLIND-015 | Tamil | `phone` | `9884300700` | `9884 300 700 என்ற எண்ணுக்கு` | A | Companion FN to #27: blind label omits `+91` prefix. |
| 29 | FP | BLIND-017 | Tamil | `telegram` | `@stock_guru_tamil` | `டெலிகிராம் ஐடி @stock_guru_tamil` | A | RESILEX preserves leading `@` on Telegram handles, whereas blind label strips `@`. |
| 30 | FN | BLIND-017 | Tamil | `telegram` | `stock_guru_tamil` | `டெலிகிராம் ஐடி @stock_guru_tamil` | A | Companion FN to #29: blind label omits leading `@`. |
| 31 | FP | BLIND-020 | Tamil | `phone` | `+918870112334` | `8870 112 334 என்ற எண்ணிலிருந்து` | A | RESILEX normalizes 10-digit Indian numbers to `+91` E.164 format, whereas blind label uses raw 10 digits. |
| 32 | FN | BLIND-020 | Tamil | `phone` | `8870112334` | `8870 112 334 என்ற எண்ணிலிருந்து` | A | Companion FN to #31: blind label omits `+91` prefix. |
| 33 | FP | BLIND-021 | Tanglish | `domain` | `primewealth-fx.com` | `https://primewealth-fx.com/download` | A | RESILEX emits a companion `domain` alongside full `url`, whereas blind label annotates only `url`. |
| 34 | FP | BLIND-021 | Tanglish | `phone` | `+919361200100` | `WhatsApp la 9361 200 100 number` | B | Genuine miss (WhatsApp misclassified as `phone`): 4-3-3 spacing + Tanglish particle `la` bypassed `_WHATSAPP_LABEL_RE` and fell back to `phone` instead of `whatsapp`. |
| 35 | FN | BLIND-021 | Tanglish | `whatsapp` | `9361200100` | `WhatsApp la 9361 200 100 number` | B | Genuine miss (companion FN to #34): extractor failed to emit `whatsapp` for `WhatsApp la 9361 200 100 number` (emitted `phone` instead). |
| 36 | FP | BLIND-022 | Tanglish | `instagram` | `@sweetpriya_chennai` | `instagram la ... id : sweetpriya_chennai` | A | LLM extracted `sweetpriya_chennai` and RESILEX normalized it with leading `@`, whereas blind label omits `@`. |
| 37 | FP | BLIND-022 | Tanglish | `phone` | `+919500678123` | `9500 678 123 ku.` | A | RESILEX normalizes 10-digit Indian numbers to `+91` E.164 format, whereas blind label uses raw 10 digits. |
| 38 | FN | BLIND-022 | Tanglish | `instagram` | `sweetpriya_chennai` | `instagram la ... id : sweetpriya_chennai` | A | Companion FN to #36: blind label omits leading `@` added by RESILEX normalization. |
| 39 | FN | BLIND-022 | Tanglish | `phone` | `9500678123` | `9500 678 123 ku.` | A | Companion FN to #37: blind label omits `+91` prefix. |
| 40 | FP | BLIND-025 | Tanglish | `domain` | `sharepro-ipo.in` | `http://sharepro-ipo.in/app` | A | RESILEX emits a companion `domain` alongside full `url`, whereas blind label annotates only `url`. |
| 41 | FP | BLIND-025 | Tanglish | `phone` | `+919876543210` | `Group admin number +91 98765 43210` | A | RESILEX normalizes phone to `+919876543210`, whereas blind label strips `+91` to 10 digits. |
| 42 | FP | BLIND-025 | Tanglish | `telegram` | `@sharepro_support` | `Telegram la kooda @sharepro_support` | A | RESILEX preserves leading `@` on Telegram handles, whereas blind label strips `@`. |
| 43 | FN | BLIND-025 | Tanglish | `phone` | `9876543210` | `Group admin number +91 98765 43210` | A | Companion FN to #41: blind label strips `+91` prefix to 10 digits. |
| 44 | FN | BLIND-025 | Tanglish | `telegram` | `sharepro_support` | `Telegram la kooda @sharepro_support` | A | Companion FN to #42: blind label omits leading `@`. |
| 45 | FP | BLIND-026 | Tanglish | `phone` | `+919840122334` | `avan number 98 40 12 23 34` | A | RESILEX normalizes 10-digit Indian numbers to `+91` E.164 format, whereas blind label uses raw 10 digits. |
| 46 | FN | BLIND-026 | Tanglish | `phone` | `9840122334` | `avan number 98 40 12 23 34` | A | Companion FN to #45: blind label omits `+91` prefix. |
| 47 | FP | BLIND-027 | Tanglish | `telegram` | `@quick_money_tamil` | `telegram la @quick_money_tamil` | A | RESILEX preserves leading `@` on Telegram handles, whereas blind label strips `@`. |
| 48 | FN | BLIND-027 | Tanglish | `telegram` | `quick_money_tamil` | `telegram la @quick_money_tamil` | A | Companion FN to #47: blind label omits leading `@`. |
| 49 | FP | BLIND-028 | Tanglish | `phone` | `+917305998877` | `contact no 7305 998 877` | A | RESILEX normalizes 10-digit Indian numbers to `+91` E.164 format, whereas blind label uses raw 10 digits. |
| 50 | FN | BLIND-028 | Tanglish | `phone` | `7305998877` | `contact no 7305 998 877` | A | Companion FN to #49: blind label omits `+91` prefix. |

---

## 5. Exact Class Counts & Gap Summary

### Class Counts — `regex_only`

| Class | FPs | FNs | Total Errors |
| :--- | ---: | ---: | ---: |
| **(A)** Convention / Normalization Mismatch | 25 | 19 | 44 |
| **(B)** Genuine Extractor Miss | 2 | 3 | 5 |
| **(C)** Genuine Extractor False Positive | 0 | 0 | 0 |
| **Total** | **27** | **22** | **49** |

### Class Counts — `regex_plus_llm`

| Class | FPs | FNs | Total Errors |
| :--- | ---: | ---: | ---: |
| **(A)** Convention / Normalization Mismatch | 26 | 20 | 46 |
| **(B)** Genuine Extractor Miss | 2 | 2 | 4 |
| **(C)** Genuine Extractor False Positive | 0 | 0 | 0 |
| **Total** | **28** | **22** | **50** |

### Summary of What Drove the Gap

- Almost the entire precision/recall gap (**44/49** errors in `regex_only`, **46/50** errors in `regex_plus_llm`) is **Class (A)** strict-match string convention differences rather than extraction failures or bogus tokens:
  1. **`+91` phone normalization vs raw 10-digit labels** (`11` cases -> `11` FPs + `11` FNs): RESILEX normalizes Indian mobile numbers to `+91XXXXXXXXXX`, while the labels store unprefixed 10-digit strings (`XXXXXXXXXX`), even when `+91` appears in the raw text (`BLIND-002`, `BLIND-025`).
  2. **Companion `domain` emission on URLs** (`6` cases -> `6` FPs, `0` FNs): RESILEX emits both `url` and its host `domain` for `http(s)://...` URLs, whereas the labels record only the `url`.
  3. **Leading `@` on social handles** (`5` cases in `regex_only`, `6` in `regex_plus_llm` -> `5`/`6` FPs + `5`/`6` FNs): RESILEX normalizes `telegram` and `instagram` handles with a leading `@`, whereas the labels store handles without `@`.
  4. **`www.` stripping on standalone domains** (`2` cases -> `2` FPs + `2` FNs): RESILEX strips `www.` (`goldcrest-trade.com`, `profitgrow-india.com`), while the labels retain `www.`.
  5. **Scheme stripping on `t.me` links** (`1` case -> `1` FP + `1` FN): RESILEX normalizes `https://t.me/+AbCdEf12GhIjK` to `t.me/+AbCdEf12GhIjK`, whereas `BLIND-012` keeps `https://`.
- **Genuine extractor behavior (Class B & C):** Zero Class (C) bogus false positives occurred in either mode. The Class (B) genuine misses were:
  1. **`whatsapp` misclassified as `phone`** (`2` cases -> `2` FPs + `2` FNs in both modes): In `BLIND-012` (`வாட்ஸ்அப் எண் 9047 556 612`) and `BLIND-021` (`WhatsApp la 9361 200 100 number`), the `4-3-3` digit spacing (and intervening Tanglish particle `la`) bypassed `_WHATSAPP_LABEL_RE` and fell back to `phonenumbers` as `phone: +91...`, whereas `whatsapp: <10-digits>` was expected.
  2. **Unprefixed non-adjacent Tanglish Instagram handle in `regex_only`** (`1` FN in `regex_only`): `sweetpriya_chennai` in `BLIND-022` (where `instagram` and `id : sweetpriya_chennai` were non-adjacent), which `regex_plus_llm` recovered and normalized to `@sweetpriya_chennai` (moving it from Class B to Class A).
- **Dataset classification note:** Because `data/blind_dev/blind_cases.xlsx` and `data/blind_dev/blind_labels.json` (originally at `data/blind/`) were error-analysed here, `data/blind_dev/` is **now a DEVELOPMENT set** and must not be treated as a held-out blind benchmark going forward.
